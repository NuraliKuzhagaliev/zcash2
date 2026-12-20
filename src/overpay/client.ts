/**
 * Typed Overpay v1 Marketplace & Metered AI Inference Client.
 * Built directly against https://overpay.com/api/v1/docs (OpenAPI 3.0.3).
 */

export const DEFAULT_OVERPAY_INFERENCE_LISTING_ID = '7d695e95-6c9c-5a26-a685-57fec7f8bfad';

export interface OverpayModelRate {
  key: string;
  title: string;
  minAuthorizationCents: number;
  inputCentsPerMtok: number;
  outputCentsPerMtok: number;
}

export interface OverpayInferenceTurnResult {
  orderId: string;
  modelUsed: string;
  text: string;
  authorizedCents: number;
  capturedCents: number;
  releasedCents: number;
  usage: Record<string, unknown>;
  usedFallback: boolean;
}

export interface OverpayAccountTelemetry {
  configured: boolean;
  coreBalanceCents: number | null;
  formattedBalance: string | null;
  allowanceAddress: string | null;
  allowanceUri: string | null;
}

/** Snapshot of verified Overpay model rates (from GET /api/v1/listings/7d695e95-... on 2026-12-20) for offline fallback. */
export const FALLBACK_OVERPAY_MODELS: readonly OverpayModelRate[] = [
  {
    key: 'openai/gpt-5-mini',
    title: 'OpenAI: GPT-5 Mini',
    minAuthorizationCents: 6,
    inputCentsPerMtok: 25,
    outputCentsPerMtok: 200,
  },
  {
    key: 'anthropic/claude-haiku-4.5',
    title: 'Anthropic: Claude Haiku 4.5',
    minAuthorizationCents: 3,
    inputCentsPerMtok: 125,
    outputCentsPerMtok: 500,
  },
  {
    key: 'deepseek/deepseek-chat',
    title: 'DeepSeek: DeepSeek V3',
    minAuthorizationCents: 3,
    inputCentsPerMtok: 32,
    outputCentsPerMtok: 102.87,
  },
  {
    key: 'deepseek/deepseek-v4.1-flash',
    title: 'DeepSeek: DeepSeek V4.1 Flash',
    minAuthorizationCents: 1,
    inputCentsPerMtok: 15,
    outputCentsPerMtok: 60,
  },
  {
    key: 'anthropic/claude-sonnet-5',
    title: 'Anthropic: Claude Sonnet 5',
    minAuthorizationCents: 9,
    inputCentsPerMtok: 250,
    outputCentsPerMtok: 1000,
  },
];

export class OverpayApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: Record<string, unknown>;

  constructor(status: number, code: string, message: string, details: Record<string, unknown> = {}) {
    super(message);
    this.name = 'OverpayApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export class OverpayClient {
  readonly #baseUrl: string;
  readonly #token: string | null;
  readonly #listingId: string;
  #cachedRates: { models: OverpayModelRate[]; fetchedAt: number } | null = null;

  constructor(params: { baseUrl?: string; token?: string | null; listingId?: string }) {
    this.#baseUrl = (params.baseUrl || 'https://overpay.com').replace(/\/+$/, '');
    this.#token = params.token && params.token.trim().length > 0 ? params.token.trim() : null;
    this.#listingId = params.listingId || DEFAULT_OVERPAY_INFERENCE_LISTING_ID;
  }

  get isConfigured(): boolean {
    return this.#token !== null;
  }

  get listingId(): string {
    return this.#listingId;
  }

  /** Fetches the unauthenticated public AI Inference rate card from Overpay, with 10-minute cache & offline fallback. */
  async getInferenceRateCard(): Promise<{ models: readonly OverpayModelRate[]; source: 'overpay_live' | 'cached_snapshot' }> {
    if (this.#cachedRates && Date.now() - this.#cachedRates.fetchedAt < 10 * 60 * 1000) {
      return { models: this.#cachedRates.models, source: 'overpay_live' };
    }
    try {
      const res = await fetch(`${this.#baseUrl}/api/v1/listings/${this.#listingId}`, {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(6_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as {
        data?: {
          variants?: Array<{
            key: string;
            title?: string | null;
            min_authorization_cents?: number | null;
            rate_card?: {
              input_cents_per_mtok?: number;
              output_cents_per_mtok?: number;
            } | null;
          }>;
        };
      };
      const variants = json.data?.variants ?? [];
      const parsed: OverpayModelRate[] = variants
        .filter((v) => v.key && v.rate_card)
        .map((v) => ({
          key: v.key,
          title: v.title || v.key,
          minAuthorizationCents: v.min_authorization_cents ?? 5,
          inputCentsPerMtok: Number(v.rate_card?.input_cents_per_mtok ?? 100),
          outputCentsPerMtok: Number(v.rate_card?.output_cents_per_mtok ?? 500),
        }));
      if (parsed.length > 0) {
        this.#cachedRates = { models: parsed, fetchedAt: Date.now() };
        return { models: parsed, source: 'overpay_live' };
      }
    } catch {
      // Offline or sandboxed environment; fall back cleanly to pinned verified snapshot
    }
    return { models: FALLBACK_OVERPAY_MODELS, source: 'cached_snapshot' };
  }

  /** Opens a capped Spend Authorization session (`POST /api/v1/spend_authorizations`) across multi-pass turns. */
  async openSpendSession(capCents: number, expiresInSeconds = 900): Promise<{ id: string; capCents: number }> {
    const body = (await this.#authedRequest('POST', '/api/v1/spend_authorizations', {
      listing_id: this.#listingId,
      cap_cents: Math.max(5, Math.min(10_000, Math.round(capCents))),
      expires_in_seconds: expiresInSeconds,
    })) as { data: { id: string; cap_cents: number } };

    return { id: body.data.id, capCents: body.data.cap_cents };
  }

  async closeSpendSession(spendAuthId: string): Promise<void> {
    try {
      await this.#authedRequest('POST', `/api/v1/spend_authorizations/${encodeURIComponent(spendAuthId)}/close`, {});
    } catch {
      // Closing is idempotent best-effort cleanup
    }
  }

  /**
   * Executes one metered AI Inference turn via `POST /api/v1/orders` + polling `GET /api/v1/orders/{id}`.
   * Automatically retries once on `fallbackModel` if the primary upstream provider fails/times out.
   */
  async runMeteredTurn(params: {
    model: string;
    fallbackModel?: string;
    messages: Array<{ role: 'system' | 'user' | 'assistant'; content: string }>;
    maxTokens?: number;
    spendAuthorizationId?: string | null;
    authorizationCents?: number;
    clientSessionId: string;
    idempotencyKey: string;
  }): Promise<OverpayInferenceTurnResult> {
    try {
      return await this.#placeAndWaitSingleModel({
        model: params.model,
        messages: params.messages,
        maxTokens: params.maxTokens ?? 1800,
        spendAuthorizationId: params.spendAuthorizationId ?? null,
        authorizationCents: params.authorizationCents ?? 25,
        clientSessionId: params.clientSessionId,
        idempotencyKey: params.idempotencyKey,
        usedFallback: false,
      });
    } catch (err) {
      const canFallback =
        params.fallbackModel &&
        params.fallbackModel !== params.model &&
        err instanceof OverpayApiError &&
        (err.code === 'upstream_unavailable' ||
          err.code === 'upstream_error' ||
          err.code === 'rejected_upstream' ||
          err.code === 'upstream_timeout');

      if (!canFallback) throw err;

      return this.#placeAndWaitSingleModel({
        model: params.fallbackModel!,
        messages: params.messages,
        maxTokens: params.maxTokens ?? 1800,
        spendAuthorizationId: params.spendAuthorizationId ?? null,
        authorizationCents: params.authorizationCents ?? 25,
        clientSessionId: params.clientSessionId,
        idempotencyKey: `${params.idempotencyKey}-fb`,
        usedFallback: true,
      });
    }
  }

  async getAccountTelemetry(): Promise<OverpayAccountTelemetry> {
    if (!this.#token) {
      return {
        configured: false,
        coreBalanceCents: null,
        formattedBalance: null,
        allowanceAddress: null,
        allowanceUri: null,
      };
    }

    let coreBalanceCents: number | null = null;
    let formattedBalance: string | null = null;
    let allowanceAddress: string | null = null;
    let allowanceUri: string | null = null;

    try {
      const credits = (await this.#authedRequest('GET', '/api/v1/merchant_credits')) as {
        data?: Array<{
          holder_type?: string;
          core?: boolean;
          balance_cents?: number;
          formatted_balance?: string;
        }>;
      };
      const coreRow =
        (credits.data ?? []).find((c) => c.holder_type === 'organization' && c.core) ?? credits.data?.[0];
      if (coreRow) {
        coreBalanceCents = Number(coreRow.balance_cents ?? 0);
        formattedBalance = coreRow.formatted_balance ?? `$${(coreBalanceCents / 100).toFixed(2)}`;
      }
    } catch {
      // Ignore transient telemetry errors
    }

    try {
      const allow = (await this.#authedRequest('GET', '/api/v1/merchant_credits/allowance_address')) as {
        data?: { address?: string; payment_uri?: string };
      };
      allowanceAddress = allow.data?.address ?? null;
      allowanceUri = allow.data?.payment_uri ?? null;
    } catch {
      // Allowance address may return 503 if Zcash loads are paused
    }

    return {
      configured: true,
      coreBalanceCents,
      formattedBalance,
      allowanceAddress,
      allowanceUri,
    };
  }

  async #placeAndWaitSingleModel(args: {
    model: string;
    messages: Array<{ role: 'system' | 'user' | 'assistant'; content: string }>;
    maxTokens: number;
    spendAuthorizationId: string | null;
    authorizationCents: number;
    clientSessionId: string;
    idempotencyKey: string;
    usedFallback: boolean;
  }): Promise<OverpayInferenceTurnResult> {
    const buyerNote = JSON.stringify({
      model: args.model,
      messages: args.messages,
      max_tokens: args.maxTokens,
    });

    // Per Overpay OpenAPI: pass EITHER spend_authorization_id OR authorization_cents (never both -> conflicting_authorization)
    const orderPayload: Record<string, unknown> = {
      listing_id: this.#listingId,
      buyer_note: buyerNote,
      pay: 'merchant_credits',
      client_session_id: args.clientSessionId.slice(0, 255),
    };
    if (args.spendAuthorizationId) {
      orderPayload.spend_authorization_id = args.spendAuthorizationId;
    } else {
      orderPayload.authorization_cents = args.authorizationCents;
    }

    const created = (await this.#authedRequest('POST', '/api/v1/orders', orderPayload, {
      'Idempotency-Key': args.idempotencyKey,
    })) as {
      data: { id: string; payment_status: string; fulfillment_status: string };
      payment?: { status: string; code?: string; error?: string };
    };

    if (created.payment && created.payment.status === 'failed') {
      throw new OverpayApiError(
        402,
        created.payment.code || 'redemption_failed',
        created.payment.error || 'Overpay credit redemption failed',
      );
    }

    const orderId = created.data.id;
    const deadline = Date.now() + 55_000;

    while (Date.now() < deadline) {
      const detail = (await this.#authedRequest('GET', `/api/v1/orders/${encodeURIComponent(orderId)}`)) as {
        data: {
          id: string;
          fulfillment_status: string;
          authorized_cents: number | null;
          captured_cents: number | null;
          released_cents: number | null;
          settled_amount_cents: number;
          delivered_content?: string | null;
          fulfillment_error?: string | null;
          rejection?: { reason_code?: string; message?: string } | null;
        };
      };

      const ord = detail.data;
      if (ord.fulfillment_status === 'delivered') {
        let parsedContent: {
          error?: boolean;
          model?: string;
          description?: string;
          charged_cents?: number;
          usage?: Record<string, unknown>;
          reason_code?: string;
        } = {};
        if (ord.delivered_content) {
          try {
            parsedContent = JSON.parse(ord.delivered_content);
          } catch {
            parsedContent = { description: ord.delivered_content };
          }
        }

        if (parsedContent.error) {
          throw new OverpayApiError(
            502,
            parsedContent.reason_code || 'upstream_error',
            parsedContent.description || 'Upstream inference returned an error payload',
          );
        }

        const capturedCents = Number(
          ord.captured_cents ?? parsedContent.charged_cents ?? ord.settled_amount_cents ?? 0,
        );
        const authorizedCents = Number(
          ord.authorized_cents ?? (args.spendAuthorizationId ? capturedCents : args.authorizationCents),
        );
        const releasedCents = Number(ord.released_cents ?? Math.max(0, authorizedCents - capturedCents));

        return {
          orderId: ord.id,
          modelUsed: parsedContent.model || args.model,
          text: parsedContent.description || '',
          authorizedCents,
          capturedCents,
          releasedCents,
          usage: parsedContent.usage ?? {},
          usedFallback: args.usedFallback,
        };
      }

      if (
        ord.fulfillment_status === 'rejected' ||
        ord.fulfillment_status === 'failed' ||
        ord.fulfillment_status === 'cancelled'
      ) {
        const reason = ord.rejection?.reason_code || 'rejected_upstream';
        throw new OverpayApiError(
          502,
          reason === 'upstream_unavailable' ? 'upstream_unavailable' : 'rejected_upstream',
          ord.rejection?.message || ord.fulfillment_error || `Overpay order ${ord.fulfillment_status}`,
        );
      }

      await new Promise((r) => setTimeout(r, 1_100));
    }

    throw new OverpayApiError(504, 'upstream_timeout', `Timed out waiting for Overpay order ${orderId}`);
  }

  async #authedRequest(
    method: 'GET' | 'POST',
    path: string,
    body?: Record<string, unknown>,
    extraHeaders: Record<string, string> = {},
  ): Promise<unknown> {
    if (!this.#token) {
      throw new OverpayApiError(401, 'token_required', 'OVERPAY_TOKEN is not configured');
    }

    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.#token}`,
      Accept: 'application/json',
      ...extraHeaders,
    };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const res = await fetch(`${this.#baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(25_000),
    });

    const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      const code = typeof json.code === 'string' ? json.code : `http_${res.status}`;
      const msg = typeof json.error === 'string' ? json.error : `Overpay API error (${res.status})`;
      throw new OverpayApiError(res.status, code, msg, json);
    }
    return json;
  }
}
