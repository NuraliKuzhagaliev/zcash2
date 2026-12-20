import type { ExchangeRates } from './billing.ts';

type LiveZecSource = Exclude<ExchangeRates['source'], 'fallback_configured'>;

/** Public, keyless ZEC/USD sources in order of preference. Shared hosting IPs are often rate-limited by the first one. */
const ZEC_USD_SOURCES: readonly { source: LiveZecSource; url: string; parse: (json: unknown) => number }[] = [
  {
    source: 'coingecko_live',
    url: 'https://api.coingecko.com/api/v3/simple/price?ids=zcash&vs_currencies=usd',
    parse: (json) => Number((json as { zcash?: { usd?: number } }).zcash?.usd),
  },
  {
    source: 'kraken_live',
    url: 'https://api.kraken.com/0/public/Ticker?pair=ZECUSD',
    parse: (json) => {
      const pairs = (json as { result?: Record<string, { c?: string[] }> }).result ?? {};
      return Number(Object.values(pairs)[0]?.c?.[0]);
    },
  },
];

async function fetchLiveZecUsd(): Promise<{ source: LiveZecSource; zecUsd: number } | null> {
  for (const { source, url, parse } of ZEC_USD_SOURCES) {
    try {
      const res = await fetch(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(3_500) });
      if (!res.ok) continue;
      const zecUsd = parse(await res.json());
      if (Number.isFinite(zecUsd) && zecUsd > 0) return { source, zecUsd };
    } catch {
      // Offline, timed out or malformed: try the next source
    }
  }
  return null;
}

export class RateService {
  readonly #fallbackZecUsd: number;
  readonly #fallbackUsdKzt: number;
  #cached: { rates: ExchangeRates; expiresAt: number } | null = null;

  constructor(fallbackZecUsd = 650.0, fallbackUsdKzt = 525.0) {
    this.#fallbackZecUsd = fallbackZecUsd > 0 ? fallbackZecUsd : 650.0;
    this.#fallbackUsdKzt = fallbackUsdKzt > 0 ? fallbackUsdKzt : 525.0;
  }

  async getRates(): Promise<ExchangeRates> {
    if (this.#cached && Date.now() < this.#cached.expiresAt) {
      return this.#cached.rates;
    }

    const live = await fetchLiveZecUsd();
    const zecUsd = live?.zecUsd ?? this.#fallbackZecUsd;
    let usdKzt = this.#fallbackUsdKzt;

    try {
      const fxRes = await fetch('https://open.er-api.com/v6/latest/USD', {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(3_500),
      });
      if (fxRes.ok) {
        const fxJson = (await fxRes.json()) as { rates?: { KZT?: number } };
        if (fxJson.rates?.KZT && fxJson.rates.KZT > 0) {
          usdKzt = Number(fxJson.rates.KZT);
        }
      }
    } catch {
      // Keep configured USD/KZT fallback
    }

    const rates: ExchangeRates = {
      zecUsd: Number(zecUsd.toFixed(2)),
      usdKzt: Number(usdKzt.toFixed(2)),
      zecKzt: Math.round(zecUsd * usdKzt),
      source: live?.source ?? 'fallback_configured',
      fetchedAt: new Date().toISOString(),
    };

    this.#cached = {
      rates,
      expiresAt: Date.now() + 3 * 60 * 1000,
    };
    return rates;
  }
}
