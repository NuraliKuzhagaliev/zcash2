import type { ExchangeRates } from './billing.ts';

export class RateService {
  readonly #fallbackZecUsd: number;
  readonly #fallbackUsdKzt: number;
  #cached: { rates: ExchangeRates; expiresAt: number } | null = null;

  constructor(fallbackZecUsd = 40.0, fallbackUsdKzt = 525.0) {
    this.#fallbackZecUsd = fallbackZecUsd > 0 ? fallbackZecUsd : 40.0;
    this.#fallbackUsdKzt = fallbackUsdKzt > 0 ? fallbackUsdKzt : 525.0;
  }

  async getRates(): Promise<ExchangeRates> {
    if (this.#cached && Date.now() < this.#cached.expiresAt) {
      return this.#cached.rates;
    }

    let zecUsd = this.#fallbackZecUsd;
    let usdKzt = this.#fallbackUsdKzt;
    let liveOk = false;

    try {
      const cgRes = await fetch(
        'https://api.coingecko.com/api/v3/simple/price?ids=zcash&vs_currencies=usd',
        { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(3_500) },
      );
      if (cgRes.ok) {
        const cgJson = (await cgRes.json()) as { zcash?: { usd?: number } };
        if (cgJson.zcash?.usd && cgJson.zcash.usd > 0) {
          zecUsd = Number(cgJson.zcash.usd);
          liveOk = true;
        }
      }
    } catch {
      // Offline or rate-limited; fallback used cleanly
    }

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
      source: liveOk ? 'coingecko_live' : 'fallback_configured',
      fetchedAt: new Date().toISOString(),
    };

    this.#cached = {
      rates,
      expiresAt: Date.now() + 3 * 60 * 1000,
    };
    return rates;
  }
}
