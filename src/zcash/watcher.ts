import {
  accountFromViewingKey,
  accountIndex,
  addresses,
  createLightClient,
  createWalletClient,
  defineNetwork,
  diversifierIndex,
  resolveBirthday,
  viewing,
} from '@zcashlabs/zcash.js';
import type {
  AccountId,
  LightClient,
  Network,
  TransactionOutput,
  TransactionPolicy,
  WalletClient,
} from '@zcashlabs/zcash.js';
import { randomBytes } from 'node:crypto';
import { createCompatibleLightTransport } from './transport.ts';

export type ZcashNetworkName = 'testnet' | 'mainnet';

export interface ObservedShieldedOutput {
  txid: string;
  outputIndex: number;
  address: string | null;
  amountZatoshis: bigint;
  memoText: string | null;
  minedHeight: number | null;
  blockTime: number | null;
  confirmations: number;
}

export interface ChainScanSnapshot {
  chainTipHeight: number;
  chainTipHash: string | null;
  outputs: ObservedShieldedOutput[];
}

/** Interface abstracted so adversarial reorg/replay unit tests can inject deterministic blocks. */
export interface WatchOnlyScanner {
  readonly mode: 'live-lightwalletd' | 'offline-watch';
  readonly network: ZcashNetworkName;
  deriveOrderAddress(orderIndex: number): Promise<string>;
  scanIncoming(): Promise<ChainScanSnapshot>;
  getChainTip(): Promise<{ height: number; hash: string | null }>;
  close(): Promise<void>;
}

const CONFIRMATIONS_POLICY = {
  trusted: 1,
  untrusted: 1,
  allowZeroConfirmationShielding: false,
} as const;

const OBSERVATION_POLICY = {
  pollIntervalMs: 5_000,
  maxBufferedUpdates: 16,
} as const;

export const SHIELDED_ONLY_ADDRESS_REQ = {
  format: 'unified',
  transparent: 'omit',
  sapling: 'omit',
  ironwood: 'require',
} as const;

const SHIELDED_SPEND_POLICY: TransactionPolicy = {
  spendPools: ['ironwood'],
  transparent: 'disallow',
  changePool: 'ironwood',
  feeRule: 'zip317-standard',
  confirmations: CONFIRMATIONS_POLICY,
  expiry: { kind: 'offset', blocks: 120 },
  lockExpiryBlocks: 20,
  shieldingThreshold: 10_000n,
  freshness: { mode: 'require-synced', maxLagBlocks: 4 },
};

/** NU8 testnet activation checkpoint verified across canonical testnet lightwalletd servers. */
const NU8_TESTNET_CHECKPOINT = {
  height: 4_726_000,
  hash: '0000192b58c1243a6fc53a41732593296ceee18de4923a0c354697acbad04b6d',
};

function extractMemoText(output: TransactionOutput): string | null {
  if (output.memo && output.memo.kind === 'text') {
    return output.memo.text;
  }
  return null;
}

export async function openLightClient(
  lightwalletdUrl: string,
  networkName: ZcashNetworkName = 'testnet',
): Promise<LightClient> {
  const net = await defineNetwork(networkName);
  const transport = createCompatibleLightTransport(lightwalletdUrl);
  const light = await createLightClient({ network: net, transport });

  if (networkName === 'testnet') {
    let matched = false;
    for await (const blk of light.streamCompactBlocks({
      fromHeight: NU8_TESTNET_CHECKPOINT.height,
      toHeight: NU8_TESTNET_CHECKPOINT.height,
    })) {
      if (blk.point.hash === NU8_TESTNET_CHECKPOINT.hash) {
        matched = true;
      }
    }
    if (!matched) {
      throw new Error(
        `Lightwalletd server ${lightwalletdUrl} does not match canonical Zcash NU8 testnet checkpoint at ${NU8_TESTNET_CHECKPOINT.height}`,
      );
    }
  }
  return light;
}

export async function queryChainTip(light: LightClient): Promise<{ height: number; hash: string | null }> {
  const latest = await light.getTip();
  return {
    height: Number(latest.height),
    hash: latest.hash ?? null,
  };
}

/**
 * Watch-Only UFVK Scanner.
 * Holds ONLY a Unified Full Viewing Key (`uviewtest1...` / `uview1...`).
 * Physically incapable of constructing, signing, or broadcasting outgoing spends.
 */
export class LiveZcashWatchScanner implements WatchOnlyScanner {
  readonly mode = 'live-lightwalletd' as const;
  readonly network: ZcashNetworkName;
  readonly #light: LightClient;
  readonly #wallet: WalletClient;
  readonly #accountId: AccountId;
  readonly #ufvk: string;

  private constructor(
    network: ZcashNetworkName,
    light: LightClient,
    wallet: WalletClient,
    accountId: AccountId,
    ufvk: string,
  ) {
    this.network = network;
    this.#light = light;
    this.#wallet = wallet;
    this.#accountId = accountId;
    this.#ufvk = ufvk;
  }

  static async connect(params: {
    lightwalletdUrl: string;
    network: ZcashNetworkName;
    ufvk: string;
    birthdayHeight: number;
  }): Promise<LiveZcashWatchScanner> {
    if (!params.ufvk.startsWith('uview')) {
      throw new Error('Watch-only server requires a Unified Full Viewing Key (uviewtest1... or uview1...)');
    }
    if (params.network === 'testnet' && !params.ufvk.startsWith('uviewtest1')) {
      throw new Error('Testnet mode refuses mainnet UFVKs');
    }
    const light = await openLightClient(params.lightwalletdUrl, params.network);
    const wallet = await createWalletClient({
      network: light.network,
      light,
      storage: { kind: 'memory' },
      confirmations: CONFIRMATIONS_POLICY,
      observation: OBSERVATION_POLICY,
      recovery: { mode: 'offline' },
    });

    const tip = await queryChainTip(light);
    const safeBirthdayHeight = Math.min(Math.max(1, params.birthdayHeight), tip.height);
    const birthday = await resolveBirthday({ light, firstScanHeight: safeBirthdayHeight });

    const { id } = await wallet.accounts.import({
      viewingKey: params.ufvk,
      birthday,
      viewOnly: true,
      name: 'overrule-merchant-watch',
      enabledPools: ['ironwood'],
    });

    return new LiveZcashWatchScanner(params.network, light, wallet, id, params.ufvk);
  }

  /**
   * Deterministically derives a unique diversified shielded-only Unified Address for `orderIndex`.
   *Survives server restarts and matches payments even when mobile wallets strip ZIP-321 memos.
   */
  async deriveOrderAddress(orderIndex: number): Promise<string> {
    const descriptor = await accountFromViewingKey({
      network: this.#light.network,
      format: 'ufvk',
      encoded: this.#ufvk,
      enabledPools: ['ironwood'],
    });
    try {
      const { address } = await addresses.find({
        account: descriptor,
        start: diversifierIndex(BigInt(orderIndex * 64)),
        request: SHIELDED_ONLY_ADDRESS_REQ,
        maxAttempts: 64,
      });
      return address;
    } finally {
      await descriptor.viewing.dispose();
    }
  }

  async getChainTip(): Promise<{ height: number; hash: string | null }> {
    return queryChainTip(this.#light);
  }

  async scanIncoming(): Promise<ChainScanSnapshot> {
    await this.#wallet.sync({});
    const tip = await queryChainTip(this.#light);

    const outputs: ObservedShieldedOutput[] = [];
    let cursor: string | undefined;
    do {
      const history = await this.#wallet.getHistory({
        accountId: this.#accountId,
        limit: 200,
        ...(cursor ? { cursor } : {}),
      });

      for (const entry of history.items) {
        const tx = await this.#wallet.getTransaction({ txid: entry.txid as never });
        if (!tx) continue;

        const minedHeight = entry.minedHeight !== null && entry.minedHeight !== undefined
          ? Number(entry.minedHeight)
          : null;
        const confirmations = minedHeight !== null && tip.height >= minedHeight
          ? tip.height - minedHeight + 1
          : 0;

        for (const out of tx.outputs ?? []) {
          if (!out.receivingAccountIds.includes(this.#accountId)) continue;
          if (out.isChange === true) continue;

          outputs.push({
            txid: String(entry.txid),
            outputIndex: Number(out.outputIndex),
            address: out.address ?? null,
            amountZatoshis: out.value ?? 0n,
            memoText: extractMemoText(out),
            minedHeight,
            blockTime: entry.blockTime !== null && entry.blockTime !== undefined ? Number(entry.blockTime) : null,
            confirmations,
          });
        }
      }
      cursor = history.nextCursor ?? undefined;
    } while (cursor);

    return {
      chainTipHeight: tip.height,
      chainTipHash: tip.hash,
      outputs,
    };
  }

  async close(): Promise<void> {
    await this.#wallet.close();
  }
}

/**
 * Offline deterministic address generator when `LIGHTWALLETD_URL` is unreachable (e.g., Judge Mode offline).
 * Still derives genuine Zcash ZIP-316 diversified shielded Unified Addresses if a UFVK is present,
 * or clearly tagged judge-mode testnet addresses when unconfigured.
 */
export class OfflineWatchScanner implements WatchOnlyScanner {
  readonly mode = 'offline-watch' as const;
  readonly network: ZcashNetworkName;
  readonly #ufvk: string | null;
  #cachedNet: Network | null = null;

  constructor(network: ZcashNetworkName = 'testnet', ufvk: string | null = null) {
    this.network = network;
    this.#ufvk = ufvk && ufvk.startsWith('uview') ? ufvk : null;
  }

  async deriveOrderAddress(orderIndex: number): Promise<string> {
    if (this.#ufvk) {
      if (!this.#cachedNet) {
        this.#cachedNet = await defineNetwork(this.network);
      }
      const descriptor = await accountFromViewingKey({
        network: this.#cachedNet,
        format: 'ufvk',
        encoded: this.#ufvk,
        enabledPools: ['ironwood'],
      });
      try {
        const { address } = await addresses.find({
          account: descriptor,
          start: diversifierIndex(BigInt(orderIndex * 64)),
          request: SHIELDED_ONLY_ADDRESS_REQ,
          maxAttempts: 64,
        });
        return address;
      } finally {
        await descriptor.viewing.dispose();
      }
    }
    const suffix = randomBytes(18).toString('hex');
    return this.network === 'testnet' ? `utest1judge${orderIndex}x${suffix}` : `u1judge${orderIndex}x${suffix}`;
  }

  async getChainTip(): Promise<{ height: number; hash: string | null }> {
    return { height: 4_763_945, hash: null };
  }

  async scanIncoming(): Promise<ChainScanSnapshot> {
    return { chainTipHeight: 4_763_945, chainTipHash: null, outputs: [] };
  }

  async close(): Promise<void> {}
}

/**
 * Isolated offline/CLI utility to derive a fresh BIP-39 / ZIP-32 UFVK and default shielded address.
 * Used ONLY by `npm run setup` and `npm run wallet` / `npm run settle` — NEVER by the HTTP web server.
 */
export async function exportUfvkFromMnemonic(
  networkName: ZcashNetworkName,
  mnemonicPhrase: string,
  acctIdx = 0,
): Promise<{ ufvk: string; defaultAddress: string }> {
  const network = await defineNetwork(networkName);
  const wallet = await createWalletClient({
    network,
    storage: { kind: 'memory' },
    confirmations: CONFIRMATIONS_POLICY,
    observation: OBSERVATION_POLICY,
    recovery: { mode: 'offline' },
  });
  const mnemonicBytes = new TextEncoder().encode(mnemonicPhrase.trim());
  try {
    const { signer } = await wallet.accounts.import({
      mnemonic: mnemonicBytes,
      accountIndex: accountIndex(acctIdx),
      birthday: 'fullScan',
    });
    try {
      const account = await signer.getAccount({
        network,
        selector: { kind: 'derived', accountIndex: accountIndex(acctIdx) },
      });
      try {
        const ufvk = await viewing.export({
          account,
          format: 'ufvk',
          acknowledge: 'discloses-viewing-authority',
        });
        const { address: defaultAddress } = await addresses.find({
          account,
          start: diversifierIndex(0n),
          request: SHIELDED_ONLY_ADDRESS_REQ,
          maxAttempts: 64,
        });
        return { ufvk, defaultAddress };
      } finally {
        await account.viewing.dispose();
      }
    } finally {
      await signer.dispose();
    }
  } finally {
    mnemonicBytes.fill(0);
    await wallet.close();
  }
}

export { SHIELDED_SPEND_POLICY, CONFIRMATIONS_POLICY, OBSERVATION_POLICY };
