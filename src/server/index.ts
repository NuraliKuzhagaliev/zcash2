import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createAppFromEnv } from './bootstrap.ts';

function loadDotEnvFile(): void {
  const envFile = join(process.cwd(), '.env');
  if (!existsSync(envFile)) return;
  for (const line of readFileSync(envFile, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim();
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

async function main(): Promise<void> {
  loadDotEnvFile();

  const port = Number(process.env.PORT || 3400);
  const host = process.env.HOST || '127.0.0.1';
  const dataDir = process.env.DATA_DIR || '.data';

  const { server, scanner, store, overpayLive, judgeMode } = await createAppFromEnv(dataDir);

  server.listen(port, host, () => {
    console.log(
      `[overrule] Server listening at http://${host}:${port} ` +
        `(Zcash: ${scanner.mode}, Overpay: ${overpayLive ? 'LIVE' : 'SIMULATED'}, JudgeMode: ${judgeMode})`,
    );
  });

  const shutdown = async () => {
    server.close();
    await scanner.close();
    store.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

main().catch((err) => {
  console.error('[overrule] Startup failed:', err);
  process.exit(1);
});
