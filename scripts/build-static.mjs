// Vercel build step: ships the browser PII vault as a static file, so masking works even while the API host is asleep.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';

mkdirSync('public/vendor', { recursive: true });
writeFileSync('public/vendor/pii-vault.js', stripTypeScriptTypes(readFileSync('src/privacy/pii-vault.ts', 'utf8')));
