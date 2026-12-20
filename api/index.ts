import { createAppFromEnv } from '../src/server/bootstrap.ts';

// Only /tmp is writable on Vercel, and it lives as long as the function instance:
// this deployment is a Judge Mode demo, not durable order storage.
const { server } = await createAppFromEnv('/tmp/overrule');

export default server;
