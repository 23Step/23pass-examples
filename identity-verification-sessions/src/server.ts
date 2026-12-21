import { serve } from '@hono/node-server';
import { createIdentitySessionsApp } from './app.js';

const port = Number.parseInt(process.env.PORT ?? '3004', 10) || 3004;
const publicOrigin = (process.env.PUBLIC_ORIGIN ?? `http://localhost:${port}`).trim();

const app = createIdentitySessionsApp({
  secretKey: (process.env.PASS23_SECRET_KEY ?? '').trim(),
  webhookSecret: (process.env.PASS23_IDENTITY_WEBHOOK_SECRET ?? '').trim(),
  apiOrigin: (process.env.PASS23_API_ORIGIN ?? 'https://app.23pass.com.au').trim(),
  authOrigin: (process.env.PASS23_AUTH_ORIGIN ?? 'https://auth.23pass.com').trim(),
  publicOrigin,
});

serve({ fetch: app.fetch, port }, () => {
  console.log(`23Pass Identity Verification Sessions starter listening on ${publicOrigin}`);
});
