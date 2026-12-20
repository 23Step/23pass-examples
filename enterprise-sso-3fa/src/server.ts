import { randomBytes } from 'node:crypto';
import { serve } from '@hono/node-server';
import { createEnterpriseSsoApp } from './app.js';

const port = Number.parseInt(process.env.PORT ?? '3003', 10) || 3003;
const publicOrigin = (process.env.PUBLIC_ORIGIN ?? `http://localhost:${port}`).trim();
const envCookieSecret = (process.env.COOKIE_SECRET ?? '').trim();

if (process.env.NODE_ENV === 'production' && envCookieSecret.length < 32) {
  throw new Error('COOKIE_SECRET (>= 32 characters) is required in production.');
}

const app = createEnterpriseSsoApp({
  clientId: (process.env.PASS23_CLIENT_ID ?? '').trim(),
  clientSecret: (process.env.PASS23_CLIENT_SECRET ?? '').trim() || undefined,
  authOrigin: (process.env.PASS23_AUTH_ORIGIN ?? 'https://auth.23pass.com').trim(),
  publicOrigin,
  cookieSecret: envCookieSecret || randomBytes(32).toString('hex'),
});

serve({ fetch: app.fetch, port }, () => {
  console.log(`23Pass Enterprise SSO 3FA starter listening on ${publicOrigin}`);
});
