import { serve } from '@hono/node-server';
import { createApp } from './app.js';

const port = Number.parseInt(process.env.PORT ?? '3001', 10) || 3001;
const hostname = (process.env.HOSTNAME ?? 'localhost').trim();
const allowInsecureLocalCookie =
  process.env.ALLOW_INSECURE_LOCAL_COOKIE === 'true' ||
  (process.env.NODE_ENV !== 'production' && (hostname === 'localhost' || hostname === '127.0.0.1'));

const app = createApp({
  siteKey: (process.env.PASS23_SITE_KEY ?? '').trim(),
  secretKey: (process.env.PASS23_SECRET_KEY ?? '').trim(),
  authOrigin: (process.env.PASS23_AUTH_ORIGIN ?? 'https://auth.23pass.com').trim(),
  hostname,
  cookieSecret: (process.env.PASS23_COOKIE_SECRET ?? '').trim() || undefined,
  allowInsecureLocalCookie,
  trustedGeoProvider:
    (process.env.PASS23_TRUSTED_GEO_PROVIDER as
      | 'auto'
      | 'edge'
      | 'cloudflare'
      | 'vercel'
      | 'cloudfront'
      | 'gcp'
      | 'none'
      | undefined) ?? 'edge',
});

serve({ fetch: app.fetch, port }, () => {
  console.log(`23Pass Hono starter listening on http://localhost:${port}`);
});
