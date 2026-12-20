# Cloudflare Worker Edge Route Guard Proxy Starter

Protect any existing HTTP origin (Cloud Run, EC2, Fly.io, Railway, legacy app) directly at Cloudflare Edge with **zero 23Pass SDK code in your upstream application**.

Uses `createCloudflareWorkerHandler()` from `@23pass/node` to:
- Read native `request.cf.country`, `request.cf.asn`, and `request.cf.verifiedBotCategory` in `<0.1 ms`
- Sync route rules & `ML-DSA-87` JWKS in the background via `ctx.waitUntil()`
- Strip spoofed client `X-23Pass-*` headers and strip `__Host-23pass_session` cookies before proxying upstream
- Inject verified `X-23Pass-*` context headers and an optional `X-23Pass-Origin-Secret` header so your origin can reject direct internet requests

Live hosted counterpart: **[demo-cloudflare.23pass.com.au](https://demo-cloudflare.23pass.com.au)**

## Quick Start

```bash
cp wrangler.example.jsonc wrangler.jsonc
# Edit wrangler.jsonc with your PASS23_SITE_KEY, UPSTREAM_ORIGIN, and custom domain route
npm install

# Store secrets securely in Cloudflare (never committed to git)
npx wrangler secret put PASS23_SECRET_KEY
npx wrangler secret put ORIGIN_SHARED_SECRET   # optional

# Deploy
npm run deploy
```

## Origin Lock (Recommended)

In your upstream server, validate `X-23Pass-Origin-Secret` with a constant-time comparison so callers cannot bypass your Cloudflare Worker and forge `X-23Pass-*` headers:

```ts
import { createHash, timingSafeEqual } from 'node:crypto';

function isValidOriginSecret(provided: string | undefined, expected: string): boolean {
  if (!provided || !expected) return false;
  const a = createHash('sha256').update(provided).digest();
  const b = createHash('sha256').update(expected).digest();
  return timingSafeEqual(a, b);
}
```

## Run Tests

```bash
npm test
```
