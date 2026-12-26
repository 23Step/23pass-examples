import { Hono } from 'hono';
import {
  createHonoMiddleware,
  verifyPass23Token,
  type Pass23FallbackPolicy,
  type Pass23RequestContext,
  type VerifyPass23TokenInput,
} from '@23pass/node';

export interface AppConfig {
  siteKey: string;
  secretKey: string;
  authOrigin: string;
  hostname: string;
  cookieSecret?: string;
  allowInsecureLocalCookie: boolean;
  trustedGeoProvider: 'auto' | 'edge' | 'cloudflare' | 'vercel' | 'cloudfront' | 'gcp' | 'none';
  localOnly?: boolean;
  fetchImpl?: typeof fetch;
}

type AppVariables = {
  pass23: Pass23RequestContext | undefined;
};

type AppEnv = {
  Bindings: Record<string, unknown>;
  Variables: AppVariables;
};

function escapeHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function buildFallbackPolicy(hostname: string): Pass23FallbackPolicy {
  return {
    hostname,
    mode: 'enforce',
    route_strategy: 'protect_listed',
    gate_policy: 'foreign_only',
    min_identity_strength: 'lite',
    session_ttl_days: 30,
    block_au_vpns: true,
    allow_verified_bots: true,
    fail_open: false,
    bypass_paths: ['/health'],
    protected_routes: [
      { pattern: '/banking/*', gate_policy: 'foreign_only', min_identity_strength: 'lite' },
      { pattern: '/statements/*', gate_policy: 'all_traffic', min_identity_strength: 'lite' },
      { pattern: '/transfers/*', gate_policy: 'all_traffic', min_identity_strength: 'standard' },
      { pattern: '/vault/*', gate_policy: 'all_traffic', min_identity_strength: 'strong' },
    ],
  };
}

export function createApp(config: AppConfig) {
  const app = new Hono<AppEnv>();
  const isConfigured = Boolean(config.siteKey && config.secretKey);

  // Baseline security headers
  app.use('*', async (c, next) => {
    await next();
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'strict-origin-when-cross-origin');
    c.header('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  });

  // Mount 23Pass Route Guard middleware (automatically handles /__23pass/callback too)
  if (isConfigured) {
    app.use(
      '*',
      createHonoMiddleware({
        siteKey: config.siteKey,
        secretKey: config.secretKey,
        authOrigin: config.authOrigin,
        cookieSecret: config.cookieSecret,
        allowInsecureLocalCookie: config.allowInsecureLocalCookie,
        trustedGeoProvider: config.trustedGeoProvider,
        fallbackPolicy: buildFallbackPolicy(config.hostname),
        localOnly: config.localOnly,
        fetchImpl: config.fetchImpl,
      }),
    );
  }

  app.get('/health', (c) =>
    c.json({
      ok: true,
      configured: isConfigured,
    }),
  );

  app.get('/', (c) => {
    const pass23 = c.get('pass23');
    const authOrigin = escapeHtml(config.authOrigin);
    const siteKey = escapeHtml(config.siteKey);

    return c.html(`<!doctype html>
<html lang="en-AU">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>23Pass Site Guard (Route Guard &amp; Action Guard) Starter</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 780px; margin: 40px auto; padding: 0 20px; color: #0f172a; line-height: 1.5; }
    nav { display: flex; flex-wrap: wrap; gap: 8px; margin: 16px 0 24px; }
    nav a { padding: 6px 12px; border-radius: 8px; background: #f1f5f9; color: #0f172a; text-decoration: none; font-weight: 600; font-size: 14px; }
    nav a:hover { background: #e2e8f0; }
    .card { border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; margin-bottom: 18px; }
    code { background: #f1f5f9; padding: 2px 6px; border-radius: 5px; font-size: 13px; }
    label { display: block; font-size: 13px; font-weight: 600; margin-bottom: 4px; }
    input { padding: 8px 10px; border: 1px solid #cbd5e1; border-radius: 8px; width: 100%; max-width: 320px; margin-bottom: 12px; }
    button { padding: 9px 16px; border-radius: 8px; border: 0; background: #ea580c; color: #fff; font-weight: 600; cursor: pointer; }
  </style>
</head>
<body>
  <h1>23Pass™ Site Guard — Route Guard + Action Guard Starter</h1>
  <p>Status: <code>${escapeHtml(pass23?.decision ?? (isConfigured ? 'passthrough' : 'awaiting PASS23_SITE_KEY / PASS23_SECRET_KEY'))}</code></p>

  <nav>
    <a href="/">Overview (Public)</a>
    <a href="/banking/accounts">Accounts (AU Fast-Path)</a>
    <a href="/statements/tax">Statements (Lite)</a>
    <a href="/transfers/wire">Wire Transfer (Standard)</a>
    <a href="/vault/treasury">Treasury Vault (Strong 3FA)</a>
  </nav>

  <div class="card">
    <h2>Action Guard Form (<code>/sdk.js</code> + <code>verifyPass23Token</code>)</h2>
    <form id="transfer-form">
      <label for="amount">Amount (AUD)</label>
      <input id="amount" name="amount" type="number" min="1" value="250" required />
      <label for="recipient">Recipient</label>
      <input id="recipient" name="recipient" type="text" value="Acme Pty Ltd" required />
      ${
        isConfigured
          ? `<div class="pass23-widget" data-site-key="${siteKey}" data-strength="standard" style="margin: 12px 0;"></div>`
          : `<p><em>Set <code>PASS23_SITE_KEY</code> and <code>PASS23_SECRET_KEY</code> in <code>.env</code> to render the live widget.</em></p>`
      }
      <button type="submit">Submit Verified Transfer</button>
    </form>
    <pre id="result" style="margin-top: 12px;"></pre>
  </div>

  ${isConfigured ? `<script src="${authOrigin}/sdk.js" async defer></script>` : ''}
  <script>
    document.getElementById('transfer-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const form = new FormData(e.currentTarget);
      const res = await fetch('/api/transfer', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          amount: Number(form.get('amount')),
          recipient: String(form.get('recipient') || ''),
          '23pass_token': String(form.get('23pass_token') || ''),
        }),
      });
      document.getElementById('result').textContent = JSON.stringify(await res.json(), null, 2);
    });
  </script>
</body>
</html>`);
  });

  const renderProtectedJson = (tier: string) => (c: { get: (k: 'pass23') => Pass23RequestContext | undefined; json: (v: unknown, status?: 200 | 503) => Response }) => {
    if (!isConfigured) {
      return c.json({ error: 'Configure PASS23_SITE_KEY and PASS23_SECRET_KEY in .env' }, 503);
    }
    const pass23 = c.get('pass23');
    return c.json({
      ok: true,
      tier,
      decision: pass23?.decision ?? 'unknown',
      verified: pass23?.verified ?? false,
      country: pass23?.country ?? 'XX',
      strength: pass23?.strength ?? null,
      lane: pass23?.lane ?? null,
      userId: pass23?.userId ?? null,
    });
  };

  app.get('/banking/accounts', renderProtectedJson('au-fastpath'));
  app.get('/statements/tax', renderProtectedJson('lite'));
  app.get('/transfers/wire', renderProtectedJson('standard'));
  app.get('/vault/treasury', renderProtectedJson('strong'));

  app.post('/api/transfer', async (c) => {
    if (!isConfigured) {
      return c.json({ ok: false, error: '23Pass keys are not configured.' }, 503);
    }

    const body = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    const token = typeof body?.['23pass_token'] === 'string' ? body['23pass_token'].trim() : '';
    const amount = typeof body?.amount === 'number' ? body.amount : Number.NaN;
    const recipient = typeof body?.recipient === 'string' ? body.recipient.trim() : '';

    if (!token) {
      return c.json({ ok: false, error: 'Missing 23pass_token from Action Guard.' }, 400);
    }
    if (!Number.isFinite(amount) || amount <= 0 || !recipient) {
      return c.json({ ok: false, error: 'Provide a valid positive amount and recipient.' }, 400);
    }

    const verifyInput: VerifyPass23TokenInput = {
      token,
      secretKey: config.secretKey,
      authOrigin: config.authOrigin,
      expectedHostname: config.hostname,
      requiredStrength: 'standard',
      fetchImpl: config.fetchImpl,
    };
    const verification = await verifyPass23Token(verifyInput);
    if (!verification.valid) {
      return c.json(
        {
          ok: false,
          error: verification.error ?? '23Pass verification failed.',
          code: verification.code ?? 'verification_failed',
        },
        403,
      );
    }

    return c.json({
      ok: true,
      transfer: { amount, recipient, currency: 'AUD' },
      verification: {
        userId: verification.user_id,
        strength: verification.kyc_strength,
        lane: verification.kyc_lane,
        country: verification.country,
      },
    });
  });

  return app;
}
