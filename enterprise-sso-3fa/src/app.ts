import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { Hono } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import {
  createPass23LoginRequest,
  exchangePass23LoginCode,
  satisfiesIdentityStrength,
  stripTrailingChar,
  type KycStrength,
  type Pass23LoginClaims,
} from '@23pass/node';

export interface EnterpriseSsoConfig {
  clientId: string;
  clientSecret?: string;
  authOrigin: string;
  publicOrigin: string;
  cookieSecret: string;
  fetchImpl?: typeof fetch;
}

interface PendingTx {
  state: string;
  nonce: string;
  codeVerifier: string;
  minStrength: KycStrength;
  requireHardwareKey: boolean;
  returnTo: string;
  exp: number;
}

interface WorkforceSession {
  claims: Pass23LoginClaims;
  hardwareKeyVerified: boolean;
  signedInAtIso: string;
  exp: number;
}

function escapeHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeReturnTo(raw: unknown): string {
  if (typeof raw !== 'string') return '/workspace';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('\\')) {
    return '/workspace';
  }
  return trimmed;
}

function deriveKey(secret: string, purpose: string): Buffer {
  return createHash('sha256').update(`${purpose}:${secret}`).digest();
}

function sealJson(secret: string, purpose: string, payload: unknown): string {
  const key = deriveKey(secret, purpose);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(purpose, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
  return `${iv.toString('base64url')}.${encrypted.toString('base64url')}.${cipher.getAuthTag().toString('base64url')}`;
}

function unsealJson<T>(secret: string, purpose: string, raw: string | undefined): T | null {
  if (!raw) return null;
  const parts = raw.split('.');
  if (parts.length !== 3) return null;
  try {
    const key = deriveKey(secret, purpose);
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(parts[0]!, 'base64url'));
    decipher.setAAD(Buffer.from(purpose, 'utf8'));
    decipher.setAuthTag(Buffer.from(parts[2]!, 'base64url'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(parts[1]!, 'base64url')),
      decipher.final(),
    ]).toString('utf8');
    return JSON.parse(plaintext) as T;
  } catch {
    return null;
  }
}

function parseStrength(raw: unknown): KycStrength {
  return raw === 'standard' || raw === 'strong' ? raw : 'lite';
}

function constantTimeEqual(a: string, b: string): boolean {
  const aBuf = Buffer.from(a, 'utf8');
  const bBuf = Buffer.from(b, 'utf8');
  if (aBuf.length !== bBuf.length) return false;
  return timingSafeEqual(aBuf, bBuf);
}

export function createEnterpriseSsoApp(config: EnterpriseSsoConfig) {
  const app = new Hono();
  const isHttps = config.publicOrigin.startsWith('https://');
  const publicBase = stripTrailingChar(config.publicOrigin.trim(), '/');
  const expectedOrigin = new URL(publicBase).origin;
  const redirectUri = `${publicBase}/auth/callback`;
  const txCookieName = isHttps ? '__Host-p23_sso_tx' : 'p23_sso_tx';
  const sessionCookieName = isHttps ? '__Host-p23_sso_session' : 'p23_sso_session';

  function isCrossSitePost(originHeader: string | undefined, fetchSite: string | undefined): boolean {
    if (originHeader && originHeader.trim() !== expectedOrigin) return true;
    if (fetchSite && fetchSite.trim().toLowerCase() === 'cross-site') return true;
    return false;
  }

  app.use('*', async (c, next) => {
    await next();
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'strict-origin-when-cross-origin');
    c.header('Content-Security-Policy', "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'");
    c.header('Cache-Control', 'no-store');
  });

  function readSession(cookieValue: string | undefined): WorkforceSession | null {
    const parsed = unsealJson<WorkforceSession>(config.cookieSecret, 'sso-session', cookieValue);
    return parsed && parsed.exp > Date.now() ? parsed : null;
  }

  app.get('/health', (c) =>
    c.json({ ok: true, configured: Boolean(config.clientId), redirectUri }),
  );

  app.get('/', (c) => {
    const session = readSession(getCookie(c, sessionCookieName));
    const errorMsg = c.req.query('error');
    return c.html(`<!doctype html>
<html lang="en-AU">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>23Pass™ Enterprise SSO &amp; OIDC 3FA Starter</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 780px; margin: 40px auto; padding: 0 20px; color: #0f172a; line-height: 1.5; }
    nav { display: flex; flex-wrap: wrap; gap: 8px; margin: 16px 0 24px; }
    nav a { padding: 6px 12px; border-radius: 8px; background: #f1f5f9; color: #0f172a; text-decoration: none; font-weight: 600; font-size: 14px; }
    .card { border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; margin-bottom: 16px; }
    .err { background: #fef2f2; border-color: #fecaca; color: #991b1b; }
    button { padding: 9px 15px; border-radius: 8px; border: 0; background: #ea580c; color: #fff; font-weight: 600; cursor: pointer; margin-right: 8px; }
    button.secondary { background: #0f172a; }
    code { background: #f1f5f9; padding: 2px 6px; border-radius: 5px; font-size: 13px; }
  </style>
</head>
<body>
  <h1>23Pass™ Enterprise SSO &amp; OIDC 3FA Starter</h1>
  ${errorMsg ? `<div class="card err"><strong>Auth notice:</strong> ${escapeHtml(errorMsg)}</div>` : ''}
  <p>Active session: <code>${
    session
      ? `${escapeHtml(session.claims.kyc_strength.toUpperCase())}${session.hardwareKeyVerified ? ' + FIDO2 AAL3' : ''} (${escapeHtml(session.claims.sub)})`
      : 'Signed out'
  }</code></p>

  <nav>
    <a href="/workspace">Workspace (Lite)</a>
    <a href="/workspace/exports">Data Exports (Standard)</a>
    <a href="/workspace/treasury">Treasury Approvals (Strong 3FA)</a>
    <a href="/workspace/break-glass">Break-Glass Admin (Strong + 4FA Key)</a>
  </nav>

  <div class="card">
    <form method="POST" action="/auth/start" style="display:inline-block;">
      <input type="hidden" name="strength" value="lite" />
      <input type="hidden" name="return_to" value="/workspace" />
      <button type="submit"${config.clientId ? '' : ' disabled'}>Sign In (Lite)</button>
    </form>
    <form method="POST" action="/auth/start" style="display:inline-block;">
      <input type="hidden" name="strength" value="strong" />
      <input type="hidden" name="hwk" value="1" />
      <input type="hidden" name="return_to" value="/workspace/break-glass" />
      <button type="submit" class="secondary"${config.clientId ? '' : ' disabled'}>Sign In (Strong 3FA + 4FA Key)</button>
    </form>
    ${
      session
        ? `<form method="POST" action="/auth/logout" style="display:inline-block;">
            <button type="submit" class="secondary">Sign Out</button>
          </form>`
        : ''
    }
  </div>
</body>
</html>`);
  });

  app.post('/auth/start', async (c) => {
    if (isCrossSitePost(c.req.header('Origin'), c.req.header('Sec-Fetch-Site'))) {
      return c.json({ error: 'cross_site_request_forbidden' }, 403);
    }
    if (!config.clientId) {
      return c.redirect('/?error=PASS23_CLIENT_ID+is+not+configured', 303);
    }
    const form = (await c.req.parseBody().catch(() => ({}))) as Record<string, string | File>;
    const minStrength = parseStrength(form.strength);
    const requireHardwareKey = form.hwk === '1' || form.hwk === 'true';
    const returnTo = sanitizeReturnTo(form.return_to);

    const req = await createPass23LoginRequest({
      clientId: config.clientId,
      redirectUri,
      minStrength,
      requireHardwareKey,
      authOrigin: config.authOrigin,
    });

    const tx: PendingTx = {
      state: req.state,
      nonce: req.nonce,
      codeVerifier: req.codeVerifier,
      minStrength,
      requireHardwareKey,
      returnTo,
      exp: Date.now() + 10 * 60_000,
    };

    setCookie(c, txCookieName, sealJson(config.cookieSecret, 'sso-tx', tx), {
      httpOnly: true,
      secure: isHttps,
      sameSite: 'Lax',
      path: '/',
      maxAge: 600,
    });

    return c.redirect(req.authorizeUrl, 303);
  });

  app.get('/auth/callback', async (c) => {
    const providerError = c.req.query('error');
    if (providerError) {
      deleteCookie(c, txCookieName, { path: '/' });
      return c.redirect(`/?error=${encodeURIComponent(providerError)}`, 303);
    }

    const code = (c.req.query('code') ?? '').trim();
    const state = (c.req.query('state') ?? '').trim();
    const tx = unsealJson<PendingTx>(config.cookieSecret, 'sso-tx', getCookie(c, txCookieName));
    deleteCookie(c, txCookieName, { path: '/' });

    if (!tx || tx.exp < Date.now() || !state || !constantTimeEqual(state, tx.state) || !code) {
      return c.redirect('/?error=invalid_or_expired_oidc_state', 303);
    }

    try {
      const tokens = await exchangePass23LoginCode({
        clientId: config.clientId,
        clientSecret: config.clientSecret,
        code,
        redirectUri,
        codeVerifier: tx.codeVerifier,
        expectedNonce: tx.nonce,
        minStrength: tx.minStrength,
        requireHardwareKey: tx.requireHardwareKey,
        authOrigin: config.authOrigin,
        fetchImpl: config.fetchImpl,
      });

      const hardwareKeyVerified = tokens.claims.hardware_key_verified === true;
      const session: WorkforceSession = {
        claims: tokens.claims,
        hardwareKeyVerified,
        signedInAtIso: new Date().toISOString(),
        exp: Date.now() + 60 * 60_000,
      };

      setCookie(c, sessionCookieName, sealJson(config.cookieSecret, 'sso-session', session), {
        httpOnly: true,
        secure: isHttps,
        sameSite: 'Lax',
        path: '/',
        maxAge: 3600,
      });

      return c.redirect(tx.returnTo, 303);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'OIDC token exchange failed';
      return c.redirect(`/?error=${encodeURIComponent(message)}`, 303);
    }
  });

  app.post('/auth/logout', (c) => {
    if (isCrossSitePost(c.req.header('Origin'), c.req.header('Sec-Fetch-Site'))) {
      return c.json({ error: 'cross_site_request_forbidden' }, 403);
    }
    deleteCookie(c, txCookieName, { path: '/' });
    deleteCookie(c, sessionCookieName, { path: '/' });
    return c.redirect('/', 303);
  });

  function requireAssurance(requiredStrength: KycStrength, requireHardwareKey = false) {
    return (c: {
      req: { path: string };
      json: (v: unknown, status?: 200 | 401 | 403) => Response;
    }) => {
      const session = readSession(getCookie(c as never, sessionCookieName));
      if (!session) {
        return c.json(
          {
            error: 'authentication_required',
            requiredStrength,
            requireHardwareKey,
            stepUpPostPath: '/auth/start',
          },
          401,
        );
      }
      const currentStrength =
        session.claims.kyc_strength === 'none' ? null : session.claims.kyc_strength;
      if (!satisfiesIdentityStrength(currentStrength, requiredStrength)) {
        return c.json(
          {
            error: 'step_up_required',
            currentStrength: session.claims.kyc_strength,
            requiredStrength,
            requireHardwareKey,
          },
          403,
        );
      }
      if (requireHardwareKey && !session.hardwareKeyVerified) {
        return c.json(
          {
            error: 'hardware_key_required',
            currentStrength: session.claims.kyc_strength,
            requiredStrength,
            requireHardwareKey: true,
          },
          403,
        );
      }
      return c.json({
        ok: true,
        resource: c.req.path,
        sub: session.claims.sub,
        strength: session.claims.kyc_strength,
        hardwareKeyVerified: session.hardwareKeyVerified,
        country: session.claims.country,
      });
    };
  }

  app.get('/workspace', requireAssurance('lite', false));
  app.get('/workspace/exports', requireAssurance('standard', false));
  app.get('/workspace/treasury', requireAssurance('strong', false));
  app.get('/workspace/break-glass', requireAssurance('strong', true));

  return app;
}
