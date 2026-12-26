import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { Hono } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import {
  createPass23LoginRequest,
  exchangePass23LoginCode,
  fetchPass23LoginUserInfo,
  stripTrailingChar,
  type KycStrength,
  type Pass23LoginClaims,
  type Pass23LoginUserInfo,
} from '@23pass/node';

export interface OidcLoginConfig {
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
  exp: number;
}

interface LoginSession {
  claims: Pass23LoginClaims;
  userinfo: Pass23LoginUserInfo;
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

function deriveKey(secret: string, purpose: string): Buffer {
  return createHash('sha256').update(`${purpose}:${secret}`).digest();
}

function sealJson(secret: string, purpose: string, payload: unknown): string {
  const key = deriveKey(secret, purpose);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(purpose, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${encrypted.toString('base64url')}.${tag.toString('base64url')}`;
}

function unsealJson<T>(secret: string, purpose: string, raw: string | undefined): T | null {
  if (!raw) return null;
  const parts = raw.split('.');
  if (parts.length !== 3) return null;
  try {
    const key = deriveKey(secret, purpose);
    const iv = Buffer.from(parts[0]!, 'base64url');
    const ciphertext = Buffer.from(parts[1]!, 'base64url');
    const tag = Buffer.from(parts[2]!, 'base64url');
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from(purpose, 'utf8'));
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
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

export function createOidcLoginApp(config: OidcLoginConfig) {
  const app = new Hono();
  const isHttps = config.publicOrigin.startsWith('https://');
  const publicBase = stripTrailingChar(config.publicOrigin.trim(), '/');
  const expectedOrigin = new URL(publicBase).origin;
  const redirectUri = `${publicBase}/auth/callback`;
  const txCookieName = isHttps ? '__Host-p23_tx' : 'p23_tx';
  const sessionCookieName = isHttps ? '__Host-p23_session' : 'p23_session';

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

  app.get('/health', (c) =>
    c.json({ ok: true, configured: Boolean(config.clientId), redirectUri }),
  );

  app.get('/', (c) => {
    const session = unsealJson<LoginSession>(
      config.cookieSecret,
      'session',
      getCookie(c, sessionCookieName),
    );
    const activeSession = session && session.exp > Date.now() ? session : null;
    const errorMsg = c.req.query('error');

    return c.html(`<!doctype html>
<html lang="en-AU">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Continue with 23Pass™ — OIDC + PKCE Starter</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 760px; margin: 40px auto; padding: 0 20px; color: #0f172a; line-height: 1.5; }
    .card { border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; margin-bottom: 16px; }
    .err { background: #fef2f2; border-color: #fecaca; color: #991b1b; }
    pre { background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 10px; overflow-x: auto; font-size: 12.5px; }
    button { padding: 9px 16px; border-radius: 8px; border: 0; background: #ea580c; color: #fff; font-weight: 600; cursor: pointer; margin-right: 8px; }
    button.secondary { background: #0f172a; }
    select { padding: 8px 10px; border: 1px solid #cbd5e1; border-radius: 8px; margin-right: 8px; }
  </style>
</head>
<body>
  <h1>Continue with 23Pass™ (OIDC + PKCE <code>S256</code>)</h1>
  ${errorMsg ? `<div class="card err"><strong>Sign-in error:</strong> ${escapeHtml(errorMsg)}</div>` : ''}
  ${
    activeSession
      ? `<div class="card">
          <h2>Signed In</h2>
          <p>Pairwise <code>sub</code>: <code>${escapeHtml(activeSession.claims.sub)}</code> · Strength: <strong>${escapeHtml(activeSession.claims.kyc_strength.toUpperCase())}</strong> · Country: <strong>${escapeHtml(activeSession.claims.country)}</strong>${activeSession.claims.email ? ` · Email: <code>${escapeHtml(activeSession.claims.email)}</code> (${activeSession.claims.email_verified ? 'verified' : 'unverified'})` : ''}</p>
          <form method="POST" action="/auth/start" style="display:inline-block;margin-bottom:10px;">
            <select name="strength">
              <option value="lite">Step up / re-auth: Lite</option>
              <option value="standard">Step up: Standard (+ID)</option>
              <option value="strong">Step up: Strong (3FA)</option>
            </select>
            <button type="submit">Step Up Session</button>
          </form>
          <form method="POST" action="/auth/logout" style="display:inline-block;">
            <button type="submit" class="secondary">Sign Out</button>
          </form>
          <h3>Verified ID Token Claims</h3>
          <pre>${escapeHtml(JSON.stringify(activeSession.claims, null, 2))}</pre>
          <h3>/oidc/userinfo Response</h3>
          <pre>${escapeHtml(JSON.stringify(activeSession.userinfo, null, 2))}</pre>
        </div>`
      : `<div class="card">
          <h2>Passwordless Australian Sign-In</h2>
          <p>Register <code>${escapeHtml(redirectUri)}</code> in your 23Pass OIDC client.</p>
          <form method="POST" action="/auth/start">
            <select name="strength">
              <option value="lite" selected>Lite (AU SMS / Bank · 1-Tap Passkey)</option>
              <option value="standard">Standard (+AU Photo ID &amp; Selfie)</option>
              <option value="strong">Strong (3FA · SMS + ID + APRA Bank)</option>
            </select>
            <label style="margin-right:10px;font-size:14px;">
              <input type="checkbox" name="include_email" value="1" /> Request verified email
            </label>
            <button type="submit"${config.clientId ? '' : ' disabled'}>Continue with 23Pass™</button>
          </form>
        </div>`
  }
</body>
</html>`);
  });

  // POST-only /auth/start prevents login-CSRF via simple cross-site navigation
  app.post('/auth/start', async (c) => {
    if (isCrossSitePost(c.req.header('Origin'), c.req.header('Sec-Fetch-Site'))) {
      return c.json({ error: 'cross_site_request_forbidden' }, 403);
    }
    if (!config.clientId) {
      return c.redirect('/?error=PASS23_CLIENT_ID+is+not+configured', 303);
    }

    const form = (await c.req.parseBody().catch(() => ({}))) as Record<string, string | File>;
    const minStrength = parseStrength(form.strength);
    const includeEmail = form.include_email === '1' || form.include_email === 'true';
    const prompt = form.prompt === 'login' ? 'login' : undefined;

    const req = await createPass23LoginRequest({
      clientId: config.clientId,
      redirectUri,
      scope: includeEmail
        ? 'openid profile email pass23:assurance'
        : 'openid profile pass23:assurance',
      minStrength,
      prompt,
      authOrigin: config.authOrigin,
    });

    const tx: PendingTx = {
      state: req.state,
      nonce: req.nonce,
      codeVerifier: req.codeVerifier,
      minStrength,
      exp: Date.now() + 10 * 60_000,
    };

    setCookie(c, txCookieName, sealJson(config.cookieSecret, 'tx', tx), {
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
    const tx = unsealJson<PendingTx>(config.cookieSecret, 'tx', getCookie(c, txCookieName));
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
        authOrigin: config.authOrigin,
        fetchImpl: config.fetchImpl,
      });

      const userinfo = await fetchPass23LoginUserInfo({
        accessToken: tokens.accessToken,
        authOrigin: config.authOrigin,
        fetchImpl: config.fetchImpl,
      });

      if (userinfo.sub !== tokens.claims.sub) {
        return c.redirect('/?error=userinfo_subject_mismatch', 303);
      }

      const session: LoginSession = {
        claims: tokens.claims,
        userinfo,
        signedInAtIso: new Date().toISOString(),
        exp: Date.now() + 60 * 60_000,
      };

      setCookie(c, sessionCookieName, sealJson(config.cookieSecret, 'session', session), {
        httpOnly: true,
        secure: isHttps,
        sameSite: 'Lax',
        path: '/',
        maxAge: 3600,
      });

      return c.redirect('/', 303);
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

  return app;
}
