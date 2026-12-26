import { describe, expect, it } from 'vitest';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { clearPass23LoginJwksCache } from '@23pass/node';
import { createOidcLoginApp } from './app.js';

function extractCookie(setCookies: string[], name: string): string {
  for (const header of setCookies) {
    const first = header.split(';', 1)[0] ?? '';
    if (first.startsWith(`${name}=`)) return first;
  }
  return '';
}

describe('oidc-login-pkce starter', () => {
  it('completes PKCE S256 login, verifies RS256 id_token, fetches userinfo, and rejects state tampering', async () => {
    clearPass23LoginJwksCache();
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const pubJwk = await exportJWK(publicKey);
    pubJwk.kid = 'test-rs256-kid';
    pubJwk.alg = 'RS256';
    pubJwk.use = 'sig';

    let capturedNonce = '';
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/.well-known/oidc-jwks.json')) {
        return Response.json({ keys: [pubJwk] });
      }
      if (url.endsWith('/oidc/token')) {
        const idToken = await new SignJWT({
          sub: 'p23_pairwise_user_001',
          nonce: capturedNonce,
          kyc_verified: true,
          kyc_strength: 'standard',
          kyc_lane: 'default_id_sms',
          country: 'AU',
          email: 'alex@example.com.au',
          email_verified: true,
          verified_factors: ['sms', 'id'],
          amr: ['sms', 'id'],
        })
          .setProtectedHeader({ alg: 'RS256', kid: 'test-rs256-kid' })
          .setIssuer('https://auth.23pass.com')
          .setAudience('p23oidc_test_client')
          .setIssuedAt()
          .setExpirationTime('10m')
          .sign(privateKey);

        return Response.json({
          access_token: 'test_access_token',
          token_type: 'Bearer',
          expires_in: 3600,
          id_token: idToken,
          scope: 'openid profile email pass23:assurance',
        });
      }
      if (url.endsWith('/oidc/userinfo')) {
        return Response.json({
          sub: 'p23_pairwise_user_001',
          kyc_verified: true,
          kyc_strength: 'standard',
          kyc_lane: 'default_id_sms',
          country: 'AU',
          email: 'alex@example.com.au',
          email_verified: true,
          verified_factors: ['sms', 'id'],
          amr: ['sms', 'id'],
        });
      }
      return new Response('not found', { status: 404 });
    };

    const app = createOidcLoginApp({
      clientId: 'p23oidc_test_client',
      authOrigin: 'https://auth.23pass.com',
      publicOrigin: 'http://localhost:3002',
      cookieSecret: '0123456789abcdef0123456789abcdef',
      fetchImpl: mockFetch,
    });

    // 0. Reject cross-site POST /auth/start (login CSRF defense)
    const crossSiteStart = await app.request('http://localhost:3002/auth/start', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: 'https://evil.example',
      },
      body: 'strength=standard',
    });
    expect(crossSiteStart.status).toBe(403);

    // 1. Start login
    const startRes = await app.request('http://localhost:3002/auth/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'strength=standard&include_email=1',
    });
    expect(startRes.status).toBe(303);
    const authorizeUrl = new URL(startRes.headers.get('Location')!);
    expect(authorizeUrl.origin).toBe('https://auth.23pass.com');
    expect(authorizeUrl.pathname).toBe('/oidc/authorize');
    expect(authorizeUrl.searchParams.get('code_challenge_method')).toBe('S256');
    expect(authorizeUrl.searchParams.get('scope')).toBe('openid profile email pass23:assurance');
    expect(authorizeUrl.searchParams.get('acr_values')).toBe('urn:23pass:strength:standard');
    const state = authorizeUrl.searchParams.get('state')!;
    capturedNonce = authorizeUrl.searchParams.get('nonce')!;
    const txCookie = extractCookie(startRes.headers.getSetCookie(), 'p23_tx');
    expect(txCookie).toContain('p23_tx=');

    // 2. Tampered state is rejected
    const badCb = await app.request(
      `http://localhost:3002/auth/callback?code=abc&state=tampered`,
      { headers: { Cookie: txCookie } },
    );
    expect(badCb.status).toBe(303);
    expect(badCb.headers.get('Location')).toContain('error=invalid_or_expired_oidc_state');

    // 3. Valid callback establishes signed-in session
    const goodCb = await app.request(
      `http://localhost:3002/auth/callback?code=single_use_code&state=${encodeURIComponent(state)}`,
      { headers: { Cookie: txCookie } },
    );
    expect(goodCb.status).toBe(303);
    expect(goodCb.headers.get('Location')).toBe('/');
    const sessionCookie = extractCookie(goodCb.headers.getSetCookie(), 'p23_session');
    expect(sessionCookie).toContain('p23_session=');

    const homeRes = await app.request('http://localhost:3002/', {
      headers: { Cookie: sessionCookie },
    });
    expect(homeRes.status).toBe(200);
    const html = await homeRes.text();
    expect(html).toContain('p23_pairwise_user_001');
    expect(html).toContain('STANDARD');
    expect(html).toContain('alex@example.com.au');
  });
});
