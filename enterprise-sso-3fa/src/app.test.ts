import { describe, expect, it } from 'vitest';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { clearPass23LoginJwksCache } from '@23pass/node';
import { createEnterpriseSsoApp } from './app.js';

function extractCookie(setCookies: string[], name: string): string {
  for (const header of setCookies) {
    const first = header.split(';', 1)[0] ?? '';
    if (first.startsWith(`${name}=`)) return first;
  }
  return '';
}

describe('enterprise-sso-3fa starter', () => {
  it('enforces tiered assurance levels and 4FA hardware key step-up across workspace routes', async () => {
    clearPass23LoginJwksCache();
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const pubJwk = await exportJWK(publicKey);
    pubJwk.kid = 'sso-test-kid';
    pubJwk.alg = 'RS256';
    pubJwk.use = 'sig';

    let nextClaims = { kyc_strength: 'lite', hardware_key_verified: false };
    let capturedNonce = '';

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/.well-known/oidc-jwks.json')) {
        return Response.json({ keys: [pubJwk] });
      }
      if (url.endsWith('/oidc/token')) {
        const idToken = await new SignJWT({
          sub: 'p23_staff_pairwise_42',
          nonce: capturedNonce,
          kyc_verified: true,
          kyc_strength: nextClaims.kyc_strength,
          hardware_key_verified: nextClaims.hardware_key_verified,
          kyc_lane: nextClaims.kyc_strength === 'strong' ? 'strong_id_sms_bank' : 'lite_sms',
          country: 'AU',
          verified_factors: nextClaims.hardware_key_verified ? ['sms', 'id', 'bank', 'hardware_key'] : ['sms'],
          amr: ['sms'],
        })
          .setProtectedHeader({ alg: 'RS256', kid: 'sso-test-kid' })
          .setIssuer('https://auth.23pass.com')
          .setAudience('p23oidc_enterprise_test')
          .setIssuedAt()
          .setExpirationTime('10m')
          .sign(privateKey);

        return Response.json({
          access_token: 'test_access_token',
          token_type: 'Bearer',
          expires_in: 3600,
          id_token: idToken,
          scope: 'openid profile pass23:assurance',
        });
      }
      return new Response('not found', { status: 404 });
    };

    const app = createEnterpriseSsoApp({
      clientId: 'p23oidc_enterprise_test',
      authOrigin: 'https://auth.23pass.com',
      publicOrigin: 'http://localhost:3003',
      cookieSecret: 'fedcba9876543210fedcba9876543210',
      fetchImpl: mockFetch,
    });

    // Unauthenticated workspace request returns 401
    expect((await app.request('http://localhost:3003/workspace')).status).toBe(401);

    // Reject cross-site POST /auth/start (login CSRF defense)
    const crossSiteStart = await app.request('http://localhost:3003/auth/start', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: 'https://evil.example',
      },
      body: 'strength=lite',
    });
    expect(crossSiteStart.status).toBe(403);

    // Sign in with Lite
    const startLite = await app.request('http://localhost:3003/auth/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'strength=lite&return_to=/workspace',
    });
    const liteUrl = new URL(startLite.headers.get('Location')!);
    capturedNonce = liteUrl.searchParams.get('nonce')!;
    const liteTx = extractCookie(startLite.headers.getSetCookie(), 'p23_sso_tx');
    const liteCb = await app.request(
      `http://localhost:3003/auth/callback?code=code1&state=${encodeURIComponent(liteUrl.searchParams.get('state')!)}`,
      { headers: { Cookie: liteTx } },
    );
    expect(liteCb.status).toBe(303);
    const liteSession = extractCookie(liteCb.headers.getSetCookie(), 'p23_sso_session');

    // Lite unlocks /workspace, blocked on /workspace/treasury and /workspace/break-glass
    expect((await app.request('http://localhost:3003/workspace', { headers: { Cookie: liteSession } })).status).toBe(200);
    expect((await app.request('http://localhost:3003/workspace/treasury', { headers: { Cookie: liteSession } })).status).toBe(403);
    expect((await app.request('http://localhost:3003/workspace/break-glass', { headers: { Cookie: liteSession } })).status).toBe(403);

    // Step up to Strong + 4FA Hardware Key
    nextClaims = { kyc_strength: 'strong', hardware_key_verified: true };
    const startHwk = await app.request('http://localhost:3003/auth/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'strength=strong&hwk=1&return_to=/workspace/break-glass',
    });
    const hwkUrl = new URL(startHwk.headers.get('Location')!);
    expect(hwkUrl.searchParams.get('acr_values')).toBe('urn:23pass:strength:strong:hwk');
    capturedNonce = hwkUrl.searchParams.get('nonce')!;
    const hwkTx = extractCookie(startHwk.headers.getSetCookie(), 'p23_sso_tx');
    const hwkCb = await app.request(
      `http://localhost:3003/auth/callback?code=code2&state=${encodeURIComponent(hwkUrl.searchParams.get('state')!)}`,
      { headers: { Cookie: hwkTx } },
    );
    expect(hwkCb.status).toBe(303);
    expect(hwkCb.headers.get('Location')).toBe('/workspace/break-glass');
    const hwkSession = extractCookie(hwkCb.headers.getSetCookie(), 'p23_sso_session');

    const bgRes = await app.request('http://localhost:3003/workspace/break-glass', {
      headers: { Cookie: hwkSession },
    });
    expect(bgRes.status).toBe(200);
    const bgJson = (await bgRes.json()) as { ok: boolean; hardwareKeyVerified: boolean; strength: string };
    expect(bgJson.ok).toBe(true);
    expect(bgJson.strength).toBe('strong');
    expect(bgJson.hardwareKeyVerified).toBe(true);
  });
});
