import { describe, expect, it } from 'vitest';
import { createApp } from './app.js';

function makeApp(fetchImpl?: typeof fetch) {
  return createApp({
    siteKey: 'pk_test_example',
    secretKey: 'sk_test_example_secret_key_for_unit_tests_only',
    authOrigin: 'https://auth.23pass.com',
    hostname: 'localhost',
    allowInsecureLocalCookie: true,
    trustedGeoProvider: 'none',
    localOnly: true,
    fetchImpl,
  });
}

describe('hono-route-guard-and-widget starter', () => {
  it('serves /health and public / without gating', async () => {
    const app = makeApp();
    const health = await app.request('http://localhost/health');
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ ok: true, configured: true });

    const home = await app.request('http://localhost/');
    expect(home.status).toBe(200);
    expect(await home.text()).toContain('23Pass™ Site Guard — Route Guard + Action Guard Starter');
  });

  it('fast-paths AU residential traffic on /banking/accounts and gates overseas traffic', async () => {
    const app = makeApp();

    const auRes = await app.request('http://localhost/banking/accounts', {
      headers: { 'X-23Pass-Dev-Country': 'AU', Accept: 'text/html' },
    });
    expect(auRes.status).toBe(200);
    const auJson = (await auRes.json()) as { decision: string; country: string };
    expect(auJson.decision).toBe('domestic_fastpath');
    expect(auJson.country).toBe('AU');

    const usRes = await app.request('http://localhost/banking/accounts', {
      headers: { 'X-23Pass-Dev-Country': 'US', Accept: 'text/html' },
    });
    expect(usRes.status).toBe(302);
    expect(usRes.headers.get('Location')).toContain('https://auth.23pass.com/verify');
  });

  it('requires a valid 23pass_token on POST /api/transfer and verifies it via verifyPass23Token', async () => {
    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          valid: true,
          user_id: 'p23_test_user_123',
          kyc_verified: true,
          kyc_strength: 'standard',
          kyc_lane: 'default_id_sms',
          country: 'AU',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );

    const app = makeApp(mockFetch);

    const missingToken = await app.request('http://localhost/api/transfer', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 100, recipient: 'Acme Pty Ltd' }),
    });
    expect(missingToken.status).toBe(400);

    const validRes = await app.request('http://localhost/api/transfer', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        amount: 250,
        recipient: 'Acme Pty Ltd',
        '23pass_token': 'header.payload.signature',
      }),
    });
    expect(validRes.status).toBe(200);
    const data = (await validRes.json()) as { ok: boolean; verification: { userId: string } };
    expect(data.ok).toBe(true);
    expect(data.verification.userId).toBe('p23_test_user_123');
  });
});
