import { describe, expect, it } from 'vitest';
import type { CloudflareExecutionContextLike, CloudflareIncomingRequest } from '@23pass/node';
import { createEdgeProxyWorker, type Env } from './index.js';

const mockCtx: CloudflareExecutionContextLike = {
  waitUntil: () => {},
};

const baseEnv: Env = {
  PASS23_SITE_KEY: 'pk_test_example',
  PASS23_SECRET_KEY: 'sk_test_example_secret_key_for_unit_tests_only',
  PASS23_AUTH_ORIGIN: 'https://auth.23pass.com',
  UPSTREAM_ORIGIN: 'https://origin.example.com',
  ORIGIN_SHARED_SECRET: 'test-origin-shared-secret',
};

function cfRequest(url: string, cf: { country?: string; asn?: number }, headers?: Record<string, string>) {
  const req = new Request(url, { headers }) as CloudflareIncomingRequest;
  Object.defineProperty(req, 'cf', { value: cf });
  return req;
}

describe('cloudflare-worker-proxy starter', () => {
  it('fails closed with 503 when 23Pass credentials are not configured', async () => {
    const worker = createEdgeProxyWorker({ localOnly: true });
    const res = await worker.fetch(
      cfRequest('https://shop.example.com/members/cart', { country: 'AU' }),
      { UPSTREAM_ORIGIN: 'https://origin.example.com' },
      mockCtx,
    );
    expect(res.status).toBe(503);
  });

  it('strips spoofed X-23Pass-* headers and session cookies while injecting verified context', async () => {
    let captured: Request | null = null;
    const worker = createEdgeProxyWorker({
      localOnly: true,
      fetchImpl: async (input) => {
        captured = input instanceof Request ? input : new Request(input);
        return new Response('ok', { status: 200 });
      },
    });

    const req = cfRequest(
      'https://shop.example.com/members/cart',
      { country: 'AU', asn: 1221 },
      {
        Accept: 'text/html',
        'X-23Pass-Verified': '1',
        'X-23Pass-User-Id': 'spoofed_attacker',
        'X-Vercel-IP-Country': 'AU',
        'X-Original-URL': '/admin',
        Cookie: '__Host-23pass_session=secret-cookie; __Host-23pass_cb_state=cb-secret; cart=abc123',
      },
    );

    const res = await worker.fetch(req, baseEnv, mockCtx);
    expect(res.status).toBe(200);
    expect(captured).not.toBeNull();
    expect(captured!.url).toBe('https://origin.example.com/members/cart');
    expect(captured!.headers.get('X-23Pass-Decision')).toBe('domestic_fastpath');
    expect(captured!.headers.get('X-23Pass-User-Id')).toBeNull();
    expect(captured!.headers.get('X-Vercel-IP-Country')).toBeNull();
    expect(captured!.headers.get('X-Original-URL')).toBeNull();
    expect(captured!.headers.get('X-23Pass-Origin-Secret')).toBe('test-origin-shared-secret');
    expect(captured!.headers.get('Cookie')).toBe('cart=abc123');
  });

  it('gates overseas visitors on /members/cart at the edge without invoking origin', async () => {
    let originCalled = false;
    const worker = createEdgeProxyWorker({
      localOnly: true,
      fetchImpl: async () => {
        originCalled = true;
        return new Response('ok', { status: 200 });
      },
    });

    const res = await worker.fetch(
      cfRequest('https://shop.example.com/members/cart', { country: 'US' }, { Accept: 'text/html' }),
      baseEnv,
      mockCtx,
    );
    expect(res.status).toBe(302);
    expect(res.headers.get('Location')).toContain('https://auth.23pass.com/verify');
    expect(originCalled).toBe(false);
  });
});
