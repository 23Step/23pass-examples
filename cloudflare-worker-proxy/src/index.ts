import {
  PASS23_HEADERS,
  SESSION_COOKIE_NAME,
  createCloudflareWorkerHandler,
  type CloudflareExecutionContextLike,
  type CloudflareIncomingRequest,
  type Pass23FallbackPolicy,
  type Pass23RequestContext,
} from '@23pass/node';

export interface Env {
  PASS23_SITE_KEY?: string;
  PASS23_SECRET_KEY?: string;
  PASS23_AUTH_ORIGIN?: string;
  UPSTREAM_ORIGIN?: string;
  ORIGIN_SHARED_SECRET?: string;
}

const STRIPPED_ALT_CDN_HEADERS = [
  'X-Vercel-IP-Country',
  'X-Vercel-IP-City',
  'CloudFront-Viewer-Country',
  'CloudFront-Viewer-Address',
  'X-Client-Geo-Country',
  'X-AppEngine-Country',
  'X-Client-ASN',
  'Forwarded',
  'X-Original-URL',
  'X-Rewrite-URL',
] as const;

function stripPass23SessionCookie(cookieHeader: string | null): string | null {
  if (!cookieHeader) return null;
  const kept = cookieHeader
    .split(';')
    .map((part) => part.trim())
    .filter((part) => {
      const name = part.split('=', 1)[0]?.trim() ?? '';
      return (
        name !== '' &&
        name !== SESSION_COOKIE_NAME &&
        name !== '23pass_session' &&
        name !== '__Host-23pass_cb_state' &&
        name !== '23pass_cb_state'
      );
    });
  return kept.length > 0 ? kept.join('; ') : null;
}

export function buildUpstreamHeaders(
  incoming: CloudflareIncomingRequest,
  env: Env,
  pass23: Pass23RequestContext,
): Headers {
  const headers = new Headers(incoming.headers);

  // Never trust client-supplied X-23Pass-* headers on ingress
  const toDelete: string[] = [];
  headers.forEach((_v, k) => {
    if (k.toLowerCase().startsWith('x-23pass-')) toDelete.push(k);
  });
  for (const key of toDelete) headers.delete(key);
  for (const altHeader of STRIPPED_ALT_CDN_HEADERS) headers.delete(altHeader);

  // Strip 23Pass session cookies so the zero-SDK origin never receives raw session tokens
  const cleanCookies = stripPass23SessionCookie(headers.get('Cookie'));
  if (cleanCookies) {
    headers.set('Cookie', cleanCookies);
  } else {
    headers.delete('Cookie');
  }

  // Forward verified identity context to the origin
  headers.set(PASS23_HEADERS.VERIFIED, pass23.verified ? '1' : '0');
  headers.set(PASS23_HEADERS.DECISION, pass23.decision);
  headers.set(PASS23_HEADERS.COUNTRY, pass23.country);
  headers.set(PASS23_HEADERS.ROUTE, pass23.route);
  if (pass23.userId) headers.set(PASS23_HEADERS.USER_ID, pass23.userId);
  if (pass23.lane) headers.set(PASS23_HEADERS.LANE, pass23.lane);
  if (pass23.strength) headers.set(PASS23_HEADERS.STRENGTH, pass23.strength);
  if (pass23.hardwareKeyVerified) headers.set(PASS23_HEADERS.HARDWARE_KEY, 'true');

  // Optional shared secret to prevent direct internet access bypassing the Worker
  if (env.ORIGIN_SHARED_SECRET?.trim()) {
    headers.set('X-23Pass-Origin-Secret', env.ORIGIN_SHARED_SECRET.trim());
  }

  return headers;
}

export function createEdgeProxyWorker(options?: {
  fetchImpl?: typeof fetch;
  fallbackPolicy?: Pass23FallbackPolicy;
  localOnly?: boolean;
}) {
  const upstreamFetch = options?.fetchImpl ?? fetch;

  const handler = createCloudflareWorkerHandler<Env>({
    config: (env, request) => ({
      siteKey: (env.PASS23_SITE_KEY ?? '').trim(),
      secretKey: (env.PASS23_SECRET_KEY ?? '').trim(),
      authOrigin: (env.PASS23_AUTH_ORIGIN ?? 'https://auth.23pass.com').trim(),
      trustedGeoProvider: 'cloudflare',
      failOpen: false,
      localOnly: options?.localOnly,
      fallbackPolicy: options?.fallbackPolicy ?? {
        hostname: new URL(request.url).hostname,
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'foreign_only',
        min_identity_strength: 'lite',
        session_ttl_days: 30,
        block_au_vpns: true,
        allow_verified_bots: true,
        fail_open: false,
        bypass_paths: ['/__edge-health'],
        protected_routes: [
          { pattern: '/members/*', gate_policy: 'foreign_only', min_identity_strength: 'lite' },
          { pattern: '/checkout/*', gate_policy: 'all_traffic', min_identity_strength: 'standard' },
          { pattern: '/admin/*', gate_policy: 'all_traffic', min_identity_strength: 'strong' },
        ],
      },
      fetchImpl: options?.fetchImpl,
    }),
    onAllow: async (request, env, _ctx, pass23) => {
      const upstreamOrigin = (env.UPSTREAM_ORIGIN ?? '').trim();
      if (!upstreamOrigin) {
        return new Response('UPSTREAM_ORIGIN is not configured.', { status: 503 });
      }
      const incomingUrl = new URL(request.url);
      const targetUrl = new URL(incomingUrl.pathname + incomingUrl.search, upstreamOrigin);
      const headers = buildUpstreamHeaders(request, env, pass23);
      headers.set('X-Forwarded-Host', incomingUrl.host);
      headers.set('X-Forwarded-Proto', incomingUrl.protocol.replace(':', ''));

      const upstreamReq = new Request(targetUrl.toString(), {
        method: request.method,
        headers,
        body: request.method === 'GET' || request.method === 'HEAD' ? undefined : request.body,
        redirect: 'manual',
      });
      return upstreamFetch(upstreamReq);
    },
    fetchImpl: upstreamFetch,
  });

  return {
    async fetch(
      request: CloudflareIncomingRequest,
      env: Env,
      ctx: CloudflareExecutionContextLike,
    ): Promise<Response> {
      const url = new URL(request.url);
      if (url.pathname === '/__edge-health') {
        return Response.json(
          {
            ok: true,
            configured: Boolean(env.PASS23_SITE_KEY?.trim() && env.PASS23_SECRET_KEY?.trim()),
            upstreamConfigured: Boolean(env.UPSTREAM_ORIGIN?.trim()),
          },
          {
            headers: {
              'X-Content-Type-Options': 'nosniff',
              'X-Frame-Options': 'DENY',
              'Cache-Control': 'no-store',
            },
          },
        );
      }

      // Fail closed when required keys are missing
      if (!env.PASS23_SITE_KEY?.trim() || !env.PASS23_SECRET_KEY?.trim()) {
        return Response.json(
          { error: '23Pass Worker is not configured (set PASS23_SITE_KEY and PASS23_SECRET_KEY).' },
          {
            status: 503,
            headers: {
              'X-Content-Type-Options': 'nosniff',
              'X-Frame-Options': 'DENY',
              'Cache-Control': 'no-store',
            },
          },
        );
      }

      return handler.fetch(request, env, ctx);
    },
  };
}

export default createEdgeProxyWorker();
