import { Hono } from 'hono';
import {
  createIdentitySession,
  getIdentitySession,
  redactIdentitySession,
  stripTrailingChar,
  verify23PassWebhookSignature,
  type Pass23IdentitySessionType,
} from '@23pass/node';
import { build23PassIdentityUrl } from '@23pass/js';

export interface IdentityStarterConfig {
  secretKey: string;
  webhookSecret: string;
  apiOrigin: string;
  authOrigin: string;
  publicOrigin: string;
  fetchImpl?: typeof fetch;
}

export interface RecordedWebhookEvent {
  id: string;
  type: string;
  sessionId: string | null;
  status: string | null;
  receivedAtIso: string;
}

const VALID_TYPES: ReadonlySet<Pass23IdentitySessionType> = new Set([
  'document_selfie',
  'age_check',
  'bank_and_id',
  'australian_human',
]);

function escapeHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const SESSION_ID_RE = /^ids_[A-Za-z0-9_-]{2,80}$/;

function parseSessionType(raw: unknown): Pass23IdentitySessionType {
  return typeof raw === 'string' && VALID_TYPES.has(raw as Pass23IdentitySessionType)
    ? (raw as Pass23IdentitySessionType)
    : 'document_selfie';
}

export function createIdentitySessionsApp(config: IdentityStarterConfig) {
  const app = new Hono();
  const recentWebhookEvents: RecordedWebhookEvent[] = [];
  const publicBase = stripTrailingChar(config.publicOrigin.trim(), '/');
  const webhookUrl = publicBase.startsWith('https://')
    ? `${publicBase}/api/webhooks/23pass`
    : undefined;

  app.use('*', async (c, next) => {
    await next();
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'strict-origin-when-cross-origin');
    c.header('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    c.header('Content-Security-Policy', "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'");
    c.header('Cache-Control', 'no-store');
  });

  app.get('/health', (c) =>
    c.json({
      ok: true,
      configured: Boolean(config.secretKey),
      webhookSecretConfigured: Boolean(config.webhookSecret),
      webhookEventsReceived: recentWebhookEvents.length,
    }),
  );

  app.get('/', (c) => {
    const returnedSessionId = c.req.query('session_id') ?? '';
    const returnedStatus = c.req.query('status') ?? '';
    return c.html(`<!doctype html>
<html lang="en-AU">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>23Pass™ Identity Verification Sessions Starter</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 780px; margin: 40px auto; padding: 0 20px; color: #0f172a; line-height: 1.5; }
    .card { border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; margin-bottom: 16px; }
    button { padding: 9px 15px; border-radius: 8px; border: 0; background: #ea580c; color: #fff; font-weight: 600; cursor: pointer; }
    select, input[type="number"] { padding: 8px 10px; border: 1px solid #cbd5e1; border-radius: 8px; margin-right: 8px; }
    pre { background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 10px; overflow-x: auto; font-size: 12.5px; }
  </style>
</head>
<body>
  <h1>23Pass™ Identity Verification Sessions</h1>
  ${
    returnedSessionId
      ? `<div class="card"><strong>Returned from 23Pass:</strong> <code>${escapeHtml(returnedSessionId)}</code> (${escapeHtml(returnedStatus || 'completed')}) — fetch authoritative status via <code>GET /api/identity/sessions/${escapeHtml(returnedSessionId)}</code>.</div>`
      : ''
  }
  <div class="card">
    <h2>Create Verification Session</h2>
    <p>Backend creates a session via <code>@23pass/node</code> <code>createIdentitySession()</code> and hands only <code>{ id, client_secret, url }</code> to the browser.</p>
    <p>Recent verified webhooks received: <strong>${recentWebhookEvents.length}</strong></p>
  </div>
</body>
</html>`);
  });

  app.post('/api/identity/sessions', async (c) => {
    if (!config.secretKey) {
      return c.json({ error: 'PASS23_SECRET_KEY is not configured' }, 503);
    }

    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const type = parseSessionType(body.type);
    const minAge =
      typeof body.minAge === 'number' && Number.isInteger(body.minAge) && body.minAge >= 1 && body.minAge <= 120
        ? body.minAge
        : type === 'age_check'
          ? 18
          : undefined;
    const requireHardwareKey = body.requireHardwareKey === true;
    const allowReturningPasskey =
      typeof body.allowReturningPasskey === 'boolean' ? body.allowReturningPasskey : undefined;
    const expectedPairwiseSub =
      typeof body.expectedPairwiseSub === 'string' && body.expectedPairwiseSub.trim()
        ? body.expectedPairwiseSub.trim().slice(0, 128)
        : undefined;
    const clientReferenceId =
      typeof body.clientReferenceId === 'string' && body.clientReferenceId.trim()
        ? body.clientReferenceId.trim().slice(0, 128)
        : undefined;

    const session = await createIdentitySession({
      secretKey: config.secretKey,
      type,
      minAge,
      requireHardwareKey,
      expectedPairwiseSub,
      ...(allowReturningPasskey !== undefined ? { options: { allow_returning_passkey: allowReturningPasskey } } : {}),
      returnUrl: `${publicBase}/`,
      webhookUrl,
      clientReferenceId,
      apiOrigin: config.apiOrigin,
      fetchImpl: config.fetchImpl,
    });

    const popupUrl = build23PassIdentityUrl({
      sessionId: session.id,
      clientSecret: session.client_secret,
      authOrigin: config.authOrigin,
      mode: 'popup',
    });

    return c.json(
      {
        id: session.id,
        status: session.status,
        type: session.type,
        client_secret: session.client_secret,
        url: session.url,
        popup_url: popupUrl,
        expires_at: session.expires_at,
      },
      201,
    );
  });

  app.get('/api/identity/sessions/:id', async (c) => {
    if (!config.secretKey) {
      return c.json({ error: 'PASS23_SECRET_KEY is not configured' }, 503);
    }
    const sessionId = c.req.param('id').trim();
    if (!SESSION_ID_RE.test(sessionId)) {
      return c.json({ error: 'invalid_session_id' }, 400);
    }
    const session = await getIdentitySession({
      secretKey: config.secretKey,
      sessionId,
      apiOrigin: config.apiOrigin,
      fetchImpl: config.fetchImpl,
    });
    return c.json({
      id: session.id,
      status: session.status,
      type: session.type,
      redacted_at: session.redacted_at,
      last_verification_report: session.last_verification_report,
    });
  });

  app.post('/api/identity/sessions/:id/redact', async (c) => {
    if (!config.secretKey) {
      return c.json({ error: 'PASS23_SECRET_KEY is not configured' }, 503);
    }
    const sessionId = c.req.param('id').trim();
    if (!SESSION_ID_RE.test(sessionId)) {
      return c.json({ error: 'invalid_session_id' }, 400);
    }
    const session = await redactIdentitySession({
      secretKey: config.secretKey,
      sessionId,
      apiOrigin: config.apiOrigin,
      fetchImpl: config.fetchImpl,
    });
    return c.json({
      id: session.id,
      status: session.status,
      redacted_at: session.redacted_at,
    });
  });

  app.post('/api/webhooks/23pass', async (c) => {
    // Always verify X-23Pass-Signature against the raw unparsed request body!
    const rawBody = await c.req.text();
    const signatureHeader = c.req.header('X-23Pass-Signature');
    const check = await verify23PassWebhookSignature({
      rawBody,
      signatureHeader,
      webhookSecret: config.webhookSecret,
    });

    if (!check.valid) {
      return c.json({ error: 'invalid_webhook_signature', reason: check.reason }, 401);
    }

    let event: {
      id?: string;
      type?: string;
      data?: { object?: { id?: string; status?: string } };
    };
    try {
      event = JSON.parse(rawBody) as typeof event;
    } catch {
      return c.json({ error: 'invalid_json_payload' }, 400);
    }

    const record: RecordedWebhookEvent = {
      id: typeof event.id === 'string' ? event.id : `evt_${Date.now()}`,
      type: typeof event.type === 'string' ? event.type : 'unknown',
      sessionId: typeof event.data?.object?.id === 'string' ? event.data.object.id : null,
      status: typeof event.data?.object?.status === 'string' ? event.data.object.status : null,
      receivedAtIso: new Date().toISOString(),
    };
    recentWebhookEvents.unshift(record);
    if (recentWebhookEvents.length > 50) recentWebhookEvents.length = 50;

    return c.json({ received: true, event: record });
  });

  app.get('/api/webhooks/recent', (c) => c.json({ events: recentWebhookEvents }));

  return app;
}
