import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { createIdentitySessionsApp } from './app.js';

describe('identity-verification-sessions starter', () => {
  const WEBHOOK_SECRET = 'whsec_23p_test_secret_0123456789abcdef';

  it('creates, retrieves, and redacts Verification Sessions and verifies signed X-23Pass-Signature webhooks', async () => {
    let redactedAt: string | null = null;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url.endsWith('/api/v1/identity/sessions') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        expect(body.type).toBe('age_check');
        expect(body.min_age).toBe(18);
        expect(body.require_hardware_key).toBe(true);
        return Response.json(
          {
            id: 'ids_test_001',
            object: 'identity.verification_session',
            org_id: 'org_test',
            type: 'age_check',
            status: 'requires_input',
            client_secret: 'ids_secret_test_abc',
            url: 'https://auth.23pass.com/id/ids_test_001?client_secret=ids_secret_test_abc',
            required_strength: 'standard',
            require_hardware_key: true,
            min_age: 18,
            required_scopes: ['age:18+'],
            return_url: 'https://shop.example.com.au/',
            webhook_url: 'https://shop.example.com.au/api/webhooks/23pass',
            client_reference_id: 'order_99',
            metadata: {},
            options: { allow_returning_passkey: true, allowed_document_types: [], require_live_selfie: true },
            last_error: null,
            last_verification_report: null,
            redacted_at: null,
            expires_at: '2026-12-21T20:00:00.000Z',
            created_at: '2026-12-21T19:00:00.000Z',
            updated_at: '2026-12-21T19:00:00.000Z',
          },
          { status: 201 },
        );
      }

      if (url.endsWith('/api/v1/identity/sessions/ids_test_001') && method === 'GET') {
        return Response.json({
          id: 'ids_test_001',
          object: 'identity.verification_session',
          org_id: 'org_test',
          type: 'age_check',
          status: 'verified',
          client_secret: 'ids_secret_test_abc',
          url: 'https://auth.23pass.com/id/ids_test_001?client_secret=ids_secret_test_abc',
          required_strength: 'standard',
          require_hardware_key: true,
          min_age: 18,
          required_scopes: ['age:18+'],
          return_url: 'https://shop.example.com.au/',
          webhook_url: 'https://shop.example.com.au/api/webhooks/23pass',
          client_reference_id: 'order_99',
          metadata: {},
          options: { allow_returning_passkey: true, allowed_document_types: [], require_live_selfie: true },
          last_error: null,
          last_verification_report: {
            id: 'idr_test_001',
            object: 'identity.verification_report',
            verified_user_id: 'p23id_org_scoped_user_1',
            verified_strength: 'standard',
            verified_lane: 'default_id_sms',
            verified_factors: ['sms', 'id', 'hardware_key'],
            verified_hardware_key: true,
            reused_passkey_network: false,
            verified_scopes: ['age:18+'],
            document_check: { status: 'verified', doc_type: 'au_driver_licence', doc_issuer_state: 'NSW', ephemeral_zero_storage: true },
            selfie_check: { status: 'verified', liveness_verified: true, face_matched: true },
            bank_check: { status: 'not_required', apra_adi_verified: false, bank_institution: null, bank_name_matched: false },
            identity_match: null,
            country: 'AU',
            is_au_vpn: false,
            receipt_hash: 'sha256_test_receipt',
            verified_at: '2026-12-21T19:02:00.000Z',
          },
          redacted_at: redactedAt,
          expires_at: '2026-12-21T20:00:00.000Z',
          created_at: '2026-12-21T19:00:00.000Z',
          updated_at: '2026-12-21T19:02:00.000Z',
        });
      }

      if (url.endsWith('/api/v1/identity/sessions/ids_test_001/redact') && method === 'POST') {
        redactedAt = '2026-12-21T19:03:00.000Z';
        return Response.json({
          id: 'ids_test_001',
          status: 'verified',
          redacted_at: redactedAt,
        });
      }

      return new Response('not found', { status: 404 });
    };

    const app = createIdentitySessionsApp({
      secretKey: 'sk_live_test_identity_secret',
      webhookSecret: WEBHOOK_SECRET,
      apiOrigin: 'https://app.23pass.com.au',
      authOrigin: 'https://auth.23pass.com',
      publicOrigin: 'https://shop.example.com.au',
      fetchImpl: mockFetch,
    });

    // 1. Create Verification Session
    const createRes = await app.request('https://shop.example.com.au/api/identity/sessions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'age_check', minAge: 18, requireHardwareKey: true, clientReferenceId: 'order_99' }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { id: string; popup_url: string; client_secret: string };
    expect(created.id).toBe('ids_test_001');
    expect(created.popup_url).toContain('https://auth.23pass.com/id/ids_test_001');
    expect(created.popup_url).toContain('mode=popup');

    // 2. Fetch authoritative Verification Report
    const getRes = await app.request('https://shop.example.com.au/api/identity/sessions/ids_test_001');
    expect(getRes.status).toBe(200);
    const fetched = (await getRes.json()) as {
      status: string;
      last_verification_report: { verified_user_id: string; verified_hardware_key: boolean };
    };
    expect(fetched.status).toBe('verified');
    expect(fetched.last_verification_report.verified_user_id).toBe('p23id_org_scoped_user_1');
    expect(fetched.last_verification_report.verified_hardware_key).toBe(true);

    // 3. Redact session early
    const redactRes = await app.request('https://shop.example.com.au/api/identity/sessions/ids_test_001/redact', {
      method: 'POST',
    });
    expect(redactRes.status).toBe(200);
    const redacted = (await redactRes.json()) as { redacted_at: string | null };
    expect(redacted.redacted_at).toBe('2026-12-21T19:03:00.000Z');

    // 4. Reject unsigned / tampered webhooks
    const badWebhook = await app.request('https://shop.example.com.au/api/webhooks/23pass', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-23Pass-Signature': `t=${Math.floor(Date.now() / 1000)},v1=${'0'.repeat(64)}`,
      },
      body: JSON.stringify({ id: 'evt_bad', type: 'identity.session.verified' }),
    });
    expect(badWebhook.status).toBe(401);

    // 5. Accept validly signed HMAC-SHA256 webhook
    const ts = Math.floor(Date.now() / 1000);
    const rawPayload = JSON.stringify({
      id: 'evt_verified_001',
      type: 'identity.session.verified',
      data: { object: { id: 'ids_test_001', status: 'verified' } },
    });
    const sig = createHmac('sha256', WEBHOOK_SECRET).update(`${ts}.${rawPayload}`).digest('hex');

    const goodWebhook = await app.request('https://shop.example.com.au/api/webhooks/23pass', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-23Pass-Signature': `t=${ts},v1=${sig}`,
      },
      body: rawPayload,
    });
    expect(goodWebhook.status).toBe(200);
    const webhookJson = (await goodWebhook.json()) as { received: boolean; event: { sessionId: string } };
    expect(webhookJson.received).toBe(true);
    expect(webhookJson.event.sessionId).toBe('ids_test_001');

    // 6. Reject invalid session ID format cleanly with 400
    const badId = await app.request('https://shop.example.com.au/api/identity/sessions/not_valid');
    expect(badId.status).toBe(400);
  });
});
