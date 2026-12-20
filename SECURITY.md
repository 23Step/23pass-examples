# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in any example in `23pass-examples` or in a 23Pass SDK, please **do not** open a public GitHub issue.

Instead, report it privately via:
- **Email:** [security@23pass.com.au](mailto:security@23pass.com.au)
- **GitHub Private Vulnerability Reporting:** Use **Security → Advisories → Report a vulnerability** on this repository.

Please include minimal reproduction steps and a potential impact assessment. We aim to acknowledge reports within 24 hours and provide a remediation timeline within 72 hours.

## Best Practices When Adapting These Examples

- **Never commit real credentials:** Keep `PASS23_SECRET_KEY`, `PASS23_CLIENT_SECRET`, `PASS23_COOKIE_SECRET`, and `ORIGIN_SHARED_SECRET` strictly in environment variables or a secret manager (Cloudflare Wrangler secrets, GCP Secret Manager, AWS Secrets Manager, Vault).
- **Use HTTPS in production:** Set `ALLOW_INSECURE_LOCAL_COOKIE=false` (the default) outside localhost so `__Host-` session cookies enforce `Secure`, `HttpOnly`, and `SameSite=Lax`.
- **Strip untrusted `X-23Pass-*` headers at your edge:** When using an external proxy (`cloudflare-worker-proxy` or `nginx-authd-sidecar`), lock down direct origin access (e.g. with a constant-time `X-23Pass-Origin-Secret` check or private networking) so clients cannot bypass your proxy and forge identity headers.
- **Pin `trustedGeoProvider`:** In production, explicitly configure `trustedGeoProvider` (`'cloudflare'`, `'edge'`, `'vercel'`, `'cloudfront'`, or `'gcp'`) to match your actual edge CDN.
