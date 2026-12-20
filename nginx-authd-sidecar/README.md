# NGINX `auth_request` + `23pass-authd` Sidecar Starter

Protect any self-hosted tool (Grafana, Jenkins, pgAdmin, vendor ERPs, legacy monoliths) with **zero 23Pass SDK dependencies and zero secret keys inside your upstream application**.

This Docker Compose stack runs three containers:
1. **`nginx`** (`:8080`) — terminates incoming HTTP, calls `/_23pass_auth_nginx` via `auth_request`, overwrites all `X-23Pass-*` headers to block client spoofing, and redirects unverified browsers.
2. **`authd`** (`ghcr.io/23step/23pass-authd:latest`, internal `:2323`) — syncs your site's route rules & `ML-DSA-87` JWKS from the 23Pass Dashboard and evaluates every request over loopback.
3. **`upstream`** (`upstream/server.mjs`, internal `:8081`) — a zero-dependency Node.js server showing the verified `X-23Pass-*` headers injected by NGINX.

Live hosted counterpart: **[demo-authd.23pass.com.au](https://demo-authd.23pass.com.au)**  
Sidecar repo: **[23Step/23pass-authd](https://github.com/23Step/23pass-authd)**

## Quick Start

```bash
cp .env.example .env
# Edit .env with PASS23_SITE_KEY and PASS23_SECRET_KEY from https://app.23pass.com.au
docker compose up
```

Then visit [http://localhost:8080](http://localhost:8080).

## Spoofing Protection Check

Because NGINX unconditionally sets every `X-23Pass-*` header from `$upstream_http_x_23pass_*`, spoofed client headers are stripped before reaching `upstream`:

```bash
curl -s -H "X-23Pass-Verified: 1" -H "X-23Pass-User-Id: attacker" http://localhost:8080/
```

## Using Traefik, Caddy, or Envoy Instead?

Point your proxy's external auth directive at `http://authd:2323/check` (and route `/__23pass/callback` directly to `http://authd:2323`), setting `PASS23_PROXY_MODE=standard` and `PASS23_PROXY_TYPE=traefik|caddy|envoy`. See [23Step/23pass-authd](https://github.com/23Step/23pass-authd) for full configs.
