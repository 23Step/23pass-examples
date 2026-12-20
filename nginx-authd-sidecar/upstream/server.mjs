import http from 'node:http';

/**
 * Zero-SDK upstream application.
 * Has zero 23Pass npm dependencies and zero 23Pass secret keys — it simply reads
 * the authoritative X-23Pass-* headers injected by NGINX after 23pass-authd approves.
 */
const port = Number.parseInt(process.env.PORT ?? '8081', 10) || 8081;

const server = http.createServer((req, res) => {
  const payload = {
    ok: true,
    path: req.url ?? '/',
    upstreamHas23PassSdk: false,
    identity: {
      verified: req.headers['x-23pass-verified'] === '1',
      decision: req.headers['x-23pass-decision'] ?? null,
      userId: req.headers['x-23pass-user-id'] || null,
      lane: req.headers['x-23pass-lane'] || null,
      strength: req.headers['x-23pass-strength'] || null,
      hardwareKey: req.headers['x-23pass-hardware-key'] === 'true',
      country: req.headers['x-23pass-country'] || null,
      route: req.headers['x-23pass-route'] || null,
    },
  };

  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(payload, null, 2));
});

server.listen(port, '0.0.0.0', () => {
  console.log(`Zero-SDK upstream listening on :${port}`);
});
