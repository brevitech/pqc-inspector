# PQC Inspector TLS backend

FastAPI service that runs live TLS handshakes with OpenSSL 3.5+ and reports post-quantum readiness.

## What it checks

For `GET /api/v1/tls?target=example.com` it makes 8 handshakes in parallel (8 s timeout each):

- a default handshake offering `X25519MLKEM768:X25519:secp256r1:secp384r1`, like a PQ-capable browser. This reads the negotiated protocol, group and cipher, plus the leaf certificate.
- `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` offered alone, to see whether the server accepts hybrid PQ groups at all.
- TLS 1.3, 1.2, 1.1 and 1.0 offered separately.

It returns the same `ScanResult` shape the browser scanner uses, plus a `tls` block. Finding ids come from `shared/rules/crypto-rules.json` and `shared/rules/tls-checks.json`.

## Abuse protection

There is no CAPTCHA, by design. Protection comes from these layers:

- **SSRF guard.** The service accepts only `https` on ports 443 and 8443. Every resolved address must be globally routable, so private, loopback, link-local, CGNAT and metadata ranges are refused. Each handshake connects to the vetted IP, never re-resolving, which blocks DNS rebinding.
- **Per-client rate limit.** The defaults are 5 per minute and 100 per day. The client IP is taken from `X-Forwarded-For` at `TRUSTED_PROXY_HOPS` from the right.
- **Concurrency cap.** At most 3 scans run at once and 10 can wait. Beyond that the service returns 503. Identical concurrent requests are coalesced into one scan.
- **Cache.** Results are cached for 10 minutes per host and port.
- **Hygiene.** The container runs as a non-root user, CORS is limited to the Pages origin, and there are no docs endpoints.

Put Cloudflare (free) in front of a custom domain for DDoS absorption.

## Configuration (env)

| Variable | Default |
|---|---|
| `ALLOWED_ORIGINS` | `https://brevitech.github.io,http://localhost:5173` |
| `RATE_PER_MINUTE` / `RATE_PER_DAY` | `5` / `100` |
| `MAX_CONCURRENT_SCANS` / `MAX_QUEUED_SCANS` | `3` / `10` |
| `CACHE_TTL_SECONDS` | `600` |
| `HANDSHAKE_TIMEOUT` | `8` |
| `TRUSTED_PROXY_HOPS` | `1` in the image, `0` otherwise |
| `TARGET_BLOCKLIST` | comma-separated domains |

## Run locally

```bash
docker build -f backend/Dockerfile -t pqc-backend .
docker run --rm -p 7860:7860 pqc-backend
curl 'localhost:7860/api/v1/tls?target=cloudflare.com'
```

Tests: `cd backend && pip install -r requirements-dev.txt && python -m pytest`

## Deploy to Render (free, default)

1. Open https://render.com/deploy?repo=https://github.com/brevitech/pqc-inspector, sign in with GitHub, and click **Apply**. Render reads `render.yaml` and builds `backend/Dockerfile`.
2. Copy the service URL (for example `https://pqc-inspector-api.onrender.com`) into the GitHub repo variable `PQC_API_URL`.
3. Re-run **Deploy to GitHub Pages**.

Pushes to `main` that touch `backend/` or `shared/rules/` redeploy automatically. On the free plan the service sleeps after 15 minutes idle, so the first scan after a pause takes about a minute.

## Alternative: Hugging Face Spaces (needs HF PRO for Docker)

Set the repo secret `HF_TOKEN` and the variable `HF_SPACE`, then run **Deploy TLS backend to Hugging Face** manually.
