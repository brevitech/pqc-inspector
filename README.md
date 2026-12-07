# Brevitech PQC Inspector

Assess source code and public GitHub repositories for **post-quantum cryptography (PQC) readiness**, entirely in your browser.

It finds classical cryptography that a cryptographically relevant quantum computer would break (RSA, ECDH/X25519, ECDSA/EdDSA, DH, DSA), symmetric and hash choices that need more margin, legacy algorithms that are broken today, and adoption of the NIST standards **ML-KEM (FIPS 203)**, **ML-DSA (FIPS 204)** and **SLH-DSA (FIPS 205)**, including hybrid TLS groups such as `X25519MLKEM768`.

## v0.1 features

- **Local scan**: drop files, a folder or a `.zip`. Analysis runs in a Web Worker; nothing is uploaded.
- **GitHub scan**: `owner/repo`, `owner/repo@branch` or a github.com URL. Files are fetched straight from GitHub into the browser. An optional token (memory only) enables private repos and higher rate limits.
- **Findings** with evidence (file, line, column, matched line), confidence, and whether the hit is in a comment.
- Findings are classed as Shor-vulnerable, Grover-affected, hash margin, classically broken, quantum-resistant, PQC, hybrid, protocol or key-material exposure.
- **Readiness score** (0-100, grade A-F) with a transparent, documented formula.
- **Reports**: JSON, standalone HTML, and PDF via the browser's print dialog.
- Website / TLS assessment is planned for v0.2 (needs a small backend with OpenSSL 3.5+).

## Rules

Detection rules live in [`shared/rules/crypto-rules.json`](shared/rules/crypto-rules.json) and are written in the common subset of JavaScript and Python regex syntax, so the v0.2 Python backend can reuse them unchanged. [`shared/rules/test-vectors.json`](shared/rules/test-vectors.json) is run by both the JS tests and `scripts/validate_rules.py` in CI to keep the two engines in step.

To add a rule: add an entry to `crypto-rules.json`, add at least one `expect` and one `reject` vector, then run `npm test` and `python -I scripts/validate_rules.py`.

## Development

```bash
npm ci
npm run dev       # local dev server
npm test          # vitest
npm run build     # static build in dist/
python -I scripts/validate_rules.py
```

## Deployment

Pushing to `main` runs `.github/workflows/deploy.yml`, which tests, builds and deploys `dist/` to GitHub Pages. In the repo's **Settings > Pages**, set **Source** to **GitHub Actions** (the workflow also tries to enable it).

## Security and privacy

- No source code is stored or sent to any server. GitHub scans only talk to `api.github.com` and `raw.githubusercontent.com`.
- `.env` files are never read; private keys are reported by header only.
- Scanned code is rendered as text, never as HTML, under a strict Content Security Policy.
- ZIP limits: 100 MB archive, 2 MB per file, 200 MB total, compression ratio check, nested archives not expanded.

## Limitations

Static pattern analysis shows *potential* exposure, not proven exploitability or runtime behaviour. A reference to a PQC library is not proof of PQC use; the score only credits PQC algorithms seen in code and hybrid groups in configuration.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
