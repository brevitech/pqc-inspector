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

## v0.2: website TLS scan

The **Website TLS** tab calls a small FastAPI backend ([`backend/`](backend/README.md)) that runs live handshakes with OpenSSL 3.5. It reports:

- the negotiated protocol and key-exchange group
- whether the hybrid PQ groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are accepted
- which TLS versions (1.0 to 1.3) are enabled
- the certificate's algorithm, key size and trust status

The backend has an SSRF guard, rate limits, a cache and a concurrency cap. The site works without it; the TLS tab is disabled until `PQC_API_URL` is set. See [backend/README.md](backend/README.md) for hosting setup (Render free tier by default).

## GitHub Repo Trust Report (`#trust`)

Paste a GitHub repo someone asked you to install and get a 0-100 credibility score with a red / amber / green verdict. Runs in the browser.

- **Sources:** GitHub REST API (repo and owner age, stars, contributors, commits, releases), OpenSSF Scorecard API (deps.dev as fallback), OSV.dev (pinned deps from package-lock.json, package.json, requirements*.txt, go.mod, Cargo.lock; `MAL-` advisories are critical), and the PQC rules.
- **Local rules** (`src/lib/trust/rules.ts`): agent-instruction files (AGENTS.md, CLAUDE.md, index.md, .cursorrules, copilot-instructions.md, `.claude/`, `.cursor/`, MCP configs) that add git remotes, push elsewhere, run curl/wget, ask to send code or secrets out, or try to override instructions; hidden Unicode (tag smuggling, bidi, zero-width), HTML-comment and base64 prompt injection; npm lifecycle scripts, setup.py, curl | sh, VS Code folderOpen tasks; `pull_request_target`, workflow expression injection, unpinned actions; secrets, obfuscation, paste/tunnel endpoints, committed binaries.
- **IOCs** (`src/lib/trust/ioc.ts`): seeded from Unit 42's 2026-12-05 report on index.md files targeting AI agents (`gitcopies[.]com`, one SHA-256).
- **Score:** weighted categories (AI-agent 20, trust 20, supply chain 15, vulnerabilities 15, practices 15, code 10, PQC 5). Caps make only a clean repo score high: critical finding or critical vuln = red (max 35); a category at 0 = red (max 39); any high = max 49; any medium or unrated vuln = max 69; any low = max 89. Missing Scorecard counts as 50.

## Local Model Vetting (`#model`)

Paste a Hugging Face model link before downloading and get a red / amber / green verdict. Follows [InsiderLLM's guide](https://insiderllm.com/guides/vet-local-model/). Code is in `src/lib/model/`.

- **No full download:** reads GGUF and safetensors headers with HTTP range requests, plus small text files, all pinned to one commit. If a server ignores the range, the read stops early.
- **Checks:** uploader and base model; pickle and program files; Hugging Face's own scan results; `auto_map` (trust_remote_code) and bundled Python; chat template triggers, links, commands, orders, encoded text and sandbox escapes; data after the last tensor or between tensors; templates or tensors that differ between GGUF files.
- **GGUF repos:** reads three files by default, or the file or quantization in the link. A button checks them all.
- **Downloaded files:** checks a local GGUF or safetensors file and compares its SHA-256 with the published one. Nothing is uploaded.
- **Verdict:** any critical or high finding is red. A medium finding, or anything that could not be read, is amber.
- **Cannot see:** behaviour trained into the weights. Private and gated model files cannot be read.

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

- No source code is stored or sent to any server. GitHub scans only talk to `api.github.com` and `raw.githubusercontent.com`. Model checks talk to `huggingface.co` and its file servers (`*.hf.co`).
- `.env` files are never read; private keys are reported by header only.
- Scanned code is rendered as text, never as HTML, under a strict Content Security Policy.
- ZIP limits: 100 MB archive, 2 MB per file, 200 MB total, compression ratio check, nested archives not expanded.

## Limitations

Static pattern analysis shows *potential* exposure, not proven exploitability or runtime behaviour. A reference to a PQC library is not proof of PQC use; the score only credits PQC algorithms seen in code and hybrid groups in configuration.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
