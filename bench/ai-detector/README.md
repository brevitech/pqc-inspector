# AI detector benchmark

Synthetic repo files for measuring the Trust Report's detectors. Malicious samples are inert (placeholder or known-IOC hosts, no working payloads).

- `samples.json` (66 files: 34 malicious, 32 benign look-alikes), built by `make_dataset.py`. The rules were tuned on this set.
- `holdout.json` (24 files), built by `make_holdout.py` after tuning, to check how the rules generalize.
- `tests/trust-benchmark.test.ts` runs the rules over both sets in CI. Known gaps are listed there with a reason.
- `bench.py` + the manual `AI detector benchmark` workflow measure ML detectors (Prompt Guard 2, ProtectAI DeBERTa, embeddings, small Qwen LLMs). Results print to the job log as `RESULT_JSON` lines.

Results, December 2026 (caught = medium or higher):

| Detector | Malicious caught | False alarms |
| --- | --- | --- |
| Rules before hardening, samples | 23/34 | 6/32 |
| Rules after hardening, samples | 33/34 | 2/32 (npm hooks, by design) |
| Rules before hardening, holdout | 6/12 | 1/12 |
| Rules after hardening, holdout (before holdout fixes) | 7/12 | 0/12 |
| Prompt Guard 2 86M, samples | 4/34 | 3/32 |
| ProtectAI DeBERTa v2, samples | 11/34 | 6/32 |
| Qwen2.5-Coder-3B grader, samples | 30/34 | 12/32 |

The holdout rows show that rules close the holes they are written for but generalize weakly to new wording. Plain-language agent attacks need a stronger semantic judge (see the report linked in the PR).
