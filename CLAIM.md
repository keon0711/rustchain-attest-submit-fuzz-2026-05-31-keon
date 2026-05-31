## Bounty #1112 Claim: `/attest/submit` Fuzz Report

GitHub: `@keon0711`
Wallet: `RTC1410e82d545ce0b3ffd21ca83e2465a8f2c3a64e`
Target: `https://rustchain.org/attest/submit`
Run UTC: `2026-05-31T13:58:22+00:00` to `2026-05-31T13:59:43+00:00`
Requested reward: `10 RTC`

Report repository:
https://github.com/keon0711/rustchain-attest-submit-fuzz-2026-05-31-keon

Key artifacts:
- Report: https://github.com/keon0711/rustchain-attest-submit-fuzz-2026-05-31-keon/blob/main/README.md
- Fuzzer: https://github.com/keon0711/rustchain-attest-submit-fuzz-2026-05-31-keon/blob/main/fuzz_attest_submit.py
- Results JSONL: https://github.com/keon0711/rustchain-attest-submit-fuzz-2026-05-31-keon/blob/main/output/attest_submit_fuzz_results.jsonl
- Summary JSON: https://github.com/keon0711/rustchain-attest-submit-fuzz-2026-05-31-keon/blob/main/output/attest_submit_fuzz_summary.json

Summary:
- Cases sent: `133`
- Rate limit: `0.075s` between requests
- HTTP status counts: `{'400': 91, '409': 12, '422': 8, '429': 22}`
- 500-class responses: `0`
- Transport errors: `0`
- Live rate-limit responses: `22`

Coverage included missing fields, wrong types, oversized inputs, injection-style strings, invalid signature/public-key shapes, malformed JSON, non-object JSON, fingerprint metric shape violations, and well-shaped invalid-nonce submissions.

Notable result: the previously reported non-string `signature` / `public_key` crash path appears hardened in this run; it returned 400-class validation errors rather than HTTP 500. The 429 cases are preserved as live rate-limit behavior and I did not attempt to bypass the one-hour unique-miner/IP limit.
