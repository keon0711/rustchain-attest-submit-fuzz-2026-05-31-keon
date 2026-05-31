# RustChain `/attest/submit` Fuzz Report - 2026-05-31

Target: `https://rustchain.org/attest/submit`  
Started UTC: `2026-05-31T13:58:22+00:00`  
Finished UTC: `2026-05-31T13:59:43+00:00`  
Cases sent: **133**  
Rate limit: **0.075 seconds between requests**

This is a bounded, non-destructive fuzz pass for RustChain bounty #1112. It only sent malformed or invalid-challenge attestation submissions and did not attempt mining, enrollment, admin endpoints, filesystem access, or high-volume traffic.

Live-server limitation: 22 cases returned HTTP 429 / `IP_RATE_LIMIT`. The endpoint enforces a one-hour unique-miner limit per source IP, and this run intentionally stopped after recording that behavior rather than attempting to bypass it. The affected cases are still preserved in the JSONL output with their original payload category.

## Coverage

- Non-JSON bodies and non-object JSON top-level values
- Missing required sections
- Wrong types for top-level fields
- Wrong types for `device`, `signals`, `report`, and `fingerprint`
- Invalid miner identifiers
- Invalid `device.cores`
- Malformed `signals.macs`
- Wrong string-field types
- Invalid fingerprint metric shapes
- Injection-style strings in hostname/model fields
- Oversized bounded strings
- Invalid signature/public-key strings
- Well-shaped payloads with intentionally invalid nonces

## HTTP Status Summary

| HTTP status | Count |
| --- | --- |
| 400 | 91 |
| 409 | 12 |
| 422 | 8 |
| 429 | 22 |

## Response Code Summary

| Response code | Count |
| --- | --- |
| IP_RATE_LIMIT | 22 |
| INVALID_MINER | 15 |
| INVALID_JSON_OBJECT | 14 |
| INVALID_DEVICE | 14 |
| CHALLENGE_INVALID | 12 |
| INVALID_SIGNATURE | 12 |
| INVALID_SIGNALS | 10 |
| INVALID_DEVICE_CORES | 8 |
| INVALID_SIGNALS_MACS | 8 |
| INVALID_REPORT | 8 |
| INVALID_FINGERPRINT_CHECKS | 5 |
| MISSING_MINER | 3 |
| MISSING_NONCE | 2 |

## Category Outcomes

| Category | HTTP statuses |
| --- | --- |
| device_cores | 422: 8 |
| device_string_fields | 400: 8 |
| fingerprint_checks | 400: 5 |
| fingerprint_metrics | 409: 7, 429: 1 |
| injection_strings | 429: 8 |
| invalid_miner | 400: 8 |
| missing_fields | 400: 3, 409: 5 |
| non_json_body | 400: 6 |
| oversized_inputs | 400: 1, 429: 3 |
| public_key_strings | 400: 6, 429: 1 |
| report_string_fields | 400: 8 |
| signals_macs | 400: 8 |
| signals_string_fields | 400: 8 |
| signature_strings | 400: 6, 429: 1 |
| top_level_type | 400: 8 |
| well_shaped_invalid_nonce | 429: 8 |
| wrong_section_type | 400: 8 |
| wrong_top_level_type | 400: 8 |

## Findings

- No 500-class responses were observed in this bounded run.

Interpretation: the endpoint currently returns structured validation failures for the malformed classes in this run. The previously reported non-string `signature` / `public_key` crash path appears hardened: these cases returned 400-class validation errors rather than HTTP 500.

## Artifacts

- `output/attest_submit_fuzz_results.jsonl` - one line per request/result
- `output/attest_submit_fuzz_summary.json` - aggregate counts and any 500-class cases

## Reproduce

```bash
python3 fuzz_attest_submit.py
```
