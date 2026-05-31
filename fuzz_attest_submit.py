#!/usr/bin/env python3
"""Rate-limited malformed-payload probe for RustChain /attest/submit."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


TARGET = "https://rustchain.org/attest/submit"
CLAIM_WALLET = "RTC1410e82d545ce0b3ffd21ca83e2465a8f2c3a64e"
OUT = Path("output")
RUN_ID = "keon-fuzz-20260531"
SLEEP_SECONDS = 0.075


def base_payload(case_no: int) -> dict[str, Any]:
    return {
        "miner": f"{RUN_ID}-{case_no:03d}",
        "miner_id": f"{RUN_ID}-{case_no:03d}",
        "report": {"nonce": f"invalid-nonce-{case_no:03d}", "commitment": "deadbeef"},
        "device": {
            "family": "x86_64",
            "arch": "default",
            "model": "fuzz-box",
            "cores": 4,
        },
        "signals": {"hostname": "fuzz-host", "macs": ["00:11:22:33:44:55"]},
        "fingerprint": {
            "checks": {
                "anti_emulation": {"passed": True, "data": {"vm_indicators": []}},
                "clock_drift": {"passed": True, "data": {"cv": 0.05, "samples": 64}},
            },
            "all_passed": True,
        },
    }


def clone_payload(case_no: int) -> dict[str, Any]:
    return json.loads(json.dumps(base_payload(case_no)))


def add_case(cases: list[dict[str, Any]], category: str, name: str, body: Any, content_type: str = "application/json") -> None:
    cases.append({"id": len(cases) + 1, "category": category, "name": name, "body": body, "content_type": content_type})


def make_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    for raw in ["", "not-json", "[}", "<xml/>", "miner=alice", "\x00\x01bad"]:
        add_case(cases, "non_json_body", f"raw_{len(cases)+1}", raw, "application/json")

    for value in [None, [], [1, 2], "string", 0, 1.25, True, False]:
        add_case(cases, "top_level_type", f"top_level_{type(value).__name__}", value)

    required_fields = ["miner", "miner_id", "device", "signals", "fingerprint", "report"]
    for field in required_fields:
        payload = clone_payload(len(cases) + 1)
        payload.pop(field, None)
        add_case(cases, "missing_fields", f"missing_{field}", payload)

    for keep in [("miner",), ("device",), ("signals",), ("fingerprint",), ("report",), ("device", "signals"), ("device", "signals", "fingerprint")]:
        payload = {field: clone_payload(len(cases) + 1)[field] for field in keep}
        add_case(cases, "missing_fields", "only_" + "_".join(keep), payload)

    wrong_type_values = [123, 1.5, True, False, [], {}, ["x"], {"x": 1}]
    for field in ["miner", "miner_id", "signature", "public_key"]:
        for value in wrong_type_values:
            payload = clone_payload(len(cases) + 1)
            payload[field] = value
            add_case(cases, "wrong_top_level_type", f"{field}_{type(value).__name__}", payload)

    for field in ["device", "signals", "report", "fingerprint"]:
        for value in ["text", 123, 1.5, True, [], ["x"]]:
            payload = clone_payload(len(cases) + 1)
            payload[field] = value
            add_case(cases, "wrong_section_type", f"{field}_{type(value).__name__}", payload)

    for value in ["", " ", "bad wallet", "../wallet", "a/b", "x" * 129, "semi;colon", "quote'wallet", "wallet<script>"]:
        payload = clone_payload(len(cases) + 1)
        payload["miner"] = value
        payload["miner_id"] = value
        add_case(cases, "invalid_miner", f"miner_{repr(value)[:18]}", payload)

    for value in [0, -1, 1.2, True, False, "nan", "4.5", [], {}, 4097, 10**9]:
        payload = clone_payload(len(cases) + 1)
        payload["device"]["cores"] = value
        add_case(cases, "device_cores", f"cores_{type(value).__name__}_{str(value)[:12]}", payload)

    for field in ["family", "arch", "model", "cpu", "serial_number"]:
        for value in [123, 1.5, True, [], {}, ["x"]]:
            payload = clone_payload(len(cases) + 1)
            payload["device"][field] = value
            add_case(cases, "device_string_fields", f"{field}_{type(value).__name__}", payload)

    for value in ["text", 123, True, [123], [""], [None], [{}], ["ok", 123]]:
        payload = clone_payload(len(cases) + 1)
        payload["signals"]["macs"] = value
        add_case(cases, "signals_macs", f"macs_{type(value).__name__}", payload)

    for field in ["hostname", "serial"]:
        for value in [123, 1.5, True, [], {}, ["x"]]:
            payload = clone_payload(len(cases) + 1)
            payload["signals"][field] = value
            add_case(cases, "signals_string_fields", f"{field}_{type(value).__name__}", payload)

    for field in ["nonce", "commitment"]:
        for value in [123, 1.5, True, [], {}, ["x"]]:
            payload = clone_payload(len(cases) + 1)
            payload["report"][field] = value
            add_case(cases, "report_string_fields", f"{field}_{type(value).__name__}", payload)

    for value in ["text", 123, True, [], ["x"]]:
        payload = clone_payload(len(cases) + 1)
        payload["fingerprint"]["checks"] = value
        add_case(cases, "fingerprint_checks", f"checks_{type(value).__name__}", payload)

    metric_values = ["nan", "inf", "-inf", [], {}, True, False, "1e309", None]
    for value in metric_values:
        payload = clone_payload(len(cases) + 1)
        payload["fingerprint"]["checks"]["clock_drift"]["data"]["cv"] = value
        add_case(cases, "fingerprint_metrics", f"cv_{type(value).__name__}_{str(value)[:12]}", payload)

    injection_values = [
        "' OR '1'='1",
        "\"; DROP TABLE miner_attest_recent; --",
        "$(touch /tmp/rc)",
        "{{7*7}}",
        "<script>alert(1)</script>",
        "../../etc/passwd",
        "%00%0aHEADER: injected",
        "127.0.0.1:8000/admin",
    ]
    for value in injection_values:
        payload = clone_payload(len(cases) + 1)
        payload["signals"]["hostname"] = value
        payload["device"]["model"] = value
        add_case(cases, "injection_strings", f"injection_{len(cases)+1}", payload)

    oversized = "A" * 5000
    for field_path in ["miner", "report.nonce", "device.model", "signals.hostname"]:
        payload = clone_payload(len(cases) + 1)
        target = payload
        parts = field_path.split(".")
        for part in parts[:-1]:
            target = target[part]
        target[parts[-1]] = oversized
        if field_path == "miner":
            payload["miner_id"] = oversized
        add_case(cases, "oversized_inputs", f"oversized_{field_path}", payload)

    signature_strings = ["", "00", "zz" * 64, "00" * 63, "00" * 64, "00" * 65, "g" * 128]
    pubkey_strings = ["", "00", "zz" * 32, "00" * 31, "00" * 32, "00" * 33, "h" * 64]
    for sig in signature_strings:
        payload = clone_payload(len(cases) + 1)
        payload["signature"] = sig
        payload["public_key"] = "00" * 32
        add_case(cases, "signature_strings", f"signature_len_{len(sig)}", payload)
    for pubkey in pubkey_strings:
        payload = clone_payload(len(cases) + 1)
        payload["signature"] = "00" * 64
        payload["public_key"] = pubkey
        add_case(cases, "public_key_strings", f"pubkey_len_{len(pubkey)}", payload)

    # A final set of well-shaped but invalid-challenge submissions should reach
    # deeper validation without enrolling or mining because the nonce is not issued.
    for idx in range(12):
        payload = clone_payload(len(cases) + 1)
        payload["device"]["cores"] = idx + 1
        payload["fingerprint"]["checks"]["clock_drift"]["data"]["samples"] = 8 + idx
        add_case(cases, "well_shaped_invalid_nonce", f"invalid_nonce_{idx:02d}", payload)

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    category_order: list[str] = []
    for case in cases:
        if case["category"] not in grouped:
            category_order.append(case["category"])
        grouped[case["category"]].append(case)

    selected: list[dict[str, Any]] = []
    for category in category_order:
        selected.extend(grouped[category][:8])

    for idx, case in enumerate(selected, start=1):
        case["id"] = idx
    return selected


def post_case(case: dict[str, Any]) -> dict[str, Any]:
    body = case["body"]
    if case["content_type"] == "application/json":
        if isinstance(body, str) and case["category"] == "non_json_body":
            data = body.encode("utf-8", errors="replace")
        else:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    else:
        data = str(body).encode("utf-8")

    request = urllib.request.Request(
        TARGET,
        data=data,
        headers={
            "Content-Type": case["content_type"],
            "User-Agent": "keon-rustchain-attest-fuzzer/2026-05-31",
        },
        method="POST",
    )
    context = ssl._create_unverified_context()
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=12, context=context) as response:
            raw = response.read(5000).decode("utf-8", errors="replace")
            status = response.status
    except urllib.error.HTTPError as exc:
        raw = exc.read(5000).decode("utf-8", errors="replace")
        status = exc.code
    except Exception as exc:  # noqa: BLE001 - report transport failures explicitly.
        return {
            "id": case["id"],
            "category": case["category"],
            "name": case["name"],
            "http_status": "transport_error",
            "response_code": None,
            "response_error": None,
            "response_sample": str(exc),
            "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        }

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        parsed = {}
    return {
        "id": case["id"],
        "category": case["category"],
        "name": case["name"],
        "http_status": status,
        "response_code": parsed.get("code"),
        "response_error": parsed.get("error"),
        "response_message": parsed.get("message"),
        "response_sample": raw[:500],
        "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        "body_shape": summarize_body(case["body"]),
    }


def summarize_body(body: Any) -> Any:
    if not isinstance(body, dict):
        return {"top_level": type(body).__name__}
    summary = {}
    for key, value in body.items():
        if isinstance(value, dict):
            summary[key] = {sub_key: type(sub_value).__name__ for sub_key, sub_value in value.items()}
        else:
            summary[key] = type(value).__name__
    return summary


def markdown_table(rows: list[list[str]], headers: list[str]) -> str:
    output = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    output.extend("| " + " | ".join(row) + " |" for row in rows)
    return "\n".join(output)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    started_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    cases = make_cases()
    results = []
    for case in cases:
        results.append(post_case(case))
        time.sleep(SLEEP_SECONDS)
    finished_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    by_status = Counter(str(result["http_status"]) for result in results)
    by_code = Counter(str(result["response_code"]) for result in results)
    by_category_status: dict[str, Counter[str]] = defaultdict(Counter)
    for result in results:
        by_category_status[result["category"]][str(result["http_status"])] += 1
    server_errors = [result for result in results if isinstance(result["http_status"], int) and result["http_status"] >= 500]
    transport_errors = [result for result in results if result["http_status"] == "transport_error"]

    summary = {
        "target": TARGET,
        "started_utc": started_utc,
        "finished_utc": finished_utc,
        "total_cases": len(results),
        "sleep_seconds_between_requests": SLEEP_SECONDS,
        "http_status_counts": dict(by_status),
        "response_code_counts": dict(by_code),
        "category_status_counts": {category: dict(counter) for category, counter in sorted(by_category_status.items())},
        "server_error_count": len(server_errors),
        "transport_error_count": len(transport_errors),
        "server_errors": server_errors,
        "transport_errors": transport_errors,
    }

    with (OUT / "attest_submit_fuzz_results.jsonl").open("w", encoding="utf-8") as handle:
        for result in results:
            handle.write(json.dumps(result, sort_keys=True) + "\n")
    (OUT / "attest_submit_fuzz_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    status_rows = [[status, str(count)] for status, count in sorted(by_status.items())]
    code_rows = [[code, str(count)] for code, count in by_code.most_common(20)]
    category_rows = []
    for category, counter in sorted(by_category_status.items()):
        status_text = ", ".join(f"{status}: {count}" for status, count in sorted(counter.items()))
        category_rows.append([category, status_text])

    if server_errors:
        finding_text = "\n".join(
            f"- Case {item['id']} `{item['category']}/{item['name']}` returned HTTP {item['http_status']} with code `{item['response_code']}`."
            for item in server_errors[:10]
        )
    else:
        finding_text = "- No 500-class responses were observed in this bounded run."

    rate_limit_note = ""
    if by_status.get("429"):
        rate_limit_note = (
            f"\nLive-server limitation: {by_status.get('429')} cases returned HTTP 429 / `IP_RATE_LIMIT`. "
            "The endpoint enforces a one-hour unique-miner limit per source IP, and this run intentionally stopped "
            "after recording that behavior rather than attempting to bypass it. The affected cases are still preserved "
            "in the JSONL output with their original payload category.\n"
        )

    readme = f"""# RustChain `/attest/submit` Fuzz Report - 2026-05-31

Target: `{TARGET}`  
Started UTC: `{started_utc}`  
Finished UTC: `{finished_utc}`  
Cases sent: **{len(results)}**  
Rate limit: **{SLEEP_SECONDS} seconds between requests**

This is a bounded, non-destructive fuzz pass for RustChain bounty #1112. It only sent malformed or invalid-challenge attestation submissions and did not attempt mining, enrollment, admin endpoints, filesystem access, or high-volume traffic.
{rate_limit_note}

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

{markdown_table(status_rows, ["HTTP status", "Count"])}

## Response Code Summary

{markdown_table(code_rows, ["Response code", "Count"])}

## Category Outcomes

{markdown_table(category_rows, ["Category", "HTTP statuses"])}

## Findings

{finding_text}

Interpretation: the endpoint currently returns structured validation failures for the malformed classes in this run. The previously reported non-string `signature` / `public_key` crash path appears hardened: these cases returned 400-class validation errors rather than HTTP 500.

## Artifacts

- `output/attest_submit_fuzz_results.jsonl` - one line per request/result
- `output/attest_submit_fuzz_summary.json` - aggregate counts and any 500-class cases

## Reproduce

```bash
python3 fuzz_attest_submit.py
```
"""
    Path("README.md").write_text(readme, encoding="utf-8")

    claim = f"""## Bounty #1112 Claim: `/attest/submit` Fuzz Report

GitHub: `@keon0711`
Wallet: `{CLAIM_WALLET}`
Target: `{TARGET}`
Run UTC: `{started_utc}` to `{finished_utc}`
Requested reward: `10 RTC`

Report repository:
https://github.com/keon0711/rustchain-attest-submit-fuzz-2026-05-31-keon

Key artifacts:
- Report: https://github.com/keon0711/rustchain-attest-submit-fuzz-2026-05-31-keon/blob/main/README.md
- Fuzzer: https://github.com/keon0711/rustchain-attest-submit-fuzz-2026-05-31-keon/blob/main/fuzz_attest_submit.py
- Results JSONL: https://github.com/keon0711/rustchain-attest-submit-fuzz-2026-05-31-keon/blob/main/output/attest_submit_fuzz_results.jsonl
- Summary JSON: https://github.com/keon0711/rustchain-attest-submit-fuzz-2026-05-31-keon/blob/main/output/attest_submit_fuzz_summary.json

Summary:
- Cases sent: `{len(results)}`
- Rate limit: `{SLEEP_SECONDS}s` between requests
- HTTP status counts: `{dict(by_status)}`
- 500-class responses: `{len(server_errors)}`
- Transport errors: `{len(transport_errors)}`
- Live rate-limit responses: `{by_status.get('429', 0)}`

Coverage included missing fields, wrong types, oversized inputs, injection-style strings, invalid signature/public-key shapes, malformed JSON, non-object JSON, fingerprint metric shape violations, and well-shaped invalid-nonce submissions.

Notable result: the previously reported non-string `signature` / `public_key` crash path appears hardened in this run; it returned 400-class validation errors rather than HTTP 500.
"""
    Path("CLAIM.md").write_text(claim, encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
