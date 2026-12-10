#!/usr/bin/env python3
"""PT BlackBox (API /app/api/v1) DAST integration script for LEEVONKS."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def parse_bool(value: str | None, default: bool = False) -> bool:
    """Convert common string truthy/falsy representations to bool."""
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def make_ssl_context(verify_ssl: bool) -> ssl.SSLContext:
    """Build SSL context supporting internal self-signed certificates when verify_ssl=False."""
    if verify_ssl:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_json(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    ssl_ctx: ssl.SSLContext | None = None,
    timeout: int = 30,
) -> tuple[int, Any]:
    """Perform an HTTP request and parse JSON response if present."""
    req_headers = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req_headers.setdefault("Accept", "application/json")

    req = urllib.request.Request(url=url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace").strip()
            return resp.status, (json.loads(body) if body else {})
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace").strip()
        try:
            parsed = json.loads(body) if body else {"error": err.reason}
        except json.JSONDecodeError:
            parsed = {"raw": body or str(err.reason)}
        return err.code, parsed


def extract_counts(vulns_resp: Any, scan_meta: dict[str, Any] | None = None) -> dict[str, int]:
    """Extract severity counts from PT BlackBox scan vulnStats or /vulnerabilities response."""
    counts = {lvl: 0 for lvl in SEVERITY_ORDER}

    # Prefer official vulnStats from /scans/{id} when available (matches PT BlackBox UI exactly).
    if isinstance(scan_meta, dict) and isinstance(scan_meta.get("vulnStats"), dict):
        stats = scan_meta["vulnStats"]
        for lvl in SEVERITY_ORDER:
            entry = stats.get(lvl)
            if isinstance(entry, dict):
                counts[lvl] = int(entry.get("real") or 0)
            elif isinstance(entry, int):
                counts[lvl] = entry
        return counts

    # Fallback: parse /scans/{id}/vulnerabilities (can be a list of groups or a dict of group lists).
    groups: list[Any] = []
    if isinstance(vulns_resp, list):
        groups = vulns_resp
    elif isinstance(vulns_resp, dict):
        for group_key in ("issue_groups", "error_page_groups", "cve_groups", "items", "results", "data"):
            val = vulns_resp.get(group_key)
            if isinstance(val, list):
                groups.extend(val)

    for grp in groups:
        if not isinstance(grp, dict):
            continue
        sev = str(grp.get("severity") or grp.get("level") or "").strip().lower()
        cnt = int(grp.get("count") or len(grp.get("issues") or []) or 1)
        if sev in counts:
            counts[sev] += cnt
    return counts


def evaluate_gate(counts: dict[str, int], fail_severity: str, soft_fail: bool) -> int:
    """Print severity breakdown and enforce Security Gate 2."""
    print("[PT-BB] Severity summary:")
    for lvl in SEVERITY_ORDER:
        print(f"  - {lvl.upper():<8}: {counts[lvl]}")

    fail_lvl = fail_severity.strip().lower()
    if fail_lvl not in SEVERITY_ORDER:
        fail_lvl = "high"
    cutoff = SEVERITY_ORDER.index(fail_lvl)
    breaching = [lvl for lvl in SEVERITY_ORDER[: cutoff + 1] if counts[lvl] > 0]

    if breaching:
        msg = f"[PT-BB] Security Gate 2 FAILED (breaching severities: {', '.join(breaching)})."
        if soft_fail:
            print(f"{msg} PTBB_SOFT_FAIL=true so pipeline continues.")
            return 0
        print(msg, file=sys.stderr)
        return 1

    print("[PT-BB] Security Gate 2 PASSED.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run PT BlackBox DAST scan via /app/api/v1.")
    parser.add_argument("--check", action="store_true", help="Verify PT BlackBox API auth and site lookup.")
    parser.add_argument("--health-url", default=os.getenv("PTBB_HEALTH_URL", ""), help="Optional local health URL to verify before scan.")
    parser.add_argument("--fail-severity", default=os.getenv("PTBB_FAIL_SEVERITY", "high"))
    parser.add_argument("--report", default="build/ptbb-report.json")
    parser.add_argument("--soft-fail", action="store_true", default=parse_bool(os.getenv("PTBB_SOFT_FAIL")))
    args = parser.parse_args()

    bb_url = os.getenv("PTBB_URL", "https://blackbox.calpadia.co.id").strip().rstrip("/")
    token = os.getenv("PTBB_TOKEN", "").strip()
    site_id = os.getenv("PTBB_SITE_ID", "").strip()
    verify_ssl = parse_bool(os.getenv("PTBB_VERIFY_SSL"), default=False)
    timeout_sec = int(os.getenv("PTBB_TIMEOUT_SEC", "1800"))
    poll_sec = int(os.getenv("PTBB_POLL_SEC", "15"))

    if not token or not site_id:
        print("[PT-BB] PTBB_TOKEN and PTBB_SITE_ID env vars are required.", file=sys.stderr)
        return 2

    ssl_ctx = make_ssl_context(verify_ssl)
    headers = {"Authorization": f"Basic {token}"}

    try:
        if args.health_url:
            h_code, h_data = http_json(args.health_url, ssl_ctx=make_ssl_context(False), timeout=10)
            if h_code != 200:
                raise RuntimeError(f"Local target unhealthy ({args.health_url}) -> HTTP {h_code}: {h_data}")
            print(f"[PT-BB] Local target healthy: {args.health_url} -> HTTP 200")

        s_code, s_data = http_json(f"{bb_url}/app/api/v1/sites", headers=headers, ssl_ctx=ssl_ctx)
        if s_code != 200:
            raise RuntimeError(f"PT BlackBox auth/sites check failed -> HTTP {s_code}: {s_data}")
        print(f"[PT-BB] Authenticated on {bb_url} (/app/api/v1/sites -> HTTP 200)")

        if args.check:
            print("[PT-BB] --check passed.")
            return 0

        start_url = f"{bb_url}/app/api/v1/sites/{site_id}/start"
        st_code, st_resp = http_json(start_url, method="POST", headers=headers, payload={}, ssl_ctx=ssl_ctx)
        if st_code not in (200, 201, 202) or not isinstance(st_resp, dict):
            raise RuntimeError(f"Failed to start PT BlackBox scan ({start_url}) -> HTTP {st_code}: {st_resp}")

        scan_id = str(st_resp.get("uuid") or st_resp.get("id") or st_resp.get("scanId") or st_resp.get("scan_id") or "")
        if not scan_id:
            raise RuntimeError(f"PT BlackBox did not return scan ID: {st_resp}")
        print(f"[PT-BB] DAST scan started (scan_id={scan_id}). Polling every {poll_sec}s...")

        deadline = time.time() + timeout_sec
        last_status = ""
        final_scan: dict[str, Any] = {}
        while time.time() < deadline:
            p_code, p_data = http_json(f"{bb_url}/app/api/v1/scans/{scan_id}", headers=headers, ssl_ctx=ssl_ctx)
            if p_code != 200 or not isinstance(p_data, dict):
                raise RuntimeError(f"Poll scan failed -> HTTP {p_code}: {p_data}")
            status = str(p_data.get("status") or p_data.get("state") or "").lower()
            if status != last_status:
                print(f"[PT-BB] Scan status: {status or 'running'}")
                last_status = status
            if status in {"finished", "completed", "done", "success", "succeeded"}:
                final_scan = p_data
                break
            if status in {"failed", "error", "aborted", "stopped"}:
                reason = p_data.get("errorReason") or p_data.get("error") or p_data
                raise RuntimeError(f"PT BlackBox scan {status}: {reason}")
            time.sleep(poll_sec)
        else:
            raise TimeoutError(f"PT BlackBox scan timed out after {timeout_sec}s.")

        v_code, vulns = http_json(
            f"{bb_url}/app/api/v1/scans/{scan_id}/vulnerabilities", headers=headers, ssl_ctx=ssl_ctx
        )
        if v_code != 200:
            raise RuntimeError(f"Failed fetching vulnerabilities -> HTTP {v_code}: {vulns}")

        report_payload = {
            "siteId": site_id,
            "scanId": scan_id,
            "scan": final_scan,
            "vulnerabilities": vulns,
        }
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
        print(f"[PT-BB] Saved JSON report to {report_path}")

        if final_scan.get("errorReason"):
            raise RuntimeError(f"PT BlackBox scan finished with errorReason: {final_scan.get('errorReason')}")

        counts = extract_counts(vulns, final_scan)
        return evaluate_gate(counts, args.fail_severity, args.soft_fail)
    except Exception as exc:  # noqa: BLE001
        print(f"[PT-BB] ERROR: {exc}", file=sys.stderr)
        return 0 if args.soft_fail else 1


if __name__ == "__main__":
    sys.exit(main())
