#!/usr/bin/env python3
"""PT Application Inspector Enterprise (API v17 / v6.1+) SAST+SCA scanner for LEEVONKS."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any


SEVERITY_ORDER = ["high", "medium", "low", "potential"]
SOURCE_INCLUDE_PATHS = (
    "vulnerabilities",
    "dvwa",
    "config",
    "database",
    "hackable",
    "index.php",
    "login.php",
    "logout.php",
    "security.php",
    "setup.php",
    "about.php",
    "instructions.php",
)
EXCLUDED_DIR_NAMES = {".git", "vendor", "writable", "tests", "build", "node_modules", "uploads", "__pycache__"}


def parse_bool(value: str | None, default: bool = False) -> bool:
    """Convert common env string truthy/falsy values into a boolean."""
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


def http_request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
    ssl_ctx: ssl.SSLContext | None = None,
    timeout: int = 30,
) -> tuple[int, Any]:
    """Execute an HTTP request and return (status_code, parsed_json_or_text)."""
    req_headers = dict(headers or {})
    data = raw_body
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req_headers.setdefault("Accept", "application/json")

    req = urllib.request.Request(url=url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="replace").strip()
            if not text:
                return resp.status, {}
            try:
                return resp.status, json.loads(text)
            except json.JSONDecodeError:
                return resp.status, text
    except urllib.error.HTTPError as err:
        text = err.read().decode("utf-8", errors="replace").strip()
        try:
            parsed = json.loads(text) if text else {"error": err.reason}
        except json.JSONDecodeError:
            parsed = text or str(err.reason)
        return err.code, parsed


def signin_ptai(base_url: str, token: str, ssl_ctx: ssl.SSLContext) -> dict[str, str]:
    """Exchange PT AI Access-Token for a short-lived Bearer JWT."""
    status, data = http_request(
        f"{base_url}/api/auth/signin",
        method="GET",
        headers={"Access-Token": token},
        ssl_ctx=ssl_ctx,
    )
    if status != 200 or not isinstance(data, dict) or not data.get("accessToken"):
        raise RuntimeError(f"PT AI signin failed -> HTTP {status}: {data}")
    return {"Authorization": f"Bearer {data['accessToken']}"}


def check_agents(base_url: str, headers: dict[str, str], ssl_ctx: ssl.SSLContext) -> list[dict[str, Any]]:
    """Fetch registered scan agents and report online/ready status."""
    status, data = http_request(f"{base_url}/api/agents", headers=headers, ssl_ctx=ssl_ctx)
    if status != 200 or not isinstance(data, list):
        raise RuntimeError(f"Failed to query PT AI agents -> HTTP {status}: {data}")
    active = [a for a in data if not a.get("disabled", False)]
    summary = ", ".join(f"{a.get('name', '?')} ({a.get('operatingSystem', '?')}, {a.get('status', '?')})" for a in data)
    print(f"[PT-AI] Agents: {summary or 'none'}")
    if not active:
        raise RuntimeError("No enabled PT AI scan agents available.")
    return data


def resolve_project(
    base_url: str,
    headers: dict[str, str],
    project_id: str,
    project_name: str,
    ssl_ctx: ssl.SSLContext,
) -> dict[str, Any]:
    """Resolve the target project on PT AI by UUID or case-insensitive name."""
    if project_id:
        status, data = http_request(f"{base_url}/api/projects/{project_id}", headers=headers, ssl_ctx=ssl_ctx)
        if status == 200 and isinstance(data, dict):
            return data
        raise RuntimeError(f"PT AI project '{project_id}' not found -> HTTP {status}: {data}")

    status, data = http_request(f"{base_url}/api/projects", headers=headers, ssl_ctx=ssl_ctx)
    if status != 200 or not isinstance(data, list):
        raise RuntimeError(f"Unable to list PT AI projects -> HTTP {status}: {data}")

    for proj in data:
        if isinstance(proj, dict) and str(proj.get("name", "")).lower() == project_name.lower():
            return proj
    raise RuntimeError(f"PT AI project named '{project_name}' not found on {base_url}.")


def collect_source_files(root_dir: Path) -> list[tuple[str, Path]]:
    """Collect clean source files for SAST + SCA excluding vendor, writable, and test fixtures."""
    collected: list[tuple[str, Path]] = []
    for rel in SOURCE_INCLUDE_PATHS:
        target = root_dir / rel
        if not target.exists():
            continue
        if target.is_file():
            collected.append((rel, target))
            continue
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIR_NAMES)
            for fname in sorted(filenames):
                full_path = Path(dirpath) / fname
                rel_posix = full_path.relative_to(root_dir).as_posix()
                collected.append((rel_posix, full_path))
    return collected


def encode_multipart_batch(files: list[tuple[str, bytes]]) -> tuple[bytes, str]:
    """Encode multiple files into one multipart/form-data payload using stdlib only."""
    boundary = f"----PTAIv17Boundary{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for rel_posix, raw in files:
        chunks.append(f"--{boundary}\r\n".encode("ascii"))
        chunks.append(
            f'Content-Disposition: form-data; name="files"; filename="{rel_posix}"\r\n'.encode("utf-8")
        )
        chunks.append(b"Content-Type: application/octet-stream\r\n\r\n")
        chunks.append(raw)
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("ascii"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def upload_sources_session(
    base_url: str,
    headers: dict[str, str],
    root_dir: Path,
    ssl_ctx: ssl.SSLContext,
) -> str:
    """Create an uploadSession and stream clean project files in compliant chunks."""
    status, session = http_request(
        f"{base_url}/api/store/uploadSession",
        method="POST",
        headers=headers,
        payload={},
        ssl_ctx=ssl_ctx,
    )
    if status != 200 or not isinstance(session, dict) or not session.get("id"):
        raise RuntimeError(f"Failed to create uploadSession -> HTTP {status}: {session}")

    upload_id = str(session["id"])
    max_files = max(1, int(session.get("maxFiles") or 100))
    max_bytes = max(1024 * 1024, int(session.get("maxBytes") or 20 * 1024 * 1024))

    all_files = collect_source_files(root_dir)
    if not all_files:
        raise RuntimeError("No source files found to upload.")

    batch: list[tuple[str, bytes]] = []
    batch_bytes = 0
    total_uploaded = 0

    def flush_batch() -> None:
        nonlocal batch, batch_bytes, total_uploaded
        if not batch:
            return
        body, content_type = encode_multipart_batch(batch)
        code, resp = http_request(
            f"{base_url}/api/store/uploadSession/{upload_id}/add",
            method="POST",
            headers={**headers, "Content-Type": content_type},
            raw_body=body,
            ssl_ctx=ssl_ctx,
            timeout=120,
        )
        if code not in (200, 204):
            raise RuntimeError(f"uploadSession/{upload_id}/add failed -> HTTP {code}: {resp}")
        total_uploaded += len(batch)
        batch = []
        batch_bytes = 0

    for rel_posix, full_path in all_files:
        raw = full_path.read_bytes()
        if batch and (len(batch) >= max_files or batch_bytes + len(raw) > int(max_bytes * 0.85)):
            flush_batch()
        batch.append((rel_posix, raw))
        batch_bytes += len(raw)
    flush_batch()

    print(f"[PT-AI] Uploaded {total_uploaded} source files to uploadSession {upload_id}")
    return upload_id


def commit_branch_sources(
    base_url: str,
    headers: dict[str, str],
    project_id: str,
    branch_name: str,
    upload_id: str,
    ssl_ctx: ssl.SSLContext,
) -> str:
    """Attach uploadSession sources to an existing or new PT AI branch and return branchId."""
    b_code, branches = http_request(
        f"{base_url}/api/projects/{project_id}/branches",
        method="GET",
        headers=headers,
        ssl_ctx=ssl_ctx,
    )
    if b_code != 200 or not isinstance(branches, list):
        raise RuntimeError(f"Unable to query project branches -> HTTP {b_code}: {branches}")

    existing_id = ""
    for br in branches:
        if isinstance(br, dict) and str(br.get("name", "")).lower() == branch_name.lower():
            existing_id = str(br.get("id", ""))
            break

    if existing_id:
        endpoint = f"{base_url}/api/store/uploadSession/{upload_id}/project/{project_id}/branches/{existing_id}"
        payload = {"name": branch_name, "description": "Updated via LEEVONKS DevSecOps"}
        code, resp = http_request(endpoint, method="POST", headers=headers, payload=payload, ssl_ctx=ssl_ctx, timeout=60)
        if code not in (200, 204):
            raise RuntimeError(f"Failed updating branch sources ({existing_id}) -> HTTP {code}: {resp}")
        print(f"[PT-AI] Updated existing branch '{branch_name}' ({existing_id})")
        return existing_id

    endpoint = f"{base_url}/api/store/uploadSession/{upload_id}/project/{project_id}/branches"
    payload = {"name": branch_name, "description": "Created via LEEVONKS DevSecOps"}
    code, resp = http_request(endpoint, method="POST", headers=headers, payload=payload, ssl_ctx=ssl_ctx, timeout=60)
    if code not in (200, 201):
        raise RuntimeError(f"Failed creating branch '{branch_name}' -> HTTP {code}: {resp}")

    if isinstance(resp, str):
        branch_id = resp.strip().strip('"')
    elif isinstance(resp, dict):
        branch_id = str(resp.get("id") or resp.get("branchId") or "")
    else:
        branch_id = ""
    if not branch_id:
        raise RuntimeError(f"PT AI did not return branchId on branch creation: {resp}")
    print(f"[PT-AI] Created branch '{branch_name}' ({branch_id})")
    return branch_id


ZERO_UUID = "00000000-0000-0000-0000-000000000000"


def resolve_scan_result_id(
    base_url: str,
    headers: dict[str, str],
    branch_id: str,
    queue_item_id: str,
    deadline: float,
    poll_sec: int,
    ssl_ctx: ssl.SSLContext,
) -> str:
    """Resolve the real scanResultId from a newly enqueued queueItemId or branch last scan."""
    last_marker = ""
    while time.time() < deadline:
        q_code, q_item = http_request(
            f"{base_url}/api/scanQueue/items/{queue_item_id}",
            method="GET",
            headers=headers,
            ssl_ctx=ssl_ctx,
        )
        if q_code == 200 and isinstance(q_item, dict):
            sr_id = str(q_item.get("scanResultId") or "")
            if sr_id and sr_id != ZERO_UUID:
                return sr_id
            pos = q_item.get("position", "?")
            marker = f"Enqueued:pos={pos}"
            if marker != last_marker:
                print(f"[PT-AI] Stage: Enqueued (queue position {pos})")
                last_marker = marker
            time.sleep(min(poll_sec, 5))
            continue

        # Queue item already dispatched to agent -> fetch branch's latest scan result
        b_code, last_scan = http_request(
            f"{base_url}/api/branches/{branch_id}/scanResults/last",
            method="GET",
            headers=headers,
            ssl_ctx=ssl_ctx,
        )
        if b_code == 200 and isinstance(last_scan, dict) and last_scan.get("id"):
            return str(last_scan["id"])
        time.sleep(min(poll_sec, 5))

    raise TimeoutError("Timed out waiting for PT AI queue item to allocate scanResultId.")


def enqueue_and_wait_scan(
    base_url: str,
    headers: dict[str, str],
    project_id: str,
    branch_id: str,
    scan_label: str,
    timeout_sec: int,
    poll_sec: int,
    ssl_ctx: ssl.SSLContext,
) -> tuple[str, dict[str, Any]]:
    """Enqueue Full scan in PT AI scanQueue and poll progress until Done/Failed."""
    q_code, q_resp = http_request(
        f"{base_url}/api/scanQueue/items",
        method="POST",
        headers=headers,
        payload={"branchId": branch_id, "scope": "Full", "scanLabel": scan_label},
        ssl_ctx=ssl_ctx,
    )
    deadline = time.time() + timeout_sec
    if q_code in (200, 201):
        queue_item_id = q_resp.strip().strip('"') if isinstance(q_resp, str) else str(q_resp.get("id") or q_resp)
        print(f"[PT-AI] Scan enqueued (queueItemId={queue_item_id}, label={scan_label}).")
        scan_id = resolve_scan_result_id(base_url, headers, branch_id, queue_item_id, deadline, poll_sec, ssl_ctx)
    elif q_code == 400 and isinstance(q_resp, dict) and q_resp.get("errorCode") == "SCAN_ALREADY_SCHEDULED":
        print("[PT-AI] Scan already scheduled/running on this branch — attaching to active scan...")
        b_code, last_scan = http_request(
            f"{base_url}/api/branches/{branch_id}/scanResults/last",
            method="GET",
            headers=headers,
            ssl_ctx=ssl_ctx,
        )
        if b_code == 200 and isinstance(last_scan, dict) and last_scan.get("id"):
            scan_id = str(last_scan["id"])
        else:
            q_items_code, q_items = http_request(f"{base_url}/api/scanQueue/items", headers=headers, ssl_ctx=ssl_ctx)
            matched = next(
                (
                    str(it.get("id"))
                    for it in (q_items if isinstance(q_items, list) else [])
                    if isinstance(it, dict) and str((it.get("scanObject") or {}).get("branchId") or "") == branch_id
                ),
                "",
            )
            if not matched:
                raise RuntimeError(f"SCAN_ALREADY_SCHEDULED but no active scan found (code={q_items_code})")
            scan_id = resolve_scan_result_id(base_url, headers, branch_id, matched, deadline, poll_sec, ssl_ctx)
    else:
        raise RuntimeError(f"Failed to enqueue scan -> HTTP {q_code}: {q_resp}")

    print(f"[PT-AI] Tracking agent scan (scanResultId={scan_id}). Polling every {poll_sec}s...")

    last_marker = ""
    progress_url = f"{base_url}/api/projects/{project_id}/scanResults/{scan_id}/progress"

    while time.time() < deadline:
        p_code, p_data = http_request(progress_url, method="GET", headers=headers, ssl_ctx=ssl_ctx)
        if p_code != 200 or not isinstance(p_data, dict):
            raise RuntimeError(f"Failed polling progress -> HTTP {p_code}: {p_data}")

        stage = str(p_data.get("stage") or "Unknown")
        sub = str(p_data.get("subStage") or "")
        pct = p_data.get("value", 0)
        marker = f"{stage}:{sub}:{pct}"
        if marker != last_marker:
            sub_txt = f" ({sub})" if sub else ""
            print(f"[PT-AI] Stage: {stage}{sub_txt} — {pct}%")
            last_marker = marker

        if stage == "Done":
            return scan_id, p_data
        if stage in {"Failed", "Aborted"}:
            _, errs = http_request(
                f"{base_url}/api/projects/{project_id}/scanResults/{scan_id}/errors",
                headers=headers,
                ssl_ctx=ssl_ctx,
            )
            raise RuntimeError(f"PT AI scan ended with stage '{stage}': {errs}")
        time.sleep(poll_sec)

    raise TimeoutError(f"PT AI scan timed out after {timeout_sec}s.")


def evaluate_gate(stat: dict[str, Any], fail_severity: str, soft_fail: bool) -> int:
    """Print PT AI statistic breakdown and return 0/1 based on policy & threshold."""
    print("[PT-AI] Scan Summary:")
    print(
        f"  Files scanned: {stat.get('filesScanned', 0)}/{stat.get('filesTotal', 0)} "
        f"| Duration: {stat.get('scanDuration', 'n/a')} "
        f"| PolicyState: {stat.get('policyState', 'None')}"
    )
    for lvl in SEVERITY_ORDER:
        print(f"  - {lvl.upper():<9}: {int(stat.get(lvl, 0))}")

    fail_lvl = fail_severity.strip().lower()
    if fail_lvl not in SEVERITY_ORDER:
        fail_lvl = "low"
    cutoff = SEVERITY_ORDER.index(fail_lvl)
    breaching = [lvl for lvl in SEVERITY_ORDER[: cutoff + 1] if int(stat.get(lvl, 0)) > 0]
    policy_rejected = str(stat.get("policyState", "")) == "Rejected"

    if policy_rejected or breaching:
        reason = "PolicyState=Rejected" if policy_rejected else f"breaching severities={','.join(breaching)}"
        msg = f"[PT-AI] Security Gate 1 FAILED ({reason})."
        if soft_fail:
            print(f"{msg} PTAI_SOFT_FAIL=true so job continues with findings attached.")
            return 0
        print(msg, file=sys.stderr)
        return 1

    print("[PT-AI] Security Gate 1 PASSED.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run PT Application Inspector v17 SAST+SCA scan.")
    parser.add_argument("--check", action="store_true", help="Verify auth, agents, and project lookup only.")
    parser.add_argument("--branch", default=os.getenv("PTAI_BRANCH") or os.getenv("GITHUB_REF_NAME") or "staging")
    parser.add_argument("--fail-severity", default=os.getenv("PTAI_FAIL_SEVERITY", "low"))
    parser.add_argument("--report", default="build/ptai-report.json")
    parser.add_argument("--soft-fail", action="store_true", default=parse_bool(os.getenv("PTAI_SOFT_FAIL")))
    args = parser.parse_args()

    base_url = os.getenv("PTAI_URL", "").strip().rstrip("/")
    token = os.getenv("PTAI_TOKEN", "").strip()
    project_id_env = os.getenv("PTAI_PROJECT_ID", "").strip()
    project_name_env = os.getenv("PTAI_PROJECT_NAME", "leevonks").strip()
    verify_ssl = parse_bool(os.getenv("PTAI_VERIFY_SSL"), default=False)
    timeout_sec = int(os.getenv("PTAI_TIMEOUT_SEC", "1800"))
    poll_sec = int(os.getenv("PTAI_POLL_SEC", "10"))
    scan_label = (os.getenv("GITHUB_SHA", "")[:7] or time.strftime("%Y%m%d-%H%M%S"))

    if not base_url or not token:
        print("[PT-AI] PTAI_URL and PTAI_TOKEN env vars are required.", file=sys.stderr)
        return 2

    ssl_ctx = make_ssl_context(verify_ssl)
    try:
        headers = signin_ptai(base_url, token, ssl_ctx)
        agents = check_agents(base_url, headers, ssl_ctx)
        project = resolve_project(base_url, headers, project_id_env, project_name_env, ssl_ctx)
        project_id = str(project["id"])
        print(f"[PT-AI] Authenticated on {base_url} | Project: {project.get('name')} ({project_id})")

        if args.check:
            print("[PT-AI] --check passed: authentication, agent check, and project resolution succeeded.")
            return 0

        upload_id = upload_sources_session(base_url, headers, Path.cwd(), ssl_ctx)
        branch_id = commit_branch_sources(base_url, headers, project_id, args.branch, upload_id, ssl_ctx)
        scan_id, final_progress = enqueue_and_wait_scan(
            base_url, headers, project_id, branch_id, scan_label, timeout_sec, poll_sec, ssl_ctx
        )

        st_code, stat = http_request(
            f"{base_url}/api/projects/{project_id}/scanResults/{scan_id}/statistic",
            headers=headers,
            ssl_ctx=ssl_ctx,
        )
        if st_code != 200 or not isinstance(stat, dict):
            raise RuntimeError(f"Failed fetching scan statistic -> HTTP {st_code}: {stat}")

        iss_code, issues_headers = http_request(
            f"{base_url}/api/projects/{project_id}/scanResults/{scan_id}/issues/headers",
            headers=headers,
            ssl_ctx=ssl_ctx,
        )

        report_payload = {
            "projectId": project_id,
            "projectName": project.get("name"),
            "branch": args.branch,
            "branchId": branch_id,
            "scanResultId": scan_id,
            "agents": [{"name": a.get("name"), "version": a.get("version"), "os": a.get("operatingSystem")} for a in agents],
            "progress": final_progress,
            "statistic": stat,
            "issuesHeaders": issues_headers if iss_code == 200 else [],
        }
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
        print(f"[PT-AI] Saved full JSON report to {report_path}")

        return evaluate_gate(stat, args.fail_severity, args.soft_fail)
    except Exception as exc:  # noqa: BLE001
        print(f"[PT-AI] ERROR: {exc}", file=sys.stderr)
        return 0 if args.soft_fail else 1


if __name__ == "__main__":
    sys.exit(main())
