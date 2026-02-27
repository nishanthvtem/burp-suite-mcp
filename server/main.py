# server.py
import time
import sys
import os
import requests
from mcp.server.fastmcp import FastMCP

# ─── Config ────────────────────────────────────────────────────
BURP_URL     = os.getenv("BURP_URL", "http://localhost:1337")
BURP_API_KEY = os.getenv("BURP_API_KEY", "")

mcp = FastMCP("burp-scanner")

# ─── Helper ─────────────────────────────────────────────────────
def build_url(path: str) -> str:
    if BURP_API_KEY:
        return f"{BURP_URL}/{BURP_API_KEY}/v0.1/{path}"
    return f"{BURP_URL}/v0.1/{path}"

# ─── Tools ──────────────────────────────────────────────────────

@mcp.tool()
def start_scan(
    url: str,
    username: str = "admin",
    password: str = "admin"
) -> str:
    """
    Start a Burp Suite authenticated scan on the given URL.

    Args:
        url:      Target URL (e.g. http://altoro.testfire.net/)
        username: Login username
        password: Login password

    Returns:
        The scan task ID to use for polling.
    """
    payload = {
        "urls": [url],
        "application_logins": [
            {
                "type": "UsernameAndPasswordLogin",
                "username": username,
                "password": password
            }
        ]
    }

    try:
        response = requests.post(
            build_url("scan"),
            json=payload,
            timeout=30
        )

        if response.status_code == 201:
            # Location header contains the raw task ID e.g. "3"
            task_id = response.headers.get("Location", "").strip()

            return (
                f"✅ Scan started!\n"
                f"Target:  {url}\n"
                f"Task ID: {task_id}\n\n"
                f"Use get_scan_status('{task_id}') to check progress.\n"
                f"Use get_scan_results('{task_id}') to fetch findings."
            )
        else:
            return f"⚠️ Unexpected HTTP {response.status_code}: {response.text}"

    except requests.exceptions.ConnectionError:
        return "❌ Cannot connect to Burp Suite. Make sure it is running with REST API enabled on port 1337."
    except Exception as e:
        return f"❌ Error: {str(e)}"


@mcp.tool()
def get_scan_status(task_id: str) -> str:
    """
    Check the current progress of a running scan.

    Args:
        task_id: The ID returned from start_scan (e.g. "3")
    """
    try:
        response = requests.get(build_url(f"scan/{task_id}"), timeout=15)
        response.raise_for_status()
        data    = response.json()
        metrics = data.get("scan_metrics", {})

        caption    = metrics.get("crawl_and_audit_caption", "Unknown")
        progress   = metrics.get("crawl_and_audit_progress", 0)
        elapsed    = metrics.get("total_elapsed_time", 0)
        issues     = metrics.get("issue_events", 0)

        crawl_made    = metrics.get("crawl_requests_made", 0)
        crawl_queued  = metrics.get("crawl_requests_queued", 0)
        audit_done    = metrics.get("audit_queue_items_completed", 0)
        audit_waiting = metrics.get("audit_queue_items_waiting", 0)
        audit_made    = metrics.get("audit_requests_made", 0)

        is_done = progress == 100 or caption.lower() in ("finished", "succeeded", "complete")

        status_icon = "✅" if is_done else "⏳"

        return (
            f"{status_icon} Scan {task_id} — {caption} ({progress}%)\n"
            f"\n📊 Metrics\n"
            f"  Elapsed time:        {elapsed}s\n"
            f"  Issues found:        {issues}\n"
            f"\n🕷️ Crawl\n"
            f"  Requests made:       {crawl_made}\n"
            f"  Requests queued:     {crawl_queued}\n"
            f"\n🔍 Audit\n"
            f"  Requests made:       {audit_made}\n"
            f"  Items completed:     {audit_done}\n"
            f"  Items waiting:       {audit_waiting}"
        )

    except Exception as e:
        return f"❌ Error: {str(e)}"


@mcp.tool()
def get_scan_results(task_id: str) -> str:
    """
    Extract all vulnerability findings from a scan.
    Can be called at any time — returns findings discovered so far.

    Args:
        task_id: The ID returned from start_scan (e.g. "3")
    """
    try:
        response = requests.get(build_url(f"scan/{task_id}"), timeout=15)
        response.raise_for_status()
        data = response.json()

        metrics  = data.get("scan_metrics", {})
        issues   = data.get("issue_events", [])
        caption  = metrics.get("crawl_and_audit_caption", "Unknown")
        progress = metrics.get("crawl_and_audit_progress", 0)

        if not issues:
            return f"ℹ️ No issues found yet. Scan status: {caption} ({progress}%)"

        # Sort by severity
        severity_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
        sorted_issues = sorted(
            issues,
            key=lambda e: severity_rank.get(
                e.get("issue", {}).get("severity", "info").lower(), 99
            )
        )

        severity_icons = {
            "HIGH":   "🔴",
            "MEDIUM": "🟠",
            "LOW":    "🟡",
            "INFO":   "🔵"
        }

        lines = [
            f"🔍 Scan {task_id} — {len(issues)} issue(s) found",
            f"Status: {caption} ({progress}%)",
            "=" * 60
        ]

        for i, event in enumerate(sorted_issues, 1):
            issue      = event.get("issue", {})
            severity   = issue.get("severity", "info").upper()
            name       = issue.get("name", "Unknown")
            origin     = issue.get("origin", "")
            path       = issue.get("path", "/")
            confidence = issue.get("confidence", "N/A")

            # Strip HTML tags from background for readable output
            import re
            background = re.sub(r"<[^>]+>", "", issue.get("issue_background", ""))[:300]
            remediation = re.sub(r"<[^>]+>", "", issue.get("remediation_background", ""))[:200]

            icon = severity_icons.get(severity, "⚪")

            lines.append(
                f"\n{i}. {icon} [{severity}] {name}\n"
                f"   URL:         {origin}{path}\n"
                f"   Confidence:  {confidence}\n"
                f"   Detail:      {background.strip()}...\n"
                f"   Remediation: {remediation.strip()}..."
            )

        return "\n".join(lines)

    except Exception as e:
        return f"❌ Error: {str(e)}"


@mcp.tool()
def run_full_scan(
    url: str,
    username: str = "admin",
    password: str = "admin",
    poll_interval: int = 15,
    timeout_minutes: int = 30
) -> str:
    """
    Start a scan, wait for completion, and return all findings.

    Args:
        url:             Target URL
        username:        Login username (default: admin)
        password:        Login password (default: admin)
        poll_interval:   Seconds between status checks (default: 15)
        timeout_minutes: Max wait time (default: 30)
    """
    # 1. Start scan
    result = start_scan(url, username, password)
    if "❌" in result:
        return result

    # 2. Extract task ID from response
    try:
        task_id = result.split("Task ID: ")[1].split("\n")[0].strip()
    except IndexError:
        return f"❌ Could not parse Task ID from: {result}"

    print(f"[burp-mcp] Scan started. Task ID: {task_id}", file=sys.stderr)

    # 3. Poll until done
    max_wait = timeout_minutes * 60
    elapsed  = 0

    while elapsed < max_wait:
        try:
            resp = requests.get(build_url(f"scan/{task_id}"), timeout=15)
            resp.raise_for_status()
            data    = resp.json()
            metrics = data.get("scan_metrics", {})
            caption  = metrics.get("crawl_and_audit_caption", "")
            progress = metrics.get("crawl_and_audit_progress", 0)
            issues   = metrics.get("issue_events", 0)

            print(
                f"[burp-mcp] {caption} — {progress}% | Issues: {issues} | Elapsed: {elapsed}s",
                file=sys.stderr
            )

            if progress == 100 or caption.lower() in ("finished", "succeeded", "complete"):
                break

        except Exception as e:
            return f"❌ Polling error: {str(e)}"

        time.sleep(poll_interval)
        elapsed += poll_interval
    else:
        return (
            f"⏰ Timed out after {timeout_minutes} minutes.\n"
            f"Use get_scan_results('{task_id}') to fetch findings collected so far."
        )

    # 4. Return results
    return get_scan_results(task_id)


if __name__ == "__main__":
    mcp.run()