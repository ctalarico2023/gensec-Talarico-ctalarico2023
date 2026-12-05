"""FastMCP server for triaging supplied Linux SSH authentication log text.

This module analyzes only the text passed to ``analyze_auth_log``.  It never
opens, tails, or modifies a system log file.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from typing import Any

from fastmcp import FastMCP


SERVER_NAME = "LogSentry Linux Security Log Triage Agent"
MAX_LOG_LENGTH = 1_000_000
REPEATED_FAILURE_THRESHOLD = 3

mcp = FastMCP(SERVER_NAME)

# These patterns cover the usual OpenSSH messages produced by auth.log and
# secure.  The complete log line is retained only during the current call.
FAILED_SSH_PATTERN = re.compile(
    r"sshd(?:\[\d+\])?:\s+Failed password for "
    r"(?:(?:invalid user)\s+)?(?P<username>\S+)\s+from\s+"
    r"(?P<ip>[^\s]+)",
    re.IGNORECASE,
)
SUCCESSFUL_SSH_PATTERN = re.compile(
    r"sshd(?:\[\d+\])?:\s+Accepted\s+(?:password|publickey|keyboard-interactive(?:/pam)?)"
    r"\s+for\s+(?P<username>\S+)\s+from\s+(?P<ip>[^\s]+)",
    re.IGNORECASE,
)


def _valid_ip(value: str) -> str | None:
    """Return a normalized IP address, or ``None`` for an invalid value."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _validate_log_text(log_text: str) -> str | None:
    """Return an input error message, or ``None`` when the input is valid."""
    if not isinstance(log_text, str):
        return "Authentication log text must be a string."
    if not log_text.strip():
        return "Authentication log text cannot be empty."
    if len(log_text) > MAX_LOG_LENGTH:
        return f"Authentication log text exceeds the {MAX_LOG_LENGTH:,}-character limit."
    return None


def _empty_record() -> dict[str, Any]:
    """Create the mutable internal record used for one source IP."""
    return {
        "failed_attempt_count": 0,
        "usernames_targeted": set(),
        "successful_login_usernames": set(),
    }


def _severity(failed_count: int, successful_after_repeated_failures: bool) -> str:
    """Assign a simple triage severity based on the observed activity."""
    if successful_after_repeated_failures:
        return "critical"
    if failed_count >= REPEATED_FAILURE_THRESHOLD:
        return "high"
    if failed_count:
        return "medium"
    return "low"


def analyze_auth_log_text(log_text: str) -> dict[str, Any]:
    """Analyze OpenSSH success and failure messages in supplied log text.

    The returned dictionary contains one result per source IP.  Failed
    attempts are counted by IP, and a successful login is considered
    suspicious when that same IP had at least three failed attempts.
    """
    error = _validate_log_text(log_text)
    if error:
        return {"ok": False, "error": error, "sources": []}

    records: dict[str, dict[str, Any]] = defaultdict(_empty_record)
    failed_events = 0
    successful_events = 0

    for line in log_text.splitlines():
        failed_match = FAILED_SSH_PATTERN.search(line)
        if failed_match:
            ip = _valid_ip(failed_match.group("ip"))
            if ip:
                record = records[ip]
                record["failed_attempt_count"] += 1
                record["usernames_targeted"].add(failed_match.group("username"))
                failed_events += 1

        successful_match = SUCCESSFUL_SSH_PATTERN.search(line)
        if successful_match:
            ip = _valid_ip(successful_match.group("ip"))
            if ip:
                records[ip]["successful_login_usernames"].add(
                    successful_match.group("username")
                )
                successful_events += 1

    sources = []
    for source_ip in sorted(records):
        record = records[source_ip]
        failed_count = record["failed_attempt_count"]
        successful_usernames = sorted(record["successful_login_usernames"])
        repeated_failures = failed_count >= REPEATED_FAILURE_THRESHOLD
        successful_after_repeated_failures = repeated_failures and bool(
            successful_usernames
        )
        sources.append(
            {
                "source_ip": source_ip,
                "failed_attempt_count": failed_count,
                "usernames_targeted": sorted(record["usernames_targeted"]),
                "successful_login_status": {
                    "detected": bool(successful_usernames),
                    "after_repeated_failures": successful_after_repeated_failures,
                    "usernames": successful_usernames,
                },
                "severity": _severity(
                    failed_count, successful_after_repeated_failures
                ),
            }
        )

    return {
        "ok": True,
        "failed_ssh_event_count": failed_events,
        "successful_ssh_event_count": successful_events,
        "repeated_failure_threshold": REPEATED_FAILURE_THRESHOLD,
        "sources": sources,
    }


@mcp.tool()
def analyze_auth_log(log_text: str) -> dict[str, Any]:
    """Analyze supplied SSH authentication log text by source IP.

    Recognized messages include OpenSSH ``Failed password`` and ``Accepted``
    entries.  This tool does not read any files or access the host system.
    """
    return analyze_auth_log_text(log_text)


@mcp.tool()
def get_security_recommendations(analysis_results: dict[str, Any]) -> dict[str, Any]:
    """Return practical defensive actions for results from ``analyze_auth_log``.

    The input must be the structured dictionary returned by the analysis tool.
    Recommendations are general defensive guidance; they do not change host
    configuration or block an address automatically.
    """
    if not isinstance(analysis_results, dict):
        return {"ok": False, "error": "Analysis results must be an object."}

    sources = analysis_results.get("sources")
    if not isinstance(sources, list):
        return {"ok": False, "error": "Analysis results must contain a sources list."}

    recommendations: list[str] = []
    critical_ips: list[str] = []
    high_risk_ips: list[str] = []

    for source in sources:
        if not isinstance(source, dict):
            continue
        ip = source.get("source_ip")
        severity = source.get("severity")
        status = source.get("successful_login_status", {})
        if severity == "critical" and isinstance(ip, str):
            critical_ips.append(ip)
        elif severity == "high" and isinstance(ip, str):
            high_risk_ips.append(ip)
        if isinstance(status, dict) and status.get("after_repeated_failures"):
            recommendations.append(
                f"Investigate the successful SSH login from {ip} immediately, "
                "review the account activity, and rotate credentials if needed."
            )

    if high_risk_ips:
        recommendations.append(
            "Review high risk source IPs and consider temporary blocking through "
            "the approved firewall or intrusion prevention workflow."
        )
    if critical_ips or high_risk_ips:
        recommendations.extend(
            [
                "Confirm that SSH key authentication is preferred and disable password authentication where operationally possible.",
                "Use rate limiting or an SSH intrusion prevention tool such as Fail2ban, with rules appropriate for the environment.",
                "Check SSH configuration, patch status, exposed accounts, and authentication logs for related activity.",
            ]
        )
    if not recommendations:
        recommendations.append(
            "No repeated failed SSH activity was found; continue monitoring authentication logs and keep SSH patched."
        )

    return {
        "ok": True,
        "critical_source_ips": critical_ips,
        "high_risk_source_ips": high_risk_ips,
        "recommendations": recommendations,
    }


if __name__ == "__main__":
    # Run as a standard MCP server over stdio, suitable for local MCP clients.
    mcp.run()
