"""Outbound webhook when a scan ends (Slack, Discord, Microsoft Teams, or generic JSON)."""

import ipaddress
import socket
import threading
import urllib.parse
from typing import Any, Dict, List, Optional

import httpx

from backend.database import (
    SEVERITIES, compare_scans, find_previous_scan, get_findings_for_scan, get_scan_by_id, get_settings,
)

NOTIFY_LEVELS = ("always",) + SEVERITIES[:4]


def validate_webhook_url(url: str) -> str:
    """https only, and never towards this host or a cloud metadata service."""
    val = (url or "").strip()
    parsed = urllib.parse.urlsplit(val)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Il webhook deve essere un URL https:// / The webhook must be an https:// URL.")
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except (OSError, ValueError) as exc:
        raise ValueError(f"Host del webhook non risolvibile / Webhook host cannot be resolved: {parsed.hostname}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError("Indirizzo del webhook non consentito / Webhook address not allowed.")
    return val


def _select(findings: List[Dict[str, Any]], level: str) -> List[Dict[str, Any]]:
    if level not in SEVERITIES:
        return findings
    allowed = SEVERITIES[: SEVERITIES.index(level) + 1]
    return [f for f in findings if f["severity"] in allowed]


def build_payload(url: str, scan: Dict[str, Any], relevant: List[Dict[str, Any]], compared: bool) -> Dict[str, Any]:
    summary = scan.get("summary") or {}
    counts = {s: int(summary.get(s) or 0) for s in SEVERITIES}
    head = f"UrielScan: {scan.get('name')} [{scan.get('org_name')}] {str(scan.get('status')).upper()}"
    lines = [head, " | ".join(f"{s.capitalize()}: {counts[s]}" for s in SEVERITIES)]
    if relevant:
        lines.append("New since last scan:" if compared else "Findings:")
        lines += [
            f"- [{f['severity'].upper()}] {f['title'][:120]} ({f['host']}{':' + str(f['port']) if f.get('port') else ''})"
            for f in relevant[:10]
        ]
        if len(relevant) > 10:
            lines.append(f"... +{len(relevant) - 10}")
    text = "\n".join(lines)

    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host == "hooks.slack.com":
        # Titles come from scanned hosts: neutralize Slack control sequences such as <!channel>
        return {"text": text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")}
    if host in ("discord.com", "discordapp.com"):
        return {"content": text[:1900], "allowed_mentions": {"parse": []}}
    if host.endswith((".webhook.office.com", ".logic.azure.com", ".powerplatform.com")):
        blocks = [{"type": "TextBlock", "text": line, "wrap": True} for line in lines]
        card = {"type": "AdaptiveCard", "version": "1.4", "body": blocks,
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json"}
        return {"type": "message", "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}
    return {
        "event": "scan.finished",
        "text": text,
        "scan": {k: scan.get(k) for k in ("id", "name", "org_id", "org_name", "targets", "status", "started_at", "completed_at")},
        "counts": counts,
        "risk_score": summary.get("risk_score", 0),
        "findings": [{k: f.get(k) for k in ("title", "severity", "cvss", "host", "port", "cve_ids")} for f in relevant[:100]],
    }


def send_webhook(url: str, payload: Dict[str, Any]) -> None:
    resp = httpx.post(validate_webhook_url(url), json=payload, timeout=15.0, follow_redirects=False)
    if resp.status_code >= 300:
        raise RuntimeError(f"HTTP {resp.status_code}")


def _notify(scan_id: int) -> None:
    settings = get_settings()
    url = settings.get("notify_webhook_url") or ""
    if not url:
        return
    scan = get_scan_by_id(scan_id)
    if not scan or scan.get("status") not in ("completed", "failed"):
        return
    level = settings.get("notify_min_severity") or "high"
    previous = find_previous_scan(scan)
    findings = compare_scans(previous, scan_id)["new"] if previous else get_findings_for_scan(scan_id)
    relevant = [f for f in _select(findings, level) if f["status"] != "false_positive"]
    if scan["status"] == "completed" and not relevant and level != "always":
        return
    send_webhook(url, build_payload(url, scan, relevant, compared=previous is not None))


def notify_scan_finished(scan_id: int) -> Optional[threading.Thread]:
    """Fire and forget: a broken webhook must never affect a scan."""
    def _run() -> None:
        try:
            _notify(scan_id)
        except Exception as exc:
            print(f"[NOTIFY] Webhook for scan #{scan_id} failed: {type(exc).__name__}: {str(exc)[:200]}")

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    return thread
