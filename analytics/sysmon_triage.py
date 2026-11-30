#!/usr/bin/env python3
"""
Sysmon & Wazuh Local Analytics / Triage CLI

Supports two modes:
  --mode api    Queries the local Wazuh Indexer API (https://localhost:9200/wazuh-alerts-*/_search)
  --mode local  Parses a local JSON file exported from PowerShell Get-WinEvent

Outputs a clean terminal summary AND writes a Markdown report (default: report.md).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOLBINS = {
    "certutil.exe",
    "mshta.exe",
    "rundll32.exe",
    "bitsadmin.exe",
    "powershell.exe",
    "pwsh.exe",
    "wmic.exe",
    "regsvr32.exe",
    "cscript.exe",
    "wscript.exe",
}

RECON_PROCS = {"whoami.exe", "ipconfig.exe", "net.exe", "net1.exe", "nltest.exe"}
ENCODED_PS_RE = re.compile(r"(?i)(\s|^)-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}")


def extract_basename(path_str: str) -> str:
    if not path_str:
        return ""
    return path_str.replace("\\", "/").rsplit("/", 1)[-1].strip()


def parse_message_kv(message: str) -> dict[str, str]:
    """Extract Key: Value pairs from a Windows Sysmon Event Message string."""
    parsed: dict[str, str] = {}
    if not message:
        return parsed
    for line in message.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def load_local_events(input_path: Path) -> list[dict[str, Any]]:
    """Load PowerShell ConvertTo-Json Get-WinEvent output (list or single object)."""
    raw_text = input_path.read_text(encoding="utf-8-sig").strip()
    if not raw_text:
        return []
    data = json.loads(raw_text)
    if isinstance(data, dict):
        if "hits" in data and isinstance(data["hits"], dict):
            return [h.get("_source", h) for h in data["hits"].get("hits", [])]
        return [data]
    if isinstance(data, list):
        return data
    raise ValueError("Unsupported JSON structure in local input file.")


def fetch_api_events(
    url: str,
    username: str,
    password: str,
    size: int,
    verify_ssl: bool,
) -> list[dict[str, Any]]:
    """Query the local Wazuh Indexer _search endpoint."""
    try:
        import requests
        import urllib3
    except ImportError as exc:
        raise RuntimeError(
            "The 'requests' package is required for --mode api. Run: pip install -r analytics/requirements.txt"
        ) from exc

    if not verify_ssl:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    query_body = {
        "size": size,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "should": [
                    {"match": {"rule.groups": "sysmon"}},
                    {"exists": {"field": "data.win.eventdata.image"}},
                ],
                "minimum_should_match": 1,
            }
        },
    }

    resp = requests.get(
        url,
        auth=(username, password),
        json=query_body,
        verify=verify_ssl,
        timeout=20,
    )
    resp.raise_for_status()
    payload = resp.json()
    hits = payload.get("hits", {}).get("hits", [])
    return [h.get("_source", {}) for h in hits]


def analyze_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute top processes, lineage, destination IPs, LOLBins, MITRE hits, and kill chains."""
    proc_counter: Counter[str] = Counter()
    lineage_counter: Counter[str] = Counter()
    ip_counter: Counter[str] = Counter()
    lolbin_hits: Counter[str] = Counter()
    mitre_hits: Counter[str] = Counter()
    kill_chain_hits: Counter[str] = Counter()
    alerts_sample: list[dict[str, str]] = []

    for ev in events:
        # Handle Wazuh Alert JSON structure
        win_data = ev.get("data", {}).get("win", {}) if isinstance(ev.get("data"), dict) else {}
        eventdata = win_data.get("eventdata", {}) if isinstance(win_data, dict) else {}
        rule = ev.get("rule", {}) if isinstance(ev.get("rule"), dict) else {}

        # Handle PowerShell Get-WinEvent JSON structure
        msg_kv = parse_message_kv(str(ev.get("Message", "")))

        image = (
            eventdata.get("image")
            or ev.get("Image")
            or msg_kv.get("Image")
            or ""
        )
        parent_image = (
            eventdata.get("parentImage")
            or ev.get("ParentImage")
            or msg_kv.get("ParentImage")
            or ""
        )
        cmd = (
            eventdata.get("commandLine")
            or ev.get("CommandLine")
            or msg_kv.get("CommandLine")
            or ""
        )
        dest_ip = (
            eventdata.get("destinationIp")
            or ev.get("DestinationIp")
            or msg_kv.get("DestinationIp")
            or ""
        )
        dest_port = (
            eventdata.get("destinationPort")
            or ev.get("DestinationPort")
            or msg_kv.get("DestinationPort")
            or ""
        )

        proc_name = extract_basename(str(image))
        parent_name = extract_basename(str(parent_image))
        if proc_name:
            proc_counter[proc_name] += 1
            if proc_name.lower() in LOLBINS:
                lolbin_hits[proc_name] += 1
            if parent_name:
                lineage_counter[f"{parent_name} -> {proc_name}"] += 1

        if dest_ip:
            ip_label = f"{dest_ip}:{dest_port}" if dest_port else str(dest_ip)
            ip_counter[ip_label] += 1

        rule_groups = set(rule.get("groups", []) or []) if isinstance(rule, dict) else set()
        rule_id = str(rule.get("id", "N/A"))
        if "kill_chain" in rule_groups or "correlation" in rule_groups or rule_id in {"100110", "100111"}:
            kill_chain_hits[f"Rule {rule_id} — {rule.get('description', 'Correlated Kill-Chain Alert')}"] += 1

        # Collect MITRE IDs from Wazuh rule metadata
        mitre_block = rule.get("mitre", {}) if isinstance(rule, dict) else {}
        mitre_ids = mitre_block.get("id", []) if isinstance(mitre_block, dict) else []
        if isinstance(mitre_ids, str):
            mitre_ids = [mitre_ids]
        for mid in mitre_ids:
            label = f"{mid} — {rule.get('description', 'Wazuh Alert')}"
            mitre_hits[label] += 1
            if len(alerts_sample) < 15:
                alerts_sample.append(
                    {
                        "mitre": str(mid),
                        "rule_id": rule_id,
                        "detail": str(rule.get("description", cmd or proc_name)),
                    }
                )

        # Heuristic MITRE detection for raw local Get-WinEvent exports
        if not mitre_ids:
            if proc_name.lower() in {"powershell.exe", "pwsh.exe"} and ENCODED_PS_RE.search(str(cmd)):
                mitre_hits["T1059.001 — Suspicious PowerShell Encoded Command"] += 1
            elif proc_name.lower() in {"certutil.exe", "mshta.exe", "rundll32.exe", "bitsadmin.exe"}:
                mitre_hits[f"T1218 — LOLBin Execution ({proc_name})"] += 1
            elif proc_name.lower() in RECON_PROCS:
                mitre_hits[f"T1033/T1087 — Reconnaissance Command ({proc_name})"] += 1
            if str(dest_port) in {"4444", "31337", "5555"}:
                mitre_hits[f"T1571 — Non-Standard Port Connection (:{dest_port})"] += 1

    return {
        "total_events": len(events),
        "top_processes": proc_counter.most_common(5),
        "top_lineage": lineage_counter.most_common(5),
        "top_dest_ips": ip_counter.most_common(5),
        "lolbins": lolbin_hits.most_common(10),
        "mitre_hits": mitre_hits.most_common(10),
        "kill_chains": kill_chain_hits.most_common(10),
        "alerts_sample": alerts_sample,
    }


def render_markdown(summary: dict[str, Any], source_label: str) -> str:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# Sysmon & Wazuh Security Triage Report",
        "",
        f"- **Generated:** {now_str}",
        f"- **Data Source:** `{source_label}`",
        f"- **Total Events Analyzed:** {summary['total_events']}",
        "",
        "## Top 5 Spawned Processes",
        "",
        "| Process | Event Count |",
        "| :--- | ---: |",
    ]
    if summary["top_processes"]:
        for proc, cnt in summary["top_processes"]:
            lines.append(f"| `{proc}` | {cnt} |")
    else:
        lines.append("| *(none recorded)* | 0 |")

    lines += [
        "",
        "## Top 5 Destination IPs",
        "",
        "| Destination IP (:Port) | Event Count |",
        "| :--- | ---: |",
    ]
    if summary["top_dest_ips"]:
        for ip, cnt in summary["top_dest_ips"]:
            lines.append(f"| `{ip}` | {cnt} |")
    else:
        lines.append("| *(none recorded)* | 0 |")

    lines += [
        "",
        "## Suspicious LOLBin Activity",
        "",
        "| Binary | Hits |",
        "| :--- | ---: |",
    ]
    if summary["lolbins"]:
        for binary, cnt in summary["lolbins"]:
            lines.append(f"| `{binary}` | {cnt} |")
    else:
        lines.append("| *(none detected)* | 0 |")

    lines += [
        "",
        "## Correlated Kill-Chain Incidents",
        "",
        "| Correlated Incident | Hits |",
        "| :--- | ---: |",
    ]
    if summary.get("kill_chains"):
        for incident, cnt in summary["kill_chains"]:
            lines.append(f"| {incident} | {cnt} |")
    else:
        lines.append("| *(no multi-stage kill chains detected)* | 0 |")

    lines += [
        "",
        "## Top 5 Parent -> Child Process Chains",
        "",
        "| Lineage (`Parent -> Child`) | Event Count |",
        "| :--- | ---: |",
    ]
    if summary.get("top_lineage"):
        for chain, cnt in summary["top_lineage"]:
            lines.append(f"| `{chain}` | {cnt} |")
    else:
        lines.append("| *(none recorded)* | 0 |")

    lines += [
        "",
        "## Matched MITRE ATT&CK Alerts",
        "",
        "| Technique & Signal | Hits |",
        "| :--- | ---: |",
    ]
    if summary["mitre_hits"]:
        for hit, cnt in summary["mitre_hits"]:
            lines.append(f"| {hit} | {cnt} |")
    else:
        lines.append("| *(no MITRE ATT&CK alerts matched)* | 0 |")

    lines.append("")
    return "\n".join(lines)


def print_terminal_summary(summary: dict[str, Any], report_path: Path) -> None:
    print("=" * 64)
    print("  SYSMON / WAZUH TRIAGE SUMMARY")
    print("=" * 64)
    print(f"Total Events Analyzed : {summary['total_events']}")
    print("\nTop 5 Processes:")
    for proc, cnt in summary["top_processes"] or [("(none)", 0)]:
        print(f"  - {proc}: {cnt}")
    print("\nTop 5 Parent -> Child Chains:")
    for chain, cnt in summary.get("top_lineage") or [("(none)", 0)]:
        print(f"  - {chain}: {cnt}")
    print("\nTop 5 Destination IPs:")
    for ip, cnt in summary["top_dest_ips"] or [("(none)", 0)]:
        print(f"  - {ip}: {cnt}")
    print("\nCorrelated Kill-Chain Incidents:")
    for incident, cnt in summary.get("kill_chains") or [("(none)", 0)]:
        print(f"  - {incident}: {cnt}")
    print("\nMatched MITRE ATT&CK Alerts:")
    for hit, cnt in summary["mitre_hits"] or [("(none)", 0)]:
        print(f"  - {hit}: {cnt}")
    print("=" * 64)
    print(f"Markdown report written to: {report_path}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Local Sysmon & Wazuh SIEM triage analytics CLI."
    )
    parser.add_argument(
        "--mode",
        choices=["api", "local"],
        required=True,
        help="Data source mode: 'api' (Wazuh Indexer) or 'local' (exported JSON).",
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="Path to local Sysmon JSON export (required for --mode local).",
    )
    parser.add_argument(
        "--url",
        default="https://localhost:9200/wazuh-alerts-*/_search",
        help="Wazuh Indexer search URL for --mode api.",
    )
    parser.add_argument(
        "--username",
        default=os.environ.get("INDEXER_USERNAME", "admin"),
        help="Wazuh Indexer username (default: INDEXER_USERNAME env or 'admin').",
    )
    parser.add_argument(
        "--password",
        default=os.environ.get("INDEXER_PASSWORD", "SecretPassword"),
        help="Wazuh Indexer password (default: INDEXER_PASSWORD env).",
    )
    parser.add_argument(
        "--size",
        type=int,
        default=500,
        help="Maximum alerts to fetch in --mode api (default: 500).",
    )
    parser.add_argument(
        "--verify-ssl",
        action="store_true",
        default=False,
        help="Enable TLS certificate verification (disabled by default for self-signed lab certs).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("report.md"),
        help="Output Markdown report path (default: report.md).",
    )

    args = parser.parse_args()

    try:
        if args.mode == "local":
            if not args.input:
                parser.error("--input is required when using --mode local")
            events = load_local_events(args.input)
            source_label = str(args.input)
        else:
            events = fetch_api_events(
                url=args.url,
                username=args.username,
                password=args.password,
                size=args.size,
                verify_ssl=args.verify_ssl,
            )
            source_label = args.url

        summary = analyze_events(events)
        md_content = render_markdown(summary, source_label)
        args.output.write_text(md_content, encoding="utf-8")
        print_terminal_summary(summary, args.output)
        return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
