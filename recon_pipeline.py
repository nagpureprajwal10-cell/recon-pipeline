#!/usr/bin/env python3
"""
Automated Attack-Surface & Subdomain Takeover Recon Pipeline
Chains Subfinder, httpx, and Nmap to enumerate subdomains, probe live hosts,
flag dangling CNAME records, and export structured JSON/CSV reports.
"""

import argparse
import csv
import json
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

TAKEOVER_FINGERPRINTS = [
    "There isn't a GitHub Pages site here",
    "NoSuchBucket",
    "Heroku | No such app",
    "Sorry, this shop is currently unavailable",
    "Fastly error: unknown domain",
]


def check_dependencies(tools):
    missing = [tool for tool in tools if shutil.which(tool) is None]
    if missing:
        raise EnvironmentError(f"Missing required tools in PATH: {', '.join(missing)}")


def run_command(cmd):
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return result.stdout.splitlines()


def run_subfinder(domain):
    print(f"[+] Enumerating subdomains for {domain}...")
    return sorted(set(run_command(["subfinder", "-d", domain, "-silent"])))


def run_httpx(subdomains_file):
    print("[+] Probing live hosts, status codes, titles, and CNAME records...")
    cmd = [
        "httpx",
        "-l", str(subdomains_file),
        "-silent",
        "-json",
        "-title",
        "-status-code",
        "-cname",
    ]
    live_hosts = []
    for line in run_command(cmd):
        if line.strip():
            data = json.loads(line)
            body_preview = json.dumps(data)
            takeover_flag = any(fp.lower() in body_preview.lower() for fp in TAKEOVER_FINGERPRINTS)
            live_hosts.append({
                "url": data.get("url", ""),
                "host": data.get("host", ""),
                "status_code": data.get("status_code", ""),
                "title": data.get("title", ""),
                "cname": ",".join(data.get("cname", [])) if isinstance(data.get("cname"), list) else data.get("cname", ""),
                "potential_takeover": takeover_flag,
            })
    return live_hosts


def run_nmap(hosts):
    print("[+] Running fast Nmap top-ports scan on live hosts...")
    results = {}
    for host in hosts:
        output = run_command(["nmap", "-F", "--open", "-T4", host])
        open_ports = [line.strip() for line in output if "/tcp" in line and "open" in line]
        results[host] = "; ".join(open_ports) if open_ports else "None detected"
    return results


def export_reports(records, output_dir, domain):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = output_dir / f"{domain}_recon_{timestamp}.json"
    csv_path = output_dir / f"{domain}_recon_{timestamp}.csv"

    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(records, jf, indent=2)

    if records:
        with open(csv_path, "w", newline="", encoding="utf-8") as cf:
            writer = csv.DictWriter(cf, fieldnames=records[0].keys())
            writer.writeheader()
            writer.writerows(records)

    print(f"[✓] Reports saved to:\n    - {json_path}\n    - {csv_path}")


def main():
    parser = argparse.ArgumentParser(description="Automated Attack-Surface & Subdomain Takeover Recon Pipeline")
    parser.add_argument("-d", "--domain", required=True, help="Target root domain (authorized scope only)")
    parser.add_argument("-o", "--output", default="reports", help="Directory to store JSON/CSV reports")
    args = parser.parse_args()

    check_dependencies(["subfinder", "httpx", "nmap"])

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    subdomains = run_subfinder(args.domain)
    subdomains_file = output_dir / f"{args.domain}_subdomains.txt"
    subdomains_file.write_text("\n".join(subdomains), encoding="utf-8")
    print(f"[+] Found {len(subdomains)} unique subdomains.")

    live_records = run_httpx(subdomains_file)
    unique_hosts = sorted({item["host"] for item in live_records if item["host"]})
    port_map = run_nmap(unique_hosts)

    for record in live_records:
        record["open_ports"] = port_map.get(record["host"], "N/A")

    export_reports(live_records, output_dir, args.domain)


if __name__ == "__main__":
    main()
