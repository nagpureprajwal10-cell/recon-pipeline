# Automated Attack-Surface & Subdomain Takeover Recon Pipeline

A modular Python command-line reconnaissance tool that chains **Subfinder**, **httpx**, and **Nmap** to automate subdomain enumeration, live-host probing, dangling CNAME / subdomain takeover triage, and port discovery—exporting clean JSON and CSV outputs ready for Burp Suite testing.

## Features
- **Automated Subdomain Enumeration:** Uses `subfinder` to gather passive subdomains for an authorized target domain.
- **Live-Host & HTTP Fingerprinting:** Probes discovered hosts via `httpx` to capture status codes, page titles, and CNAME records.
- **Subdomain Takeover Triage:** Flags dangling CNAMEs and common unclaimed cloud-service fingerprints (GitHub Pages, AWS S3, Heroku, Fastly).
- **Port Enumeration:** Runs targeted fast port scans (`nmap -F --open`) on confirmed live hosts.
- **Structured Reporting:** Exports timestamped `.json` and `.csv` reports for quick triage and Burp Suite scope import.

## Prerequisites
Ensure the following tools are installed and available in your system `PATH` (Kali Linux / Ubuntu):
- Python 3.8+
- [Subfinder](https://github.com/projectdiscovery/subfinder)
- [httpx](https://github.com/projectdiscovery/httpx)
- [Nmap](https://nmap.org/)

## Usage
```bash
git clone [https://github.com/nagpureprajwal10-cell/recon-pipeline.git](https://github.com/nagpureprajwal10-cell/recon-pipeline.git)
cd recon-pipeline
python3 recon_pipeline.py -d example.com -o reports
```

## Demo Output
![Recon Pipeline Terminal Output](demo_output.png)
![Recon Pipeline Terminal Output](demo_output_subdomain.png)

## Disclaimer
This tool is built strictly for educational purposes and authorized security testing / bug bounty reconnaissance. Never scan targets without explicit permission.
