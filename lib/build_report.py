#!/usr/bin/env python3
"""
build_report.py - Consolidate all raw scan output into ONE Excel workbook,
one sheet per CIDR, one row per host:port, with CVE/vuln hits and evidence
file paths for everything service_enum.sh produced.

No AI / LLM involved - purely parses nmap XML + tool text logs with regex.
"""
import argparse
import os
import re
import sys
import xml.etree.ElementTree as ET

import xlsxwriter

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


def cidr_tag(cidr: str) -> str:
    return cidr.replace("/", "_")


def parse_nmap_hosts(xml_path):
    """Returns list of dicts: ip, port, proto, service, product, version, state,
    script_output (concat of all NSE script outputs for that port, incl vulners/vuln cat)."""
    rows = []
    if not os.path.isfile(xml_path):
        return rows
    try:
        tree = ET.parse(xml_path)
    except Exception as e:
        print(f"[!] Failed parsing {xml_path}: {e}", file=sys.stderr)
        return rows

    root = tree.getroot()
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        ip = None
        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr")
                break
        if not ip:
            continue

        hostnames = []
        hn_el = host.find("hostnames")
        if hn_el is not None:
            for hn in hn_el.findall("hostname"):
                if hn.get("name"):
                    hostnames.append(hn.get("name"))

        ports_el = host.find("ports")
        if ports_el is None:
            continue

        for port in ports_el.findall("port"):
            state_el = port.find("state")
            state = state_el.get("state") if state_el is not None else ""
            portid = port.get("portid")
            proto = port.get("protocol")
            svc = port.find("service")
            service = product = version = extrainfo = ""
            if svc is not None:
                service = svc.get("name", "") or ""
                product = svc.get("product", "") or ""
                version = svc.get("version", "") or ""
                extrainfo = svc.get("extrainfo", "") or ""

            script_outputs = []
            for script in port.findall("script"):
                sid = script.get("id", "")
                out = script.get("output", "") or ""
                script_outputs.append(f"[{sid}] {out}")
            script_blob = "\n".join(script_outputs)

            rows.append({
                "ip": ip,
                "hostnames": ";".join(hostnames),
                "port": portid,
                "proto": proto,
                "state": state,
                "service": service,
                "product": product,
                "version": version,
                "extrainfo": extrainfo,
                "script_blob": script_blob,
            })

        # Also capture host-level (non-port) script output e.g. smb-os-discovery at hostscript
        hostscript_el = host.find("hostscript")
        if hostscript_el is not None:
            for script in hostscript_el.findall("script"):
                sid = script.get("id", "")
                out = script.get("output", "") or ""
                rows.append({
                    "ip": ip,
                    "hostnames": ";".join(hostnames),
                    "port": "-",
                    "proto": "host-script",
                    "state": "n/a",
                    "service": sid,
                    "product": "",
                    "version": "",
                    "extrainfo": "",
                    "script_blob": f"[{sid}] {out}",
                })
    return rows


def extract_cves(text: str):
    if not text:
        return []
    return sorted(set(CVE_RE.findall(text)))


def parse_searchsploit(log_path):
    """searchsploit --nmap output: text report with per-service title->exploit matches.
    Returns raw text (we embed it per-CIDR in a dedicated column reference)."""
    if not os.path.isfile(log_path):
        return ""
    try:
        with open(log_path, "r", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""


def list_evidence_files(hostdir):
    if not os.path.isdir(hostdir):
        return []
    return sorted(os.listdir(hostdir))


def build_sheet(workbook, cidr, raw_dir, formats):
    tag = cidr_tag(cidr)
    cidr_raw = os.path.join(raw_dir, tag)
    xml_path = os.path.join(cidr_raw, "nmap_full.xml")
    searchsploit_log = os.path.join(cidr_raw, "searchsploit.log")

    sheet_name = cidr.replace("/", "-")[:31]  # Excel sheet name limit
    ws = workbook.add_worksheet(sheet_name)

    headers = [
        "IP", "Hostnames", "Port", "Proto", "State", "Service", "Product",
        "Version", "Extra Info", "CVE Hits (vulners/vuln NSE)",
        "NSE Script Findings (truncated)", "Evidence Files (relative to raw dir)"
    ]
    for col, h in enumerate(headers):
        ws.write(0, col, h, formats["header"])

    widths = [16, 22, 7, 7, 8, 14, 20, 14, 20, 28, 60, 40]
    for col, w in enumerate(widths):
        ws.set_column(col, col, w)

    rows = parse_nmap_hosts(xml_path)

    if not rows:
        ws.write(1, 0, f"No live hosts / open ports found for {cidr} (or scan not run / XML missing).", formats["warn"])
        return 0

    sst_text = parse_searchsploit(searchsploit_log)

    row_idx = 1
    for r in rows:
        cves = extract_cves(r["script_blob"])
        cve_str = ", ".join(cves) if cves else ""

        hostdir = os.path.join(cidr_raw, f"host_{r['ip']}")
        evidence = list_evidence_files(hostdir)
        evidence_str = "; ".join(evidence) if evidence else ""

        findings = r["script_blob"].strip()
        if len(findings) > 3000:
            findings = findings[:3000] + "... [TRUNCATED - see raw XML/log]"

        ws.write(row_idx, 0, r["ip"])
        ws.write(row_idx, 1, r["hostnames"])
        ws.write(row_idx, 2, r["port"])
        ws.write(row_idx, 3, r["proto"])
        ws.write(row_idx, 4, r["state"])
        ws.write(row_idx, 5, r["service"])
        ws.write(row_idx, 6, r["product"])
        ws.write(row_idx, 7, r["version"])
        ws.write(row_idx, 8, r["extrainfo"])
        if cve_str:
            ws.write(row_idx, 9, cve_str, formats["vuln"])
        else:
            ws.write(row_idx, 9, "")
        ws.write(row_idx, 10, findings, formats["wrap"])
        ws.write(row_idx, 11, evidence_str, formats["wrap"])
        row_idx += 1

    # Append a trailing block with the raw searchsploit --nmap cross-reference text
    if sst_text.strip():
        row_idx += 1
        ws.write(row_idx, 0, "searchsploit --nmap cross-reference (offline exploit-db):", formats["header"])
        row_idx += 1
        chunk = sst_text.strip()
        if len(chunk) > 30000:
            chunk = chunk[:30000] + "\n...[TRUNCATED - see searchsploit.log]"
        ws.merge_range(row_idx, 0, row_idx, 11, chunk, formats["wrap"])

    return len(rows)


def build_summary_sheet(workbook, cidrs, raw_dir, stats, formats):
    ws = workbook.add_worksheet("Summary")
    headers = ["CIDR", "Open Port Rows Found", "Sheet"]
    for col, h in enumerate(headers):
        ws.write(0, col, h, formats["header"])
    ws.set_column(0, 0, 20)
    ws.set_column(1, 1, 22)
    ws.set_column(2, 2, 20)
    for i, cidr in enumerate(cidrs, start=1):
        ws.write(i, 0, cidr)
        ws.write(i, 1, stats.get(cidr, 0))
        ws.write(i, 2, cidr.replace("/", "-")[:31])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw-dir", required=True, help="OUT_DIR/raw directory produced by pentest_auto.sh")
    ap.add_argument("--targets", required=True, help="cleaned targets file, one CIDR per line")
    ap.add_argument("--out", required=True, help="output .xlsx path")
    args = ap.parse_args()

    with open(args.targets) as f:
        cidrs = [l.strip() for l in f if l.strip()]

    workbook = xlsxwriter.Workbook(args.out)
    formats = {
        "header": workbook.add_format({"bold": True, "bg_color": "#305496", "font_color": "white", "border": 1}),
        "wrap": workbook.add_format({"text_wrap": True, "valign": "top"}),
        "vuln": workbook.add_format({"bg_color": "#FFC7CE", "font_color": "#9C0006", "text_wrap": True}),
        "warn": workbook.add_format({"bg_color": "#FFEB9C", "font_color": "#9C6500"}),
    }

    stats = {}
    for cidr in cidrs:
        n = build_sheet(workbook, cidr, args.raw_dir, formats)
        stats[cidr] = n
        print(f"[+] Sheet built for {cidr}: {n} port-rows")

    build_summary_sheet(workbook, cidrs, args.raw_dir, stats, formats)
    # Reorder: put Summary first
    workbook.worksheets_objs.insert(0, workbook.worksheets_objs.pop())

    workbook.close()
    print(f"[+] Workbook written: {args.out}")


if __name__ == "__main__":
    main()
