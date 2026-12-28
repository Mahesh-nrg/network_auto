#!/usr/bin/env python3
"""
build_enum_report.py - Excel report for --enum (fast recon) mode.

For each CIDR, one sheet listing: every live IP found by host discovery, and
the services/ports discovered on it by the quick top-ports scan. Hosts with
no open ports still get a row (marked "no open ports in scanned range") so
the live-host list is complete even when a host filters all probed ports.

No AI/LLM - pure parsing of nmap -sn (grepable) + nmap -sV --top-ports (XML).
"""
import argparse
import os
import sys
import xml.etree.ElementTree as ET

import xlsxwriter


def cidr_tag(cidr: str) -> str:
    return cidr.replace("/", "_")


def parse_live_ips(gnmap_path):
    ips = []
    if not os.path.isfile(gnmap_path):
        return ips
    with open(gnmap_path, errors="ignore") as f:
        for line in f:
            if "Status: Up" in line:
                parts = line.split()
                # Format: Host: <ip> (<hostname>)  Status: Up
                if len(parts) >= 2:
                    ips.append(parts[1])
    return ips


def parse_services_xml(xml_path):
    """Returns dict: ip -> list of (port, proto, state, service, product, version)"""
    result = {}
    if not os.path.isfile(xml_path):
        return result
    try:
        tree = ET.parse(xml_path)
    except Exception as e:
        print(f"[!] Failed parsing {xml_path}: {e}", file=sys.stderr)
        return result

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

        rows = []
        ports_el = host.find("ports")
        if ports_el is not None:
            for port in ports_el.findall("port"):
                state_el = port.find("state")
                state = state_el.get("state") if state_el is not None else ""
                if state != "open":
                    continue
                portid = port.get("portid")
                proto = port.get("protocol")
                svc = port.find("service")
                service = product = version = ""
                if svc is not None:
                    service = svc.get("name", "") or ""
                    product = svc.get("product", "") or ""
                    version = svc.get("version", "") or ""
                rows.append((portid, proto, state, service, product, version))
        result[ip] = rows
    return result


def build_sheet(workbook, cidr, raw_dir, formats):
    tag = cidr_tag(cidr)
    cidr_raw = os.path.join(raw_dir, tag)
    gnmap_path = os.path.join(cidr_raw, "enum_livehosts.gnmap")
    xml_path = os.path.join(cidr_raw, "enum_services.xml")

    sheet_name = cidr.replace("/", "-")[:31]
    ws = workbook.add_worksheet(sheet_name)

    headers = ["IP", "Port", "Proto", "State", "Service", "Product", "Version"]
    for col, h in enumerate(headers):
        ws.write(0, col, h, formats["header"])
    widths = [16, 8, 8, 8, 14, 22, 16]
    for col, w in enumerate(widths):
        ws.set_column(col, col, w)

    live_ips = parse_live_ips(gnmap_path)
    services = parse_services_xml(xml_path)

    if not live_ips:
        ws.write(1, 0, f"No live hosts found in {cidr} (--enum discovery scan).", formats["warn"])
        return 0, 0

    row_idx = 1
    port_rows = 0
    for ip in sorted(live_ips, key=lambda x: tuple(int(p) for p in x.split("."))if x.count(".") == 3 else (0,)):
        rows = services.get(ip, [])
        if not rows:
            ws.write(row_idx, 0, ip)
            ws.write(row_idx, 1, "-")
            ws.write(row_idx, 2, "-")
            ws.write(row_idx, 3, "up (no open ports in scanned top-ports range)", formats["warn"])
            row_idx += 1
            continue
        for (port, proto, state, service, product, version) in rows:
            ws.write(row_idx, 0, ip)
            ws.write(row_idx, 1, port)
            ws.write(row_idx, 2, proto)
            ws.write(row_idx, 3, state)
            ws.write(row_idx, 4, service)
            ws.write(row_idx, 5, product)
            ws.write(row_idx, 6, version)
            row_idx += 1
            port_rows += 1

    return len(live_ips), port_rows


def build_summary_sheet(workbook, cidrs, stats, formats):
    ws = workbook.add_worksheet("Summary")
    headers = ["CIDR", "Live Hosts", "Open Port Rows", "Sheet"]
    for col, h in enumerate(headers):
        ws.write(0, col, h, formats["header"])
    ws.set_column(0, 0, 20)
    ws.set_column(1, 2, 16)
    ws.set_column(3, 3, 20)
    for i, cidr in enumerate(cidrs, start=1):
        live, ports = stats.get(cidr, (0, 0))
        ws.write(i, 0, cidr)
        ws.write(i, 1, live)
        ws.write(i, 2, ports)
        ws.write(i, 3, cidr.replace("/", "-")[:31])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw-dir", required=True)
    ap.add_argument("--targets", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with open(args.targets) as f:
        cidrs = [l.strip() for l in f if l.strip()]

    workbook = xlsxwriter.Workbook(args.out)
    formats = {
        "header": workbook.add_format({"bold": True, "bg_color": "#305496", "font_color": "white", "border": 1}),
        "warn": workbook.add_format({"bg_color": "#FFEB9C", "font_color": "#9C6500"}),
    }

    stats = {}
    for cidr in cidrs:
        live, ports = build_sheet(workbook, cidr, args.raw_dir, formats)
        stats[cidr] = (live, ports)
        print(f"[+] Sheet built for {cidr}: {live} live host(s), {ports} open port row(s)")

    build_summary_sheet(workbook, cidrs, stats, formats)
    workbook.worksheets_objs.insert(0, workbook.worksheets_objs.pop())

    workbook.close()
    print(f"[+] Enum workbook written: {args.out}")


if __name__ == "__main__":
    main()
