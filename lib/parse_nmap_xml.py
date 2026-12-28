#!/usr/bin/env python3
"""
parse_nmap_xml.py - extract open ports/services from an nmap XML scan.

Output: TSV to stdout, one line per (host, port):
  ip<TAB>port<TAB>proto<TAB>service<TAB>product<TAB>version

Only hosts that are up and ports that are 'open' are emitted.
"""
import sys
import xml.etree.ElementTree as ET


def main():
    if len(sys.argv) != 2:
        print("Usage: parse_nmap_xml.py <nmap_output.xml>", file=sys.stderr)
        sys.exit(1)

    xml_path = sys.argv[1]
    try:
        tree = ET.parse(xml_path)
    except Exception as e:
        print(f"[!] Failed to parse {xml_path}: {e}", file=sys.stderr)
        sys.exit(0)  # don't hard-fail the whole run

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

        ports_el = host.find("ports")
        if ports_el is None:
            continue

        for port in ports_el.findall("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = port.get("portid")
            proto = port.get("protocol")
            svc = port.find("service")
            service = product = version = ""
            if svc is not None:
                service = svc.get("name", "") or ""
                product = svc.get("product", "") or ""
                version = svc.get("version", "") or ""
            # tab-safe (strip any stray tabs/newlines from banners)
            def clean(s):
                return (s or "").replace("\t", " ").replace("\n", " ").strip()
            print(f"{ip}\t{portid}\t{proto}\t{clean(service)}\t{clean(product)}\t{clean(version)}")


if __name__ == "__main__":
    main()
