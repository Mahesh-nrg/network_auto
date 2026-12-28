# network_auto

Bash + Python automation for authorized internal network penetration testing
with `nmap`. Feed it a list of CIDRs/IPs, pick a mode, and it drives the whole
recon -> deep scan -> service enumeration -> Excel report pipeline for you,
with live progress, resumability, and resource guardrails baked in.

> **Authorized testing only.** Run this exclusively against networks/IP ranges
> you are contracted or explicitly authorized to test. Nothing here replaces
> a scope-of-work and written permission.

## What it does

For every CIDR/IP in your target list, in parallel:

1. **Host discovery + full TCP port scan** — `nmap -p- -Pn -sC -sV` (or a
   fast recon pass, see modes below), with live `--stats-every` progress
   streamed to your terminal and to disk.
2. **CVE / exploit mapping** — `nmap --script vulners` (online, vulners.com)
   and `searchsploit --nmap` (offline exploit-db cross-reference).
3. **Per-service enumeration**, dispatched by the service nmap actually
   found open — nothing runs blind:
   - **http/https** — whatweb, nikto, gobuster/ffuf directory brute force,
     sslscan/testssl
   - **smb/netbios** — enum4linux, smbclient null-session, crackmapexec/nxc
     (null-session/anonymous only by default)
   - **ftp** — nmap ftp-anon / banner scripts
   - **ssh** — nmap ssh2-enum-algos/ssh-auth-methods, **ssh-audit**
   - **snmp** — onesixtyone, snmp-check (public/private/community only)
   - **rdp** — nmap rdp-enum-encryption, crackmapexec rdp
   - **mssql/mysql/postgresql/oracle** — nmap `*-info` / empty-password
     scripts only
   - **dns** — dig/dnsrecon AXFR attempt
   - **telnet** — banner grab
   - **ldap** — anonymous bind + rootDSE
4. **One consolidated Excel workbook**, one sheet per CIDR, with IP / port /
   service / version / CVE hits / NSE findings / evidence file paths.

All of this is pure shell + nmap + standard pentest tooling + Python
(`openpyxl`/`xlsxwriter` for the report). **No AI/LLM is involved in the scan
or the report** — everything is deterministic, reproducible, and grep-able.

## Credential brute-forcing is OFF by default

Hydra against smb/ftp/ssh/rdp/mssql/mysql/postgres/telnet, plus nmap's
`pgsql-brute` and `oracle-sid-brute`, are **all gated behind `--brute`**.
Without that flag, nothing in this tool guesses or tries credentials — only
banner grabs, anonymous/null-session checks, and empty-password probes run.

## Scan modes

- **Full (default)** — the complete pipeline described above: `-p-` across
  all 65535 ports, `-sC -sV`, vuln/vulners NSE, searchsploit, every
  per-service enum module.
- **`--enum` (fast recon, default sub-mode)** — per CIDR: a quick host
  discovery ping sweep to find live IPs, then `nmap -sV --top-ports N`
  (default 1000, `--enum-ports N` to change it) on just the live hosts. No
  `-p-`, no vuln/vulners NSE, no per-service deep enum, no brute. Produces
  its own Excel report (`Enum_Report_<timestamp>.xlsx`): one sheet per CIDR
  listing every live IP and what's open on it. Use this first to see what's
  actually reachable before committing to a full scan.
- **`--enum --deep`** — same live-host discovery first, then routes into the
  full pipeline (`-p- -Pn -sC -sV` + vuln/vulners + full per-service enum)
  under the `--enum` framing/naming, for when you want the deep scan but
  scripted the same way as your recon pass.

## Live progress, resume, and resource limits

- Every nmap run and every sub-tool streams its output live to the console
  (prefixed with its tag) **and** to its own log file on disk in real time —
  nothing is silent, nothing is lost if you have to walk away.
- `tail -f <out_dir>/logs/<log-name>.log` for the full stream,
  `watch -n2 ./lib/dashboard.sh <out_dir>` for a live status table across
  all CIDRs, or just `cat <out_dir>/logs/dashboard_snapshot.txt` for a
  one-shot snapshot.
- `--resume`: safe to Ctrl-C a big scope and re-launch the exact same
  command later — any nmap scan or sub-tool step that already completed is
  skipped (checked via on-disk completion markers and nmap's own
  `Nmap done at` footer).
- A background watchdog (`--cpu-cap`, `--mem-cap`, default 75%/85%) pauses
  (SIGSTOP) heavy scanner processes when usage crosses the cap and resumes
  them (SIGCONT) once it drops back down, and `--cores N` hard-pins every
  heavy tool process to N CPU cores via `taskset` — a real cap, not just
  reactive throttling. Good for running this on a laptop you still need to
  use for other things.

## Requirements

- `nmap`, `searchsploit` (exploitdb), `gobuster`, `ffuf`, `nikto`,
  `enum4linux`, `smbclient`, `crackmapexec`/`nxc`, `sslscan`, `testssl.sh`,
  `onesixtyone`, `snmp-check`, `whatweb`, `ssh-audit`, `dig`, `dnsrecon`,
  `ldapsearch`, `xmllint`, `jq`
- `hydra` (only needed if you pass `--brute`)
- Python 3 with `openpyxl` and `xlsxwriter` (`pip install openpyxl
  xlsxwriter`)

All of the above ship by default on Kali Linux. On other distros, install
what's missing with your package manager / pip.

## Usage

```bash
# One CIDR/IP per line, '#' comments allowed
cp targets/example_subnets.txt targets/my_scope.txt
$EDITOR targets/my_scope.txt

./pentest_auto.sh -t targets/my_scope.txt
```

Run `./pentest_auto.sh -h` for the full option reference — every flag is
documented there with grouped sections (output naming, scan mode,
speed/tuning, parallelism/resource limits, service enum toggles, credential
brute-force opt-in, resume) and a dozen example invocations covering the
common cases:

```bash
# Fast recon first: what's alive and listening, before a deep scan
./pentest_auto.sh -t targets/my_scope.txt -o results/enum_pass -y --enum

# Deep recon via the --enum framing (full pipeline, same naming)
./pentest_auto.sh -t targets/my_scope.txt -o results/enum_deep -y --enum --deep

# Full scan, non-interactive (cron/background-safe), 6-core cap
./pentest_auto.sh -t targets/my_scope.txt -o results/full -y --fast --cores 6

# Resume a scan that was Ctrl-C'd or crashed partway through
./pentest_auto.sh -t targets/my_scope.txt -o results/full -y --resume

# Full scan + explicit credential brute-forcing (only with client authorization)
./pentest_auto.sh -t targets/my_scope.txt -o results/full -y --brute
```

## Layout

```
pentest_auto.sh              Main orchestrator: arg parsing, output naming,
                              preflight checks, parallel dispatch, final
                              Excel build
lib/common.sh                Logging, resumable/live-streamed command runner,
                              nmap live-progress driver, scan_cidr/enum_cidr
lib/service_enum.sh          Per-service enumeration modules, brute-force
                              gating
lib/watchdog.sh              CPU/RAM reactive guardrail (SIGSTOP/SIGCONT)
lib/dashboard.sh             Live multi-CIDR status table
lib/parse_nmap_xml.py        nmap XML -> host/port/service TSV
lib/build_report.py          Full-scan Excel report builder (CVE/NSE/evidence)
lib/build_enum_report.py     --enum mode Excel report builder (live IPs/ports)
targets/example_subnets.txt  Example target list format
```

## License

MIT — see [LICENSE](LICENSE).
