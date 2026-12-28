#!/usr/bin/env bash
################################################################################
# common.sh - shared helpers: logging, resumable command runner, live nmap
# progress streaming, status tracking, and the per-CIDR scan driver.
################################################################################

# ------------------------------- Logging --------------------------------------
log() {
  local lvl="$1"; shift
  local ts; ts="$(date '+%Y-%m-%d %H:%M:%S')"
  echo "[$ts] [$lvl] $*" | tee -a "${LOG:-${OUT_DIR}/logs/run.log}" >&2
}

# ------------------------------- Status tracking (grepable, for live dashboard)
# One line appended per state change to logs/status.log (grepable, append-only,
# flock-serialized so parallel workers don't interleave/corrupt lines), PLUS
# one small per-CIDR "current state" file under status/<tag>.status that the
# dashboard reads for the live table.
update_status() {
  local tag="$1" stage="$2" detail="$3"
  local ts; ts="$(date '+%Y-%m-%d %H:%M:%S')"
  mkdir -p "${OUT_DIR}/status"
  {
    flock -w 2 200 || true
    echo -e "${ts}\t${tag}\t${stage}\t${detail}" >> "${OUT_DIR}/logs/status.log"
  } 200>>"${OUT_DIR}/logs/.status.lock"
  echo -e "${stage}\t${detail}\t${ts}" > "${OUT_DIR}/status/${tag}.status"
}

# ------------------------------- Resumable, live-streamed command runner ------
# run_cmd <logfile> <tag> <cmd...>
#   - Streams stdout/stderr live to the console (prefixed "[tag]") AND appends
#     to logfile, so progress is visible in real time and safely on disk.
#   - If --resume is set and logfile already ends with the completion marker
#     from a prior successful run, the command is skipped entirely.
#   - Never aborts the overall run on a tool failure/non-zero exit.
COMPLETE_MARKER="##PENTEST_AUTO_CMD_COMPLETE##"

run_cmd() {
  local logfile="$1"; local tag="$2"; shift 2

  if [[ "${RESUME}" -eq 1 && -f "$logfile" ]] && tail -n 5 "$logfile" 2>/dev/null | grep -q "$COMPLETE_MARKER"; then
    log "INFO" "[$tag] --resume: already completed, skipping: $*"
    return 0
  fi

  local tsp; tsp="$(taskset_prefix)"
  log "CMD" "[$tag] ${tsp:+$tsp }$*  (-> $logfile)"
  : > "$logfile.partial" 2>/dev/null || true

  # stdbuf keeps output line-buffered through the pipe so live tee isn't batchy
  # shellcheck disable=SC2086
  stdbuf -oL -eL $tsp timeout 20m "$@" 2>&1 | while IFS= read -r line; do
    echo "[$tag] $line"
    echo "$line" >> "$logfile.partial"
  done
  local rc=${PIPESTATUS[0]}

  mv -f "$logfile.partial" "$logfile" 2>/dev/null || true
  if [[ $rc -eq 0 ]]; then
    echo "$COMPLETE_MARKER rc=0 $(date '+%Y-%m-%d %H:%M:%S')" >> "$logfile"
  else
    log "WARN" "[$tag] Command exited rc=$rc: $* (see $logfile)"
    echo "$COMPLETE_MARKER rc=$rc $(date '+%Y-%m-%d %H:%M:%S')" >> "$logfile"  # still mark done so --resume won't loop forever on a tool that's just absent/broken
  fi
  return 0
}

cidr_tag() { echo "$1" | tr '/' '_'; }

# ------------------------------- Core pinning ---------------------------------
# taskset_prefix echoes "taskset -c 0-N " when CORES_LIMIT < total cores and
# taskset is available, else nothing. Prepend to any heavy command so the
# WHOLE run (nmap, hydra, gobuster, searchsploit, etc.) is hard-pinned to that
# many cores - a real cap, unlike the watchdog's reactive SIGSTOP/CONT.
taskset_prefix() {
  local total="${TOTAL_CORES:-$(nproc 2>/dev/null || echo 4)}"
  local limit="${CORES_LIMIT:-$total}"
  if command -v taskset >/dev/null 2>&1 && [[ "$limit" -lt "$total" ]]; then
    echo "taskset -c 0-$((limit - 1))"
  fi
}

################################################################################
# run_nmap_with_progress <cidr> <tag> <rawdir>
#   Runs the full -p- -Pn -sC -sV (+vuln scripts) scan with --stats-every so
#   nmap prints periodic percent-complete lines; we tail those live to the
#   console + status file (same trick nmapAutomator uses), instead of staring
#   at a silent terminal for a 65535-port scan.
################################################################################
run_nmap_with_progress() {
  local cidr="$1" tag="$2" rawdir="$3"
  local xml_out="${rawdir}/nmap_full.xml"
  local nmap_out="${rawdir}/nmap_full.nmap"
  local nmap_log="${rawdir}/nmap_full.log"

  # Resume: a prior run is considered COMPLETE only if nmap itself printed
  # its final "Nmap done at" footer - a killed/partial run will not have it,
  # so --resume correctly re-runs (nmap --resume could be layered in later
  # for huge /16s, but XML-restart is simpler and safe for /24-/29 scopes).
  if [[ "${RESUME}" -eq 1 && -s "$xml_out" ]] && grep -q "Nmap done at" "$nmap_out" 2>/dev/null; then
    log "INFO" "[$tag] --resume: nmap scan already completed, reusing existing XML."
    update_status "$tag" "DONE" "nmap scan (resumed, reused prior result)"
    return 0
  fi

  local vuln_scripts="default,vuln"
  [[ "${DO_VULNERS}" -eq 1 ]] && vuln_scripts="default,vuln,vulners"

  update_status "$tag" "RUNNING" "nmap -p- -Pn -sC -sV (0% - starting)"
  local tsp; tsp="$(taskset_prefix)"
  log "INFO" "[$tag] Starting full TCP port scan: ${tsp:+$tsp }nmap -p- -Pn -sC -sV --script $vuln_scripts $cidr"

  # shellcheck disable=SC2086
  stdbuf -oL -eL $tsp nmap -p- -Pn -sC -sV \
      --script "$vuln_scripts" \
      "$TIMING" --min-rate "$MIN_RATE" --max-retries "$MAX_RETRIES" \
      --host-timeout "$HOST_TIMEOUT" --stats-every 10s \
      -oA "${rawdir}/nmap_full" \
      "$cidr" > "${nmap_log}.live" 2>&1 &
  local nmap_pid=$!

  # Live-tail the stats lines until nmap exits
  while kill -0 "$nmap_pid" 2>/dev/null; do
    local statline
    statline="$(tail -n 20 "${nmap_log}.live" 2>/dev/null | grep -E 'About [0-9.]+% done|Stats:' | tail -n 1)"
    if [[ -n "$statline" ]]; then
      echo "[$tag] $statline"
      update_status "$tag" "RUNNING" "nmap: ${statline}"
    fi
    sleep 8
  done
  wait "$nmap_pid"
  local rc=$?
  cat "${nmap_log}.live" >> "$nmap_log" 2>/dev/null
  rm -f "${nmap_log}.live"

  if [[ $rc -ne 0 ]]; then
    log "WARN" "[$tag] nmap full scan exited rc=$rc (partial results may exist in $xml_out)"
    update_status "$tag" "WARN" "nmap exited rc=$rc"
  else
    log "INFO" "[$tag] Full TCP port scan complete."
    update_status "$tag" "DONE" "nmap scan complete"
  fi
  return 0
}

################################################################################
# enum_cidr <cidr>
#   Fast recon mode (--enum): list live hosts in the CIDR + a quick service
#   scan (top ports, no full -p-/NSE-vuln/brute pipeline), for a quick
#   "what's alive and what's listening" pass before committing to a full run.
################################################################################
enum_cidr() {
  local cidr="$1"
  local tag; tag="$(cidr_tag "$cidr")"
  local rawdir="${OUT_DIR}/raw/${tag}"
  mkdir -p "$rawdir"

  local live_out="${rawdir}/enum_livehosts.gnmap"
  local xml_out="${rawdir}/enum_services.xml"
  local nmap_out="${rawdir}/enum_services.nmap"
  local nmap_log="${rawdir}/enum_services.log"

  if [[ "${RESUME}" -eq 1 && -s "$xml_out" ]] && grep -q "Nmap done at" "$nmap_out" 2>/dev/null; then
    log "INFO" "[$tag] --resume: enum scan already completed, reusing existing XML."
    update_status "$tag" "DONE" "enum scan (resumed, reused prior result)"
    return 0
  fi

  local tsp; tsp="$(taskset_prefix)"

  # Step 1: host discovery - list which IPs in the CIDR are actually alive.
  update_status "$tag" "RUNNING" "enum: host discovery (-sn)"
  log "INFO" "[$tag] --enum: discovering live hosts: ${tsp:+$tsp }nmap -sn $cidr"
  # shellcheck disable=SC2086
  stdbuf -oL -eL $tsp nmap -sn -PE -PS21,22,23,25,80,135,139,443,445,3389,8080 -PA80,443 \
      "$TIMING" --max-retries "$MAX_RETRIES" \
      -oG "${live_out}" \
      "$cidr" > "${nmap_log}.discovery" 2>&1
  local live_count
  live_count=$(grep -c "Status: Up" "$live_out" 2>/dev/null || echo 0)
  log "INFO" "[$tag] --enum: $live_count live host(s) found in $cidr."

  if [[ "$live_count" -eq 0 ]]; then
    log "INFO" "[$tag] --enum: no live hosts responded; skipping service scan for this CIDR."
    update_status "$tag" "DONE" "enum: 0 live hosts"
    : > "${rawdir}/enum_hostports.tsv"
    return 0
  fi

  local live_ips_file="${rawdir}/enum_live_ips.txt"
  grep "Status: Up" "$live_out" | awk '{print $2}' > "$live_ips_file"

  # Step 2: quick service scan on the live hosts only - top 1000 ports + -sV,
  # no -p- (all 65535), no vuln/vulners NSE, no brute - this is recon, not the
  # full deep-dive pipeline.
  update_status "$tag" "RUNNING" "enum: service scan (top-ports) on $live_count host(s)"
  log "INFO" "[$tag] --enum: quick service scan: ${tsp:+$tsp }nmap -sV --top-ports ${ENUM_TOP_PORTS} -Pn -iL $live_ips_file"

  # shellcheck disable=SC2086
  stdbuf -oL -eL $tsp nmap -sV --top-ports "${ENUM_TOP_PORTS}" -Pn \
      "$TIMING" --max-retries "$MAX_RETRIES" --host-timeout "$HOST_TIMEOUT" --stats-every 10s \
      -iL "$live_ips_file" \
      -oA "${rawdir}/enum_services" \
      > "${nmap_log}.live" 2>&1 &
  local nmap_pid=$!

  while kill -0 "$nmap_pid" 2>/dev/null; do
    local statline
    statline="$(tail -n 20 "${nmap_log}.live" 2>/dev/null | grep -E 'About [0-9.]+% done|Stats:' | tail -n 1)"
    if [[ -n "$statline" ]]; then
      echo "[$tag] $statline"
      update_status "$tag" "RUNNING" "enum nmap: ${statline}"
    fi
    sleep 5
  done
  wait "$nmap_pid"
  local rc=$?
  cat "${nmap_log}.live" >> "$nmap_log" 2>/dev/null
  rm -f "${nmap_log}.live"

  if [[ $rc -ne 0 ]]; then
    log "WARN" "[$tag] --enum: service scan exited rc=$rc (partial results may exist)"
    update_status "$tag" "WARN" "enum: nmap exited rc=$rc"
  fi

  local hostports="${rawdir}/enum_hostports.tsv"
  python3 "${LIB_DIR}/parse_nmap_xml.py" "$xml_out" > "$hostports" 2>/dev/null

  log "INFO" "[$tag] --enum: finished. $live_count live host(s), $(wc -l < "$hostports" 2>/dev/null || echo 0) open port row(s)."
  update_status "$tag" "DONE" "enum: $live_count live host(s)"
}

################################################################################
# scan_cidr <cidr>
#   1. nmap -p- -Pn -sC -sV (+ vulners) with live progress -> XML
#   2. searchsploit --nmap offline CVE/exploit cross-reference
#   3. parse live hosts + open ports from XML
#   4. dispatch per-port service enumeration (resume-aware, live-streamed)
################################################################################
scan_cidr() {
  local cidr="$1"
  local tag; tag="$(cidr_tag "$cidr")"
  local rawdir="${OUT_DIR}/raw/${tag}"
  mkdir -p "$rawdir"

  local xml_out="${rawdir}/nmap_full.xml"

  update_status "$tag" "STARTING" "queued"
  run_nmap_with_progress "$cidr" "$tag" "$rawdir"

  if [[ ! -s "$xml_out" ]]; then
    log "WARN" "[$tag] No nmap XML produced, skipping downstream enum for this CIDR."
    update_status "$tag" "FAILED" "no XML output"
    return 0
  fi

  update_status "$tag" "RUNNING" "searchsploit --nmap cross-reference"
  log "INFO" "[$tag] Running searchsploit --nmap cross-reference..."
  run_cmd "${rawdir}/searchsploit.log" "$tag/searchsploit" searchsploit --nmap "$xml_out"

  local hostports="${rawdir}/hostports.tsv"
  python3 "${LIB_DIR}/parse_nmap_xml.py" "$xml_out" > "$hostports"

  if [[ ! -s "$hostports" ]]; then
    log "INFO" "[$tag] No open ports found on any host in this CIDR."
    update_status "$tag" "DONE" "no open ports found"
    return 0
  fi

  local host_count
  host_count=$(cut -f1 "$hostports" | sort -u | wc -l)
  log "INFO" "[$tag] $host_count host(s) with open ports. Dispatching service enumeration..."
  update_status "$tag" "RUNNING" "service enum across $host_count host(s)"

  local line_no=0 total_lines
  total_lines=$(wc -l < "$hostports")
  while IFS=$'\t' read -r ip port proto service product version; do
    line_no=$((line_no + 1))
    local hostdir="${rawdir}/host_${ip}"
    mkdir -p "$hostdir"
    update_status "$tag" "RUNNING" "service enum ${line_no}/${total_lines}: ${ip}:${port}/${proto} (${service})"
    dispatch_service_enum "$ip" "$port" "$proto" "$service" "$product" "$version" "$hostdir" "$tag"
  done < "$hostports"

  log "INFO" "[$tag] Finished service enumeration for $cidr."
  update_status "$tag" "DONE" "all scanning finished"
}
