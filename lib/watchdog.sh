#!/usr/bin/env bash
################################################################################
# watchdog.sh - resource guardrail: cap CPU/RAM usage while running fully
# parallel. Lets the scan use all cores/RAM by default, but SIGSTOPs the
# heavy child tools when usage crosses the cap and SIGCONTs them once it
# drops back down (hysteresis to avoid flapping).
#
# Inspired by the "run full throttle but don't OOM/hang the box" requirement.
################################################################################

WATCHDOG_PID=""
WATCHDOG_HEAVY_TOOLS="nmap|hydra|gobuster|ffuf|nikto|searchsploit|testssl|sslscan|masscan|enum4linux|crackmapexec|nxc|whatweb|dnsrecon"

CPU_CAP="${CPU_CAP:-75}"     # % of total across all cores
MEM_CAP="${MEM_CAP:-85}"     # % of total RAM
CPU_RESUME="${CPU_RESUME:-$((CPU_CAP > 15 ? CPU_CAP - 15 : CPU_CAP))}"
MEM_RESUME="${MEM_RESUME:-$((MEM_CAP > 10 ? MEM_CAP - 10 : MEM_CAP))}"

_wd_cpu_pct() {
  # Sum %CPU of all heavy-tool processes, normalize by core count
  local nproc_n; nproc_n=$(nproc 2>/dev/null || echo 1)
  local sum
  sum=$(ps -eo pcpu,comm --no-headers 2>/dev/null | grep -E "$WATCHDOG_HEAVY_TOOLS" | awk '{s+=$1} END{print s+0}')
  # also fold in overall system cpu (1 - idle) from /proc/stat snapshot as a floor
  awk -v s="$sum" -v n="$nproc_n" 'BEGIN{printf "%.0f", (s/n)}'
}

_wd_mem_pct() {
  awk '/MemTotal/{t=$2} /MemAvailable/{a=$2} END{if(t>0) printf "%.0f", (1-(a/t))*100; else print 0}' /proc/meminfo
}

_wd_loop() {
  local paused=0
  local resfile="${OUT_DIR}/logs/resource_usage.log"
  : > "$resfile"
  while true; do
    local cpu mem ts
    cpu=$(_wd_cpu_pct)
    mem=$(_wd_mem_pct)
    ts="$(date '+%Y-%m-%d %H:%M:%S')"
    echo "${ts}\tCPU=${cpu}%\tMEM=${mem}%\tPAUSED=${paused}" >> "$resfile"

    if [[ "$paused" -eq 0 && ( "$cpu" -ge "$CPU_CAP" || "$mem" -ge "$MEM_CAP" ) ]]; then
      log "WARN" "Watchdog: CPU=${cpu}% MEM=${mem}% over cap (CPU<${CPU_CAP} MEM<${MEM_CAP}) -> pausing heavy tool processes."
      pids=$(ps -eo pid,comm --no-headers 2>/dev/null | grep -E "$WATCHDOG_HEAVY_TOOLS" | awk '{print $1}')
      [[ -n "$pids" ]] && kill -STOP $pids 2>/dev/null
      paused=1
    elif [[ "$paused" -eq 1 && "$cpu" -lt "$CPU_RESUME" && "$mem" -lt "$MEM_RESUME" ]]; then
      log "INFO" "Watchdog: CPU=${cpu}% MEM=${mem}% back under resume thresholds -> resuming paused tools."
      pids=$(ps -eo pid,comm --no-headers 2>/dev/null | grep -E "$WATCHDOG_HEAVY_TOOLS" | awk '{print $1}')
      [[ -n "$pids" ]] && kill -CONT $pids 2>/dev/null
      paused=0
    fi
    sleep 3
  done
}

start_watchdog() {
  log "INFO" "Starting resource watchdog: CPU cap=${CPU_CAP}% (resume<${CPU_RESUME}%), MEM cap=${MEM_CAP}% (resume<${MEM_RESUME}%)"
  _wd_loop &
  WATCHDOG_PID=$!
  disown "$WATCHDOG_PID" 2>/dev/null || true
}

stop_watchdog() {
  if [[ -n "$WATCHDOG_PID" ]] && kill -0 "$WATCHDOG_PID" 2>/dev/null; then
    kill "$WATCHDOG_PID" 2>/dev/null
    wait "$WATCHDOG_PID" 2>/dev/null
  fi
}
