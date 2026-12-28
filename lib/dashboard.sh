#!/usr/bin/env bash
################################################################################
# dashboard.sh - live status table, tailed in a loop.
# Reads OUT_DIR/status/*.status (one file per CIDR, last state wins) and
# renders a refreshing table: CIDR | STAGE | DETAIL | UPDATED.
# Run manually in a second terminal while pentest_auto.sh runs:
#   watch -n2 ./lib/dashboard.sh <out_dir>
# or it is auto-run in the background by pentest_auto.sh (logs to
# logs/dashboard_snapshot.txt every 10s) when not attached to a TTY.
################################################################################
OUT_DIR="${1:-.}"
STATUS_DIR="${OUT_DIR}/status"

render() {
  printf "%-20s %-10s %-50s %-20s\n" "CIDR" "STAGE" "DETAIL" "UPDATED"
  printf '%s\n' "--------------------------------------------------------------------------------------------------------"
  if [[ -d "$STATUS_DIR" ]]; then
    for f in "$STATUS_DIR"/*.status; do
      [[ -e "$f" ]] || continue
      local tag; tag="$(basename "$f" .status)"
      local cidr="${tag//_//}"
      IFS=$'\t' read -r stage detail ts < "$f"
      printf "%-20s %-10s %-50s %-20s\n" "$cidr" "$stage" "${detail:0:50}" "$ts"
    done
  fi
}

if [[ -t 1 ]]; then
  while true; do
    clear
    echo "=== Pentest Automation - Live Status ($(date)) ==="
    render
    sleep 3
  done
else
  render
fi
