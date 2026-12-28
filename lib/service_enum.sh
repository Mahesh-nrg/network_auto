#!/usr/bin/env bash
################################################################################
# service_enum.sh - per-service deep enumeration, dispatched by port/service
#
# All functions write their own logs under <hostdir>/ via run_cmd(), which
# live-streams output, saves it as grepable text, and is --resume-aware
# (skips any (ip,port,tool) step already marked complete on disk).
# Nothing here should ever abort the main run (always return 0).
################################################################################

dispatch_service_enum() {
  local ip="$1" port="$2" proto="$3" service="$4" product="$5" version="$6" hostdir="$7" tag="$8"
  local svc_lc; svc_lc="$(echo "$service" | tr '[:upper:]' '[:lower:]')"

  case "$svc_lc" in
    http|http-proxy|http-alt)      enum_http "$ip" "$port" "$hostdir" 0 "$tag" ;;
    https|ssl*http*|http*ssl*)     enum_http "$ip" "$port" "$hostdir" 1 "$tag" ;;
    microsoft-ds|netbios-ssn|smb*) enum_smb "$ip" "$port" "$hostdir" "$tag" ;;
    ftp)                           enum_ftp "$ip" "$port" "$hostdir" "$tag" ;;
    ssh)                           enum_ssh "$ip" "$port" "$hostdir" "$tag" ;;
    snmp)                          enum_snmp "$ip" "$port" "$hostdir" "$tag" ;;
    ms-wbt-server|rdp)             enum_rdp "$ip" "$port" "$hostdir" "$tag" ;;
    ms-sql-s|mysql|oracle-tns|postgresql) enum_sqldb "$ip" "$port" "$svc_lc" "$hostdir" "$tag" ;;
    domain|dns)                    enum_dns "$ip" "$port" "$hostdir" "$tag" ;;
    telnet)                        enum_telnet "$ip" "$port" "$hostdir" "$tag" ;;
    ldap)                          enum_ldap "$ip" "$port" "$hostdir" "$tag" ;;
    *)
      log "INFO" "[$ip:$port] service '$service' has no dedicated enum module; relying on nmap -sC/-sV + vuln/vulners/searchsploit output only."
      ;;
  esac
  return 0
}

# ------------------------------- HTTP/HTTPS -----------------------------------
enum_http() {
  local ip="$1" port="$2" hostdir="$3" is_ssl="$4" tag="$5"
  local scheme="http"; [[ "$is_ssl" -eq 1 ]] && scheme="https"
  local base="${scheme}://${ip}:${port}"
  local lt="${tag}/${ip}:${port}"
  log "INFO" "[$ip:$port] HTTP(S) enum: whatweb, nikto, dir brute, TLS checks"

  run_cmd "${hostdir}/whatweb_${port}.log" "$lt/whatweb" whatweb -a 3 "$base"
  run_cmd "${hostdir}/nikto_${port}.log" "$lt/nikto" nikto -host "$base" -Tuning x -nointeractive

  if [[ "${DO_WEBFUZZ}" -eq 1 ]]; then
    if command -v gobuster >/dev/null 2>&1; then
      run_cmd "${hostdir}/gobuster_${port}.log" "$lt/gobuster" gobuster dir -u "$base" -w "$WORDLIST" -q -t 30 -k
    fi
    if command -v ffuf >/dev/null 2>&1; then
      run_cmd "${hostdir}/ffuf_${port}.log" "$lt/ffuf" ffuf -u "${base}/FUZZ" -w "$WORDLIST" -t 30 -of json -o "${hostdir}/ffuf_${port}.json" -k -s
    fi
  fi

  if [[ "$is_ssl" -eq 1 ]]; then
    command -v sslscan >/dev/null 2>&1 && run_cmd "${hostdir}/sslscan_${port}.log" "$lt/sslscan" sslscan "${ip}:${port}"
    local tssl_bin; tssl_bin="$(command -v testssl || command -v testssl.sh || true)"
    [[ -n "$tssl_bin" ]] && run_cmd "${hostdir}/testssl_${port}.log" "$lt/testssl" "$tssl_bin" --quiet --color 0 "${ip}:${port}"
  fi

  if [[ "${DO_BRUTE}" -eq 1 ]]; then
    log "INFO" "[$ip:$port] --brute: skipping HTTP form bruteforce (requires manual form-field mapping; not safe to automate blindly)."
  fi
  return 0
}

# ------------------------------- SMB/NetBIOS ----------------------------------
enum_smb() {
  local ip="$1" port="$2" hostdir="$3" tag="$4"
  local lt="${tag}/${ip}:${port}"
  log "INFO" "[$ip:$port] SMB enum: enum4linux, smbclient null-session, crackmapexec/nxc"

  run_cmd "${hostdir}/enum4linux_${port}.log" "$lt/enum4linux" enum4linux -a "$ip"
  run_cmd "${hostdir}/smbclient_list_${port}.log" "$lt/smbclient" smbclient -L "//${ip}/" -N

  local cme_bin; cme_bin="$(command -v crackmapexec || command -v nxc || true)"
  if [[ -n "$cme_bin" ]]; then
    run_cmd "${hostdir}/cme_smb_${port}.log" "$lt/cme" "$cme_bin" smb "$ip" -u '' -p '' --shares
  fi

  if [[ "${DO_BRUTE}" -eq 1 ]] && command -v hydra >/dev/null 2>&1; then
    log "INFO" "[$ip:$port] --brute: running hydra smb login bruteforce (small user/pass list)."
    run_cmd "${hostdir}/hydra_smb_${port}.log" "$lt/hydra" hydra -L /usr/share/wordlists/metasploit/unix_users.txt \
        -P /usr/share/wordlists/fasttrack.txt -t 4 -f "smb://${ip}:${port}"
  fi
  return 0
}

# ------------------------------- FTP ------------------------------------------
enum_ftp() {
  local ip="$1" port="$2" hostdir="$3" tag="$4"
  local lt="${tag}/${ip}:${port}"
  log "INFO" "[$ip:$port] FTP enum: anon-login/banner via nmap scripts"
  run_cmd "${hostdir}/nmap_ftp_${port}.log" "$lt/nmap-ftp" nmap -p "$port" -Pn --script "ftp-anon,ftp-syst,ftp-bounce,ftp-vuln-cve2010-4221" "$ip"

  if [[ "${DO_BRUTE}" -eq 1 ]] && command -v hydra >/dev/null 2>&1; then
    log "INFO" "[$ip:$port] --brute: running hydra ftp login bruteforce."
    run_cmd "${hostdir}/hydra_ftp_${port}.log" "$lt/hydra" hydra -L /usr/share/wordlists/metasploit/unix_users.txt \
        -P /usr/share/wordlists/fasttrack.txt -t 4 -f "ftp://${ip}:${port}"
  fi
  return 0
}

# ------------------------------- SSH -------------------------------------------
enum_ssh() {
  local ip="$1" port="$2" hostdir="$3" tag="$4"
  local lt="${tag}/${ip}:${port}"
  log "INFO" "[$ip:$port] SSH enum: algo/auth-methods, known weak keys, ssh-audit"
  run_cmd "${hostdir}/nmap_ssh_${port}.log" "$lt/nmap-ssh" nmap -p "$port" -Pn --script "ssh2-enum-algos,ssh-auth-methods,sshv1" "$ip"

  if [[ "${DO_SSHAUDIT:-1}" -eq 1 ]] && command -v ssh-audit >/dev/null 2>&1; then
    run_cmd "${hostdir}/sshaudit_${port}.log" "$lt/ssh-audit" ssh-audit "${ip}:${port}"
  fi

  if [[ "${DO_BRUTE}" -eq 1 ]] && command -v hydra >/dev/null 2>&1; then
    log "INFO" "[$ip:$port] --brute: running hydra ssh login bruteforce (small list, slow on purpose)."
    run_cmd "${hostdir}/hydra_ssh_${port}.log" "$lt/hydra" hydra -L /usr/share/wordlists/metasploit/unix_users.txt \
        -P /usr/share/wordlists/fasttrack.txt -t 2 -f "ssh://${ip}:${port}"
  fi
  return 0
}

# ------------------------------- SNMP -------------------------------------------
enum_snmp() {
  local ip="$1" port="$2" hostdir="$3" tag="$4"
  local lt="${tag}/${ip}:${port}"
  log "INFO" "[$ip:$port] SNMP enum: onesixtyone + snmp-check (public/private community)"
  run_cmd "${hostdir}/onesixtyone_${port}.log" "$lt/onesixtyone" bash -c "printf 'public\nprivate\ncommunity\n' | onesixtyone -c /dev/stdin '$ip'"
  run_cmd "${hostdir}/snmpcheck_public_${port}.log" "$lt/snmp-check-pub" snmp-check "$ip" -c public
  run_cmd "${hostdir}/snmpcheck_private_${port}.log" "$lt/snmp-check-priv" snmp-check "$ip" -c private
  return 0
}

# ------------------------------- RDP --------------------------------------------
enum_rdp() {
  local ip="$1" port="$2" hostdir="$3" tag="$4"
  local lt="${tag}/${ip}:${port}"
  log "INFO" "[$ip:$port] RDP enum: encryption/security + crackmapexec rdp"
  run_cmd "${hostdir}/nmap_rdp_${port}.log" "$lt/nmap-rdp" nmap -p "$port" -Pn --script "rdp-enum-encryption,rdp-ntlm-info" "$ip"
  local cme_bin; cme_bin="$(command -v crackmapexec || command -v nxc || true)"
  [[ -n "$cme_bin" ]] && run_cmd "${hostdir}/cme_rdp_${port}.log" "$lt/cme-rdp" "$cme_bin" rdp "$ip"

  if [[ "${DO_BRUTE}" -eq 1 ]] && command -v hydra >/dev/null 2>&1; then
    log "INFO" "[$ip:$port] --brute: running hydra rdp login bruteforce (very slow/risky - lockouts possible)."
    run_cmd "${hostdir}/hydra_rdp_${port}.log" "$lt/hydra" hydra -L /usr/share/wordlists/metasploit/unix_users.txt \
        -P /usr/share/wordlists/fasttrack.txt -t 1 -f "rdp://${ip}:${port}"
  fi
  return 0
}

# ------------------------------- SQL/DB -----------------------------------------
enum_sqldb() {
  local ip="$1" port="$2" svc="$3" hostdir="$4" tag="$5"
  local lt="${tag}/${ip}:${port}"
  log "INFO" "[$ip:$port] DB enum ($svc): nmap *-info scripts"
  case "$svc" in
    ms-sql-s) run_cmd "${hostdir}/nmap_mssql_${port}.log" "$lt/nmap-mssql" nmap -p "$port" -Pn --script "ms-sql-info,ms-sql-empty-password,ms-sql-ntlm-info" "$ip" ;;
    mysql)    run_cmd "${hostdir}/nmap_mysql_${port}.log" "$lt/nmap-mysql" nmap -p "$port" -Pn --script "mysql-info,mysql-empty-password,mysql-enum" "$ip" ;;
    postgresql) run_cmd "${hostdir}/nmap_pgsql_${port}.log" "$lt/nmap-pgsql" nmap -p "$port" -Pn --script "pgsql-info" "$ip" ;;
    oracle-tns) run_cmd "${hostdir}/nmap_oracle_${port}.log" "$lt/nmap-oracle" nmap -p "$port" -Pn --script "oracle-tns-version" "$ip" ;;
  esac

  if [[ "${DO_BRUTE}" -eq 1 ]] && command -v hydra >/dev/null 2>&1; then
    local hydra_svc=""
    case "$svc" in ms-sql-s) hydra_svc="mssql";; mysql) hydra_svc="mysql";; postgresql) hydra_svc="postgres";; esac
    if [[ -n "$hydra_svc" ]]; then
      log "INFO" "[$ip:$port] --brute: running hydra $hydra_svc login bruteforce."
      run_cmd "${hostdir}/hydra_${hydra_svc}_${port}.log" "$lt/hydra" hydra -L /usr/share/wordlists/metasploit/unix_users.txt \
          -P /usr/share/wordlists/fasttrack.txt -t 2 -f "${hydra_svc}://${ip}:${port}"
    fi
    if [[ "$svc" == "postgresql" ]]; then
      log "INFO" "[$ip:$port] --brute: running nmap pgsql-brute (userdb-based login bruteforce)."
      run_cmd "${hostdir}/nmap_pgsql_brute_${port}.log" "$lt/nmap-pgsql-brute" nmap -p "$port" -Pn --script "pgsql-brute" --script-args "userdb=/usr/share/wordlists/metasploit/unix_users.txt" "$ip"
    fi
    if [[ "$svc" == "oracle-tns" ]]; then
      log "INFO" "[$ip:$port] --brute: running nmap oracle-sid-brute (SID enumeration bruteforce)."
      run_cmd "${hostdir}/nmap_oracle_sidbrute_${port}.log" "$lt/nmap-oracle-brute" nmap -p "$port" -Pn --script "oracle-sid-brute" "$ip"
    fi
  fi
  return 0
}

# ------------------------------- DNS --------------------------------------------
enum_dns() {
  local ip="$1" port="$2" hostdir="$3" tag="$4"
  local lt="${tag}/${ip}:${port}"
  log "INFO" "[$ip:$port] DNS enum: dnsrecon + AXFR attempt"
  run_cmd "${hostdir}/dnsrecon_${port}.log" "$lt/dnsrecon" dnsrecon -d "$ip" -n "$ip" -t axfr
  run_cmd "${hostdir}/nmap_dns_${port}.log" "$lt/nmap-dns" nmap -p "$port" -Pn --script "dns-zone-transfer,dns-recursion,dns-nsid" "$ip"
  return 0
}

# ------------------------------- Telnet -----------------------------------------
enum_telnet() {
  local ip="$1" port="$2" hostdir="$3" tag="$4"
  local lt="${tag}/${ip}:${port}"
  log "INFO" "[$ip:$port] Telnet enum: banner grab"
  run_cmd "${hostdir}/nmap_telnet_${port}.log" "$lt/nmap-telnet" nmap -p "$port" -Pn --script "telnet-encryption,banner" "$ip"

  if [[ "${DO_BRUTE}" -eq 1 ]] && command -v hydra >/dev/null 2>&1; then
    log "INFO" "[$ip:$port] --brute: running hydra telnet login bruteforce."
    run_cmd "${hostdir}/hydra_telnet_${port}.log" "$lt/hydra" hydra -L /usr/share/wordlists/metasploit/unix_users.txt \
        -P /usr/share/wordlists/fasttrack.txt -t 4 -f "telnet://${ip}:${port}"
  fi
  return 0
}

# ------------------------------- LDAP -------------------------------------------
enum_ldap() {
  local ip="$1" port="$2" hostdir="$3" tag="$4"
  local lt="${tag}/${ip}:${port}"
  log "INFO" "[$ip:$port] LDAP enum: anonymous bind + rootDSE"
  run_cmd "${hostdir}/ldapsearch_${port}.log" "$lt/ldapsearch" ldapsearch -x -H "ldap://${ip}:${port}" -s base -b "" "(objectClass=*)" "+"
  run_cmd "${hostdir}/nmap_ldap_${port}.log" "$lt/nmap-ldap" nmap -p "$port" -Pn --script "ldap-rootdse,ldap-search" "$ip"
  return 0
}
