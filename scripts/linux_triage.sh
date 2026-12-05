#!/usr/bin/env bash
# Read-only triage for Linux web/app servers after a CyberStrikeAI-style intrusion.
# Based on Microsoft Threat Intelligence, 1 Dec 2026. Changes nothing on the host.
#
# Usage: sudo ./linux_triage.sh [--root DIR] [--days N] [--webroots "dir1 dir2"]
#   --root      Filesystem root to inspect (default /). Use a mounted image for offline triage.
#   --days      Look-back window for recently changed files (default 30).
#   --webroots  Space-separated web roots relative to root.
# Run only on systems you own or are authorised to investigate.
set -u

ROOT="/"
DAYS=30
WEBROOTS="var/www srv/www usr/share/nginx opt/tomcat var/lib/tomcat"
IOC_SHA256="9c70b61a4c0da2dd6d8c998a52c7b60c9d4005e2e36e658e94af9f18fb4f13f1"
IOC_IPS="2.26.80.51 78.47.123.137"
IOC_DOMAIN="internet-money.xyz"
HITS_FILE="$(mktemp)"
trap 'rm -f "$HITS_FILE"' EXIT

while [ $# -gt 0 ]; do
  case "$1" in
    --root) ROOT="$2"; shift 2 ;;
    --days) DAYS="$2"; shift 2 ;;
    --webroots) WEBROOTS="$2"; shift 2 ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
ROOT="${ROOT%/}"

section() { printf '\n== %s ==\n' "$1"; }
# Hits are counted through a file because many checks run inside pipelines (subshells).
hit() { printf '[!] %s\n' "$1"; echo x >> "$HITS_FILE"; }
info() { printf '    %s\n' "$1"; }

webroot_dirs() {
  for w in $WEBROOTS; do
    [ -d "$ROOT/$w" ] && printf '%s\n' "$ROOT/$w"
  done
}

section "Host"
info "Root: ${ROOT:-/}   Window: ${DAYS} days   Time (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"

section "1. Known web shell hash (IOC)"
while IFS= read -r dir; do
  find "$dir" -type f \( -name '*.php' -o -name '*.phtml' -o -name '*.jsp' \) -print0 2>/dev/null |
    xargs -0 -r sha256sum 2>/dev/null | while read -r sum file; do
      [ "$sum" = "$IOC_SHA256" ] && echo "IOC $file"
    done
done < <(webroot_dirs) | while read -r _ file; do hit "IOC web shell hash: $file"; done

section "2. 'zz'-prefixed PHP files"
while IFS= read -r dir; do
  find "$dir" -type f -name 'zz*.php' 2>/dev/null
done < <(webroot_dirs) | while read -r f; do hit "zz-prefixed PHP: $f"; done

section "3. PHP/JSP files changed in the last ${DAYS} days"
while IFS= read -r dir; do
  find "$dir" -type f \( -name '*.php' -o -name '*.phtml' -o -name '*.jsp' -o -name '*.jspx' \) -mtime "-${DAYS}" 2>/dev/null
done < <(webroot_dirs) | head -200 | while read -r f; do info "changed: $f"; done

section "4. PHP files in upload folders"
while IFS= read -r dir; do
  find "$dir" -type f -path '*upload*' \( -name '*.php' -o -name '*.phtml' -o -name '*.jsp' \) 2>/dev/null
done < <(webroot_dirs) | while read -r f; do hit "script in upload folder: $f"; done

section "5. authorized_keys changed in the last ${DAYS} days"
find "$ROOT/root" "$ROOT/home" "$ROOT/var/www" -maxdepth 3 -name authorized_keys -mtime "-${DAYS}" 2>/dev/null |
  while read -r f; do hit "authorized_keys changed: $f ($(wc -l < "$f") keys)"; done

section "6. Cron entries"
for c in "$ROOT/etc/crontab" "$ROOT"/etc/cron.d/* "$ROOT"/var/spool/cron/* "$ROOT"/var/spool/cron/crontabs/*; do
  [ -f "$c" ] || continue
  grep -Ev '^\s*(#|$)' "$c" 2>/dev/null | while read -r line; do
    case "$line" in
      *curl*|*wget*|*base64*|*/tmp/*|*/dev/shm/*|*nohup*|*"bash -i"*|*"/dev/tcp"*) hit "suspicious cron in $c: $line" ;;
      *) info "cron ($c): $line" ;;
    esac
  done
done

section "7. IOC strings in web, auth and app logs"
for log in "$ROOT"/var/log/apache2/*access* "$ROOT"/var/log/httpd/*access* "$ROOT"/var/log/nginx/*access* "$ROOT"/var/log/auth.log "$ROOT"/var/log/secure; do
  [ -f "$log" ] || continue
  for ioc in $IOC_IPS $IOC_DOMAIN; do
    n=$(grep -c -F "$ioc" "$log" 2>/dev/null || true)
    [ "${n:-0}" -gt 0 ] && hit "$ioc seen $n times in $log"
  done
done

section "8. Privilege-escalation probing by web users (auth logs)"
for log in "$ROOT/var/log/auth.log" "$ROOT/var/log/secure"; do
  [ -f "$log" ] || continue
  grep -E 'sudo: +(www-data|apache|nginx|tomcat|nobody) ' "$log" 2>/dev/null | tail -20 | while read -r l; do hit "web user sudo: $l"; done
  grep -E 'pkexec' "$log" 2>/dev/null | tail -5 | while read -r l; do info "pkexec: $l"; done
done

if [ "${ROOT:-/}" = "/" ] || [ -z "$ROOT" ]; then
  section "9. Live network state"
  if command -v ss >/dev/null 2>&1; then
    for ip in $IOC_IPS; do
      ss -tnp 2>/dev/null | grep -F "$ip" | while read -r l; do hit "live connection to IOC $ip: $l"; done
    done
    info "Listening TCP ports (check for unexpected listeners = possible relay):"
    ss -tlnp 2>/dev/null | tail -n +2 | while read -r l; do info "  $l"; done
  else
    info "ss not available"
  fi
  section "10. Processes run by web users"
  ps -eo user,pid,ppid,lstart,cmd 2>/dev/null | awk '$1 ~ /^(www-data|apache|nginx|tomcat|nobody)$/' | head -50 |
    while read -r l; do info "$l"; done
fi

section "Summary"
FINDINGS=$(wc -l < "$HITS_FILE" | tr -d ' ')
echo "Findings flagged: $FINDINGS"
echo "Deleting one shell does not mean recovery. Check every item above, rotate credentials, review peers."
[ "$FINDINGS" -gt 0 ] && exit 1 || exit 0
