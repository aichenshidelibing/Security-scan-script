#!/usr/bin/env bash
# Offline tests for dns-manager.sh. No package, service, network, or live DNS changes.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
eq() { [ "$1" = "$2" ] || fail "$3: got [$1], expected [$2]"; }
contains() { grep -Fq -- "$2" "$1" || fail "$3: missing [$2]"; }
source "$ROOT/dns-manager.sh"
ui_info() { :; }; ui_ok() { :; }; ui_warn() { :; }; ui_fail() { :; }
id() { echo 0; }

eq "$(dns_trim_code ' cn ')" CN 'country code trim'
eq "$(dns_trim_code 'United States')" '' 'invalid country code rejected'

# At least two independent agreeing providers are required.
dns_geo_ipapi() { printf CN; }
dns_geo_countryis() { printf CN; }
dns_geo_ipwho() { printf US; }
detect_dns_region || fail '2:1 majority rejected'
eq "$DNS_REGION" cn 'CN majority'
case "${DNS_GEO_RESULTS[*]}" in *ipapi:CN:cn*) ;; *) fail 'ipapi result missing' ;; esac

dns_geo_ipapi() { return 1; }
dns_geo_countryis() { printf US; }
dns_geo_ipwho() { printf US; }
detect_dns_region || fail 'two valid providers after one failure rejected'
eq "$DNS_REGION" global 'global majority after failure'
dns_geo_ipapi() { printf CN; }
dns_geo_countryis() { printf US; }
dns_geo_ipwho() { return 1; }
if detect_dns_region; then fail '1:1 conflict accepted'; fi
eq "${DNS_REGION:-}" '' 'conflict clears region'
dns_geo_ipapi() { return 1; }; dns_geo_countryis() { printf CN; }; dns_geo_ipwho() { return 1; }
if detect_dns_region; then fail 'single result accepted'; fi
echo 'PASS: country parsing and fail-closed majority voting'

# resolved ownership and conflict gates.
DNS_RESOLVED_RUNTIME_DIR="$TMP/resolve"
DNS_RESOLV_CONF="$TMP/resolv.conf"
DNS_RESOLVED_CONF="$TMP/resolved.conf"
DNS_RESOLVED_CONF_DIR="$TMP/resolved.conf.d"
DNS_DROPIN="$DNS_RESOLVED_CONF_DIR/99-sec-toolbox-dns.conf"
DNS_BACKUP_ROOT="$TMP/backups"
mkdir -p "$DNS_RESOLVED_RUNTIME_DIR" "$DNS_RESOLVED_CONF_DIR"
touch "$DNS_RESOLVED_RUNTIME_DIR/stub-resolv.conf"
ln -s "$DNS_RESOLVED_RUNTIME_DIR/stub-resolv.conf" "$DNS_RESOLV_CONF"
resolvectl() { return 0; }
dns_systemd_resolved_active() { return 0; }
systemctl() {
    case "$*" in
        'is-active --quiet systemd-resolved') return 0 ;;
        'is-active --quiet NetworkManager') return 1 ;;
        *) return 0 ;;
    esac
}
dns_resolved_conflicts() { return 1; }
dns_cloud_init_active() { return 1; }
dns_ownership_check || fail 'resolved ownership fixture rejected'
rm -f "$DNS_RESOLV_CONF"; touch "$DNS_RESOLV_CONF"
if dns_ownership_check; then fail 'regular resolv.conf accepted'; fi
rm -f "$DNS_RESOLV_CONF"; ln -s "$DNS_RESOLVED_RUNTIME_DIR/stub-resolv.conf" "$DNS_RESOLV_CONF"
printf 'DNS=1.1.1.1\n' > "$DNS_RESOLVED_CONF"
dns_resolved_conflicts() { dns_conflict_in_file "$DNS_RESOLVED_CONF"; }
if dns_ownership_check; then fail 'existing resolved DNS conflict accepted'; fi
echo 'PASS: resolved ownership and conflict gates'

# Ordinary DHCP DNS is overridden by global ~.; an existing link root route
# would tie with it and must block the change.
resolvectl() { cat "$TMP/resolvectl-status"; }
cat > "$TMP/resolvectl-status" <<'STATUS'
Global
       DNS Servers: 127.0.0.53
Link 2 (eth0)
       Current Scopes: DNS
       DNS Servers: 114.114.114.114
       DefaultRoute setting: yes
Link 3 (wg0)
       DNS Servers: 10.0.0.53
       DNS Domain: corp.example
STATUS
if dns_link_dns_conflict; then fail 'ordinary DHCP DNS or specific split DNS treated as root route conflict'; fi
printf 'Link 2 (eth0)\n       DNS Servers: 114.114.114.114\n       DNS Domain: ~.\n' > "$TMP/resolvectl-status"
if ! dns_link_dns_conflict; then fail 'existing link root route conflict was missed'; fi
echo 'PASS: DHCP DNS can be superseded while existing root-route DNS is protected'

NM_UUID=fixture-uuid NM_DEVICE=eth0
# Active NetworkManager profiles must be unique before mutation.
nmcli() { printf 'uuid-one:802-3-ethernet:eth0\nuuid-two:802-11-wireless:wlan0\n'; }
if dns_nm_active_connection; then fail 'multiple active NetworkManager profiles accepted'; fi
nmcli() { printf '%s:802-3-ethernet:%s\n' "$NM_UUID" "$NM_DEVICE"; }
dns_nm_active_connection || fail 'single active NetworkManager profile rejected'
eq "$DNS_NM_UUID:$DNS_NM_DEVICE" 'fixture-uuid:eth0' 'active profile selection'
nmcli() { return 1; }

# systemd-resolved write, verification, and rollback.
dns_resolved_conflicts() { return 1; }
dns_link_dns_conflict() { return 1; }
dns_ownership_check() { return 0; }
dns_reload() { return 0; }
dns_runtime_has_candidates() { [ "${RUNTIME_OK:-1}" -eq 1 ]; }
dns_query_ok() { [ "${QUERY_OK:-1}" -eq 1 ]; }
RUNTIME_OK=1 QUERY_OK=1
rm -f "$DNS_DROPIN"
apply_dns_region global || fail 'systemd transaction success rejected'
grep -q '^DNS=1.1.1.1 8.8.8.8 ' "$DNS_DROPIN" || fail 'global DNS candidates not written'
backup_dir=$(find "$DNS_BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d | head -n1)
[ -n "$backup_dir" ] || fail 'absent-state backup missing'
[ -f "$backup_dir/owned-dropin.absent" ] || fail 'absent-state marker missing'
printf '# Managed by Security Toolbox dns-manager.sh\nold resolver state\n' > "$DNS_DROPIN"; cp "$DNS_DROPIN" "$TMP/dropin-before"
RUNTIME_OK=0
if apply_dns_region cn; then fail 'failed runtime validation accepted'; fi
cmp "$TMP/dropin-before" "$DNS_DROPIN" || fail 'systemd drop-in rollback changed old state'
printf '# unrelated resolver config\n' > "$DNS_DROPIN"; cp "$DNS_DROPIN" "$TMP/unowned-dropin-before"
RUNTIME_OK=1
if apply_dns_region cn; then fail 'unowned drop-in accepted'; fi
cmp "$TMP/unowned-dropin-before" "$DNS_DROPIN" || fail 'unowned drop-in changed'
echo 'PASS: systemd-resolved write, verification, and rollback'

# NetworkManager update, backup, validation, and rollback.
NM_UUID='fixture-uuid'; NM_DEVICE='eth0'
NM_DNS4='10.0.0.1,10.0.0.2'; NM_I4='no'; NM_DNS6='2001:db8::1'; NM_I6='no'
NM_MODIFY_COUNT=0
nmcli() {
    if [ "$1" = -t ] && [ "$2" = -f ]; then printf '%s:802-3-ethernet:%s\n' "$NM_UUID" "$NM_DEVICE"; return 0; fi
    if [ "$1" = -g ]; then
        case "$2" in ipv4.dns) printf '%s\n' "$NM_DNS4";; ipv4.ignore-auto-dns) printf '%s\n' "$NM_I4";; ipv6.dns) printf '%s\n' "$NM_DNS6";; ipv6.ignore-auto-dns) printf '%s\n' "$NM_I6";; *) return 1;; esac; return 0
    fi
    if [ "$1" = connection ] && [ "$2" = modify ]; then
        shift 2
        while [ "$#" -gt 0 ]; do
            if [ "$1" = uuid ]; then shift 2; continue; fi
            case "$1" in ipv4.dns) NM_DNS4="$2";; ipv4.ignore-auto-dns) NM_I4="$2";; ipv6.dns) NM_DNS6="$2";; ipv6.ignore-auto-dns) NM_I6="$2";; *) return 1;; esac
            shift 2
        done
        NM_MODIFY_COUNT=$((NM_MODIFY_COUNT + 1)); return 0
    fi
    if [ "$1" = device ] && [ "$2" = reapply ]; then return 0; fi
    if [ "$1" = connection ] && [ "$2" = up ]; then return 0; fi
    return 1
}
systemctl() { case "$*" in 'is-active --quiet systemd-resolved'|'is-active --quiet NetworkManager') return 0;; *) return 0;; esac; }
dns_ownership_check() { return 0; }
dns_runtime_has_candidates() { return 0; }
dns_query_ok() { [ "${NM_QUERY_OK:-1}" -eq 1 ]; }
dns_nm_active_connection() { DNS_NM_UUID=$NM_UUID; DNS_NM_DEVICE=$NM_DEVICE; return 0; }
DNS_BACKUP_ROOT="$TMP/nm-backups"; NM_QUERY_OK=1
apply_dns_region_nm global || fail 'NetworkManager success rejected'
eq "$NM_DNS4" '1.1.1.1,8.8.8.8' 'NM IPv4 update'
eq "$NM_DNS6" '2606:4700:4700::1111,2001:4860:4860::8888' 'NM IPv6 update'
eq "$NM_I4:$NM_I6" yes:yes 'NM auto DNS disabled'
nm_backup=$(find "$DNS_BACKUP_ROOT" -name connection-values -type f | head -n1); [ -n "$nm_backup" ] || fail 'NM backup missing'
contains "$nm_backup" 'ipv4.dns=10.0.0.1,10.0.0.2' 'NM IPv4 backup'
NM_DNS4='10.0.0.1,10.0.0.2'; NM_I4='no'; NM_DNS6='2001:db8::1'; NM_I6='no'; NM_QUERY_OK=0
if apply_dns_region_nm cn; then fail 'NM validation failure accepted'; fi
eq "$NM_DNS4:$NM_I4:$NM_DNS6:$NM_I6" '10.0.0.1,10.0.0.2:no:2001:db8::1:no' 'NM rollback values'
echo 'PASS: NetworkManager update, backup, validation, and rollback'

for file in "$ROOT/dns-manager.sh" "$ROOT/tests/dns-manager.sh"; do bash -n "$file"; done
echo 'All DNS manager tests passed.'
