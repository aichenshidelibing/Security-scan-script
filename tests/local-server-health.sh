#!/usr/bin/env bash
# Fixture and command mocks only; no host disk or service operations.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
source "$ROOT/local-server.sh"
declare -F ls_storage >/dev/null || fail 'health/storage functions are missing'
LS_SYS_ROOT="$TMP/sys"
LS_PROC_ROOT="$TMP/proc"
CALLS="$TMP/calls"
mkdir -p "$LS_SYS_ROOT/class/thermal/thermal_zone0" "$LS_SYS_ROOT/class/thermal/thermal_zone1" "$LS_PROC_ROOT"
: >"$CALLS"
printf 'processor : 0\nmodel name : Test CPU\nprocessor : 1\n' >"$LS_PROC_ROOT/cpuinfo"
printf '0.01 0.02 0.03 1/22 77\n' >"$LS_PROC_ROOT/loadavg"
printf '45123\n' >"$LS_SYS_ROOT/class/thermal/thermal_zone0/temp"
printf 'x86_pkg_temp\n' >"$LS_SYS_ROOT/class/thermal/thermal_zone0/type"
printf -- '-12500\n' >"$LS_SYS_ROOT/class/thermal/thermal_zone1/temp"
printf 'invalid type \033[31m\n' >"$LS_SYS_ROOT/class/thermal/thermal_zone1/type"
MISSING='' SMART_RC=0 FAIL_COLUMNS=0 FAIL_READS=0 RECLASSIFY=0
LISTING="$TMP/disks"
printf '/dev/sda disk\n/dev/sda1 part\n/dev/nvme0n1 disk\n/dev/loop0 loop\n/dev/../unsafe disk\n/dev/$(touch injected) disk\n' >"$LISTING"
ls_health_available() { [ "$1" != "$MISSING" ]; }
ls_exec() {
    printf '%q ' "$@" >>"$CALLS"; printf '\n' >>"$CALLS"
    case "$1" in
        uname) printf 'Linux 6.1 x86_64 GNU/Linux\n';;
        uptime) printf 'up 1 day, load average: 0.01, 0.02, 0.03\n';;
        getconf) printf '4\n';;
        free) printf 'Mem: 8Gi 1Gi 7Gi\n';;
        df) [ "$FAIL_READS" = 0 ] || return 1; printf '/dev/sda1 /srv\n';;
        findmnt) [ "$FAIL_READS" = 0 ] || return 1; printf '/dev/sda1 /srv ext4 rw\n';;
        lsblk)
            if [ "${2:-}" = -dn ]; then
                if [ -e "$TMP/enumerated" ] && [ "$RECLASSIFY" = 1 ]; then printf '/dev/sda part\n'; else cat "$LISTING"; fi
                : >"$TMP/enumerated"
            else
                if [ "$FAIL_COLUMNS" = 1 ] && [[ "$*" = *MOUNTPOINTS* ]]; then return 1; fi
                [ "$FAIL_READS" = 0 ] || return 1
                printf 'sda disk 100G ext4 /srv\n'
            fi;;
        smartctl)
            [ "$#" = 5 ] && [ "$2" = -H ] && [ "$3" = -A ] && [ "$4" = -- ] || fail "SMART read options changed: $*"
            case "$5" in /dev/sda|/dev/nvme0n1) ;; *) fail "unexpected SMART device: $5";; esac
            printf 'SMART report for %s\n' "$5"
            return "$SMART_RC";;
        *) fail "unmocked command: $*";;
    esac
}

ls_health >"$TMP/health" 2>&1
grep -q '逻辑 CPU 数: 2' "$TMP/health" || fail 'CPU count missing'
grep -q 'CPU: Test CPU' "$TMP/health" || fail 'CPU model missing'
grep -q '0.01 / 0.02 / 0.03' "$TMP/health" || fail 'load information missing'
grep -q 'x86_pkg_temp: 45.1 °C' "$TMP/health" || fail 'millidegree conversion failed'
grep -q 'thermal_zone1: -12.5 °C' "$TMP/health" || fail 'sensor fallback or negative conversion failed'
grep -q '^df -hT -l ' "$CALLS" || fail 'capacity check should skip remote filesystems'
grep -q '^df -i -l ' "$CALLS" || fail 'inode check missing'
if grep -q '^smartctl ' "$CALLS"; then fail 'resource overview unexpectedly reads SMART'; fi
rm "$LS_PROC_ROOT/cpuinfo"
ls_health >"$TMP/health-fallback" 2>&1
grep -q '^getconf _NPROCESSORS_ONLN ' "$CALLS" || fail 'CPU fallback missing'
printf '999999\n' >"$LS_SYS_ROOT/class/thermal/thermal_zone0/temp"
printf 'bad\n' >"$LS_SYS_ROOT/class/thermal/thermal_zone1/temp"
ls_thermal >"$TMP/no-thermal" 2>&1
grep -q '未发现可读温度' "$TMP/no-thermal" || fail 'invalid thermal data accepted'
echo 'PASS: resource overview, local-only capacity/inode checks and thermal fixtures'

MISSING=smartctl
ls_storage </dev/null >"$TMP/missing-smart" 2>&1
grep -q '未安装 smartctl' "$TMP/missing-smart" || fail 'missing SMART dependency not explained'
if grep -q '^smartctl ' "$CALLS"; then fail 'missing dependency triggered SMART read'; fi
MISSING='' FAIL_COLUMNS=1
ls_block_overview >"$TMP/legacy-columns" 2>&1
grep -Fq 'lsblk --output NAME\,TYPE\,SIZE\,FSTYPE\,MOUNTPOINT ' "$CALLS" || fail 'old util-linux fallback missing'
FAIL_COLUMNS=0 FAIL_READS=1
ls_health >"$TMP/restricted-read" 2>&1
grep -q '读取失败' "$TMP/restricted-read" || fail 'read failure not explained'
FAIL_READS=0
echo 'PASS: missing SMART, legacy lsblk columns and restricted read fallbacks'

# Hardware-node existence is simulated; all other selection guards remain real.
ls_disk_node_valid() { case "$1" in /dev/sda|/dev/nvme0n1) return 0;; *) return 1;; esac; }
: >"$CALLS"
rm -f "$TMP/enumerated"
ls_storage <<<'2' >"$TMP/storage-selected" 2>&1
grep -q '^smartctl -H -A -- /dev/nvme0n1 ' "$CALLS" || fail 'selected eligible disk not read'
if grep -q '\[3\]' "$TMP/storage-selected"; then fail 'partition/loop or unsafe path offered as disk'; fi
: >"$CALLS"
ls_storage </dev/null >"$TMP/storage-eof" 2>&1
if grep -q '^smartctl ' "$CALLS"; then fail 'EOF triggered SMART operation'; fi
for choice in 0 99 '1; touch injected' '../1' '$(touch injected)'; do
    if ls_storage <<<"$choice" >"$TMP/bad-choice" 2>&1; then fail "invalid disk selection accepted: $choice"; fi
done
[ ! -e injected ] || fail 'disk selection executed shell input'
RECLASSIFY=1
rm -f "$TMP/enumerated"
if ls_storage <<<'1' >"$TMP/storage-changed" 2>&1; then fail 'reclassified device accepted'; fi
if grep -q '^smartctl ' "$CALLS"; then fail 'changed device triggered SMART operation'; fi
RECLASSIFY=0
echo 'PASS: disk-only selection, EOF/injection guards and pre-read re-enumeration'

for code in 0 32 64 128; do
    SMART_RC=$code
    ls_smart_status /dev/sda >"$TMP/status-$code" 2>&1 || fail "SMART history/status $code misclassified as execution failure"
done
for code in 1 2 4 8 16 124 137; do
    SMART_RC=$code
    if ls_smart_status /dev/sda >"$TMP/status-$code" 2>&1; then fail "SMART failure/status $code accepted"; fi
done
grep -q '历史属性或错误' "$TMP/status-128" || fail 'SMART high bit was mistaken for timeout'
grep -q '健康或当前属性告警' "$TMP/status-8" || fail 'SMART health warning lost'
echo 'PASS: SMART bitmask status distinguishes health/history/read failures and timeout'
echo 'All local-server health/storage tests passed.'
