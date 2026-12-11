#!/usr/bin/env bash
# <SEC_SCRIPT_MARKER_v2.3>
# SEC_TOOLBOX_VERSION=4.6.0
# install.sh - Linux 服务器工具箱主控台
# 特性：版本自检 | 本地模式 | BBR 多版本 | 网络加速中心 | 统一 emoji

export LC_ALL=C
# 子脚本与下载目标始终相对于主控台，而不是调用者的当前目录。
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || exit 1
cd -- "$SCRIPT_DIR" || exit 1

# --- [手动修正位] 如果标题或状态依然显示方块乱码，请将 0 改为 1 ---
FORCE_TEXT_MODE=0

# --- 启动参数解析 ---
# 支持: --local / -l / --bendi  启用本地模式（不发起任何网络请求）
SEC_LOCAL_MODE=0
for arg in "$@"; do
    case "$arg" in
        --local|-l|--bendi) SEC_LOCAL_MODE=1 ;;
        *) ;;
    esac
done
export SEC_LOCAL_MODE

# --- 配置 ---
GITHUB_BASE="https://gh-proxy.org/https://raw.githubusercontent.com/aichenshidelibing/linux-server-toolbox/main"
GITHUB_RAW_BASE="https://github.com/aichenshidelibing/linux-server-toolbox/raw/refs/heads/main"
TAG_MARKER="<SEC_SCRIPT_MARKER_v2.3>"
SEC_TOOLBOX_VERSION="${SEC_TOOLBOX_VERSION:-4.6.0}"
SEC_TOOLBOX_VERSION_URL="${SEC_TOOLBOX_VERSION_URL:-$GITHUB_BASE/install.sh}"
SEC_UPDATE_CHECK="${SEC_UPDATE_CHECK:-1}"

# --- [核心] 智能环境检测与配色 ---
detect_env() {
    # 1. Emoji 检测
    if [ "$FORCE_TEXT_MODE" == "1" ]; then export USE_EMOJI="0"; else
        [[ "${LANG:-}" =~ "UTF-8" ]] || [[ "${LANG:-}" =~ "utf8" ]] && export USE_EMOJI="1" || export USE_EMOJI="0"
        [[ "${TERM:-}" == "linux" ]] || [[ "${TERM:-}" == "vt100" ]] && export USE_EMOJI="0"
    fi

    # 2. 颜色定义 [已修复 GREY 缺失问题]
    RED=$(printf '\033[31m'); GREEN=$(printf '\033[32m'); YELLOW=$(printf '\033[33m'); BLUE=$(printf '\033[34m'); 
    PURPLE=$(printf '\033[35m'); CYAN=$(printf '\033[36m'); WHITE=$(printf '\033[37m'); GREY=$(printf '\033[90m');
    RESET=$(printf '\033[0m'); BOLD=$(printf '\033[1m')

    # 3. 图标定义
    if [ "$USE_EMOJI" == "1" ]; then
        # 单一图标集，兼容 SSH 和 VNC 客户端
        I_MAIN="▶"; I_OK="✓"; I_WARN="!"; I_FAIL="✗"; I_INFO="»"
        I_DL="↓"; I_SET="⚙"; I_SYS="●"; I_EXIT="×"; I_CHECK="?"
    else
        I_MAIN="[*]"; I_OK="[OK]"; I_WARN="[!]"; I_FAIL="[X]"; I_INFO="[i]"
        I_DL="[DL]"; I_SET="[ST]"; I_SYS="[SYS]"; I_EXIT="[Q]"; I_CHECK="[CK]"
    fi
}
detect_env

# --- 辅助 UI 工具 ---
ui_header() { echo -e "${BLUE}################################################################################${RESET}"; }
ui_line()   { echo -e "${GREY}--------------------------------------------------------------------------------${RESET}"; }
ui_ok()     { echo -e "${GREEN}${I_OK} $*${RESET}"; }
ui_fail()   { echo -e "${RED}${I_FAIL} $*${RESET}"; }
cmd_exists() { command -v "$1" >/dev/null 2>&1; }

# --- 顶部仪表盘 (Dashboard) ---
show_dashboard() {
    clear
    local os_info=""; [ -f /etc/os-release ] && os_info=$(grep "^PRETTY_NAME" /etc/os-release | cut -d= -f2 | tr -d '"') || os_info=$(cat /etc/issue | head -n 1)
    local ip_addr=$(hostname -I 2>/dev/null | cut -d' ' -f1); [ -z "$ip_addr" ] && ip_addr="127.0.0.1"
    local mode_tag=""
    [ "$SEC_LOCAL_MODE" = 1 ] && mode_tag=" [本地模式]"
    local time_now=$(date "+%Y-%m-%d %H:%M")
    local user_now=$(whoami)

    ui_header
    echo -e "${BOLD}${CYAN}           ${I_MAIN} Linux Server Toolbox v${SEC_TOOLBOX_VERSION}${mode_tag} ${RESET}"
    ui_header
    printf "  ${I_SYS} 系统: ${WHITE}%-30s ${GREY} IP: ${WHITE}%-15s${RESET}\n" "${os_info:0:30}" "$ip_addr"
    printf "  ${GREY}⏰ 时间: ${WHITE}%-30s ${GREY} 用户: ${WHITE}%-15s${RESET}\n" "$time_now" "$user_now"
    ui_line
}

# --- 核心函数：下载 ---
download_script() {
    local name="$1"
    case "$name" in
        system-hardening.sh|ssh-policy.sh|ping-control.sh|network-acceleration.sh|miscellaneous.sh|dns-manager.sh|local-server.sh|lib/docker.sh|lib/swap.sh|lib/certificate.sh|lib/platform.sh|lib/apt.sh|lib/bbr.sh|lib/fail2ban.sh|lib/apt-rewrite.awk|platforms/debian.sh|platforms/ubuntu.sh|platforms/rhel.sh) ;;
        *) ui_fail "无效组件路径: $name"; return 1 ;;
    esac
    local url="${GITHUB_BASE}/${name}" mirror
    local mirror_file="${SEC_GITHUB_ACCEL_FILE:-/etc/sec-toolbox/github-mirrors}"
    # 网络加速模块保存的首选源在下一次下载时生效；按数据读取，绝不 source 配置。
    if [ -f "$mirror_file" ]; then
        while IFS= read -r mirror || [ -n "$mirror" ]; do
            [[ "$mirror" =~ ^https://[^[:space:]]+$ ]] || continue
            url="${mirror%/}/aichenshidelibing/linux-server-toolbox/main/${name}"
            break
        done < "$mirror_file"
    fi

    if [ "$SEC_LOCAL_MODE" = 1 ]; then
        if [ -f "$name" ]; then
            echo -e "${GREY}[本地] 已就绪 $name${RESET}"
            return 0
        fi
        echo -e "${RED}失败 (本地模式且 $name 不存在)${RESET}"
        return 1
    fi

    local tmp ok=0
    mkdir -p -- "$(dirname "$name")" || return 1
    tmp=$(mktemp "$(dirname "$name")/.$(basename "$name").XXXXXX") || return 1
    echo -ne "${CYAN}${I_DL} 正在获取 ${name}... ${RESET}"
    if cmd_exists wget; then
        wget -q --timeout=15 --tries=2 -O "$tmp" "$url" && ok=1
    elif cmd_exists curl; then
        curl -fsSL --connect-timeout 10 --max-time 60 -o "$tmp" "$url" && ok=1
    fi
    # 下载失败/HTML 错误页不能覆盖已有可用脚本；标记和语法检查不是签名验证。
    if [ "$ok" -eq 1 ] && [ -s "$tmp" ] &&
       sed -i 's/\r$//' "$tmp" && grep -Fq "$TAG_MARKER" "$tmp" && validate_component "$name" "$tmp"; then
        if chmod +x "$tmp" && mv -f -- "$tmp" "$name"; then
            echo -e "${GREEN}成功${RESET}"
            return 0
        fi
    fi
    rm -f -- "$tmp"
    echo -e "${RED}失败 (下载或校验失败，原文件未替换)${RESET}"
    return 1
}

# 公共逻辑只维护一份，平台适配文件仅下载当前发行版对应的一份。
validate_component() {
    if [[ "$1" == *.awk ]]; then
        awk -f "$2" /dev/null >/dev/null
    else
        bash -n "$2"
    fi
}
ensure_platform() {
    if [ ! -f lib/platform.sh ]; then download_script lib/platform.sh || return 1; fi
    source ./lib/platform.sh
    detect_platform || return 1
}
download_module() {
    local name="$1" part
    if [ "$name" = miscellaneous.sh ]; then
        for part in lib/platform.sh lib/docker.sh lib/swap.sh lib/certificate.sh; do
            download_script "$part" || return 1
        done
    fi
    if [ "$name" = system-hardening.sh ]; then
        download_script lib/platform.sh || return 1
        source ./lib/platform.sh
        detect_platform || return 1
        for part in lib/apt.sh lib/bbr.sh lib/fail2ban.sh lib/apt-rewrite.awk "platforms/$SEC_PLATFORM.sh" ssh-policy.sh; do
            download_script "$part" || return 1
        done
    fi
    download_script "$name"
}

# --- 启动预检查：检查远端是否有更新版本（可跳过） ---
check_update() {
    [ "$SEC_LOCAL_MODE" = 1 ] && return 0
    [ "$SEC_UPDATE_CHECK" != 1 ] && return 0
    local remote_ver="" tmp
    tmp=$(mktemp 2>/dev/null) || return 1
    if cmd_exists curl; then
        curl -fsSL --connect-timeout 3 --max-time 8 -o "$tmp" "$SEC_TOOLBOX_VERSION_URL" >/dev/null 2>&1
    elif cmd_exists wget; then
        wget -q -O "$tmp" --timeout=5 --tries=1 "$SEC_TOOLBOX_VERSION_URL" >/dev/null 2>&1
    fi
    if [ -s "$tmp" ]; then
        remote_ver=$(grep -E '^# SEC_TOOLBOX_VERSION=' "$tmp" 2>/dev/null | head -1 | cut -d= -f2 | tr -d '[:space:]')
    fi
    rm -f -- "$tmp" 2>/dev/null
    [ -z "$remote_ver" ] && return 0
    [ "$remote_ver" = "$SEC_TOOLBOX_VERSION" ] && return 0
    echo -e "${YELLOW}${I_WARN} 远端版本: $remote_ver (本地: $SEC_TOOLBOX_VERSION)${RESET}"
    echo -ne "${CYAN}是否进入 [9] 下载中心更新? (y/N/s=永久跳过本次会话): ${RESET}"
    read -r upd
    case "$upd" in
        y|Y|yes|YES) menu_download; return 0 ;;
        s|S|skip)   SEC_UPDATE_CHECK=0; return 0 ;;
        *)          return 0 ;;
    esac
}

# --- 本地自检：语法与基础完整性 ---
self_check() {
    local scripts="install.sh system-hardening.sh ssh-policy.sh ping-control.sh network-acceleration.sh miscellaneous.sh dns-manager.sh local-server.sh lib/docker.sh lib/swap.sh lib/certificate.sh lib/platform.sh lib/apt.sh lib/bbr.sh lib/fail2ban.sh platforms/${SEC_PLATFORM:-unknown}.sh"
    local failed=0 err
    err=$(mktemp) || return 1

    echo ""
    echo -e "${BOLD}${I_CHECK} 本地自检 / 语法检查${RESET}"
    ui_line
    for script in $scripts; do
        if [ ! -f "$script" ]; then
            echo -e "${YELLOW}${I_WARN} $script 不存在，跳过。${RESET}"
            continue
        fi

        echo -ne "${CYAN}检查 $script ... ${RESET}"
        if bash -n "$script" 2>"$err"; then
            echo -e "${GREEN}通过${RESET}"
        else
            echo -e "${RED}失败${RESET}"
            sed 's/^/    /' "$err"
            failed=1
        fi
    done
    rm -f "$err"
    ui_line

    if [ "$failed" -eq 0 ]; then
        ui_ok "自检完成，未发现 Bash 语法错误。"
    else
        ui_fail "发现语法错误，请先修复后再运行加固功能。"
    fi
    echo -ne "${YELLOW}${I_INFO} 按任意键返回主菜单...${RESET}"
    read -n 1 -s -r
}

# --- 子菜单：下载管理 ---
menu_download() {
    while true; do
        show_dashboard
        echo -e "${BOLD}下载/更新中心${RESET}"
        ui_line
        echo " [1] 下载 system-hardening.sh (全能管家/修复)"
        echo " [2] 下载 ssh-policy.sh (SSH密钥配置)"
        echo " [3] 下载 ping-control.sh (网络隐身/禁Ping)"
        ui_line
        echo " [4] 拉取 network-acceleration.sh (WARP + GitHub加速源自动配置 - 按需)"
        echo " [5] 下载 miscellaneous.sh (杂项：Docker / Swap / 证书 - 按需)"
        echo " [6] 下载 dns-manager.sh (多源判定并配置 DNS - 按需)"
        echo " [7] 下载 local-server.sh (本地服务器：网络 / 硬件 / 服务 / 日志 - 按需)"
        echo " [a] 一键更新所有脚本 (All)"
        echo " [q] 返回主菜单"
        ui_line
        echo -ne "${CYAN}请输入选择: ${RESET}"
        read -r dl_choice || return 0

        case "$dl_choice" in
            1) download_module "system-hardening.sh"; sleep 1 ;;
            2) download_module "ssh-policy.sh"; sleep 1 ;;
            3) download_module "ping-control.sh"; sleep 1 ;;
            4) download_script "network-acceleration.sh"; sleep 1 ;;
            5) download_module "miscellaneous.sh"; sleep 1 ;;
            6) download_script "dns-manager.sh"; sleep 1 ;;
            7) download_module "local-server.sh"; sleep 1 ;;
            a|A) local failed=0
                for s in system-hardening.sh ssh-policy.sh ping-control.sh network-acceleration.sh miscellaneous.sh dns-manager.sh local-server.sh; do download_module "$s" || failed=1; done
                if [ "$failed" -eq 0 ]; then ui_ok "同步完成。"; else ui_fail "部分脚本下载失败，已保留原文件。"; fi
                sleep 1; return ;;
            q|Q) return ;;
        esac
    done
}

# --- 核心功能：清理脚本 ---
cleanup_scripts() {
    echo ""
    echo -e "${YELLOW}${I_WARN} 即将通过特征码扫描并清理本工具箱的所有子脚本...${RESET}"
    local current_script
    current_script=$(basename "$0")
    local files=()
    local f

    for f in *.sh lib/*.sh lib/*.awk platforms/*.sh; do
        [ -e "$f" ] || continue
        [ "$f" = "$current_script" ] && continue
        grep -q "$TAG_MARKER" "$f" 2>/dev/null && files+=("$f")
    done

    if [ "${#files[@]}" -gt 0 ]; then
        printf "${WHITE}发现待删文件:${RESET}\n"
        printf "  ${YELLOW}%s${RESET}\n" "${files[@]}"
        read -p "确认清理？(yes/no): " c
        if [ "$c" == "yes" ]; then
            rm -f -- "${files[@]}"
            ui_ok "清理完成。"
        else
            echo "已取消。"
        fi
    else
        echo "未发现可清理脚本。"
    fi
    sleep 1.5
}

# --- 主菜单循环 ---
main_menu() {
    while true; do
        show_dashboard
        st() { [ -f "$1" ] && echo "${GREEN}已就绪${RESET}" || echo "${GREY}未下载${RESET}"; }
        
        echo -e "${BOLD}工具列表${RESET}"
        ui_line
        printf " [1] %-30s [状态: %s]\n" "基础管家 (system-hardening.sh)" "$(st system-hardening.sh)"
        echo -e "     ${GREY}└─ APT源优化 / 基础工具 / SSH低风险项 / 权限与日志修复${RESET}"
        printf " [2] %-30s [状态: %s]\n" "SSH策略中心 (ssh-policy.sh)" "$(st ssh-policy.sh)"
        echo -e "     ${GREY}└─ 密钥部署 / 改端口 / 密码登录 / Root登录策略 / 回滚${RESET}"
        printf " [3] %-30s [状态: %s]\n" "网络隐身 (ping-control.sh)" "$(st ping-control.sh)"
        echo -e "     ${GREY}└─ 开启或关闭禁 Ping / 隐藏服务器存活状态${RESET}"
        [ -f "network-acceleration.sh" ] && { printf " [4] %-30s [状态: %s]\n" "出口与加速源 (network-acceleration.sh)" "$(st network-acceleration.sh)"; echo -e "     ${GREY}└─ WARP 安装 / GitHub 镜像源自动配置${RESET}"; }
        ui_line
        printf " [5] %-30s [状态: %s]\n" "杂项 (miscellaneous.sh)" "$(st miscellaneous.sh)"
        echo -e "     ${GREY}└─ Docker 安装源自动兜底 / 可信镜像配置 / Swap / 证书申请与续期${RESET}"
        printf " [6] %-30s [状态: %s]\n" "智能 DNS (dns-manager.sh)" "$(st dns-manager.sh)"
        echo -e "     ${GREY}└─ 多地理源投票判定，检查托管方式后配置适用 DNS${RESET}"
        echo " [7] 本地自检 (检查脚本语法)"
        echo " [8] 智能清理 (清理所有工具脚本)"
        echo " [9] 下载中心 (单独下载或批量更新)"
        printf " [10] %-30s [状态: %s]\n" "本地服务器 (local-server.sh)" "$(st local-server.sh)"
        echo -e "     ${GREY}└─ IP / DNS、磁盘健康、主机时间、服务与日志${RESET}"
        echo " [q] 退出主控台"
        ui_line
        echo -ne "${CYAN}请选择操作编号: ${RESET}"
        read -r CHOICE || return 0

        case "$CHOICE" in
            [1-6]|10)
                local S
                case "$CHOICE" in
                    1) S=system-hardening.sh ;;
                    2) S=ssh-policy.sh ;;
                    3) S=ping-control.sh ;;
                    4) S=network-acceleration.sh ;;
                    5) S=miscellaneous.sh ;;
                    6) S=dns-manager.sh ;;
                    10) S=local-server.sh ;;
                esac
                if [ -f "$S" ]; then bash ./"$S"
                else ui_fail "$S 缺失，请先选 9 进入下载中心。"; sleep 2; fi ;;
            7) self_check ;;
            8) cleanup_scripts ;;
            9) menu_download ;;
            q|Q) echo -e "${CYAN}感谢使用，再见。${RESET}"; exit 0 ;;
        esac
    done
}

# --- 前置检查 ---
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
[ "$(id -u)" -eq 0 ] || { echo -e "${RED}${I_FAIL} 错误: 请使用 root 权限运行。${RESET}"; exit 1; }

# 先识别明确支持的发行版，再下载对应组件。
ensure_platform || exit 1
printf "检测到: %s %s (%s)，适配: %s\n" "$SEC_OS_ID" "$SEC_OS_VERSION" "$SEC_ARCH" "$SEC_PLATFORM"

# 启动预检查：检测远端版本
[ "$SEC_LOCAL_MODE" = 1 ] || check_update

# 基础加固与 SSH 策略默认自动下载；其他模块按需获取。
NEED_INIT=0
for core in system-hardening.sh ssh-policy.sh lib/apt.sh lib/bbr.sh lib/fail2ban.sh lib/apt-rewrite.awk "platforms/$SEC_PLATFORM.sh"; do
    [ ! -f "$core" ] && NEED_INIT=1
done

if [ "$NEED_INIT" = 1 ] && [ "$SEC_LOCAL_MODE" != 1 ]; then
    show_dashboard
    echo -e "${YELLOW}${I_WARN} 检测到核心组件缺失，正在进行初始化下载...${RESET}"
    download_module "system-hardening.sh" || exit 1
    sleep 1
fi

if [ "$NEED_INIT" = 1 ] && [ "$SEC_LOCAL_MODE" = 1 ]; then
    ui_fail "本地模式组件不完整，请使用完整项目或联网下载当前系统组件。"
    exit 1
fi
main_menu

fi
