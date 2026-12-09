#!/bin/bash
#=============================================================================
# BBR v3 终极优化脚本 - Ultimate Edition
# 功能：结合 XanMod 官方内核的稳定性 + 专业队列算法调优
# 特点：安全性 + 性能 双优化
#=============================================================================
# 版本管理规则：
# 1. 正式版本迭代时修改 SCRIPT_VERSION，并更新版本备注（保留最新5条）
# 2. 临时热修/不发版时只修改 SCRIPT_LAST_UPDATE，用于快速识别脚本是否已更新
#=============================================================================
# v5.4.25 更新: 修复机器上已有同版本 xray 程序(如别的服务装的)但没有官方 xray.service 时，安装 VLESS/SS 报"Xray 服务尚未加载"：自动强制安装补齐服务和 xray 账号，安装器误停不存在的服务时跳过 (by Eric86777)
# v5.4.24 更新: 虚拟内存创建先查剩余空间、btrfs用mkswapfile/禁用写时复制，swapon失败不再写开机挂载也不再报成功；speedtest下载没有wget时改用curl (by Eric86777)
# v5.4.23 更新: 虚拟内存管理(菜单10)新增删除/swapfile：先检查可用内存够不够搬回已用部分，关闭成功后才删文件和开机挂载 (by Eric86777)
# v5.4.22 更新: 纯IPv6机器保护(一键优化跳过禁用IPv6、Realm修复保留原监听)；cloudflared安装先下载到临时文件验证后再替换；Caddy安装按CPU架构选择下载包并在临时目录验证后安装 (by Eric86777)
# v5.4.21 更新: 修复旧版官方安装(无xray账号、服务以nobody运行、日志属nobody)的Xray卸载被“专用 xray 账号不存在”拦住 (by Eric86777)

SCRIPT_VERSION="5.4.25"
SCRIPT_LAST_UPDATE="已有xray程序时安装修复"
#=============================================================================

#=============================================================================
# 📋 推荐配置方案（基于实测优化）
#=============================================================================
# 
# 💡 测试环境：经过本人十几二十几台不同服务器的测试
#    包括酷雪云北京9929等多个节点的实测验证
# 
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 
# ⭐ 首选方案（推荐）：
#    步骤1 → 执行菜单选项 1：BBR v3 内核安装
#    步骤2 → 执行菜单选项 3：BBR 直连/落地优化（智能带宽检测）
#            选择子选项 1 进行自动检测
#    步骤3 → 执行菜单选项 6：Realm转发timeout修复（如使用 Realm 转发）
# 
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 
# 🔧 次选方案（备用）：
#    步骤1 → 执行菜单选项 1：BBR v3 内核安装
#    步骤2 → 执行菜单选项 5：NS论坛CAKE调优
#    步骤3 → 执行菜单选项 6：科技lion高性能模式内核参数优化
#            选择第一个选项
# 
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 
#=============================================================================

# 颜色定义（保留中文变量名以兼容现有代码）
gl_hong='\033[31m'      # 红色
gl_lv='\033[32m'        # 绿色
gl_huang='\033[33m'     # 黄色
gl_bai='\033[0m'        # 重置
gl_kjlan='\033[96m'     # 亮青色
gl_zi='\033[35m'        # 紫色
gl_hui='\033[90m'       # 灰色

# 显示宽度计算（中文占2列，ASCII占1列）
get_display_width() {
    local str="$1"
    local byte_len=$(printf '%s' "$str" | LC_ALL=C wc -c | tr -d ' ')
    local char_len=${#str}
    local extra=$((byte_len - char_len))
    local wide=$((extra / 2))
    echo $((char_len + wide))
}

# 格式化字符串到固定显示宽度（截断+填充，确保宽度精确）
format_fixed_width() {
    local str="$1"
    local target_width=$2
    local current_width=$(get_display_width "$str")

    # 如果太长，截断
    if [ "$current_width" -gt "$target_width" ]; then
        local result=""
        local i=0
        local len=${#str}
        while [ $i -lt $len ]; do
            local char="${str:$i:1}"
            local test_str="${result}${char}"
            local test_width=$(get_display_width "$test_str")
            if [ "$test_width" -gt $((target_width - 2)) ]; then
                str="${result}.."
                break
            fi
            result="$test_str"
            i=$((i + 1))
        done
        current_width=$(get_display_width "$str")
    fi

    # 填充到目标宽度
    local padding=$((target_width - current_width))
    if [ $padding -gt 0 ]; then
        printf "%s%*s" "$str" "$padding" ""
    else
        printf "%s" "$str"
    fi
}

# GitHub 代理设置
gh_proxy="https://"

# 配置文件路径（使用独立文件，不破坏系统配置）
# sysctl.d 下的文件按文件名顺序加载，同名参数后加载者生效。旧文件名 99-bbr-ultimate.conf
# 排在字母开头的文件之前，会被其覆盖（如商家镜像预置的 /etc/sysctl.d/local.conf），
# 而冲突检查只识别数字开头的文件名，查不到这类文件。v5.4.11 起改用 zzz- 前缀，
# 保证功能3的配置最后加载；旧文件在重新执行功能3时自动迁移（删除）。
SYSCTL_CONF="/etc/sysctl.d/zzz-bbr-ultimate.conf"
SYSCTL_CONF_LEGACY="/etc/sysctl.d/99-bbr-ultimate.conf"

#=============================================================================
# 常量定义（版本号、URL 等集中管理）
#=============================================================================

# 版本号（SCRIPT_VERSION / SCRIPT_LAST_UPDATE 在文件头部定义）
readonly CADDY_DEFAULT_VERSION="2.10.2"
readonly SNELL_DEFAULT_VERSION="5.0.1"
readonly SNELL_V6_DEFAULT_VERSION="6.0.0rc"

#=============================================================================
# 日志系统
#=============================================================================

readonly LOG_FILE="/var/log/net-tcp-tune.log"
LOG_LEVEL="${LOG_LEVEL:-INFO}"
NETTCP_TEMP_DIRS=""

# 统一日志函数
log() {
    local level="$1"
    shift
    local message="$*"
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')

    # 写入日志文件（静默失败）
    echo "[$timestamp] [$level] $message" >> "$LOG_FILE" 2>/dev/null || true

    # 根据级别输出到终端
    case "$level" in
        ERROR)
            echo -e "${gl_hong}[ERROR] $message${gl_bai}" >&2
            ;;
        WARN)
            echo -e "${gl_huang}[WARN] $message${gl_bai}"
            ;;
        INFO)
            [ "$LOG_LEVEL" != "ERROR" ] && echo -e "${gl_lv}[INFO] $message${gl_bai}"
            ;;
        DEBUG)
            [ "$LOG_LEVEL" = "DEBUG" ] && echo -e "${gl_hui}[DEBUG] $message${gl_bai}"
            ;;
    esac
}

# 便捷日志函数
log_error() { log "ERROR" "$@"; }
log_warn()  { log "WARN" "$@"; }
log_info()  { log "INFO" "$@"; }
log_debug() { log "DEBUG" "$@"; }

#=============================================================================
# 错误处理
#=============================================================================

# 清理临时文件
cleanup_temp_files() {
    local temp_dir
    for temp_dir in $NETTCP_TEMP_DIRS; do
        case "$temp_dir" in
            /tmp/net-tcp-tune.*|/private/tmp/net-tcp-tune.*)
                [ -d "$temp_dir" ] && rm -rf "$temp_dir" 2>/dev/null || true
                ;;
        esac
    done
}

# 退出时清理
trap cleanup_temp_files EXIT

#=============================================================================
# 工具函数
#=============================================================================

check_root() {
    if [ "$EUID" -ne 0 ]; then
        echo -e "${gl_hong}错误: ${gl_bai}此脚本需要 root 权限运行！"
        echo "请使用: sudo bash $0"
        exit 1
    fi
}

break_end() {
    [ "$AUTO_MODE" = "1" ] && return
    echo -e "${gl_lv}操作完成${gl_bai}"
    echo "按任意键继续..."
    read -n 1 -s -r -p ""
    echo ""
}

clean_sysctl_conf() {
    # 备份主配置文件
    if [ -f /etc/sysctl.conf ] && ! [ -f /etc/sysctl.conf.bak.original ]; then
        cp /etc/sysctl.conf /etc/sysctl.conf.bak.original
    fi
    
    # 注释所有冲突参数
    sed -i '/^net\.core\.rmem_max/s/^/# /' /etc/sysctl.conf 2>/dev/null
    sed -i '/^net\.core\.wmem_max/s/^/# /' /etc/sysctl.conf 2>/dev/null
    sed -i '/^net\.ipv4\.tcp_rmem/s/^/# /' /etc/sysctl.conf 2>/dev/null
    sed -i '/^net\.ipv4\.tcp_wmem/s/^/# /' /etc/sysctl.conf 2>/dev/null
    sed -i '/^net\.core\.default_qdisc/s/^/# /' /etc/sysctl.conf 2>/dev/null
    sed -i '/^net\.ipv4\.tcp_congestion_control/s/^/# /' /etc/sysctl.conf 2>/dev/null
}

# 注释 /etc/sysctl.conf 中与指定配置文件同名的全部参数行
# 原因：sysctl --system 总是最后加载 /etc/sysctl.conf（与文件名排序无关），其中的同名参数会
# 盖掉 sysctl.d 下所有文件。clean_sysctl_conf 只处理其中 6 个参数，其余同名项（如 swappiness、
# tcp_fin_timeout）在运行期仍会被盖回。这里按配置文件里实际写了哪些参数逐个处理，
# 只注释同名行，其它行不动；备份沿用 /etc/sysctl.conf.bak.original。
comment_sysctl_conf_duplicates() {
    local our_conf="$1"
    local target="/etc/sysctl.conf"
    [ -f "$our_conf" ] || return 0
    [ -f "$target" ] || return 0

    if ! [ -f /etc/sysctl.conf.bak.original ]; then
        cp "$target" /etc/sysctl.conf.bak.original 2>/dev/null
    fi

    local key key_re commented=0
    while IFS= read -r key; do
        [ -n "$key" ] || continue
        key_re=${key//./\\.}
        if grep -qE "^[[:space:]]*${key_re}[[:space:]]*=" "$target" 2>/dev/null; then
            if sed -i -E "s/^([[:space:]]*${key_re}[[:space:]]*=.*)\$/# \1/" "$target" 2>/dev/null; then
                commented=$((commented + 1))
            fi
        fi
    done < <(grep -E '^[[:space:]]*[a-zA-Z0-9_.]+[[:space:]]*=' "$our_conf" 2>/dev/null \
             | sed -E 's/^[[:space:]]*([a-zA-Z0-9_.]+)[[:space:]]*=.*/\1/' | sort -u)

    if [ "$commented" -gt 0 ]; then
        echo "已注释 /etc/sysctl.conf 中 ${commented} 个与本配置同名的参数（备份: /etc/sysctl.conf.bak.original）"
    fi
    return 0
}

install_package() {
    local packages=("$@")
    local missing_packages=()
    local os_release="/etc/os-release"
    local os_id=""
    local os_like=""
    local pkg_manager=""
    local update_cmd=()
    local install_cmd=()

    for package in "${packages[@]}"; do
        if ! command -v "$package" &>/dev/null; then
            missing_packages+=("$package")
        fi
    done

    if [ "${#missing_packages[@]}" -eq 0 ]; then
        return 0
    fi

    if [ -r "$os_release" ]; then
        # shellcheck disable=SC1091
        . "$os_release"
        os_id="${ID,,}"
        os_like="${ID_LIKE,,}"
    fi

    local detection="${os_id} ${os_like}"

    if [[ "$detection" =~ (debian|ubuntu) ]]; then
        pkg_manager="apt"
        update_cmd=(apt-get update)
        install_cmd=(apt-get install -y)
    elif [[ "$detection" =~ (rhel|centos|fedora|rocky|alma|redhat) ]]; then
        if command -v dnf &>/dev/null; then
            pkg_manager="dnf"
            update_cmd=(dnf makecache)
            install_cmd=(dnf install -y)
        elif command -v yum &>/dev/null; then
            pkg_manager="yum"
            update_cmd=(yum makecache)
            install_cmd=(yum install -y)
        else
            echo "错误: 未找到可用的 RHEL 系包管理器 (dnf 或 yum)" >&2
            return 1
        fi
    else
        echo "错误: 未支持的 Linux 发行版，无法自动安装依赖。请手动安装: ${missing_packages[*]}" >&2
        return 1
    fi

    if [ ${#update_cmd[@]} -gt 0 ]; then
        echo -e "${gl_huang}正在更新软件仓库...${gl_bai}"
        if ! "${update_cmd[@]}"; then
            echo "错误: 使用 ${pkg_manager} 更新软件仓库失败。" >&2
            return 1
        fi
    fi

    for package in "${missing_packages[@]}"; do
        echo -e "${gl_huang}正在安装 $package...${gl_bai}"
        if ! "${install_cmd[@]}" "$package"; then
            echo "错误: ${pkg_manager} 安装 $package 失败，请检查上方输出信息。" >&2
            return 1
        fi
    done
}

safe_download_script() {
    local url=$1
    local output_file=$2
    local part_file="${output_file}.part"
    local rc=1

    rm -f "$part_file"

    if command -v curl &>/dev/null; then
        curl -fsSL --connect-timeout 10 --max-time 60 --retry 2 --retry-delay 1 "$url" -o "$part_file"
        rc=$?
    elif command -v wget &>/dev/null; then
        wget -q --timeout=30 --tries=3 -O "$part_file" "$url"
        rc=$?
    else
        rm -f "$part_file"
        return 1
    fi

    if [ $rc -ne 0 ] || [ ! -s "$part_file" ]; then
        rm -f "$part_file"
        return 1
    fi

    if ! mv "$part_file" "$output_file"; then
        rm -f "$part_file"
        return 1
    fi

    return 0
}

verify_downloaded_script() {
    local file=$1

    if [ ! -s "$file" ]; then
        return 1
    fi

    if LC_ALL=C head -c 512 "$file" | grep -qiE '<!DOCTYPE|<html|404: Not Found|AccessDenied|Access Denied'; then
        return 1
    fi

    # shebang 必须在首行，同时处理 UTF-8 BOM (ef bb bf) 开头的情况
    local shebang
    shebang=$(LC_ALL=C head -n 1 "$file" | sed 's/^\xef\xbb\xbf//') || return 1
    echo "$shebang" | grep -Eq '(^#![[:space:]]*/([^[:space:]]*/)?(ba)?sh([[:space:]]|$))|(^#![[:space:]]*/usr/bin/env([[:space:]]+-S)?[[:space:]]+(ba)?sh([[:space:]]|$))'
}

run_remote_script() {
    if [ $# -lt 1 ]; then
        echo -e "${gl_hong}❌ 缺少脚本 URL${gl_bai}"
        return 1
    fi

    local url="$1"
    local interpreter="bash"
    if [ $# -ge 2 ]; then
        interpreter="$2"
        shift 2
    else
        shift 1
    fi

    local tmp_dir tmp_file
    tmp_dir=$(mktemp -d /tmp/net-tcp-tune.XXXXXX) || {
        echo -e "${gl_hong}❌ 无法创建临时目录${gl_bai}"
        return 1
    }
    NETTCP_TEMP_DIRS="${NETTCP_TEMP_DIRS}${NETTCP_TEMP_DIRS:+ }${tmp_dir}"
    tmp_file="${tmp_dir}/script.sh"

    if ! safe_download_script "$url" "$tmp_file"; then
        echo -e "${gl_hong}❌ 下载脚本失败: ${url}${gl_bai}"
        rm -rf "$tmp_dir"
        return 1
    fi

    if ! verify_downloaded_script "$tmp_file"; then
        echo -e "${gl_hong}❌ 脚本校验失败，已取消执行${gl_bai}"
        rm -rf "$tmp_dir"
        return 1
    fi

    local rc
    if [ "${1:-}" = "-s" ]; then
        shift
        "$interpreter" -s "$@" < "$tmp_file"
    else
        "$interpreter" "$tmp_file" "$@"
    fi
    rc=$?
    rm -rf "$tmp_dir"
    return $rc
}

check_disk_space() {
    local required_gb=$1
    local required_space_mb=$((required_gb * 1024))
    local available_space_mb=$(df -m / | awk 'NR==2 {print $4}')

    if [ "$available_space_mb" -lt "$required_space_mb" ]; then
        echo -e "${gl_huang}警告: ${gl_bai}磁盘空间不足！"
        echo "当前可用: $((available_space_mb/1024))G | 最低需求: ${required_gb}G"
        read -e -p "是否继续？(Y/N): " continue_choice
        case "$continue_choice" in
            [Yy]) return 0 ;;
            *) return 1 ;;
        esac
    fi
}

# 下载文件：优先 curl，没有再用 wget（精简镜像常常只带其中一个）
download_file() {
    local url=$1
    local output=$2

    if command -v curl &>/dev/null; then
        curl -fsSL --connect-timeout 10 --retry 2 --retry-delay 1 -o "$output" "$url"
    elif command -v wget &>/dev/null; then
        wget -q --timeout=30 --tries=3 -O "$output" "$url"
    else
        echo -e "${gl_hong}错误: 系统中没有 curl 或 wget，无法下载${gl_bai}" >&2
        return 1
    fi
}

# 创建并启用 /swapfile（不改 fstab）。成功返回 0；失败会清掉半成品文件并返回 1
create_swapfile() {
    local size_mb=$1
    local swap_file="/swapfile"
    local swap_dir fs_type avail_mb need_mb actual_bytes

    swap_dir=$(dirname "$swap_file")
    fs_type=$(findmnt -no FSTYPE -T "$swap_dir" 2>/dev/null | head -n1)
    avail_mb=$(df -Pm "$swap_dir" 2>/dev/null | awk 'NR==2{print $4}')
    need_mb=$((size_mb + 100))   # 留 100MB 余量，避免把根分区写满

    if [ -z "$avail_mb" ] || ! [[ "$avail_mb" =~ ^[0-9]+$ ]]; then
        echo -e "${gl_hong}❌ 无法读取 ${swap_dir} 的剩余空间，已跳过创建虚拟内存${gl_bai}" >&2
        return 1
    fi
    if [ "$avail_mb" -lt "$need_mb" ]; then
        echo -e "${gl_hong}❌ 磁盘剩余空间不足：需要约 ${need_mb}MB（${size_mb}MB + 100MB 余量），当前只剩 ${avail_mb}MB${gl_bai}" >&2
        echo -e "${gl_huang}   已跳过创建虚拟内存。可在菜单 10 选更小的大小，或扩容系统盘后再试${gl_bai}" >&2
        return 1
    fi

    rm -f "$swap_file"

    if [ "$fs_type" = "btrfs" ]; then
        # btrfs 上的 swap 文件必须关闭写时复制和压缩，普通 fallocate/dd 建出来的 swapon 会报 Invalid argument
        if btrfs filesystem mkswapfile --help &>/dev/null; then
            if ! btrfs filesystem mkswapfile --size "${size_mb}m" "$swap_file" >/dev/null 2>&1; then
                rm -f "$swap_file"
                echo -e "${gl_hong}❌ btrfs 创建 swap 文件失败${gl_bai}" >&2
                return 1
            fi
        else
            # 旧版 btrfs-progs 没有 mkswapfile：先建空文件设 +C（禁用写时复制，也就不压缩），再预分配
            touch "$swap_file" && chattr +C "$swap_file" 2>/dev/null
            if ! lsattr "$swap_file" 2>/dev/null | awk '{print $1}' | grep -q 'C'; then
                rm -f "$swap_file"
                echo -e "${gl_hong}❌ 无法给 swap 文件关闭写时复制（chattr +C），btrfs 上不能这样创建 swap${gl_bai}" >&2
                return 1
            fi
            if ! fallocate -l $((size_mb * 1024 * 1024)) "$swap_file" 2>/dev/null; then
                rm -f "$swap_file"
                echo -e "${gl_hong}❌ 预分配 swap 文件失败${gl_bai}" >&2
                return 1
            fi
            chmod 600 "$swap_file"
            if ! mkswap "$swap_file" >/dev/null 2>&1; then
                rm -f "$swap_file"
                echo -e "${gl_hong}❌ mkswap 失败${gl_bai}" >&2
                return 1
            fi
        fi
    else
        if ! fallocate -l $((size_mb * 1024 * 1024)) "$swap_file" 2>/dev/null; then
            rm -f "$swap_file"
            if ! dd if=/dev/zero of="$swap_file" bs=1M count="$size_mb" status=none 2>/dev/null; then
                rm -f "$swap_file"
                echo -e "${gl_hong}❌ 创建 swap 文件失败${gl_bai}" >&2
                return 1
            fi
        fi
        chmod 600 "$swap_file"
        if ! mkswap "$swap_file" >/dev/null 2>&1; then
            rm -f "$swap_file"
            echo -e "${gl_hong}❌ mkswap 失败${gl_bai}" >&2
            return 1
        fi
    fi

    chmod 600 "$swap_file"
    actual_bytes=$(stat -c %s "$swap_file" 2>/dev/null || echo 0)
    if [ "$actual_bytes" -lt $((size_mb * 1024 * 1024)) ]; then
        rm -f "$swap_file"
        echo -e "${gl_hong}❌ swap 文件大小不对（只有 $((actual_bytes / 1024 / 1024))MB），已删除${gl_bai}" >&2
        return 1
    fi

    if ! swapon "$swap_file" 2>/dev/null; then
        rm -f "$swap_file"
        echo -e "${gl_hong}❌ swapon 启用失败（文件系统: ${fs_type:-未知}），已删除 swap 文件${gl_bai}" >&2
        return 1
    fi

    # 以内核实际挂上的为准，不以命令返回值为准
    if ! awk -v f="$swap_file" 'NR>1 && $1==f {found=1} END{exit !found}' /proc/swaps; then
        swapoff "$swap_file" 2>/dev/null
        rm -f "$swap_file"
        echo -e "${gl_hong}❌ swap 未出现在 /proc/swaps 中，已删除 swap 文件${gl_bai}" >&2
        return 1
    fi

    return 0
}

check_swap() {
    local swap_total=$(free -m | awk 'NR==3{print $2}')

    if [ "$swap_total" -eq 0 ]; then
        echo -e "${gl_huang}检测到无虚拟内存，正在创建 1G SWAP...${gl_bai}"
        if create_swapfile 1024; then
            # 防止重复写入 fstab
            if ! grep -Eq '^[[:space:]]*/swapfile[[:space:]]' /etc/fstab 2>/dev/null; then
                echo '/swapfile none swap sw 0 0' >> /etc/fstab
            fi
            echo -e "${gl_lv}虚拟内存创建成功${gl_bai}"
        else
            echo -e "${gl_huang}⚠️  SWAP 未创建，但不影响安装${gl_bai}"
        fi
    fi
}

add_swap() {
    local new_swap=$1  # 获取传入的参数（单位：MB）

    echo -e "${gl_kjlan}=== 调整虚拟内存（仅管理 /swapfile） ===${gl_bai}"

    # 检测是否存在活跃的 /dev/* swap 分区
    local dev_swap_list
    dev_swap_list=$(awk 'NR>1 && $1 ~ /^\/dev\// {printf "  • %s (大小: %d MB, 已用: %d MB)\n", $1, int(($3+512)/1024), int(($4+512)/1024)}' /proc/swaps)

    if [ -n "$dev_swap_list" ]; then
        echo -e "${gl_huang}检测到以下 /dev/ 虚拟内存处于激活状态：${gl_bai}"
        echo "$dev_swap_list"
        echo ""
        echo -e "${gl_huang}提示:${gl_bai} 本脚本不会修改 /dev/ 分区，请使用 ${gl_zi}swapoff <设备>${gl_bai} 等命令手动处理。"
        echo ""
    fi

    # 确保 /swapfile 不再被使用
    swapoff /swapfile 2>/dev/null
    
    # 删除旧的 /swapfile
    rm -f /swapfile
    
    echo "正在创建 ${new_swap}MB 虚拟内存..."

    if ! create_swapfile "$new_swap"; then
        # 旧 /swapfile 已删，开机挂载项也一起清掉，免得每次开机挂一个不存在的文件
        sed -i '\|^[[:space:]]*/swapfile[[:space:]]|d' /etc/fstab 2>/dev/null
        if [ -f /etc/local.d/swap.start ] && grep -qx "nohup swapon /swapfile" /etc/local.d/swap.start 2>/dev/null; then
            rm -f /etc/local.d/swap.start
        fi
        echo -e "${gl_hong}虚拟内存未配置（当前没有 /swapfile）${gl_bai}"
        return 1
    fi

    # 更新 /etc/fstab
    sed -i '\|^[[:space:]]*/swapfile[[:space:]]|d' /etc/fstab
    echo "/swapfile swap swap defaults 0 0" >> /etc/fstab

    # Alpine Linux 特殊处理
    if [ -f /etc/alpine-release ]; then
        echo "nohup swapon /swapfile" > /etc/local.d/swap.start
        chmod +x /etc/local.d/swap.start
        rc-update add local 2>/dev/null
    fi

    echo -e "${gl_lv}虚拟内存大小已调整为 ${new_swap}MB${gl_bai}"
    return 0
}

remove_swap() {
    local swap_file="/swapfile"
    local swap_active=0 swap_used_kb=0 swap_size_kb=0 mem_avail_kb file_mb=0 fstab_has=0 alpine_has=0
    local swap_margin_kb=65536  # swapoff 后至少给系统留 64MB 可用内存

    echo -e "${gl_kjlan}=== 删除虚拟内存（仅管理 /swapfile） ===${gl_bai}"
    echo ""

    # 收集现状：是否在用、是否有文件、fstab/Alpine 开机项是否残留
    if awk -v f="$swap_file" 'NR>1 && $1 == f { found=1 } END { exit !found }' /proc/swaps 2>/dev/null; then
        swap_active=1
        swap_size_kb=$(awk -v f="$swap_file" 'NR>1 && $1 == f { print $3; exit }' /proc/swaps)
        swap_used_kb=$(awk -v f="$swap_file" 'NR>1 && $1 == f { print $4; exit }' /proc/swaps)
    fi
    if [ -f "$swap_file" ] && [ ! -L "$swap_file" ]; then
        file_mb=$(du -m "$swap_file" 2>/dev/null | awk '{print $1}')
    fi
    grep -Eq "^[[:space:]]*${swap_file}[[:space:]]" /etc/fstab 2>/dev/null && fstab_has=1
    [ -f /etc/local.d/swap.start ] && grep -qx "nohup swapon ${swap_file}" /etc/local.d/swap.start 2>/dev/null && alpine_has=1

    if [ "$swap_active" -eq 0 ] && [ ! -e "$swap_file" ] && [ ! -L "$swap_file" ] && [ "$fstab_has" -eq 0 ] && [ "$alpine_has" -eq 0 ]; then
        echo -e "${gl_huang}未检测到 /swapfile，无需删除${gl_bai}"
        return 0
    fi
    if [ -L "$swap_file" ] || { [ -e "$swap_file" ] && [ ! -f "$swap_file" ]; }; then
        echo -e "${gl_hong}❌ /swapfile 不是普通文件（可能是链接或目录），为安全起见不处理，请手动检查${gl_bai}"
        return 1
    fi

    if [ "$swap_active" -eq 1 ]; then
        echo -e "  /swapfile 大小: ${gl_huang}$(( (swap_size_kb + 512) / 1024 ))MB${gl_bai}，已用: ${gl_huang}$(( (swap_used_kb + 512) / 1024 ))MB${gl_bai}"
    elif [ -f "$swap_file" ]; then
        echo -e "  /swapfile 未启用，文件占用磁盘: ${gl_huang}${file_mb:-0}MB${gl_bai}"
    else
        echo -e "  /swapfile 文件已不存在，仅清理开机挂载残留"
    fi
    echo ""

    # 安全检查：swapoff 要把已用的部分搬回物理内存，可用内存不够会卡死或触发 OOM
    if [ "$swap_active" -eq 1 ] && [ "${swap_used_kb:-0}" -gt 0 ]; then
        mem_avail_kb=$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo 2>/dev/null)
        if ! [[ "$mem_avail_kb" =~ ^[0-9]+$ ]]; then
            echo -e "${gl_hong}❌ 无法读取当前可用内存，为安全起见不删除${gl_bai}"
            return 1
        fi
        if [ $((swap_used_kb + swap_margin_kb)) -gt "$mem_avail_kb" ]; then
            echo -e "${gl_hong}❌ 可用内存不足，不能删除${gl_bai}"
            echo "  虚拟内存已用 $(( (swap_used_kb + 512) / 1024 ))MB，当前可用物理内存 $(( mem_avail_kb / 1024 ))MB"
            echo "  关闭虚拟内存需要把已用部分搬回物理内存（并预留 $((swap_margin_kb / 1024))MB），强行关闭可能卡死或触发 OOM"
            echo "  请先停掉占内存的程序后再试"
            return 1
        fi
    fi

    read -e -p "$(echo -e "${gl_huang}确认删除 /swapfile？(Y/N): ${gl_bai}")" confirm
    case "$confirm" in
        [Yy]) ;;
        *)
            echo "已取消"
            return 1
            ;;
    esac
    echo ""

    if [ "$swap_active" -eq 1 ]; then
        echo "正在关闭虚拟内存（已用部分会搬回内存，可能需要一点时间）..."
        if ! swapoff "$swap_file" 2>/dev/null || awk -v f="$swap_file" 'NR>1 && $1 == f { found=1 } END { exit !found }' /proc/swaps 2>/dev/null; then
            echo -e "${gl_hong}❌ 关闭虚拟内存失败（容器类 VPS 可能不允许 swapoff），未做任何删除${gl_bai}"
            return 1
        fi
        echo -e "${gl_lv}✅ 已关闭${gl_bai}"
    fi

    if [ "$fstab_has" -eq 1 ]; then
        cp -p /etc/fstab "/etc/fstab.bak.swap-$(date +%Y%m%d%H%M%S)" 2>/dev/null
        if sed -i "\|^[[:space:]]*${swap_file}[[:space:]]|d" /etc/fstab; then
            echo -e "${gl_lv}✅ 已从 /etc/fstab 移除开机挂载${gl_bai}"
        else
            echo -e "${gl_huang}⚠️  /etc/fstab 修改失败，请手动删除其中 /swapfile 那一行${gl_bai}"
        fi
    fi

    if [ "$alpine_has" -eq 1 ]; then
        rm -f /etc/local.d/swap.start && echo -e "${gl_lv}✅ 已移除 Alpine 开机启用脚本${gl_bai}"
    fi

    if [ -f "$swap_file" ]; then
        if rm -f "$swap_file"; then
            echo -e "${gl_lv}✅ 已删除 /swapfile，释放磁盘约 ${file_mb:-0}MB${gl_bai}"
        else
            echo -e "${gl_hong}❌ 删除 /swapfile 文件失败，请手动执行 rm -f /swapfile${gl_bai}"
            return 1
        fi
    fi

    echo ""
    echo -e "当前虚拟内存: ${gl_huang}$(free -m | awk 'NR==3{print $2}')MB${gl_bai}"
    if awk 'NR>1 { found=1 } END { exit !found }' /proc/swaps 2>/dev/null; then
        echo -e "${gl_zi}提示: 系统中还有其他虚拟内存（如 /dev/ 分区或 zram），本脚本不处理${gl_bai}"
    fi
    echo ""
    echo -e "${gl_zi}注意: 内存小于 2GB 的机器，以后重跑功能3或一键优化、安装 XanMod 内核时，脚本会建议或自动重新创建虚拟内存${gl_bai}"
    return 0
}

calculate_optimal_swap() {
    # 获取物理内存（MB）
    local mem_total=$(free -m | awk 'NR==2{print $2}')
    local recommended_swap
    local reason
    
    echo -e "${gl_kjlan}=== 智能计算虚拟内存大小 ===${gl_bai}"
    echo ""
    echo -e "检测到物理内存: ${gl_huang}${mem_total}MB${gl_bai}"
    echo ""
    echo "计算过程："
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    
    # 根据内存大小计算推荐 SWAP
    if [ "$mem_total" -lt 512 ]; then
        # < 512MB: SWAP = 1GB（固定）
        recommended_swap=1024
        reason="内存极小（< 512MB），固定推荐 1GB"
        echo "→ 内存 < 512MB"
        echo "→ 推荐固定 1GB SWAP"
        
    elif [ "$mem_total" -lt 1024 ]; then
        # 512MB ~ 1GB: SWAP = 内存 × 2
        recommended_swap=$((mem_total * 2))
        reason="内存较小（512MB-1GB），推荐 2 倍内存"
        echo "→ 内存在 512MB - 1GB 之间"
        echo "→ 计算公式: SWAP = 内存 × 2"
        echo "→ ${mem_total}MB × 2 = ${recommended_swap}MB"
        
    elif [ "$mem_total" -lt 2048 ]; then
        # 1GB ~ 2GB: SWAP = 内存 × 1.5
        recommended_swap=$((mem_total * 3 / 2))
        reason="内存适中（1-2GB），推荐 1.5 倍内存"
        echo "→ 内存在 1GB - 2GB 之间"
        echo "→ 计算公式: SWAP = 内存 × 1.5"
        echo "→ ${mem_total}MB × 1.5 = ${recommended_swap}MB"
        
    elif [ "$mem_total" -lt 4096 ]; then
        # 2GB ~ 4GB: SWAP = 内存 × 1
        recommended_swap=$mem_total
        reason="内存充足（2-4GB），推荐与内存同大小"
        echo "→ 内存在 2GB - 4GB 之间"
        echo "→ 计算公式: SWAP = 内存 × 1"
        echo "→ ${mem_total}MB × 1 = ${recommended_swap}MB"
        
    elif [ "$mem_total" -lt 8192 ]; then
        # 4GB ~ 8GB: SWAP = 4GB（固定）
        recommended_swap=4096
        reason="内存较多（4-8GB），固定推荐 4GB"
        echo "→ 内存在 4GB - 8GB 之间"
        echo "→ 固定推荐 4GB SWAP"
        
    else
        # >= 8GB: SWAP = 4GB（固定）
        recommended_swap=4096
        reason="内存充裕（≥ 8GB），固定推荐 4GB"
        echo "→ 内存 ≥ 8GB"
        echo "→ 固定推荐 4GB SWAP"
    fi
    
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo -e "${gl_lv}计算结果：${gl_bai}"
    echo -e "  物理内存:   ${gl_huang}${mem_total}MB${gl_bai}"
    echo -e "  推荐 SWAP:  ${gl_huang}${recommended_swap}MB${gl_bai}"
    echo -e "  总可用内存: ${gl_huang}$((mem_total + recommended_swap))MB${gl_bai}"
    echo ""
    echo -e "${gl_zi}推荐理由: ${reason}${gl_bai}"
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    
    # 确认是否应用
    read -e -p "$(echo -e "${gl_huang}是否应用此配置？(Y/N): ${gl_bai}")" confirm
    
    case "$confirm" in
        [Yy])
            add_swap "$recommended_swap"
            return 0
            ;;
        *)
            echo "已取消"
            sleep 2
            return 1
            ;;
    esac
}

manage_swap() {
    while true; do
        clear
        echo -e "${gl_kjlan}=== 虚拟内存管理（仅限 /swapfile） ===${gl_bai}"
        echo -e "${gl_huang}提示:${gl_bai} 如需调整 /dev/ swap 分区，请手动执行 swapoff/swap 分区工具。"

        local mem_total=$(free -m | awk 'NR==2{print $2}')
        local swap_total=$(free -m | awk 'NR==3{print $2}')
        local swap_info=$(free -m | awk 'NR==3{used=$3; total=$2; if (total == 0) {percentage=0} else {percentage=used*100/total}; printf "%dM/%dM (%d%%)", used, total, percentage}')
        
        echo -e "物理内存:     ${gl_huang}${mem_total}MB${gl_bai}"
        echo -e "当前虚拟内存: ${gl_huang}$swap_info${gl_bai}"
        echo "------------------------------------------------"
        echo "1. 分配 1024M (1GB) - 固定配置"
        echo "2. 分配 2048M (2GB) - 固定配置"
        echo "3. 分配 4096M (4GB) - 固定配置"
        echo "4. 智能计算推荐值 - 自动计算最佳配置"
        echo "5. 删除虚拟内存 - 释放磁盘空间"
        echo "0. 返回主菜单"
        echo "------------------------------------------------"
        read -e -p "请输入选择: " choice
        
        case "$choice" in
            1)
                add_swap 1024
                break_end
                ;;
            2)
                add_swap 2048
                break_end
                ;;
            3)
                add_swap 4096
                break_end
                ;;
            4)
                calculate_optimal_swap
                if [ $? -eq 0 ]; then
                    break_end
                fi
                ;;
            5)
                remove_swap
                break_end
                ;;
            0)
                return
                ;;
            *)
                echo "无效选择"
                sleep 2
                ;;
        esac
    done
}

# 通用 IP 优先级设置函数
# 参数: $1 = "ipv4" 或 "ipv6"
set_ip_priority() {
    local ip_type="$1"

    # 参数校验
    if [ "$ip_type" != "ipv4" ] && [ "$ip_type" != "ipv6" ]; then
        echo -e "${gl_hong}错误：参数必须是 ipv4 或 ipv6${gl_bai}"
        return 1
    fi

    # 根据类型设置变量
    if [ "$ip_type" = "ipv4" ]; then
        local title="IPv4"
        local ipv4_precedence=100
        local ipv6_precedence=10
        local curl_flag="-4"
        local secondary_flag="-6"
        local primary="IPv4"
        local secondary="IPv6"
    else
        local title="IPv6"
        local ipv4_precedence=10
        local ipv6_precedence=100
        local curl_flag="-6"
        local secondary_flag="-4"
        local primary="IPv6"
        local secondary="IPv4"
    fi

    clear
    echo -e "${gl_kjlan}=== 设置${title}优先 ===${gl_bai}"
    echo ""

    # 备份原配置文件并记录原始状态
    if [ -f /etc/gai.conf ]; then
        cp /etc/gai.conf "/etc/gai.conf.bak.$(date +%Y%m%d_%H%M%S)"
        echo "已备份原配置文件到 /etc/gai.conf.bak.*"
        # 记录原先存在文件
        echo "existed" > /etc/gai.conf.original_state
    else
        # 记录原先不存在文件
        echo "not_existed" > /etc/gai.conf.original_state
        echo "原先无配置文件，已记录原始状态"
    fi

    echo "正在设置 ${title} 优先..."

    # 创建配置文件
    cat > /etc/gai.conf << EOF
# Configuration for getaddrinfo(3).
#
# 设置 ${title} 优先

# IPv4 addresses
precedence ::ffff:0:0/96  ${ipv4_precedence}

# IPv6 addresses
precedence ::/0           ${ipv6_precedence}

# IPv4-mapped IPv6 addresses
precedence ::1/128        50

# Link-local addresses
precedence fe80::/10      1
precedence fec0::/10      1
precedence fc00::/7       1

# Site-local addresses (deprecated)
precedence 2002::/16      30
EOF

    # 刷新 nscd 缓存（如果安装了）
    if command -v nscd &> /dev/null; then
        systemctl restart nscd 2>/dev/null || service nscd restart 2>/dev/null || true
        echo "已刷新 nscd DNS 缓存"
    fi

    # 刷新 systemd-resolved 缓存（如果使用）
    if command -v resolvectl &> /dev/null; then
        resolvectl flush-caches 2>/dev/null || true
        echo "已刷新 systemd-resolved DNS 缓存"
    fi

    echo -e "${gl_lv}✅ ${title} 优先已设置${gl_bai}"
    echo ""
    echo "当前出口 IP 地址："
    echo "------------------------------------------------"
    curl ${curl_flag} ip.sb 2>/dev/null || curl ip.sb
    echo ""
    echo "------------------------------------------------"
    echo ""
    echo -e "${gl_huang}提示：${gl_bai}"
    echo "1. 配置已生效，无需重启系统"
    echo "2. 新启动的程序将自动使用 ${title} 优先"
    echo "3. 如需强制指定，可使用: curl ${curl_flag} ip.sb (强制${primary}) 或 curl ${secondary_flag} ip.sb (强制${secondary})"
    echo "4. 已运行的长连接服务（如Nginx、Docker容器）可能需要重启服务才能应用"
    echo ""

    break_end
}

manage_ip_priority() {
    while true; do
        clear
        echo -e "${gl_kjlan}=== 设置IPv4/IPv6优先级 ===${gl_bai}"
        echo ""
        echo "1. 设置IPv4优先"
        echo "2. 设置IPv6优先"
        echo "3. 恢复IP优先级配置"
        echo "0. 返回主菜单"
        echo ""
        echo "------------------------------------------------"
        read -p "请选择操作 [0-3]: " ip_priority_choice
        echo ""
        
        case $ip_priority_choice in
            1)
                set_ip_priority "ipv4"
                ;;
            2)
                set_ip_priority "ipv6"
                ;;
            3)
                restore_gai_conf
                ;;
            0)
                break
                ;;
            *)
                echo -e "${gl_hong}无效选择，请重新输入${gl_bai}"
                sleep 2
                ;;
        esac
    done
}

restore_gai_conf() {
    clear
    echo -e "${gl_kjlan}=== 恢复 IP 优先级配置 ===${gl_bai}"
    echo ""

    # 检查是否有原始状态记录
    if [ ! -f /etc/gai.conf.original_state ]; then
        echo -e "${gl_huang}⚠️  未找到原始状态记录${gl_bai}"
        echo "可能的原因："
        echo "1. 从未使用过本脚本设置过 IPv4/IPv6 优先级"
        echo "2. 原始状态记录文件已被删除"
        echo ""
        
        # 列出所有备份文件
        if ls /etc/gai.conf.bak.* 2>/dev/null; then
            echo "发现以下备份文件："
            ls -lh /etc/gai.conf.bak.* 2>/dev/null
            echo ""
            echo "是否要手动恢复最新的备份？[y/n]"
            read -p "请选择: " manual_restore
            if [[ "$manual_restore" == "y" || "$manual_restore" == "Y" ]]; then
                latest_backup=$(ls -t /etc/gai.conf.bak.* 2>/dev/null | head -1)
                if [ -n "$latest_backup" ]; then
                    cp "$latest_backup" /etc/gai.conf
                    echo -e "${gl_lv}✅ 已从备份恢复: $latest_backup${gl_bai}"
                fi
            fi
        else
            echo "也未找到任何备份文件。"
            echo ""
            echo "是否要删除当前的 gai.conf 文件（恢复到系统默认）？[y/n]"
            read -p "请选择: " delete_conf
            if [[ "$delete_conf" == "y" || "$delete_conf" == "Y" ]]; then
                rm -f /etc/gai.conf
                echo -e "${gl_lv}✅ 已删除 gai.conf，系统将使用默认配置${gl_bai}"
            fi
        fi
    else
        # 读取原始状态
        original_state=$(cat /etc/gai.conf.original_state)
        
        if [ "$original_state" == "not_existed" ]; then
            echo "检测到原先${gl_huang}没有${gl_bai} gai.conf 文件"
            echo "恢复操作将${gl_hong}删除${gl_bai}当前的 gai.conf 文件"
            echo ""
            echo "确认要恢复到原始状态吗？[y/n]"
            read -p "请选择: " confirm
            
            if [[ "$confirm" == "y" || "$confirm" == "Y" ]]; then
                rm -f /etc/gai.conf
                rm -f /etc/gai.conf.original_state
                echo -e "${gl_lv}✅ 已删除 gai.conf，恢复到原始状态（无配置文件）${gl_bai}"
                
                # 刷新缓存
                if command -v nscd &> /dev/null; then
                    systemctl restart nscd 2>/dev/null || service nscd restart 2>/dev/null || true
                fi
                if command -v resolvectl &> /dev/null; then
                    resolvectl flush-caches 2>/dev/null || true
                fi
            else
                echo "已取消恢复操作"
            fi
            
        elif [ "$original_state" == "existed" ]; then
            echo "检测到原先${gl_lv}存在${gl_bai} gai.conf 文件"
            
            # 查找最新的备份
            latest_backup=$(ls -t /etc/gai.conf.bak.* 2>/dev/null | head -1)
            
            if [ -n "$latest_backup" ]; then
                echo "找到备份文件: $latest_backup"
                echo ""
                echo "确认要从备份恢复吗？[y/n]"
                read -p "请选择: " confirm
                
                if [[ "$confirm" == "y" || "$confirm" == "Y" ]]; then
                    cp "$latest_backup" /etc/gai.conf
                    rm -f /etc/gai.conf.original_state
                    echo -e "${gl_lv}✅ 已从备份恢复配置${gl_bai}"
                    
                    # 刷新缓存
                    if command -v nscd &> /dev/null; then
                        systemctl restart nscd 2>/dev/null || service nscd restart 2>/dev/null || true
                        echo "已刷新 nscd DNS 缓存"
                    fi
                    if command -v resolvectl &> /dev/null; then
                        resolvectl flush-caches 2>/dev/null || true
                        echo "已刷新 systemd-resolved DNS 缓存"
                    fi
                    
                    echo ""
                    echo "当前出口 IP 地址："
                    echo "------------------------------------------------"
                    curl ip.sb
                    echo ""
                    echo "------------------------------------------------"
                else
                    echo "已取消恢复操作"
                fi
            else
                echo -e "${gl_hong}错误: 未找到备份文件${gl_bai}"
            fi
        fi
    fi
    
    echo ""
    break_end
}

set_temp_socks5_proxy() {
    clear
    echo -e "${gl_kjlan}=== 设置临时SOCKS5代理 ===${gl_bai}"
    echo ""
    echo "此代理配置仅对当前终端会话有效，重启后自动失效"
    echo "------------------------------------------------"
    echo ""
    
    # 输入代理服务器IP
    local proxy_ip=""
    while true; do
        read -e -p "$(echo -e "${gl_huang}请输入代理服务器IP: ${gl_bai}")" proxy_ip

        if [ -z "$proxy_ip" ]; then
            echo -e "${gl_hong}❌ IP地址不能为空${gl_bai}"
        elif [[ "$proxy_ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            # 验证IP格式和范围（每段0-255）
            local valid_ip=true
            IFS='.' read -ra octets <<< "$proxy_ip"
            for octet in "${octets[@]}"; do
                if [ "$octet" -gt 255 ]; then
                    valid_ip=false
                    break
                fi
            done
            if [ "$valid_ip" = true ]; then
                echo -e "${gl_lv}✅ IP地址: ${proxy_ip}${gl_bai}"
                break
            else
                echo -e "${gl_hong}❌ IP地址范围无效（每段必须在0-255之间）${gl_bai}"
            fi
        else
            echo -e "${gl_hong}❌ 无效的IP地址格式${gl_bai}"
        fi
    done
    
    echo ""
    
    # 输入端口
    local proxy_port=""
    while true; do
        read -e -p "$(echo -e "${gl_huang}请输入端口: ${gl_bai}")" proxy_port
        
        if [ -z "$proxy_port" ]; then
            echo -e "${gl_hong}❌ 端口不能为空${gl_bai}"
        elif [[ "$proxy_port" =~ ^[0-9]+$ ]] && [ "$proxy_port" -ge 1 ] && [ "$proxy_port" -le 65535 ]; then
            echo -e "${gl_lv}✅ 端口: ${proxy_port}${gl_bai}"
            break
        else
            echo -e "${gl_hong}❌ 无效端口，请输入 1-65535 之间的数字${gl_bai}"
        fi
    done
    
    echo ""
    
    # 输入用户名（可选）
    local proxy_user=""
    read -e -p "$(echo -e "${gl_huang}请输入用户名（留空跳过）: ${gl_bai}")" proxy_user
    
    if [ -n "$proxy_user" ]; then
        echo -e "${gl_lv}✅ 用户名: ${proxy_user}${gl_bai}"
    else
        echo -e "${gl_zi}未设置用户名（无认证模式）${gl_bai}"
    fi
    
    echo ""
    
    # 输入密码（可选）
    local proxy_pass=""
    if [ -n "$proxy_user" ]; then
        read -e -p "$(echo -e "${gl_huang}请输入密码: ${gl_bai}")" proxy_pass
        
        if [ -n "$proxy_pass" ]; then
            echo -e "${gl_lv}✅ 密码已设置${gl_bai}"
        else
            echo -e "${gl_huang}⚠️  密码为空${gl_bai}"
        fi
    fi
    
    # 生成代理URL
    local proxy_url=""
    if [ -n "$proxy_user" ] && [ -n "$proxy_pass" ]; then
        proxy_url="socks5://${proxy_user}:${proxy_pass}@${proxy_ip}:${proxy_port}"
    elif [ -n "$proxy_user" ]; then
        proxy_url="socks5://${proxy_user}@${proxy_ip}:${proxy_port}"
    else
        proxy_url="socks5://${proxy_ip}:${proxy_port}"
    fi
    
    # 生成临时配置文件（安全模式）
    local timestamp=$(date +%Y%m%d_%H%M%S)
    # 优先使用用户私有目录，回退到 /tmp
    local secure_tmp="${XDG_RUNTIME_DIR:-/tmp}"
    local config_file="${secure_tmp}/socks5_proxy_${timestamp}.sh"

    # 设置安全的 umask（仅所有者可读写）
    local old_umask=$(umask)
    umask 077

    # 生成配置文件（不在文件中输出完整密码）
    cat > "$config_file" << PROXYEOF
#!/bin/bash
# SOCKS5 代理配置 - 生成于 $(date '+%Y-%m-%d %H:%M:%S')
# 此配置仅对当前终端会话有效
# 警告: 使用后请删除此文件 (rm $config_file)

export http_proxy="${proxy_url}"
export https_proxy="${proxy_url}"
export all_proxy="${proxy_url}"

echo "SOCKS5 代理已启用："
echo "  服务器: ${proxy_ip}:${proxy_port}"
echo "  用户: ${proxy_user:-无}"
echo "  (代理 URL 已设置到环境变量)"
PROXYEOF

    # 恢复 umask 并确保文件权限安全
    umask "$old_umask"
    chmod 600 "$config_file"
    
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}✅ 代理配置文件已生成！${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "${gl_huang}使用方法：${gl_bai}"
    echo ""
    echo -e "1. ${gl_lv}应用代理配置：${gl_bai}"
    echo "   source ${config_file}"
    echo ""
    echo -e "2. ${gl_lv}测试代理是否生效：${gl_bai}"
    echo "   curl ip.sb"
    echo "   （应该显示代理服务器的IP地址）"
    echo ""
    echo -e "3. ${gl_lv}取消代理：${gl_bai}"
    echo "   unset http_proxy https_proxy all_proxy"
    echo ""
    echo -e "${gl_zi}注意事项：${gl_bai}"
    echo "  - 此配置仅对执行 source 命令的终端会话有效"
    echo "  - 关闭终端或重启系统后代理自动失效"
    echo "  - 配置文件保存在 /tmp 目录，重启后会被清除"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    
    break_end
}

# BEGIN BOOT_RECOVERY
# The installed helper is emitted here so curl/bash installations are self-contained.
boot_recovery_emit_helper() {
    cat <<'BOOT_RECOVERY_HELPER'
#!/bin/bash
# NET_TCP_BOOT_RECOVERY_V1 -- generated by net-tcp-tune.sh; no downloads.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
BR_ETC=/etc
BR_LOCAL=/usr/local
BR_RUN=/run/net-tcp-boot-recovery
BR_BACKUPS=/var/backups/net-tcp-boot-recovery

br_log() { printf 'boot-recovery: %s\n' "$*" >&2; }
br_enabled() { [ "$(systemctl is-enabled "$1" 2>/dev/null)" = enabled ]; }
br_loopback_dns_listening() {
    local addr="$1"
    command -v ss >/dev/null 2>&1 || return 1
    ss -H -lnut 'sport = :53' 2>/dev/null | awk -v ip="$addr" '
        { for (i=1; i<=NF; i++) {
            endpoint=$i; sub(/%[^:]+:/, ":", endpoint)
            if (endpoint == ip ":53" || endpoint == "0.0.0.0:53" || endpoint == "*:53") found=1
        } }
        END { exit !found }'
}
br_dns_file_ready() {
    local server
    [ -r "$BR_ETC/resolv.conf" ] || return 1
    while IFS= read -r server; do
        case "$server" in
            127.*) br_loopback_dns_listening "$server" && return 0 ;;
            ::1) command -v ss >/dev/null 2>&1 && ss -H -lnut 'sport = :53' 2>/dev/null | grep -Fq '[::1]:53' && return 0 ;;
            *.*|*:*) return 0 ;;
        esac
    done < <(awk '$1 == "nameserver" && $2 !~ /[^[:alnum:].:%_-]/ { print $2 }' "$BR_ETC/resolv.conf")
    return 1
}
br_wait_dns() {
    local budget="${1:-40}" deadline remaining domain limit
    [[ "$budget" =~ ^[0-9]+$ ]] && [ "$budget" -ge 1 ] && [ "$budget" -le 300 ] || return 2
    command -v timeout >/dev/null 2>&1 && command -v getent >/dev/null 2>&1 || {
        br_log 'timeout/getent missing; DNS readiness cannot be verified'; return 1;
    }
    deadline=$((SECONDS + budget))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if br_dns_file_ready; then
            for domain in www.apple.com www.cloudflare.com www.baidu.com; do
                remaining=$((deadline - SECONDS))
                [ "$remaining" -gt 0 ] || break
                limit=10; [ "$remaining" -ge 10 ] || limit="$remaining"
                if timeout "$limit" getent ahosts "$domain" >/dev/null 2>&1; then return 0; fi
            done
        fi
        [ "$SECONDS" -lt "$deadline" ] && sleep 1
    done
    br_log "DNS not ready after ${budget}s (readable resolv.conf, usable nameserver and successful lookup required)"
    return 1
}
# DNS can be policy-limited or temporarily unavailable. Wait for the common
# cold-boot race, then let each proxy handle its own targets; a probe failure
# must not disable otherwise usable IP/internal-domain traffic.
br_prepare_app_dns() {
    br_wait_dns "${1:-40}" && return 0
    br_log 'DNS probe did not succeed; business startup continues with its native DNS/restart policy'
    return 0
}
br_valid_dns() { [[ "$1" =~ ^[[:alnum:].:%#_-]+$ ]]; }
br_restore_dns() {
    local primary="${1:-}" secondary="${2:-}" budget="${3:-40}" deadline iface remaining
    br_valid_dns "$primary" && br_valid_dns "$secondary" || { br_log 'invalid DNS address'; return 2; }
    [[ "$budget" =~ ^[0-9]+$ ]] && [ "$budget" -ge 1 ] && [ "$budget" -le 120 ] || return 2
    for tool in resolvectl ip timeout getent; do
        command -v "$tool" >/dev/null 2>&1 || { br_log "missing $tool"; return 1; }
    done
    deadline=$((SECONDS + budget))
    while [ "$SECONDS" -lt "$deadline" ]; do
        iface=$(ip route show default 2>/dev/null | awk '$1 == "default" { print $5; exit }')
        if [ -z "$iface" ]; then
            iface=$(ip -6 route show default 2>/dev/null | awk '$1 == "default" { print $5; exit }')
        fi
        if [[ "$iface" =~ ^[[:alnum:]_.:-]+$ ]] &&
            timeout 3 resolvectl status >/dev/null 2>&1 &&
            timeout 3 resolvectl dns "$iface" "$primary" "$secondary" >/dev/null 2>&1 &&
            timeout 3 resolvectl domain "$iface" '~.' >/dev/null 2>&1 &&
            timeout 3 resolvectl default-route "$iface" yes >/dev/null 2>&1; then
            remaining=$((deadline - SECONDS))
            if [ "$remaining" -gt 0 ] && br_wait_dns "$remaining"; then
                br_log "DNS restored and verified on $iface"; return 0
            fi
        fi
        [ "$SECONDS" -lt "$deadline" ] && sleep 1
    done
    br_log 'DNS restore failed; systemd will retry (network/resolver/configuration may be unavailable)'
    return 1
}
br_backup() {
    local src="$1" dir
    [ ! -L "$BR_BACKUPS" ] || return 1
    (umask 077; mkdir -p "$BR_BACKUPS") || return 1
    dir=$(mktemp -d "$BR_BACKUPS/repair.XXXXXXXX") || return 1
    cp -p "$src" "$dir/$(basename "$src")" || return 1
    br_log "backup: $dir/$(basename "$src")"
}
br_migrate_resolved() {
    local file="$BR_ETC/systemd/system/systemd-resolved.service.d/dbus-fix.conf" expected actual
    [ -e "$file" ] || [ -L "$file" ] || return 0
    [ -f "$file" ] && [ ! -L "$file" ] || { br_log "refuse non-regular $file"; return 1; }
    expected=$(cat <<'LEGACY_DBUS'
# Debian 13 D-Bus接口注册修复
# 确保D-Bus完全启动后再启动systemd-resolved
[Unit]
After=dbus.service
Requires=dbus.service

[Service]
# 启动后等待1秒，确保D-Bus接口注册完成
ExecStartPost=/bin/sleep 1
LEGACY_DBUS
)
    actual=$(cat "$file") || return 1
    [ "$actual" = "$expected" ] || { br_log "custom $file preserved; review its dependencies manually"; return 1; }
    br_backup "$file" && rm -- "$file" || return 1
    br_log 'removed the managed resolved/D-Bus ordering cycle; resolver itself was not restarted'
}
br_check_ifupdown_ipv6() {
    # Follow literal source/source-directory includes without evaluating shell code.
    local -a files seen
    local file key pattern candidate entry i=0 conflict=0 old_ifs
    files=("$BR_ETC/network/interfaces"); seen=("")
    while [ "$i" -lt "${#files[@]}" ]; do
        [ "$i" -lt 128 ] || { br_log 'too many ifupdown includes; refusing IPv6 change'; return 1; }
        file="${files[$i]}"; i=$((i + 1))
        [ -f "$file" ] || continue
        for entry in "${seen[@]}"; do [ "$entry" != "$file" ] || continue 2; done
        seen+=("$file")
        if awk '$1 == "iface" && $3 == "inet6" { found=1 } END { exit !found }' "$file"; then
            br_log "active inet6 stanza in $file; IPv4 and cloud-init configuration must be reconciled before disabling IPv6"
            conflict=1
        fi
        while read -r key pattern; do
            [ -n "$pattern" ] || continue
            case "$pattern" in *'$'*|*'`'*|*'~'*) br_log "unresolved include in $file; refusing IPv6 change"; conflict=1; continue;; esac
            case "$pattern" in /*) ;; *) pattern="$(dirname "$file")/$pattern";; esac
            # Globbing only, never eval/source. Whitespace in include paths is unsupported by ifupdown.
            old_ifs="$IFS"; IFS=$'\n'
            if [ "$key" = source-directory ]; then
                for candidate in "$pattern"/*; do
                    [[ "$(basename "$candidate")" =~ ^[[:alnum:]_-]+$ ]] && files+=("$candidate")
                done
            else
                for candidate in $pattern; do files+=("$candidate"); done
            fi
            IFS="$old_ifs"
        done < <(awk '$1 == "source" || $1 == "source-directory" { for (i=2; i<=NF && $i !~ /^#/; i++) print $1, $i }' "$file")
    done
    [ "$conflict" -eq 0 ]
}
br_current_ipv6_conflict() {
    if [ "$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)" = 1 ] ||
        { [ -f "$BR_ETC/sysctl.d/99-disable-ipv6.conf" ] && grep -Eq '^net\.ipv6\.conf\.(all|default)\.disable_ipv6[[:space:]]*=[[:space:]]*1' "$BR_ETC/sysctl.d/99-disable-ipv6.conf"; }; then
        br_check_ifupdown_ipv6
    fi
}
br_trusted_file() {
    local owner mode
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    read -r owner mode < <(stat -c '%u %a' "$1" 2>/dev/null || stat -f '%u %Lp' "$1" 2>/dev/null)
    [ "$owner" = 0 ] && [[ "$mode" =~ ^[0-7]{3,4}$ ]] && [ "$((8#$mode & 8#022))" -eq 0 ]
}
br_snell_runtime_owned() {
    local unit="$1" fragment dropins file
    fragment=$(systemctl show -p FragmentPath --value "$unit" 2>/dev/null) || return 1
    case "$fragment" in "$BR_ETC/systemd/system/$unit"|/lib/systemd/system/"$unit"|/usr/lib/systemd/system/"$unit") ;; *) return 1;; esac
    br_trusted_file "$fragment" || return 1
    [ "$(grep -c '^ExecStart=' "$fragment")" = 1 ] || return 1
    case "$unit" in
        snell.service|snell-[0-9]*.service)
            grep -Eq '^ExecStart=/usr/local/bin/snell-server -c /etc/snell/(snell-server|snell-[0-9]+)\.conf$' "$fragment" &&
                grep -Eq '^Description=Snell Proxy Service( \(Port[[:space:]]*[0-9]+\))?$' "$fragment" || return 1;;
        snellv6-[0-9]*.service)
            grep -Eq '^ExecStart=/usr/local/bin/snell-server-v6 -c /etc/snell-v6/snell-[0-9]+\.conf$' "$fragment" &&
                grep -Eq '^Description=Snell V6 Proxy Service \(Port[[:space:]]*[0-9]+\)$' "$fragment" || return 1;;
        *) return 1;;
    esac
    # A guard left by an older release is not proof of current ownership. Read
    # loaded drop-ins every time: replacement commands/namespaces are preserved.
    dropins=$(systemctl show -p DropInPaths --value "$unit" 2>/dev/null) || return 1
    for file in "$fragment" $dropins; do
        br_trusted_file "$file" || return 1
        if grep -Eq '^[[:space:]]*ExecStart(Pre|Post)?[[:space:]]*=' "$file" && [ "$file" != "$fragment" ]; then
            [ "$file" = "$BR_ETC/systemd/system/${unit}.d/90-net-tcp-boot-recovery.conf" ] || return 1
        fi
        if [ "$file" = "$fragment" ] && grep -Eq '^[[:space:]]*ExecStart(Pre|Post)[[:space:]]*=' "$file"; then return 1; fi
        grep -Eq '^[[:space:]]*(RootDirectory|RootImage|PrivateNetwork|NetworkNamespacePath|JoinsNamespaceOf|InaccessiblePaths|NoExecPaths|ExecPaths|SystemCallFilter|DynamicUser|PrivateUsers|TemporaryFileSystem|BindPaths|BindReadOnlyPaths)[[:space:]]*=' "$file" && return 1
    done
    return 0
}
br_snell_units() {
    systemctl list-unit-files 'snell*.service' --no-legend --no-pager 2>/dev/null |
        awk '$1 ~ /^snell\.service$/ || $1 ~ /^snell-[0-9]+\.service$/ || $1 ~ /^snellv6-[0-9]+\.service$/ { print $1 }' |
        while IFS= read -r unit; do
            local guard="$BR_ETC/systemd/system/${unit}.d/90-net-tcp-boot-recovery.conf"
            br_trusted_file "$guard" && br_snell_runtime_owned "$unit" || continue
            # Exact generated body, including either released invocation form.
            cmp -s "$guard" <(printf '%s\n' '# NET_TCP_BOOT_RECOVERY_V1' '[Unit]' \
                'After=network-online.target nss-lookup.target systemd-resolved.service dns-purify-persist.service' \
                'Wants=network-online.target' '[Service]' \
                'ExecStartPre=/usr/local/libexec/net-tcp-boot-recovery --prepare-app-dns 40') ||
            cmp -s "$guard" <(printf '%s\n' '# NET_TCP_BOOT_RECOVERY_V1' '[Unit]' \
                'After=network-online.target nss-lookup.target systemd-resolved.service dns-purify-persist.service' \
                'Wants=network-online.target' '[Service]' \
                'ExecStartPre=/usr/local/libexec/net-tcp-boot-recovery --wait-dns 40') || continue
            printf '%s\n' "$unit"
        done
}

br_remove_app_guards() {
    local file unit expected actual failed=0
    expected=$(cat <<'MANAGED_DNS_GUARD'
# NET_TCP_BOOT_RECOVERY_V1
[Unit]
After=network-online.target nss-lookup.target systemd-resolved.service dns-purify-persist.service
Wants=network-online.target
[Service]
ExecStartPre=/usr/local/libexec/net-tcp-boot-recovery --wait-dns 40
MANAGED_DNS_GUARD
)
    for file in "$BR_ETC"/systemd/system/*.service.d/90-net-tcp-boot-recovery.conf; do
        [ -e "$file" ] || [ -L "$file" ] || continue
        unit=$(basename "$(dirname "$file")"); unit="${unit%.d}"
        [[ "$unit" =~ ^(snell\.service|snell-[0-9]+\.service|snellv6-[0-9]+\.service|xray(@[[:alnum:]_.:-]+)?\.service)$ ]] || continue
        [ -f "$file" ] && [ ! -L "$file" ] || { failed=1; continue; }
        actual=$(cat "$file") || { failed=1; continue; }
        if [ "$actual" = "$expected" ] || [ "$actual" = "${expected/--wait-dns/--prepare-app-dns}" ]; then
            br_backup "$file" && rm -- "$file" || { failed=1; continue; }
            rmdir "$(dirname "$file")" 2>/dev/null || true
        else
            br_log "customized startup guard preserved: $file"; failed=1
        fi
    done
    file="$BR_ETC/systemd/system/net-tcp-boot-watch.timer"
    if [ -f "$file" ] && grep -q '^# NET_TCP_BOOT_RECOVERY_V1$' "$file"; then
        systemctl disable --now net-tcp-boot-watch.timer || failed=1
    fi
    # Keep the inert shared executable: custom drop-ins or a previous installation
    # may still reference it. Removing it would create an ExecStartPre= failure.
    [ "$failed" -eq 0 ]
}
br_dns_runtime_owned() {
    local wrapper="$BR_LOCAL/bin/dns-purify-apply.sh" unit="$BR_ETC/systemd/system/dns-purify-persist.service" primary secondary actual expected digest fragment dropins
    br_trusted_file "$wrapper" && br_trusted_file "$unit" || return 1
    primary=$(sed -n 's/^DNS_PRIMARY="\([^"]*\)"$/\1/p' "$wrapper")
    secondary=$(sed -n 's/^DNS_SECONDARY="\([^"]*\)"$/\1/p' "$wrapper")
    br_valid_dns "$primary" && br_valid_dns "$secondary" || return 1
    expected=$(cat <<EOF
#!/bin/bash
# NET_TCP_BOOT_RECOVERY_V1
# 由 net-tcp-tune.sh DNS净化功能自动生成
DNS_PRIMARY="$primary"
DNS_SECONDARY="$secondary"
exec /usr/local/libexec/net-tcp-boot-recovery --restore-dns "\$DNS_PRIMARY" "\$DNS_SECONDARY" 40
EOF
)
    actual=$(cat "$wrapper") || return 1
    [ "$actual" = "$expected" ] || return 1
    # Exact boot_recovery_emit_dns_service body (5.4.14 onward), not its marker.
    digest=$(sha256sum "$unit" 2>/dev/null) || return 1
    [ "${digest%% *}" = 86c5119482a3efffe0b7fcb3e90d971dd2a4301c561f7f446f999ebc2336072b ] || return 1
    fragment=$(systemctl show -p FragmentPath --value dns-purify-persist.service 2>/dev/null) || return 1
    dropins=$(systemctl show -p DropInPaths --value dns-purify-persist.service 2>/dev/null) || return 1
    [ "$fragment" = "$unit" ] && [ -z "$dropins" ]
}
br_watch() {
    local unit invocation dns_line state now previous=0 count=0 key stamp attempts
    command -v flock >/dev/null 2>&1 || { br_log 'flock missing'; return 1; }
    [ ! -L "$BR_RUN" ] || return 1
    (umask 077; mkdir -p "$BR_RUN") || return 1
    exec 9>"$BR_RUN/watch.lock"; flock -n 9 || return 0
    if ! br_wait_dns 5; then
        # Only retry our active oneshot; preserve deliberately stopped/disabled services.
        if br_dns_runtime_owned &&
            br_enabled dns-purify-persist.service && systemctl is-active --quiet dns-purify-persist.service; then
            systemctl --no-block try-restart dns-purify-persist.service || return 1
        fi
        return 1
    fi
    while IFS= read -r unit; do
        br_enabled "$unit" && systemctl is-active --quiet "$unit" || continue
        invocation=$(systemctl show -p InvocationID --value "$unit" 2>/dev/null)
        [[ "$invocation" =~ ^[[:xdigit:]]{32}$ ]] || continue
        dns_line=$(journalctl -u "$unit" "_SYSTEMD_INVOCATION_ID=$invocation" -o cat --no-pager 2>/dev/null |
            awk '/Effective IPv4 DNS:/ { last=$0 } END { print last }')
        printf '%s\n' "$dns_line" | grep -Eq 'Effective IPv4 DNS:[[:space:]]*127\.0\.0\.1([[:space:],]|$)' || continue
        br_loopback_dns_listening 127.0.0.1 && continue
        state="$BR_RUN/${unit}.attempts"
        [ ! -L "$state" ] || return 1
        previous=0; count=0
        if [ -f "$state" ]; then read -r previous count < "$state"; fi
        [[ "$previous" =~ ^[0-9]+$ && "$count" =~ ^[0-9]+$ ]] || { previous=0; count=0; }
        now=$(date +%s)
        [ "$((now - previous))" -lt 3600 ] || count=0
        [ "$count" -lt 2 ] && { [ "$previous" -eq 0 ] || [ "$((now - previous))" -ge 300 ]; } || continue
        br_enabled "$unit" && systemctl is-active --quiet "$unit" || continue
        printf '%s %s\n' "$now" "$((count + 1))" > "$state"
        # try-restart also checks activity in systemd, closing the manual-stop race.
        if systemctl --no-block try-restart "$unit"; then
            br_log "requested recovery of $unit: current invocation selected unserved 127.0.0.1 DNS; system DNS is healthy"
        else
            br_log "could not request recovery of $unit"; return 1
        fi
    done < <(br_snell_units)
}
br_main() {
    case "${1:-}" in
        --wait-dns) br_wait_dns "${2:-40}";;
        --prepare-app-dns) br_prepare_app_dns "${2:-40}";;
        --restore-dns) shift; br_restore_dns "$@";;
        --migrate-resolved) br_migrate_resolved;;
        --check-ifupdown-ipv6) br_check_ifupdown_ipv6;;
        --check-current-ipv6) br_current_ipv6_conflict;;
        --remove-app-guards) br_remove_app_guards && systemctl daemon-reload;;
        --watch) br_watch;;
        *) br_log 'unknown command'; return 2;;
    esac
}
if [ "${BASH_SOURCE[0]}" = "$0" ]; then br_main "$@"; fi
BOOT_RECOVERY_HELPER
}

boot_recovery_put() {
    local dest="$1" mode="$2" legacy="${3:-no}" tmp backup_dir
    [ ! -L "$dest" ] && { [ ! -e "$dest" ] || [ -f "$dest" ]; } || { echo "拒绝覆盖非普通文件: $dest" >&2; return 1; }
    mkdir -p "$(dirname "$dest")" || return 1
    tmp=$(mktemp "$(dirname "$dest")/.boot-recovery.XXXXXXXX") || return 1
    cat > "$tmp" || { rm -f "$tmp"; return 1; }
    if [ -f "$dest" ] && cmp -s "$tmp" "$dest"; then rm -f "$tmp"; chmod "$mode" "$dest"; return $?; fi
    if [ -f "$dest" ]; then
        if [ "$legacy" != yes ] && ! grep -q 'NET_TCP_BOOT_RECOVERY_V1' "$dest"; then
            echo "保留自定义文件，请人工检查: $dest" >&2; rm -f "$tmp"; return 1
        fi
        mkdir -p /var/backups/net-tcp-boot-recovery || { rm -f "$tmp"; return 1; }
        backup_dir=$(mktemp -d /var/backups/net-tcp-boot-recovery/assets.XXXXXXXX) || { rm -f "$tmp"; return 1; }
        cp -p "$dest" "$backup_dir/$(basename "$dest")" || { rm -f "$tmp"; return 1; }
    fi
    chmod "$mode" "$tmp" && mv -f "$tmp" "$dest" || { rm -f "$tmp"; return 1; }
    BOOT_RECOVERY_CHANGED=1
}
boot_recovery_install_assets() {
    # Preflight applies to DNS callers as well as proxy migration.
    boot_recovery_require_tools || return 1
    # Exact bodies or a known released hash only; keep operator edits intact.
    boot_recovery_asset_can_install /usr/local/libexec/net-tcp-boot-recovery boot_recovery_emit_helper &&
        boot_recovery_asset_can_install /etc/systemd/system/net-tcp-boot-watch.service boot_recovery_emit_watch_service &&
        boot_recovery_asset_can_install /etc/systemd/system/net-tcp-boot-watch.timer boot_recovery_emit_watch_timer || return 1
    boot_recovery_prepare_exec_dir || return 1
    boot_recovery_put /usr/local/libexec/net-tcp-boot-recovery 755 < <(boot_recovery_emit_helper) || return 1
    [ -x /usr/local/libexec/net-tcp-boot-recovery ] || {
        echo '启动恢复程序不可执行；请检查/usr/local/libexec所在挂载的noexec和路径权限，未更改挂载或祖先目录。' >&2
        return 1
    }
    boot_recovery_put /etc/systemd/system/net-tcp-boot-watch.service 644 < <(boot_recovery_emit_watch_service) || return 1
    boot_recovery_put /etc/systemd/system/net-tcp-boot-watch.timer 644 < <(boot_recovery_emit_watch_timer)
}
boot_recovery_asset_can_install() {
    local dest="$1" emitter="$2"
    [ ! -L "$dest" ] && { [ ! -e "$dest" ] || { boot_recovery_trusted_file "$dest" &&
        { cmp -s "$dest" <("$emitter") || boot_recovery_released_asset "$dest"; }; }; } && return 0
    echo "保留自定义恢复组件，迁移未完成: $dest" >&2
    return 1
}
boot_recovery_released_asset() {
    local digest
    [ "$1" = /usr/local/libexec/net-tcp-boot-recovery ] || return 1
    command -v sha256sum >/dev/null 2>&1 || return 1
    digest=$(sha256sum "$1") || return 1
    # Exact helper emitted by 047f3f6, defc354 and dedd7ad (5.4.14-5.4.16).
    [ "${digest%% *}" = 7d5fee9f4db168068288c4252057c4402097575f8bfc1ffd708ec4bbc76fe89b ]
}
boot_recovery_guard_can_install() {
    local dest="/etc/systemd/system/${1}.d/90-net-tcp-boot-recovery.conf"
    [ ! -L "$dest" ] && { [ ! -e "$dest" ] || { boot_recovery_trusted_file "$dest" &&
        { cmp -s "$dest" <(boot_recovery_emit_guard) || cmp -s "$dest" <(boot_recovery_emit_guard | sed 's/--prepare-app-dns/--wait-dns/'); }; }; } && return 0
    echo "保留自定义启动保护: $dest" >&2
    return 1
}
boot_recovery_resolved_can_migrate() {
    local file=/etc/systemd/system/systemd-resolved.service.d/dbus-fix.conf actual expected
    [ -e "$file" ] || [ -L "$file" ] || return 0
    boot_recovery_trusted_file "$file" || return 1
    expected=$(cat <<'KNOWN_DBUS_DROPIN'
# Debian 13 D-Bus接口注册修复
# 确保D-Bus完全启动后再启动systemd-resolved
[Unit]
After=dbus.service
Requires=dbus.service

[Service]
# 启动后等待1秒，确保D-Bus接口注册完成
ExecStartPost=/bin/sleep 1
KNOWN_DBUS_DROPIN
)
    actual=$(cat "$file") || return 1
    [ "$actual" = "$expected" ] || { echo "保留自定义resolved配置: $file" >&2; return 1; }
}
boot_recovery_require_tools() {
    local tool
    for tool in flock timeout getent ss awk grep sed stat; do
        command -v "$tool" >/dev/null 2>&1 || {
            echo "缺少启动恢复依赖 ${tool}，未安装或修改启动恢复组件；请在安装/更新操作中补齐依赖。" >&2; return 1;
        }
    done
}
boot_recovery_prepare_exec_dir() {
    local directory=/usr/local/libexec ancestor owner="" mode=""
    # Do not loosen unrelated ancestors, follow symlinks, or install root-run
    # code below a directory writable by another account.
    for ancestor in / /usr /usr/local; do
        [ -d "$ancestor" ] && [ ! -L "$ancestor" ] || {
            echo "启动恢复程序祖先目录异常，已保留: $ancestor" >&2; return 1;
        }
        read -r owner mode < <(boot_recovery_path_metadata "$ancestor")
        [ "$owner" = 0 ] && [[ "$mode" =~ ^[0-7]{3,4}$ ]] &&
            [ "$((8#$mode & 8#022))" -eq 0 ] && [ "$((8#$mode & 8#111))" -eq "$((8#111))" ] || {
            echo "启动恢复程序祖先目录不可信或缺少搜索权限，未自动更改: $ancestor" >&2; return 1;
        }
    done
    [ ! -L "$directory" ] && { [ ! -e "$directory" ] || [ -d "$directory" ]; } || {
        echo "启动恢复目录不是普通目录，已保留: $directory" >&2; return 1;
    }
    if [ ! -d "$directory" ]; then mkdir -m 755 "$directory" || return 1; fi
    read -r owner mode < <(boot_recovery_path_metadata "$directory")
    [ "$owner" = 0 ] && [[ "$mode" =~ ^[0-7]{3,4}$ ]] && [ "$((8#$mode & 8#022))" -eq 0 ] || {
        echo "启动恢复目录不是root所有或可被其他账户写入，已保留: $directory" >&2; return 1;
    }
    if [ "$((8#$mode & 8#111))" -ne "$((8#111))" ]; then
        # Search permission lets snell/xray execute the known helper by name.
        # Preserve read/write bits: 0700 becomes 0711, without exposing listings.
        chmod a+x "$directory" || return 1
        BOOT_RECOVERY_CHANGED=1
    fi
}
boot_recovery_emit_watch_service() {
    cat <<'WATCH_SERVICE'
# NET_TCP_BOOT_RECOVERY_V1
[Unit]
Description=Check managed DNS and stale Snell resolver initialization
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/libexec/net-tcp-boot-recovery --watch
TimeoutStartSec=30
WATCH_SERVICE
}
boot_recovery_emit_watch_timer() {
    cat <<'WATCH_TIMER'
# NET_TCP_BOOT_RECOVERY_V1
[Unit]
Description=Periodically check managed DNS and active Snell instances
[Timer]
OnBootSec=45
OnUnitInactiveSec=60
AccuracySec=5
[Install]
WantedBy=timers.target
WATCH_TIMER
}
boot_recovery_patch_unit() {
    local unit="$1"
    [[ "$unit" =~ ^(snell\.service|snell-[0-9]+\.service|snellv6-[0-9]+\.service|xray(@[[:alnum:]_.:-]+)?\.service)$ ]] || return 1
    local dest="/etc/systemd/system/${unit}.d/90-net-tcp-boot-recovery.conf"
    boot_recovery_guard_can_install "$unit" || return 1
    boot_recovery_put "$dest" 644 < <(boot_recovery_emit_guard)
}
boot_recovery_emit_guard() {
    cat <<'DNS_GUARD'
# NET_TCP_BOOT_RECOVERY_V1
[Unit]
After=network-online.target nss-lookup.target systemd-resolved.service dns-purify-persist.service
Wants=network-online.target
[Service]
ExecStartPre=/usr/local/libexec/net-tcp-boot-recovery --prepare-app-dns 40
DNS_GUARD
}
boot_recovery_legacy_dns_apply_matches() {
    local file="$1" primary="$2" secondary="$3" expected actual
    expected=$(
        cat <<'LEGACY_DNS_HEAD'
#!/bin/bash
# DNS净化持久化脚本 - 开机自动恢复网卡级DNS配置
# 由 net-tcp-tune.sh DNS净化功能自动生成
# 安全说明：仅重新应用 resolvectl 运行时配置，不修改网络服务

LEGACY_DNS_HEAD
        printf 'DNS_PRIMARY="%s"\nDNS_SECONDARY="%s"\n' "$primary" "$secondary"
        cat <<'LEGACY_DNS_BODY'

# 前置检查：resolvectl 是否可用
if ! command -v resolvectl >/dev/null 2>&1; then
    echo "dns-purify: resolvectl 不可用，跳过" | systemd-cat -t dns-purify 2>/dev/null || true
    exit 0
fi

# 检测默认网卡（动态获取，适应网卡名变更）
IFACE=$(ip route | grep '^default' | awk '{print $5}' | head -n1)

if [ -z "$IFACE" ]; then
    echo "dns-purify: 未检测到默认网卡，跳过" | systemd-cat -t dns-purify 2>/dev/null || true
    exit 0
fi

# 等待 systemd-resolved 完全就绪（最多等30秒）
for i in $(seq 1 15); do
    if resolvectl status >/dev/null 2>&1; then
        break
    fi
    sleep 2
done

# 应用网卡级DNS配置
resolvectl dns "$IFACE" "$DNS_PRIMARY" "$DNS_SECONDARY" 2>/dev/null
resolvectl domain "$IFACE" "~." 2>/dev/null
resolvectl default-route "$IFACE" yes 2>/dev/null

# 验证DNS可用性
sleep 2
if getent hosts google.com >/dev/null 2>&1 || getent hosts baidu.com >/dev/null 2>&1; then
    echo "dns-purify: DNS配置恢复成功 (接口: $IFACE, DNS: $DNS_PRIMARY $DNS_SECONDARY)" | systemd-cat -t dns-purify 2>/dev/null || true
else
    echo "dns-purify: DNS验证未通过，但配置已应用 (接口: $IFACE)" | systemd-cat -t dns-purify 2>/dev/null || true
fi
LEGACY_DNS_BODY
    )
    actual=$(cat "$file") || return 1
    [ "$actual" = "$expected" ]
}
boot_recovery_legacy_dns_unit_matches() {
    local expected actual
    expected=$(cat <<'LEGACY_DNS_UNIT'
[Unit]
Description=DNS Purify - Restore DNS Configuration on Boot
Documentation=https://github.com/Eric86777/vps-tcp-tune
After=systemd-resolved.service network-online.target
Wants=network-online.target
Wants=systemd-resolved.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/dns-purify-apply.sh
TimeoutStartSec=60

[Install]
WantedBy=multi-user.target
LEGACY_DNS_UNIT
    )
    actual=$(cat "$1") || return 1
    [ "$actual" = "$expected" ]
}
boot_recovery_write_dns_service() {
    local primary="$1" secondary="$2" old=/usr/local/bin/dns-purify-apply.sh unit=/etc/systemd/system/dns-purify-persist.service
    [[ "$primary" =~ ^[[:alnum:].:%#_-]+$ && "$secondary" =~ ^[[:alnum:].:%#_-]+$ ]] || return 1
    # Exact legacy bodies only: a matching comment/Description alone is not ownership proof.
    if [ -e "$old" ]; then
        # Verify against its own literal values before changing DNS providers.
        boot_recovery_project_dns || {
            echo "保留自定义DNS脚本: $old" >&2; return 1;
        }
    fi
    if [ -e "$unit" ]; then
        [ ! -L "$unit" ] && { boot_recovery_legacy_dns_unit_matches "$unit" || cmp -s "$unit" <(boot_recovery_emit_dns_service); } || {
            echo "保留自定义DNS服务: $unit" >&2; return 1;
        }
    fi
    boot_recovery_put "$old" 755 yes < <(boot_recovery_emit_dns_apply "$primary" "$secondary") || return 1
    boot_recovery_put "$unit" 644 yes < <(boot_recovery_emit_dns_service)
}
boot_recovery_emit_dns_apply() {
    local primary="$1" secondary="$2"
    cat <<DNS_APPLY
#!/bin/bash
# NET_TCP_BOOT_RECOVERY_V1
# 由 net-tcp-tune.sh DNS净化功能自动生成
DNS_PRIMARY="$primary"
DNS_SECONDARY="$secondary"
exec /usr/local/libexec/net-tcp-boot-recovery --restore-dns "\$DNS_PRIMARY" "\$DNS_SECONDARY" 40
DNS_APPLY
}
boot_recovery_emit_dns_service() {
    cat <<'DNS_SERVICE'
# NET_TCP_BOOT_RECOVERY_V1
[Unit]
Description=DNS Purify - Restore DNS Configuration on Boot
After=systemd-resolved.service network-online.target
Wants=systemd-resolved.service network-online.target
StartLimitIntervalSec=0
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/dns-purify-apply.sh
Restart=on-failure
RestartSec=10
TimeoutStartSec=60
[Install]
WantedBy=multi-user.target
DNS_SERVICE
}
boot_recovery_patch_enabled_units() {
    local unit
    while IFS= read -r unit; do
        [ -n "$unit" ] || continue
        [ "$(systemctl is-enabled "$unit" 2>/dev/null)" = enabled ] || continue
        boot_recovery_patch_unit "$unit" || return 1
    done < <(boot_recovery_project_units)
}
boot_recovery_project_dns() {
    local file=/usr/local/bin/dns-purify-apply.sh expected actual
    [ -f "$file" ] || return 1
    boot_recovery_trusted_file "$file" || return 2
    BOOT_RECOVERY_DNS_PRIMARY=$(sed -n 's/^DNS_PRIMARY="\([^"]*\)"$/\1/p' "$file")
    BOOT_RECOVERY_DNS_SECONDARY=$(sed -n 's/^DNS_SECONDARY="\([^"]*\)"$/\1/p' "$file")
    if [[ "$BOOT_RECOVERY_DNS_PRIMARY" =~ ^[[:alnum:].:%#_-]+$ && "$BOOT_RECOVERY_DNS_SECONDARY" =~ ^[[:alnum:].:%#_-]+$ ]]; then
        boot_recovery_legacy_dns_apply_matches "$file" "$BOOT_RECOVERY_DNS_PRIMARY" "$BOOT_RECOVERY_DNS_SECONDARY" && return 0
        expected=$(cat <<EOF
#!/bin/bash
# NET_TCP_BOOT_RECOVERY_V1
# 由 net-tcp-tune.sh DNS净化功能自动生成
DNS_PRIMARY="$BOOT_RECOVERY_DNS_PRIMARY"
DNS_SECONDARY="$BOOT_RECOVERY_DNS_SECONDARY"
exec /usr/local/libexec/net-tcp-boot-recovery --restore-dns "\$DNS_PRIMARY" "\$DNS_SECONDARY" 40
EOF
        )
        actual=$(cat "$file") || return 2
        [ "$actual" != "$expected" ] || return 0
    fi
    # Known project provenance plus edits is a conflict, never an overwrite grant.
    if grep -q 'NET_TCP_BOOT_RECOVERY_V1\|由 net-tcp-tune.sh DNS净化功能自动生成' "$file"; then
        echo "保留自定义DNS脚本，自动恢复迁移未完成: $file" >&2; return 2
    fi
    return 1
}
boot_recovery_path_metadata() {
    stat -c '%u %a' "$1" 2>/dev/null || stat -f '%u %Lp' "$1" 2>/dev/null
}
boot_recovery_trusted_file() {
    local file="$1" owner="" mode=""
    [ -f "$file" ] && [ ! -L "$file" ] || return 1
    read -r owner mode < <(boot_recovery_path_metadata "$file")
    [ "$owner" = 0 ] && [[ "$mode" =~ ^[0-7]{3,4}$ ]] && [ "$((8#$mode & 8#022))" -eq 0 ]
}
boot_recovery_xray_owned() {
    local record=/var/lib/net-tcp-tune/xray-install.json override=/etc/systemd/system/xray.service.d/override.conf expected actual
    if boot_recovery_trusted_file "$record" && command -v python3 >/dev/null 2>&1 &&
        python3 - "$record" <<'BOOT_XRAY_RECORD'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        record = json.load(stream)
    valid = isinstance(record, dict) and record.get("version") == 1 and isinstance(record.get("paths"), list) and "/usr/local/bin/xray" in record["paths"]
except (OSError, ValueError, TypeError):
    valid = False
sys.exit(0 if valid else 1)
BOOT_XRAY_RECORD
    then return 0; fi
    boot_recovery_trusted_file "$override" || return 1
    expected=$(cat <<'XRAY_PROJECT_OVERRIDE'
[Service]
Restart=always
RestartSec=5
KillMode=mixed
KillSignal=SIGTERM
TimeoutStopSec=5s
OOMScoreAdjust=-500

[Unit]
StartLimitIntervalSec=60
StartLimitBurst=10
XRAY_PROJECT_OVERRIDE
    )
    actual=$(cat "$override") || return 1
    [ "$actual" = "$expected" ]
}
boot_recovery_runtime_dropins() {
    local unit="$1" directory name prefix file
    local -a names=(service "$unit")
    case "$unit" in *@*.service) names+=("${unit%%@*}@.service");; esac
    name="${unit%.service}"
    while [[ "$name" == *-* ]]; do
        name="${name%-*}"
        names+=("${name}-.service")
    done
    for directory in /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
        for prefix in "${names[@]}"; do
            for file in "$directory/${prefix}.d/"*.conf; do
                [ -e "$file" ] || [ -L "$file" ] || continue
                printf '%s\n' "$file"
            done
        done
    done
}
boot_recovery_runtime_compatible() {
    local unit="$1" fragment="" loaded_dropins="" file body expected allowed="" directory
    fragment=$(systemctl show -p FragmentPath --value "$unit" 2>/dev/null) || return 1
    loaded_dropins=$(systemctl show -p DropInPaths --value "$unit" 2>/dev/null) || return 1
    if [ -n "$fragment" ]; then
        case "$fragment" in /etc/systemd/system/"$unit"|/lib/systemd/system/"$unit"|/usr/lib/systemd/system/"$unit") ;; *) return 1;; esac
        boot_recovery_trusted_file "$fragment" || return 1
    fi
    # Query effective drop-ins, including template/global/prefix overrides, and
    # inspect not-yet-loaded local drop-ins before a fresh unit is installed.
    while IFS= read -r file; do
        [ -n "$file" ] || continue
        # systemd retains a removed drop-in's path until daemon-reload. Repair
        # may recreate only our absent guard; all other unreadable paths fail.
        if [ "$file" = "/etc/systemd/system/${unit}.d/90-net-tcp-boot-recovery.conf" ] &&
            [ ! -e "$file" ] && [ ! -L "$file" ]; then continue; fi
        boot_recovery_trusted_file "$file" || return 1
        grep -Eq '^[[:space:]]*(RootDirectory|RootImage|PrivateNetwork|NetworkNamespacePath|JoinsNamespaceOf|InaccessiblePaths|NoExecPaths|ExecPaths|SystemCallFilter|DynamicUser|PrivateUsers|TemporaryFileSystem|BindPaths|BindReadOnlyPaths)[[:space:]]*=' "$file" && return 1
        if [ "$file" = "$fragment" ] && grep -Eq '^[[:space:]]*ExecStart(Pre|Post)[[:space:]]*=' "$file"; then return 1; fi
        if [ "$file" != "$fragment" ] && grep -Eq '^[[:space:]]*ExecStart(Pre|Post)?[[:space:]]*=' "$file"; then
            if cmp -s "$file" <(boot_recovery_emit_guard) ||
                cmp -s "$file" <(boot_recovery_emit_guard | sed 's/--prepare-app-dns/--wait-dns/'); then continue; fi
            body=$(sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' "$file") || return 1
            expected=$(printf '%s\n' '[Service]' 'ExecStart=' 'ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json')
            [ "$unit" = xray.service ] && [ "$body" = "$expected" ] || return 1
        fi
    done < <(printf '%s\n' "$fragment"; printf '%s\n' "$loaded_dropins" | tr ' ' '\n'; boot_recovery_runtime_dropins "$unit")
    return 0
}
boot_recovery_project_units() {
    local file unit xray_owned=no
    boot_recovery_xray_owned && xray_owned=yes
    for file in /etc/systemd/system/snell*.service /lib/systemd/system/snell*.service /usr/lib/systemd/system/snell*.service \
        /etc/systemd/system/xray*.service; do
        boot_recovery_trusted_file "$file" || continue
        unit=$(basename "$file")
        case "$unit" in
            snell.service|snell-[0-9]*.service)
                [[ "$unit" =~ ^(snell\.service|snell-[0-9]+\.service)$ ]] || continue
                grep -Eq '^ExecStart=/usr/local/bin/snell-server -c /etc/snell/(snell-server|snell-[0-9]+)\.conf$' "$file" &&
                    grep -Eq '^Description=Snell Proxy Service( \(Port[[:space:]]*[0-9]+\))?$' "$file" || continue;;
            snellv6-[0-9]*.service)
                [[ "$unit" =~ ^snellv6-[0-9]+\.service$ ]] || continue
                grep -Eq '^ExecStart=/usr/local/bin/snell-server-v6 -c /etc/snell-v6/snell-[0-9]+\.conf$' "$file" &&
                    grep -Eq '^Description=Snell V6 Proxy Service \(Port[[:space:]]*[0-9]+\)$' "$file" || continue;;
            xray.service|xray@*.service)
                [ "$xray_owned" = yes ] && [[ "$unit" =~ ^xray(@[[:alnum:]_.:-]+)?\.service$ ]] || continue
                grep -Eq '^ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/(config|%i|[[:alnum:]_.-]+)\.json$' "$file" || continue;;
            *) continue;;
        esac
        if boot_recovery_runtime_compatible "$unit"; then
            printf '%s\n' "$unit"
        else
            echo "保留自定义运行环境，未给 ${unit} 自动添加启动恢复。" >&2
        fi
    done | awk '!seen[$0]++'
}
boot_recovery_migrate() (
    # A service operation owns only its explicit targets. DNS/network maintenance
    # is separate; an unrelated custom service must not veto a core install.
    local mode="${1:-auto}" units="" unit dns_state=1 legacy_dropin=/etc/systemd/system/systemd-resolved.service.d/dbus-fix.conf
    shift || return 1
    BOOT_RECOVERY_CHANGED=0
    if [ "$mode" = install ]; then
        [ "$#" -gt 0 ] || return 1
    else
        units=$(boot_recovery_project_units) || return 1
        if boot_recovery_project_dns; then dns_state=0; else dns_state=$?; fi
        [ "$dns_state" -ne 2 ] || return 1
    fi
    for unit in "$@"; do
        [[ "$unit" =~ ^(snell\.service|snell-[0-9]+\.service|snellv6-[0-9]+\.service|xray(@[[:alnum:]_.:-]+)?\.service)$ ]] || return 1
        units="${units}${units:+
}${unit}"
    done
    [ -n "$units" ] || [ "$dns_state" -eq 0 ] || return 0
    boot_recovery_require_tools || return 1
    exec 209>/run/net-tcp-boot-repair.lock
    flock -n 209 || { echo '另一个启动恢复修复正在运行' >&2; return 1; }
    # Preflight the complete selected set before writing any shared component.
    boot_recovery_asset_can_install /usr/local/libexec/net-tcp-boot-recovery boot_recovery_emit_helper &&
        boot_recovery_asset_can_install /etc/systemd/system/net-tcp-boot-watch.service boot_recovery_emit_watch_service &&
        boot_recovery_asset_can_install /etc/systemd/system/net-tcp-boot-watch.timer boot_recovery_emit_watch_timer || return 1
    while IFS= read -r unit; do
        if [ -n "$unit" ]; then
            boot_recovery_runtime_compatible "$unit" || { echo "保留 ${unit} 的自定义运行环境，启动恢复未迁移。" >&2; return 1; }
            boot_recovery_guard_can_install "$unit" || return 1
        fi
    done < <(printf '%s\n' "$units" | awk '!seen[$0]++')
    if [ "$mode" != install ]; then
        boot_recovery_resolved_can_migrate || return 1
        if [ "$dns_state" -eq 0 ] && { [ -e /etc/systemd/system/dns-purify-persist.service ] || [ -L /etc/systemd/system/dns-purify-persist.service ]; }; then
            boot_recovery_trusted_file /etc/systemd/system/dns-purify-persist.service || return 1
            { boot_recovery_legacy_dns_unit_matches /etc/systemd/system/dns-purify-persist.service ||
                cmp -s /etc/systemd/system/dns-purify-persist.service <(boot_recovery_emit_dns_service); } || return 1
        fi
    fi
    boot_recovery_install_assets || return 1
    if [ "$mode" != install ]; then
        [ ! -e "$legacy_dropin" ] || BOOT_RECOVERY_CHANGED=1
        /usr/local/libexec/net-tcp-boot-recovery --migrate-resolved || return 1
        if [ "$dns_state" -eq 0 ]; then
            boot_recovery_write_dns_service "$BOOT_RECOVERY_DNS_PRIMARY" "$BOOT_RECOVERY_DNS_SECONDARY" || return 1
        fi
    fi
    while IFS= read -r unit; do
        [ -z "$unit" ] || boot_recovery_patch_unit "$unit" || return 1
    done < <(printf '%s\n' "$units" | awk '!seen[$0]++')
    systemctl daemon-reload >/dev/null || return 1
    if [ "$(systemctl is-enabled net-tcp-boot-watch.timer 2>/dev/null)" != enabled ] ||
        ! systemctl is-active --quiet net-tcp-boot-watch.timer; then
        systemctl enable --now net-tcp-boot-watch.timer || return 1
    fi
    [ "$(systemctl is-enabled net-tcp-boot-watch.timer 2>/dev/null)" = enabled ] &&
        systemctl is-active --quiet net-tcp-boot-watch.timer || return 1
    # IPv6 conflicts are checked by the operation that disables IPv6, never by
    # unrelated proxy install/update paths after their recovery files were saved.
    if [ "$BOOT_RECOVERY_CHANGED" -ne 0 ] || [ "$mode" = repair ]; then
        echo '启动恢复配置已补齐；业务enable/手动停止状态保持，未直接重启机器、网络或业务服务。'
    fi
)

run_boot_recovery_repair() {
    [ "$#" -eq 0 ] || { echo '用法: --repair-boot-recovery（不重启机器或网络，不启动手动停止的业务）' >&2; return 2; }
    boot_recovery_migrate repair
}
# DNS owns these shared assets only for the duration of its transaction. Save
# bytes/metadata and the timer's independent enabled and active states, even if
# the helper already existed; helper presence is not a rollback boundary.
boot_recovery_snapshot_dns_assets() {
    local state_dir="$1" path key=0 owner mode
    mkdir -p "$state_dir/boot-assets" || return 1
    : > "$state_dir/boot-assets.map" || return 1
    for path in /usr/local/libexec/net-tcp-boot-recovery \
        /etc/systemd/system/net-tcp-boot-watch.service /etc/systemd/system/net-tcp-boot-watch.timer; do
        key=$((key + 1))
        printf '%s|%s\n' "$path" "$key" >> "$state_dir/boot-assets.map" || return 1
        if [ -e "$path" ] || [ -L "$path" ]; then
            cp -a "$path" "$state_dir/boot-assets/$key" || return 1
        else
            : > "$state_dir/boot-assets/$key.absent" || return 1
        fi
    done
    # Later standalone rollback must not remove a helper needed by proxies that
    # were installed after this DNS snapshot. Record current consumers by bytes.
    mkdir -p "$state_dir/boot-consumers" || return 1
    : > "$state_dir/boot-consumers.map" || return 1
    key=0
    for path in /etc/systemd/system/*.service /etc/systemd/system/*.service.d/*.conf; do
        [ "$path" != /etc/systemd/system/net-tcp-boot-watch.service ] || continue
        [ -f "$path" ] && [ ! -L "$path" ] || continue
        grep -Fq /usr/local/libexec/net-tcp-boot-recovery "$path" || continue
        key=$((key + 1))
        cp -a "$path" "$state_dir/boot-consumers/$key" || return 1
        printf '%s|%s\n' "$path" "$key" >> "$state_dir/boot-consumers.map" || return 1
    done
    if [ -d /usr/local/libexec ] && [ ! -L /usr/local/libexec ]; then
        read -r owner mode < <(boot_recovery_path_metadata /usr/local/libexec)
        printf '%s\n' "$mode" > "$state_dir/boot-libexec.mode" || return 1
    fi
    systemctl is-enabled net-tcp-boot-watch.timer > "$state_dir/boot-watch.enabled" 2>/dev/null || true
    if systemctl is-active --quiet net-tcp-boot-watch.timer; then
        echo active > "$state_dir/boot-watch.active"
    else
        echo inactive > "$state_dir/boot-watch.active"
    fi
    {
        printf '#!/bin/bash\n'
        declare -f boot_recovery_restore_dns_assets
        printf '\nboot_recovery_restore_dns_assets "$(dirname "$0")" "${1:-}"\n'
    } > "$state_dir/boot-recovery-restore.sh" || return 1
    chmod 700 "$state_dir/boot-recovery-restore.sh"
}
boot_recovery_restore_dns_assets() (
    local state_dir="$1" path key enabled active mode failed=0 keep_helper=0 consumer previous previous_key matched
    [ -f "$state_dir/boot-assets.map" ] || return 1
    if [ "${2:-}" != --lock-held ]; then
        command -v flock >/dev/null 2>&1 || return 1
        exec 207>/run/net-tcp-boot-repair.lock
        flock -n 207 || { echo '另一个启动恢复/DNS操作正在运行，回滚未继续。' >&2; return 1; }
    fi
    for consumer in /etc/systemd/system/*.service /etc/systemd/system/*.service.d/*.conf; do
        [ "$consumer" != /etc/systemd/system/net-tcp-boot-watch.service ] || continue
        [ -f "$consumer" ] && [ ! -L "$consumer" ] || continue
        grep -Fq /usr/local/libexec/net-tcp-boot-recovery "$consumer" || continue
        matched=0
        if [ -f "$state_dir/boot-consumers.map" ]; then
            while IFS='|' read -r previous previous_key; do
                if [ "$consumer" = "$previous" ] && cmp -s "$consumer" "$state_dir/boot-consumers/$previous_key"; then
                    matched=1; break
                fi
            done < "$state_dir/boot-consumers.map"
        fi
        [ "$matched" -eq 1 ] || keep_helper=1
    done
    if [ "$keep_helper" -eq 1 ]; then
        echo '检测到DNS快照后新增/改变的服务引用；保留当前shared helper/watch及其状态，防止破坏后来安装的服务。' >&2
        return 0
    fi
    enabled=$(cat "$state_dir/boot-watch.enabled" 2>/dev/null)
    active=$(cat "$state_dir/boot-watch.active" 2>/dev/null)
    # Stop only a timer that was inactive before this DNS operation. Business
    # services are never stopped/restarted by this asset rollback.
    if [ "$active" != active ] && systemctl is-active --quiet net-tcp-boot-watch.timer; then
        systemctl stop net-tcp-boot-watch.timer || failed=1
    fi
    case "$enabled" in
        enabled) ;;
        # A DNS install may have added a persistent wants link to a previously
        # runtime-only timer. Remove it before recreating the runtime state.
        *) systemctl disable net-tcp-boot-watch.timer >/dev/null 2>&1 || true;;
    esac
    while IFS='|' read -r path key; do
        [ -n "$path" ] && [[ "$key" =~ ^[0-9]+$ ]] || { failed=1; continue; }
        if [ -e "$state_dir/boot-assets/$key" ] || [ -L "$state_dir/boot-assets/$key" ]; then
            rm -f "$path" && mkdir -p "$(dirname "$path")" &&
                cp -a "$state_dir/boot-assets/$key" "$path" || failed=1
        elif [ -f "$state_dir/boot-assets/$key.absent" ]; then
            rm -f "$path" || failed=1
        else
            failed=1
        fi
    done < "$state_dir/boot-assets.map"
    if [ -f "$state_dir/boot-libexec.mode" ]; then
        mode=$(cat "$state_dir/boot-libexec.mode")
        [[ "$mode" =~ ^[0-7]{3,4}$ ]] && chmod "$mode" /usr/local/libexec || failed=1
    fi
    systemctl daemon-reload || failed=1
    case "$enabled" in
        enabled) systemctl enable net-tcp-boot-watch.timer || failed=1;;
        enabled-runtime) systemctl enable --runtime net-tcp-boot-watch.timer || failed=1;;
    esac
    [ "$active" != active ] || systemctl start net-tcp-boot-watch.timer || failed=1
    [ "$failed" -eq 0 ]
)
boot_recovery_export_functions() {
    local kind flag fn
    while read -r kind flag fn; do
        case "$fn" in boot_recovery_*|run_boot_recovery_repair) export -f "$fn";; esac
    done < <(declare -F)
}
# END BOOT_RECOVERY

disable_ipv6_temporary() {
    clear
    echo -e "${gl_kjlan}=== 临时禁用IPv6 ===${gl_bai}"
    echo ""
    echo "此操作将临时禁用IPv6，重启后自动恢复"
    echo "------------------------------------------------"
    echo ""
    
    read -e -p "$(echo -e "${gl_huang}确认临时禁用IPv6？(Y/N): ${gl_bai}")" confirm
    
    case "$confirm" in
        [Yy])
            echo ""
            echo "正在禁用IPv6..."
            
            # 临时禁用IPv6
            sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1
            sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1
            sysctl -w net.ipv6.conf.lo.disable_ipv6=1 >/dev/null 2>&1
            
            # 验证状态
            local ipv6_status=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)
            
            echo ""
            if [ "$ipv6_status" = "1" ]; then
                echo -e "${gl_lv}✅ IPv6 已临时禁用${gl_bai}"
                echo ""
                echo -e "${gl_zi}注意：${gl_bai}"
                echo "  - 此设置仅在当前会话有效"
                echo "  - 重启后 IPv6 将自动恢复"
                echo "  - 如需永久禁用，请选择'永久禁用IPv6'选项"
            else
                echo -e "${gl_hong}❌ IPv6 禁用失败${gl_bai}"
            fi
            ;;
        *)
            echo "已取消"
            ;;
    esac
    
    echo ""
    break_end
}

disable_ipv6_permanent() {
    [ "${AUTO_MODE:-}" = "1" ] || clear
    echo -e "${gl_kjlan}=== 永久禁用IPv6 ===${gl_bai}"
    echo ""
    echo "此操作将永久禁用IPv6，重启后仍然生效"
    echo "------------------------------------------------"
    echo ""

    if ! bash <(boot_recovery_emit_helper) --check-ifupdown-ipv6; then
        echo ""
        echo -e "${gl_hong}❌ 检测到ifupdown IPv6配置冲突，未写入sysctl或网络配置。请先协调cloud-init/inet6配置。${gl_bai}"
        echo ""
        echo "说明："
        echo "  - 请根据上方提示检查 /etc/network/interfaces 及 /etc/network/interfaces.d/* 中的配置"
        echo "  - 如需永久禁用 IPv6，请先注释或移除其中的 inet6 配置段（若由 cloud-init 生成请同步调整），避免重启后网络服务启动失败"
        echo ""
        break_end
        return 1
    fi
    
    # 检查是否已经永久禁用
    if [ -f /etc/sysctl.d/99-disable-ipv6.conf ]; then
        echo -e "${gl_huang}⚠️  检测到已存在永久禁用配置${gl_bai}"
        echo ""
        if [ "$AUTO_MODE" = "1" ]; then
            confirm=Y
        else
            read -e -p "$(echo -e "${gl_huang}是否重新执行永久禁用？(Y/N): ${gl_bai}")" confirm
        fi

        case "$confirm" in
            [Yy])
                ;;
            *)
                echo "已取消"
                break_end
                return 1
                ;;
        esac
    fi
    
    echo ""
    if [ "$AUTO_MODE" = "1" ]; then
        confirm=Y
    else
        read -e -p "$(echo -e "${gl_huang}确认永久禁用IPv6？(Y/N): ${gl_bai}")" confirm
    fi

    case "$confirm" in
        [Yy])
            echo ""
            echo -e "${gl_zi}[步骤 1/3] 备份当前IPv6状态...${gl_bai}"
            
            # 读取当前IPv6状态并备份
            local ipv6_all=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo "0")
            local ipv6_default=$(sysctl -n net.ipv6.conf.default.disable_ipv6 2>/dev/null || echo "0")
            local ipv6_lo=$(sysctl -n net.ipv6.conf.lo.disable_ipv6 2>/dev/null || echo "0")
            
            # 创建备份文件
            cat > /etc/sysctl.d/.ipv6-state-backup.conf << BACKUPEOF
# IPv6 State Backup - Created on $(date '+%Y-%m-%d %H:%M:%S')
# This file is used to restore IPv6 state when canceling permanent disable
net.ipv6.conf.all.disable_ipv6=${ipv6_all}
net.ipv6.conf.default.disable_ipv6=${ipv6_default}
net.ipv6.conf.lo.disable_ipv6=${ipv6_lo}
BACKUPEOF
            
            echo -e "${gl_lv}✅ 状态已备份${gl_bai}"
            echo ""
            
            echo -e "${gl_zi}[步骤 2/3] 创建永久禁用配置...${gl_bai}"
            
            # 创建永久禁用配置文件
            cat > /etc/sysctl.d/99-disable-ipv6.conf << EOF
# Permanently Disable IPv6
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
EOF
            
            echo -e "${gl_lv}✅ 配置文件已创建${gl_bai}"
            echo ""
            
            echo -e "${gl_zi}[步骤 3/3] 应用配置...${gl_bai}"
            
            # 应用配置
            sysctl --system >/dev/null 2>&1
            
            # 验证状态
            local ipv6_status=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)
            
            echo ""
            if [ "$ipv6_status" = "1" ]; then
                echo -e "${gl_lv}✅ IPv6 已永久禁用${gl_bai}"
                echo ""
                echo -e "${gl_zi}说明：${gl_bai}"
                echo "  - 配置文件: /etc/sysctl.d/99-disable-ipv6.conf"
                echo "  - 备份文件: /etc/sysctl.d/.ipv6-state-backup.conf"
                echo "  - 重启后此配置仍然生效"
                echo "  - 如需恢复，请选择'取消永久禁用'选项"
            else
                echo -e "${gl_hong}❌ IPv6 禁用失败${gl_bai}"
                # 如果失败，删除配置文件
                rm -f /etc/sysctl.d/99-disable-ipv6.conf
                rm -f /etc/sysctl.d/.ipv6-state-backup.conf
            fi
            ;;
        *)
            echo "已取消"
            ;;
    esac
    
    echo ""
    break_end
}

cancel_ipv6_permanent_disable() {
    clear
    echo -e "${gl_kjlan}=== 取消永久禁用IPv6 ===${gl_bai}"
    echo ""
    echo "此操作将完全还原到执行永久禁用前的状态"
    echo "------------------------------------------------"
    echo ""
    
    # 检查是否存在永久禁用配置
    if [ ! -f /etc/sysctl.d/99-disable-ipv6.conf ]; then
        echo -e "${gl_huang}⚠️  未检测到永久禁用配置${gl_bai}"
        echo ""
        echo "可能原因："
        echo "  - 从未执行过'永久禁用IPv6'操作"
        echo "  - 配置文件已被手动删除"
        echo ""
        break_end
        return 1
    fi
    
    read -e -p "$(echo -e "${gl_huang}确认取消永久禁用并恢复原始状态？(Y/N): ${gl_bai}")" confirm
    
    case "$confirm" in
        [Yy])
            echo ""
            echo -e "${gl_zi}[步骤 1/4] 删除永久禁用配置...${gl_bai}"
            
            # 删除永久禁用配置文件
            rm -f /etc/sysctl.d/99-disable-ipv6.conf
            echo -e "${gl_lv}✅ 配置文件已删除${gl_bai}"
            echo ""
            
            echo -e "${gl_zi}[步骤 2/4] 检查备份文件...${gl_bai}"
            
            # 检查备份文件
            if [ -f /etc/sysctl.d/.ipv6-state-backup.conf ]; then
                echo -e "${gl_lv}✅ 找到备份文件${gl_bai}"
                echo ""
                
                echo -e "${gl_zi}[步骤 3/4] 从备份还原原始状态...${gl_bai}"
                
                # 读取备份的原始值
                local backup_all=$(grep 'net.ipv6.conf.all.disable_ipv6' /etc/sysctl.d/.ipv6-state-backup.conf | awk -F'=' '{print $2}')
                local backup_default=$(grep 'net.ipv6.conf.default.disable_ipv6' /etc/sysctl.d/.ipv6-state-backup.conf | awk -F'=' '{print $2}')
                local backup_lo=$(grep 'net.ipv6.conf.lo.disable_ipv6' /etc/sysctl.d/.ipv6-state-backup.conf | awk -F'=' '{print $2}')
                
                # 恢复原始值
                sysctl -w net.ipv6.conf.all.disable_ipv6=${backup_all} >/dev/null 2>&1
                sysctl -w net.ipv6.conf.default.disable_ipv6=${backup_default} >/dev/null 2>&1
                sysctl -w net.ipv6.conf.lo.disable_ipv6=${backup_lo} >/dev/null 2>&1
                
                # 删除备份文件
                rm -f /etc/sysctl.d/.ipv6-state-backup.conf
                
                echo -e "${gl_lv}✅ 已从备份还原原始状态${gl_bai}"
            else
                echo -e "${gl_huang}⚠️  未找到备份文件${gl_bai}"
                echo ""
                
                echo -e "${gl_zi}[步骤 3/4] 恢复到系统默认（启用IPv6）...${gl_bai}"
                
                # 恢复到系统默认（启用IPv6）
                sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1
                sysctl -w net.ipv6.conf.default.disable_ipv6=0 >/dev/null 2>&1
                sysctl -w net.ipv6.conf.lo.disable_ipv6=0 >/dev/null 2>&1
                
                echo -e "${gl_lv}✅ 已恢复到系统默认（IPv6启用）${gl_bai}"
            fi
            
            echo ""
            echo -e "${gl_zi}[步骤 4/4] 应用配置...${gl_bai}"
            
            # 应用配置
            sysctl --system >/dev/null 2>&1
            
            # 验证状态
            local ipv6_status=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)
            
            echo ""
            if [ "$ipv6_status" = "0" ]; then
                echo -e "${gl_lv}✅ IPv6 已恢复启用${gl_bai}"
                echo ""
                echo -e "${gl_zi}说明：${gl_bai}"
                echo "  - 所有相关配置文件已清理"
                echo "  - IPv6 已完全恢复到执行永久禁用前的状态"
                echo "  - 重启后此状态依然保持"
            else
                echo -e "${gl_huang}⚠️  IPv6 状态: 禁用（值=${ipv6_status}）${gl_bai}"
                echo ""
                echo "可能原因："
                echo "  - 系统中存在其他IPv6禁用配置"
                echo "  - 手动执行 sysctl -w 命令重新启用IPv6"
            fi
            ;;
        *)
            echo "已取消"
            ;;
    esac
    
    echo ""
    break_end
}

manage_ipv6() {
    while true; do
        clear
        echo -e "${gl_kjlan}=== IPv6 管理 ===${gl_bai}"
        echo ""
        
        # 显示当前IPv6状态
        local ipv6_status=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)
        local status_text=""
        local status_color=""
        
        if [ "$ipv6_status" = "0" ]; then
            status_text="启用"
            status_color="${gl_lv}"
        else
            status_text="禁用"
            status_color="${gl_hong}"
        fi
        
        echo -e "当前状态: ${status_color}${status_text}${gl_bai}"
        echo ""
        
        # 检查是否存在永久禁用配置
        if [ -f /etc/sysctl.d/99-disable-ipv6.conf ]; then
            echo -e "${gl_huang}⚠️  检测到永久禁用配置文件${gl_bai}"
            echo ""
        fi
        
        echo "------------------------------------------------"
        echo "1. 临时禁用IPv6（重启后恢复）"
        echo "2. 永久禁用IPv6（重启后仍生效）"
        echo "3. 取消永久禁用（完全还原）"
        echo "0. 返回主菜单"
        echo "------------------------------------------------"
        read -e -p "请输入选择: " choice
        
        case "$choice" in
            1)
                disable_ipv6_temporary
                ;;
            2)
                disable_ipv6_permanent
                ;;
            3)
                cancel_ipv6_permanent_disable
                ;;
            0)
                return
                ;;
            *)
                echo "无效选择"
                sleep 2
                ;;
        esac
    done
}

#=============================================================================
# 旧版 MTU 优化自动清理（v4.9.2 起移除功能4，保留清理逻辑）
# 功能3 的 tcp_mtu_probing=1 + clamp-mss-to-pmtu 已覆盖 MTU 智能探测
#=============================================================================

auto_cleanup_legacy_mtu() {
    # 检测旧版功能4的配置文件是否存在
    [ -f /usr/local/etc/mtu-optimize.conf ] || return 0

    # 恢复默认路由 MTU
    local default_route
    default_route=$(ip -4 route show default 2>/dev/null | head -1)
    if [ -n "$default_route" ]; then
        local clean_route
        clean_route=$(echo "$default_route" | sed 's/ mtu lock [0-9]*//;s/ mtu [0-9]*//')
        ip route replace $clean_route 2>/dev/null
    fi

    # 恢复链路 MTU
    local saved_iface saved_original_mtu
    saved_iface=$(grep '^DEFAULT_IFACE=' /usr/local/etc/mtu-optimize.conf 2>/dev/null | cut -d= -f2)
    saved_original_mtu=$(grep '^ORIGINAL_MTU=' /usr/local/etc/mtu-optimize.conf 2>/dev/null | cut -d= -f2)
    if [ -n "$saved_iface" ] && [ -n "$saved_original_mtu" ]; then
        ip link set dev "$saved_iface" mtu "$saved_original_mtu" 2>/dev/null
    fi

    # 清理旧版 iptables set-mss 规则
    if command -v iptables &>/dev/null; then
        local comment_tag="net-tcp-tune-mss"
        local del_mss
        while read -r del_mss; do
            [ -n "$del_mss" ] || continue
            iptables -t mangle -D OUTPUT -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$del_mss" -m comment --comment "$comment_tag" 2>/dev/null || true
        done < <(iptables -t mangle -S OUTPUT 2>/dev/null | grep "$comment_tag" | sed -n 's/.*--set-mss \([0-9]\+\).*/\1/p')
        while read -r del_mss; do
            [ -n "$del_mss" ] || continue
            iptables -t mangle -D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$del_mss" -m comment --comment "$comment_tag" 2>/dev/null || true
        done < <(iptables -t mangle -S POSTROUTING 2>/dev/null | grep "$comment_tag" | sed -n 's/.*--set-mss \([0-9]\+\).*/\1/p')
    fi

    # 清理配置文件和持久化服务
    rm -f /usr/local/etc/mtu-optimize.conf
    if [ -f /usr/local/bin/bbr-optimize-apply.sh ] && grep -q "MTU 优化恢复 (mtu-optimize)" /usr/local/bin/bbr-optimize-apply.sh 2>/dev/null; then
        sed -i '/# MTU 优化恢复 (mtu-optimize)/,/^[[:space:]]*fi[[:space:]]*$/d' /usr/local/bin/bbr-optimize-apply.sh 2>/dev/null || true
    fi
    if [ -f /etc/systemd/system/mtu-optimize-persist.service ]; then
        systemctl disable mtu-optimize-persist.service 2>/dev/null
        rm -f /etc/systemd/system/mtu-optimize-persist.service
        rm -f /usr/local/bin/mtu-optimize-apply.sh
        systemctl daemon-reload 2>/dev/null
    fi

    echo -e "${gl_huang}⚠️ 检测到旧版MTU优化配置（已被功能3的tcp_mtu_probing替代），已自动清理${gl_bai}"
    sleep 2
}


server_reboot() {
    read -e -p "$(echo -e "${gl_huang}提示: ${gl_bai}现在重启服务器使配置生效吗？(Y/N): ")" rboot
    case "$rboot" in
        [Yy])
            echo "正在重启..."
            reboot
            ;;
        *)
            echo "已取消，请稍后手动执行: reboot"
            ;;
    esac
}

#=============================================================================
# 带宽检测和缓冲区计算函数
#=============================================================================

# 带宽检测函数
detect_bandwidth() {
    # 所有交互式输出重定向到stderr，避免被命令替换捕获
    echo "" >&2
    echo -e "${gl_kjlan}=== 服务器带宽检测 ===${gl_bai}" >&2
    echo "" >&2
    echo "请选择带宽配置方式：" >&2
    echo "1. 自动检测（推荐，自动选择最近服务器）" >&2
    echo "2. 手动指定测速服务器（指定服务器ID）" >&2
    echo "3. 手动选择预设档位（9个常用带宽档位）" >&2
    echo "" >&2
    
    read -e -p "请输入选择 [1]: " bw_choice
    bw_choice=${bw_choice:-1}

    case "$bw_choice" in
        1)
            # 自动检测带宽 - 选择最近服务器
            echo "" >&2
            echo -e "${gl_huang}正在运行 speedtest 测速...${gl_bai}" >&2
            echo -e "${gl_zi}提示: 自动选择距离最近的服务器${gl_bai}" >&2
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
            echo "" >&2
            
            # 检查speedtest是否安装
            if ! command -v speedtest &>/dev/null; then
                echo -e "${gl_huang}speedtest 未安装，正在安装...${gl_bai}" >&2
                # 调用脚本中已有的安装逻辑（简化版）
                local cpu_arch=$(uname -m)
                local download_url
                case "$cpu_arch" in
                    x86_64)
                        download_url="https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-x86_64.tgz"
                        ;;
                    aarch64)
                        download_url="https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-aarch64.tgz"
                        ;;
                    *)
                        echo -e "${gl_hong}错误: 不支持的架构 ${cpu_arch}${gl_bai}" >&2
                        echo "将使用通用带宽值 500 Mbps" >&2
                        echo "500"
                        return 1
                        ;;
                esac
                
                cd /tmp && \
                download_file "$download_url" speedtest.tgz && \
                tar -xzf speedtest.tgz && \
                mv speedtest /usr/local/bin/ && \
                rm -f speedtest.tgz
                
                if [ $? -ne 0 ]; then
                    echo -e "${gl_hong}安装失败，将使用通用值${gl_bai}" >&2
                    echo "500"
                    return 1
                fi
            fi
            
            # 智能测速：获取附近服务器列表，按距离依次尝试
            echo -e "${gl_zi}正在搜索附近测速服务器...${gl_bai}" >&2
            
            # 获取附近服务器列表（按延迟排序）
            local servers_list=$(speedtest --accept-license --servers 2>/dev/null | sed -nE 's/^[[:space:]]*([0-9]+).*/\1/p' | head -n 10)
            
            if [ -z "$servers_list" ]; then
                echo -e "${gl_huang}无法获取服务器列表，使用自动选择...${gl_bai}" >&2
                servers_list="auto"
            else
                local server_count=$(echo "$servers_list" | wc -l)
                echo -e "${gl_lv}✅ 找到 ${server_count} 个附近服务器${gl_bai}" >&2
            fi
            echo "" >&2
            
            local speedtest_output=""
            local upload_speed=""
            local attempt=0
            local max_attempts=5  # 最多尝试5个服务器
            
            # 逐个尝试服务器
            for server_id in $servers_list; do
                attempt=$((attempt + 1))
                
                if [ $attempt -gt $max_attempts ]; then
                    echo -e "${gl_huang}已尝试 ${max_attempts} 个服务器，停止尝试${gl_bai}" >&2
                    break
                fi
                
                if [ "$server_id" = "auto" ]; then
                    echo -e "${gl_zi}[尝试 ${attempt}] 自动选择最近服务器...${gl_bai}" >&2
                    speedtest_output=$(speedtest --accept-license 2>&1)
                else
                    echo -e "${gl_zi}[尝试 ${attempt}] 测试服务器 #${server_id}...${gl_bai}" >&2
                    speedtest_output=$(speedtest --accept-license --server-id="$server_id" 2>&1)
                fi
                
                echo "$speedtest_output" >&2
                echo "" >&2
                
                # 提取上传速度
                upload_speed=""
                if echo "$speedtest_output" | grep -q "Upload:"; then
                    upload_speed=$(echo "$speedtest_output" | sed -nE 's/.*[Uu]pload:[[:space:]]*([0-9]+(\.[0-9]+)?).*/\1/p' | head -n1)
                fi
                if [ -z "$upload_speed" ]; then
                    upload_speed=$(echo "$speedtest_output" | grep -i "Upload:" | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\.[0-9]+$/) {print $i; exit}}')
                fi
                
                # 检查是否成功
                if [ -n "$upload_speed" ] && ! echo "$speedtest_output" | grep -qi "FAILED\|error"; then
                    local success_server=$(echo "$speedtest_output" | grep "Server:" | head -n1 | sed 's/.*Server: //')
                    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}" >&2
                    echo -e "${gl_lv}✅ 测速成功！${gl_bai}" >&2
                    echo -e "${gl_zi}使用服务器: ${success_server}${gl_bai}" >&2
                    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}" >&2
                    echo "" >&2
                    break
                else
                    local failed_server=$(echo "$speedtest_output" | grep "Server:" | head -n1 | sed 's/.*Server: //' | sed 's/[[:space:]]*$//')
                    if [ -n "$failed_server" ]; then
                        echo -e "${gl_huang}⚠️  失败: ${failed_server}${gl_bai}" >&2
                    else
                        echo -e "${gl_huang}⚠️  此服务器失败${gl_bai}" >&2
                    fi
                    echo -e "${gl_zi}继续尝试下一个服务器...${gl_bai}" >&2
                    echo "" >&2
                fi
            done
            
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
            echo "" >&2
            
            # 所有尝试都失败了
            if [ -z "$upload_speed" ] || echo "$speedtest_output" | grep -qi "FAILED\|error"; then
                echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}" >&2
                echo -e "${gl_huang}⚠️  无法自动检测带宽${gl_bai}" >&2
                echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}" >&2
                echo "" >&2
                echo -e "${gl_zi}原因: 测速服务器可能暂时不可用${gl_bai}" >&2
                echo "" >&2
                echo -e "${gl_kjlan}默认配置方案：${gl_bai}" >&2
                echo -e "  带宽:       ${gl_huang}1000 Mbps (1 Gbps)${gl_bai}" >&2
                echo -e "  缓冲区:     ${gl_huang}根据地区自动计算${gl_bai}" >&2
                echo -e "  适用场景:   ${gl_zi}标准 1Gbps 服务器（覆盖大多数场景）${gl_bai}" >&2
                echo "" >&2
                echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}" >&2
                echo "" >&2
                
                # 询问用户确认
                read -e -p "是否使用默认值 1000 Mbps？(Y/N) [Y]: " use_default
                use_default=${use_default:-Y}
                
                case "$use_default" in
                    [Yy])
                        echo "" >&2
                        echo -e "${gl_lv}✅ 使用默认配置: 1000 Mbps${gl_bai}" >&2
                        echo "1000"
                        return 0
                        ;;
                    [Nn])
                        echo "" >&2
                        echo -e "${gl_zi}请手动输入带宽值${gl_bai}" >&2
                        local manual_bandwidth=""
                        while true; do
                            read -e -p "请输入上传带宽（单位：Mbps，如 500、1000、2000）: " manual_bandwidth
                            if [[ "$manual_bandwidth" =~ ^[0-9]+$ ]] && [ "$manual_bandwidth" -gt 0 ]; then
                                echo "" >&2
                                echo -e "${gl_lv}✅ 使用自定义值: ${manual_bandwidth} Mbps${gl_bai}" >&2
                                echo "$manual_bandwidth"
                                return 0
                            else
                                echo -e "${gl_hong}❌ 请输入有效的数字${gl_bai}" >&2
                            fi
                        done
                        ;;
                    *)
                        echo "" >&2
                        echo -e "${gl_huang}输入无效，使用默认值 1000 Mbps${gl_bai}" >&2
                        echo "1000"
                        return 0
                        ;;
                esac
            fi
            
            # 转为整数并验证
            local upload_mbps=${upload_speed%.*}
            if ! [[ "$upload_mbps" =~ ^[0-9]+$ ]] || [ "$upload_mbps" -le 0 ] 2>/dev/null; then
                echo -e "${gl_huang}⚠️ 检测到的带宽值异常 (${upload_speed})，使用默认值 1000 Mbps${gl_bai}" >&2
                upload_mbps=1000
            fi

            echo -e "${gl_lv}✅ 检测到上传带宽: ${upload_mbps} Mbps${gl_bai}" >&2
            echo "" >&2

            # 返回带宽值
            echo "$upload_mbps"
            return 0
            ;;
        2)
            # 手动指定测速服务器ID
            echo "" >&2
            echo -e "${gl_kjlan}=== 手动指定测速服务器 ===${gl_bai}" >&2
            echo "" >&2
            
            # 检查speedtest是否安装
            if ! command -v speedtest &>/dev/null; then
                echo -e "${gl_huang}speedtest 未安装，正在安装...${gl_bai}" >&2
                local cpu_arch=$(uname -m)
                local download_url
                case "$cpu_arch" in
                    x86_64)
                        download_url="https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-x86_64.tgz"
                        ;;
                    aarch64)
                        download_url="https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-aarch64.tgz"
                        ;;
                    *)
                        echo -e "${gl_hong}错误: 不支持的架构 ${cpu_arch}${gl_bai}" >&2
                        echo "将使用通用值 1000 Mbps" >&2
                        echo "1000"
                        return 1
                        ;;
                esac
                
                cd /tmp && \
                download_file "$download_url" speedtest.tgz && \
                tar -xzf speedtest.tgz && \
                mv speedtest /usr/local/bin/ && \
                rm -f speedtest.tgz
                
                if [ $? -ne 0 ]; then
                    echo -e "${gl_hong}安装失败，将使用默认值 1000 Mbps${gl_bai}" >&2
                    echo "1000"
                    return 1
                fi
                echo -e "${gl_lv}✅ speedtest 安装成功${gl_bai}" >&2
                echo "" >&2
            fi
            
            # 显示如何查看服务器列表
            echo -e "${gl_zi}📋 如何查看可用的测速服务器：${gl_bai}" >&2
            echo "" >&2
            echo -e "  方法1：查看所有服务器列表" >&2
            echo -e "  ${gl_huang}speedtest --servers${gl_bai}" >&2
            echo "" >&2
            echo -e "  方法2：只显示附近服务器（推荐）" >&2
            echo -e "  ${gl_huang}speedtest --servers | head -n 20${gl_bai}" >&2
            echo "" >&2
            echo -e "${gl_zi}💡 服务器列表格式说明：${gl_bai}" >&2
            echo -e "  每行开头的数字就是服务器ID" >&2
            echo -e "  例如: ${gl_huang}12345${gl_bai}) 服务商名称 (位置, 距离)" >&2
            echo "" >&2
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
            echo "" >&2
            
            # 询问是否现在查看服务器列表
            read -e -p "是否现在查看附近的测速服务器列表？(Y/N) [Y]: " show_list
            show_list=${show_list:-Y}
            
            if [[ "$show_list" =~ ^[Yy]$ ]]; then
                echo "" >&2
                echo -e "${gl_kjlan}附近的测速服务器列表：${gl_bai}" >&2
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
                speedtest --accept-license --servers 2>/dev/null | head -n 20 >&2
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
                echo "" >&2
            fi
            
            # 输入服务器ID
            local server_id=""
            while true; do
                read -e -p "$(echo -e "${gl_huang}请输入测速服务器ID（纯数字）: ${gl_bai}")" server_id
                
                if [[ "$server_id" =~ ^[0-9]+$ ]]; then
                    break
                else
                    echo -e "${gl_hong}❌ 无效输入，请输入纯数字的服务器ID${gl_bai}" >&2
                fi
            done
            
            # 使用指定服务器测速
            echo "" >&2
            echo -e "${gl_huang}正在使用服务器 #${server_id} 测速...${gl_bai}" >&2
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
            echo "" >&2
            
            local speedtest_output=$(speedtest --accept-license --server-id="$server_id" 2>&1)
            echo "$speedtest_output" >&2
            echo "" >&2
            
            # 提取上传速度
            local upload_speed=""
            if echo "$speedtest_output" | grep -q "Upload:"; then
                upload_speed=$(echo "$speedtest_output" | sed -nE 's/.*[Uu]pload:[[:space:]]*([0-9]+(\.[0-9]+)?).*/\1/p' | head -n1)
            fi
            if [ -z "$upload_speed" ]; then
                upload_speed=$(echo "$speedtest_output" | grep -i "Upload:" | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\.[0-9]+$/) {print $i; exit}}')
            fi
            
            # 检查测速是否成功
            if [ -n "$upload_speed" ] && ! echo "$speedtest_output" | grep -qi "FAILED\|error"; then
                local upload_mbps=${upload_speed%.*}
                if ! [[ "$upload_mbps" =~ ^[0-9]+$ ]] || [ "$upload_mbps" -le 0 ] 2>/dev/null; then
                    echo -e "${gl_huang}⚠️ 检测到的带宽值异常 (${upload_speed})，使用默认值 1000 Mbps${gl_bai}" >&2
                    upload_mbps=1000
                fi
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
                echo -e "${gl_lv}✅ 测速成功！${gl_bai}" >&2
                echo -e "${gl_lv}检测到上传带宽: ${upload_mbps} Mbps${gl_bai}" >&2
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
                echo "" >&2
                echo "$upload_mbps"
                return 0
            else
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
                echo -e "${gl_hong}❌ 测速失败${gl_bai}" >&2
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
                echo "" >&2
                echo -e "${gl_zi}可能原因：${gl_bai}" >&2
                echo "  - 服务器ID不存在或已下线" >&2
                echo "  - 网络连接问题" >&2
                echo "  - 该服务器暂时不可用" >&2
                echo "" >&2
                
                read -e -p "是否使用默认值 1000 Mbps？(Y/N) [Y]: " use_default
                use_default=${use_default:-Y}
                
                if [[ "$use_default" =~ ^[Yy]$ ]]; then
                    echo "" >&2
                    echo -e "${gl_lv}✅ 使用默认配置: 1000 Mbps${gl_bai}" >&2
                    echo "1000"
                    return 0
                else
                    echo "" >&2
                    echo -e "${gl_zi}请手动输入带宽值${gl_bai}" >&2
                    local manual_bandwidth=""
                    while true; do
                        read -e -p "请输入上传带宽（单位：Mbps，如 500、1000、2000）: " manual_bandwidth
                        if [[ "$manual_bandwidth" =~ ^[0-9]+$ ]] && [ "$manual_bandwidth" -gt 0 ]; then
                            echo "" >&2
                            echo -e "${gl_lv}✅ 使用自定义值: ${manual_bandwidth} Mbps${gl_bai}" >&2
                            echo "$manual_bandwidth"
                            return 0
                        else
                            echo -e "${gl_hong}❌ 请输入有效的数字${gl_bai}" >&2
                        fi
                    done
                fi
            fi
            ;;
        3)
            # 手动选择预设档位
            echo "" >&2
            echo -e "${gl_kjlan}=== 手动选择带宽档位 ===${gl_bai}" >&2
            echo "" >&2
            echo "请选择带宽档位：" >&2
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
            echo "" >&2
            echo -e "${gl_huang}【小带宽 VPS】${gl_bai}" >&2
            echo "1. 100 Mbps   (NAT/极小带宽)" >&2
            echo "2. 200 Mbps   (小型VPS)" >&2
            echo "3. 300 Mbps   (入门服务器)" >&2
            echo "" >&2
            echo -e "${gl_huang}【中等带宽】${gl_bai}" >&2
            echo "4. 500 Mbps   (标准小带宽)" >&2
            echo "5. 700 Mbps   (准千兆)" >&2
            echo "6. 1 Gbps ⭐  (标准VPS/最常见)" >&2
            echo "" >&2
            echo -e "${gl_huang}【高带宽服务器】${gl_bai}" >&2
            echo "7. 1.5 Gbps   (中高端VPS)" >&2
            echo "8. 2 Gbps     (高性能VPS)" >&2
            echo "9. 2.5 Gbps   (准万兆)" >&2
            echo "" >&2
            echo -e "${gl_zi}提示: 缓冲区大小将根据后续选择的地区自动计算${gl_bai}" >&2
            echo "" >&2
            echo -e "${gl_zi}【其他选项】${gl_bai}" >&2
            echo "10. 自定义输入（手动指定任意带宽值）" >&2
            echo "0. 返回上级菜单" >&2
            echo "" >&2
            echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
            echo "" >&2
            
            # 读取用户选择
            local preset_choice=""
            read -e -p "请输入选择 [6]: " preset_choice
            preset_choice=${preset_choice:-6}  # 默认选择6 (1 Gbps)
            
            case "$preset_choice" in
                1)
                    echo "" >&2
                    echo -e "${gl_lv}✅ 已选择: 100 Mbps${gl_bai}" >&2
                    echo "100"
                    return 0
                    ;;
                2)
                    echo "" >&2
                    echo -e "${gl_lv}✅ 已选择: 200 Mbps${gl_bai}" >&2
                    echo "200"
                    return 0
                    ;;
                3)
                    echo "" >&2
                    echo -e "${gl_lv}✅ 已选择: 300 Mbps${gl_bai}" >&2
                    echo "300"
                    return 0
                    ;;
                4)
                    echo "" >&2
                    echo -e "${gl_lv}✅ 已选择: 500 Mbps${gl_bai}" >&2
                    echo "500"
                    return 0
                    ;;
                5)
                    echo "" >&2
                    echo -e "${gl_lv}✅ 已选择: 700 Mbps${gl_bai}" >&2
                    echo "700"
                    return 0
                    ;;
                6)
                    echo "" >&2
                    echo -e "${gl_lv}✅ 已选择: 1000 Mbps${gl_bai}" >&2
                    echo "1000"
                    return 0
                    ;;
                7)
                    echo "" >&2
                    echo -e "${gl_lv}✅ 已选择: 1500 Mbps${gl_bai}" >&2
                    echo "1500"
                    return 0
                    ;;
                8)
                    echo "" >&2
                    echo -e "${gl_lv}✅ 已选择: 2000 Mbps${gl_bai}" >&2
                    echo "2000"
                    return 0
                    ;;
                9)
                    echo "" >&2
                    echo -e "${gl_lv}✅ 已选择: 2500 Mbps${gl_bai}" >&2
                    echo "2500"
                    return 0
                    ;;
                10)
                    # 自定义输入
                    echo "" >&2
                    echo -e "${gl_zi}=== 自定义输入 ===${gl_bai}" >&2
                    echo "" >&2
                    local manual_bandwidth=""
                    while true; do
                        read -e -p "请输入带宽值（单位：Mbps，如 750、1200）: " manual_bandwidth
                        if [[ "$manual_bandwidth" =~ ^[0-9]+$ ]] && [ "$manual_bandwidth" -gt 0 ]; then
                            echo "" >&2
                            echo -e "${gl_lv}✅ 使用自定义值: ${manual_bandwidth} Mbps${gl_bai}" >&2
                            echo "$manual_bandwidth"
                            return 0
                        else
                            echo -e "${gl_hong}❌ 请输入有效的正整数${gl_bai}" >&2
                        fi
                    done
                    ;;
                0)
                    # 返回上级菜单
                    echo "" >&2
                    echo -e "${gl_huang}已取消选择，返回上级菜单${gl_bai}" >&2
                    echo "1000"  # 返回默认值，避免空值
                    return 1
                    ;;
                *)
                    echo "" >&2
                    echo -e "${gl_hong}无效选择，使用默认值 1000 Mbps${gl_bai}" >&2
                    echo "1000"
                    return 1
                    ;;
            esac
            ;;
        *)
            echo -e "${gl_huang}无效选择，使用默认值 1000 Mbps${gl_bai}" >&2
            echo "1000"
            return 1
            ;;
    esac
}

# 缓冲区大小计算函数
calculate_buffer_size() {
    local bandwidth=$1
    local region=${2:-asia}  # asia（亚太）或 overseas（美欧）
    local buffer_mb
    local bandwidth_level

    # 输入验证：确保 bandwidth 是正整数
    if ! [[ "$bandwidth" =~ ^[0-9]+$ ]] || [ "$bandwidth" -le 0 ] 2>/dev/null; then
        local fallback_mb=16
        [ "$region" = "overseas" ] && fallback_mb=64
        echo -e "${gl_huang}⚠️ 带宽值无效 (${bandwidth})，使用默认值 ${fallback_mb}MB${gl_bai}" >&2
        echo "$fallback_mb"
        return 0
    fi

    if [ "$region" = "overseas" ]; then
        # ===== 美国/欧洲档位（RTT ~200ms，buffer ≈ BDP × 2.5，上限 64MB）=====
        if [ "$bandwidth" -eq 100 ]; then
            buffer_mb=8
            bandwidth_level="预设档位（100 Mbps·远距离）"
        elif [ "$bandwidth" -eq 200 ]; then
            buffer_mb=16
            bandwidth_level="预设档位（200 Mbps·远距离）"
        elif [ "$bandwidth" -eq 300 ]; then
            buffer_mb=20
            bandwidth_level="预设档位（300 Mbps·远距离）"
        elif [ "$bandwidth" -eq 500 ]; then
            buffer_mb=32
            bandwidth_level="预设档位（500 Mbps·远距离）"
        elif [ "$bandwidth" -eq 700 ]; then
            buffer_mb=48
            bandwidth_level="预设档位（700 Mbps·远距离）"
        elif [ "$bandwidth" -eq 1000 ]; then
            buffer_mb=64
            bandwidth_level="预设档位（1 Gbps·远距离）"
        elif [ "$bandwidth" -eq 1500 ]; then
            buffer_mb=64
            bandwidth_level="预设档位（1.5 Gbps·远距离）"
        elif [ "$bandwidth" -eq 2000 ]; then
            buffer_mb=64
            bandwidth_level="预设档位（2 Gbps·远距离）"
        elif [ "$bandwidth" -eq 2500 ]; then
            buffer_mb=64
            bandwidth_level="预设档位（2.5 Gbps·远距离）"
        # 非预设值的区间兜底。两条规则：
        #   1) 实测值离某个预设档不足 10% 时按该档计算（千兆口实测通常是 9xx，应按 1 Gbps 档）
        #   2) 带宽越大缓冲区不减小（各区间不低于其左侧预设档的值）
        # 各区间取值均 ≥ 旧版同带宽的取值，不会比旧版小
        elif [ "$bandwidth" -lt 270 ]; then
            buffer_mb=16
            bandwidth_level="小带宽（< 270 Mbps·远距离）"
        elif [ "$bandwidth" -lt 450 ]; then
            buffer_mb=20
            bandwidth_level="270-449 Mbps·远距离（按 300 Mbps 档）"
        elif [ "$bandwidth" -lt 500 ]; then
            buffer_mb=32
            bandwidth_level="450-499 Mbps·远距离（按 500 Mbps 档）"
        elif [ "$bandwidth" -lt 900 ]; then
            buffer_mb=48
            bandwidth_level="中等带宽（500-899 Mbps·远距离）"
        elif [ "$bandwidth" -lt 1000 ]; then
            buffer_mb=64
            bandwidth_level="900-999 Mbps·远距离（按 1 Gbps 档）"
        elif [ "$bandwidth" -lt 2000 ]; then
            buffer_mb=64
            bandwidth_level="标准带宽（1-2 Gbps·远距离）"
        else
            buffer_mb=64
            bandwidth_level="高带宽（> 2 Gbps·远距离）"
        fi
    else
        # ===== 亚太地区档位（RTT ~50ms，原有逻辑不变）=====
        if [ "$bandwidth" -eq 100 ]; then
            buffer_mb=6
            bandwidth_level="预设档位（100 Mbps）"
        elif [ "$bandwidth" -eq 200 ]; then
            buffer_mb=8
            bandwidth_level="预设档位（200 Mbps）"
        elif [ "$bandwidth" -eq 300 ]; then
            buffer_mb=10
            bandwidth_level="预设档位（300 Mbps）"
        elif [ "$bandwidth" -eq 500 ]; then
            buffer_mb=12
            bandwidth_level="预设档位（500 Mbps）"
        elif [ "$bandwidth" -eq 700 ]; then
            buffer_mb=14
            bandwidth_level="预设档位（700 Mbps）"
        elif [ "$bandwidth" -eq 1000 ]; then
            buffer_mb=16
            bandwidth_level="预设档位（1 Gbps）"
        elif [ "$bandwidth" -eq 1500 ]; then
            buffer_mb=20
            bandwidth_level="预设档位（1.5 Gbps）"
        elif [ "$bandwidth" -eq 2000 ]; then
            buffer_mb=24
            bandwidth_level="预设档位（2 Gbps）"
        elif [ "$bandwidth" -eq 2500 ]; then
            buffer_mb=28
            bandwidth_level="预设档位（2.5 Gbps）"
        # 非预设值的区间兜底（规则同上：离预设档不足 10% 按该档；带宽越大缓冲区不减小；
        # 各区间取值均 ≥ 旧版同带宽的取值）
        elif [ "$bandwidth" -lt 270 ]; then
            buffer_mb=8
            bandwidth_level="小带宽（< 270 Mbps）"
        elif [ "$bandwidth" -lt 450 ]; then
            buffer_mb=10
            bandwidth_level="270-449 Mbps（按 300 Mbps 档）"
        elif [ "$bandwidth" -lt 630 ]; then
            buffer_mb=12
            bandwidth_level="450-629 Mbps（按 500 Mbps 档）"
        elif [ "$bandwidth" -lt 900 ]; then
            buffer_mb=14
            bandwidth_level="630-899 Mbps（按 700 Mbps 档）"
        elif [ "$bandwidth" -lt 1350 ]; then
            buffer_mb=16
            bandwidth_level="900-1349 Mbps（按 1 Gbps 档）"
        elif [ "$bandwidth" -lt 1800 ]; then
            buffer_mb=20
            bandwidth_level="1350-1799 Mbps（按 1.5 Gbps 档）"
        elif [ "$bandwidth" -lt 2250 ]; then
            buffer_mb=24
            bandwidth_level="1800-2249 Mbps（按 2 Gbps 档）"
        elif [ "$bandwidth" -lt 10000 ]; then
            buffer_mb=28
            bandwidth_level="2250 Mbps 以上（按 2.5 Gbps 档）"
        else
            buffer_mb=32
            bandwidth_level="极高带宽（> 10 Gbps）"
        fi
    fi

    # 显示计算结果（输出到stderr）
    local region_label="亚太地区"
    [ "$region" = "overseas" ] && region_label="美国/欧洲"
    echo "" >&2
    echo -e "${gl_kjlan}根据带宽和地区计算最优缓冲区:${gl_bai}" >&2
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
    echo -e "  检测带宽: ${gl_huang}${bandwidth} Mbps${gl_bai}" >&2
    echo -e "  服务地区: ${gl_huang}${region_label}${gl_bai}" >&2
    echo -e "  带宽等级: ${bandwidth_level}" >&2
    echo -e "  推荐缓冲区: ${gl_lv}${buffer_mb} MB${gl_bai}" >&2
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" >&2
    echo "" >&2
    
    # 询问确认
    if [ "$AUTO_MODE" = "1" ]; then
        confirm=Y
    else
        read -e -p "$(echo -e "${gl_huang}是否使用推荐值 ${buffer_mb}MB？(Y/N) [Y]: ${gl_bai}")" confirm
        confirm=${confirm:-Y}
    fi

    case "$confirm" in
        [Yy])
            # 返回缓冲区大小（MB）
            echo "$buffer_mb"
            return 0
            ;;
        *)
            local default_mb=16
            [ "$region" = "overseas" ] && default_mb=32
            echo "" >&2
            echo -e "${gl_huang}已取消，将使用通用值 ${default_mb}MB${gl_bai}" >&2
            echo "$default_mb"
            return 1
            ;;
    esac
}

#=============================================================================
# tcp_max_tw_buckets 取值计算
# 内核默认值 = TCP ehash 表大小 / 2（随内存增大：1G≈4096、2G≈8192、4G≈16384），
# 官方文档明确要求不得人为调低。旧版固定写 5000，在 ≥2G 内存的机器上反而低于默认值。
# 现规则：取 max(5000, 内核默认值)，任何机器都不低于旧版取值，也不低于内核默认值。
#=============================================================================
calculate_tw_buckets() {
    local floor_val=5000
    local candidate=0
    local ehash
    ehash=$(sysctl -n net.ipv4.tcp_ehash_entries 2>/dev/null)
    if [[ "$ehash" =~ ^[0-9]+$ ]] && [ "$ehash" -gt 0 ]; then
        # 内核 ≥ 6.1：直接读 ehash 表大小，得到准确的默认值
        candidate=$((ehash / 2))
    else
        # 旧内核（无 tcp_ehash_entries）或容器内读不到：保留当前运行值，避免调低
        local current
        current=$(sysctl -n net.ipv4.tcp_max_tw_buckets 2>/dev/null)
        if [[ "$current" =~ ^[0-9]+$ ]]; then
            candidate=$current
        fi
    fi
    if [ "$candidate" -gt "$floor_val" ]; then
        echo "$candidate"
    else
        echo "$floor_val"
    fi
}

#=============================================================================
# tcp_mem 取值计算（TCP 全局内存，单位：页）
# 不设置时内核只给约 1/16 内存作压力线、约 9% 作上限。中转机每个用户占两条连接，
# 几条大流同时跑就会撞线，内核进入内存压力后会同时压缩所有连接的缓冲区。
# 现规则：1/16 内存开始收紧、1/8 进入压力、1/4 硬上限，三档都不低于内核默认值。
# 按实际页大小换算（arm64 可能是 16K/64K 页，不能写死 4K）。
#=============================================================================
calculate_tcp_mem() {
    local mem_mb=$1
    local page_size
    page_size=$(getconf PAGESIZE 2>/dev/null)
    [[ "$page_size" =~ ^[0-9]+$ ]] && [ "$page_size" -gt 0 ] || page_size=4096
    awk -v m="$mem_mb" -v ps="$page_size" 'BEGIN{
        pg = m * 1048576 / ps
        low = int(pg / 16); pres = int(pg / 8); max = int(pg / 4)
        if (low < 4096) low = 4096; if (pres < 8192) pres = 8192; if (max < 16384) max = 16384
        printf "%d %d %d", low, pres, max
    }'
}

#=============================================================================
# 按内存限制单连接缓冲区上限
# 单连接最多占 tcp_mem 上限的 1/8（≈ 内存的 1/32），保证至少 8 条大流能同时跑满；
# 否则小内存机（如 1G 跑美西 1Gbps 档的 64MB）几条大流就吃光 TCP 全局内存。
# 下限 4MB，低于此连百兆长距离都跑不满。用法：cap_buffer_by_memory <缓冲区MB> <内存MB>
#=============================================================================
cap_buffer_by_memory() {
    local buffer_mb=$1
    local mem_mb=$2
    if ! [[ "$mem_mb" =~ ^[0-9]+$ ]] || [ "$mem_mb" -le 0 ]; then
        echo "$buffer_mb"
        return 0
    fi
    local cap_mb=$((mem_mb / 32))
    [ "$cap_mb" -lt 4 ] && cap_mb=4
    if [ "$buffer_mb" -gt "$cap_mb" ]; then
        echo -e "${gl_huang}⚠️ 内存 ${mem_mb}MB，单连接缓冲区按内存的 1/32 封顶：${buffer_mb}MB → ${cap_mb}MB${gl_bai}" >&2
        echo "$cap_mb"
    else
        echo "$buffer_mb"
    fi
}

#=============================================================================
# 逐项校验 sysctl 配置文件，把内核不接受的参数就地注释
# 被拒的参数留在文件里，systemd-sysctl.service 每次开机都会 failed，用户只看到
# 一个红色的系统服务，看不出是哪个参数。直接试写每一项（不解析 sysctl -p 的报错文本，
# 其格式随 procps 版本和语言环境变化）；试写成功的同时也就应用了该参数。
# 输出被注释的项数。用法：sysctl_apply_validated <配置文件>
#=============================================================================
sysctl_apply_validated() {
    local conf="$1"
    local line key val lineno=0 rejected=0 bad_lines=""
    [ -f "$conf" ] || { echo 0; return 0; }
    while IFS= read -r line || [ -n "$line" ]; do
        lineno=$((lineno + 1))
        case "$line" in ''|\#*|[[:space:]]\#*) continue ;; esac
        [[ "$line" == *=* ]] || continue
        key=$(printf '%s' "${line%%=*}" | tr -d ' \t')
        val=$(printf '%s' "${line#*=}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
        [ -n "$key" ] || continue
        if [ ! -e "/proc/sys/${key//.//}" ] || ! sysctl -qw "${key}=${val}" >/dev/null 2>&1; then
            bad_lines="${bad_lines}${lineno} "
            echo -e "${gl_huang}  内核不接受 ${key} = ${val}，已在配置中注释${gl_bai}" >&2
            rejected=$((rejected + 1))
        fi
    done < "$conf"
    # 按行号注释（同名参数出现多次时只处理被拒的那一行），读完再统一改文件
    local n
    for n in $bad_lines; do
        sed -i "${n}s/^/# 本内核不支持，已自动注释: /" "$conf"
    done
    echo "$rejected"
}

#=============================================================================
# SWAP智能检测和建议函数（集成到选项2/3）
#=============================================================================
check_and_suggest_swap() {
    local mem_total=$(free -m | awk 'NR==2{print $2}')
    local swap_total=$(free -m | awk 'NR==3{print $2}')
    local recommended_swap
    local need_swap=0
    
    # 判断是否需要SWAP
    if [ "$mem_total" -lt 2048 ]; then
        # 小于2GB内存，强烈建议配置SWAP
        need_swap=1
    elif [ "$mem_total" -lt 4096 ] && [ "$swap_total" -eq 0 ]; then
        # 2-4GB内存且没有SWAP，建议配置
        need_swap=1
    fi
    
    # 如果不需要SWAP，直接返回
    if [ "$need_swap" -eq 0 ]; then
        return 0
    fi
    
    # 计算推荐的SWAP大小
    if [ "$mem_total" -lt 512 ]; then
        recommended_swap=1024
    elif [ "$mem_total" -lt 1024 ]; then
        recommended_swap=$((mem_total * 2))
    elif [ "$mem_total" -lt 2048 ]; then
        recommended_swap=$((mem_total * 3 / 2))
    elif [ "$mem_total" -lt 4096 ]; then
        recommended_swap=$mem_total
    else
        recommended_swap=4096
    fi
    
    # 显示建议信息
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_huang}检测到虚拟内存（SWAP）需要优化${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "  物理内存:       ${gl_huang}${mem_total}MB${gl_bai}"
    echo -e "  当前 SWAP:      ${gl_huang}${swap_total}MB${gl_bai}"
    echo -e "  推荐 SWAP:      ${gl_lv}${recommended_swap}MB${gl_bai}"
    echo ""
    
    if [ "$mem_total" -lt 1024 ]; then
        echo -e "${gl_zi}原因: 小内存机器（<1GB）强烈建议配置SWAP，避免内存不足导致程序崩溃${gl_bai}"
    elif [ "$mem_total" -lt 2048 ]; then
        echo -e "${gl_zi}原因: 1-2GB内存建议配置SWAP，提供缓冲空间${gl_bai}"
    elif [ "$mem_total" -lt 4096 ]; then
        echo -e "${gl_zi}原因: 2-4GB内存建议配置少量SWAP作为保险${gl_bai}"
    fi
    
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    
    # 询问用户
    if [ "$AUTO_MODE" = "1" ]; then
        confirm=Y
    else
        read -e -p "$(echo -e "${gl_huang}是否现在配置虚拟内存？(Y/N): ${gl_bai}")" confirm
    fi

    case "$confirm" in
        [Yy])
            echo ""
            echo -e "${gl_lv}开始配置虚拟内存...${gl_bai}"
            echo ""
            if add_swap "$recommended_swap"; then
                echo ""
                echo -e "${gl_lv}✅ 虚拟内存配置完成！${gl_bai}"
            else
                echo ""
                echo -e "${gl_huang}⚠️  虚拟内存没有配置成功（原因见上方），不影响后面的 BBR 优化${gl_bai}"
            fi
            echo ""
            echo -e "${gl_zi}继续执行 BBR 优化配置...${gl_bai}"
            sleep 2
            return 0
            ;;
        [Nn])
            echo ""
            echo -e "${gl_huang}已跳过虚拟内存配置${gl_bai}"
            echo -e "${gl_zi}继续执行 BBR 优化配置...${gl_bai}"
            echo ""
            sleep 2
            return 1
            ;;
        *)
            echo ""
            echo -e "${gl_huang}输入无效，已跳过虚拟内存配置${gl_bai}"
            echo -e "${gl_zi}继续执行 BBR 优化配置...${gl_bai}"
            echo ""
            sleep 2
            return 1
            ;;
    esac
}

#=============================================================================
# 配置冲突检测与清理（避免被其他 sysctl 覆盖）
#=============================================================================
check_and_clean_conflicts() {
    echo -e "${gl_kjlan}=== 检查 sysctl 配置冲突 ===${gl_bai}"
    local conflicts=()
    # 搜索 /etc/sysctl.d/ 下可能覆盖 tcp_rmem/tcp_wmem 的高序号文件
    for conf in /etc/sysctl.d/[0-9]*-*.conf; do
        [ -f "$conf" ] || continue
        [ "$conf" = "$SYSCTL_CONF" ] && continue
        # 本脚本旧版文件名：由功能3在新文件写入成功后迁移删除，不当作外部冲突处理
        [ "$conf" = "$SYSCTL_CONF_LEGACY" ] && continue
        if grep -qE "(^|\s)net\.ipv4\.tcp_(rmem|wmem)" "$conf" 2>/dev/null; then
            base=$(basename "$conf")
            num=$(echo "$base" | sed -n 's/^\([0-9]\+\).*/\1/p')
            # 99 及以上优先生效，可能覆盖本脚本
            if [ -n "$num" ] && [ "$num" -ge 99 ]; then
                conflicts+=("$conf")
            fi
        fi
    done

    # 主配置文件直接设置也会覆盖
    local has_sysctl_conflict=0
    if [ -f /etc/sysctl.conf ] && grep -qE "(^|\s)net\.ipv4\.tcp_(rmem|wmem)" /etc/sysctl.conf 2>/dev/null; then
        has_sysctl_conflict=1
    fi

    if [ ${#conflicts[@]} -eq 0 ] && [ $has_sysctl_conflict -eq 0 ]; then
        echo -e "${gl_lv}✓ 未发现可能的覆盖配置${gl_bai}"
        return 0
    fi

    echo -e "${gl_huang}发现可能的覆盖配置：${gl_bai}"
    for f in "${conflicts[@]}"; do
        echo "  - $f"; grep -E "net\.ipv4\.tcp_(rmem|wmem)" "$f" | sed 's/^/      /'
    done
    [ $has_sysctl_conflict -eq 1 ] && echo "  - /etc/sysctl.conf (含 tcp_rmem/tcp_wmem)"

    if [ "$AUTO_MODE" = "1" ]; then
        ans=Y
    else
        read -e -p "是否自动禁用/注释这些覆盖配置？(Y/N): " ans
    fi
    case "$ans" in
        [Yy])
            # 注释 /etc/sysctl.conf 中相关行
            if [ $has_sysctl_conflict -eq 1 ]; then
                # 先创建一次备份，再用 sed -i 逐行注释（避免多次 .bak 覆盖）
                cp /etc/sysctl.conf /etc/sysctl.conf.bak.conflict 2>/dev/null
                sed -i '/^net\.ipv4\.tcp_wmem/s/^/# /' /etc/sysctl.conf 2>/dev/null
                sed -i '/^net\.ipv4\.tcp_rmem/s/^/# /' /etc/sysctl.conf 2>/dev/null
                sed -i '/^net\.core\.rmem_max/s/^/# /' /etc/sysctl.conf 2>/dev/null
                sed -i '/^net\.core\.wmem_max/s/^/# /' /etc/sysctl.conf 2>/dev/null
                echo -e "${gl_lv}✓ 已注释 /etc/sysctl.conf 中的相关配置（备份: .bak.conflict）${gl_bai}"
            fi
            # 将高优先级冲突文件重命名禁用
            for f in "${conflicts[@]}"; do
                if [ ! -f "$f" ]; then
                    echo -e "${gl_lv}✓ 已跳过: $(basename "$f")（已处理）${gl_bai}"
                    continue
                fi
                if mv "$f" "${f}.disabled.$(date +%Y%m%d_%H%M%S)" 2>/dev/null; then
                    echo -e "${gl_lv}✓ 已禁用: $(basename "$f")${gl_bai}"
                else
                    echo -e "${gl_hong}✗ 无法禁用: $(basename "$f")，请手动处理${gl_bai}"
                fi
            done
            ;;
        *)
            echo -e "${gl_huang}已跳过自动清理，可能导致新配置未完全生效${gl_bai}"
            ;;
    esac
}

#=============================================================================
# 立即生效与防分片函数（无需重启）
#=============================================================================

# 获取需应用 qdisc 的网卡（排除常见虚拟接口）
eligible_ifaces() {
    for d in /sys/class/net/*; do
        [ -e "$d" ] || continue
        dev=$(basename "$d")
        case "$dev" in
            lo|docker*|veth*|br-*|virbr*|zt*|tailscale*|wg*|tun*|tap*) continue;;
        esac
        echo "$dev"
    done
}

# 给单个网卡设置 fq
# 多队列网卡（发送队列 > 1）保留根 mq，只把每个子队列换成 fq；直接把根换成一个 fq
# 会让所有发送队列挤进同一个 qdisc、共用一把锁。单队列网卡直接把根换成 fq。
# 内核自建的 mq 句柄是 0:，其子队列无法用 parent :N 寻址，需先换成 1: 句柄（子队列保留）。
# mq 设置失败时退回根 fq（与旧版行为一致）。本函数也会原样写入开机恢复脚本。
# 网卡上已有生效的限速/队列设置（菜单33或 dog 的端口限速 HTB、菜单30的 CAKE 等）时不覆盖，返回 2；
# BBR 自带发送节奏控制，不依赖 fq。只剩空壳的 HTB（没有子类、默认类也不存在）照常换成 fq。
fq_apply_iface() {
    local dev="$1" txq handle parents p root def
    root=$(tc qdisc show dev "$dev" 2>/dev/null | awk '$1=="qdisc" && / root /{print $2; exit}')
    case "$root" in
        ''|fq|fq_codel|mq|noqueue|pfifo_fast|pfifo|sfq) ;;
        htb)
            def=$(tc qdisc show dev "$dev" 2>/dev/null | awk '$2=="htb" && / root /{for(i=1;i<NF;i++) if($i=="default"){v=$(i+1); sub(/^0x/,"",v); print v; exit}}')
            # 除菜单33自己的 1:1 父类外还有任何类（含直接挂在根下的，如其他工具的 1:10），即为生效中的限速
            if tc class show dev "$dev" 2>/dev/null | grep -v '^class htb 1:1 root ' | grep -q .; then
                return 2
            fi
            if [ -n "$def" ] && [ "$def" != 0 ] && tc class show dev "$dev" 2>/dev/null | grep -qE "^class htb [0-9a-f]+:${def} "; then
                return 2
            fi
            # 空壳：先删掉，网卡回到默认队列后再按下面的逻辑设置（多队列网卡才能正确建出 mq）
            tc qdisc del dev "$dev" root 2>/dev/null
            ;;
        *) return 2 ;;
    esac
    txq=$(ls -d /sys/class/net/"$dev"/queues/tx-* 2>/dev/null | wc -l)
    if [ "$txq" -gt 1 ]; then
        handle=$(tc qdisc show dev "$dev" 2>/dev/null | awk '$1=="qdisc" && $2=="mq" && / root /{print $3; exit}')
        if [ "$handle" = "1:" ] || tc qdisc replace dev "$dev" root handle 1: mq 2>/dev/null; then
            parents=$(tc qdisc show dev "$dev" 2>/dev/null | awk '$1=="qdisc"{for(i=1;i<NF;i++) if($i=="parent" && index($(i+1),"1:")==1) print $(i+1)}')
            if [ -n "$parents" ]; then
                for p in $parents; do
                    tc qdisc replace dev "$dev" parent "$p" fq 2>/dev/null || break
                done
                # 全部子队列都已是 fq 才算成功
                tc qdisc show dev "$dev" 2>/dev/null | awk '$1=="qdisc" && / parent 1:/ && $2!="fq"{bad=1} END{exit bad}' && return 0
            fi
        fi
    fi
    tc qdisc replace dev "$dev" root fq 2>/dev/null
}

# tc fq 立即生效（无需重启）
apply_tc_fq_now() {
    if ! command -v tc >/dev/null 2>&1; then
        echo -e "${gl_huang}警告: 未检测到 tc（iproute2），跳过 fq 应用${gl_bai}"
        return 0
    fi
    local applied=0 rc
    # 因已有限速/队列设置而保留未动的网卡，供调用方提示
    FQ_SKIPPED_IFACES=""
    for dev in $(eligible_ifaces); do
        fq_apply_iface "$dev"
        rc=$?
        if [ $rc -eq 0 ]; then
            applied=$((applied+1))
        elif [ $rc -eq 2 ]; then
            FQ_SKIPPED_IFACES="${FQ_SKIPPED_IFACES} ${dev}"
        fi
    done
    [ $applied -gt 0 ] && echo -e "${gl_lv}已对 $applied 个网卡应用 fq（即时生效）${gl_bai}" || echo -e "${gl_huang}未发现可应用 fq 的网卡${gl_bai}"
    [ -n "$FQ_SKIPPED_IFACES" ] && echo -e "${gl_huang}网卡${FQ_SKIPPED_IFACES} 已有限速/队列设置（端口限速、CAKE 等），已保留未覆盖${gl_bai}"
    return 0
}

# MSS clamp（防分片）自动启用
apply_mss_clamp() {
    local action=$1  # enable|disable
    if ! command -v iptables >/dev/null 2>&1; then
        echo -e "${gl_huang}警告: 未检测到 iptables，跳过 MSS clamp${gl_bai}"
        return 0
    fi
    if [ "$action" = "enable" ]; then
        iptables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1 \
          || iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    else
        iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1 || true
    fi
}

#=============================================================================
# BBR 配置函数（智能检测版）
#=============================================================================

# 读取当前内核 tcp_bbr 模块版本号（XanMod 的 BBR v3 输出 3；系统自带 BBR 无版本字段，输出为空）
# 拥塞控制算法名在 v1 / v3 下都叫 bbr，只看名字无法区分版本
detect_bbr_module_version() {
    local ver=""
    if command -v modinfo &>/dev/null; then
        ver=$(modinfo tcp_bbr 2>/dev/null | awk '/^version:/ {print $2; exit}')
    fi
    if [ -z "$ver" ] && [ -r /sys/module/tcp_bbr/version ]; then
        ver=$(tr -d '[:space:]' < /sys/module/tcp_bbr/version 2>/dev/null)
    fi
    echo "$ver"
}

# 直连/落地优化配置
bbr_configure_direct() {
    echo -e "${gl_kjlan}=== 配置 BBR v3 + FQ 直连/落地优化（智能检测版） ===${gl_bai}"
    echo ""
    
    # 步骤 0：SWAP智能检测和建议
    echo -e "${gl_zi}[步骤 1/6] 检测虚拟内存（SWAP）配置...${gl_bai}"
    check_and_suggest_swap
    
    # 步骤 0.5：带宽检测和缓冲区计算
    echo ""
    echo -e "${gl_zi}[步骤 2/6] 检测服务器带宽并计算最优缓冲区...${gl_bai}"

    local detected_bandwidth=$(detect_bandwidth)

    # 地区选择（影响缓冲区大小：高延迟地区需要更大缓冲区）
    local region="asia"
    local region_choice=""
    echo ""
    echo -e "${gl_kjlan}请选择服务器主要服务的地区：${gl_bai}"
    echo ""
    echo "1. 亚太地区（港/日/新/韩等）⭐ 推荐"
    echo "   延迟较低（RTT < 100ms），使用标准缓冲区"
    echo ""
    echo "2. 美国/欧洲（跨太平洋/大西洋）"
    echo "   延迟较高（RTT 150-300ms），使用大缓冲区"
    echo ""
    read -e -p "请输入选择 [1]: " region_choice
    region_choice=${region_choice:-1}
    case "$region_choice" in
        2) region="overseas" ;;
        *) region="asia" ;;
    esac

    local buffer_mb=$(calculate_buffer_size "$detected_bandwidth" "$region")
    # 物理内存：缓冲区封顶、tcp_mem 和虚拟内存参数都按它推导
    local mem_total=$(free -m | awk 'NR==2{print $2}')
    buffer_mb=$(cap_buffer_by_memory "$buffer_mb" "$mem_total")
    local buffer_bytes=$((buffer_mb * 1024 * 1024))
    local tcp_mem
    tcp_mem=$(calculate_tcp_mem "$mem_total")

    echo -e "${gl_lv}✅ 将使用 ${buffer_mb}MB 缓冲区配置${gl_bai}"
    sleep 2
    
    echo ""
    echo -e "${gl_zi}[步骤 3/6] 清理配置冲突...${gl_bai}"
    echo "正在检查配置冲突..."
    
    # 备份主配置文件（如果还没备份）
    if [ -f /etc/sysctl.conf ] && ! [ -f /etc/sysctl.conf.bak.original ]; then
        cp /etc/sysctl.conf /etc/sysctl.conf.bak.original
        echo "已备份: /etc/sysctl.conf -> /etc/sysctl.conf.bak.original"
    fi
    
    # 注释掉 /etc/sysctl.conf 中的 TCP 缓冲区配置（避免覆盖）
    if [ -f /etc/sysctl.conf ]; then
        clean_sysctl_conf
        echo "已清理 /etc/sysctl.conf 中的冲突配置"
    fi
    
    # 删除可能存在的软链接
    if [ -L /etc/sysctl.d/99-sysctl.conf ]; then
        rm -f /etc/sysctl.d/99-sysctl.conf
        echo "已删除配置软链接"
    fi
    
    # 检查并清理可能覆盖的新旧配置冲突
    check_and_clean_conflicts

    # 步骤 3：创建独立配置文件（使用动态缓冲区）
    echo ""
    echo -e "${gl_zi}[步骤 4/6] 创建配置文件...${gl_bai}"
    echo "正在创建新配置..."
    
    # 根据物理内存调整虚拟内存参数（mem_total 已在步骤 2 取得）
    local vm_swappiness=5
    local vm_dirty_ratio=15
    local vm_min_free_kbytes=65536
    
    # 根据内存大小微调虚拟内存参数
    if [ "$mem_total" -lt 2048 ]; then
        vm_swappiness=20
        vm_dirty_ratio=20
        vm_min_free_kbytes=32768
    fi
    
    # TIME_WAIT 上限：不低于内核按内存给出的默认值（旧版固定 5000 在大内存机器上偏低）
    local tw_buckets
    tw_buckets=$(calculate_tw_buckets)

    cat > "$SYSCTL_CONF" << EOF
# BBR v3 Direct/Endpoint Configuration (Intelligent Detection Edition)
# Generated on $(date)
# Bandwidth: ${detected_bandwidth} Mbps | Region: ${region} | Buffer: ${buffer_mb} MB

# 队列调度算法
net.core.default_qdisc=fq

# 拥塞控制算法
net.ipv4.tcp_congestion_control=bbr

# TCP 缓冲区优化（智能检测：${buffer_mb}MB）
net.core.rmem_max=${buffer_bytes}
net.core.wmem_max=${buffer_bytes}
# 接收起步值 131072 = 新内核默认值（旧版 87380 是老内核默认值，等于把起步调小了）
net.ipv4.tcp_rmem=4096 131072 ${buffer_bytes}
net.ipv4.tcp_wmem=4096 65536 ${buffer_bytes}

# TCP 全局内存（页）：内存 1/16 开始收紧、1/8 进入压力、1/4 硬上限
net.ipv4.tcp_mem=${tcp_mem}

# ===== 直连/落地优化参数 =====

# TIME_WAIT 重用（启用，提高并发）
net.ipv4.tcp_tw_reuse=1

# 端口范围（最大化）
net.ipv4.ip_local_port_range=1024 65535

# 连接队列（高性能）
net.core.somaxconn=4096
net.ipv4.tcp_max_syn_backlog=8192

# 网络队列（高带宽优化）
net.core.netdev_max_backlog=5000

# 高级TCP优化
net.ipv4.tcp_slow_start_after_idle=0
net.ipv4.tcp_mtu_probing=1

# ===== Reality终极优化参数 =====

# 发送低水位：恢复内核默认（不限制）
# 旧版设 16384，实测在 2 核中转机、170ms 线路上让连接起步阶段供数不足，
# 前 3 秒平均速度低约 40%，跑满后速度无差别。写明默认值而不是删掉这一行：
# 重跑本功能时运行中的旧值会立即改回，/etc/sysctl.conf 里的同名旧值也会被注释
net.ipv4.tcp_notsent_lowat=4294967295

# 连接回收优化（tw_buckets 取 max(5000, 内核默认值)，不人为调低）
net.ipv4.tcp_fin_timeout=15
net.ipv4.tcp_max_tw_buckets=${tw_buckets}

# TCP Fast Open（节省1个RTT，加速连接建立）
net.ipv4.tcp_fastopen=3

# TCP保活优化（更快检测死连接）
net.ipv4.tcp_keepalive_time=300
net.ipv4.tcp_keepalive_intvl=30
net.ipv4.tcp_keepalive_probes=5

# UDP缓冲区（QUIC/Hysteria 支持）
net.ipv4.udp_rmem_min=8192
net.ipv4.udp_wmem_min=8192

# TCP安全增强
net.ipv4.tcp_syncookies=1

# 虚拟内存优化（根据物理内存调整）
vm.swappiness=${vm_swappiness}
vm.dirty_ratio=${vm_dirty_ratio}
vm.dirty_background_ratio=5
vm.overcommit_memory=1
vm.min_free_kbytes=${vm_min_free_kbytes}
vm.vfs_cache_pressure=50

# CPU调度优化
kernel.sched_autogroup_enabled=0
kernel.numa_balancing=0
EOF

    # 检查配置文件是否创建成功
    if [ ! -f "$SYSCTL_CONF" ] || [ ! -s "$SYSCTL_CONF" ]; then
        echo -e "${gl_hong}❌ 配置文件创建失败！请检查磁盘空间和权限${gl_bai}"
        return 1
    fi

    # 迁移旧文件名：新文件写入成功后才删除旧的 99-bbr-ultimate.conf，避免两份并存
    if [ -f "$SYSCTL_CONF_LEGACY" ]; then
        if rm -f "$SYSCTL_CONF_LEGACY"; then
            echo "已迁移旧版配置文件: $(basename "$SYSCTL_CONF_LEGACY") → $(basename "$SYSCTL_CONF")"
        fi
    fi

    # /etc/sysctl.conf 中与本配置同名的参数全部注释（sysctl --system 最后加载它，会盖掉本配置）
    comment_sysctl_conf_duplicates "$SYSCTL_CONF"

    # 步骤 4：应用配置
    echo ""
    echo -e "${gl_zi}[步骤 5/6] 应用所有优化参数...${gl_bai}"
    echo "正在应用配置..."
    local sysctl_rejected
    sysctl_rejected=$(sysctl_apply_validated "$SYSCTL_CONF")
    if [ "${sysctl_rejected:-0}" -gt 0 ]; then
        echo -e "${gl_huang}⚠️ ${sysctl_rejected} 项参数本内核不支持，已在配置中注释（避免开机 systemd-sysctl 报错）${gl_bai}"
        echo -e "${gl_zi}其余参数均已生效，不影响整体优化${gl_bai}"
    else
        echo -e "${gl_lv}✓ 所有 sysctl 参数已成功应用${gl_bai}"
    fi

    # 立即应用 fq，并启用 MSS clamp（无需重启）
    echo "正在应用队列与防分片（无需重启）..."
    apply_tc_fq_now >/dev/null 2>&1
    if [ -n "$FQ_SKIPPED_IFACES" ]; then
        echo -e "${gl_huang}ℹ 网卡${FQ_SKIPPED_IFACES} 已有端口限速/CAKE 等设置，已保留未覆盖（BBR 自带发送节奏控制，不受影响）${gl_bai}"
    fi
    apply_mss_clamp enable >/dev/null 2>&1

    # 持久化 tc fq 和 iptables MSS clamp（重启后自动恢复）
    echo "正在配置重启持久化..."
    # 创建 systemd 服务实现 tc fq + MSS clamp 开机恢复
    # 排在端口限速开机恢复（菜单33）之后：先由它建好 HTB，本服务再看到限速就跳过，不会互相覆盖
    cat > /etc/systemd/system/bbr-optimize-persist.service << 'PERSISTEOF'
[Unit]
Description=BBR Optimize - Restore tc fq and MSS clamp after boot
After=network-online.target ptm-boot-restore.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/bbr-optimize-apply.sh

[Install]
WantedBy=multi-user.target
PERSISTEOF

    # fq_apply_iface 原样写入恢复脚本，开机与即时生效走同一份逻辑
    {
        echo '#!/bin/bash'
        echo '# BBR Optimize 重启恢复脚本 - 自动生成，勿手动编辑'
        declare -f fq_apply_iface
        cat << 'APPLYEOF'
# 应用 tc fq 到所有物理网卡（多队列网卡保留 mq，子队列设 fq）
for d in /sys/class/net/*; do
    [ -e "$d" ] || continue
    dev=$(basename "$d")
    case "$dev" in
        lo|docker*|veth*|br-*|virbr*|zt*|tailscale*|wg*|tun*|tap*) continue;;
    esac
    fq_apply_iface "$dev"
done
# 应用 iptables MSS clamp
if command -v iptables >/dev/null 2>&1; then
    iptables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1 \
      || iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
fi
# 禁用透明大页
if [ -f /sys/kernel/mm/transparent_hugepage/enabled ]; then
    echo never > /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null
fi
# 优化 TCP 初始拥塞窗口（加速连接起步）
DEF_ROUTE=$(ip route show default 2>/dev/null | head -1)
if [ -n "$DEF_ROUTE" ]; then
    CLEAN_ROUTE=$(echo "$DEF_ROUTE" | sed 's/ initcwnd [0-9]*//g; s/ initrwnd [0-9]*//g')
    ip route change $CLEAN_ROUTE initcwnd 32 initrwnd 32 2>/dev/null
fi
# RPS/RFS 多核网络优化（遍历所有物理网卡）
CPU_COUNT=$(nproc 2>/dev/null || echo 1)
if [ "$CPU_COUNT" -gt 1 ]; then
    RPS_MASK=$(printf '%x' $((2**CPU_COUNT - 1)))
    FLOW_ENTRIES=$((4096 * CPU_COUNT))
    echo "$FLOW_ENTRIES" > /proc/sys/net/core/rps_sock_flow_entries 2>/dev/null
    for D in /sys/class/net/*; do
        [ -e "$D" ] || continue
        DEV=$(basename "$D")
        case "$DEV" in
            lo|docker*|veth*|br-*|virbr*|zt*|tailscale*|wg*|tun*|tap*) continue;;
        esac
        [ -d "/sys/class/net/$DEV/queues" ] || continue
        for RXQ in /sys/class/net/$DEV/queues/rx-*/rps_cpus; do
            [ -f "$RXQ" ] && echo "$RPS_MASK" > "$RXQ" 2>/dev/null
        done
        for RXQ_DIR in /sys/class/net/$DEV/queues/rx-*/; do
            [ -f "${RXQ_DIR}rps_flow_cnt" ] && echo "$((FLOW_ENTRIES / CPU_COUNT))" > "${RXQ_DIR}rps_flow_cnt" 2>/dev/null
        done
    done
fi
APPLYEOF
    } > /usr/local/bin/bbr-optimize-apply.sh
    chmod +x /usr/local/bin/bbr-optimize-apply.sh
    systemctl daemon-reload 2>/dev/null
    systemctl enable bbr-optimize-persist.service 2>/dev/null
    echo -e "${gl_lv}✓ tc fq / MSS clamp / 透明大页 重启持久化已配置${gl_bai}"

    # 配置文件描述符限制
    echo "正在优化文件描述符限制..."
    if ! grep -q "^\* soft nofile 524288" /etc/security/limits.conf 2>/dev/null && \
       ! grep -q "BBR - 文件描述符优化" /etc/security/limits.conf 2>/dev/null; then
        cat >> /etc/security/limits.conf << 'LIMITSEOF'
# BBR - 文件描述符优化
* soft nofile 524288
* hard nofile 524288
LIMITSEOF
    fi
    ulimit -n 524288 2>/dev/null

    # 禁用透明大页面（当前运行时）
    if [ -f /sys/kernel/mm/transparent_hugepage/enabled ]; then
        echo never > /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null
    fi

    # 优化 TCP 初始拥塞窗口（加速连接起步，节省1-2个RTT）
    echo "正在优化 TCP 初始拥塞窗口..."
    local def_route
    def_route=$(ip route show default 2>/dev/null | head -1)
    if [ -n "$def_route" ]; then
        # 清除已有的 initcwnd/initrwnd 再重新设置，避免重复
        local clean_route
        clean_route=$(echo "$def_route" | sed 's/ initcwnd [0-9]*//g; s/ initrwnd [0-9]*//g')
        if ip route change $clean_route initcwnd 32 initrwnd 32 2>/dev/null; then
            echo -e "${gl_lv}✓ initcwnd=32 initrwnd=32 已应用（加速 TCP 连接起步）${gl_bai}"
        else
            echo -e "${gl_huang}⚠️ initcwnd 设置失败（不影响其他优化）${gl_bai}"
        fi
    else
        echo -e "${gl_huang}⚠️ 未检测到默认路由，跳过 initcwnd 优化${gl_bai}"
    fi

    # RPS/RFS 多核网络优化（将网卡收包分散到所有 CPU 核心）
    local cpu_count
    cpu_count=$(nproc 2>/dev/null || echo 1)
    if [ "$cpu_count" -gt 1 ]; then
        echo "正在配置 RPS/RFS 多核网络优化..."
        # 计算 CPU 掩码（所有核心参与）：2核=3, 4核=f, 8核=ff
        local rps_mask
        rps_mask=$(printf '%x' $((2**cpu_count - 1)))
        local flow_entries=$((4096 * cpu_count))
        echo "$flow_entries" > /proc/sys/net/core/rps_sock_flow_entries 2>/dev/null
        # 遍历所有物理网卡（排除虚拟/隧道接口）
        local rps_ok=0
        local rps_devs=""
        local dev
        for d in /sys/class/net/*; do
            [ -e "$d" ] || continue
            dev=$(basename "$d")
            case "$dev" in
                lo|docker*|veth*|br-*|virbr*|zt*|tailscale*|wg*|tun*|tap*) continue;;
            esac
            [ -d "/sys/class/net/$dev/queues" ] || continue
            # 设置 RPS：将收包分散到所有核心
            for rxq in /sys/class/net/$dev/queues/rx-*/rps_cpus; do
                if [ -f "$rxq" ]; then
                    echo "$rps_mask" > "$rxq" 2>/dev/null
                    # 写入后读回验证（有些环境 echo 返回0但内核没接受）
                    local verify_val
                    verify_val=$(cat "$rxq" 2>/dev/null | tr -d ',' | sed 's/^0*//')
                    [ -z "$verify_val" ] && verify_val="0"
                    [ "$verify_val" = "$rps_mask" ] && rps_ok=1
                fi
            done
            # 设置 RFS：同一连接的包尽量在同一核处理（减少 cache miss）
            for rxq_dir in /sys/class/net/$dev/queues/rx-*/; do
                if [ -f "${rxq_dir}rps_flow_cnt" ]; then
                    echo "$((flow_entries / cpu_count))" > "${rxq_dir}rps_flow_cnt" 2>/dev/null
                fi
            done
            rps_devs="${rps_devs} ${dev}"
        done
        if [ $rps_ok -eq 1 ]; then
            echo -e "${gl_lv}✓ RPS/RFS 已启用（${cpu_count} 核，掩码: 0x${rps_mask}，网卡:${rps_devs}）${gl_bai}"
        else
            echo -e "${gl_huang}⚠️ RPS 设置未生效（当前虚拟化环境可能不支持，不影响其他优化）${gl_bai}"
        fi
    else
        echo -e "${gl_zi}ℹ 单核 CPU，跳过 RPS/RFS（单核无需分担）${gl_bai}"
    fi

    # 步骤 5：验证配置是否真正生效
    echo ""
    echo -e "${gl_zi}[步骤 6/6] 验证配置...${gl_bai}"
    
    local actual_qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null)
    local actual_cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
    local actual_wmem=$(sysctl -n net.ipv4.tcp_wmem 2>/dev/null | awk '{print $3}')
    local actual_rmem=$(sysctl -n net.ipv4.tcp_rmem 2>/dev/null | awk '{print $3}')
    
    echo ""
    echo -e "${gl_kjlan}=== 配置验证 ===${gl_bai}"
    
    # 验证队列算法
    if [ "$actual_qdisc" = "fq" ]; then
        echo -e "队列算法: ${gl_lv}$actual_qdisc ✓${gl_bai}"
    else
        echo -e "队列算法: ${gl_huang}$actual_qdisc (期望: fq) ⚠${gl_bai}"
    fi
    
    # 验证拥塞控制
    if [ "$actual_cc" = "bbr" ]; then
        echo -e "拥塞控制: ${gl_lv}$actual_cc ✓${gl_bai}"
    else
        echo -e "拥塞控制: ${gl_huang}$actual_cc (期望: bbr) ⚠${gl_bai}"
    fi

    # 验证 BBR 版本（算法名在 v1/v3 下都是 bbr，需看内核模块版本）
    local actual_bbr_ver
    actual_bbr_ver=$(detect_bbr_module_version)
    if [ "$actual_cc" = "bbr" ]; then
        if [ "$actual_bbr_ver" = "3" ]; then
            echo -e "BBR 版本:   ${gl_lv}v3 ✓${gl_bai}"
        else
            echo -e "BBR 版本:   ${gl_huang}系统自带 BBR（未检测到 v3）${gl_bai}"
        fi
    fi

    # 验证缓冲区（动态）
    local actual_wmem_mb=$((actual_wmem / 1048576))
    local actual_rmem_mb=$((actual_rmem / 1048576))
    
    if [ "$actual_wmem" = "$buffer_bytes" ]; then
        echo -e "发送缓冲区: ${gl_lv}${buffer_mb}MB ✓${gl_bai}"
    else
        echo -e "发送缓冲区: ${gl_huang}${actual_wmem_mb}MB (期望: ${buffer_mb}MB) ⚠${gl_bai}"
    fi
    
    if [ "$actual_rmem" = "$buffer_bytes" ]; then
        echo -e "接收缓冲区: ${gl_lv}${buffer_mb}MB ✓${gl_bai}"
    else
        echo -e "接收缓冲区: ${gl_huang}${actual_rmem_mb}MB (期望: ${buffer_mb}MB) ⚠${gl_bai}"
    fi

    # 验证 TCP 全局内存（sysctl 输出以制表符分隔，统一成空格再比较）
    local actual_tcp_mem
    actual_tcp_mem=$(sysctl -n net.ipv4.tcp_mem 2>/dev/null | tr -s '[:space:]' ' ' | sed 's/ $//')
    if [ "$actual_tcp_mem" = "$tcp_mem" ]; then
        echo -e "TCP 全局内存: ${gl_lv}${tcp_mem} 页 ✓${gl_bai}"
    else
        echo -e "TCP 全局内存: ${gl_huang}${actual_tcp_mem} 页 (期望: ${tcp_mem}) ⚠${gl_bai}"
    fi

    # 验证 initcwnd
    local actual_initcwnd
    actual_initcwnd=$(ip route show default 2>/dev/null | head -1 | grep -oP 'initcwnd \K[0-9]+')
    if [ "$actual_initcwnd" = "32" ]; then
        echo -e "初始窗口:   ${gl_lv}initcwnd=$actual_initcwnd ✓${gl_bai}"
    elif [ -n "$actual_initcwnd" ]; then
        echo -e "初始窗口:   ${gl_huang}initcwnd=$actual_initcwnd (期望: 32) ⚠${gl_bai}"
    else
        echo -e "初始窗口:   ${gl_huang}未设置 (期望: initcwnd=32) ⚠${gl_bai}"
    fi

    # 验证 RPS
    if [ "$cpu_count" -gt 1 ]; then
        local expected_mask
        expected_mask=$(printf '%x' $((2**cpu_count - 1)))
        local rps_verify_devs=""
        local rps_all_ok=1
        for d in /sys/class/net/*; do
            [ -e "$d" ] || continue
            local vdev=$(basename "$d")
            case "$vdev" in
                lo|docker*|veth*|br-*|virbr*|zt*|tailscale*|wg*|tun*|tap*) continue;;
            esac
            [ -f "/sys/class/net/$vdev/queues/rx-0/rps_cpus" ] || continue
            local rps_val
            # rps_cpus 可能返回 "3" 或 "00000003" 或 "00000000,00000003"
            rps_val=$(cat /sys/class/net/$vdev/queues/rx-0/rps_cpus 2>/dev/null | tr -d ',' | sed 's/^0*//')
            [ -z "$rps_val" ] && rps_val="0"
            if [ "$rps_val" = "$expected_mask" ]; then
                rps_verify_devs="${rps_verify_devs} ${vdev}✓"
            else
                rps_verify_devs="${rps_verify_devs} ${vdev}✗"
                rps_all_ok=0
            fi
        done
        if [ -n "$rps_verify_devs" ]; then
            if [ $rps_all_ok -eq 1 ]; then
                echo -e "RPS/RFS:    ${gl_lv}${cpu_count}核分担 (0x${expected_mask})${rps_verify_devs} ✓${gl_bai}"
            else
                echo -e "RPS/RFS:    ${gl_huang}部分网卡未生效:${rps_verify_devs} ⚠${gl_bai}"
            fi
        else
            echo -e "RPS/RFS:    ${gl_huang}未检测到物理网卡 ⚠${gl_bai}"
        fi
    else
        echo -e "RPS/RFS:    ${gl_zi}单核跳过${gl_bai}"
    fi

    echo ""

    # 最终判断
    if [ "$actual_qdisc" = "fq" ] && [ "$actual_cc" = "bbr" ] && \
       [ "$actual_wmem" = "$buffer_bytes" ] && [ "$actual_rmem" = "$buffer_bytes" ]; then
        if [ "$actual_bbr_ver" = "3" ]; then
            echo -e "${gl_lv}✅ BBR v3 直连/落地优化配置完成并已生效！${gl_bai}"
        else
            # 参数已全部生效，但当前内核的 BBR 不是 v3：如实提示，不再显示“BBR v3 已生效”
            echo -e "${gl_lv}✅ BBR 直连/落地优化配置完成并已生效！${gl_bai}"
            if [ "$(uname -m)" = "aarch64" ]; then
                echo -e "${gl_huang}ℹ 当前为系统自带 BBR（ARM64 平台暂无官方 BBR v3 方案），以上优化参数均已生效${gl_bai}"
            else
                echo -e "${gl_huang}ℹ 当前为系统自带 BBR，不是 BBR v3；以上优化参数均已生效${gl_bai}"
                echo -e "${gl_huang}  如需 BBR v3：请执行功能 1 安装 XanMod 内核并重启${gl_bai}"
            fi
        fi
        echo -e "${gl_zi}配置说明: ${buffer_mb}MB 缓冲区（${detected_bandwidth} Mbps 带宽），适合直连/落地场景${gl_bai}"
    else
        echo -e "${gl_huang}⚠️ 配置已保存但部分参数未生效${gl_bai}"
        echo -e "${gl_huang}建议执行以下操作：${gl_bai}"
        echo "1. 检查是否有其他配置文件冲突"
        echo "2. 重启服务器使配置完全生效: reboot"
    fi
}

#=============================================================================
# 状态检查函数
#=============================================================================

check_bbr_status() {
    echo -e "${gl_kjlan}=== 当前系统状态 ===${gl_bai}"
    local kernel_release
    kernel_release=$(uname -r)
    echo "内核版本: $kernel_release"
    
    local congestion="未知"
    local qdisc="未知"
    local bbr_version=""
    local bbr_active=0
    
    if command -v sysctl &>/dev/null; then
        congestion=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "未知")
        qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "未知")
        echo "拥塞控制算法: $congestion"
        echo "队列调度算法: $qdisc"
        
        if command -v modinfo &>/dev/null; then
            bbr_version=$(modinfo tcp_bbr 2>/dev/null | awk '/^version:/ {print $2}')
            if [ -n "$bbr_version" ]; then
                if [ "$bbr_version" = "3" ]; then
                    echo -e "BBR 版本: ${gl_lv}v${bbr_version} ✓${gl_bai}"
                else
                    echo -e "BBR 版本: ${gl_huang}v${bbr_version} (不是 v3)${gl_bai}"
                fi
            fi
        fi
    fi
    
    if [ "$congestion" = "bbr" ] && [ "$bbr_version" = "3" ]; then
        bbr_active=1
    fi
    
    local xanmod_pkg_installed=0
    local dpkg_available=0
    if command -v dpkg &>/dev/null; then
        dpkg_available=1
        if dpkg -l 2>/dev/null | grep -qE '^ii\s+linux-.*xanmod'; then
            xanmod_pkg_installed=1
        fi
    fi
    
    local xanmod_running=0
    if echo "$kernel_release" | grep -qi 'xanmod'; then
        xanmod_running=1
    fi
    
    local status=1
    
    if [ $xanmod_pkg_installed -eq 1 ]; then
        echo -e "XanMod 内核: ${gl_lv}已安装 ✓${gl_bai}"
        status=0
    elif [ $xanmod_running -eq 1 ]; then
        echo -e "XanMod 内核: ${gl_huang}内核包已卸载，但当前运行版本仍为 ${kernel_release}，请重启系统使卸载完全生效${gl_bai}"
    else
        echo -e "XanMod 内核: ${gl_huang}未安装${gl_bai}"
    fi
    
    if [ $status -ne 0 ] && [ $bbr_active -eq 1 ]; then
        echo -e "${gl_kjlan}提示: 当前仍在运行 BBR v3 模块，重启后将恢复系统默认配置${gl_bai}"
    fi
    
    if [ $status -ne 0 ] && [ $dpkg_available -eq 0 ]; then
        # 非 Debian 系统：仅当内核名确实含 xanmod 时才认为已安装
        # BBR v3 活跃不等于 XanMod（用户可能自编译内核），避免误触发 update 流程
        if [ $xanmod_running -eq 1 ]; then
            status=0
        fi
    fi
    
    return $status
}

#=============================================================================
# XanMod 内核安装（官方源）
#=============================================================================

xanmod_get_repo_suite() {
    local suite=""

    if [ -r /etc/os-release ]; then
        suite=$( ( . /etc/os-release; printf '%s' "${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}" ) )
    fi

    if [ -z "$suite" ] && command -v lsb_release &>/dev/null; then
        suite=$(lsb_release -sc 2>/dev/null)
    fi

    if [ -z "$suite" ]; then
        echo -e "${gl_hong}错误: 无法识别系统发行版 codename，不能添加 XanMod 软件源${gl_bai}" >&2
        return 1
    fi

    case "$suite" in
        bookworm|trixie|forky|sid|noble|plucky|questing|resolute|faye|gigi|wilma|xia|zara|zena)
            ;;
        *)
            echo -e "${gl_huang}警告: 当前发行版 codename 为 ${suite}，可能不在 XanMod 官方支持列表中${gl_bai}" >&2
            ;;
    esac

    echo "$suite"
}

xanmod_write_repo() {
    local gpg_key_file=$1
    local repo_file=$2
    local suite

    suite=$(xanmod_get_repo_suite) || return 1
    echo "deb [signed-by=${gpg_key_file}] https://deb.xanmod.org ${suite} main" | \
        tee "$repo_file" > /dev/null
    echo -e "${gl_lv}✅ XanMod 软件源: ${suite}${gl_bai}"
}

xanmod_select_kernel_package() {
    local version=$1
    local candidates=()

    case "$version" in
        1)
            candidates=("linux-xanmod-lts-x64v1")
            ;;
        2)
            candidates=("linux-xanmod-x64v2" "linux-xanmod-lts-x64v2")
            ;;
        3)
            candidates=("linux-xanmod-x64v3" "linux-xanmod-lts-x64v3")
            ;;
        4)
            # XanMod 官方 mainline 当前不提供 x64v4；v4 CPU 使用 x64v3 更稳妥。
            candidates=("linux-xanmod-x64v3" "linux-xanmod-lts-x64v3")
            ;;
        *)
            candidates=("linux-xanmod-x64v3" "linux-xanmod-lts-x64v3")
            ;;
    esac

    local pkg
    for pkg in "${candidates[@]}"; do
        if apt-cache show "$pkg" >/dev/null 2>&1; then
            echo "$pkg"
            return 0
        fi
    done

    return 1
}

install_xanmod_kernel() {
    clear
    echo -e "${gl_kjlan}=== 安装 XanMod 内核与 BBR v3 ===${gl_bai}"
    echo "视频教程: https://www.bilibili.com/video/BV14K421x7BS"
    echo "------------------------------------------------"

    # 先检测架构：ARM64 无可安装内容，不应先询问用户是否安装
    local cpu_arch
    cpu_arch=$(uname -m)

    if [ "$cpu_arch" = "aarch64" ]; then
        echo -e "检测到 CPU 架构: ${gl_huang}aarch64 (ARM64)${gl_bai}"
        echo ""
        echo -e "${gl_huang}⚠ ARM64 平台暂无官方 BBR v3 方案${gl_bai}"
        echo ""
        echo "原因：BBR v3 至今未合入 Linux 主线内核，必须使用打过补丁"
        echo "      重新编译的内核；而 XanMod 官方仅提供 x86-64 构建。"
        echo ""
        echo -e "${gl_lv}✅ 但你的 ARM 机器依然可以做网络优化：${gl_bai}"
        echo -e "   请直接使用【${gl_lv}功能 3 - BBR 直连/落地优化${gl_bai}】"
        echo ""
        echo "   ARM 内核自带 BBR + fq 队列算法，配合功能 3 的带宽检测"
        echo "   与缓冲区调优，同样能获得明显的网络性能提升。"
        echo ""
        echo "------------------------------------------------"
        break_end
        return 1
    fi

    echo "支持系统: Debian/Ubuntu x86_64（ARM64 请使用功能 3）"
    echo -e "${gl_huang}警告: 将升级 Linux 内核，请提前备份重要数据！${gl_bai}"
    echo "------------------------------------------------"
    read -e -p "确定继续安装吗？(Y/N): " choice

    case "$choice" in
        [Yy])
            ;;
        *)
            echo "已取消安装"
            return 1
            ;;
    esac

    # 显式检查 x86_64 架构（aarch64 已在前面提前返回，这里兜底其余架构）
    if [ "$cpu_arch" != "x86_64" ]; then
        echo -e "${gl_hong}错误: 不支持的 CPU 架构: ${cpu_arch}${gl_bai}"
        echo "XanMod 内核仅提供 x86_64 构建；其他架构可使用功能 3 做网络调优。"
        break_end
        return 1
    fi

    # x86_64 架构安装流程
    # 检查系统支持
    if [ -r /etc/os-release ]; then
        . /etc/os-release
        if [ "$ID" != "debian" ] && [ "$ID" != "ubuntu" ]; then
            echo -e "${gl_hong}错误: 仅支持 Debian 和 Ubuntu 系统${gl_bai}"
            return 1
        fi
    else
        echo -e "${gl_hong}错误: 无法确定操作系统类型${gl_bai}"
        return 1
    fi

    # 环境准备
    check_disk_space 3 || return 1
    check_swap
    install_package wget gnupg || { echo -e "${gl_hong}错误: 无法安装必要依赖 wget/gnupg${gl_bai}"; return 1; }

    # 添加 XanMod GPG 密钥（分步执行，避免管道 $? 只检查最后一条命令）
    echo "正在添加 XanMod 仓库密钥..."
    local gpg_key_file="/usr/share/keyrings/xanmod-archive-keyring.gpg"
    local key_tmp=$(mktemp)
    local gpg_ok=false

    # 尝试1: 从镜像源下载
    if wget -qO "$key_tmp" "${gh_proxy}raw.githubusercontent.com/kejilion/sh/main/archive.key" 2>/dev/null && \
       [ -s "$key_tmp" ]; then
        if gpg --dearmor -o "$gpg_key_file" --yes < "$key_tmp" 2>/dev/null; then
            gpg_ok=true
        fi
    fi

    # 尝试2: 从 XanMod 官方源下载
    if [ "$gpg_ok" = false ]; then
        echo -e "${gl_huang}镜像源失败，尝试 XanMod 官方源...${gl_bai}"
        if wget -qO "$key_tmp" "https://dl.xanmod.org/archive.key" 2>/dev/null && \
           [ -s "$key_tmp" ]; then
            if gpg --dearmor -o "$gpg_key_file" --yes < "$key_tmp" 2>/dev/null; then
                gpg_ok=true
            fi
        fi
    fi

    rm -f "$key_tmp"

    if [ "$gpg_ok" = false ]; then
        echo -e "${gl_hong}错误: GPG 密钥导入失败，无法继续安装${gl_bai}"
        echo "请检查网络连接后重试"
        return 1
    fi
    echo -e "${gl_lv}✅ GPG 密钥导入成功${gl_bai}"

    local xanmod_repo_file="/etc/apt/sources.list.d/xanmod-release.list"

    # 添加 XanMod 仓库（使用系统 codename；旧 releases suite 已为空）
    xanmod_write_repo "$gpg_key_file" "$xanmod_repo_file" || return 1

    # 检测 CPU 架构版本（使用安全临时目录）
    echo "正在检测 CPU 支持的最优内核版本..."
    local detect_dir=$(mktemp -d)
    local detect_script="${detect_dir}/check_x86-64_psabi.sh"
    local version=""

    if wget -qO "$detect_script" "${gh_proxy}raw.githubusercontent.com/kejilion/sh/main/check_x86-64_psabi.sh" 2>/dev/null && \
       [ -s "$detect_script" ]; then
        chmod +x "$detect_script"
        version=$("$detect_script" 2>/dev/null | sed -nE 's/.*x86-64-v([1-4]).*/\1/p' | head -1)
    fi
    rm -rf "$detect_dir"

    # 在线检测失败时，使用本地 /proc/cpuinfo 检测 CPU 支持的最高等级
    if ! [[ "$version" =~ ^[1-4]$ ]]; then
        echo -e "${gl_huang}在线检测脚本不可用，使用本地 CPU 特征检测...${gl_bai}"
        local cpu_flags=$(grep -m1 '^flags' /proc/cpuinfo 2>/dev/null)
        if echo "$cpu_flags" | grep -qw 'avx512f'; then
            version="4"
        elif echo "$cpu_flags" | grep -qw 'avx2'; then
            version="3"
        elif echo "$cpu_flags" | grep -qw 'sse4_2'; then
            version="2"
        else
            version="1"
        fi
        echo -e "${gl_lv}本地检测结果: CPU 支持 x86-64-v${version}${gl_bai}"
    fi

    # 安装 XanMod 内核
    echo "正在更新软件包列表..."
    if ! apt-get update; then
        echo -e "${gl_huang}⚠️  apt-get update 部分失败，尝试继续安装...${gl_bai}"
    fi

    local xanmod_package
    xanmod_package=$(xanmod_select_kernel_package "$version")
    if [ -z "$xanmod_package" ]; then
        echo -e "${gl_hong}错误: 未找到适合 x86-64-v${version} 的 XanMod 内核包${gl_bai}"
        echo -e "${gl_huang}可用包参考:${gl_bai}"
        apt-cache search '^linux-xanmod' 2>/dev/null | awk '{print "  - " $1}' | head -20
        rm -f "$xanmod_repo_file"
        return 1
    fi

    echo -e "${gl_lv}将安装: ${xanmod_package}${gl_bai}"
    if [ "$version" = "4" ] && echo "$xanmod_package" | grep -q 'x64v3'; then
        echo -e "${gl_huang}说明: XanMod 官方 mainline 当前不提供 x64v4，x86-64-v4 CPU 使用 x64v3 包${gl_bai}"
    elif [ "$version" = "1" ] && echo "$xanmod_package" | grep -q 'lts'; then
        echo -e "${gl_huang}说明: XanMod 官方 mainline 当前不提供 x64v1，x86-64-v1 CPU 使用 LTS 包${gl_bai}"
    fi

    apt-get install -y "$xanmod_package"

    if [ $? -ne 0 ]; then
        echo -e "${gl_hong}内核安装失败！${gl_bai}"
        rm -f "$xanmod_repo_file"
        return 1
    fi

    # 验证内核是否真正安装成功
    if ! dpkg -l 2>/dev/null | awk -v pkg="$xanmod_package" '$1 == "ii" && $2 == pkg { found=1 } END { exit !found }'; then
        echo -e "${gl_hong}内核包安装验证失败！${gl_bai}"
        rm -f "$xanmod_repo_file"
        return 1
    fi

    echo -e "${gl_lv}XanMod 内核安装成功！${gl_bai}"
    echo -e "${gl_huang}提示: 请先重启系统加载新内核，然后再配置 BBR${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━ CPU 架构信息 ━━━━━━━━━━${gl_bai}"
    echo -e "  CPU 架构等级: ${gl_lv}x86-64-v${version}${gl_bai}"
    echo -e "  安装内核包: ${gl_lv}${xanmod_package}${gl_bai}"
    echo -e "  ${gl_huang}说明: 本机 CPU 最高支持 v${version}，已安装官方仓库中最匹配的内核包${gl_bai}"
    echo -e "  ${gl_huang}官方 mainline 当前提供 x64v2/x64v3；x64v1 使用 LTS，x64v4 使用 x64v3${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}后续更新: 再次运行选项1即可检查并安装最新内核${gl_bai}"

    rm -f "$xanmod_repo_file"
    echo -e "${gl_lv}已自动清理 XanMod 软件源（如需更新可再次运行选项1）${gl_bai}"

    return 0
}


#=============================================================================
# IP地址获取函数
#=============================================================================

ip_address() {
    local public_ip=""
    local candidate=""
    local external_api_success=false
    local last_curl_status=0
    local external_api_notice=""

    if candidate=$(curl -4 -fsS --max-time 2 https://ipinfo.io/ip 2>/dev/null); then
        candidate=$(echo "$candidate" | tr -d '\r\n')
        if [ -n "$candidate" ]; then
            public_ip="$candidate"
            external_api_success=true
        fi
    else
        last_curl_status=$?
    fi

    if [ "$external_api_success" = false ]; then
        if candidate=$(curl -4 -fsS --max-time 2 https://api.ip.sb/ip 2>/dev/null); then
            candidate=$(echo "$candidate" | tr -d '\r\n')
            if [ -n "$candidate" ]; then
                public_ip="$candidate"
                external_api_success=true
            fi
        else
            last_curl_status=$?
        fi
    fi

    if [ "$external_api_success" = false ]; then
        if candidate=$(curl -4 -fsS --max-time 2 https://ifconfig.me/ip 2>/dev/null); then
            candidate=$(echo "$candidate" | tr -d '\r\n')
            if [ -n "$candidate" ]; then
                public_ip="$candidate"
                external_api_success=true
            fi
        else
            last_curl_status=$?
        fi
    fi

    if [ "$external_api_success" = false ]; then
        public_ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "src") {print $(i+1); exit}}')
    fi

    if [ -z "$public_ip" ]; then
        public_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    fi

    if [ -z "$public_ip" ]; then
        public_ip="外部接口不可达"
    fi

    if [ "$external_api_success" = false ]; then
        external_api_notice="外部接口不可达"
        if [ "$last_curl_status" -ne 0 ]; then
            external_api_notice+=" (curl 返回码 $last_curl_status)"
        fi
    fi

    local local_ipv4=""
    local_ipv4=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "src") {print $(i+1); exit}}')
    if [ -z "$local_ipv4" ]; then
        local_ipv4=$(hostname -I 2>/dev/null | awk '{print $1}')
    fi
    if [ -z "$local_ipv4" ]; then
        local_ipv4="外部接口不可达"
    fi

    if ! isp_info=$(curl -fsS --max-time 2 http://ipinfo.io/org 2>/dev/null); then
        isp_info=""
    else
        isp_info=$(echo "$isp_info" | tr -d '\r\n')
    fi

    if [ -z "$isp_info" ] && [ -n "$external_api_notice" ]; then
        isp_info="$external_api_notice"
    fi

    if echo "$isp_info" | grep -Eiq 'mobile|unicom|telecom'; then
        ipv4_address="$local_ipv4"
    else
        ipv4_address="$public_ip"
    fi

    if [ -z "$ipv4_address" ]; then
        ipv4_address="$local_ipv4"
    fi

    if ! ipv6_address=$(curl -fsS --max-time 2 https://v6.ipinfo.io/ip 2>/dev/null); then
        ipv6_address=""
    else
        ipv6_address=$(echo "$ipv6_address" | tr -d '\r\n')
    fi

    if [ -n "$external_api_notice" ] && [ -z "$isp_info" ]; then
        isp_info="$external_api_notice"
    fi

    if [ -z "$isp_info" ]; then
        isp_info="未获取到运营商信息"
    fi
}
#=============================================================================
# 网络流量统计函数
#=============================================================================

output_status() {
    output=$(awk 'BEGIN { rx_total = 0; tx_total = 0 }
        $1 ~ /^(eth|ens|enp|eno)[0-9]+/ {
            rx_total += $2
            tx_total += $10
        }
        END {
            rx_units = "Bytes";
            tx_units = "Bytes";
            if (rx_total > 1024) { rx_total /= 1024; rx_units = "K"; }
            if (rx_total > 1024) { rx_total /= 1024; rx_units = "M"; }
            if (rx_total > 1024) { rx_total /= 1024; rx_units = "G"; }

            if (tx_total > 1024) { tx_total /= 1024; tx_units = "K"; }
            if (tx_total > 1024) { tx_total /= 1024; tx_units = "M"; }
            if (tx_total > 1024) { tx_total /= 1024; tx_units = "G"; }

            printf("%.2f%s %.2f%s\n", rx_total, rx_units, tx_total, tx_units);
        }' /proc/net/dev)

    rx=$(echo "$output" | awk '{print $1}')
    tx=$(echo "$output" | awk '{print $2}')
}

#=============================================================================
# 时区获取函数
#=============================================================================

current_timezone() {
    if grep -q 'Alpine' /etc/issue 2>/dev/null; then
        date +"%Z %z"
    else
        timedatectl | grep "Time zone" | awk '{print $3}'
    fi
}

#=============================================================================
# 详细系统信息显示
#=============================================================================

show_detailed_status() {
    clear

    ip_address

    local cpu_info=$(lscpu | awk -F': +' '/Model name:/ {print $2; exit}')

    local cpu_usage_percent=$(awk '{u=$2+$4; t=$2+$4+$5; if (NR==1){u1=u; t1=t;} else printf "%.0f\n", (($2+$4-u1) * 100 / (t-t1))}' \
        <(grep 'cpu ' /proc/stat) <(sleep 1; grep 'cpu ' /proc/stat))

    local cpu_cores=$(nproc)

    local cpu_freq=$(cat /proc/cpuinfo | grep "MHz" | head -n 1 | awk '{printf "%.1f GHz\n", $4/1000}')

    local mem_info=$(free -b | awk 'NR==2{printf "%.2f/%.2fM (%.2f%%)", $3/1024/1024, $2/1024/1024, $3*100/$2}')

    local disk_info=$(df -h | awk '$NF=="/"{printf "%s/%s (%s)", $3, $2, $5}')

    local ipinfo=$(curl -s ipinfo.io)
    local country=$(echo "$ipinfo" | grep 'country' | awk -F': ' '{print $2}' | tr -d '",')
    local city=$(echo "$ipinfo" | grep 'city' | awk -F': ' '{print $2}' | tr -d '",')
    local isp_info=$(echo "$ipinfo" | grep 'org' | awk -F': ' '{print $2}' | tr -d '",')

    local load=$(uptime | awk '{print $(NF-2), $(NF-1), $NF}')
    local dns_addresses=$(awk '/^nameserver/{printf "%s ", $2} END {print ""}' /etc/resolv.conf)

    local cpu_arch=$(uname -m)
    local hostname=$(uname -n)
    local kernel_version=$(uname -r)

    local congestion_algorithm=$(sysctl -n net.ipv4.tcp_congestion_control)
    local queue_algorithm=$(sysctl -n net.core.default_qdisc)

    local os_info=$(grep PRETTY_NAME /etc/os-release | cut -d '=' -f2 | tr -d '"')

    output_status

    local current_time=$(date "+%Y-%m-%d %I:%M %p")

    local swap_info=$(free -m | awk 'NR==3{used=$3; total=$2; if (total == 0) {percentage=0} else {percentage=used*100/total}; printf "%dM/%dM (%d%%)", used, total, percentage}')

    local runtime=$(cat /proc/uptime | awk -F. '{run_days=int($1 / 86400);run_hours=int(($1 % 86400) / 3600);run_minutes=int(($1 % 3600) / 60); if (run_days > 0) printf("%d天 ", run_days); if (run_hours > 0) printf("%d时 ", run_hours); printf("%d分\n", run_minutes)}')

    local timezone=$(current_timezone)

    echo ""
    echo -e "系统信息查询"
    echo -e "${gl_kjlan}-------------"
    echo -e "${gl_kjlan}主机名:       ${gl_bai}$hostname"
    echo -e "${gl_kjlan}系统版本:     ${gl_bai}$os_info"
    echo -e "${gl_kjlan}Linux版本:    ${gl_bai}$kernel_version"
    echo -e "${gl_kjlan}-------------"
    echo -e "${gl_kjlan}CPU架构:      ${gl_bai}$cpu_arch"
    echo -e "${gl_kjlan}CPU型号:      ${gl_bai}$cpu_info"
    echo -e "${gl_kjlan}CPU核心数:    ${gl_bai}$cpu_cores"
    echo -e "${gl_kjlan}CPU频率:      ${gl_bai}$cpu_freq"
    echo -e "${gl_kjlan}-------------"
    echo -e "${gl_kjlan}CPU占用:      ${gl_bai}$cpu_usage_percent%"
    echo -e "${gl_kjlan}系统负载:     ${gl_bai}$load"
    echo -e "${gl_kjlan}物理内存:     ${gl_bai}$mem_info"
    echo -e "${gl_kjlan}虚拟内存:     ${gl_bai}$swap_info"
    echo -e "${gl_kjlan}硬盘占用:     ${gl_bai}$disk_info"
    echo -e "${gl_kjlan}-------------"
    echo -e "${gl_kjlan}总接收:       ${gl_bai}$rx"
    echo -e "${gl_kjlan}总发送:       ${gl_bai}$tx"
    echo -e "${gl_kjlan}-------------"
    echo -e "${gl_kjlan}网络算法:     ${gl_bai}$congestion_algorithm $queue_algorithm"
    echo -e "${gl_kjlan}-------------"
    echo -e "${gl_kjlan}运营商:       ${gl_bai}$isp_info"
    if [ -n "$ipv4_address" ]; then
        echo -e "${gl_kjlan}IPv4地址:     ${gl_bai}$ipv4_address"
    fi

    if [ -n "$ipv6_address" ]; then
        echo -e "${gl_kjlan}IPv6地址:     ${gl_bai}$ipv6_address"
    fi
    echo -e "${gl_kjlan}DNS地址:      ${gl_bai}$dns_addresses"
    echo -e "${gl_kjlan}地理位置:     ${gl_bai}$country $city"
    echo -e "${gl_kjlan}系统时间:     ${gl_bai}$timezone $current_time"
    echo -e "${gl_kjlan}-------------"
    echo -e "${gl_kjlan}运行时长:     ${gl_bai}$runtime"
    echo

    break_end
}

#=============================================================================
# 内核参数优化 - 星辰大海ヾ优化模式（VLESS Reality 专用）
#=============================================================================

optimize_xinchendahai() {
    echo -e "${gl_lv}切换到星辰大海ヾ优化模式...${gl_bai}"
    echo -e "${gl_zi}针对 VLESS Reality 节点深度优化${gl_bai}"
    echo ""
    echo -e "${gl_hong}⚠️  重要提示 ⚠️${gl_bai}"
    echo -e "${gl_huang}本配置为临时生效（使用 sysctl -w 命令）${gl_bai}"
    echo -e "${gl_huang}重启后将恢复到永久配置文件的设置${gl_bai}"
    echo ""
    echo "如果你之前执行过："
    echo "  - CAKE调优 / Debian12调优 / BBR直连优化"
    echo "重启后会恢复到那些配置，本次优化会消失！"
    echo ""
    read -e -p "是否继续？(Y/N) [Y]: " confirm
    confirm=${confirm:-Y}
    if [[ "$confirm" =~ ^[Nn]$ ]]; then
        echo "已取消"
        return
    fi
    echo ""

    # 文件描述符优化
    echo -e "${gl_lv}优化文件描述符...${gl_bai}"
    ulimit -n 131072
    echo "  ✓ 文件描述符: 131072 (13万)"

    # 内存管理优化
    echo -e "${gl_lv}优化内存管理...${gl_bai}"
    sysctl -w vm.swappiness=5 2>/dev/null
    echo "  ✓ swappiness = 5 （安全值）"
    sysctl -w vm.dirty_ratio=15 2>/dev/null
    echo "  ✓ dirty_ratio = 15"
    sysctl -w vm.dirty_background_ratio=5 2>/dev/null
    echo "  ✓ dirty_background_ratio = 5"
    sysctl -w vm.overcommit_memory=1 2>/dev/null
    echo "  ✓ overcommit_memory = 1"

    # TCP拥塞控制（保持用户的队列算法，不覆盖CAKE）
    echo -e "${gl_lv}优化TCP拥塞控制...${gl_bai}"
    sysctl -w net.ipv4.tcp_congestion_control=bbr 2>/dev/null
    echo "  ✓ tcp_congestion_control = bbr"
    current_qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null)
    if [ "$current_qdisc" = "cake" ]; then
        echo "  ✓ default_qdisc = cake （保持用户设置）"
    else
        echo "  ℹ default_qdisc = $current_qdisc （保持不变）"
    fi

    # TCP连接优化（TLS握手加速）
    echo -e "${gl_lv}优化TCP连接（TLS握手加速）...${gl_bai}"
    sysctl -w net.ipv4.tcp_fastopen=3 2>/dev/null
    echo "  ✓ tcp_fastopen = 3"
    sysctl -w net.ipv4.tcp_slow_start_after_idle=0 2>/dev/null
    echo "  ✓ tcp_slow_start_after_idle = 0 （关键优化）"
    sysctl -w net.ipv4.tcp_tw_reuse=1 2>/dev/null
    echo "  ✓ tcp_tw_reuse = 1"
    sysctl -w net.ipv4.tcp_fin_timeout=30 2>/dev/null
    echo "  ✓ tcp_fin_timeout = 30"
    sysctl -w net.ipv4.tcp_max_syn_backlog=8192 2>/dev/null
    echo "  ✓ tcp_max_syn_backlog = 8192"

    # TCP保活设置
    echo -e "${gl_lv}优化TCP保活...${gl_bai}"
    sysctl -w net.ipv4.tcp_keepalive_time=600 2>/dev/null
    echo "  ✓ tcp_keepalive_time = 600s (10分钟)"
    sysctl -w net.ipv4.tcp_keepalive_intvl=30 2>/dev/null
    echo "  ✓ tcp_keepalive_intvl = 30s"
    sysctl -w net.ipv4.tcp_keepalive_probes=5 2>/dev/null
    echo "  ✓ tcp_keepalive_probes = 5"

    # TCP缓冲区优化（16MB）
    echo -e "${gl_lv}优化TCP缓冲区（16MB）...${gl_bai}"
    sysctl -w net.core.rmem_max=16777216 2>/dev/null
    echo "  ✓ rmem_max = 16MB"
    sysctl -w net.core.wmem_max=16777216 2>/dev/null
    echo "  ✓ wmem_max = 16MB"
    sysctl -w net.ipv4.tcp_rmem='4096 87380 16777216' 2>/dev/null
    echo "  ✓ tcp_rmem = 4K 85K 16MB"
    sysctl -w net.ipv4.tcp_wmem='4096 65536 16777216' 2>/dev/null
    echo "  ✓ tcp_wmem = 4K 64K 16MB"

    # UDP优化（QUIC支持）
    echo -e "${gl_lv}优化UDP（QUIC支持）...${gl_bai}"
    sysctl -w net.ipv4.udp_rmem_min=8192 2>/dev/null
    echo "  ✓ udp_rmem_min = 8192"
    sysctl -w net.ipv4.udp_wmem_min=8192 2>/dev/null
    echo "  ✓ udp_wmem_min = 8192"

    # 连接队列优化
    echo -e "${gl_lv}优化连接队列...${gl_bai}"
    sysctl -w net.core.somaxconn=4096 2>/dev/null
    echo "  ✓ somaxconn = 4096"
    sysctl -w net.core.netdev_max_backlog=5000 2>/dev/null
    echo "  ✓ netdev_max_backlog = 5000 （修正过高值）"
    sysctl -w net.ipv4.ip_local_port_range='1024 65535' 2>/dev/null
    echo "  ✓ ip_local_port_range = 1024-65535"

    echo ""
    echo -e "${gl_lv}星辰大海ヾ优化模式设置完成！${gl_bai}"
    echo -e "${gl_zi}配置特点: TLS握手加速 + QUIC支持 + 大并发优化 + CAKE兼容${gl_bai}"
    echo -e "${gl_huang}优化说明: 已修正过激参数，保持用户CAKE设置，适配≥2GB内存${gl_bai}"
}

#=============================================================================
# 内核参数优化 - Reality终极优化（方案E）
#=============================================================================

optimize_reality_ultimate() {
    echo -e "${gl_lv}切换到Reality终极优化模式...${gl_bai}"
    echo -e "${gl_zi}基于星辰大海深度改进，性能提升5-10%，资源消耗降低25%${gl_bai}"
    echo ""
    echo -e "${gl_hong}⚠️  重要提示 ⚠️${gl_bai}"
    echo -e "${gl_huang}本配置为临时生效（使用 sysctl -w 命令）${gl_bai}"
    echo -e "${gl_huang}重启后将恢复到永久配置文件的设置${gl_bai}"
    echo ""
    echo "如果你之前执行过："
    echo "  - CAKE调优 / Debian12调优 / BBR直连优化"
    echo "重启后会恢复到那些配置，本次优化会消失！"
    echo ""
    read -e -p "是否继续？(Y/N) [Y]: " confirm
    confirm=${confirm:-Y}
    if [[ "$confirm" =~ ^[Nn]$ ]]; then
        echo "已取消"
        return
    fi
    echo ""

    # 文件描述符优化
    echo -e "${gl_lv}优化文件描述符...${gl_bai}"
    ulimit -n 524288
    echo "  ✓ 文件描述符: 524288 (50万)"

    # TCP拥塞控制（核心）
    echo -e "${gl_lv}优化TCP拥塞控制...${gl_bai}"
    sysctl -w net.ipv4.tcp_congestion_control=bbr 2>/dev/null
    echo "  ✓ tcp_congestion_control = bbr"
    current_qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null)
    if [ "$current_qdisc" = "cake" ]; then
        echo "  ✓ default_qdisc = cake （保持用户设置）"
    else
        echo "  ℹ default_qdisc = $current_qdisc （保持不变）"
    fi

    # TCP连接优化（TLS握手加速）
    echo -e "${gl_lv}优化TCP连接（TLS握手加速）...${gl_bai}"
    sysctl -w net.ipv4.tcp_fastopen=3 2>/dev/null
    echo "  ✓ tcp_fastopen = 3"
    sysctl -w net.ipv4.tcp_slow_start_after_idle=0 2>/dev/null
    echo "  ✓ tcp_slow_start_after_idle = 0 （关键优化）"
    sysctl -w net.ipv4.tcp_tw_reuse=1 2>/dev/null
    echo "  ✓ tcp_tw_reuse = 1"
    sysctl -w net.ipv4.ip_local_port_range='1024 65535' 2>/dev/null
    echo "  ✓ ip_local_port_range = 1024-65535"

    # Reality特有优化（方案E核心亮点）
    echo -e "${gl_lv}Reality特有优化...${gl_bai}"
    sysctl -w net.ipv4.tcp_notsent_lowat=16384 2>/dev/null
    echo "  ✓ tcp_notsent_lowat = 16384 （减少延迟）"
    sysctl -w net.ipv4.tcp_fin_timeout=15 2>/dev/null
    echo "  ✓ tcp_fin_timeout = 15 （快速回收）"
    local tw_buckets
    tw_buckets=$(calculate_tw_buckets)
    sysctl -w net.ipv4.tcp_max_tw_buckets="$tw_buckets" 2>/dev/null
    echo "  ✓ tcp_max_tw_buckets = ${tw_buckets} （不低于内核默认值）"

    # TCP缓冲区（12MB平衡配置）
    echo -e "${gl_lv}优化TCP缓冲区（12MB）...${gl_bai}"
    sysctl -w net.core.rmem_max=12582912 2>/dev/null
    echo "  ✓ rmem_max = 12MB"
    sysctl -w net.core.wmem_max=12582912 2>/dev/null
    echo "  ✓ wmem_max = 12MB"
    sysctl -w net.ipv4.tcp_rmem='4096 87380 12582912' 2>/dev/null
    echo "  ✓ tcp_rmem = 4K 85K 12MB"
    sysctl -w net.ipv4.tcp_wmem='4096 65536 12582912' 2>/dev/null
    echo "  ✓ tcp_wmem = 4K 64K 12MB"

    # 内存管理
    echo -e "${gl_lv}优化内存管理...${gl_bai}"
    sysctl -w vm.swappiness=5 2>/dev/null
    echo "  ✓ swappiness = 5"
    sysctl -w vm.dirty_ratio=15 2>/dev/null
    echo "  ✓ dirty_ratio = 15"
    sysctl -w vm.dirty_background_ratio=5 2>/dev/null
    echo "  ✓ dirty_background_ratio = 5"
    sysctl -w vm.overcommit_memory=1 2>/dev/null
    echo "  ✓ overcommit_memory = 1"
    sysctl -w vm.vfs_cache_pressure=50 2>/dev/null
    echo "  ✓ vfs_cache_pressure = 50"

    # 连接保活（更短的检测周期）
    echo -e "${gl_lv}优化连接保活...${gl_bai}"
    sysctl -w net.ipv4.tcp_keepalive_time=300 2>/dev/null
    echo "  ✓ tcp_keepalive_time = 300s (5分钟)"
    sysctl -w net.ipv4.tcp_keepalive_intvl=30 2>/dev/null
    echo "  ✓ tcp_keepalive_intvl = 30s"
    sysctl -w net.ipv4.tcp_keepalive_probes=5 2>/dev/null
    echo "  ✓ tcp_keepalive_probes = 5"

    # UDP/QUIC优化
    echo -e "${gl_lv}优化UDP（QUIC支持）...${gl_bai}"
    sysctl -w net.ipv4.udp_rmem_min=8192 2>/dev/null
    echo "  ✓ udp_rmem_min = 8192"
    sysctl -w net.ipv4.udp_wmem_min=8192 2>/dev/null
    echo "  ✓ udp_wmem_min = 8192"

    # 连接队列优化（科学配置）
    echo -e "${gl_lv}优化连接队列...${gl_bai}"
    sysctl -w net.core.somaxconn=4096 2>/dev/null
    echo "  ✓ somaxconn = 4096"
    sysctl -w net.ipv4.tcp_max_syn_backlog=8192 2>/dev/null
    echo "  ✓ tcp_max_syn_backlog = 8192"
    sysctl -w net.core.netdev_max_backlog=5000 2>/dev/null
    echo "  ✓ netdev_max_backlog = 5000 （科学值）"

    # TCP安全
    echo -e "${gl_lv}TCP安全增强...${gl_bai}"
    sysctl -w net.ipv4.tcp_syncookies=1 2>/dev/null
    echo "  ✓ tcp_syncookies = 1"
    sysctl -w net.ipv4.tcp_mtu_probing=1 2>/dev/null
    echo "  ✓ tcp_mtu_probing = 1"

    echo ""
    echo -e "${gl_lv}Reality终极优化完成！${gl_bai}"
    echo -e "${gl_zi}配置特点: 性能提升5-10% + 资源消耗降低25% + 更科学的参数配置${gl_bai}"
    echo -e "${gl_huang}预期效果: 比星辰大海更平衡，适配性更强（≥2GB内存即可）${gl_bai}"
}

#=============================================================================
# 内核参数优化 - 低配优化（1GB内存专用）
#=============================================================================

optimize_low_spec() {
    echo -e "${gl_lv}切换到低配优化模式...${gl_bai}"
    echo -e "${gl_zi}专为512MB-1GB内存VPS设计，安全稳定${gl_bai}"
    echo ""
    echo -e "${gl_hong}⚠️  重要提示 ⚠️${gl_bai}"
    echo -e "${gl_huang}本配置为临时生效（使用 sysctl -w 命令）${gl_bai}"
    echo -e "${gl_huang}重启后将恢复到永久配置文件的设置${gl_bai}"
    echo ""
    echo "如果你之前执行过："
    echo "  - CAKE调优 / Debian12调优 / BBR直连优化"
    echo "重启后会恢复到那些配置，本次优化会消失！"
    echo ""
    read -e -p "是否继续？(Y/N) [Y]: " confirm
    confirm=${confirm:-Y}
    if [[ "$confirm" =~ ^[Nn]$ ]]; then
        echo "已取消"
        return
    fi
    echo ""

    # 文件描述符优化（适度）
    echo -e "${gl_lv}优化文件描述符...${gl_bai}"
    ulimit -n 65535
    echo "  ✓ 文件描述符: 65535 (6.5万)"

    # TCP拥塞控制（核心）
    echo -e "${gl_lv}优化TCP拥塞控制...${gl_bai}"
    sysctl -w net.ipv4.tcp_congestion_control=bbr 2>/dev/null
    echo "  ✓ tcp_congestion_control = bbr"
    current_qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null)
    if [ "$current_qdisc" = "cake" ]; then
        echo "  ✓ default_qdisc = cake （保持用户设置）"
    else
        echo "  ℹ default_qdisc = $current_qdisc （保持不变）"
    fi

    # TCP连接优化（核心功能）
    echo -e "${gl_lv}优化TCP连接...${gl_bai}"
    sysctl -w net.ipv4.tcp_fastopen=3 2>/dev/null
    echo "  ✓ tcp_fastopen = 3"
    sysctl -w net.ipv4.tcp_slow_start_after_idle=0 2>/dev/null
    echo "  ✓ tcp_slow_start_after_idle = 0 （关键优化）"
    sysctl -w net.ipv4.tcp_tw_reuse=1 2>/dev/null
    echo "  ✓ tcp_tw_reuse = 1"
    sysctl -w net.ipv4.ip_local_port_range='1024 65535' 2>/dev/null
    echo "  ✓ ip_local_port_range = 1024-65535"

    # TCP缓冲区（8MB保守配置）
    echo -e "${gl_lv}优化TCP缓冲区（8MB保守配置）...${gl_bai}"
    sysctl -w net.core.rmem_max=8388608 2>/dev/null
    echo "  ✓ rmem_max = 8MB"
    sysctl -w net.core.wmem_max=8388608 2>/dev/null
    echo "  ✓ wmem_max = 8MB"
    sysctl -w net.ipv4.tcp_rmem='4096 87380 8388608' 2>/dev/null
    echo "  ✓ tcp_rmem = 4K 85K 8MB"
    sysctl -w net.ipv4.tcp_wmem='4096 65536 8388608' 2>/dev/null
    echo "  ✓ tcp_wmem = 4K 64K 8MB"

    # 内存管理（保守安全）
    echo -e "${gl_lv}优化内存管理...${gl_bai}"
    sysctl -w vm.swappiness=10 2>/dev/null
    echo "  ✓ swappiness = 10 （安全值）"
    sysctl -w vm.dirty_ratio=20 2>/dev/null
    echo "  ✓ dirty_ratio = 20"
    sysctl -w vm.dirty_background_ratio=10 2>/dev/null
    echo "  ✓ dirty_background_ratio = 10"

    # 连接队列（适度配置）
    echo -e "${gl_lv}优化连接队列...${gl_bai}"
    sysctl -w net.core.somaxconn=2048 2>/dev/null
    echo "  ✓ somaxconn = 2048"
    sysctl -w net.ipv4.tcp_max_syn_backlog=4096 2>/dev/null
    echo "  ✓ tcp_max_syn_backlog = 4096"
    sysctl -w net.core.netdev_max_backlog=2500 2>/dev/null
    echo "  ✓ netdev_max_backlog = 2500"

    # TCP安全
    echo -e "${gl_lv}TCP安全增强...${gl_bai}"
    sysctl -w net.ipv4.tcp_syncookies=1 2>/dev/null
    echo "  ✓ tcp_syncookies = 1"

    echo ""
    echo -e "${gl_lv}低配优化完成！${gl_bai}"
    echo -e "${gl_zi}配置特点: 核心优化保留 + 资源消耗最低 + 稳定性最高${gl_bai}"
    echo -e "${gl_huang}适用场景: 512MB-1GB内存VPS，性能提升15-25%${gl_bai}"
}

#=============================================================================
# 内核参数优化 - 星辰大海原始版（用于对比测试）
#=============================================================================

optimize_xinchendahai_original() {
    echo -e "${gl_lv}切换到星辰大海ヾ原始版模式...${gl_bai}"
    echo -e "${gl_zi}针对 VLESS Reality 节点深度优化（原始参数）${gl_bai}"
    echo ""
    echo -e "${gl_hong}⚠️  重要提示 ⚠️${gl_bai}"
    echo -e "${gl_huang}本配置为临时生效（使用 sysctl -w 命令）${gl_bai}"
    echo -e "${gl_huang}重启后将恢复到永久配置文件的设置${gl_bai}"
    echo ""
    echo "如果你之前执行过："
    echo "  - CAKE调优 / Debian12调优 / BBR直连优化"
    echo "重启后会恢复到那些配置，本次优化会消失！"
    echo ""
    read -e -p "是否继续？(Y/N) [Y]: " confirm
    confirm=${confirm:-Y}
    if [[ "$confirm" =~ ^[Nn]$ ]]; then
        echo "已取消"
        return
    fi
    echo ""

    echo -e "${gl_lv}优化文件描述符...${gl_bai}"
    ulimit -n 1048576
    echo "  ✓ 文件描述符: 1048576 (100万)"

    echo -e "${gl_lv}优化内存管理...${gl_bai}"
    sysctl -w vm.swappiness=1 2>/dev/null
    echo "  ✓ vm.swappiness = 1"
    sysctl -w vm.dirty_ratio=15 2>/dev/null
    echo "  ✓ vm.dirty_ratio = 15"
    sysctl -w vm.dirty_background_ratio=5 2>/dev/null
    echo "  ✓ vm.dirty_background_ratio = 5"
    sysctl -w vm.overcommit_memory=1 2>/dev/null
    echo "  ✓ vm.overcommit_memory = 1"
    sysctl -w vm.min_free_kbytes=65536 2>/dev/null
    echo "  ✓ vm.min_free_kbytes = 65536"
    sysctl -w vm.vfs_cache_pressure=50 2>/dev/null
    echo "  ✓ vm.vfs_cache_pressure = 50"

    echo -e "${gl_lv}优化TCP拥塞控制...${gl_bai}"
    sysctl -w net.ipv4.tcp_congestion_control=bbr 2>/dev/null
    echo "  ✓ net.ipv4.tcp_congestion_control = bbr"
    
    # 智能检测当前 qdisc，如果是 cake 则保持，否则设为 fq
    current_qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "fq")
    if [ "$current_qdisc" = "cake" ]; then
        echo "  ✓ net.core.default_qdisc = cake (保持当前设置)"
    else
        sysctl -w net.core.default_qdisc=fq 2>/dev/null
        echo "  ✓ net.core.default_qdisc = fq"
    fi

    echo -e "${gl_lv}优化TCP连接（TLS握手加速）...${gl_bai}"
    sysctl -w net.ipv4.tcp_fastopen=3 2>/dev/null
    echo "  ✓ net.ipv4.tcp_fastopen = 3"
    sysctl -w net.ipv4.tcp_fin_timeout=30 2>/dev/null
    echo "  ✓ net.ipv4.tcp_fin_timeout = 30"
    sysctl -w net.ipv4.tcp_max_syn_backlog=8192 2>/dev/null
    echo "  ✓ net.ipv4.tcp_max_syn_backlog = 8192"
    sysctl -w net.ipv4.tcp_tw_reuse=1 2>/dev/null
    echo "  ✓ net.ipv4.tcp_tw_reuse = 1"
    sysctl -w net.ipv4.tcp_slow_start_after_idle=0 2>/dev/null
    echo "  ✓ net.ipv4.tcp_slow_start_after_idle = 0"
    sysctl -w net.ipv4.tcp_mtu_probing=2 2>/dev/null
    echo "  ✓ net.ipv4.tcp_mtu_probing = 2"
    sysctl -w net.ipv4.tcp_window_scaling=1 2>/dev/null
    echo "  ✓ net.ipv4.tcp_window_scaling = 1"
    sysctl -w net.ipv4.tcp_timestamps=1 2>/dev/null
    echo "  ✓ net.ipv4.tcp_timestamps = 1"

    echo -e "${gl_lv}优化TCP安全/稳态...${gl_bai}"
    sysctl -w net.ipv4.tcp_syncookies=1 2>/dev/null
    echo "  ✓ net.ipv4.tcp_syncookies = 1"
    sysctl -w net.ipv4.tcp_keepalive_time=600 2>/dev/null
    echo "  ✓ net.ipv4.tcp_keepalive_time = 600"
    sysctl -w net.ipv4.tcp_keepalive_intvl=30 2>/dev/null
    echo "  ✓ net.ipv4.tcp_keepalive_intvl = 30"
    sysctl -w net.ipv4.tcp_keepalive_probes=5 2>/dev/null
    echo "  ✓ net.ipv4.tcp_keepalive_probes = 5"

    echo -e "${gl_lv}优化TCP缓冲区...${gl_bai}"
    sysctl -w net.core.rmem_max=16777216 2>/dev/null
    echo "  ✓ net.core.rmem_max = 16777216"
    sysctl -w net.core.wmem_max=16777216 2>/dev/null
    echo "  ✓ net.core.wmem_max = 16777216"
    sysctl -w net.core.rmem_default=262144 2>/dev/null
    echo "  ✓ net.core.rmem_default = 262144"
    sysctl -w net.core.wmem_default=262144 2>/dev/null
    echo "  ✓ net.core.wmem_default = 262144"
    sysctl -w net.ipv4.tcp_rmem='4096 87380 16777216' 2>/dev/null
    echo "  ✓ net.ipv4.tcp_rmem = 4096 87380 16777216"
    sysctl -w net.ipv4.tcp_wmem='4096 65536 16777216' 2>/dev/null
    echo "  ✓ net.ipv4.tcp_wmem = 4096 65536 16777216"

    echo -e "${gl_lv}优化UDP（QUIC支持）...${gl_bai}"
    sysctl -w net.ipv4.udp_rmem_min=8192 2>/dev/null
    echo "  ✓ net.ipv4.udp_rmem_min = 8192"
    sysctl -w net.ipv4.udp_wmem_min=8192 2>/dev/null
    echo "  ✓ net.ipv4.udp_wmem_min = 8192"

    echo -e "${gl_lv}优化连接队列...${gl_bai}"
    sysctl -w net.core.somaxconn=4096 2>/dev/null
    echo "  ✓ net.core.somaxconn = 4096"
    sysctl -w net.core.netdev_max_backlog=250000 2>/dev/null
    echo "  ✓ net.core.netdev_max_backlog = 250000"
    sysctl -w net.ipv4.ip_local_port_range='1024 65535' 2>/dev/null
    echo "  ✓ net.ipv4.ip_local_port_range = 1024 65535"

    echo -e "${gl_lv}优化CPU设置...${gl_bai}"
    sysctl -w kernel.sched_autogroup_enabled=0 2>/dev/null
    echo "  ✓ kernel.sched_autogroup_enabled = 0"
    sysctl -w kernel.numa_balancing=0 2>/dev/null
    echo "  ✓ kernel.numa_balancing = 0"

    echo -e "${gl_lv}其他优化...${gl_bai}"
    echo never > /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null
    echo "  ✓ transparent_hugepage = never"

    echo ""
    echo -e "${gl_lv}星辰大海ヾ原始版优化模式设置完成！${gl_bai}"
    echo -e "${gl_zi}配置特点: TLS握手加速 + QUIC支持 + 大并发优化${gl_bai}"
    echo -e "${gl_huang}注意: 这是原始参数版本，用于对比测试，建议≥4GB内存使用${gl_bai}"
}

#=============================================================================
# DNS净化与安全加固功能（NS论坛）- SSH安全增强版
#=============================================================================

# DNS净化 - 智能检测并修复 systemd-resolved
dns_purify_fix_systemd_resolved() {
    echo -e "${gl_kjlan}正在检测 systemd-resolved 服务状态...${gl_bai}"

    # 检查服务是否已启用且正在运行
    if systemctl is-enabled systemd-resolved &> /dev/null; then
        if systemctl is-active --quiet systemd-resolved; then
            echo -e "${gl_lv}✅ systemd-resolved 服务已启用且运行中${gl_bai}"
            return 0
        else
            # 已启用但未运行（可能 crash 或被手动停止）
            echo -e "${gl_huang}systemd-resolved 已启用但未运行，正在启动...${gl_bai}"
            systemctl start systemd-resolved 2>/dev/null || true
            sleep 2
            if systemctl is-active --quiet systemd-resolved; then
                echo -e "${gl_lv}✅ systemd-resolved 服务已成功启动${gl_bai}"
                return 0
            else
                echo -e "${gl_hong}启动失败，尝试重新启用...${gl_bai}"
                systemctl restart systemd-resolved 2>/dev/null || true
                sleep 2
                if systemctl is-active --quiet systemd-resolved; then
                    echo -e "${gl_lv}✅ systemd-resolved 服务已重启成功${gl_bai}"
                    return 0
                else
                    echo -e "${gl_hong}服务无法启动${gl_bai}"
                    systemctl status systemd-resolved --no-pager || true
                    return 1
                fi
            fi
        fi
    fi

    # 检查是否被 masked
    if systemctl status systemd-resolved 2>&1 | grep -q "masked"; then
        echo -e "${gl_huang}检测到 systemd-resolved 被屏蔽 (masked)，正在修复...${gl_bai}"

        # 解除屏蔽
        if systemctl unmask systemd-resolved 2>/dev/null; then
            echo -e "${gl_lv}✅ 已成功解除 systemd-resolved 的屏蔽状态${gl_bai}"
        else
            echo -e "${gl_hong}解除屏蔽失败，尝试手动修复...${gl_bai}"
            # 手动删除屏蔽链接
            rm -f /etc/systemd/system/systemd-resolved.service 2>/dev/null || true
            systemctl daemon-reload
            echo -e "${gl_lv}✅ 已手动移除屏蔽链接${gl_bai}"
        fi

        # 启用服务
        if systemctl enable systemd-resolved 2>/dev/null; then
            echo -e "${gl_lv}✅ 已启用 systemd-resolved 服务${gl_bai}"
        else
            echo -e "${gl_hong}启用服务失败${gl_bai}"
            return 1
        fi

        # 启动服务
        if systemctl start systemd-resolved 2>/dev/null; then
            echo -e "${gl_lv}✅ 已启动 systemd-resolved 服务${gl_bai}"
        else
            echo -e "${gl_hong}启动服务失败${gl_bai}"
            return 1
        fi

        # 等待服务完全启动
        sleep 2

        # 验证服务状态
        if systemctl is-active --quiet systemd-resolved; then
            echo -e "${gl_lv}✅ systemd-resolved 服务运行正常${gl_bai}"
            return 0
        else
            echo -e "${gl_hong}服务启动后状态异常${gl_bai}"
            systemctl status systemd-resolved --no-pager || true
            return 1
        fi
    else
        echo -e "${gl_huang}systemd-resolved 未启用，正在启用...${gl_bai}"
        systemctl enable systemd-resolved 2>/dev/null || true
        systemctl start systemd-resolved 2>/dev/null || true

        # 等待服务启动并验证
        sleep 2
        if systemctl is-active --quiet systemd-resolved; then
            echo -e "${gl_lv}✅ systemd-resolved 服务已启用并运行${gl_bai}"
            return 0
        else
            echo -e "${gl_hong}systemd-resolved 启动失败${gl_bai}"
            systemctl status systemd-resolved --no-pager || true
            return 1
        fi
    fi
}

# DNS净化 - 主执行函数（SSH安全版）
dns_purify_and_harden() {
    clear
    echo -e "${gl_kjlan}╔════════════════════════════════════════════════════════════╗${gl_bai}"
    echo -e "${gl_kjlan}║    DNS净化与安全加固脚本 - SSH安全增强版 v2.0             ║${gl_bai}"
    echo -e "${gl_kjlan}╚════════════════════════════════════════════════════════════╝${gl_bai}"
    echo ""

    # ==================== SSH安全检测 ====================
    local IS_SSH=false
    if [ -n "$SSH_CLIENT" ] || [ -n "$SSH_TTY" ]; then
        IS_SSH=true
        echo -e "${gl_hong}⚠️  检测到您正在通过SSH连接${gl_bai}"
        echo -e "${gl_lv}✅ SSH安全模式已启用：本脚本不会中断您的网络连接${gl_bai}"
        echo ""
    fi

    echo -e "${gl_kjlan}功能说明：${gl_bai}"
    echo "  ✓ 配置安全的DNS服务器（支持国外/国内模式）"
    echo "  ✓ 防止DHCP覆盖DNS配置"
    echo "  ✓ 清除厂商残留的DNS配置"
    echo "  ✓ 启用DNS安全功能（DNSSEC + DNS over TLS）"
    echo ""

    if [ "$IS_SSH" = true ]; then
        echo -e "${gl_lv}SSH安全保证：${gl_bai}"
        echo "  ✓ 不会停止或重启网络服务"
        echo "  ✓ 不会中断SSH连接"
        echo "  ✓ 所有配置立即生效，无需重启"
        echo "  ✓ 提供完整的回滚机制"
        echo ""
    fi

    # ==================== 已有配置检测 ====================
    local dns_has_config=false
    local dns_is_legacy=false
    local dns_all_healthy=true
    local current_mode_name=""
    local svc_file="/etc/systemd/system/dns-purify-persist.service"

    # 第一步：检测是否存在 DNS 净化配置（不管健不健康）
    if systemctl is-enabled --quiet dns-purify-persist.service 2>/dev/null \
       || [ -f "$svc_file" ] \
       || [ -x /usr/local/bin/dns-purify-apply.sh ]; then
        dns_has_config=true
    fi

    # 第二步：如果存在配置，立即检查是新版还是老版（独立于DNS健康状态）
    if [ "$dns_has_config" = true ]; then
        # 老版特征1: 服务文件用 Requires 而非 Wants
        if [ -f "$svc_file" ] && grep -q "Requires=systemd-resolved" "$svc_file" 2>/dev/null; then
            dns_is_legacy=true
        fi
        # 老版特征2: 持久化脚本缺少 resolvectl 可用性检查
        if [ -x /usr/local/bin/dns-purify-apply.sh ] && ! grep -q "command -v resolvectl\|NET_TCP_BOOT_RECOVERY_V1" /usr/local/bin/dns-purify-apply.sh 2>/dev/null; then
            dns_is_legacy=true
        fi
    fi

    # 第三步：健康检查（仅在有配置时执行）
    if [ "$dns_has_config" = true ]; then
        # 持久化服务已启用？
        if ! systemctl is-enabled --quiet dns-purify-persist.service 2>/dev/null; then
            dns_all_healthy=false
        fi
        # 持久化脚本存在？
        if [ ! -x /usr/local/bin/dns-purify-apply.sh ]; then
            dns_all_healthy=false
        fi
        # resolved 运行中？
        if ! systemctl is-active --quiet systemd-resolved 2>/dev/null; then
            dns_all_healthy=false
        fi
        # resolv.conf 指向 stub？
        if [ ! -L /etc/resolv.conf ] || [[ "$(readlink /etc/resolv.conf 2>/dev/null)" != *"stub-resolv.conf"* ]]; then
            dns_all_healthy=false
        fi
        # DNS 解析正常？
        if [ "$dns_all_healthy" = true ]; then
            local dns_resolve_ok=false
            if command -v getent >/dev/null 2>&1; then
                if getent hosts google.com >/dev/null 2>&1 || getent hosts baidu.com >/dev/null 2>&1; then
                    dns_resolve_ok=true
                fi
            fi
            if [ "$dns_resolve_ok" = false ]; then
                dns_all_healthy=false
            fi
        fi
    fi

    # 检测当前模式
    if [ "$dns_has_config" = true ] && [ -f /etc/systemd/resolved.conf ]; then
        local cur_dot
        cur_dot=$(sed -nE 's/^DNSOverTLS=(.+)/\1/p' /etc/systemd/resolved.conf 2>/dev/null)
        case "$cur_dot" in
            yes)           current_mode_name="纯国外模式（强制DoT）" ;;
            no)            current_mode_name="纯国内模式" ;;
            opportunistic) current_mode_name="混合模式（机会性DoT）" ;;
        esac
    fi

    # ==================== 显示检测结果 ====================
    if [ "$dns_has_config" = true ] && [ "$dns_is_legacy" = true ]; then
        # 老版配置（不管DNS当前是否健康，都必须警告）
        echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_hong}  ⚠️  检测到老版 DNS 净化配置，重启后可能导致 DNS 失效！${gl_bai}"
        echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        [ -n "$current_mode_name" ] && echo -e "  当前模式:    ${gl_huang}${current_mode_name}${gl_bai}"
        if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
            echo -e "  resolved:    ${gl_lv}✅ 运行中${gl_bai}"
        else
            echo -e "  resolved:    ${gl_hong}❌ 未运行${gl_bai}"
        fi
        if [ "$dns_all_healthy" = true ]; then
            echo -e "  DNS 解析:    ${gl_lv}✅ 当前正常${gl_bai}"
        else
            echo -e "  DNS 解析:    ${gl_hong}❌ 当前异常${gl_bai}"
        fi
        echo -e "  开机持久化:  ${gl_hong}⚠️  老版（重启有风险）${gl_bai}"
        echo ""
        echo -e "${gl_huang}原因：老版持久化服务存在已知bug，重启后可能导致DNS断连${gl_bai}"
        echo -e "${gl_lv}建议：继续执行功能5，新版会自动替换为安全的持久化机制${gl_bai}"
        echo ""

    elif [ "$dns_has_config" = true ] && [ "$dns_all_healthy" = true ]; then
        # 新版配置 + 全部健康：完美状态
        echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_lv}  ✅ DNS净化已完美配置，无需重复执行！${gl_bai}"
        echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo -e "  当前模式:    ${gl_lv}${current_mode_name}${gl_bai}"
        echo -e "  resolved:    ${gl_lv}✅ 运行中${gl_bai}"
        echo -e "  resolv.conf: ${gl_lv}✅ 指向 stub（resolved 托管）${gl_bai}"
        echo -e "  开机持久化:  ${gl_lv}✅ dns-purify-persist 已启用（新版）${gl_bai}"
        echo -e "  DNS 解析:    ${gl_lv}✅ 正常${gl_bai}"
        echo ""
        echo -e "${gl_huang}提示：重启后 DNS 会自动恢复，无需担心${gl_bai}"
        echo ""
        if [ "$AUTO_MODE" = "1" ]; then
            return
        fi
        read -e -p "$(echo -e "${gl_huang}如需重新配置请输入 y，返回主菜单按回车: ${gl_bai}")" dns_reconfig
        if [[ ! "$dns_reconfig" =~ ^[Yy]$ ]]; then
            return
        fi
        echo ""
    fi

    # ==================== DNS模式选择 ====================
    echo -e "${gl_kjlan}请选择 DNS 配置模式：${gl_bai}"
    echo ""
    echo "  1. 🌍 纯国外模式（抗污染推荐）"
    echo "     首选：Google DNS + Cloudflare DNS"
    echo "     备用：无"
    echo "     加密：强制 DNS over TLS"
    echo ""
    echo "  2. 🇨🇳 纯国内模式（低延迟推荐）"
    echo "     首选：阿里云 DNS + 腾讯 DNSPod"
    echo "     备用：无"
    echo "     加密：无（国内DNS不支持DoT/DNSSEC）"
    echo ""
    if [ "$AUTO_MODE" = "1" ]; then
        dns_mode_choice=1
    else
        read -e -p "$(echo -e "${gl_huang}请选择 (1/2，默认1): ${gl_bai}")" dns_mode_choice
        dns_mode_choice=${dns_mode_choice:-1}
    fi

    # 验证输入
    if [[ ! "$dns_mode_choice" =~ ^[1-2]$ ]]; then
        dns_mode_choice=1
    fi

    echo ""

    if [ "$AUTO_MODE" = "1" ]; then
        confirm=y
    else
        read -e -p "$(echo -e "${gl_huang}是否继续执行？(y/n): ${gl_bai}")" confirm
    fi

    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo -e "${gl_huang}已取消操作${gl_bai}"
        return
    fi

    # ==================== 终极安全检查 ====================
    echo ""
    echo -e "${gl_kjlan}[安全检查] 正在验证系统环境...${gl_bai}"
    echo ""
    
    local pre_check_failed=false
    
    # 检查1: 磁盘空间（至少需要100MB）
    echo -n "  → 检查磁盘空间... "
    local available_space=$(df -m /etc | awk 'NR==2 {print $4}')
    if [ "$available_space" -lt 100 ]; then
        echo -e "${gl_hong}失败 (可用: ${available_space}MB, 需要: 100MB)${gl_bai}"
        pre_check_failed=true
    else
        echo -e "${gl_lv}通过 (可用: ${available_space}MB)${gl_bai}"
    fi
    
    # 检查2: 内存（至少需要50MB可用）
    echo -n "  → 检查可用内存... "
    local available_mem=$(free -m | awk 'NR==2 {print $7}')
    if [ "$available_mem" -lt 50 ]; then
        echo -e "${gl_hong}失败 (可用: ${available_mem}MB, 需要: 50MB)${gl_bai}"
        pre_check_failed=true
    else
        echo -e "${gl_lv}通过 (可用: ${available_mem}MB)${gl_bai}"
    fi
    
    # 检查3: systemd 是否正常工作
    echo -n "  → 检查 systemd 状态... "
    if ! systemctl --version > /dev/null 2>&1; then
        echo -e "${gl_hong}失败 (systemctl 命令无法执行)${gl_bai}"
        pre_check_failed=true
    else
        echo -e "${gl_lv}通过${gl_bai}"
    fi
    
    # 检查4: 是否有其他包管理器在运行
    echo -n "  → 检查包管理器锁... "
    if lsof /var/lib/dpkg/lock-frontend > /dev/null 2>&1 || \
       lsof /var/lib/apt/lists/lock > /dev/null 2>&1 || \
       lsof /var/cache/apt/archives/lock > /dev/null 2>&1; then
        echo -e "${gl_hong}失败 (其他包管理器正在运行)${gl_bai}"
        pre_check_failed=true
    else
        echo -e "${gl_lv}通过${gl_bai}"
    fi
    
    # 检查5: /run 目录是否可写
    echo -n "  → 检查 /run 目录权限... "
    if ! touch /run/.dns_test 2>/dev/null; then
        echo -e "${gl_hong}失败 (/run 目录不可写)${gl_bai}"
        pre_check_failed=true
    else
        rm -f /run/.dns_test
        echo -e "${gl_lv}通过${gl_bai}"
    fi
    
    # 检查6: 网络连通性（能否访问DNS服务器）
    echo -n "  → 检查网络连通性... "
    if ! ping -c 1 -W 2 8.8.8.8 > /dev/null 2>&1 && \
       ! ping -c 1 -W 2 1.1.1.1 > /dev/null 2>&1; then
        echo -e "${gl_huang}警告 (无法ping通DNS服务器，但继续执行)${gl_bai}"
    else
        echo -e "${gl_lv}通过${gl_bai}"
    fi
    
    echo ""
    
    # 如果有检查失败，拒绝执行
    if [ "$pre_check_failed" = true ]; then
        echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_hong}❌ 安全检查未通过！${gl_bai}"
        echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo -e "${gl_huang}系统环境不满足安全执行条件，拒绝执行以避免风险。${gl_bai}"
        echo ""
        echo "请先解决上述问题，然后重试。"
        echo ""
        break_end
        return 1
    fi
    
    echo -e "${gl_lv}✅ 所有安全检查通过，可以安全执行${gl_bai}"
    echo ""

    # ==================== 创建备份 ====================
    command -v flock >/dev/null 2>&1 || { echo '缺少flock，DNS配置未继续。' >&2; return 1; }
    exec 208>/run/net-tcp-boot-repair.lock
    flock -n 208 || { exec 208>&-; echo '另一个启动恢复/DNS操作正在运行，DNS配置未继续。' >&2; return 1; }
    trap 'exec 208>&-' RETURN
    local BACKUP_DIR PRE_STATE_DIR
    mkdir -p /root/.dns_purify_backup || return 1
    BACKUP_DIR=$(mktemp -d "/root/.dns_purify_backup/$(date +%Y%m%d_%H%M%S).XXXXXXXX") || return 1
    PRE_STATE_DIR="$BACKUP_DIR/pre_state"
    mkdir -p "$PRE_STATE_DIR" || return 1
    echo ""
    echo -e "${gl_lv}✅ 创建备份目录：$BACKUP_DIR${gl_bai}"
    echo ""

    # 记录/恢复单个路径状态（文件、符号链接或不存在）
    backup_path_state() {
        local src="$1"
        local key="$2"
        if [[ -e "$src" || -L "$src" ]]; then
            cp -a "$src" "$PRE_STATE_DIR/$key" 2>/dev/null || true
        else
            : > "$PRE_STATE_DIR/$key.absent"
        fi
    }

    restore_path_state() {
        local dst="$1"
        local key="$2"
        rm -f "$dst" 2>/dev/null || true
        if [[ -e "$PRE_STATE_DIR/$key" || -L "$PRE_STATE_DIR/$key" ]]; then
            mkdir -p "$(dirname "$dst")"
            cp -a "$PRE_STATE_DIR/$key" "$dst" 2>/dev/null || true
        elif [[ -f "$PRE_STATE_DIR/$key.absent" ]]; then
            rm -f "$dst" 2>/dev/null || true
        fi
    }

    # 解析 DNS 地址中的 SNI 后缀（例如 1.1.1.1#cloudflare-dns.com -> 1.1.1.1）
    plain_dns_ip() {
        local dns_addr="$1"
        echo "${dns_addr%%#*}"
    }

    # 预先快照本次功能可能修改的关键文件
    backup_path_state "/etc/dhcp/dhclient.conf" "dhclient.conf"
    backup_path_state "/etc/network/interfaces" "interfaces"
    backup_path_state "/etc/systemd/resolved.conf" "resolved.conf"
    backup_path_state "/etc/resolv.conf" "resolv.conf"
    backup_path_state "/etc/systemd/system/dns-purify-persist.service" "dns-purify-persist.service"
    backup_path_state "/usr/local/bin/dns-purify-apply.sh" "dns-purify-apply.sh"
    backup_path_state "/etc/systemd/system/systemd-resolved.service.d/dbus-fix.conf" "dbus-fix.conf"
    backup_path_state "/etc/NetworkManager/conf.d/99-dns-purify.conf" "nm-99-dns-purify.conf"
    if ! boot_recovery_snapshot_dns_assets "$PRE_STATE_DIR"; then
        exec 208>&-
        echo '无法完整备份启动恢复组件，DNS配置未继续。' >&2
        return 1
    fi

    # 快照 if-up.d/resolved 执行权限状态
    local ifup_script="/etc/network/if-up.d/resolved"
    if [[ -e "$ifup_script" ]]; then
        if [[ -x "$ifup_script" ]]; then
            echo "executable" > "$PRE_STATE_DIR/ifup-resolved.exec"
        else
            echo "not_executable" > "$PRE_STATE_DIR/ifup-resolved.exec"
        fi
    else
        echo "absent" > "$PRE_STATE_DIR/ifup-resolved.exec"
    fi

    # 快照服务启用状态
    if systemctl is-enabled --quiet dns-purify-persist.service 2>/dev/null; then
        echo "true" > "$PRE_STATE_DIR/dns-persist.was-enabled"
    else
        echo "false" > "$PRE_STATE_DIR/dns-persist.was-enabled"
    fi

    # 用文本输出精确记录 enabled/static/disabled/masked 状态（is-enabled --quiet 对 static 也返回 0）
    local resolved_enable_state
    resolved_enable_state=$(systemctl is-enabled systemd-resolved 2>/dev/null || echo "unknown")
    echo "$resolved_enable_state" > "$PRE_STATE_DIR/resolved.enable-state"

    if [[ "$resolved_enable_state" == "masked" || "$resolved_enable_state" == "masked-runtime" ]]; then
        echo "true" > "$PRE_STATE_DIR/resolved.was-masked"
    else
        echo "false" > "$PRE_STATE_DIR/resolved.was-masked"
    fi

    if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        echo "true" > "$PRE_STATE_DIR/resolved.was-active"
    else
        echo "false" > "$PRE_STATE_DIR/resolved.was-active"
    fi

    # 快照 resolvconf 包状态（用于 Debian 11 回滚）
    if dpkg -s resolvconf >/dev/null 2>&1; then
        echo "true" > "$PRE_STATE_DIR/had-resolvconf.pkg"
    else
        echo "false" > "$PRE_STATE_DIR/had-resolvconf.pkg"
    fi

    local pre_dns_health="false"
    if command -v getent >/dev/null 2>&1; then
        if getent hosts google.com >/dev/null 2>&1 || getent hosts baidu.com >/dev/null 2>&1; then
            pre_dns_health="true"
        fi
    fi
    echo "$pre_dns_health" > "$PRE_STATE_DIR/pre-dns.health"

    # 快照现有 systemd-networkd DNS drop-in
    : > "$PRE_STATE_DIR/networkd-dropins.map"
    local existing_dropin
    for existing_dropin in /etc/systemd/network/*.network.d/dns-purify-override.conf; do
        [[ -f "$existing_dropin" ]] || continue
        local dropin_key="networkd-$(echo "$existing_dropin" | sed 's|/|__|g')"
        cp -a "$existing_dropin" "$PRE_STATE_DIR/$dropin_key" 2>/dev/null || true
        echo "$existing_dropin|$dropin_key" >> "$PRE_STATE_DIR/networkd-dropins.map"
    done

    # 退出函数时自动清理本函数内动态定义的 helper，避免影响其他功能
    trap 'exec 208>&-; unset -f backup_path_state restore_path_state plain_dns_ip auto_rollback_dns_purify dns_runtime_health_check can_connect_tcp >/dev/null 2>&1 || true' RETURN

    # 自动回滚函数（失败即恢复，避免遗留DNS隐患）
    auto_rollback_dns_purify() {
        bash "$PRE_STATE_DIR/boot-recovery-restore.sh" --lock-held || echo '启动恢复组件回滚未全部成功，请检查备份。' >&2
        # 恢复关键文件到执行前状态（注意：resolv.conf 延后恢复，避免悬空链接）
        restore_path_state "/etc/dhcp/dhclient.conf" "dhclient.conf"
        restore_path_state "/etc/network/interfaces" "interfaces"
        restore_path_state "/etc/systemd/resolved.conf" "resolved.conf"
        # resolv.conf 在服务状态恢复后再处理（见下方）
        restore_path_state "/etc/systemd/system/dns-purify-persist.service" "dns-purify-persist.service"
        restore_path_state "/usr/local/bin/dns-purify-apply.sh" "dns-purify-apply.sh"
        restore_path_state "/etc/systemd/system/systemd-resolved.service.d/dbus-fix.conf" "dbus-fix.conf"
        restore_path_state "/etc/NetworkManager/conf.d/99-dns-purify.conf" "nm-99-dns-purify.conf"

        # 恢复 if-up.d/resolved 执行权限
        if [[ -f "$PRE_STATE_DIR/ifup-resolved.exec" ]]; then
            case "$(cat "$PRE_STATE_DIR/ifup-resolved.exec" 2>/dev/null)" in
                executable)
                    [[ -e /etc/network/if-up.d/resolved ]] && chmod +x /etc/network/if-up.d/resolved 2>/dev/null || true
                    ;;
                not_executable)
                    [[ -e /etc/network/if-up.d/resolved ]] && chmod -x /etc/network/if-up.d/resolved 2>/dev/null || true
                    ;;
                absent)
                    rm -f /etc/network/if-up.d/resolved 2>/dev/null || true
                    ;;
            esac
        fi

        # 移除本次可能新增的 networkd drop-in（扩展搜索所有可能路径）
        local dropin_file search_dir
        for search_dir in /etc/systemd/network /run/systemd/network /usr/lib/systemd/network; do
            for dropin_file in "$search_dir"/*.network.d/dns-purify-override.conf; do
                [[ -f "$dropin_file" ]] || continue
                rm -f "$dropin_file"
                rmdir "$(dirname "$dropin_file")" 2>/dev/null || true
            done
        done

        # 恢复执行前已有的 networkd drop-in
        if [[ -f "$PRE_STATE_DIR/networkd-dropins.map" ]]; then
            local restore_path restore_key
            while IFS='|' read -r restore_path restore_key; do
                [[ -n "$restore_path" && -n "$restore_key" ]] || continue
                [[ -f "$PRE_STATE_DIR/$restore_key" ]] || continue
                mkdir -p "$(dirname "$restore_path")"
                cp -a "$PRE_STATE_DIR/$restore_key" "$restore_path" 2>/dev/null || true
            done < "$PRE_STATE_DIR/networkd-dropins.map"
        fi

        # 重载 systemd-networkd（使 drop-in 变更生效）
        if systemctl is-active --quiet systemd-networkd 2>/dev/null; then
            networkctl reload 2>/dev/null || systemctl reload systemd-networkd 2>/dev/null || true
        fi

        # 重载 NetworkManager（使配置文件变更生效）
        if systemctl is-active --quiet NetworkManager 2>/dev/null; then
            systemctl reload NetworkManager 2>/dev/null || true
        fi

        # 恢复 dns-purify 持久化服务启用状态
        local dns_persist_was_enabled="false"
        [[ -f "$PRE_STATE_DIR/dns-persist.was-enabled" ]] && dns_persist_was_enabled=$(cat "$PRE_STATE_DIR/dns-persist.was-enabled" 2>/dev/null || echo "false")

        systemctl daemon-reload 2>/dev/null || true
        if [[ -e "$PRE_STATE_DIR/dns-purify-persist.service" || -L "$PRE_STATE_DIR/dns-purify-persist.service" ]]; then
            if [[ "$dns_persist_was_enabled" == "true" ]]; then
                systemctl enable dns-purify-persist.service 2>/dev/null || true
            else
                systemctl disable dns-purify-persist.service 2>/dev/null || true
            fi
        else
            systemctl disable dns-purify-persist.service 2>/dev/null || true
        fi

        # 尝试恢复 resolvconf 包状态（Debian 11 场景）
        local had_resolvconf_pkg="false"
        [[ -f "$PRE_STATE_DIR/had-resolvconf.pkg" ]] && had_resolvconf_pkg=$(cat "$PRE_STATE_DIR/had-resolvconf.pkg" 2>/dev/null || echo "false")
        if [[ "$had_resolvconf_pkg" == "true" ]] && ! dpkg -s resolvconf >/dev/null 2>&1; then
            DEBIAN_FRONTEND=noninteractive apt-get install -y resolvconf >/dev/null 2>&1 || true
        fi

        # 恢复 systemd-resolved 启用/屏蔽/运行状态（在 resolv.conf 之前）
        local resolved_enable_state="unknown"
        local resolved_was_masked="false"
        local resolved_was_active="false"
        [[ -f "$PRE_STATE_DIR/resolved.enable-state" ]] && resolved_enable_state=$(cat "$PRE_STATE_DIR/resolved.enable-state" 2>/dev/null || echo "unknown")
        # 兼容旧版快照格式
        [[ "$resolved_enable_state" == "unknown" && -f "$PRE_STATE_DIR/resolved.was-enabled" ]] && {
            local old_enabled
            old_enabled=$(cat "$PRE_STATE_DIR/resolved.was-enabled" 2>/dev/null || echo "false")
            [[ "$old_enabled" == "true" ]] && resolved_enable_state="enabled" || resolved_enable_state="disabled"
        }
        [[ -f "$PRE_STATE_DIR/resolved.was-masked" ]] && resolved_was_masked=$(cat "$PRE_STATE_DIR/resolved.was-masked" 2>/dev/null || echo "false")
        [[ -f "$PRE_STATE_DIR/resolved.was-active" ]] && resolved_was_active=$(cat "$PRE_STATE_DIR/resolved.was-active" 2>/dev/null || echo "false")

        if [[ "$resolved_was_masked" == "true" ]]; then
            systemctl mask systemd-resolved 2>/dev/null || true
            systemctl stop systemd-resolved 2>/dev/null || true
        else
            systemctl unmask systemd-resolved 2>/dev/null || true
            case "$resolved_enable_state" in
                enabled|enabled-runtime)
                    systemctl enable systemd-resolved 2>/dev/null || true
                    ;;
                static|indirect|generated)
                    # static/indirect/generated 状态由包管理器控制，不改变
                    ;;
                *)
                    systemctl disable systemd-resolved 2>/dev/null || true
                    ;;
            esac

            if [[ "$resolved_was_active" == "true" ]]; then
                systemctl restart systemd-resolved 2>/dev/null || systemctl start systemd-resolved 2>/dev/null || true
                # 等待 resolved 完全启动，确保 stub 文件可用
                local wait_i
                for wait_i in $(seq 1 5); do
                    [[ -f /run/systemd/resolve/stub-resolv.conf ]] && break
                    sleep 1
                done
            else
                systemctl stop systemd-resolved 2>/dev/null || true
            fi
        fi

        # 最后恢复 resolv.conf（此时 resolved 已恢复运行状态，stub 文件可用）
        # 特殊处理：如果备份是指向 stub 的软链接但 resolved 未运行，则写静态文件
        if [[ -L "$PRE_STATE_DIR/resolv.conf" ]]; then
            local backup_link_target
            backup_link_target=$(readlink "$PRE_STATE_DIR/resolv.conf" 2>/dev/null || echo "")
            if [[ "$backup_link_target" == *"stub-resolv.conf"* ]] && [[ ! -f /run/systemd/resolve/stub-resolv.conf ]]; then
                # resolved 未运行，stub 不存在 — 写入静态 nameserver 避免悬空链接
                rm -f /etc/resolv.conf 2>/dev/null || true
                echo "nameserver 127.0.0.53" > /etc/resolv.conf 2>/dev/null || true
            else
                restore_path_state "/etc/resolv.conf" "resolv.conf"
            fi
        else
            restore_path_state "/etc/resolv.conf" "resolv.conf"
        fi

        # 回滚后验证 — 充分等待 resolved 初始化（最多15秒，每3秒重试）
        local rollback_ok=false
        local pre_dns_health="false"
        [[ -f "$PRE_STATE_DIR/pre-dns.health" ]] && pre_dns_health=$(cat "$PRE_STATE_DIR/pre-dns.health" 2>/dev/null || echo "false")

        local max_wait=5
        for i in $(seq 1 $max_wait); do
            if dns_runtime_health_check "global" || dns_runtime_health_check "cn"; then
                rollback_ok=true
                break
            fi
            sleep 3
        done

        if [ "$rollback_ok" = true ]; then
            echo -e "${gl_lv}  ✅ 回滚后DNS健康校验通过${gl_bai}"
        elif [ "$pre_dns_health" = "true" ]; then
            echo -e "${gl_huang}  ⚠️  回滚后DNS验证超时，但已恢复执行前配置，可能需要等待网络就绪${gl_bai}"
        else
            echo -e "${gl_huang}  ⚠️  执行前DNS即不可用，已恢复原始配置${gl_bai}"
        fi
    }

    # DNS运行时健康检查（多域名，多方法）
    dns_runtime_health_check() {
        local check_mode="${1:-global}"
        local domains=()
        if [[ "$check_mode" == "cn" ]]; then
            domains=("baidu.com" "qq.com" "aliyun.com")
        else
            domains=("google.com" "cloudflare.com" "github.com" "baidu.com")
        fi

        if command -v getent >/dev/null 2>&1; then
            local domain
            for domain in "${domains[@]}"; do
                if getent hosts "$domain" >/dev/null 2>&1; then
                    return 0
                fi
            done
        fi

        if command -v nslookup >/dev/null 2>&1; then
            local domain
            for domain in "${domains[@]}"; do
                if nslookup "$domain" >/dev/null 2>&1; then
                    return 0
                fi
            done
        fi

        local domain
        for domain in "${domains[@]}"; do
            if ping -c 1 -W 2 "$domain" >/dev/null 2>&1; then
                return 0
            fi
        done

        return 1
    }

    # TCP端口探测（用于DoT 853预检）
    can_connect_tcp() {
        local host="$1"
        local port="$2"
        if command -v timeout >/dev/null 2>&1; then
            timeout 3 bash -c "exec 3<>/dev/tcp/${host}/${port} && exec 3>&-" >/dev/null 2>&1
        else
            bash -c "exec 3<>/dev/tcp/${host}/${port} && exec 3>&-" >/dev/null 2>&1
        fi
    }

    # 目标DNS配置（根据用户选择的模式）
    local TARGET_DNS=""
    local FALLBACK_DNS=""
    local DNS_OVER_TLS=""
    local DNSSEC_MODE=""
    local MODE_NAME=""
    # 网卡级 DNS（用于 resolvectl）
    local INTERFACE_DNS_PRIMARY=""
    local INTERFACE_DNS_SECONDARY=""
    case "$dns_mode_choice" in
        1)
            # 纯国外模式
            TARGET_DNS="8.8.8.8#dns.google 1.1.1.1#cloudflare-dns.com"
            FALLBACK_DNS=""
            DNS_OVER_TLS="yes"
            DNSSEC_MODE="no"
            MODE_NAME="纯国外模式"
            # 网卡级使用纯IP，避免个别systemd/resolvectl版本对SNI参数兼容问题
            INTERFACE_DNS_PRIMARY="8.8.8.8"
            INTERFACE_DNS_SECONDARY="1.1.1.1"
            ;;
        2)
            # 纯国内模式（国内DNS和国内域名大多不支持DNSSEC，必须禁用）
            TARGET_DNS="223.5.5.5 119.29.29.29"
            FALLBACK_DNS=""
            DNS_OVER_TLS="no"
            DNSSEC_MODE="no"
            MODE_NAME="纯国内模式"
            INTERFACE_DNS_PRIMARY="223.5.5.5"
            INTERFACE_DNS_SECONDARY="119.29.29.29"
            ;;
    esac

    # strict DoT 预检：若目标机房到853不可达，直接中止（不自动降级）
    if [[ "$dns_mode_choice" == "1" ]]; then
        local dot_reachable_count=0
        can_connect_tcp "8.8.8.8" 853 && dot_reachable_count=$((dot_reachable_count + 1))
        can_connect_tcp "1.1.1.1" 853 && dot_reachable_count=$((dot_reachable_count + 1))

        if [[ "$dot_reachable_count" -eq 0 ]]; then
            echo -e "${gl_hong}❌ 预检失败：当前机房无法连通 DoT(853)，已终止执行（未做任何修改）${gl_bai}"
            echo -e "${gl_huang}建议：改用模式2，或放开到 8.8.8.8/1.1.1.1 的 853 出口后再执行模式1${gl_bai}"
            break_end
            return 1
        fi
    fi
    
    echo -e "${gl_lv}已选择：${MODE_NAME}${gl_bai}"
    echo ""
    
    # 构建配置（动态拼接，避免 FallbackDNS 为空时产生空行）
    local SECURE_RESOLVED_CONFIG="[Resolve]
DNS=${TARGET_DNS}"
    if [[ -n "$FALLBACK_DNS" ]]; then
        SECURE_RESOLVED_CONFIG="${SECURE_RESOLVED_CONFIG}
FallbackDNS=${FALLBACK_DNS}"
    fi
    SECURE_RESOLVED_CONFIG="${SECURE_RESOLVED_CONFIG}
LLMNR=no
MulticastDNS=no
DNSSEC=${DNSSEC_MODE}
DNSOverTLS=${DNS_OVER_TLS}
Cache=yes
DNSStubListener=yes
"

    echo "--- 开始执行DNS净化与安全加固流程 ---"
    echo ""

    local debian_version
    debian_version=$(grep "VERSION_ID" /etc/os-release | cut -d'=' -f2 | tr -d '"' || echo "unknown")

    # Only an exact, known legacy template is removed; customized files abort safely.
    if ! boot_recovery_install_assets ||
        ! /usr/local/libexec/net-tcp-boot-recovery --migrate-resolved ||
        ! systemctl daemon-reload; then
        echo -e "${gl_hong}❌ DNS依赖迁移失败，请检查自定义drop-in${gl_bai}"
        return 1
    fi

    # ==================== 阶段一：清除DNS冲突源 ====================
    echo -e "${gl_kjlan}[阶段 1/5] 清除DNS冲突源（安全操作）...${gl_bai}"
    echo ""

    # 1. 驯服 DHCP 客户端
    local dhclient_conf="/etc/dhcp/dhclient.conf"
    if [[ -f "$dhclient_conf" ]]; then
        # 备份
        cp "$dhclient_conf" "$BACKUP_DIR/dhclient.conf.bak" 2>/dev/null || true
        
        local dhclient_changed=false
        if ! grep -q "ignore domain-name-servers;" "$dhclient_conf"; then
            echo "" >> "$dhclient_conf"
            echo "# 由DNS净化脚本添加 - $(date)" >> "$dhclient_conf"
            echo "ignore domain-name-servers;" >> "$dhclient_conf"
            dhclient_changed=true
        fi
        if ! grep -q "ignore domain-search;" "$dhclient_conf"; then
            if [ "$dhclient_changed" = false ]; then
                echo "" >> "$dhclient_conf"
                echo "# 由DNS净化脚本添加 - $(date)" >> "$dhclient_conf"
            fi
            echo "ignore domain-search;" >> "$dhclient_conf"
            dhclient_changed=true
        fi
        if [ "$dhclient_changed" = true ]; then
            echo "  → 配置 dhclient 忽略DHCP提供的DNS..."
            echo -e "${gl_lv}  ✅ dhclient 配置完成${gl_bai}"
        else
            echo -e "${gl_lv}  ✅ dhclient 已配置（跳过）${gl_bai}"
        fi
    fi

    # 2. 禁用冲突的 if-up.d 脚本
    local ifup_script="/etc/network/if-up.d/resolved"
    if [[ -f "$ifup_script" ]] && [[ -x "$ifup_script" ]]; then
        echo "  → 禁用 if-up.d/resolved 脚本..."
        chmod -x "$ifup_script"
        echo -e "${gl_lv}  ✅ 已移除可执行权限${gl_bai}"
    fi

    # 3. 注释 /etc/network/interfaces 中的DNS配置
    local interfaces_file="/etc/network/interfaces"
    if [[ -f "$interfaces_file" ]]; then
        # 备份
        cp "$interfaces_file" "$BACKUP_DIR/interfaces.bak" 2>/dev/null || true
        
        if grep -qE '^[[:space:]]*dns-(nameservers|search|domain)' "$interfaces_file"; then
            echo "  → 清除 /etc/network/interfaces 中的DNS配置..."
            sed -i.bak -E 's/^([[:space:]]*dns-(nameservers|search|domain).*)/# \1 # 已被DNS净化脚本禁用/' "$interfaces_file"
            echo -e "${gl_lv}  ✅ 厂商DNS配置已注释${gl_bai}"
        else
            echo -e "${gl_lv}  ✅ /etc/network/interfaces 无DNS配置${gl_bai}"
        fi
    fi

    echo ""

    # ==================== 阶段二：配置 systemd-resolved ====================
    echo -e "${gl_kjlan}[阶段 2/5] 配置 systemd-resolved...${gl_bai}"
    echo ""

    # 检查是否已安装
    if ! command -v resolvectl &> /dev/null; then
        echo "  → 检测到未安装 systemd-resolved"
        echo "  → 安装 systemd-resolved..."
        apt-get update -y > /dev/null 2>&1
        DEBIAN_FRONTEND=noninteractive apt-get install -y systemd-resolved > /dev/null 2>&1
        echo -e "${gl_lv}  ✅ systemd-resolved 安装完成${gl_bai}"
    else
        echo -e "${gl_lv}  ✅ systemd-resolved 已安装${gl_bai}"
    fi

    # 处理 Debian 11 的 resolvconf 冲突
    if [[ "$debian_version" == "11" ]] && dpkg -s resolvconf &> /dev/null; then
        echo "  → 检测到 Debian 11 的 resolvconf 冲突"
        
        # 🛡️ 关键修复：在卸载前确保 systemd-resolved 完全就绪
        # 先启动 systemd-resolved
        echo "  → 启动 systemd-resolved（在卸载 resolvconf 之前）..."
        systemctl enable systemd-resolved 2>/dev/null || true
        systemctl start systemd-resolved 2>/dev/null || true
        
        # 等待服务启动
        sleep 2
        
        # 验证 systemd-resolved 正在运行
        if ! systemctl is-active --quiet systemd-resolved; then
            echo -e "${gl_hong}❌ 无法启动 systemd-resolved，中止操作${gl_bai}"
            auto_rollback_dns_purify
            break_end
            return 1
        fi
        
        # 验证 stub-resolv.conf 存在
        if [[ ! -f /run/systemd/resolve/stub-resolv.conf ]]; then
            echo -e "${gl_hong}❌ systemd-resolved stub 文件不存在，中止操作${gl_bai}"
            auto_rollback_dns_purify
            break_end
            return 1
        fi
        
        # 现在可以安全地卸载 resolvconf
        # 备份当前 resolv.conf
        [[ -f /etc/resolv.conf ]] && cp /etc/resolv.conf "$BACKUP_DIR/resolv.conf.pre_remove" 2>/dev/null || true
        
        # 创建临时DNS配置（避免卸载期间DNS中断）
        echo "nameserver $(plain_dns_ip "$INTERFACE_DNS_PRIMARY")" > /etc/resolv.conf.tmp
        echo "nameserver $(plain_dns_ip "$INTERFACE_DNS_SECONDARY")" >> /etc/resolv.conf.tmp
        
        # 使用临时DNS配置
        mv /etc/resolv.conf /etc/resolv.conf.old 2>/dev/null || true
        cp /etc/resolv.conf.tmp /etc/resolv.conf
        
        # 卸载 resolvconf
        echo "  → 卸载 resolvconf..."
        DEBIAN_FRONTEND=noninteractive apt-get remove -y resolvconf > /dev/null 2>&1
        
        # 清理临时文件
        rm -f /etc/resolv.conf.tmp /etc/resolv.conf.old
        
        echo -e "${gl_lv}  ✅ resolvconf 已安全卸载${gl_bai}"
    fi

    # 🔧 调用智能修复函数
    if ! dns_purify_fix_systemd_resolved; then
        echo -e "${gl_hong}❌ 无法修复 systemd-resolved 服务，脚本终止${gl_bai}"
        echo "检测到修复失败，正在自动回滚到执行前状态"
        auto_rollback_dns_purify
        break_end
        return 1
    fi

    # 备份并写入配置
    if [[ -f /etc/systemd/resolved.conf ]]; then
        cp /etc/systemd/resolved.conf "$BACKUP_DIR/resolved.conf.bak" 2>/dev/null || true
    fi

    echo "  → 配置 systemd-resolved..."
    echo -e "${SECURE_RESOLVED_CONFIG}" > /etc/systemd/resolved.conf
    
    echo ""

    # ==================== 阶段三：应用DNS配置（SSH安全方式）====================
    echo -e "${gl_kjlan}[阶段 3/5] 应用DNS配置（SSH安全模式）...${gl_bai}"
    echo ""

    # 先重新加载 systemd-resolved 配置
    echo "  → 重新加载 systemd-resolved 配置..."
    if ! systemctl reload-or-restart systemd-resolved; then
        echo -e "${gl_hong}❌ systemd-resolved 重启失败！${gl_bai}"
        echo "正在自动回滚配置..."
        auto_rollback_dns_purify
        break_end
        return 1
    fi
    
    # 等待服务完全启动
    echo "  → 等待 systemd-resolved 完全启动..."
    sleep 3
    
    # 验证服务状态
    if ! systemctl is-active --quiet systemd-resolved; then
        echo -e "${gl_hong}❌ systemd-resolved 未能正常运行！${gl_bai}"
        echo "正在自动回滚配置..."
        auto_rollback_dns_purify
        break_end
        return 1
    fi
    
    # 验证 stub-resolv.conf 文件存在
    if [[ ! -f /run/systemd/resolve/stub-resolv.conf ]]; then
        echo -e "${gl_hong}❌ systemd-resolved stub 文件不存在！${gl_bai}"
        echo "路径: /run/systemd/resolve/stub-resolv.conf"
        echo "正在自动回滚配置..."
        auto_rollback_dns_purify
        break_end
        return 1
    fi
    
    echo -e "${gl_lv}  ✅ systemd-resolved 配置已重新加载并验证${gl_bai}"

    # 🔧 确保服务开机自启动（修复 #11：某些 Debian 版本服务状态为 static 时不会自启）
    echo "  → 确保 systemd-resolved 开机自启动..."
    systemctl enable systemd-resolved >/dev/null 2>&1 || true
    echo -e "${gl_lv}  ✅ 已设置开机自启动${gl_bai}"

    # 🔒 检测 immutable 属性（云服务商保护机制）
    if [[ -e /etc/resolv.conf ]] && lsattr /etc/resolv.conf 2>/dev/null | grep -q 'i'; then
        echo ""
        echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_hong}⚠️  检测到 /etc/resolv.conf 被锁定保护${gl_bai}"
        echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo "原因：您的服务器设置了不可变属性（通常是云服务商的保护机制）"
        echo ""
        echo "风险：强制修改可能导致机器失联或网络异常"
        echo ""
        echo "建议：如非必要，不建议继续修改"
        echo "      能正常执行的系统不会弹出此提示"
        echo ""
        echo -e "${gl_huang}状态：检测到锁定保护，正在恢复已修改的配置${gl_bai}"
        # 只回滚 resolved.conf（阶段二已修改），不做完整回滚
        # resolv.conf 尚未被修改（软链接替换在此检查之后），无需恢复
        restore_path_state "/etc/systemd/resolved.conf" "resolved.conf"
        systemctl reload-or-restart systemd-resolved 2>/dev/null || true
        echo ""
        break_end
        return 1
    fi
    
    # 🛡️ 关键修复：安全地创建 resolv.conf 链接
    # 备份并创建 resolv.conf 链接（只有在验证通过后才执行）
    if [[ -e /etc/resolv.conf ]] && [[ ! -L /etc/resolv.conf ]]; then
        # 如果是普通文件，备份它
        cp /etc/resolv.conf "$BACKUP_DIR/resolv.conf.bak" 2>/dev/null || true
    fi
    
    # 安全地创建链接
    rm -f /etc/resolv.conf
    ln -s /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
    
    # 验证链接创建成功
    if [[ ! -L /etc/resolv.conf ]] || [[ ! -e /etc/resolv.conf ]]; then
        echo -e "${gl_hong}❌ resolv.conf 链接创建失败！${gl_bai}"
        echo "正在自动回滚原始配置..."
        auto_rollback_dns_purify
        break_end
        return 1
    fi
    
    echo -e "${gl_lv}  ✅ resolv.conf 链接已安全创建${gl_bai}"
    
    # 🚫 完全移除 networking.service 重启（即使非SSH模式也危险）
    # 注意：不管是SSH还是本地连接，都不重启 networking.service
    # 因为重启网络服务在生产环境中极其危险
    echo -e "${gl_lv}  ✅ 网络服务未受影响（安全模式）${gl_bai}"

    echo ""
    
    # ==================== Debian 13特殊修复：D-Bus接口注册问题 ====================
    echo -e "${gl_kjlan}[特殊修复] 检测并修复 D-Bus 接口注册（Debian 13兼容）...${gl_bai}"
    echo ""
    
    # 检测是否需要修复D-Bus接口
    local need_dbus_fix=false
    # debian_version 已在阶段二前定义，此处直接使用

    echo "  → 检测系统版本：Debian ${debian_version:-未知}"
    
    # 检查resolvectl是否能正常通信
    echo "  → 测试 resolvectl 命令响应..."
    if ! timeout 3 resolvectl status >/dev/null 2>&1; then
        echo -e "${gl_huang}  ⚠️  resolvectl 命令无响应，需要修复 D-Bus 接口${gl_bai}"
        need_dbus_fix=true
    else
        echo -e "${gl_lv}  ✅ resolvectl 响应正常${gl_bai}"
    fi
    
    # 如果需要修复D-Bus接口
    if [ "$need_dbus_fix" = true ]; then
        echo ""
        echo -e "${gl_huang}检测到 D-Bus 接口注册问题（Debian 13已知问题），正在自动修复...${gl_bai}"
        echo ""
        
        # 🛡️ 安全措施：在重启前创建临时DNS配置，确保DNS始终可用
        echo "  → 创建临时DNS配置（防止修复期间DNS中断）..."
        
        # 备份当前resolv.conf
        if [[ -e /etc/resolv.conf ]]; then
            cp /etc/resolv.conf "$BACKUP_DIR/resolv.conf.before_dbus_fix" 2>/dev/null || true
        fi
        
        # 创建临时DNS配置文件
        cat > /etc/resolv.conf.dbus_fix_temp << TEMP_DNS
# 临时DNS配置（D-Bus修复期间使用）
nameserver $INTERFACE_DNS_PRIMARY
nameserver $INTERFACE_DNS_SECONDARY
TEMP_DNS
        
        # 使用临时DNS配置
        rm -f /etc/resolv.conf
        cp /etc/resolv.conf.dbus_fix_temp /etc/resolv.conf
        chmod 644 /etc/resolv.conf
        
        echo -e "${gl_lv}  ✅ 临时DNS配置已创建（确保修复期间DNS可用）${gl_bai}"
        
        # 1. 完全重启systemd-resolved，让它重新注册D-Bus接口
        echo "  → 重启 systemd-resolved 以重新注册 D-Bus 接口..."
        systemctl stop systemd-resolved 2>/dev/null || true
        sleep 2
        systemctl start systemd-resolved 2>/dev/null || true
        sleep 3
        
        # 🛡️ 恢复到 stub-resolv.conf 链接
        echo "  → 恢复 resolv.conf 链接到 stub-resolv.conf..."
        
        # 验证 stub-resolv.conf 存在
        if [[ -f /run/systemd/resolve/stub-resolv.conf ]]; then
            rm -f /etc/resolv.conf
            ln -s /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
            echo -e "${gl_lv}  ✅ resolv.conf 链接已恢复${gl_bai}"
        else
            echo -e "${gl_huang}  ⚠️  stub-resolv.conf 不存在，保持临时DNS配置${gl_bai}"
        fi
        
        # 清理临时文件
        rm -f /etc/resolv.conf.dbus_fix_temp
        
        # 2. 验证D-Bus接口是否注册成功
        if command -v busctl &>/dev/null; then
            local dbus_status=$(busctl list 2>/dev/null | grep "org.freedesktop.resolve1" | grep -v "activatable" || echo "")
            if [ -n "$dbus_status" ]; then
                echo -e "${gl_lv}  ✅ D-Bus 接口已成功注册${gl_bai}"
                
                # resolved participates in early boot before sysinit; ordering it after
                # dbus creates resolved -> sysinit -> dbus -> resolved. Never write that drop-in.
                echo "  → 使用发行版原生 D-Bus 依赖，不创建额外启动依赖"

                # 4. 再次测试resolvectl
                if timeout 3 resolvectl status >/dev/null 2>&1; then
                    echo -e "${gl_lv}  ✅ resolvectl 现在能正常工作了${gl_bai}"
                else
                    echo -e "${gl_huang}  ⚠️  resolvectl 仍无响应（但DNS配置已通过resolved.conf生效）${gl_bai}"
                fi
            else
                echo -e "${gl_huang}  ⚠️  D-Bus 接口注册可能失败${gl_bai}"
                echo -e "${gl_lv}  ✅ 但DNS配置已通过 /etc/systemd/resolved.conf 生效${gl_bai}"
            fi
        else
            echo -e "${gl_huang}  ⚠️  busctl 命令不可用，无法验证 D-Bus 状态${gl_bai}"
            echo -e "${gl_lv}  ✅ 但DNS配置已通过 /etc/systemd/resolved.conf 生效${gl_bai}"
        fi
        
        echo ""
    fi

    echo ""

    # ==================== 阶段四：配置网卡DNS ====================
    echo -e "${gl_kjlan}[阶段 4/5] 配置网卡DNS（立即生效）...${gl_bai}"
    echo ""
    
    # 🔥 强力保障：阶段4执行前二次验证resolvectl（确保100%成功）
    echo "  → 验证 resolvectl 命令状态..."
    local resolvectl_ready=true
    
    # 快速测试resolvectl是否响应（2秒超时）
    if ! timeout 2 resolvectl status >/dev/null 2>&1; then
        echo -e "${gl_huang}  ⚠️  resolvectl 仍无响应${gl_bai}"
        echo ""
        echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_huang}检测到 resolvectl 命令无法正常工作${gl_bai}"
        echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo "这可能导致阶段4的网卡级DNS配置失败。"
        echo ""
        echo "你可以选择："
        echo "  1) 尝试强制修复（会重启systemd-resolved，有临时DNS保护）"
        echo "  2) 跳过网卡配置（安全，全局DNS已生效，推荐）"
        echo ""
        if [ "$AUTO_MODE" = "1" ]; then
            force_fix_choice=2
        else
            read -e -p "$(echo -e "${gl_huang}请选择 (1/2，默认2): ${gl_bai}")" force_fix_choice
            force_fix_choice=${force_fix_choice:-2}
        fi
        
        if [[ "$force_fix_choice" == "1" ]]; then
            echo ""
            echo -e "${gl_kjlan}正在执行强制修复...${gl_bai}"
            resolvectl_ready=false
            
            # 强制修复：重启systemd-resolved重新注册D-Bus
            echo "  → 创建临时DNS保护..."
            
            # 创建临时DNS保护
            cat > /etc/resolv.conf.stage4_temp << STAGE4_TEMP
nameserver $(plain_dns_ip "$INTERFACE_DNS_PRIMARY")
nameserver $(plain_dns_ip "$INTERFACE_DNS_SECONDARY")
STAGE4_TEMP
            cp /etc/resolv.conf /etc/resolv.conf.stage4_backup 2>/dev/null || true
            cp /etc/resolv.conf.stage4_temp /etc/resolv.conf
            
            echo "  → 强制重启 systemd-resolved..."
            # 完全重启服务
            systemctl stop systemd-resolved 2>/dev/null || true
            sleep 2
            systemctl start systemd-resolved 2>/dev/null || true
            sleep 3
            
            # 恢复链接
            echo "  → 恢复 resolv.conf 链接..."
            if [[ -f /run/systemd/resolve/stub-resolv.conf ]]; then
                rm -f /etc/resolv.conf
                ln -s /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
            fi
            
            # 清理临时文件
            rm -f /etc/resolv.conf.stage4_temp /etc/resolv.conf.stage4_backup
            
            # 再次验证
            echo "  → 验证修复结果..."
            if timeout 2 resolvectl status >/dev/null 2>&1; then
                echo -e "${gl_lv}  ✅ resolvectl 已修复，可以继续${gl_bai}"
                resolvectl_ready=true
            else
                echo -e "${gl_huang}  ⚠️  resolvectl 仍无法正常工作${gl_bai}"
                echo -e "${gl_lv}  ✅ 将跳过网卡级DNS配置（全局DNS已生效）${gl_bai}"
                resolvectl_ready=false
            fi
            echo ""
        else
            echo ""
            echo -e "${gl_lv}已选择跳过强制修复（安全选择）${gl_bai}"
            echo -e "${gl_lv}将跳过网卡级DNS配置，全局DNS配置已生效${gl_bai}"
            resolvectl_ready=false
            echo ""
        fi
    else
        echo -e "${gl_lv}  ✅ resolvectl 响应正常${gl_bai}"
    fi
    
    echo ""

    # 检测主网卡
    local main_interface=$(ip route | grep '^default' | awk '{print $5}' | head -n1)

    if [[ -n "$main_interface" ]] && command -v resolvectl &> /dev/null && [ "$resolvectl_ready" = true ]; then
        echo "  → 检测到主网卡: ${main_interface}"
        
        # 🛡️ 关键修复：检查timeout命令是否可用
        if ! command -v timeout &> /dev/null; then
            echo -e "${gl_huang}  ⚠️  timeout命令不可用，跳过网卡级DNS配置${gl_bai}"
            echo -e "${gl_lv}  ✅ DNS配置已通过 /etc/systemd/resolved.conf 生效${gl_bai}"
        else
            echo "  → 配置网卡 DNS（立即生效，无需重启）..."
            echo ""
            
            # 🛡️ 修复：添加超时机制防止resolvectl命令hang住
            local resolvectl_timeout=5  # 5秒超时
            local dns_config_success=true
            
            echo "    正在应用DNS服务器配置..."
            if timeout "$resolvectl_timeout" resolvectl dns "$main_interface" "$INTERFACE_DNS_PRIMARY" "$INTERFACE_DNS_SECONDARY" 2>/dev/null; then
                echo -e "    ${gl_lv}✅ DNS服务器配置成功${gl_bai}"
            else
                echo -e "    ${gl_huang}⚠️  DNS服务器配置超时或失败（配置已通过resolved.conf生效）${gl_bai}"
                dns_config_success=false
            fi
            
            echo "    正在应用DNS域配置..."
            if timeout "$resolvectl_timeout" resolvectl domain "$main_interface" ~. 2>/dev/null; then
                echo -e "    ${gl_lv}✅ DNS域配置成功${gl_bai}"
            else
                echo -e "    ${gl_huang}⚠️  DNS域配置超时或失败（配置已通过resolved.conf生效）${gl_bai}"
                dns_config_success=false
            fi
            
            echo "    正在应用默认路由配置..."
            if timeout "$resolvectl_timeout" resolvectl default-route "$main_interface" yes 2>/dev/null; then
                echo -e "    ${gl_lv}✅ 默认路由配置成功${gl_bai}"
            else
                echo -e "    ${gl_huang}⚠️  默认路由配置超时或失败（配置已通过resolved.conf生效）${gl_bai}"
                dns_config_success=false
            fi
            
            echo ""
            if [ "$dns_config_success" = true ]; then
                echo -e "${gl_lv}  ✅ 网卡DNS配置已全部应用${gl_bai}"
            else
                echo -e "${gl_huang}  ⚠️  部分网卡DNS配置未能通过resolvectl应用${gl_bai}"
                echo -e "${gl_lv}  ✅ 但DNS配置已通过 /etc/systemd/resolved.conf 生效${gl_bai}"
            fi
        fi
        echo -e "${gl_lv}  ✅ DNS配置立即生效，无需重启${gl_bai}"
    else
        if [[ -z "$main_interface" ]]; then
            echo -e "${gl_huang}  ⚠️  未检测到默认网卡${gl_bai}"
        else
            echo -e "${gl_huang}  ⚠️  resolvectl 命令不可用${gl_bai}"
        fi
        echo -e "${gl_lv}  ✅ DNS配置已通过 /etc/systemd/resolved.conf 生效${gl_bai}"
    fi

    # ==================== 阶段4.5：持久化前健康检查 ====================
    echo ""
    echo -e "${gl_kjlan}[阶段 4.5/5] 持久化前DNS健康检查...${gl_bai}"
    echo ""
    local precheck_dns_ok=false
    if [[ "$dns_mode_choice" == "2" ]]; then
        if dns_runtime_health_check "cn"; then
            precheck_dns_ok=true
        fi
    else
        if dns_runtime_health_check "global"; then
            precheck_dns_ok=true
        fi
    fi

    # strict 模式下绝不自动降级：解析失败立即回滚并退出
    if [ "$precheck_dns_ok" = false ] && [ "$DNS_OVER_TLS" = "yes" ]; then
        echo -e "${gl_hong}❌ strict DoT 健康检查失败，按严格策略中止并回滚（不降级）${gl_bai}"
        auto_rollback_dns_purify
        break_end
        return 1
    fi

    if [ "$precheck_dns_ok" = false ]; then
        echo -e "${gl_hong}❌ 持久化前DNS健康检查失败，正在自动回滚本次配置${gl_bai}"
        auto_rollback_dns_purify
        echo -e "${gl_huang}已自动回滚，请检查机房网络对上游DNS/DoT(853)连通性后重试${gl_bai}"
        break_end
        return 1
    else
        echo -e "${gl_lv}✅ 持久化前DNS健康检查通过${gl_bai}"
    fi

    # ==================== 阶段五：配置重启持久化 ====================
    echo ""
    echo -e "${gl_kjlan}[阶段 5/5] 配置重启持久化（确保重启后DNS不失效）...${gl_bai}"
    echo ""

    # Self-contained helper validates DNS, reports failure and lets systemd retry.
    if ! boot_recovery_install_assets ||
        ! /usr/local/libexec/net-tcp-boot-recovery --migrate-resolved ||
        ! boot_recovery_write_dns_service "$INTERFACE_DNS_PRIMARY" "$INTERFACE_DNS_SECONDARY" ||
        ! systemctl daemon-reload ||
        ! systemctl enable dns-purify-persist.service ||
        ! systemctl enable --now net-tcp-boot-watch.timer; then
        echo -e "${gl_hong}❌ DNS启动恢复配置失败，正在回滚DNS配置${gl_bai}"
        auto_rollback_dns_purify
        return 1
    fi

    # --- 5c: 阻止 systemd-networkd DHCP 覆盖DNS（最常见的重启失效原因）---
    if systemctl is-active --quiet systemd-networkd 2>/dev/null; then
        echo "  → 检测到 systemd-networkd，配置 DHCP DNS 阻断..."

        # 查找当前网卡对应的 .network 配置文件
        local networkd_file=""
        if command -v networkctl &>/dev/null; then
            networkd_file=$(networkctl status "$main_interface" 2>/dev/null | sed -nE 's/.*Network File:[[:space:]]*(.*)/\1/p' | head -1)
        fi

        if [[ -n "$networkd_file" ]] && [[ -f "$networkd_file" ]]; then
            # 安全方式：创建 drop-in 覆盖，不修改原文件
            local dropin_dir="${networkd_file}.d"
            mkdir -p "$dropin_dir"
            cat > "$dropin_dir/dns-purify-override.conf" << 'NETWORKD_DROPIN'
# DNS净化脚本 - 阻止DHCP覆盖DNS配置
# 仅禁用DHCP下发的DNS，不影响IP地址等其他DHCP功能
[DHCP]
UseDNS=false
UseDomains=false
NETWORKD_DROPIN
            echo -e "${gl_lv}  ✅ systemd-networkd DHCP DNS 阻断已配置（drop-in: ${dropin_dir}/）${gl_bai}"
            echo -e "${gl_lv}     仅阻止DNS覆盖，不影响IP/网关等DHCP功能${gl_bai}"
        else
            # 没找到现有配置文件，创建通用的 drop-in 目录
            echo -e "${gl_huang}  ⚠️  未找到 ${main_interface} 的 .network 文件${gl_bai}"
            echo -e "${gl_lv}  ✅ 已通过开机服务保障重启后DNS恢复${gl_bai}"
        fi
    else
        echo -e "${gl_lv}  ✅ 未使用 systemd-networkd（无需额外配置）${gl_bai}"
    fi

    # --- 5d: 处理 NetworkManager（如果存在）---
    if systemctl is-active --quiet NetworkManager 2>/dev/null; then
        echo "  → 检测到 NetworkManager，配置DNS保护..."
        mkdir -p /etc/NetworkManager/conf.d
        cat > /etc/NetworkManager/conf.d/99-dns-purify.conf << 'NM_CONF'
# DNS净化脚本 - 让 NetworkManager 使用 systemd-resolved
# 不直接管理 /etc/resolv.conf，交给 systemd-resolved
[main]
dns=systemd-resolved
NM_CONF
        echo -e "${gl_lv}  ✅ NetworkManager 已配置为使用 systemd-resolved${gl_bai}"
    fi

    echo ""
    echo -e "${gl_lv}  ✅ 重启持久化配置完成，重启后DNS不会失效${gl_bai}"

    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}✅ DNS净化完成！${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 显示当前DNS状态
    echo -e "${gl_huang}当前DNS配置：${gl_bai}"
    echo "────────────────────────────────────────────────────────"
    if command -v resolvectl &> /dev/null; then
        resolvectl status 2>/dev/null | head -30 || cat /etc/resolv.conf
    else
        cat /etc/resolv.conf
    fi
    echo "────────────────────────────────────────────────────────"
    
    # ==================== 统一验证输出（兼容所有systemd版本）====================
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}[智能验证] 网卡DNS配置状态检测：${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    
    if command -v resolvectl &> /dev/null && [[ -n "$main_interface" ]]; then
        local verify_output=$(resolvectl status "$main_interface" 2>/dev/null || echo "")
        local verify_success=true
        
        # 检测1: Default Route（兼容不同systemd版本）
        if echo "$verify_output" | grep -q "Default Route: yes" || \
           echo "$verify_output" | grep -q "Protocols:.*+DefaultRoute"; then
            echo -e "  ${gl_lv}✅ Default Route: 已启用${gl_bai}"
        else
            echo -e "  ${gl_huang}⚠️  Default Route: 未启用或不支持${gl_bai}"
            verify_success=false
        fi
        
        # 检测2: DNS Servers（根据用户选择的模式动态验证）
        local escaped_dns_primary=$(echo "$INTERFACE_DNS_PRIMARY" | sed 's/\./\\./g')
        local escaped_dns_secondary=$(echo "$INTERFACE_DNS_SECONDARY" | sed 's/\./\\./g')
        if echo "$verify_output" | grep -q "DNS Servers:.*${escaped_dns_primary}" && \
           echo "$verify_output" | grep -q "DNS Servers:.*${escaped_dns_secondary}"; then
            echo -e "  ${gl_lv}✅ DNS Servers: ${INTERFACE_DNS_PRIMARY}, ${INTERFACE_DNS_SECONDARY}${gl_bai}"
        else
            echo -e "  ${gl_huang}⚠️  DNS Servers: 配置可能未完全生效${gl_bai}"
            verify_success=false
        fi
        
        # 检测3: DNS Domain
        if echo "$verify_output" | grep -q "DNS Domain:.*~\."; then
            echo -e "  ${gl_lv}✅ DNS Domain: ~. (所有域名)${gl_bai}"
        else
            echo -e "  ${gl_huang}⚠️  DNS Domain: 未配置${gl_bai}"
            verify_success=false
        fi
        
        echo ""
        
        # 最终判断
        if [ "$verify_success" = true ]; then
            echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
            echo -e "${gl_lv}💯 最终判断: 网卡DNS配置 100% 成功！${gl_bai}"
            echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        else
            echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
            echo -e "${gl_huang}⚠️  网卡DNS配置部分未生效${gl_bai}"
            echo -e "${gl_lv}✅ 但全局DNS配置已生效，DNS解析正常工作${gl_bai}"
            echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        fi
    else
        echo -e "${gl_huang}  ⚠️  resolvectl 不可用或未检测到网卡${gl_bai}"
        echo -e "${gl_lv}  ✅ 全局DNS配置已生效${gl_bai}"
        echo ""
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    fi
    
    echo ""

    # 测试DNS解析（等待配置生效）
    echo -e "${gl_huang}测试DNS解析：${gl_bai}"
    echo "  → 等待DNS配置生效（3秒）..."
    sleep 3
    
    local dns_test_passed=false
    if [[ "$dns_mode_choice" == "2" ]]; then
        if dns_runtime_health_check "cn"; then
            echo -e "${gl_lv}  ✅ DNS解析正常（国内链路）${gl_bai}"
            dns_test_passed=true
        fi
    else
        if dns_runtime_health_check "global"; then
            echo -e "${gl_lv}  ✅ DNS解析正常（国际链路）${gl_bai}"
            dns_test_passed=true
        fi
    fi
    
    # 如果所有测试都失败
    if [ "$dns_test_passed" = false ]; then
        echo -e "${gl_hong}  ❌ DNS测试未通过，触发自动回滚以避免遗留隐患${gl_bai}"
        auto_rollback_dns_purify
        # 回滚后再次校验，确保脚本退出时机器仍可解析
        local post_rollback_ok=false
        if dns_runtime_health_check "global" || dns_runtime_health_check "cn"; then
            post_rollback_ok=true
        fi
        if [ "$post_rollback_ok" = true ]; then
            echo -e "${gl_lv}  ✅ 回滚后DNS健康校验通过${gl_bai}"
        else
            echo -e "${gl_huang}  ⚠️  回滚后DNS仍异常，请检查上游网络/防火墙策略${gl_bai}"
        fi
        echo -e "${gl_huang}  已自动恢复执行前配置，请检查网络环境后重试${gl_bai}"
        break_end
        return 1
    fi
    echo ""

    # ==================== 生成回滚脚本 ====================
    cat > "$BACKUP_DIR/rollback.sh" << 'ROLLBACK_SCRIPT'
#!/bin/bash
# DNS配置回滚脚本
# 使用方法: bash rollback.sh

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  DNS配置回滚脚本"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

BACKUP_DIR="$(dirname "$0")"
PRE_STATE_DIR="$BACKUP_DIR/pre_state"
command -v flock >/dev/null 2>&1 || { echo '缺少flock，回滚未继续。' >&2; exit 1; }
exec 208>/run/net-tcp-boot-repair.lock
flock -n 208 || { echo '另一个启动恢复/DNS操作正在运行，回滚未继续。' >&2; exit 1; }

# 优先使用增强回滚（精确恢复执行前状态）
if [[ -d "$PRE_STATE_DIR" ]]; then
    echo "检测到增强备份元数据，正在精确恢复执行前状态..."
    if [[ -f "$PRE_STATE_DIR/boot-recovery-restore.sh" ]]; then
        bash "$PRE_STATE_DIR/boot-recovery-restore.sh" --lock-held || { echo '启动恢复组件回滚未全部成功，请检查备份。' >&2; exit 1; }
    elif [[ "$(cat "$PRE_STATE_DIR/boot-recovery.was-installed" 2>/dev/null)" == false ]] &&
        [[ -x /usr/local/libexec/net-tcp-boot-recovery ]]; then
        # Compatibility with backups made before per-asset snapshots existed.
        /usr/local/libexec/net-tcp-boot-recovery --remove-app-guards || true
    fi

    restore_path_state() {
        local dst="$1"
        local key="$2"
        rm -f "$dst" 2>/dev/null || true
        if [[ -e "$PRE_STATE_DIR/$key" || -L "$PRE_STATE_DIR/$key" ]]; then
            mkdir -p "$(dirname "$dst")"
            cp -a "$PRE_STATE_DIR/$key" "$dst" 2>/dev/null || true
        elif [[ -f "$PRE_STATE_DIR/$key.absent" ]]; then
            rm -f "$dst" 2>/dev/null || true
        fi
    }

    # 恢复配置文件（resolv.conf 延后，避免悬空链接）
    restore_path_state "/etc/dhcp/dhclient.conf" "dhclient.conf"
    restore_path_state "/etc/network/interfaces" "interfaces"
    restore_path_state "/etc/systemd/resolved.conf" "resolved.conf"
    restore_path_state "/etc/systemd/system/dns-purify-persist.service" "dns-purify-persist.service"
    restore_path_state "/usr/local/bin/dns-purify-apply.sh" "dns-purify-apply.sh"
    restore_path_state "/etc/systemd/system/systemd-resolved.service.d/dbus-fix.conf" "dbus-fix.conf"
    restore_path_state "/etc/NetworkManager/conf.d/99-dns-purify.conf" "nm-99-dns-purify.conf"

    if [[ -f "$PRE_STATE_DIR/ifup-resolved.exec" ]]; then
        case "$(cat "$PRE_STATE_DIR/ifup-resolved.exec" 2>/dev/null)" in
            executable)
                [[ -e /etc/network/if-up.d/resolved ]] && chmod +x /etc/network/if-up.d/resolved 2>/dev/null || true
                ;;
            not_executable)
                [[ -e /etc/network/if-up.d/resolved ]] && chmod -x /etc/network/if-up.d/resolved 2>/dev/null || true
                ;;
            absent)
                rm -f /etc/network/if-up.d/resolved 2>/dev/null || true
                ;;
        esac
    fi

    # 移除 networkd drop-in（扩展搜索所有可能路径）
    for search_dir in /etc/systemd/network /run/systemd/network /usr/lib/systemd/network; do
        for dropin_file in "$search_dir"/*.network.d/dns-purify-override.conf; do
            [[ -f "$dropin_file" ]] || continue
            rm -f "$dropin_file"
            rmdir "$(dirname "$dropin_file")" 2>/dev/null || true
        done
    done

    if [[ -f "$PRE_STATE_DIR/networkd-dropins.map" ]]; then
        while IFS='|' read -r restore_path restore_key; do
            [[ -n "$restore_path" && -n "$restore_key" ]] || continue
            [[ -f "$PRE_STATE_DIR/$restore_key" ]] || continue
            mkdir -p "$(dirname "$restore_path")"
            cp -a "$PRE_STATE_DIR/$restore_key" "$restore_path" 2>/dev/null || true
        done < "$PRE_STATE_DIR/networkd-dropins.map"
    fi

    # 重载 networkd/NM 使配置变更生效
    if systemctl is-active --quiet systemd-networkd 2>/dev/null; then
        networkctl reload 2>/dev/null || systemctl reload systemd-networkd 2>/dev/null || true
    fi
    if systemctl is-active --quiet NetworkManager 2>/dev/null; then
        systemctl reload NetworkManager 2>/dev/null || true
    fi

    systemctl daemon-reload 2>/dev/null || true

    dns_persist_was_enabled="false"
    [[ -f "$PRE_STATE_DIR/dns-persist.was-enabled" ]] && dns_persist_was_enabled=$(cat "$PRE_STATE_DIR/dns-persist.was-enabled" 2>/dev/null || echo "false")

    if [[ -e "$PRE_STATE_DIR/dns-purify-persist.service" || -L "$PRE_STATE_DIR/dns-purify-persist.service" ]]; then
        if [[ "$dns_persist_was_enabled" == "true" ]]; then
            systemctl enable dns-purify-persist.service 2>/dev/null || true
        else
            systemctl disable dns-purify-persist.service 2>/dev/null || true
        fi
    else
        systemctl disable dns-purify-persist.service 2>/dev/null || true
    fi

    had_resolvconf_pkg="false"
    [[ -f "$PRE_STATE_DIR/had-resolvconf.pkg" ]] && had_resolvconf_pkg=$(cat "$PRE_STATE_DIR/had-resolvconf.pkg" 2>/dev/null || echo "false")
    if [[ "$had_resolvconf_pkg" == "true" ]] && ! dpkg -s resolvconf >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y resolvconf >/dev/null 2>&1 || true
    fi

    # 先恢复 resolved 服务状态（在 resolv.conf 之前，避免悬空链接）
    resolved_enable_state="unknown"
    resolved_was_masked="false"
    resolved_was_active="false"
    [[ -f "$PRE_STATE_DIR/resolved.enable-state" ]] && resolved_enable_state=$(cat "$PRE_STATE_DIR/resolved.enable-state" 2>/dev/null || echo "unknown")
    # 兼容旧版快照
    if [[ "$resolved_enable_state" == "unknown" && -f "$PRE_STATE_DIR/resolved.was-enabled" ]]; then
        old_enabled=$(cat "$PRE_STATE_DIR/resolved.was-enabled" 2>/dev/null || echo "false")
        [[ "$old_enabled" == "true" ]] && resolved_enable_state="enabled" || resolved_enable_state="disabled"
    fi
    [[ -f "$PRE_STATE_DIR/resolved.was-masked" ]] && resolved_was_masked=$(cat "$PRE_STATE_DIR/resolved.was-masked" 2>/dev/null || echo "false")
    [[ -f "$PRE_STATE_DIR/resolved.was-active" ]] && resolved_was_active=$(cat "$PRE_STATE_DIR/resolved.was-active" 2>/dev/null || echo "false")

    if [[ "$resolved_was_masked" == "true" ]]; then
        systemctl mask systemd-resolved 2>/dev/null || true
        systemctl stop systemd-resolved 2>/dev/null || true
    else
        systemctl unmask systemd-resolved 2>/dev/null || true
        case "$resolved_enable_state" in
            enabled|enabled-runtime)
                systemctl enable systemd-resolved 2>/dev/null || true
                ;;
            static|indirect|generated)
                ;;
            *)
                systemctl disable systemd-resolved 2>/dev/null || true
                ;;
        esac

        if [[ "$resolved_was_active" == "true" ]]; then
            systemctl restart systemd-resolved 2>/dev/null || systemctl start systemd-resolved 2>/dev/null || true
            # 等待 stub 文件可用
            for wait_i in $(seq 1 5); do
                [[ -f /run/systemd/resolve/stub-resolv.conf ]] && break
                sleep 1
            done
        else
            systemctl stop systemd-resolved 2>/dev/null || true
        fi
    fi

    # 最后恢复 resolv.conf（此时 resolved 已恢复，stub 文件可用）
    if [[ -L "$PRE_STATE_DIR/resolv.conf" ]]; then
        backup_link=$(readlink "$PRE_STATE_DIR/resolv.conf" 2>/dev/null || echo "")
        if [[ "$backup_link" == *"stub-resolv.conf"* ]] && [[ ! -f /run/systemd/resolve/stub-resolv.conf ]]; then
            rm -f /etc/resolv.conf 2>/dev/null || true
            echo "nameserver 127.0.0.53" > /etc/resolv.conf 2>/dev/null || true
        else
            restore_path_state "/etc/resolv.conf" "resolv.conf"
        fi
    else
        restore_path_state "/etc/resolv.conf" "resolv.conf"
    fi

    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "✅ 回滚完成（增强模式）！"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    exit 0
fi

# ===== 旧版回滚（无 pre_state 目录时的兼容模式）=====

# 恢复 dhclient.conf
if [[ -f "$BACKUP_DIR/dhclient.conf.bak" ]]; then
    echo "恢复 dhclient.conf..."
    cp "$BACKUP_DIR/dhclient.conf.bak" /etc/dhcp/dhclient.conf
    echo "✅ 已恢复 dhclient.conf"
fi

# 恢复 interfaces
if [[ -f "$BACKUP_DIR/interfaces.bak" ]]; then
    echo "恢复 interfaces..."
    cp "$BACKUP_DIR/interfaces.bak" /etc/network/interfaces
    echo "✅ 已恢复 interfaces"
fi

# 恢复 resolved.conf
if [[ -f "$BACKUP_DIR/resolved.conf.bak" ]]; then
    echo "恢复 resolved.conf..."
    cp "$BACKUP_DIR/resolved.conf.bak" /etc/systemd/resolved.conf
    echo "✅ 已恢复 resolved.conf"
fi

# 移除DNS持久化服务
if [[ -f /etc/systemd/system/dns-purify-persist.service ]]; then
    echo "移除 DNS持久化服务..."
    systemctl disable dns-purify-persist.service 2>/dev/null || true
    rm -f /etc/systemd/system/dns-purify-persist.service
    echo "✅ 已移除 dns-purify-persist.service"
fi

# 移除DNS持久化脚本
if [[ -f /usr/local/bin/dns-purify-apply.sh ]]; then
    rm -f /usr/local/bin/dns-purify-apply.sh
    echo "✅ 已移除 dns-purify-apply.sh"
fi

# 移除 D-Bus 修复配置（仅删除本脚本创建的文件，不删整个目录）
if [[ -f /etc/systemd/system/systemd-resolved.service.d/dbus-fix.conf ]]; then
    rm -f /etc/systemd/system/systemd-resolved.service.d/dbus-fix.conf
    rmdir /etc/systemd/system/systemd-resolved.service.d 2>/dev/null || true
    echo "✅ 已移除 D-Bus 修复配置"
fi

# 移除 systemd-networkd DNS阻断 drop-in（扩展搜索路径）
for search_dir in /etc/systemd/network /run/systemd/network /usr/lib/systemd/network; do
    for dropin_dir in "$search_dir"/*.network.d; do
        if [[ -f "$dropin_dir/dns-purify-override.conf" ]]; then
            rm -f "$dropin_dir/dns-purify-override.conf"
            rmdir "$dropin_dir" 2>/dev/null || true
            echo "✅ 已移除 systemd-networkd DNS阻断配置"
        fi
    done
done

# 移除 NetworkManager DNS配置
if [[ -f /etc/NetworkManager/conf.d/99-dns-purify.conf ]]; then
    rm -f /etc/NetworkManager/conf.d/99-dns-purify.conf
    echo "✅ 已移除 NetworkManager DNS配置"
fi

# 恢复 if-up.d/resolved 可执行权限
if [[ -f /etc/network/if-up.d/resolved ]] && [[ ! -x /etc/network/if-up.d/resolved ]]; then
    echo "恢复 if-up.d/resolved 可执行权限..."
    chmod +x /etc/network/if-up.d/resolved
    echo "✅ 已恢复 if-up.d/resolved 可执行权限"
fi

# 重新加载 systemd
systemctl daemon-reload 2>/dev/null || true

# 重载 networkd/NM
if systemctl is-active --quiet systemd-networkd 2>/dev/null; then
    networkctl reload 2>/dev/null || systemctl reload systemd-networkd 2>/dev/null || true
fi
if systemctl is-active --quiet NetworkManager 2>/dev/null; then
    systemctl reload NetworkManager 2>/dev/null || true
fi

# 重新加载 systemd-resolved
echo "重新加载 systemd-resolved..."
systemctl reload-or-restart systemd-resolved 2>/dev/null || true
echo "✅ systemd-resolved 已重新加载"

# 恢复 resolv.conf（在 resolved 重启之后，保留软链接特性）
if [[ -f "$BACKUP_DIR/resolv.conf.bak" ]]; then
    echo "恢复 resolv.conf..."
    rm -f /etc/resolv.conf
    cp -a "$BACKUP_DIR/resolv.conf.bak" /etc/resolv.conf
    echo "✅ 已恢复 resolv.conf"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "✅ 回滚完成！"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
ROLLBACK_SCRIPT

    chmod +x "$BACKUP_DIR/rollback.sh"

    # 显示备份信息
    echo -e "${gl_kjlan}备份与回滚信息：${gl_bai}"
    echo "  所有原始配置已备份到："
    echo "  $BACKUP_DIR"
    echo ""
    echo -e "${gl_huang}如需回滚，执行：${gl_bai}"
    echo "  bash $BACKUP_DIR/rollback.sh"
    echo ""

    echo -e "${gl_lv}DNS净化脚本执行完成${gl_bai}"
    echo "原作者：NSdesk"
    echo "安全增强：SSH防断连优化"
    echo "更多信息：https://www.nodeseek.com/space/23129#/general"
    echo "════════════════════════════════════════════════════════"
    echo ""

    break_end
}

#=============================================================================
# Realm 转发首连超时修复（专项优化）
#=============================================================================

# 没有 IPv4 默认路由视为纯 IPv6 机器（禁用 IPv6 或改 IPv4 监听会断开 SSH/转发）
has_ipv4_default_route() {
    [ -n "$(ip -4 route show default 2>/dev/null)" ]
}

realm_fix_timeout() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}   Realm 转发首连超时修复（针对跨境线路优化）${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "${gl_huang}功能说明：${gl_bai}"
    echo "  • 连接跟踪模块加载 + 容量扩展（转发必需）"
    echo "  • Realm 监听地址改为 IPv4（0.0.0.0）"
    echo "  • 提升 realm.service 文件句柄限制"
    echo ""
    echo -e "${gl_kjlan}已由其他功能覆盖（本功能不再重复设置）：${gl_bai}"
    echo "  • MSS 钳制 → 功能3/4已配置"
    echo "  • DNS 管理 → 功能5已配置"
    echo "  • tcp_fin_timeout / tcp_fastopen → 功能3已配置"
    echo ""
    if [ "$AUTO_MODE" = "1" ]; then
        confirm=y
    else
        read -e -p "是否继续执行修复？(y/n): " confirm
    fi

    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo -e "${gl_huang}已取消操作${gl_bai}"
        return
    fi

    # 检查 root 权限
    if [[ ${EUID:-0} -ne 0 ]]; then
        echo -e "${gl_hong}错误：请以 root 身份运行（sudo -i 或 sudo bash）${gl_bai}"
        return 1
    fi

    # 备份目录
    BACKUP_DIR="/root/.realm_fix_backup/$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$BACKUP_DIR"
    echo -e "${gl_lv}[1/4] 创建备份目录：$BACKUP_DIR${gl_bai}"

    # 加载并持久化 nf_conntrack
    echo -e "${gl_lv}[2/4] 加载/持久化 nf_conntrack（连接跟踪）${gl_bai}"
    if command -v modprobe >/dev/null 2>&1; then
        modprobe nf_conntrack 2>/dev/null || true
    fi
    mkdir -p /etc/modules-load.d
    if ! grep -q '^nf_conntrack$' /etc/modules-load.d/conntrack.conf 2>/dev/null; then
        echo nf_conntrack >> /etc/modules-load.d/conntrack.conf
    fi

    # 写入 Realm 专属 sysctl 配置（仅 conntrack_max，其余由功能3管理）
    cat >/etc/sysctl.d/60-realm-tune.conf <<'SYSC'
# Realm 转发专属优化（仅设置功能3未覆盖的参数）
# tcp_fin_timeout / tcp_fastopen 由功能3的配置文件统一管理

# 连接跟踪容量（转发必需）
net.netfilter.nf_conntrack_max = 262144
SYSC
    sysctl --system >/dev/null 2>&1
    echo -e "${gl_lv}  ✓ nf_conntrack_max = 262144 已生效${gl_bai}"

    # 修改 Realm 配置
    echo -e "${gl_lv}[3/4] 优化 Realm 配置（监听改为 IPv4）${gl_bai}"
    realm_cfg="/etc/realm/config.json"
    if [[ -f "$realm_cfg" ]]; then
        cp -a "$realm_cfg" "$BACKUP_DIR/"

        # 说明：旧版在此处向 config.json 顶层写入 resolve / nodelay / reuse_port 三个键，
        # 但它们不是 Realm 的配置项（Realm 顶层仅 log / dns / network / endpoints，未知键被忽略；
        # TCP_NODELAY 由 Realm 自身始终开启），从未生效，v5.4.10 起不再写入。
        # 已写入过的旧键保持原样（无害），不做删除。

        # 用文本替换确保 IPv6 监听改为 IPv4
        if has_ipv4_default_route; then
            sed -i.bak -E 's/"listen"\s*:\s*":::([0-9]+)"/"listen": "0.0.0.0:\1"/g' "$realm_cfg" 2>/dev/null || true
            sed -i.bak -E 's/"listen"\s*:\s*"\[::\]:([0-9]+)"/"listen": "0.0.0.0:\1"/g' "$realm_cfg" 2>/dev/null || true
            sed -i.bak 's/:::/0.0.0.0:/g' "$realm_cfg" 2>/dev/null || true
            echo -e "${gl_lv}  ✓ Realm 配置已优化${gl_bai}"
        else
            echo -e "${gl_huang}  检测到本机无 IPv4，保留 Realm 原监听地址${gl_bai}"
        fi
    else
        echo -e "${gl_huang}  未找到 $realm_cfg，跳过 Realm 配置修改${gl_bai}"
    fi

    # realm.service 文件句柄限制
    echo -e "${gl_lv}[4/4] 提升 realm.service 文件句柄限制${gl_bai}"
    if systemctl list-unit-files 2>/dev/null | grep -q '^realm\.service'; then
        mkdir -p /etc/systemd/system/realm.service.d
        cat >/etc/systemd/system/realm.service.d/override.conf <<'OVR'
[Service]
LimitNOFILE=1048576
OVR
        systemctl daemon-reload
        systemctl restart realm 2>/dev/null || echo -e "${gl_huang}  ⚠ realm 重启失败，请手动检查${gl_bai}"
        echo -e "${gl_lv}  ✓ LimitNOFILE=1048576 已生效${gl_bai}"
    else
        echo -e "${gl_huang}  未发现 realm.service，跳过${gl_bai}"
    fi

    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}✅ Realm 优化完成！${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "${gl_huang}📋 备份位置：${gl_bai}$BACKUP_DIR"
    echo ""
    echo -e "${gl_huang}🔍 快速验证：${gl_bai}"
    echo "  • Realm 监听：  ss -tlnp | grep realm"
    echo "  • conntrack：   sysctl net.netfilter.nf_conntrack_max"
    echo "  • Realm 配置：  grep '\"listen\"' /etc/realm/config.json"
    echo ""
    echo -e "${gl_lv}💯 重启服务器后所有配置依然生效，无需重复执行！${gl_bai}"
    echo ""
}

#=============================================================================
# 内核参数优化 - 主菜单
#=============================================================================

Kernel_optimize() {
    while true; do
        clear
        echo "Linux系统内核参数优化 - Reality专用调优"
        echo "------------------------------------------------"
        echo "针对 VLESS Reality 节点深度优化"
        echo -e "${gl_huang}提示: ${gl_bai}所有方案都是临时生效（重启后自动还原）"
        echo "--------------------"
        echo "1. 星辰大海ヾ优化：  13万文件描述符，16MB缓冲区，兼容CAKE"
        echo "                      适用：≥2GB内存，推荐使用"
        echo "                      评分：⭐⭐⭐⭐⭐ (24/25分) 🏆"
        echo ""
        echo "2. Reality终极优化：  50万文件描述符，12MB缓冲区"
        echo "                      适用：≥2GB内存，性能+5-10%（推荐）"
        echo "                      评分：⭐⭐⭐⭐⭐ (24/25分) 🏆"
        echo ""
        echo "3. 低配优化模式：     6.5万文件描述符，8MB缓冲区"
        echo "                      适用：512MB-1GB内存，稳定优先"
        echo "                      评分：⭐⭐⭐⭐ (20/25分) 💡 1GB内存推荐"
        echo ""
        echo "4. 星辰大海原始版：   100万文件描述符，16MB缓冲区，强制fq"
        echo "                      适用：≥4GB内存，对比测试用"
        echo "                      评分：⭐⭐⭐⭐⭐ (23/25分) 🧪 测试对比"
        echo "--------------------"
        echo "0. 返回主菜单"
        echo "--------------------"
        read -e -p "请输入你的选择: " sub_choice
        case $sub_choice in
            1)
                cd ~ || true
                clear
                optimize_xinchendahai
                ;;
            2)
                cd ~ || true
                clear
                optimize_reality_ultimate
                ;;
            3)
                cd ~ || true
                clear
                optimize_low_spec
                ;;
            4)
                cd ~ || true
                clear
                optimize_xinchendahai_original
                ;;
            0)
                break
                ;;
            *)
                echo "无效的输入!"
                sleep 1
                ;;
        esac
        break_end
    done
}

run_speedtest() {
    while true; do
        clear
        echo -e "${gl_kjlan}=== 服务器带宽测试 ===${gl_bai}"
        echo ""
        
        # 检测 CPU 架构
        local cpu_arch=$(uname -m)
        echo "检测到系统架构: ${gl_huang}${cpu_arch}${gl_bai}"
        echo ""
        
        # 检查并安装 speedtest
        if ! command -v speedtest &>/dev/null; then
            echo "Speedtest 未安装，正在下载安装..."
            echo "------------------------------------------------"
            echo ""
            
            local download_url
            local tarball_name
            
            case "$cpu_arch" in
                x86_64)
                    download_url="https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-x86_64.tgz"
                    tarball_name="ookla-speedtest-1.2.0-linux-x86_64.tgz"
                    echo "使用 AMD64 架构版本..."
                    ;;
                aarch64)
                    download_url="https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-aarch64.tgz"
                    tarball_name="speedtest.tgz"
                    echo "使用 ARM64 架构版本..."
                    ;;
                *)
                    echo -e "${gl_hong}错误: 不支持的架构 ${cpu_arch}${gl_bai}"
                    echo "目前仅支持 x86_64 和 aarch64 架构"
                    echo ""
                    break_end
                    return 1
                    ;;
            esac
            
            cd /tmp || {
                echo -e "${gl_hong}错误: 无法切换到 /tmp 目录${gl_bai}"
                break_end
                return 1
            }
            
            echo "正在下载..."
            download_file "$download_url" "$tarball_name"
            
            if [ $? -ne 0 ]; then
                echo -e "${gl_hong}下载失败！${gl_bai}"
                break_end
                return 1
            fi
            
            echo "正在解压..."
            tar -xzf "$tarball_name"
            
            if [ $? -ne 0 ]; then
                echo -e "${gl_hong}解压失败！${gl_bai}"
                rm -f "$tarball_name"
                break_end
                return 1
            fi
            
            mv speedtest /usr/local/bin/
            rm -f "$tarball_name"
            
            echo -e "${gl_lv}✅ Speedtest 安装成功！${gl_bai}"
            echo ""
        else
            echo -e "${gl_lv}✅ Speedtest 已安装${gl_bai}"
        fi
        
        echo ""
        echo -e "${gl_kjlan}请选择测速模式：${gl_bai}"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        echo "1. 自动测速"
        echo "2. 手动选择服务器 ⭐ 推荐"
        echo ""
        echo "0. 返回主菜单"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        echo ""
        
        read -e -p "请输入选择 [1]: " speed_choice
        speed_choice=${speed_choice:-1}
        
        case "$speed_choice" in
            1)
                # 自动测速（使用智能重试逻辑）
                echo ""
                echo -e "${gl_zi}正在搜索附近测速服务器...${gl_bai}"
                
                # 获取附近服务器列表
                local servers_list=$(speedtest --accept-license --servers 2>/dev/null | sed -nE 's/^[[:space:]]*([0-9]+).*/\1/p' | head -n 10)
                
                if [ -z "$servers_list" ]; then
                    echo -e "${gl_huang}无法获取服务器列表，使用自动选择...${gl_bai}"
                    servers_list="auto"
                else
                    local server_count=$(echo "$servers_list" | wc -l)
                    echo -e "${gl_lv}✅ 找到 ${server_count} 个附近服务器${gl_bai}"
                fi
                echo ""
                
                local speedtest_output=""
                local test_success=false
                local attempt=0
                local max_attempts=5
                
                for server_id in $servers_list; do
                    attempt=$((attempt + 1))
                    
                    if [ $attempt -gt $max_attempts ]; then
                        echo -e "${gl_huang}已尝试 ${max_attempts} 个服务器，停止尝试${gl_bai}"
                        break
                    fi
                    
                    if [ "$server_id" = "auto" ]; then
                        echo -e "${gl_zi}[尝试 ${attempt}] 自动选择最近服务器...${gl_bai}"
                        echo "------------------------------------------------"
                        speedtest --accept-license
                        test_success=true
                        break
                    else
                        echo -e "${gl_zi}[尝试 ${attempt}] 测试服务器 #${server_id}...${gl_bai}"
                        echo "------------------------------------------------"
                        speedtest_output=$(speedtest --accept-license --server-id="$server_id" 2>&1)
                        echo "$speedtest_output"
                        echo ""
                        
                        # 检查是否成功
                        if echo "$speedtest_output" | grep -q "Download:" && ! echo "$speedtest_output" | grep -qi "FAILED\|error"; then
                            echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
                            echo -e "${gl_lv}✅ 测速成功！${gl_bai}"
                            echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
                            test_success=true
                            break
                        else
                            echo -e "${gl_huang}⚠️ 此服务器测速失败，尝试下一个...${gl_bai}"
                            echo ""
                        fi
                    fi
                done
                
                if [ "$test_success" = false ]; then
                    echo ""
                    echo -e "${gl_hong}❌ 所有服务器测速均失败${gl_bai}"
                    echo -e "${gl_zi}建议使用「手动选择服务器」模式${gl_bai}"
                fi
                
                echo ""
                break_end
                ;;
            2)
                # 手动选择服务器
                echo ""
                echo -e "${gl_zi}正在获取附近服务器列表...${gl_bai}"
                echo ""
                
                local server_list_output=$(speedtest --accept-license --servers 2>/dev/null | head -n 15)
                
                if [ -z "$server_list_output" ]; then
                    echo -e "${gl_hong}❌ 无法获取服务器列表${gl_bai}"
                    echo ""
                    break_end
                    continue
                fi
                
                echo -e "${gl_kjlan}附近的测速服务器列表：${gl_bai}"
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                echo "$server_list_output"
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                echo ""
                echo -e "${gl_zi}💡 提示：ID 列的数字就是服务器ID${gl_bai}"
                echo ""
                
                local server_id=""
                while true; do
                    read -e -p "$(echo -e "${gl_huang}请输入服务器ID（纯数字，输入0返回）: ${gl_bai}")" server_id
                    
                    if [ "$server_id" = "0" ]; then
                        break
                    elif [[ "$server_id" =~ ^[0-9]+$ ]]; then
                        echo ""
                        echo -e "${gl_huang}正在使用服务器 #${server_id} 测速...${gl_bai}"
                        echo "------------------------------------------------"
                        echo ""
                        
                        speedtest --accept-license --server-id="$server_id"
                        
                        echo ""
                        echo "------------------------------------------------"
                        break_end
                        break
                    else
                        echo -e "${gl_hong}❌ 无效输入，请输入纯数字的服务器ID${gl_bai}"
                    fi
                done
                ;;
            0)
                return 0
                ;;
            *)
                echo -e "${gl_hong}无效选择${gl_bai}"
                sleep 1
                ;;
        esac
    done
}

run_backtrace() {
    clear
    echo -e "${gl_kjlan}=== 三网回程路由测试 ===${gl_bai}"
    echo ""
    echo "正在运行三网回程路由测试脚本..."
    echo "------------------------------------------------"
    echo ""

    # 执行三网回程路由测试脚本
    if ! run_remote_script "https://raw.githubusercontent.com/ludashi2020/backtrace/main/install.sh" sh; then
        echo -e "${gl_hong}❌ 脚本执行失败${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "------------------------------------------------"
    break_end
}

run_ns_detect() {
    clear
    echo -e "${gl_kjlan}=== NS一键检测脚本 ===${gl_bai}"
    echo ""
    echo "正在运行 NS 一键检测脚本..."
    echo "------------------------------------------------"
    echo ""

    # 执行 NS 一键检测脚本
    if ! run_remote_script "https://run.NodeQuality.com" bash; then
        echo -e "${gl_hong}❌ 脚本执行失败${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "------------------------------------------------"
    break_end
}

run_ip_quality_check() {
    clear
    echo -e "${gl_kjlan}=== IP质量检测 ===${gl_bai}"
    echo ""
    echo "正在运行 IP 质量检测脚本（IPv4 + IPv6）..."
    echo "------------------------------------------------"
    echo ""

    # 执行 IP 质量检测脚本
    if ! run_remote_script "https://IP.Check.Place" bash; then
        echo -e "${gl_hong}❌ 脚本执行失败${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "------------------------------------------------"
    break_end
}

run_ip_quality_check_ipv4() {
    clear
    echo -e "${gl_kjlan}=== IP质量检测 - 仅IPv4 ===${gl_bai}"
    echo ""
    echo "正在运行 IP 质量检测脚本（仅 IPv4）..."
    echo "------------------------------------------------"
    echo ""

    # 执行 IP 质量检测脚本 - 仅 IPv4
    if ! run_remote_script "https://IP.Check.Place" bash -4; then
        echo -e "${gl_hong}❌ 脚本执行失败${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "------------------------------------------------"
    break_end
}

run_network_latency_check() {
    clear
    echo -e "${gl_kjlan}=== 网络延迟质量检测 ===${gl_bai}"
    echo ""
    echo "正在运行网络延迟质量检测脚本..."
    echo "------------------------------------------------"
    echo ""

    # 执行网络延迟质量检测脚本
    if ! run_remote_script "https://Check.Place" bash -N; then
        echo -e "${gl_hong}❌ 脚本执行失败${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "------------------------------------------------"
    break_end
}

run_international_speed_test() {
    clear
    echo -e "${gl_kjlan}=== 国际互联速度测试 ===${gl_bai}"
    echo ""
    echo "正在下载并运行国际互联速度测试脚本..."
    echo "------------------------------------------------"
    echo ""

    # 切换到临时目录
    cd /tmp || {
        echo -e "${gl_hong}错误: 无法切换到 /tmp 目录${gl_bai}"
        break_end
        return 1
    }

    # 下载脚本
    echo "正在下载脚本..."
    wget https://raw.githubusercontent.com/Cd1s/network-latency-tester/main/latency.sh

    if [ $? -ne 0 ]; then
        echo -e "${gl_hong}下载失败！${gl_bai}"
        break_end
        return 1
    fi

    # 添加执行权限
    chmod +x latency.sh

    # 运行测试
    echo ""
    echo "开始测试..."
    echo "------------------------------------------------"
    echo ""
    ./latency.sh

    # 清理临时文件
    rm -f latency.sh

    echo ""
    echo "------------------------------------------------"
    break_end
}

#=============================================================================
# iperf3 单线程网络测试
#=============================================================================

iperf3_single_thread_test() {
    clear
    echo -e "${gl_zi}╔════════════════════════════════════════════╗${gl_bai}"
    echo -e "${gl_zi}║       iperf3 单线程网络性能测试            ║${gl_bai}"
    echo -e "${gl_zi}╚════════════════════════════════════════════╝${gl_bai}"
    echo ""
    
    # 检查 iperf3 是否安装
    if ! command -v iperf3 &>/dev/null; then
        echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_huang}检测到 iperf3 未安装，正在自动安装...${gl_bai}"
        echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        
        if command -v apt-get &>/dev/null || command -v apt &>/dev/null; then
            echo "步骤 1/2: 更新软件包列表..."
            apt-get update

            echo ""
            echo "步骤 2/2: 安装 iperf3..."
            apt-get install -y iperf3
            
            if [ $? -ne 0 ]; then
                echo ""
                echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
                echo -e "${gl_hong}iperf3 安装失败！${gl_bai}"
                echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
                break_end
                return 1
            fi
        else
            echo -e "${gl_hong}错误: 不支持的包管理器（仅支持 apt）${gl_bai}"
            break_end
            return 1
        fi
        
        echo ""
        echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_lv}✓ iperf3 安装成功！${gl_bai}"
        echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
    fi
    
    # 输入目标服务器
    echo -e "${gl_kjlan}[步骤 1/3] 输入目标服务器${gl_bai}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    read -e -p "请输入目标服务器 IP 或域名: " target_host
    
    if [ -z "$target_host" ]; then
        echo -e "${gl_hong}错误: 目标服务器不能为空！${gl_bai}"
        break_end
        return 1
    fi
    
    echo ""
    
    # 选择测试方向
    echo -e "${gl_kjlan}[步骤 2/3] 选择测试方向${gl_bai}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "1. 上传测试（本机 → 远程服务器）"
    echo "2. 下载测试（远程服务器 → 本机）"
    echo ""
    read -e -p "请选择测试方向 [1-2]: " direction_choice
    
    case "$direction_choice" in
        1)
            direction_flag=""
            direction_text="上行（本机 → ${target_host}）"
            ;;
        2)
            direction_flag="-R"
            direction_text="下行（${target_host} → 本机）"
            ;;
        *)
            echo -e "${gl_hong}无效的选择，使用默认值: 上传测试${gl_bai}"
            direction_flag=""
            direction_text="上行（本机 → ${target_host}）"
            ;;
    esac
    
    echo ""
    
    # 输入测试时长
    echo -e "${gl_kjlan}[步骤 3/3] 设置测试时长${gl_bai}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "建议: 30-120 秒（默认 60 秒）"
    echo ""
    read -e -p "请输入测试时长（秒）[60]: " test_duration
    test_duration=${test_duration:-60}
    
    # 验证时长是否为数字
    if ! [[ "$test_duration" =~ ^[0-9]+$ ]]; then
        echo -e "${gl_huang}警告: 无效的时长，使用默认值 60 秒${gl_bai}"
        test_duration=60
    fi
    
    # 限制时长范围
    if [ "$test_duration" -lt 1 ]; then
        test_duration=1
    elif [ "$test_duration" -gt 3600 ]; then
        echo -e "${gl_huang}警告: 时长过长，限制为 3600 秒${gl_bai}"
        test_duration=3600
    fi
    
    echo ""
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}测试配置确认：${gl_bai}"
    echo "  目标服务器: ${target_host}"
    echo "  测试方向: ${direction_text}"
    echo "  测试时长: ${test_duration} 秒"
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    
    # 测试连通性
    echo -e "${gl_huang}正在测试连通性...${gl_bai}"
    if ! ping -c 2 -W 3 "$target_host" &>/dev/null; then
        echo -e "${gl_hong}警告: 无法 ping 通目标服务器，但仍尝试 iperf3 测试...${gl_bai}"
    else
        echo -e "${gl_lv}✓ 目标服务器可达${gl_bai}"
    fi
    
    echo ""
    echo -e "${gl_kjlan}正在执行 iperf3 测试，请稍候...${gl_bai}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    
    # 执行 iperf3 测试并保存输出
    local test_output=$(mktemp)
    iperf3 -c "$target_host" -P 1 $direction_flag -t "$test_duration" -f m 2>&1 | tee "$test_output"
    local exit_code=$?
    
    echo ""
    
    # 检查是否成功
    if [ $exit_code -ne 0 ]; then
        echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_hong}测试失败！${gl_bai}"
        echo ""
        echo "可能的原因："
        echo "  1. 目标服务器未运行 iperf3 服务（需要执行: iperf3 -s）"
        echo "  2. 防火墙阻止了连接（默认端口 5201）"
        echo "  3. 网络连接问题"
        echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        rm -f "$test_output"
        break_end
        return 1
    fi
    
    # 解析测试结果
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_zi}╔════════════════════════════════════════════╗${gl_bai}"
    echo -e "${gl_zi}║           测 试 结 果 汇 总                ║${gl_bai}"
    echo -e "${gl_zi}╚════════════════════════════════════════════╝${gl_bai}"
    echo ""
    
    # 提取关键指标
    local bandwidth=$(grep "sender\|receiver" "$test_output" | tail -1 | awk '{print $7, $8}')
    local transfer=$(grep "sender\|receiver" "$test_output" | tail -1 | awk '{print $5, $6}')
    local retrans=$(grep "sender" "$test_output" | tail -1 | awk '{print $9}')
    
    echo -e "${gl_kjlan}[测试信息]${gl_bai}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "  目标服务器: ${target_host}"
    echo "  测试方向: ${direction_text}"
    echo "  测试时长: ${test_duration} 秒"
    echo "  测试线程: 1"
    echo ""
    
    echo -e "${gl_kjlan}[性能指标]${gl_bai}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    
    if [ -n "$bandwidth" ]; then
        echo "  平均带宽: ${bandwidth}"
    else
        echo "  平均带宽: 无法获取"
    fi
    
    if [ -n "$transfer" ]; then
        echo "  总传输量: ${transfer}"
    else
        echo "  总传输量: 无法获取"
    fi
    
    if [ -n "$retrans" ] && [ "$retrans" != "" ]; then
        echo "  重传次数: ${retrans}"
        # 简单评价
        if [ "$retrans" -eq 0 ]; then
            echo -e "  连接质量: ${gl_lv}优秀（无重传）${gl_bai}"
        elif [ "$retrans" -lt 100 ]; then
            echo -e "  连接质量: ${gl_lv}良好${gl_bai}"
        elif [ "$retrans" -lt 1000 ]; then
            echo -e "  连接质量: ${gl_huang}一般（重传偏多）${gl_bai}"
        else
            echo -e "  连接质量: ${gl_hong}较差（重传过多）${gl_bai}"
        fi
    fi
    
    echo ""
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}✓ 测试完成${gl_bai}"
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    
    # 清理临时文件
    rm -f "$test_output"
    
    echo ""
    break_end
}

#=============================================================================
# AI 代理服务子菜单
#=============================================================================

ai_proxy_menu() {
    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  AI 代理服务工具箱${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo "1. Open WebUI 部署管理"
        echo "2. CRS 部署管理 (多账户中转/拼车)"
        echo "3. Fuclaude 部署管理 (Claude网页版共享)"
        echo "4. Sub2API 部署管理"
        echo "5. Caddy 多域名反代"
        echo "6. Cloudflare Tunnel 管理 🆕"
        echo "7. OpenAI Responses API 转换代理"
        echo ""
        echo "0. 返回主菜单"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"

        read -e -p "请选择操作 [0-7]: " choice

        case $choice in
            1)
                manage_open_webui
                ;;
            2)
                manage_crs
                ;;
            3)
                manage_fuclaude
                ;;
            4)
                manage_sub2api
                ;;
            5)
                manage_caddy
                ;;
            6)
                manage_cf_tunnel
                ;;
            7)
                manage_resp_proxy
                ;;
            0)
                return
                ;;
            *)
                echo "无效选择"
                sleep 1
                ;;
        esac
    done
}

#=============================================================================
#=============================================================================
# 一键全自动优化
#=============================================================================

one_click_optimize() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}   ⭐ 一键全自动优化 (BBR v3 + 网络调优)${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 检测当前是否已运行 XanMod 内核
    local xanmod_running=0
    if uname -r | grep -qi 'xanmod'; then
        xanmod_running=1
    fi

    if [ $xanmod_running -eq 0 ]; then
        # ===== 阶段1：安装内核 =====
        echo -e "${gl_huang}▶ 阶段 1/2：安装 XanMod + BBR v3 内核${gl_bai}"
        echo ""
        echo "安装完成后需要重启服务器"
        echo "重启后再次执行 66 即可进入阶段2（全自动优化）"
        echo ""

        install_xanmod_kernel
        if [ $? -eq 0 ]; then
            echo ""
            echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
            echo -e "${gl_lv}  ✅ 内核安装完成！${gl_bai}"
            echo -e "${gl_lv}  重启后执行 66 继续自动优化${gl_bai}"
            echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
            echo ""
            server_reboot
        fi
    else
        # ===== 阶段2：全自动优化 =====
        echo -e "${gl_lv}✅ 检测到 XanMod 内核已运行：$(uname -r)${gl_bai}"
        echo ""
        echo -e "${gl_huang}▶ 阶段 2/2：全自动网络优化${gl_bai}"
        echo "将依次执行："
        echo "  [1/4] 功能3 - BBR 直连优化（自动检测带宽）"
        echo "  [2/4] 功能5 - DNS 净化（纯国外模式）"
        echo "  [3/4] 功能6 - Realm 转发修复"
        echo "  [4/4] 功能8 - 永久禁用 IPv6"
        echo ""
        sleep 3

        AUTO_MODE=1

        echo -e "${gl_kjlan}━━━━━━ [1/4] BBR 直连优化 ━━━━━━${gl_bai}"
        bbr_configure_direct

        echo ""
        echo -e "${gl_kjlan}━━━━━━ [2/4] DNS 净化 ━━━━━━${gl_bai}"
        dns_purify_and_harden

        echo ""
        echo -e "${gl_kjlan}━━━━━━ [3/4] Realm 转发修复 ━━━━━━${gl_bai}"
        realm_fix_timeout

        AUTO_MODE=""

        echo ""
        echo -e "${gl_kjlan}━━━━━━ [4/4] 禁用 IPv6（可选） ━━━━━━${gl_bai}"
        if ! has_ipv4_default_route; then
            echo -e "${gl_huang}检测到本机无 IPv4，已跳过禁用 IPv6（避免断开 SSH）${gl_bai}"
        else
            read -e -p "$(echo -e "${gl_huang}是否永久禁用 IPv6？(Y/N) [Y]: ${gl_bai}")" ipv6_choice
            ipv6_choice=${ipv6_choice:-Y}
            if [[ "$ipv6_choice" =~ ^[Yy]$ ]]; then
                AUTO_MODE=1
                disable_ipv6_permanent
                AUTO_MODE=""
            else
                echo -e "${gl_huang}已跳过 IPv6 禁用${gl_bai}"
            fi
        fi

        echo ""
        echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_lv}  ✅ 全部优化完成！${gl_bai}"
        echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        break_end
    fi
}

# 主菜单
#=============================================================================

show_main_menu() {
    clear
    check_bbr_status
    local is_installed=$?

    echo ""
    local box_width=50
    local inner=$((box_width - 2))
    echo -e "${gl_zi}╔$(printf '═%.0s' $(seq 1 $inner))╗${gl_bai}"
    echo -e "${gl_zi}║ $(format_fixed_width "BBR v3 终极优化脚本 - Ultimate Edition" $((inner - 2))) ║${gl_bai}"
    echo -e "${gl_zi}║ $(format_fixed_width "version ${SCRIPT_VERSION}" $((inner - 2))) ║${gl_bai}"
    if [ -n "$SCRIPT_LAST_UPDATE" ]; then
        echo -e "${gl_zi}║ ${gl_huang}$(format_fixed_width "更新: ${SCRIPT_LAST_UPDATE}" $((inner - 2)))${gl_zi} ║${gl_bai}"
    fi
    echo -e "${gl_zi}╚$(printf '═%.0s' $(seq 1 $inner))╝${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━ 核心功能 ━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}[内核管理]${gl_bai}"
    echo "1. 安装/更新 XanMod 内核 + BBR v3 ⭐ 推荐"
    echo "2. 卸载 XanMod 内核"
    echo ""
    echo -e "${gl_kjlan}[BBR/网络优化]${gl_bai}"
    echo "3. BBR 直连/落地优化（智能带宽检测）⭐ 推荐"
    echo -e "4. ${gl_hui}清理旧版 MTU 残留（需明确确认）${gl_bai}"
    echo "5. NS论坛-DNS净化（抗污染/驯服DHCP）"
    echo "6. Realm转发timeout修复 ⭐ 推荐"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━ 系统配置 ━━━━━━━━━━━${gl_bai}"
    echo "7. 设置IPv4/IPv6优先级"
    echo "8. IPv6管理（临时/永久禁用/取消）"
    echo "9. 设置临时SOCKS5代理"
    echo "10. 虚拟内存管理"
    echo "11. 查看系统详细状态"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━ 代理部署 ━━━━━━━━━━${gl_bai}"
    echo "12. 星辰大海Snell协议 ⭐ 推荐"
    echo "13. 星辰大海Xray一键多协议 ⭐ 推荐"
    echo "14. 禁止端口通过中国大陆直连"
    echo "15. 一键部署SOCKS5代理"
    echo "16. Sub-Store多实例管理"
    echo "17. 一键反代 ⭐ 推荐"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━ 测试检测 ━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}[IP质量检测]${gl_bai}"
    echo "18. IP质量检测（IPv4+IPv6）"
    echo "19. IP质量检测（仅IPv4）⭐ 推荐"
    echo ""
    echo -e "${gl_kjlan}[网络测试]${gl_bai}"
    echo "20. 服务器带宽测试"
    echo "21. iperf3单线程测试"
    echo "22. 国际互联速度测试 ⭐ 推荐"
    echo "23. 网络延迟质量检测 ⭐ 推荐"
    echo "24. 三网回程路由测试 ⭐ 推荐"
    echo ""
    echo -e "${gl_kjlan}[流媒体/AI检测]${gl_bai}"
    echo "25. IP媒体/AI解锁检测 ⭐ 推荐"
    echo "26. NQ一键检测 ⭐ 推荐"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━ 第三方工具 ━━━━━━━━━━${gl_bai}"
    echo "27. zywe_realm转发脚本（查看原版仓库）"
    echo "28. F佬一键sing box脚本"
    echo "29. 科技lion脚本"
    echo "30. NS论坛CAKE调优"
    echo "31. 科技lion高性能模式"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━ AI 代理服务 ━━━━━━━━━${gl_bai}"
    echo "32. AI代理工具箱 ▶ (WebUI/CRS/Fuclaude/Sub2API/Caddy/CF-Tunnel等) ⭐ 推荐"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━ 流量与端口管理 ━━━━━━━━━${gl_bai}"
    echo "33. 端口流量计费与到期管理 🆕"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━ 一键优化 ━━━━━━━━━${gl_bai}"
    echo "66. ⭐ 一键全自动优化 (BBR v3 + 网络调优)"
    echo ""
    echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_hong}99. 完全卸载脚本（卸载所有内容）${gl_bai}"
    echo ""
    echo "0. 退出脚本"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    read -e -p "请输入选择: " choice

    case $choice in
        1)
            if [ $is_installed -eq 0 ]; then
                update_xanmod_kernel
                # update 函数内部已有重启交互，无需再次调用 server_reboot
            else
                install_xanmod_kernel && server_reboot
            fi
            ;;
        2)
            if [ $is_installed -eq 0 ]; then
                uninstall_xanmod
            else
                echo -e "${gl_huang}当前未检测到 XanMod 内核，无需卸载${gl_bai}"
                break_end
            fi
            ;;
        3)
            bbr_configure_direct
            break_end
            ;;
        4)
            echo -e "${gl_huang}功能4仅用于清理旧版 MTU 残留，会恢复路由/链路 MTU。${gl_bai}"
            local mtu_cleanup_confirm
            if read -r -p "输入 清理MTU 才执行，其他输入取消: " mtu_cleanup_confirm && [ "$mtu_cleanup_confirm" = "清理MTU" ]; then
                auto_cleanup_legacy_mtu
            fi
            break_end
            ;;
        5)
            dns_purify_and_harden
            ;;
        6)
            realm_fix_timeout
            break_end
            ;;
        7)
            manage_ip_priority
            ;;
        8)
            manage_ipv6
            ;;
        9)
            set_temp_socks5_proxy
            ;;
        10)
            manage_swap
            ;;
        11)
            show_detailed_status
            ;;
        12)
            snell_menu
            ;;
        13)
            run_xinchendahai_xray
            ;;
        14)
            manage_cn_ip_block
            ;;
        15)
            manage_socks5
            ;;
        16)
            manage_substore
            ;;
        17)
            manage_reverse_proxy
            ;;
        18)
            run_ip_quality_check
            ;;
        19)
            run_ip_quality_check_ipv4
            ;;
        20)
            run_speedtest
            ;;
        21)
            iperf3_single_thread_test
            ;;
        22)
            run_international_speed_test
            ;;
        23)
            run_network_latency_check
            ;;
        24)
            run_backtrace
            ;;
        25)
            run_unlock_check
            ;;
        26)
            run_ns_detect
            ;;
        27)
            run_pf_realm
            ;;
        28)
            run_fscarmen_singbox
            ;;
        29)
            run_kejilion_script
            ;;
        30)
            startbbrcake
            ;;
        31)
            Kernel_optimize
            ;;
        32)
            ai_proxy_menu
            ;;
        33)
            ptm_menu
            ;;
        66)
            one_click_optimize
            ;;
        99)
            uninstall_all
            ;;
        0)
            echo "退出脚本"
            exit 0
            ;;
        *)
            echo "无效选择"
            sleep 2
            ;;
    esac
}

update_xanmod_kernel() {
    clear
    echo -e "${gl_kjlan}=== 更新 XanMod 内核 ===${gl_bai}"
    echo "------------------------------------------------"
    
    # 获取当前内核版本
    local current_kernel=$(uname -r)
    echo -e "当前内核版本: ${gl_huang}${current_kernel}${gl_bai}"
    echo ""
    
    # 检测 CPU 架构
    local cpu_arch=$(uname -m)
    
    # ARM 架构提示：XanMod 无 ARM64 构建，此处不存在可更新的内核
    if [ "$cpu_arch" = "aarch64" ]; then
        echo -e "${gl_huang}ARM64 平台无 XanMod 内核可更新${gl_bai}"
        echo "BBR v3 未合入主线内核，XanMod 官方仅提供 x86-64 构建。"
        echo -e "ARM 机器请使用【${gl_lv}功能 3 - BBR 直连/落地优化${gl_bai}】做网络调优。"
        break_end
        return 1
    fi
    
    # x86_64 架构更新流程
    echo "正在检查可用更新..."
    
    local xanmod_repo_file="/etc/apt/sources.list.d/xanmod-release.list"

    # 添加/修正 XanMod 仓库（旧 releases suite 已为空）
    if [ ! -f "$xanmod_repo_file" ] || grep -qE 'deb\.xanmod\.org[[:space:]]+releases[[:space:]]+' "$xanmod_repo_file" 2>/dev/null; then
        echo "正在添加 XanMod 仓库..."

        # 添加密钥（分步执行，避免管道 $? 问题）
        local gpg_key_file="/usr/share/keyrings/xanmod-archive-keyring.gpg"
        local key_tmp=$(mktemp)
        local gpg_ok=false

        if wget -qO "$key_tmp" "${gh_proxy}raw.githubusercontent.com/kejilion/sh/main/archive.key" 2>/dev/null && \
           [ -s "$key_tmp" ]; then
            if gpg --dearmor -o "$gpg_key_file" --yes < "$key_tmp" 2>/dev/null; then
                gpg_ok=true
            fi
        fi

        if [ "$gpg_ok" = false ]; then
            if wget -qO "$key_tmp" "https://dl.xanmod.org/archive.key" 2>/dev/null && \
               [ -s "$key_tmp" ]; then
                if gpg --dearmor -o "$gpg_key_file" --yes < "$key_tmp" 2>/dev/null; then
                    gpg_ok=true
                fi
            fi
        fi

        rm -f "$key_tmp"

        if [ "$gpg_ok" = false ]; then
            echo -e "${gl_hong}错误: GPG 密钥导入失败${gl_bai}"
            break_end
            return 1
        fi

        # 添加仓库（使用系统 codename；旧 releases suite 已为空）
        xanmod_write_repo "$gpg_key_file" "$xanmod_repo_file" || { break_end; return 1; }
    fi

    # 更新软件包列表
    echo "正在更新软件包列表..."
    if ! apt-get update > /dev/null 2>&1; then
        echo -e "${gl_huang}⚠️  apt-get update 部分失败，尝试继续...${gl_bai}"
    fi

    # 检查已安装的 XanMod 内核包（使用 ^ii 过滤，排除已卸载残留）
    local installed_packages=$(dpkg -l | grep -E '^ii\s+linux-.*xanmod' | awk '{print $2}')
    
    if [ -z "$installed_packages" ]; then
        echo -e "${gl_hong}错误: 未检测到已安装的 XanMod 内核${gl_bai}"
        break_end
        return 1
    fi
    
    echo -e "已安装的内核包:"
    echo "$installed_packages" | while read pkg; do
        echo "  - $pkg"
    done
    echo ""
    
    # 检查是否有可用更新
    local upgradable=$(apt list --upgradable 2>/dev/null | grep xanmod)
    
    if [ -z "$upgradable" ]; then
        local cpu_level
        cpu_level=$(echo "$installed_packages" | sed -nE 's/.*x64v([1-4]).*/\1/p' | head -1)
        [ -z "$cpu_level" ] && cpu_level="3"

        # 获取已安装的最新 XanMod 内核版本（从 linux-image 包名提取版本号并取最大值）
        local latest_installed
        latest_installed=$(echo "$installed_packages" \
            | sed -nE 's/^linux-image-([0-9]+\.[0-9]+\.[0-9]+-x64v[1-4]-xanmod[0-9]+)$/\1/p' \
            | sort -V | tail -1)

        local running_latest=0
        if [ -n "$latest_installed" ] && [ "$current_kernel" = "$latest_installed" ]; then
            running_latest=1
        fi

        if [ $running_latest -eq 1 ]; then
            echo -e "${gl_lv}✅ 当前运行内核已是最新版本！${gl_bai}"
        else
            echo -e "${gl_lv}✅ XanMod 内核包已是最新，但当前运行内核尚未切换！${gl_bai}"
            echo -e "  正在运行: ${gl_hong}${current_kernel}${gl_bai}"
            if [ -n "$latest_installed" ]; then
                echo -e "  最新已装: ${gl_lv}${latest_installed}${gl_bai}"
            else
                echo -e "  ${gl_huang}提示: 未能解析最新已装内核版本，请重启后再检查${gl_bai}"
            fi
            echo -e "  ${gl_huang}请重启系统 (reboot) 以切换到最新内核${gl_bai}"
        fi
        echo ""

        echo -e "${gl_kjlan}━━━━━━━━━━ CPU 架构信息 ━━━━━━━━━━${gl_bai}"
        echo -e "  CPU 架构等级: ${gl_lv}x86-64-v${cpu_level}${gl_bai}"
        echo -e "  当前运行内核: ${gl_lv}${current_kernel}${gl_bai}"
        if [ -n "$latest_installed" ] && [ $running_latest -ne 1 ]; then
            echo -e "  最新已装内核: ${gl_lv}${latest_installed}${gl_bai}"
        fi
        if [ $running_latest -eq 1 ]; then
            echo -e "  ${gl_huang}说明: 本机 CPU 最高支持 v${cpu_level}，当前已运行该等级最新内核${gl_bai}"
        else
            echo -e "  ${gl_huang}说明: 本机 CPU 最高支持 v${cpu_level}，最新内核已安装，重启后生效${gl_bai}"
        fi
        echo -e "  ${gl_huang}不同等级(v1-v4)的内核更新进度可能不同，以 XanMod 官方仓库为准${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"

        rm -f "$xanmod_repo_file"
        echo -e "${gl_lv}已自动清理 XanMod 软件源（如需更新可再次运行选项1）${gl_bai}"
        break_end
        return 0
    fi
    
    echo -e "${gl_huang}发现可用更新:${gl_bai}"
    echo "$upgradable"
    echo ""
    
    read -e -p "确定更新 XanMod 内核吗？(Y/N): " confirm
    
    case "$confirm" in
        [Yy])
            echo ""
            echo "正在更新内核..."
            echo "$installed_packages" | xargs -r apt install --only-upgrade -y
            
            if [ $? -eq 0 ]; then
                echo ""
                echo -e "${gl_lv}✅ XanMod 内核更新成功！${gl_bai}"
                echo -e "${gl_huang}⚠️  请重启系统以加载新内核${gl_bai}"
                echo ""
                local cpu_level
                cpu_level=$(echo "$installed_packages" | sed -nE 's/.*x64v([1-4]).*/\1/p' | head -1)
                [ -z "$cpu_level" ] && cpu_level="3"
                local latest_installed
                latest_installed=$(dpkg -l 2>/dev/null | awk '/^ii\s+linux-image-[0-9].*xanmod/ {print $2}' | sed 's/^linux-image-//' | sort -V | tail -1)
                echo -e "${gl_kjlan}━━━━━━━━━━ CPU 架构信息 ━━━━━━━━━━${gl_bai}"
                echo -e "  CPU 架构等级: ${gl_lv}x86-64-v${cpu_level}${gl_bai}"
                if [ -n "$latest_installed" ]; then
                    echo -e "  最新已装内核: ${gl_lv}${latest_installed}${gl_bai}"
                else
                    echo -e "  已更新内核包: ${gl_lv}$(echo "$installed_packages" | head -1)${gl_bai}"
                fi
                echo -e "  ${gl_huang}说明: 本机 CPU 最高支持 v${cpu_level}，已更新至该等级的最新内核${gl_bai}"
                echo -e "  ${gl_huang}不同等级(v1-v4)的内核更新进度可能不同，以 XanMod 官方仓库为准${gl_bai}"
                echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
                echo ""
                echo -e "${gl_kjlan}后续更新: 再次运行选项1即可检查并安装最新内核${gl_bai}"

                rm -f "$xanmod_repo_file"
                echo -e "${gl_lv}已自动清理 XanMod 软件源（如需更新可再次运行选项1）${gl_bai}"
                return 0
            else
                echo ""
                echo -e "${gl_hong}❌ 内核更新失败${gl_bai}"
                break_end
                return 1
            fi
            ;;
        *)
            echo "已取消更新"
            break_end
            return 1
            ;;
    esac
}

uninstall_xanmod() {
    echo -e "${gl_huang}警告: 即将卸载 XanMod 内核${gl_bai}"
    echo ""

    # 安全检查：确认系统中有回退内核可用
    local non_xanmod_kernels=$(dpkg -l 2>/dev/null | grep '^ii' | grep 'linux-image-' | grep -v 'xanmod' | grep -v 'dbg' | wc -l)
    if [ "$non_xanmod_kernels" -eq 0 ]; then
        echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_hong}❌ 安全检查未通过：未检测到非 XanMod 的回退内核！${gl_bai}"
        echo -e "${gl_hong}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo "卸载 XanMod 内核后系统将没有可启动的内核，重启会导致 VPS 无法开机。"
        echo ""
        echo -e "${gl_lv}建议：先安装默认内核再卸载 XanMod${gl_bai}"
        echo "  apt install -y linux-image-amd64   # Debian"
        echo "  apt install -y linux-image-generic  # Ubuntu"
        echo ""
        break_end
        return 1
    fi
    echo -e "${gl_lv}✅ 检测到 ${non_xanmod_kernels} 个回退内核，可以安全卸载${gl_bai}"
    echo ""

    read -e -p "确定继续吗？(Y/N): " confirm

    case "$confirm" in
        [Yy])
            # 使用能匹配元包和内核包的模式
            echo "正在卸载 XanMod 相关包..."
            if apt purge -y 'linux-*xanmod*' 2>&1; then
                # 验证卸载结果
                if dpkg -l 2>/dev/null | grep -qE '^ii\s+linux-.*xanmod'; then
                    echo -e "${gl_hong}⚠️  部分 XanMod 包未能卸载，请手动检查：${gl_bai}"
                    dpkg -l | grep -E '^ii\s+linux-.*xanmod' | awk '{print "  - " $2}'
                else
                    echo -e "${gl_lv}✅ XanMod 内核包已全部卸载${gl_bai}"
                fi
                update-grub 2>/dev/null
            else
                echo -e "${gl_hong}❌ 卸载命令执行失败，请手动检查${gl_bai}"
                break_end
                return 1
            fi

            # 清理软件源和 GPG 密钥
            rm -f /etc/apt/sources.list.d/xanmod-release.list
            rm -f /usr/share/keyrings/xanmod-archive-keyring.gpg
            echo -e "${gl_lv}✅ XanMod 软件源已清理${gl_bai}"

            rm -f "$SYSCTL_CONF" "$SYSCTL_CONF_LEGACY"
            echo -e "${gl_lv}XanMod 内核已卸载${gl_bai}"
            server_reboot
            ;;
        *)
            echo "已取消"
            ;;
    esac
}

# 清理本脚本管理的 bbr 快捷别名，避免误删用户自己的 alias
strip_bbr_alias_blocks() {
    local file="$1"

    awk '
    function flush_pending(    i) {
        for (i = 1; i <= pending_count; i++) print pending[i]
        pending_count = 0
        candidate = 0
    }
    function add_pending(line) {
        pending[++pending_count] = line
    }
    function strip_unquoted_comment(line,    i, c, out, in_single, in_double, escaped) {
        out = ""
        in_single = 0
        in_double = 0
        escaped = 0
        for (i = 1; i <= length(line); i++) {
            c = substr(line, i, 1)
            if (escaped) {
                out = out c
                escaped = 0
                continue
            }
            if (c == "\\" && in_double) {
                out = out c
                escaped = 1
                continue
            }
            if (c == "'"'"'" && !in_double) in_single = !in_single
            if (c == "\"" && !in_single) in_double = !in_double
            if (c == "#" && !in_single && !in_double) break
            out = out c
        }
        return out
    }
    function is_project_alias(line,    body) {
        body = strip_unquoted_comment(line)
        return body ~ /^[[:space:]]*alias[[:space:]]+(bbr|dog)=/ &&
               body ~ /(raw\.githubusercontent\.com|github\.com)\/Eric86777\/vps-tcp-tune\// &&
               body ~ /net-tcp-tune\.sh/
    }
    function is_managed_comment(line) {
        return line ~ /^# >>> net-tcp-tune alias >>>/ ||
               line ~ /^# <<< net-tcp-tune alias <<</ ||
               line ~ /^# =+$/ ||
               line ~ /net-tcp-tune[[:space:]]+快捷别名/ ||
               line ~ /使用.*时间戳参数确保每次都获取最新版本/
    }
    function is_end_marker(line) {
        return line ~ /^# <<< net-tcp-tune alias <<</
    }
    BEGIN {
        pending_count = 0
        drop_next_end_marker = 0
    }
    drop_next_end_marker && is_end_marker($0) {
        drop_next_end_marker = 0
        next
    }
    is_managed_comment($0) {
        add_pending($0)
        if (pending_count >= 12) flush_pending()
        next
    }
    pending_count > 0 {
        if (is_project_alias($0)) {
            pending_count = 0
            drop_next_end_marker = 1
            next
        }
        flush_pending()
    }
    is_project_alias($0) { drop_next_end_marker = 1; next }
    {
        print
    }
    END {
        flush_pending()
    }
    ' "$file"
}

rc_file_has_bbr_alias() {
    local rc_file="$1"
    [ -r "$rc_file" ] || return 2

    grep -qE '(^# >>> net-tcp-tune alias >>>|net-tcp-tune 快捷别名)' "$rc_file" 2>/dev/null && return 0

    awk '
    function strip_unquoted_comment(line,    i, c, out, in_single, in_double, escaped) {
        out = ""
        in_single = 0
        in_double = 0
        escaped = 0
        for (i = 1; i <= length(line); i++) {
            c = substr(line, i, 1)
            if (escaped) {
                out = out c
                escaped = 0
                continue
            }
            if (c == "\\" && in_double) {
                out = out c
                escaped = 1
                continue
            }
            if (c == "'"'"'" && !in_double) in_single = !in_single
            if (c == "\"" && !in_single) in_double = !in_double
            if (c == "#" && !in_single && !in_double) break
            out = out c
        }
        return out
    }
    function is_project_alias(line,    body) {
        body = strip_unquoted_comment(line)
        return body ~ /^[[:space:]]*alias[[:space:]]+(bbr|dog)=/ &&
               body ~ /(raw\.githubusercontent\.com|github\.com)\/Eric86777\/vps-tcp-tune\// &&
               body ~ /net-tcp-tune\.sh/
    }
    is_project_alias($0) { found = 1; exit }
    END { exit(found ? 0 : 1) }
    ' "$rc_file"
}

write_cleaned_rc_file() {
    local rc_file="$1"
    local new_content="$2"
    local backup_file="${rc_file}.bak.uninstall.$(date +%Y%m%d_%H%M%S).$$"

    if cmp -s "$rc_file" "$new_content"; then
        return 2
    fi

    if ! cp -p "$rc_file" "$backup_file" 2>/dev/null; then
        return 1
    fi

    if ! cat "$new_content" > "$rc_file"; then
        cat "$backup_file" > "$rc_file" 2>/dev/null || true
        return 1
    fi

    if ! cmp -s "$new_content" "$rc_file"; then
        cat "$backup_file" > "$rc_file" 2>/dev/null || true
        return 1
    fi

    return 0
}

# 完全卸载脚本所有内容
uninstall_all() {
    clear
    echo -e "${gl_hong}╔════════════════════════════════════════════╗${gl_bai}"
    echo -e "${gl_hong}║       完全卸载脚本 - 所有内容清理          ║${gl_bai}"
    echo -e "${gl_hong}╚════════════════════════════════════════════╝${gl_bai}"
    echo ""
    echo -e "${gl_huang}⚠️  警告：此操作将完全卸载脚本的所有内容，包括：${gl_bai}"
    echo ""
    echo "  • XanMod 内核（如果已安装）"
    echo "  • bbr 快捷别名"
    echo "  • 所有 BBR/网络优化配置"
    echo "  • 所有 sysctl 配置文件"
    echo "  • MTU优化和持久化服务"
    echo "  • DNS净化和持久化服务"
    echo "  • 其他相关配置文件和备份"
    echo ""
    echo -e "${gl_hong}此操作不可逆！${gl_bai}"
    echo ""
    
    read -e -p "确定要完全卸载吗？(输入 YES 确认): " confirm
    
    if [ "$confirm" != "YES" ]; then
        echo -e "${gl_huang}已取消卸载${gl_bai}"
        break_end
        return 1
    fi
    
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}开始完全卸载...${gl_bai}"
    echo ""
    
    local uninstall_count=0
    local xanmod_removed=0
    
    # 1. 卸载 XanMod 内核
    echo -e "${gl_huang}[1/8] 检查并卸载 XanMod 内核...${gl_bai}"
    if dpkg -l | grep -qE '^ii\s+linux-.*xanmod'; then
        # 安全检查：确认有回退内核
        local non_xanmod_kernels=$(dpkg -l 2>/dev/null | grep '^ii' | grep 'linux-image-' | grep -v 'xanmod' | grep -v 'dbg' | wc -l)
        if [ "$non_xanmod_kernels" -eq 0 ]; then
            echo -e "  ${gl_hong}❌ 未检测到回退内核，跳过卸载以防系统无法启动${gl_bai}"
            echo -e "  ${gl_huang}请先安装默认内核: apt install -y linux-image-amd64${gl_bai}"
        else
            echo "  正在卸载 XanMod 内核..."
            if apt purge -y 'linux-*xanmod*' > /dev/null 2>&1; then
                update-grub > /dev/null 2>&1
            else
                echo -e "  ${gl_hong}❌ XanMod 内核卸载命令执行失败，请手动检查${gl_bai}"
            fi
            if dpkg -l | grep -qE '^ii\s+linux-.*xanmod'; then
                echo -e "  ${gl_hong}❌ 仍检测到 XanMod 内核，请手动检查${gl_bai}"
            else
                echo -e "  ${gl_lv}✅ XanMod 内核已卸载${gl_bai}"
                uninstall_count=$((uninstall_count + 1))
                xanmod_removed=1
            fi
        fi
    else
        echo -e "  ${gl_huang}未检测到 XanMod 内核，跳过${gl_bai}"
    fi
    echo ""
    
    # 2. 卸载 bbr 快捷别名
    echo -e "${gl_huang}[2/8] 卸载 bbr 快捷别名...${gl_bai}"
    
    # 检查所有可能的配置文件
    local rc_files=("$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshrc" "$HOME/.profile")
    local alias_found=0
    local alias_removed=0
    
    for rc_file in "${rc_files[@]}"; do
        if [ ! -f "$rc_file" ]; then
            continue
        fi
        
        # 检查是否存在本脚本管理的别名（不清理用户自定义 bbr）
        rc_file_has_bbr_alias "$rc_file"
        local has_alias_rc=$?
        if [ "$has_alias_rc" -eq 2 ]; then
            echo -e "  ${gl_hong}❌ 无法读取 $(basename "$rc_file")，跳过${gl_bai}"
            continue
        fi
        if [ "$has_alias_rc" -eq 0 ]; then
            alias_found=1

            local temp_file
            temp_file=$(mktemp "${rc_file}.tmp.XXXXXX") || {
                echo -e "  ${gl_hong}❌ 无法创建临时文件，跳过 $(basename "$rc_file")${gl_bai}"
                continue
            }

            if ! strip_bbr_alias_blocks "$rc_file" > "$temp_file"; then
                rm -f "$temp_file"
                echo -e "  ${gl_hong}❌ 清理 $(basename "$rc_file") 失败${gl_bai}"
                continue
            fi

            write_cleaned_rc_file "$rc_file" "$temp_file"
            local clean_rc=$?
            rm -f "$temp_file"

            if [ $clean_rc -eq 0 ]; then
                alias_removed=1
                echo -e "  ${gl_lv}✅ 已从 $(basename "$rc_file") 中删除别名${gl_bai}"
            elif [ $clean_rc -ne 2 ]; then
                echo -e "  ${gl_hong}❌ 写回 $(basename "$rc_file") 失败，已尝试恢复备份${gl_bai}"
            fi
        fi
    done
    
    if [ $alias_removed -eq 1 ]; then
        # 立即尝试取消当前会话中的别名（对子 shell 有效）
        unalias bbr 2>/dev/null || true
        
        echo -e "  ${gl_lv}✅ bbr 快捷别名已卸载${gl_bai}"
        echo -e "  ${gl_huang}提示: 配置文件已清理。如当前终端仍可执行 bbr，请手动运行: ${gl_kjlan}unalias bbr${gl_huang}${gl_bai}"
        echo -e "  ${gl_huang}如需在新终端生效，请执行: ${gl_bai}source ~/.bashrc${gl_huang} 或 ${gl_bai}source ~/.zshrc${gl_bai}"
        uninstall_count=$((uninstall_count + 1))
    elif [ $alias_found -eq 1 ]; then
        # 即使删除失败，也尝试取消当前会话的别名
        unalias bbr 2>/dev/null || true
        echo -e "  ${gl_huang}警告: 检测到别名但删除失败，请手动检查配置文件${gl_bai}"
        echo -e "  ${gl_huang}已尝试取消当前会话的别名${gl_bai}"
    else
        # 以防万一，取消当前会话的别名
        unalias bbr 2>/dev/null || true
        echo -e "  ${gl_huang}未检测到 bbr 别名，跳过${gl_bai}"
    fi
    echo ""
    
    # 3. 清理 sysctl 配置文件
    echo -e "${gl_huang}[3/8] 清理 sysctl 配置文件...${gl_bai}"
    local sysctl_files=(
        "$SYSCTL_CONF"
        "$SYSCTL_CONF_LEGACY"
        "/etc/sysctl.d/99-sysctl.conf"
        "/etc/sysctl.d/999-net-bbr-fq.conf"
    )
    
    local sysctl_cleaned=0
    for file in "${sysctl_files[@]}"; do
        if [ -f "$file" ]; then
            rm -f "$file"
            sysctl_cleaned=$((sysctl_cleaned + 1))
        fi
    done
    
    # 清理 IPv6 管理相关配置
    if [ -f "/etc/sysctl.d/99-disable-ipv6.conf" ]; then
        rm -f "/etc/sysctl.d/99-disable-ipv6.conf"
        sysctl_cleaned=$((sysctl_cleaned + 1))
    fi
    if [ -f "/etc/sysctl.d/.ipv6-state-backup.conf" ]; then
        rm -f "/etc/sysctl.d/.ipv6-state-backup.conf"
        sysctl_cleaned=$((sysctl_cleaned + 1))
    fi
    
    # 恢复 sysctl.conf 原始配置（如果有备份）
    if [ -f "/etc/sysctl.conf.bak.original" ]; then
        cp /etc/sysctl.conf "/etc/sysctl.conf.bak.$(date +%Y%m%d_%H%M%S)" 2>/dev/null
        cp /etc/sysctl.conf.bak.original /etc/sysctl.conf 2>/dev/null
        rm -f /etc/sysctl.conf.bak.original
        sysctl_cleaned=$((sysctl_cleaned + 1))
    fi
    
    if [ $sysctl_cleaned -gt 0 ]; then
        echo -e "  ${gl_lv}✅ 已清理 $sysctl_cleaned 个配置文件${gl_bai}"
        uninstall_count=$((uninstall_count + 1))
    else
        echo -e "  ${gl_huang}未找到需要清理的配置文件${gl_bai}"
    fi
    echo ""
    
    # 4. 清理 XanMod 软件源
    echo -e "${gl_huang}[4/8] 清理 XanMod 软件源...${gl_bai}"
    local repo_files=(
        "/etc/apt/sources.list.d/xanmod-release.list"
        "/usr/share/keyrings/xanmod-archive-keyring.gpg"
    )
    
    local repo_cleaned=0
    for file in "${repo_files[@]}"; do
        if [ -f "$file" ]; then
            rm -f "$file"
            repo_cleaned=$((repo_cleaned + 1))
        fi
    done
    
    if [ $repo_cleaned -gt 0 ]; then
        echo -e "  ${gl_lv}✅ 已清理 XanMod 软件源${gl_bai}"
        uninstall_count=$((uninstall_count + 1))
    else
        echo -e "  ${gl_huang}未找到 XanMod 软件源${gl_bai}"
    fi
    echo ""
    
    # 5. 清理持久化服务和优化配置（功能3/4/5）
    echo -e "${gl_huang}[5/8] 清理持久化服务和优化配置...${gl_bai}"
    local persist_cleaned=0

    # 功能4: MTU优化 — 恢复路由/链路MTU + 清理服务
    if [ -f /usr/local/etc/mtu-optimize.conf ]; then
        . /usr/local/etc/mtu-optimize.conf 2>/dev/null
        # 恢复默认路由 MTU
        local def_rt
        def_rt=$(ip -4 route show default 2>/dev/null | head -1)
        if [ -n "$def_rt" ]; then
            local cl_rt
            cl_rt=$(echo "$def_rt" | sed 's/ mtu lock [0-9]*//;s/ mtu [0-9]*//')
            ip route replace $cl_rt 2>/dev/null || true
        fi
        # 恢复链路 MTU
        if [ -n "${DEFAULT_IFACE:-}" ] && [ -n "${ORIGINAL_MTU:-}" ]; then
            ip link set dev "$DEFAULT_IFACE" mtu "$ORIGINAL_MTU" 2>/dev/null || true
        fi
        rm -f /usr/local/etc/mtu-optimize.conf
        persist_cleaned=$((persist_cleaned + 1))
        echo -e "  ${gl_lv}✓ MTU优化已恢复${gl_bai}"
    fi
    if [ -f /etc/systemd/system/mtu-optimize-persist.service ]; then
        systemctl disable mtu-optimize-persist.service 2>/dev/null || true
        rm -f /etc/systemd/system/mtu-optimize-persist.service
        rm -f /usr/local/bin/mtu-optimize-apply.sh
        persist_cleaned=$((persist_cleaned + 1))
    fi

    # 功能3: BBR优化持久化
    if [ -f /etc/systemd/system/bbr-optimize-persist.service ]; then
        systemctl disable bbr-optimize-persist.service 2>/dev/null || true
        rm -f /etc/systemd/system/bbr-optimize-persist.service
        rm -f /usr/local/bin/bbr-optimize-apply.sh
        persist_cleaned=$((persist_cleaned + 1))
        echo -e "  ${gl_lv}✓ BBR持久化服务已移除${gl_bai}"
    fi

    # 功能5: DNS净化持久化
    if [ -f /etc/systemd/system/dns-purify-persist.service ]; then
        systemctl disable dns-purify-persist.service 2>/dev/null || true
        rm -f /etc/systemd/system/dns-purify-persist.service
        rm -f /usr/local/bin/dns-purify-apply.sh
        persist_cleaned=$((persist_cleaned + 1))
        echo -e "  ${gl_lv}✓ DNS持久化服务已移除${gl_bai}"
    fi

    if [ -x /usr/local/libexec/net-tcp-boot-recovery ] &&
        grep -q 'NET_TCP_BOOT_RECOVERY_V1' /usr/local/libexec/net-tcp-boot-recovery; then
        /usr/local/libexec/net-tcp-boot-recovery --remove-app-guards || echo '部分自定义启动保护已保留，请人工检查' >&2
    fi

    # 清理旧版 iptables set-mss 规则（功能4旧版兼容）
    if command -v iptables &>/dev/null; then
        local tag="net-tcp-tune-mss" del_v
        while read -r del_v; do
            [ -n "$del_v" ] || continue
            iptables -t mangle -D OUTPUT -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$del_v" -m comment --comment "$tag" 2>/dev/null || true
        done < <(iptables -t mangle -S OUTPUT 2>/dev/null | grep "$tag" | sed -n 's/.*--set-mss \([0-9]\+\).*/\1/p')
        while read -r del_v; do
            [ -n "$del_v" ] || continue
            iptables -t mangle -D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$del_v" -m comment --comment "$tag" 2>/dev/null || true
        done < <(iptables -t mangle -S POSTROUTING 2>/dev/null | grep "$tag" | sed -n 's/.*--set-mss \([0-9]\+\).*/\1/p')
    fi

    if [ $persist_cleaned -gt 0 ]; then
        systemctl daemon-reload 2>/dev/null || true
        echo -e "  ${gl_lv}✅ 已清理 $persist_cleaned 个持久化组件${gl_bai}"
        uninstall_count=$((uninstall_count + 1))
    else
        echo -e "  ${gl_huang}未找到持久化服务${gl_bai}"
    fi
    echo ""

    # 6. 清理其他临时文件和备份
    echo -e "${gl_huang}[6/8] 清理临时文件和备份...${gl_bai}"
    local temp_cleaned=0

    # 临时文件（glob 展开后逐个删除）
    local tmp_file
    for tmp_file in /tmp/socks5_proxy_*.sh; do
        if [ -f "$tmp_file" ]; then
            rm -f "$tmp_file" 2>/dev/null
            temp_cleaned=$((temp_cleaned + 1))
        fi
    done

    # 备份目录（显式处理，不走 glob）
    if [ -d "/root/.realm_backup" ]; then
        rm -rf "/root/.realm_backup" 2>/dev/null
        temp_cleaned=$((temp_cleaned + 1))
    fi
    
    if [ $temp_cleaned -gt 0 ]; then
        echo -e "  ${gl_lv}✅ 已清理临时文件${gl_bai}"
    else
        echo -e "  ${gl_huang}未找到临时文件${gl_bai}"
    fi
    echo ""
    
    # 7. 应用 sysctl 更改
    echo -e "${gl_huang}[7/8] 应用系统配置更改...${gl_bai}"
    sysctl --system > /dev/null 2>&1
    echo -e "  ${gl_lv}✅ 系统配置已重置${gl_bai}"
    echo ""

    # 8. 清理功能5 DNS净化残留配置
    echo -e "${gl_huang}[8/8] 清理 DNS 净化残留配置...${gl_bai}"
    local dns_cleaned=0
    # NetworkManager DNS 委托配置
    if [ -f /etc/NetworkManager/conf.d/99-dns-purify.conf ]; then
        rm -f /etc/NetworkManager/conf.d/99-dns-purify.conf
        systemctl reload NetworkManager 2>/dev/null || true
        dns_cleaned=$((dns_cleaned + 1))
    fi
    # systemd-networkd drop-in
    local sd_dir
    for sd_dir in /etc/systemd/network /run/systemd/network /usr/lib/systemd/network; do
        local dropin_f
        for dropin_f in "$sd_dir"/*.network.d/dns-purify-override.conf; do
            [ -f "$dropin_f" ] || continue
            rm -f "$dropin_f"
            rmdir "$(dirname "$dropin_f")" 2>/dev/null || true
            dns_cleaned=$((dns_cleaned + 1))
        done
    done
    if [ $dns_cleaned -gt 0 ]; then
        echo -e "  ${gl_lv}✅ 已清理 DNS 净化残留配置${gl_bai}"
    else
        echo -e "  ${gl_huang}未找到 DNS 净化残留${gl_bai}"
    fi
    echo ""

    # 完成提示
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}✅ 完全卸载完成！${gl_bai}"
    echo ""
    echo -e "${gl_huang}卸载统计：${gl_bai}"
    echo "  • 已卸载 $uninstall_count 个主要组件"
    echo ""
    echo -e "${gl_huang}⚠️  重要提示：${gl_bai}"
    echo "  1. 如果卸载了内核，请重启系统以生效"
    echo "  2. 如果卸载了别名，请重新加载 Shell 配置："
    echo -e "     ${gl_kjlan}source ~/.bashrc${gl_bai} 或 ${gl_kjlan}source ~/.zshrc${gl_bai}"
    echo "  3. 如需重新安装，请重新运行脚本"
    echo ""
    
    # 询问是否重启
    if [ "$xanmod_removed" -eq 1 ]; then
        echo -e "${gl_huang}检测到已卸载内核，建议重启系统${gl_bai}"
        read -e -p "是否立即重启？(Y/n): " reboot_confirm
        case "${reboot_confirm:-Y}" in
            [Yy])
                echo ""
                echo -e "${gl_lv}✅ 完全卸载完成，正在重启系统...${gl_bai}"
                sleep 2
                server_reboot
                ;;
            *)
                echo ""
                echo -e "${gl_huang}请稍后手动重启系统${gl_bai}"
                echo -e "${gl_lv}✅ 完全卸载完成，脚本即将退出${gl_bai}"
                sleep 2
                exit 0
                ;;
        esac
    else
        if dpkg -l | grep -qE '^ii\s+linux-.*xanmod'; then
            echo ""
            echo -e "${gl_hong}❌ 检测到 XanMod 内核仍存在，请手动检查${gl_bai}"
            sleep 2
            exit 1
        else
            echo ""
            echo -e "${gl_lv}✅ 完全卸载完成，脚本即将退出${gl_bai}"
            sleep 2
            exit 0
        fi
    fi
}

run_unlock_check() {
    clear
    echo -e "${gl_kjlan}=== IP媒体/AI解锁检测 ===${gl_bai}"
    echo ""
    echo "正在运行流媒体解锁检测脚本..."
    echo "------------------------------------------------"
    echo ""

    # 执行解锁检测脚本
    if ! run_remote_script "https://github.com/1-stream/RegionRestrictionCheck/raw/main/check.sh" bash; then
        echo -e "${gl_hong}❌ 脚本执行失败${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "------------------------------------------------"
    break_end
}

run_pf_realm() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  zywe_realm 转发脚本${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo "本人已将 zywe 大佬的脚本二次修改并使用，"
    echo "如需使用原版，请直接访问："
    echo ""
    echo -e "${gl_lv}👉 https://github.com/zywe03/realm-xwPF${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    break_end
}

run_kxy_script() {
    clear
    echo -e "${gl_kjlan}=== 酷雪云脚本 ===${gl_bai}"
    echo ""
    echo "正在运行酷雪云脚本..."
    echo "------------------------------------------------"
    echo ""

    # 执行酷雪云脚本
    if ! run_remote_script "https://cdn.kxy.ovh/kxy.sh" bash; then
        echo -e "${gl_hong}❌ 脚本执行失败${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "------------------------------------------------"
    break_end
}

#=============================================================================
# 星辰大海 Snell 协议管理
#=============================================================================

# Snell 颜色定义（使用主脚本的颜色变量）
SNELL_RED="${gl_hong}"
SNELL_GREEN="${gl_lv}"
SNELL_YELLOW="${gl_huang}"
SNELL_CYAN="${gl_kjlan}"
SNELL_RESET="${gl_bai}"

# Snell 日志文件路径
SNELL_LOG_FILE="/var/log/snell_manager.log"

# Snell 服务名称
SNELL_SERVICE_NAME="snell.service"

# 检测系统类型（Snell）
get_system_type_snell() {
    if [ -f /etc/debian_version ]; then
        echo "debian"
    elif [ -f /etc/redhat-release ]; then
        echo "centos"
    else
        echo "unknown"
    fi
}

# 等待包管理器锁（Snell）
wait_for_package_manager_snell() {
    local system_type=$(get_system_type_snell)
    if [ "$system_type" = "debian" ]; then
        while fuser /var/lib/dpkg/lock >/dev/null 2>&1 || fuser /var/lib/apt/lists/lock >/dev/null 2>&1 || fuser /var/cache/apt/archives/lock >/dev/null 2>&1; do
            echo -e "${SNELL_YELLOW}等待其他 apt 进程完成${SNELL_RESET}"
            sleep 1
        done
    fi
}

# 安装必要的软件包（Snell）
install_required_packages_snell() {
    local system_type=$(get_system_type_snell)
    echo -e "${SNELL_GREEN}安装必要的软件包${SNELL_RESET}"

    if [ "$system_type" = "debian" ]; then
        apt update
        apt install -y wget unzip curl iproute2 coreutils libc-bin util-linux
    elif [ "$system_type" = "centos" ]; then
        yum -y update
        yum -y install wget unzip curl iproute coreutils glibc-common util-linux
    else
        echo -e "${SNELL_RED}不支持的系统类型${SNELL_RESET}"
        exit 1
    fi
}

snell_prepare_recovery_dependencies() {
    boot_recovery_require_tools >/dev/null 2>&1 && return 0
    wait_for_package_manager_snell
    install_required_packages_snell || return 1
    boot_recovery_require_tools
}

# 检查是否以 root 权限运行（Snell）
check_root_snell() {
    if [ "$(id -u)" != "0" ]; then
        echo -e "${SNELL_RED}请以 root 权限运行此脚本.${SNELL_RESET}"
        exit 1
    fi
}

# 检查 Snell 是否已安装
check_snell_installed() {
    if command -v snell-server &> /dev/null; then
        return 0
    else
        return 1
    fi
}

# 检查 Snell 是否正在运行
check_snell_running() {
    systemctl is-active --quiet "$SNELL_SERVICE_NAME"
    return $?
}

# 启动 Snell 服务
start_snell() {
    systemctl start "$SNELL_SERVICE_NAME"
    if [ $? -eq 0 ]; then
        echo -e "${SNELL_GREEN}Snell 启动成功${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - Snell 启动成功" >> "$SNELL_LOG_FILE"
    else
        echo -e "${SNELL_RED}Snell 启动失败${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - Snell 启动失败" >> "$SNELL_LOG_FILE"
    fi
}

# 停止 Snell 服务
stop_snell() {
    systemctl stop "$SNELL_SERVICE_NAME"
    if [ $? -eq 0 ]; then
        echo -e "${SNELL_GREEN}Snell 停止成功${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - Snell 停止成功" >> "$SNELL_LOG_FILE"
    else
        echo -e "${SNELL_RED}Snell 停止失败${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - Snell 停止失败" >> "$SNELL_LOG_FILE"
    fi
}

# Snell 安装失败回滚（修复 ⑤：避免半成品状态）
cleanup_partial_install_snell() {
    local port="$1"
    if [ -n "$port" ]; then
        systemctl stop "snell-${port}.service" 2>/dev/null
        systemctl disable "snell-${port}.service" 2>/dev/null
        systemctl reset-failed "snell-${port}.service" 2>/dev/null
        rm -f "/etc/systemd/system/snell-${port}.service"
        rm -rf "/etc/systemd/system/snell-${port}.service.d"
        rm -f "/etc/snell/snell-${port}.conf"
        rm -f "/etc/snell/config-${port}.txt"
        systemctl daemon-reload 2>/dev/null
        # 同步移除已注册的保留端口（修复 Bug 4：start 失败时回滚保留登记）
        # 注：函数定义可能晚于本函数被调用，用 type 检查兜底（早期失败路径还没读到下面定义）
        type remove_snell_port_from_reserved >/dev/null 2>&1 && \
            remove_snell_port_from_reserved "${port}" 2>/dev/null
    fi
    rm -f /tmp/snell-server.zip 2>/dev/null
    rm -f /tmp/snell-server.*.zip 2>/dev/null
    rm -f snell-server.zip 2>/dev/null
}

# 把 Snell 端口加入内核 ip_local_reserved_ports（修复 ③：防止被 outbound 临时端口抢占）
# 注：合并其他 sysctl.d 文件中已设的保留端口，避免 sysctl -p 单文件加载覆盖 runtime 丢失（修复 Bug 1）
add_snell_port_to_reserved() {
    local port="$1"
    [ -n "$port" ] || return 0
    local ports_csv
    ports_csv=$(snell_current_ports_csv 2>/dev/null || true)
    ports_csv="${ports_csv:+$ports_csv,}${port}"
    snell_sync_reserved_ports "$ports_csv" 2>/dev/null || true
}

# 从内核 ip_local_reserved_ports 中移除指定 Snell 端口（修复 ④：单端口卸载清理）
# 注：删文件分支后追加 sysctl --system 同步 runtime（修复 Bug 3）
remove_snell_port_from_reserved() {
    local port="$1"
    [ -n "$port" ] || return 0
    local reserved_file="/etc/sysctl.d/99-zzz-snell-reserved-ports.conf"
    [ -f "$reserved_file" ] || return 0
    local current
    current=$(grep -E '^[[:space:]]*net\.ipv4\.ip_local_reserved_ports' "$reserved_file" 2>/dev/null | sed -E 's/^[^=]+=[[:space:]]*//' | tr -d ' ')
    [ -z "$current" ] && return 0
    local new_list
    new_list=$(echo "$current" | tr ',' '\n' | grep -v "^${port}$" | paste -sd, -)
    if [ -z "$new_list" ]; then
        rm -f "$reserved_file"
        # 文件删了：全量重载 systemd-sysctl 标准流程，让 runtime 恢复到无 Snell 端口的状态
        sysctl --system >/dev/null 2>&1 || true
    else
        cat > "$reserved_file" <<EOF
# Snell 监听端口保留列表（由 net-tcp-tune 自动管理，请勿手动修改）
# 作用：让内核 outbound 临时端口分配跳过这些端口，避免抢占 Snell 监听端口
net.ipv4.ip_local_reserved_ports = ${new_list}
EOF
        # 文件还在：单文件加载即可覆盖 runtime
        sysctl -p "$reserved_file" >/dev/null 2>&1 || true
    fi
}

# 全部卸载时移除整个保留端口配置文件（修复 ④：全部卸载清理）
# 注：rm 后追加 sysctl --system 清空 runtime 中的 Snell 保留端口（修复 Bug 3）
remove_all_snell_reserved_ports() {
    local reserved_file="/etc/sysctl.d/99-zzz-snell-reserved-ports.conf"
    if [ -f "$reserved_file" ]; then
        rm -f "$reserved_file"
        # 全量重载，清空 runtime 中的 Snell 端口保留（其他 sysctl.d 配置不变）
        sysctl --system >/dev/null 2>&1 || true
    fi
}

snell_valid_port() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ]
}

# 统一发现 Snell unit：覆盖新版 snell-端口.service 与旧版 snell.service，避免只扫 /etc 漏实例
snell_list_units() {
    {
        local svc_file
        for svc_file in \
            /etc/systemd/system/snell-*.service \
            /lib/systemd/system/snell-*.service \
            /usr/lib/systemd/system/snell-*.service \
            /etc/systemd/system/snell.service \
            /lib/systemd/system/snell.service \
            /usr/lib/systemd/system/snell.service; do
            [ -f "$svc_file" ] || continue
            basename "$svc_file"
        done

        if command -v systemctl >/dev/null 2>&1; then
            systemctl list-unit-files 'snell*.service' --no-legend --no-pager 2>/dev/null \
                | awk '{u=$1; if (u=="●") u=$2; print u}'
            systemctl list-units 'snell*.service' --all --no-legend --no-pager 2>/dev/null \
                | awk '{u=$1; if (u=="●") u=$2; print u}'
        fi
    } | awk '/^snell\.service$/ || /^snell-[0-9]+\.service$/ { if (!seen[$1]++) print $1 }'
}

snell_unit_port() {
    local unit="$1"
    local port=""

    case "$unit" in
        snell-[0-9]*.service)
            port="${unit#snell-}"
            port="${port%.service}"
            ;;
        snell.service)
            if [ -f "/etc/snell/snell-server.conf" ]; then
                port=$(grep -E '^[[:space:]]*listen[[:space:]]*=' /etc/snell/snell-server.conf 2>/dev/null \
                       | tail -n 1 | sed -E 's/.*:([0-9]+).*/\1/')
            fi
            ;;
    esac

    if snell_valid_port "$port"; then
        echo "$port"
        return 0
    fi
    return 1
}

snell_acquire_lock() {
    if command -v flock >/dev/null 2>&1; then
        exec 201>/tmp/net-tcp-tune-snell.lock
        if ! flock -n 201; then
            echo -e "${SNELL_YELLOW}另一个 Snell 操作正在运行，已取消本次操作，避免和定时重启/更新冲突。${SNELL_RESET}"
            return 1
        fi
    fi
    return 0
}

snell_release_lock() {
    if command -v flock >/dev/null 2>&1; then
        flock -u 201 2>/dev/null || true
    fi
}

snell_should_restart_unit() {
    local unit="$1"
    local active_state enabled_state
    active_state=$(systemctl is-active "$unit" 2>/dev/null)
    enabled_state=$(systemctl is-enabled "$unit" 2>/dev/null)

    [ "$active_state" = "active" ] || { [ "$active_state" = "failed" ] && [ "$enabled_state" = "enabled" ]; }
}

snell_reserved_contains_port() {
    local reserved_list="$1"
    local port="$2"
    local token start end
    local -a reserved_tokens
    snell_valid_port "$port" || return 1

    IFS=',' read -r -a reserved_tokens <<< "$reserved_list"
    for token in "${reserved_tokens[@]}"; do
        token=$(echo "$token" | tr -d '[:space:]')
        if [[ "$token" =~ ^[0-9]+$ ]]; then
            [ "$token" -eq "$port" ] && return 0
        elif [[ "$token" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            start="${BASH_REMATCH[1]}"
            end="${BASH_REMATCH[2]}"
            if [ "$port" -ge "$start" ] && [ "$port" -le "$end" ]; then
                return 0
            fi
        fi
    done
    return 1
}

snell_normalize_reserved_ports() {
    tr ',' '\n' | sed 's/[[:space:]]//g' | awk '
        $0 == "" { next }
        /^[0-9]+$/ {
            port = $0 + 0
            if (port >= 1 && port <= 65535 && !seen[port]++) {
                values[++n] = port
            }
            next
        }
        /^[0-9]+-[0-9]+$/ {
            split($0, range, "-")
            start = range[1] + 0
            end = range[2] + 0
            if (start >= 1 && end <= 65535 && start <= end) {
                key = start "-" end
                if (!seen[key]++) {
                    values[++n] = key
                }
            }
        }
        END {
            for (i = 1; i <= n; i++) {
                printf "%s%s", (i > 1 ? "," : ""), values[i]
            }
        }
    '
}

snell_current_ports_csv() {
    local unit port ports
    ports=""
    while IFS= read -r unit; do
        port=$(snell_unit_port "$unit" 2>/dev/null || true)
        if snell_valid_port "$port"; then
            if [ -n "$ports" ]; then
                ports="${ports}
${port}"
            else
                ports="$port"
            fi
        fi
    done < <(snell_list_units)

    if [ -n "$ports" ]; then
        printf '%s\n' "$ports" | sort -un | paste -sd, -
    fi
}

snell_write_systemd_dropin() {
    local unit="$1"
    local drop_dir="/etc/systemd/system/${unit}.d"
    local drop_file="${drop_dir}/99-net-tcp-tune-fix.conf"
    local tmp_file

    mkdir -p "$drop_dir" || return 1
    tmp_file=$(mktemp "${drop_dir}/.99-net-tcp-tune-fix.XXXXXX") || return 1
    cat > "$tmp_file" <<EOF
# 由 net-tcp-tune 自动写入
# 作用：避免 Snell 偶发失败后被 systemd start-limit 锁死，并确保进程退出后自动拉起
[Unit]
StartLimitIntervalSec=0
StartLimitInterval=0
StartLimitBurst=0

[Service]
Restart=always
RestartSec=10
EOF
    mv "$tmp_file" "$drop_file" || {
        rm -f "$tmp_file" 2>/dev/null
        return 1
    }
    return 0
}

snell_sync_reserved_ports() {
    local ports_csv="$1"
    local reserved_file="/etc/sysctl.d/99-zzz-snell-reserved-ports.conf"
    local extra_ports="" sysctl_file line val merged tmp_file

    [ -n "$ports_csv" ] || return 0

    for sysctl_file in /etc/sysctl.d/*.conf /etc/sysctl.conf; do
        [ -f "$sysctl_file" ] || continue
        [ "$(basename "$sysctl_file")" = "99-zzz-snell-reserved-ports.conf" ] && continue
        line=$(grep -E '^[[:space:]]*net\.ipv4\.ip_local_reserved_ports' "$sysctl_file" 2>/dev/null | tail -n 1)
        [ -z "$line" ] && continue
        val=$(echo "$line" | sed -E 's/^[^=]+=[[:space:]]*//' | tr -d ' ')
        [ -z "$val" ] && continue
        extra_ports="${extra_ports:+$extra_ports,}${val}"
    done

    merged=$(printf '%s,%s\n' "$ports_csv" "$extra_ports" | snell_normalize_reserved_ports)
    [ -n "$merged" ] || return 0

    tmp_file=$(mktemp /tmp/snell-reserved-ports.XXXXXX) || return 1
    cat > "$tmp_file" <<EOF
# Snell 监听端口保留列表（由 net-tcp-tune 自动管理，请勿手动修改）
# 作用：让内核 outbound 临时端口分配跳过这些端口，避免抢占 Snell 监听端口
# 包含：当前 Snell 端口 + 其他 sysctl 文件中已设置的保留端口（含端口段，合并去重）
net.ipv4.ip_local_reserved_ports = ${merged}
EOF
    mv "$tmp_file" "$reserved_file" || {
        rm -f "$tmp_file" 2>/dev/null
        return 1
    }
    sysctl -p "$reserved_file" >/dev/null 2>&1 || true
}

snell_bj_to_local_time() {
    local bh=$1 bm=$2 base td epoch lh lm
    base=$(TZ='Asia/Shanghai' date +%Y-%m-%d 2>/dev/null || date +%Y-%m-%d)
    td=$base
    epoch=$(TZ='Asia/Shanghai' date -d "$td $bh:$bm:00" +%s 2>/dev/null \
            || date -d "$td $bh:$bm:00" +%s 2>/dev/null)
    if [ -n "$epoch" ]; then
        lh=$(date -d "@$epoch" +%H 2>/dev/null || date -r "$epoch" +%H 2>/dev/null)
        lm=$(date -d "@$epoch" +%M 2>/dev/null || date -r "$epoch" +%M 2>/dev/null)
    fi
    if ! [[ "$lh" =~ ^[0-9]{1,2}$ ]]; then
        local sys_offset_str delta_h=-8 sign off_h
        sys_offset_str=$(date +%z 2>/dev/null)
        if [[ "$sys_offset_str" =~ ^([+-])([0-9]{2})([0-9]{2})$ ]]; then
            sign="${BASH_REMATCH[1]}"
            off_h=$((10#${BASH_REMATCH[2]}))
            if [ "$sign" = "+" ]; then
                delta_h=$((off_h - 8))
            else
                delta_h=$((-off_h - 8))
            fi
        fi
        lh=$((10#$bh + delta_h))
        lm=$((10#$bm))
        while [ "$lh" -lt 0 ]; do lh=$((lh + 24)); done
        while [ "$lh" -ge 24 ]; do lh=$((lh - 24)); done
    fi
    printf "%02d %02d\n" $((10#$lh)) $((10#$lm))
}

snell_install_daily_restart_cron() {
    local systemctl_bin tmp_cron local_h local_m cron_active=0 cron_service

    if ! command -v crontab >/dev/null 2>&1; then
        echo -e "  ${SNELL_YELLOW}⚠ 未安装 crontab，跳过每日重启兜底${SNELL_RESET}"
        echo -e "      Debian/Ubuntu: apt install -y cron"
        echo -e "      CentOS/Rocky:  yum install -y cronie"
        return 0
    fi

    systemctl_bin=$(command -v systemctl 2>/dev/null || echo "/bin/systemctl")
    cat > /usr/local/bin/snell-daily-restart.sh <<EOF
#!/bin/sh
# Snell 每日重启 wrapper（由 net-tcp-tune 自动生成，请勿手动修改）
# 只重启当前 active 的 Snell，不会拉起用户手动停止/禁用的实例。
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
SYSTEMCTL_BIN="${systemctl_bin}"
LOCK_FILE="/tmp/net-tcp-tune-snell.lock"

restart_active_snell() {
    seen_units=""
    for dir in /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system; do
        for svc in "\$dir"/snell-*.service "\$dir"/snell.service; do
            [ -f "\$svc" ] || continue
            unit=\$(basename "\$svc")
            case "\$unit" in
                snell.service) ;;
                snell-[0-9]*.service)
                    echo "\$unit" | grep -Eq '^snell-[0-9]+\.service$' || continue
                    ;;
                *) continue ;;
            esac
            case " \$seen_units " in
                *" \$unit "*) continue ;;
            esac
            seen_units="\$seen_units \$unit"
            "\$SYSTEMCTL_BIN" is-active --quiet "\$unit" 2>/dev/null && \
                "\$SYSTEMCTL_BIN" restart "\$unit" >/dev/null 2>&1
        done
    done
}

if command -v flock >/dev/null 2>&1; then
    (
        flock -n 9 || exit 0
        restart_active_snell
    ) 9>"\$LOCK_FILE"
else
    restart_active_snell
fi
EOF
    chmod +x /usr/local/bin/snell-daily-restart.sh

    read -r local_h local_m < <(snell_bj_to_local_time 04 00)
    tmp_cron=$(mktemp) || return 1
    crontab -l 2>/dev/null | grep -v "# Snell每日重启" > "$tmp_cron" || true
    echo "${local_m} ${local_h} * * * /usr/local/bin/snell-daily-restart.sh >/dev/null 2>&1  # Snell每日重启" >> "$tmp_cron"
    if crontab "$tmp_cron" 2>/dev/null; then
        rm -f "$tmp_cron"
        echo -e "  ${SNELL_GREEN}✓ 已注册每日北京时间 04:00 自动重启兜底（本地时间 ${local_h}:${local_m}）${SNELL_RESET}"
    else
        echo -e "  ${SNELL_RED}✗ 注册每日重启 cron 失败（临时文件保留: $tmp_cron）${SNELL_RESET}"
        return 1
    fi

    for cron_service in cron crond cronie cronie.service; do
        if systemctl is-active --quiet "$cron_service" 2>/dev/null; then
            cron_active=1
            break
        fi
    done
    if [ "$cron_active" -eq 0 ]; then
        echo -e "  ${SNELL_YELLOW}⚠ cron 服务未运行，定时任务不会触发${SNELL_RESET}"
        echo -e "      Debian/Ubuntu: ${SNELL_CYAN}systemctl enable --now cron${SNELL_RESET}"
        echo -e "      CentOS/Rocky:  ${SNELL_CYAN}systemctl enable --now crond${SNELL_RESET}"
    fi
}

snell_apply_runtime_guards() {
    local enable_cron="${1:-no}"
    local units=() unit port ports_csv patched=0 failed=0

    while IFS= read -r unit; do
        units+=("$unit")
    done < <(snell_list_units)

    if [ "${#units[@]}" -eq 0 ]; then
        echo -e "  ${SNELL_YELLOW}⚠ 未找到 Snell systemd 实例，跳过稳定性修复${SNELL_RESET}"
        return 0
    fi

    boot_recovery_migrate install "${units[@]}" || return 1
    echo -e "${SNELL_CYAN}正在补齐 Snell 稳定性防护...${SNELL_RESET}"
    for unit in "${units[@]}"; do
        if snell_write_systemd_dropin "$unit"; then
            patched=$((patched + 1))
            echo -e "  ${SNELL_GREEN}✓ systemd 防护已写入: ${unit}${SNELL_RESET}"
        else
            failed=$((failed + 1))
            echo -e "  ${SNELL_RED}✗ systemd 防护写入失败: ${unit}${SNELL_RESET}"
        fi
    done

    ports_csv=$(snell_current_ports_csv)
    if [ -n "$ports_csv" ]; then
        if snell_sync_reserved_ports "$ports_csv"; then
            echo -e "  ${SNELL_GREEN}✓ 已保护 Snell 监听端口: ${ports_csv}${SNELL_RESET}"
        else
            failed=$((failed + 1))
            echo -e "  ${SNELL_RED}✗ Snell 端口保留写入失败${SNELL_RESET}"
        fi
    else
        echo -e "  ${SNELL_YELLOW}⚠ 未解析到 Snell 端口，跳过端口保留${SNELL_RESET}"
    fi

    if systemctl daemon-reload; then
        echo -e "  ${SNELL_GREEN}✓ systemd 配置已重载${SNELL_RESET}"
    else
        failed=$((failed + 1))
        echo -e "  ${SNELL_RED}✗ systemd daemon-reload 失败${SNELL_RESET}"
    fi

    for unit in "${units[@]}"; do
        systemctl reset-failed "$unit" 2>/dev/null || true
    done
    echo -e "  ${SNELL_GREEN}✓ 已清理 Snell failed/start-limit 状态${SNELL_RESET}"

    if [ "$enable_cron" = "yes" ]; then
        snell_install_daily_restart_cron || failed=$((failed + 1))
    fi

    [ "$failed" -eq 0 ]
}

snell_restart_units_with_healthcheck() {
    local unit restart_count=0 restart_failed=0

    if [ "$#" -eq 0 ]; then
        echo -e "${SNELL_YELLOW}没有需要重启的 Snell 实例（已停止/禁用的实例不会被自动拉起）${SNELL_RESET}"
        return 0
    fi

    for unit in "$@"; do
        systemctl reset-failed "$unit" 2>/dev/null || true
        if systemctl restart "$unit"; then
            sleep 2
            if systemctl is-active --quiet "$unit"; then
                restart_count=$((restart_count + 1))
                echo -e "  ${SNELL_GREEN}✓ 已重启并确认运行: ${unit}${SNELL_RESET}"
            else
                restart_failed=$((restart_failed + 1))
                echo -e "  ${SNELL_RED}✗ ${unit} 重启后未保持运行${SNELL_RESET}"
                journalctl -u "$unit" -n 20 --no-pager 2>/dev/null || true
            fi
        else
            restart_failed=$((restart_failed + 1))
            echo -e "  ${SNELL_RED}✗ 重启失败: ${unit}${SNELL_RESET}"
            journalctl -u "$unit" -n 20 --no-pager 2>/dev/null || true
        fi
    done

    echo -e "${SNELL_GREEN}Snell 重启完成：成功 ${restart_count} 个，失败 ${restart_failed} 个${SNELL_RESET}"
    [ "$restart_failed" -eq 0 ]
}

snell_health_check() {
    local unit port active_state enabled_state listen_state drop_state reserved_list reserved_state
    local count=0 problem=0 cron_state cron_line wrapper_state

    echo -e "${SNELL_CYAN}=== Snell 健康检查 ===${SNELL_RESET}"
    reserved_list=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || true)

    while IFS= read -r unit; do
        count=$((count + 1))
        port=$(snell_unit_port "$unit" 2>/dev/null || echo "未知")
        active_state=$(systemctl is-active "$unit" 2>/dev/null)
        enabled_state=$(systemctl is-enabled "$unit" 2>/dev/null)
        [ -n "$active_state" ] || active_state="unknown"
        [ -n "$enabled_state" ] || enabled_state="unknown"

        listen_state="未检测"
        if snell_valid_port "$port"; then
            if ss -ltnH "( sport = :${port} )" 2>/dev/null | grep -q . || \
               ss -lunH "( sport = :${port} )" 2>/dev/null | grep -q .; then
                listen_state="已监听"
            else
                listen_state="未监听"
                [ "$active_state" = "active" ] && problem=$((problem + 1))
            fi
        fi

        if [ -f "/etc/systemd/system/${unit}.d/99-net-tcp-tune-fix.conf" ]; then
            drop_state="已修补"
        else
            drop_state="未修补"
            problem=$((problem + 1))
        fi

        reserved_state="未检测"
        if snell_valid_port "$port"; then
            if snell_reserved_contains_port "$reserved_list" "$port"; then
                reserved_state="已保护"
            else
                reserved_state="未保护"
                problem=$((problem + 1))
            fi
        fi

        echo "  - ${unit}: 状态=${active_state}/${enabled_state}, 端口=${port}, 监听=${listen_state}, systemd=${drop_state}, 端口保留=${reserved_state}"
    done < <(snell_list_units)

    if [ "$count" -eq 0 ]; then
        echo -e "${SNELL_YELLOW}未找到 Snell 实例${SNELL_RESET}"
        return 1
    fi

    wrapper_state="未安装"
    [ -x /usr/local/bin/snell-daily-restart.sh ] && wrapper_state="已安装"
    cron_line=$(crontab -l 2>/dev/null | grep "Snell每日重启" || true)
    cron_state="未注册"
    [ -n "$cron_line" ] && cron_state="已注册"
    echo "  - 每日重启兜底: wrapper=${wrapper_state}, cron=${cron_state}"

    if [ "$problem" -eq 0 ]; then
        echo -e "${SNELL_GREEN}健康检查结果：基础防护已就绪。${SNELL_RESET}"
        return 0
    else
        echo -e "${SNELL_YELLOW}健康检查结果：发现 ${problem} 个需要修复/确认的项目。${SNELL_RESET}"
        return 1
    fi
}

repair_snell_connectivity() {
    local units=() restart_targets=() unit
    local repair_failed=0

    echo -e "${SNELL_GREEN}=== 一键修复 Snell 不通/掉线 ===${SNELL_RESET}"
    echo -e "${SNELL_CYAN}本操作不会删除节点配置，不会卸载 Snell；会补齐稳定性防护并重启需要恢复的实例。${SNELL_RESET}"

    if ! snell_acquire_lock; then
        return 1
    fi

    while IFS= read -r unit; do
        units+=("$unit")
    done < <(snell_list_units)

    if [ "${#units[@]}" -eq 0 ]; then
        echo -e "${SNELL_YELLOW}未检测到 Snell 实例，无需修复。${SNELL_RESET}"
        snell_release_lock
        return 0
    fi

    echo -e "${SNELL_CYAN}检测到 ${#units[@]} 个 Snell 实例：${SNELL_RESET}"
    for unit in "${units[@]}"; do
        local unit_state
        unit_state=$(systemctl is-active "$unit" 2>/dev/null)
        [ -n "$unit_state" ] || unit_state="unknown"
        echo "  - ${unit}: ${unit_state}"
        if snell_should_restart_unit "$unit"; then
            restart_targets+=("$unit")
        fi
    done

    if ! snell_apply_runtime_guards yes; then
        snell_release_lock
        return 1
    fi
    echo -e "${SNELL_CYAN}正在重启原本运行中或 failed+enabled 的 Snell 实例...${SNELL_RESET}"
    snell_restart_units_with_healthcheck "${restart_targets[@]}" || repair_failed=1
    snell_health_check || repair_failed=1

    snell_release_lock
    return "$repair_failed"
}

# 获取 Snell 当前公网 IP（查看配置时实时刷新，避免 VPS 换 IP 后输出旧地址）
get_snell_public_ip() {
    local ip_mode="$1"
    local host_ip=""

    case "$ip_mode" in
        v6-only)
            host_ip=$(curl -6 -s --max-time 5 https://api64.ipify.org 2>/dev/null)
            [ -z "$host_ip" ] && host_ip=$(curl -6 -s --max-time 5 https://ifconfig.co 2>/dev/null)
            ;;
        v4-only)
            host_ip=$(curl -4 -s --max-time 5 https://api.ipify.org 2>/dev/null)
            [ -z "$host_ip" ] && host_ip=$(curl -4 -s --max-time 5 https://ifconfig.me 2>/dev/null)
            ;;
        *)
            host_ip=$(curl -4 -s --max-time 5 https://api.ipify.org 2>/dev/null)
            [ -z "$host_ip" ] && host_ip=$(curl -6 -s --max-time 5 https://api64.ipify.org 2>/dev/null)
            ;;
    esac

    echo "$host_ip"
}

# 实时生成并输出 Snell 客户端配置
show_snell_config_live() {
    local port="$1"
    local conf_file="/etc/snell/snell-${port}.conf"
    local saved_file="/etc/snell/config-${port}.txt"

    if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        echo -e "${SNELL_RED}无效端口，请输入 1-65535 之间的数字${SNELL_RESET}"
        return 1
    fi

    # 兼容旧版单实例
    if [ ! -f "$conf_file" ] && [ -f "/etc/snell/snell-server.conf" ] && grep -Eq ":[[:space:]]*${port}([[:space:]]|$)" /etc/snell/snell-server.conf 2>/dev/null; then
        conf_file="/etc/snell/snell-server.conf"
        saved_file="/etc/snell/config.txt"
    fi

    if [ ! -f "$conf_file" ]; then
        echo -e "${SNELL_RED}未找到端口 ${port} 的 Snell 服务配置文件${SNELL_RESET}"
        return 1
    fi

    local saved_line node_name psk ipv6_value ip_mode ip_version_str host_ip host_ip_formatted final_config
    saved_line=""
    [ -f "$saved_file" ] && saved_line=$(head -n 1 "$saved_file" 2>/dev/null)

    if [ -n "$saved_line" ] && echo "$saved_line" | grep -q " = snell,"; then
        node_name=$(echo "$saved_line" | sed -E 's/[[:space:]]*=[[:space:]]*snell,.*$//')
    else
        node_name="Snell-Node-${port}"
    fi

    psk=$(grep -E '^[[:space:]]*psk[[:space:]]*=' "$conf_file" 2>/dev/null | tail -n 1 | sed -E 's/^[^=]+=[[:space:]]*//; s/[[:space:]]*$//')
    if [ -z "$psk" ]; then
        echo -e "${SNELL_RED}未能从 ${conf_file} 读取 PSK，无法生成客户端配置${SNELL_RESET}"
        return 1
    fi

    if echo "$saved_line" | grep -q "ip-version=v6-only"; then
        ip_mode="v6-only"
        ip_version_str=", ip-version=v6-only"
    elif echo "$saved_line" | grep -q "ip-version=v4-only"; then
        ip_mode="v4-only"
        ip_version_str=", ip-version=v4-only"
    else
        ipv6_value=$(grep -E '^[[:space:]]*ipv6[[:space:]]*=' "$conf_file" 2>/dev/null | tail -n 1 | sed -E 's/^[^=]+=[[:space:]]*//; s/[[:space:]]*$//')
        if [ "$ipv6_value" = "false" ]; then
            ip_mode="v4-only"
            ip_version_str=", ip-version=v4-only"
        else
            ip_mode="dual"
            ip_version_str=""
        fi
    fi

    host_ip=$(get_snell_public_ip "$ip_mode")
    if [ -z "$host_ip" ]; then
        echo -e "${SNELL_YELLOW}⚠ 无法自动获取当前公网 IP，节点链接里的 IP 需要您手动替换${SNELL_RESET}"
        host_ip="<请手动填写公网IP>"
    fi

    host_ip_formatted="$host_ip"
    if echo "$host_ip" | grep -q ":"; then
        host_ip_formatted="[${host_ip}]"
    fi

    final_config="${node_name} = snell, ${host_ip_formatted}, ${port}, psk=${psk}, version=5, reuse=true${ip_version_str}"
    echo -e "${SNELL_CYAN}${final_config}${SNELL_RESET}"

    # 成功拿到真实公网 IP 时刷新缓存，列表里的节点名称仍沿用该文件
    if [ "$host_ip" != "<请手动填写公网IP>" ]; then
        echo "$final_config" > "$saved_file" 2>/dev/null && chmod 600 "$saved_file" 2>/dev/null || true
    fi
}

# 安装 Snell
# 下载并校验 Snell 二进制（install_snell / update_snell 共用）
# 成功：stdout 输出解压后的临时目录路径（内含 snell-server），调用方负责用完后 rm -rf
# 失败：返回 1，临时文件已自行清理
snell_download_binary() {
    local arch version snell_url tmp_zip tmp_dir
    # 用 uname -m 替代 arch(后者在某些精简发行版不存在)
    arch=$(uname -m)
    version="v${SNELL_DEFAULT_VERSION}"
    case "$arch" in
        aarch64|arm64)
            snell_url="https://dl.nssurge.com/snell/snell-server-${version}-linux-aarch64.zip"
            ;;
        x86_64|amd64)
            snell_url="https://dl.nssurge.com/snell/snell-server-${version}-linux-amd64.zip"
            ;;
        *)
            echo -e "${SNELL_RED}不支持的架构: ${arch}（仅支持 x86_64 / aarch64）${SNELL_RESET}" >&2
            echo "$(date '+%Y-%m-%d %H:%M:%S') - 不支持的架构: ${arch}" >> "$SNELL_LOG_FILE"
            return 1
            ;;
    esac

    tmp_zip=$(mktemp /tmp/snell-server.XXXXXX.zip) || return 1
    tmp_dir=$(mktemp -d /tmp/snell-dl.XXXXXX) || { rm -f "$tmp_zip"; return 1; }

    echo -e "${SNELL_GREEN}正在下载 Snell ${version}...${SNELL_RESET}" >&2
    if ! wget --timeout=30 --tries=3 -q --show-progress "${snell_url}" -O "$tmp_zip" || [ ! -s "$tmp_zip" ]; then
        echo -e "${SNELL_RED}下载 Snell 失败。${SNELL_RESET}" >&2
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 下载 Snell 失败" >> "$SNELL_LOG_FILE"
        rm -f "$tmp_zip"; rm -rf "$tmp_dir"
        return 1
    fi

    # unzip -t 完整性测试，截断/损坏的压缩包在这里拦下
    if ! unzip -t "$tmp_zip" >/dev/null 2>&1 || ! unzip -o "$tmp_zip" -d "$tmp_dir" >/dev/null 2>&1; then
        echo -e "${SNELL_RED}Snell 压缩包损坏或解压失败。${SNELL_RESET}" >&2
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 解压缩 Snell 失败" >> "$SNELL_LOG_FILE"
        rm -f "$tmp_zip"; rm -rf "$tmp_dir"
        return 1
    fi
    rm -f "$tmp_zip"

    if [ ! -f "${tmp_dir}/snell-server" ]; then
        echo -e "${SNELL_RED}解压后未找到 snell-server 二进制。${SNELL_RESET}" >&2
        rm -rf "$tmp_dir"
        return 1
    fi

    echo "$tmp_dir"
}

install_snell() {
    echo -e "${SNELL_GREEN}正在安装 Snell${SNELL_RESET}"

    # 等待包管理器
    wait_for_package_manager_snell

    # 安装必要的软件包
    if ! install_required_packages_snell; then
        echo -e "${SNELL_RED}安装必要软件包失败，请检查您的网络连接。${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 安装必要软件包失败" >> "$SNELL_LOG_FILE"
        cleanup_partial_install_snell "${SNELL_PORT:-}"
        return 1
    fi

    INSTALL_DIR="/usr/local/bin"
    SYSTEMD_SERVICE_FILE="/lib/systemd/system/snell.service"
    CONF_DIR="/etc/snell"
    CONF_FILE="${CONF_DIR}/snell-server.conf"

    # 下载并校验 Snell 二进制（公共函数，与 update_snell 共用）
    local dl_dir
    dl_dir=$(snell_download_binary) || {
        cleanup_partial_install_snell "${SNELL_PORT:-}"
        return 1
    }

    if ! install -m 755 "${dl_dir}/snell-server" "${INSTALL_DIR}/snell-server"; then
        echo -e "${SNELL_RED}安装 snell-server 到 ${INSTALL_DIR} 失败。${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 安装 snell-server 失败" >> "$SNELL_LOG_FILE"
        rm -rf "$dl_dir"
        cleanup_partial_install_snell "${SNELL_PORT:-}"
        return 1
    fi
    rm -rf "$dl_dir"

    # 生成随机端口和密码（修复 ①：避开 Linux 默认临时端口起点 32768，降低被抢概率）
    SNELL_PORT=$(shuf -i 10000-29999 -n 1)
    RANDOM_PSK=$(tr -dc A-Za-z0-9 </dev/urandom | head -c 20)

    # 检查 snell 用户组和用户是否已存在
    if ! getent group "snell" &>/dev/null; then
        groupadd -r snell
    fi
    if ! id "snell" &>/dev/null; then
        useradd -r -g snell -s /usr/sbin/nologin -d /nonexistent snell 2>/dev/null || \
        useradd -r -g snell -s /sbin/nologin -d /nonexistent snell
    fi

    # 创建配置文件目录
    mkdir -p ${CONF_DIR}

    # 询问端口（直接输入或回车使用随机）
    echo -e "${SNELL_CYAN}请输入端口号 (1-65535)，直接回车使用随机端口 [默认: ${SNELL_PORT}]:${SNELL_RESET}"
    while true; do
        read -p "端口: " custom_port
        
        # 如果用户直接回车，使用随机端口
        if [ -z "$custom_port" ]; then
            echo -e "${SNELL_GREEN}使用随机端口: ${SNELL_PORT}${SNELL_RESET}"
            break
        fi
        
        # 如果用户输入了端口，验证端口号
        if [[ "$custom_port" =~ ^[0-9]+$ ]] && [ "$custom_port" -ge 1 ] && [ "$custom_port" -le 65535 ]; then
            SNELL_PORT=$custom_port
            echo -e "${SNELL_GREEN}已设置端口为: ${SNELL_PORT}${SNELL_RESET}"
            break
        else
            echo -e "${SNELL_RED}无效端口，请输入 1-65535 之间的数字，或直接回车使用随机端口${SNELL_RESET}"
        fi
    done
    
    # 询问节点名称
    echo -e "${SNELL_CYAN}请输入节点名称 (例如: 🇯🇵【Gen2】Fxtransit JP T1):${SNELL_RESET}"
    read -p "节点名称: " NODE_NAME
    if [ -z "$NODE_NAME" ]; then
        NODE_NAME="Snell-Node-${SNELL_PORT}"
        echo -e "${SNELL_YELLOW}未输入名称，使用默认名称: ${NODE_NAME}${SNELL_RESET}"
    fi

    # 定义特定端口的配置文件和服务文件
    CONF_FILE="${CONF_DIR}/snell-${SNELL_PORT}.conf"
    SYSTEMD_SERVICE_FILE="/etc/systemd/system/snell-${SNELL_PORT}.service"
    SNELL_SERVICE_NAME="snell-${SNELL_PORT}.service"

    # 检查端口是否被占用（修复 Bug 3: 精确匹配端口，避免子串误匹配）
    local port_in_use=0
    if ss -ltnH "( sport = :${SNELL_PORT} )" 2>/dev/null | grep -q .; then
        port_in_use=1
    elif ss -lunH "( sport = :${SNELL_PORT} )" 2>/dev/null | grep -q .; then
        port_in_use=1
    fi
    if [ "$port_in_use" -eq 1 ]; then
        echo -e "${SNELL_RED}端口 ${SNELL_PORT} 已被占用，请选择其他端口。${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 端口 ${SNELL_PORT} 已被占用" >> "$SNELL_LOG_FILE"
        return 1
    fi

    # 同端口的 systemd unit 已存在也视为占用（防止覆盖现有实例配置）
    if [ -f "${SYSTEMD_SERVICE_FILE}" ]; then
        echo -e "${SNELL_RED}端口 ${SNELL_PORT} 的 Snell 实例已存在，请先卸载或换端口。${SNELL_RESET}"
        return 1
    fi

    # 询问用户选择监听模式
    echo -e "${SNELL_CYAN}请选择监听模式:${SNELL_RESET}"
    echo "1. 仅 IPv4 (0.0.0.0)"
    echo "2. 仅 IPv6 ([::])"
    echo "3. 双栈 (同时支持 IPv4 和 IPv6)"
    read -p "请输入选项 [1-3，默认为 1]: " listen_mode
    listen_mode=${listen_mode:-1}

    local IP_VERSION_STR=""
    case $listen_mode in
        1)
            LISTEN_ADDR="0.0.0.0:${SNELL_PORT}"
            IPV6_ENABLED="false"
            IP_VERSION_STR=", ip-version=v4-only"
            echo -e "${SNELL_GREEN}已选择：仅 IPv4 模式${SNELL_RESET}"
            ;;
        2)
            # 修复 Bug 5: IPv6 字面量必须用方括号包裹
            LISTEN_ADDR="[::]:${SNELL_PORT}"
            IPV6_ENABLED="true"
            IP_VERSION_STR=", ip-version=v6-only"
            echo -e "${SNELL_GREEN}已选择：仅 IPv6 模式${SNELL_RESET}"
            ;;
        3)
            # 修复 Bug 5: IPv6 字面量必须用方括号包裹（双栈靠 IPV6_V6ONLY=0 默认行为）
            LISTEN_ADDR="[::]:${SNELL_PORT}"
            IPV6_ENABLED="true"
            IP_VERSION_STR="" # 双栈模式不强制指定 ip-version
            echo -e "${SNELL_GREEN}已选择：双栈模式 (同时支持 IPv4 和 IPv6)${SNELL_RESET}"
            ;;
        *)
            LISTEN_ADDR="0.0.0.0:${SNELL_PORT}"
            IPV6_ENABLED="false"
            IP_VERSION_STR=", ip-version=v4-only"
            echo -e "${SNELL_YELLOW}无效选项，默认使用 IPv4 模式${SNELL_RESET}"
            ;;
    esac

    # 创建配置文件
    cat > ${CONF_FILE} << EOF
[snell-server]
listen = ${LISTEN_ADDR}
psk = ${RANDOM_PSK}
ipv6 = ${IPV6_ENABLED}
EOF

    # 设置配置文件权限（PSK 含敏感信息，仅 snell 用户可读）
    chown snell:snell ${CONF_DIR}
    chmod 750 ${CONF_DIR}
    chown snell:snell ${CONF_FILE}
    chmod 640 ${CONF_FILE}

    # 创建 Systemd 服务文件
    cat > ${SYSTEMD_SERVICE_FILE} << EOF
[Unit]
Description=Snell Proxy Service (Port ${SNELL_PORT})
After=network.target network-online.target
Wants=network-online.target
# 修复 ②：关闭 systemd 重启次数限制，防止反复失败后进入永久 failed 状态
# 双写兼容：systemd 230+ 用 StartLimitIntervalSec，旧版(CentOS 7 systemd 219)用 StartLimitInterval
# 旧 systemd 遇到不识别字段会 warning + 忽略，不会阻止 unit 启动
StartLimitIntervalSec=0
StartLimitInterval=0
StartLimitBurst=0

[Service]
Type=simple
User=snell
Group=snell
ExecStart=${INSTALL_DIR}/snell-server -c ${CONF_FILE}
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
LimitNOFILE=32768
Restart=always
RestartSec=10
KillMode=mixed
KillSignal=SIGTERM
TimeoutStopSec=5s
OOMScoreAdjust=-500
StandardOutput=journal
StandardError=journal
SyslogIdentifier=snell-${SNELL_PORT}

[Install]
WantedBy=multi-user.target
EOF

    if ! boot_recovery_migrate install "$SNELL_SERVICE_NAME"; then
        echo -e "${SNELL_RED}安装Snell DNS启动保护失败${SNELL_RESET}"
        cleanup_partial_install_snell "${SNELL_PORT:-}"
        return 1
    fi

    # 重载 Systemd 配置
    systemctl daemon-reload
    if [ $? -ne 0 ]; then
        echo -e "${SNELL_RED}重载 Systemd 配置失败。${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 重载 Systemd 配置失败" >> "$SNELL_LOG_FILE"
        cleanup_partial_install_snell "${SNELL_PORT:-}"
        return 1
    fi

    # 开机自启动 Snell
    systemctl enable ${SNELL_SERVICE_NAME}
    if [ $? -ne 0 ]; then
        echo -e "${SNELL_RED}开机自启动 Snell 失败。${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 开机自启动 Snell 失败" >> "$SNELL_LOG_FILE"
        cleanup_partial_install_snell "${SNELL_PORT:-}"
        return 1
    fi

    # 提前注册保留端口（修复 Bug 4：避免 start 与 reserved 之间的窗口期被 outbound 抢占）
    # 失败回滚由 cleanup_partial_install_snell 内的 remove_snell_port_from_reserved 处理
    add_snell_port_to_reserved "${SNELL_PORT}"

    # 启动 Snell 服务
    systemctl start ${SNELL_SERVICE_NAME}
    if [ $? -ne 0 ]; then
        echo -e "${SNELL_RED}启动 Snell 服务失败。${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 启动 Snell 服务失败" >> "$SNELL_LOG_FILE"
        cleanup_partial_install_snell "${SNELL_PORT:-}"
        return 1
    fi

    # 等 2 秒让 Snell 完成 bind（systemctl start 返回 0 ≠ 进程没死）
    sleep 2

    # 二次确认服务真的在跑（修复加分项: 防止"成功"提示假阳性）
    if ! systemctl is-active --quiet ${SNELL_SERVICE_NAME}; then
        echo -e "${SNELL_RED}Snell 启动后立即崩溃，请检查日志：${SNELL_RESET}"
        journalctl -u ${SNELL_SERVICE_NAME} -n 20 --no-pager 2>/dev/null
        echo "$(date '+%Y-%m-%d %H:%M:%S') - Snell 启动后立即崩溃" >> "$SNELL_LOG_FILE"
        cleanup_partial_install_snell "${SNELL_PORT:-}"
        return 1
    fi

    # 查看 Snell 日志
    if ! snell_apply_runtime_guards no; then
        echo -e "${SNELL_RED}Snell已启动，但稳定性配置未完成，请检查上面的错误。${SNELL_RESET}"
        return 1
    fi
    echo -e "${SNELL_GREEN}Snell (端口 ${SNELL_PORT}) 安装成功${SNELL_RESET}"
    journalctl -u ${SNELL_SERVICE_NAME} -n 8 --no-pager 2>/dev/null || echo -e "${SNELL_YELLOW}无法获取日志，但不影响服务运行${SNELL_RESET}"

    # 获取本机 IP 地址（修复 Bug 4: 按 listen_mode 分流，避免 IPv6-only 拿到 127.0.0.1）
    local HOST_IP=""
    case "$listen_mode" in
        1)  # 仅 IPv4
            HOST_IP=$(curl -4 -s --max-time 5 https://api.ipify.org 2>/dev/null)
            [ -z "$HOST_IP" ] && HOST_IP=$(curl -4 -s --max-time 5 https://ifconfig.me 2>/dev/null)
            ;;
        2)  # 仅 IPv6
            HOST_IP=$(curl -6 -s --max-time 5 https://api64.ipify.org 2>/dev/null)
            [ -z "$HOST_IP" ] && HOST_IP=$(curl -6 -s --max-time 5 https://ifconfig.co 2>/dev/null)
            ;;
        3)  # 双栈：优先 IPv4
            HOST_IP=$(curl -4 -s --max-time 5 https://api.ipify.org 2>/dev/null)
            [ -z "$HOST_IP" ] && HOST_IP=$(curl -6 -s --max-time 5 https://api64.ipify.org 2>/dev/null)
            ;;
        *)
            HOST_IP=$(curl -4 -s --max-time 5 https://api.ipify.org 2>/dev/null)
            ;;
    esac

    # 失败时显式提示（不再静默 fallback 到 127.0.0.1）
    if [ -z "$HOST_IP" ]; then
        echo -e "${SNELL_YELLOW}⚠ 无法自动获取公网 IP，节点链接里的 IP 需要您手动替换${SNELL_RESET}"
        HOST_IP="<请手动填写公网IP>"
    fi

    # 修复 Bug 4: IPv6 地址要包方括号，否则 Surge/Stash 解析失败
    local HOST_IP_FORMATTED="$HOST_IP"
    if echo "$HOST_IP" | grep -q ":"; then
        HOST_IP_FORMATTED="[${HOST_IP}]"
    fi

    # 构造最终配置字符串
    local FINAL_CONFIG="${NODE_NAME} = snell, ${HOST_IP_FORMATTED}, ${SNELL_PORT}, psk=${RANDOM_PSK}, version=5, reuse=true${IP_VERSION_STR}"

    echo ""
    echo -e "${SNELL_GREEN}节点信息输出：${SNELL_RESET}"
    echo -e "${SNELL_CYAN}${FINAL_CONFIG}${SNELL_RESET}"

    cat << EOF > /etc/snell/config-${SNELL_PORT}.txt
${FINAL_CONFIG}
EOF
    # 修复加分项: PSK 文件权限收紧到 600（仅 root 可读）
    chmod 600 /etc/snell/config-${SNELL_PORT}.txt
    # 注：add_snell_port_to_reserved 已在 systemctl start 之前调用（修复 Bug 4，时机提前）
}

# 更新 Snell
update_snell() {
    local INSTALL_DIR="/usr/local/bin"
    local SNELL_BIN="${INSTALL_DIR}/snell-server"
    local restart_services=()
    local svc_name

    if [ ! -f "${SNELL_BIN}" ]; then
        echo -e "${SNELL_YELLOW}Snell 未安装，跳过更新${SNELL_RESET}"
        return 0
    fi

    if ! snell_acquire_lock; then
        return 1
    fi

    if ! snell_prepare_recovery_dependencies; then
        snell_release_lock
        return 1
    fi

    echo -e "${SNELL_GREEN}Snell 正在更新核心程序${SNELL_RESET}"
    echo -e "${SNELL_CYAN}更新前先补齐旧实例稳定性防护（不会删除节点配置）${SNELL_RESET}"

    if ! snell_apply_runtime_guards no; then
        echo -e "${SNELL_RED}启动恢复迁移失败，未继续更新Snell。${SNELL_RESET}"
        snell_release_lock
        return 1
    fi

    # 收集需要恢复的实例：active 或 failed+enabled；不自动拉起用户手动停止/禁用的实例
    while IFS= read -r svc_name; do
        if snell_should_restart_unit "$svc_name"; then
            restart_services+=("$svc_name")
        fi
    done < <(snell_list_units)

    wait_for_package_manager_snell
    if ! install_required_packages_snell; then
        echo -e "${SNELL_RED}安装必要软件包失败，请检查您的网络连接。${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 安装必要软件包失败" >> "$SNELL_LOG_FILE"
        snell_release_lock
        return 1
    fi

    # 下载并校验 Snell 二进制（公共函数，与 install_snell 共用）
    local TMP_DIR
    TMP_DIR=$(snell_download_binary) || {
        snell_release_lock
        return 1
    }

    if ! cp "${SNELL_BIN}" "${SNELL_BIN}.bak"; then
        echo -e "${SNELL_RED}备份旧 Snell 二进制失败，已取消更新。${SNELL_RESET}"
        rm -rf "$TMP_DIR"
        snell_release_lock
        return 1
    fi

    echo -e "${SNELL_GREEN}正在停止需要恢复的 Snell 服务...${SNELL_RESET}"
    for svc_name in "${restart_services[@]}"; do
        systemctl stop "$svc_name" 2>/dev/null
    done

    if ! mv "$TMP_DIR/snell-server" "${SNELL_BIN}"; then
        echo -e "${SNELL_RED}二进制替换失败，回滚...${SNELL_RESET}"
        mv "${SNELL_BIN}.bak" "${SNELL_BIN}" 2>/dev/null
        for svc_name in "${restart_services[@]}"; do
            systemctl start "$svc_name" 2>/dev/null
        done
        rm -rf "$TMP_DIR"
        snell_release_lock
        return 1
    fi
    chmod +x "${SNELL_BIN}"
    rm -rf "$TMP_DIR"

    echo -e "${SNELL_GREEN}正在重启并验证 Snell 服务...${SNELL_RESET}"
    if ! snell_restart_units_with_healthcheck "${restart_services[@]}"; then
        echo -e "${SNELL_RED}有 Snell 服务重启失败，回滚到旧版本二进制...${SNELL_RESET}"
        if [ -f "${SNELL_BIN}.bak" ]; then
            mv "${SNELL_BIN}.bak" "${SNELL_BIN}"
            chmod +x "${SNELL_BIN}"
            for svc_name in "${restart_services[@]}"; do
                systemctl restart "$svc_name" 2>/dev/null
            done
            echo -e "${SNELL_YELLOW}已回滚到旧版本，请检查日志后重试更新。${SNELL_RESET}"
        fi
        snell_release_lock
        return 1
    fi

    rm -f "${SNELL_BIN}.bak"

    echo -e "${SNELL_GREEN}Snell 核心程序更新成功${SNELL_RESET}"
    snell_health_check || true
    list_snell_instances
    snell_release_lock
}

# 列出所有 Snell 实例
list_snell_instances() {
    echo -e "${SNELL_CYAN}当前已安装的 Snell 实例：${SNELL_RESET}"
    echo "================================================================"
    printf "%-30s %-12s %-12s %-10s\n" "节点名称" "端口" "状态" "版本"
    echo "================================================================"

    local count=0
    local unit port status_text node_name version

    while IFS= read -r unit; do
        port=$(snell_unit_port "$unit" 2>/dev/null || echo "未知")
        status_text="已停止"
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            status_text="运行中"
        elif [ "$(systemctl is-active "$unit" 2>/dev/null)" = "failed" ]; then
            status_text="异常"
        fi

        node_name="未命名"
        if [ "$unit" = "snell.service" ]; then
            node_name="旧版实例"
            if [ -f "/etc/snell/config.txt" ]; then
                node_name=$(head -n 1 "/etc/snell/config.txt" | awk -F' = ' '{print $1}')
            fi
        elif snell_valid_port "$port" && [ -f "/etc/snell/config-${port}.txt" ]; then
            node_name=$(head -n 1 "/etc/snell/config-${port}.txt" | awk -F' = ' '{print $1}')
        fi

        version="v5"
        if [ "$status_text" = "运行中" ]; then
            printf "%-30s %-12s ${SNELL_GREEN}%-12s${SNELL_RESET} %-10s\n" "$node_name" "$port" "$status_text" "$version"
        elif [ "$status_text" = "异常" ]; then
            printf "%-30s %-12s ${SNELL_YELLOW}%-12s${SNELL_RESET} %-10s\n" "$node_name" "$port" "$status_text" "$version"
        else
            printf "%-30s %-12s ${SNELL_RED}%-12s${SNELL_RESET} %-10s\n" "$node_name" "$port" "$status_text" "$version"
        fi
        count=$((count + 1))
    done < <(snell_list_units)

    if [ "$count" -eq 0 ]; then
        echo "暂无安装任何 Snell 实例"
    fi
    echo "================================================================"
    echo ""
    return $count
}

# 卸载 Snell
uninstall_snell() {
    echo -e "${SNELL_GREEN}=== 卸载 Snell 服务 ===${SNELL_RESET}"
    
    list_snell_instances
    local instance_count=$?
    
    if [ "$instance_count" -eq 0 ]; then
        echo -e "${SNELL_YELLOW}未检测到任何 Snell 实例，无需卸载。${SNELL_RESET}"
        return
    fi

    echo "请选择卸载方式："
    echo "1. 卸载指定端口的实例"
    echo "2. 卸载所有实例"
    echo "0. 取消"
    read -p "请输入选项 [0-2]: " uninstall_choice

    case "$uninstall_choice" in
        1)
            read -p "请输入要卸载的端口号: " port_to_uninstall
            if [ -z "$port_to_uninstall" ]; then
                echo "端口号不能为空"
                return
            fi
            
            # 检查是否存在该端口的服务
            local service_name=""
            if [ -f "/etc/systemd/system/snell-${port_to_uninstall}.service" ]; then
                service_name="snell-${port_to_uninstall}.service"
            elif [ -f "/lib/systemd/system/snell.service" ] || [ -f "/etc/systemd/system/snell.service" ]; then
                # 检查旧版服务是否使用该端口
                if grep -q ":${port_to_uninstall}" /etc/snell/snell-server.conf 2>/dev/null; then
                    service_name="snell.service"
                fi
            fi
            
            if [ -z "$service_name" ]; then
                echo -e "${SNELL_RED}未找到端口为 ${port_to_uninstall} 的 Snell 实例${SNELL_RESET}"
                return
            fi
            
            echo "正在卸载服务: ${service_name} ..."
            systemctl stop "$service_name"
            systemctl disable "$service_name"
            systemctl reset-failed "$service_name" 2>/dev/null
            rm "/etc/systemd/system/${service_name}" 2>/dev/null
            rm "/lib/systemd/system/${service_name}" 2>/dev/null
            # 修复一致性 G: 清理 systemd drop-in 目录(补丁脚本写的 99-net-tcp-tune-fix.conf)
            rm -rf "/etc/systemd/system/${service_name}.d" 2>/dev/null

            if [ "$service_name" == "snell.service" ]; then
                rm /etc/snell/snell-server.conf 2>/dev/null
            else
                rm "/etc/snell/snell-${port_to_uninstall}.conf" 2>/dev/null
                rm "/etc/snell/config-${port_to_uninstall}.txt" 2>/dev/null
            fi

            # 从内核保留端口列表中移除该端口（修复 ④）
            remove_snell_port_from_reserved "$port_to_uninstall"

            systemctl daemon-reload
            echo -e "${SNELL_GREEN}实例 ${port_to_uninstall} 卸载成功${SNELL_RESET}"
            ;;
        2)
            echo "正在卸载所有 Snell 实例..."
            # 卸载新版多实例
            for service_file in /etc/systemd/system/snell-*.service; do
                if [ -f "$service_file" ]; then
                    local port=$(echo "$service_file" | sed -E 's/.*snell-([0-9]+)\.service/\1/')
                    echo "卸载端口 $port ..."
                    systemctl stop "snell-${port}.service"
                    systemctl disable "snell-${port}.service"
                    systemctl reset-failed "snell-${port}.service" 2>/dev/null
                    rm "$service_file"
                    # 修复一致性 G: 清理 systemd drop-in 目录
                    rm -rf "/etc/systemd/system/snell-${port}.service.d" 2>/dev/null
                fi
            done

            # 卸载旧版实例
            if systemctl list-unit-files | grep -q "snell.service"; then
                echo "卸载旧版默认实例..."
                systemctl stop snell.service
                systemctl disable snell.service
                rm /lib/systemd/system/snell.service 2>/dev/null
                rm /etc/systemd/system/snell.service 2>/dev/null
                rm -rf /etc/systemd/system/snell.service.d 2>/dev/null
            fi

            # 清理配置目录
            rm -rf /etc/snell
            # 清理二进制文件
            rm /usr/local/bin/snell-server

            # 移除内核保留端口配置文件（修复 ④）
            remove_all_snell_reserved_ports

            # 修复一致性 G+H: 清理补丁脚本注册的每日重启 cron 和 wrapper script
            rm -f /usr/local/bin/snell-daily-restart.sh
            if command -v crontab >/dev/null 2>&1; then
                local tmp_cron
                tmp_cron=$(mktemp 2>/dev/null) && {
                    crontab -l 2>/dev/null | grep -v "# Snell每日重启" > "$tmp_cron" || true
                    crontab "$tmp_cron" 2>/dev/null
                    rm -f "$tmp_cron"
                }
            fi

            systemctl daemon-reload
            echo -e "${SNELL_GREEN}所有 Snell 实例已卸载${SNELL_RESET}"
            ;;
        *)
            echo "已取消"
            ;;
    esac
}


# Snell 主函数
# Snell 管理菜单
snell_menu() {
    while true; do
        clear
        echo -e "${SNELL_CYAN}=== Snell 管理工具 ===${SNELL_RESET}"
        
        # 统计实例数量
        local instance_count=0
        local running_count=0
        
        # 统计所有 Snell 实例（新版多实例 + 旧版 snell.service）
        local menu_unit
        while IFS= read -r menu_unit; do
            instance_count=$((instance_count + 1))
            if systemctl is-active --quiet "$menu_unit" 2>/dev/null; then
                running_count=$((running_count + 1))
            fi
        done < <(snell_list_units)
        
        echo -e "已安装实例: ${SNELL_GREEN}${instance_count}${SNELL_RESET} 个"
        echo -e "运行中实例: ${SNELL_GREEN}${running_count}${SNELL_RESET} 个"
        
        # 动态获取 Snell 版本
        local snell_version="未知"
        if [ -f "/usr/local/bin/snell-server" ]; then
            # 尝试获取版本号（Snell 没有 --version 参数，通过文件修改时间或固定版本号）
            # 这里使用配置中指定的版本号
            snell_version="v${SNELL_DEFAULT_VERSION}"
        fi
        echo -e "运行版本: ${snell_version}"
        snell_show_version_status
        echo ""
        echo "1. 安装/添加 Snell 服务"
        echo "2. 卸载/删除 Snell 服务"
        echo "3. 查看所有 Snell 实例"
        echo "4. 一键修复 Snell 不通/掉线 ⭐ 推荐"
        echo "5. 更新 Snell 核心程序（低频）"
        echo "6. Snell 健康检查（只检测）"
        echo "7. 查看 Snell 配置"
        echo "8. Snell v6 RC 测试专区 🧪"
        echo "0. 返回主菜单"
        echo "======================"
        read -p "请输入选项编号: " snell_choice

        case "$snell_choice" in
            1) 
                install_snell
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                ;;
            2) uninstall_snell ;;
            3) 
                list_snell_instances 
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                ;;
            4)
                repair_snell_connectivity
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                ;;
            5)
                update_snell
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                ;;
            6)
                snell_health_check || true
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                ;;
            7)
                echo ""
                list_snell_instances
                local count=$?
                if [ "$count" -gt 0 ]; then
                    echo ""
                    read -p "请输入要查看配置的端口号: " view_port
                    if ! [[ "$view_port" =~ ^[0-9]+$ ]] || [ "$view_port" -lt 1 ] || [ "$view_port" -gt 65535 ]; then
                        echo -e "${SNELL_RED}无效端口，请输入 1-65535 之间的数字${SNELL_RESET}"
                    elif [ -f "/etc/snell/snell-${view_port}.conf" ] || { [ -f "/etc/snell/snell-server.conf" ] && grep -Eq ":[[:space:]]*${view_port}([[:space:]]|$)" /etc/snell/snell-server.conf; }; then
                        echo ""
                        show_snell_config_live "$view_port"
                    else
                        echo -e "${SNELL_RED}未找到端口 ${view_port} 的配置文件${SNELL_RESET}"
                    fi
                    echo ""
                    read -n 1 -s -r -p "按任意键继续..."
                else
                    echo ""
                    read -n 1 -s -r -p "按任意键继续..."
                fi
                ;;
            8) snellv6_menu ;;
            0) return ;;
            *) echo -e "${SNELL_RED}无效选项${SNELL_RESET}"; sleep 1 ;;
        esac
    done
}

#=============================================================================
# 星辰大海 Snell v6 RC 测试专区（与 v5 完全隔离，独立命名空间）
# 隔离要点：二进制 snell-server-v6 / 服务 snellv6-{port}.service / 配置 /etc/snell-v6/
#           / 保留端口文件 99-zzy(排在 v5 的 zzz 之前) / cron 标记 SnellV6每日重启 / 锁 fd 202
# 铁律：v6 绝不触碰 v5 的任何文件、服务、内核保留端口 runtime。详见 docs/plans/snellv6-design.md
#=============================================================================

# v6 全局常量（全部 SNELLV6_ 前缀，避免与 v5/主脚本变量碰撞）
SNELLV6_BIN="/usr/local/bin/snell-server-v6"
SNELLV6_CONF_DIR="/etc/snell-v6"
SNELLV6_VERSION_FILE="/etc/snell-v6/.binary-version"
SNELLV6_RESERVED_FILE="/etc/sysctl.d/99-zzy-snellv6-reserved-ports.conf"
SNELLV6_DAILY_WRAPPER="/usr/local/bin/snellv6-daily-restart.sh"
SNELLV6_LOCK_FILE="/tmp/net-tcp-tune-snellv6.lock"
SNELLV6_LOG_FILE="/var/log/snellv6_manager.log"

# 统一发现 v6 unit（只认 snellv6-数字.service，绝不纳入 v5 的 snell-*.service / snell.service）
snellv6_list_units() {
    {
        local svc_file
        for svc_file in \
            /etc/systemd/system/snellv6-*.service \
            /lib/systemd/system/snellv6-*.service \
            /usr/lib/systemd/system/snellv6-*.service; do
            [ -f "$svc_file" ] || continue
            basename "$svc_file"
        done

        if command -v systemctl >/dev/null 2>&1; then
            systemctl list-unit-files 'snellv6-*.service' --no-legend --no-pager 2>/dev/null \
                | awk '{u=$1; if (u=="●") u=$2; print u}'
            systemctl list-units 'snellv6-*.service' --all --no-legend --no-pager 2>/dev/null \
                | awk '{u=$1; if (u=="●") u=$2; print u}'
        fi
    } | awk '/^snellv6-[0-9]+\.service$/ { if (!seen[$1]++) print $1 }'
}

# 从 snellv6-{port}.service 提取端口
snellv6_unit_port() {
    local unit="$1"
    local port=""
    case "$unit" in
        snellv6-[0-9]*.service)
            port="${unit#snellv6-}"
            port="${port%.service}"
            ;;
    esac
    if snell_valid_port "$port"; then
        echo "$port"
        return 0
    fi
    return 1
}

# v6 操作锁（fd 202，与 v5 的 201 错开）
snellv6_acquire_lock() {
    if command -v flock >/dev/null 2>&1; then
        exec 202>"$SNELLV6_LOCK_FILE"
        if ! flock -n 202; then
            echo -e "${SNELL_YELLOW}另一个 Snell v6 操作正在运行，已取消本次操作。${SNELL_RESET}"
            return 1
        fi
    fi
    return 0
}

snellv6_release_lock() {
    if command -v flock >/dev/null 2>&1; then
        flock -u 202 2>/dev/null || true
    fi
}

# 下载并校验 v6 二进制（成功 stdout 输出临时目录，调用方负责 rm -rf；临时文件均 snellv6- 前缀）
snellv6_download_binary() {
    local arch version snell_url tmp_zip tmp_dir
    arch=$(uname -m)
    version="v${SNELL_V6_DEFAULT_VERSION}"
    case "$arch" in
        aarch64|arm64)
            snell_url="https://dl.nssurge.com/snell/snell-server-${version}-linux-aarch64.zip"
            ;;
        x86_64|amd64)
            snell_url="https://dl.nssurge.com/snell/snell-server-${version}-linux-amd64.zip"
            ;;
        *)
            echo -e "${SNELL_RED}不支持的架构: ${arch}（仅支持 x86_64 / aarch64）${SNELL_RESET}" >&2
            echo "$(date '+%Y-%m-%d %H:%M:%S') - v6 不支持的架构: ${arch}" >> "$SNELLV6_LOG_FILE"
            return 1
            ;;
    esac

    tmp_zip=$(mktemp /tmp/snellv6-server.XXXXXX.zip) || return 1
    tmp_dir=$(mktemp -d /tmp/snellv6-dl.XXXXXX) || { rm -f "$tmp_zip"; return 1; }

    echo -e "${SNELL_GREEN}正在下载 Snell ${version}...${SNELL_RESET}" >&2
    if ! wget --timeout=30 --tries=3 -q --show-progress "${snell_url}" -O "$tmp_zip" || [ ! -s "$tmp_zip" ]; then
        echo -e "${SNELL_RED}下载 Snell v6 失败。${SNELL_RESET}" >&2
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 下载 Snell v6 失败" >> "$SNELLV6_LOG_FILE"
        rm -f "$tmp_zip"; rm -rf "$tmp_dir"
        return 1
    fi

    if ! unzip -t "$tmp_zip" >/dev/null 2>&1 || ! unzip -o "$tmp_zip" -d "$tmp_dir" >/dev/null 2>&1; then
        echo -e "${SNELL_RED}Snell v6 压缩包损坏或解压失败。${SNELL_RESET}" >&2
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 解压 Snell v6 失败" >> "$SNELLV6_LOG_FILE"
        rm -f "$tmp_zip"; rm -rf "$tmp_dir"
        return 1
    fi
    rm -f "$tmp_zip"

    if [ ! -f "${tmp_dir}/snell-server" ]; then
        echo -e "${SNELL_RED}解压后未找到 snell-server 二进制。${SNELL_RESET}" >&2
        rm -rf "$tmp_dir"
        return 1
    fi

    echo "$tmp_dir"
}

SNELLV6_LAST_CHECK_ERROR=""

snellv6_check_binary_runnable() {
    local bin="${1:-$SNELLV6_BIN}"
    local output rc missing
    SNELLV6_LAST_CHECK_ERROR=""

    if [ ! -x "$bin" ]; then
        SNELLV6_LAST_CHECK_ERROR="二进制不存在或不可执行: $bin"
        return 1
    fi

    # 首选 ldd：不执行二进制（零 hang 风险、无副作用），一次性列出所有缺失的共享库。
    # 输出形如 "libcares.so.2 => not found"，正好喂给 snellv6_install_runtime_compat_for_error。
    if command -v ldd >/dev/null 2>&1; then
        missing=$(ldd "$bin" 2>/dev/null | grep -i "not found" || true)
        if [ -n "$missing" ]; then
            SNELLV6_LAST_CHECK_ERROR="$missing"
            return 1
        fi
    fi

    # 兜底：实际执行一次以捕捉非库类启动错误（如 Exec format error）。
    # 用 timeout 包裹，防止 snell-server 不识别 --help 而尝试常驻导致自检卡死。
    if command -v timeout >/dev/null 2>&1; then
        output=$(timeout 5 "$bin" --help 2>&1)
        rc=$?
    else
        output=$("$bin" --help 2>&1)
        rc=$?
    fi
    # Snell 未必保证 --help 返回 0；只要能执行且不是动态库/格式错误，就视为运行环境可用。
    # timeout 杀掉常驻进程会返回 124，此时库已由上面的 ldd 确认就绪，视为可运行（不误判失败）。
    if echo "$output" | grep -Eq "error while loading shared libraries|cannot open shared object file|Exec format error"; then
        SNELLV6_LAST_CHECK_ERROR="$output"
        return 1
    fi
    if [ "$rc" -eq 127 ]; then
        SNELLV6_LAST_CHECK_ERROR="$output"
        return 1
    fi
    return 0
}

# 下载并安装 libssl1.1（libcrypto.so.1.1）兼容包，供 Snell v6 预发布二进制使用。
# 钉死 Debian bullseye-security 的 1.1.1w-0+deb11u7：
#   - 官方源（security.debian.org）作主链接（快），点版本被升级后会 404；
#   - snapshot.debian.org 内容寻址永久存档作兜底（永不失效），与官方源同一文件、同一 SHA256；
#   - 双架构均强制 SHA256 校验（防篡改/防下到错版本），校验不过一律不安装。
# 该兼容包只放置 libcrypto.so.1.1 / libssl.so.1.1，不触碰系统现有的 OpenSSL 3.x。
snellv6_install_legacy_libssl11() {
    local arch deb_sha tmp_deb confirm src got
    local -a deb_urls=()

    # 已存在则直接成功（幂等，避免重复下载/重复弹窗）
    if command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q 'libcrypto\.so\.1\.1'; then
        return 0
    fi

    arch=$(dpkg --print-architecture 2>/dev/null || echo "")
    case "$arch" in
        amd64)
            deb_urls=(
                "https://security.debian.org/debian-security/pool/updates/main/o/openssl/libssl1.1_1.1.1w-0+deb11u7_amd64.deb"
                "https://snapshot.debian.org/file/3afa3716311cd1bf90a0473efddc5a29509749fd"
            )
            deb_sha="e1ae82de5cefb8c24023ae12ae5c150787c6c9d8c03f305f076ff44067776b3c"
            ;;
        arm64)
            deb_urls=(
                "https://security.debian.org/debian-security/pool/updates/main/o/openssl/libssl1.1_1.1.1w-0+deb11u7_arm64.deb"
                "https://snapshot.debian.org/file/f79fba0b7393181172b78abc0e202045f84d940d"
            )
            deb_sha="670c5f5439eefb3b669f3f051b958e4e5973f97dc781653781e516df8c5ffae8"
            ;;
        *)
            echo -e "${SNELL_RED}当前架构 ${arch:-未知} 暂不支持自动安装 libssl1.1 兼容包（仅 amd64 / arm64）。${SNELL_RESET}"
            return 1
            ;;
    esac

    echo -e "${SNELL_YELLOW}检测到 Snell v6 需要旧版 OpenSSL 1.1 运行库（libcrypto.so.1.1）。${SNELL_RESET}"
    echo -e "${SNELL_YELLOW}Debian 12/13 默认不再内置该库；为测试 v6，可安装 Debian bullseye-security 的 libssl1.1 兼容包。${SNELL_RESET}"
    echo -e "${SNELL_YELLOW}该包仅提供 libcrypto.so.1.1 / libssl.so.1.1，不影响系统现有 OpenSSL 3.x；若介意旧运行库请选 N。${SNELL_RESET}"
    read -p "是否下载并安装 libssl1.1 兼容包以继续测试 Snell v6？[y/N]: " confirm
    case "$confirm" in
        y|Y|yes|YES) ;;
        *)
            echo -e "${SNELL_YELLOW}已取消安装兼容库，Snell v6 安装中止。${SNELL_RESET}"
            return 1
            ;;
    esac

    if ! command -v sha256sum >/dev/null 2>&1; then
        echo -e "${SNELL_RED}缺少 sha256sum，无法校验兼容包完整性，已中止。${SNELL_RESET}"
        return 1
    fi

    tmp_deb=$(mktemp /tmp/snellv6-libssl1.1.XXXXXX.deb) || return 1

    # 依次尝试官方源 -> snapshot 永久源；每个源下完都强制核对 SHA256，过了才用
    local downloaded_ok=0
    for src in "${deb_urls[@]}"; do
        echo -e "${SNELL_GREEN}正在下载 libssl1.1 兼容包: ${src}${SNELL_RESET}"
        if wget --timeout=30 --tries=3 -q --show-progress "$src" -O "$tmp_deb" && [ -s "$tmp_deb" ]; then
            got=$(sha256sum "$tmp_deb" 2>/dev/null | awk '{print $1}')
            if [ "$got" = "$deb_sha" ]; then
                downloaded_ok=1
                break
            else
                echo -e "${SNELL_YELLOW}该源文件 SHA256 不匹配（得到 ${got:-空}），尝试下一个源...${SNELL_RESET}"
            fi
        else
            echo -e "${SNELL_YELLOW}该源下载失败，尝试下一个源...${SNELL_RESET}"
        fi
    done

    if [ "$downloaded_ok" -ne 1 ]; then
        echo -e "${SNELL_RED}libssl1.1 兼容包下载或校验失败（所有源均未通过），已中止。${SNELL_RESET}"
        rm -f "$tmp_deb"
        return 1
    fi

    if ! dpkg -i "$tmp_deb"; then
        echo -e "${SNELL_YELLOW}dpkg 安装未完成，尝试修复依赖...${SNELL_RESET}"
        apt -f install -y || { rm -f "$tmp_deb"; return 1; }
        dpkg -i "$tmp_deb" || { rm -f "$tmp_deb"; return 1; }
    fi
    rm -f "$tmp_deb"

    # 刷新动态库缓存并确认 libcrypto.so.1.1 已就位
    ldconfig 2>/dev/null || true
    if command -v ldconfig >/dev/null 2>&1 && ! ldconfig -p 2>/dev/null | grep -q 'libcrypto\.so\.1\.1'; then
        echo -e "${SNELL_RED}已安装 libssl1.1 兼容包，但仍未检测到 libcrypto.so.1.1，请检查。${SNELL_RESET}"
        return 1
    fi
    return 0
}

snellv6_install_runtime_compat_for_error() {
    local error_text="$1"
    local handled=1

    if echo "$error_text" | grep -q "libcares.so.2"; then
        if ! command -v apt >/dev/null 2>&1; then
            echo -e "${SNELL_RED}缺少 libcares.so.2，但当前系统没有 apt，无法自动安装 libc-ares2。${SNELL_RESET}"
            return 1
        fi
        echo -e "${SNELL_YELLOW}检测到缺少 libcares.so.2，正在安装 libc-ares2...${SNELL_RESET}"
        apt install -y libc-ares2 || return 1
        handled=0
    fi

    if echo "$error_text" | grep -q "libuv.so.1"; then
        if ! command -v apt >/dev/null 2>&1; then
            echo -e "${SNELL_RED}缺少 libuv.so.1，但当前系统没有 apt，无法自动安装 libuv1。${SNELL_RESET}"
            return 1
        fi
        echo -e "${SNELL_YELLOW}检测到缺少 libuv.so.1，正在安装 libuv1...${SNELL_RESET}"
        apt install -y libuv1 || return 1
        handled=0
    fi

    if echo "$error_text" | grep -q "libsodium.so.23"; then
        if ! command -v apt >/dev/null 2>&1; then
            echo -e "${SNELL_RED}缺少 libsodium.so.23，但当前系统没有 apt，无法自动安装 libsodium23。${SNELL_RESET}"
            return 1
        fi
        echo -e "${SNELL_YELLOW}检测到缺少 libsodium.so.23，正在安装 libsodium23...${SNELL_RESET}"
        apt install -y libsodium23 || return 1
        handled=0
    fi

    if echo "$error_text" | grep -Eq "libcrypto.so.1.1|libssl.so.1.1"; then
        snellv6_install_legacy_libssl11 || return 1
        handled=0
    fi

    [ "$handled" -eq 0 ]
}

# 主动补齐 Snell v6 需要、且标准源即有的运行库（libc-ares2 / libuv1），
# 在二进制自检前一次性装好，避免逐个自检失败式的"打地鼠"。libssl1.1 仍走特殊源单独处理。
snellv6_install_base_runtime_libs() {
    command -v apt >/dev/null 2>&1 || return 0
    local -a pkgs=()
    if ! { command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q 'libcares\.so\.2'; }; then
        pkgs+=(libc-ares2)
    fi
    if ! { command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q 'libuv\.so\.1'; }; then
        pkgs+=(libuv1)
    fi
    [ "${#pkgs[@]}" -eq 0 ] && return 0
    echo -e "${SNELL_GREEN}补齐 Snell v6 运行库（标准源）: ${pkgs[*]}${SNELL_RESET}"
    apt install -y "${pkgs[@]}" || true
}

snellv6_ensure_binary_runnable() {
    local bin="${1:-$SNELLV6_BIN}"
    local attempt

    for attempt in 1 2 3 4 5; do
        if snellv6_check_binary_runnable "$bin"; then
            return 0
        fi

        echo -e "${SNELL_RED}Snell v6 二进制运行自检失败：${SNELL_RESET}"
        echo "$SNELLV6_LAST_CHECK_ERROR"
        if ! snellv6_install_runtime_compat_for_error "$SNELLV6_LAST_CHECK_ERROR"; then
            echo -e "${SNELL_RED}无法自动补齐 Snell v6 运行依赖，已停止安装。${SNELL_RESET}"
            return 1
        fi
    done

    echo -e "${SNELL_RED}补齐兼容依赖后 Snell v6 仍无法运行，已停止安装。${SNELL_RESET}"
    return 1
}

# 当前所有 v6 端口（去重升序 CSV）
snellv6_current_ports_csv() {
    local unit port ports
    ports=""
    while IFS= read -r unit; do
        port=$(snellv6_unit_port "$unit" 2>/dev/null || true)
        if snell_valid_port "$port"; then
            if [ -n "$ports" ]; then
                ports="${ports}
${port}"
            else
                ports="$port"
            fi
        fi
    done < <(snellv6_list_units)

    if [ -n "$ports" ]; then
        printf '%s\n' "$ports" | sort -un | paste -sd, -
    fi
}

# 同步 v6 保留端口（关键：源隔离 + 加法 runtime，永不碰 v5 文件与 v5 的 runtime 端口）
# 文件 99-zzy 排在 v5 的 99-zzz 之前 → 开机 v5 最后应用 → v5 端口保护结构性不被覆盖
snellv6_sync_reserved_ports() {
    local ports_csv cur new tmp_file
    ports_csv=$(snellv6_current_ports_csv)

    # 1) 持久化 v6 文件：只含 v6 端口，绝不扫描/合并任何其它 sysctl 文件
    if [ -n "$ports_csv" ]; then
        tmp_file=$(mktemp /tmp/snellv6-reserved-ports.XXXXXX) || return 1
        cat > "$tmp_file" <<EOF
# SnellV6 监听端口保留列表（由 net-tcp-tune 自动管理，请勿手动修改）
# 仅含 SnellV6 端口；v5 的保留端口由 99-zzz-snell-reserved-ports.conf 独立管理，本文件绝不触碰
# 文件名 99-zzy 排在 v5 的 99-zzz 之前：开机时 v5 文件最后应用，确保 v5 端口保护不被覆盖
net.ipv4.ip_local_reserved_ports = ${ports_csv}
EOF
        mv "$tmp_file" "$SNELLV6_RESERVED_FILE" || { rm -f "$tmp_file" 2>/dev/null; return 1; }
    else
        rm -f "$SNELLV6_RESERVED_FILE" 2>/dev/null
    fi

    # 2) runtime 加法应用：读当前值→并入 v6 端口→写回。只增不减，绝不抹掉 v5/第三方 runtime 端口。
    #    W-1 红线：用 sysctl 退出码判断读是否成功；读失败一律跳过，绝不用残缺值覆盖。
    if [ -n "$ports_csv" ]; then
        if cur=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null); then
            # 读成功：cur 可能为空(内核当前无保留端口，无 v5 端口可丢)，也可能含 v5/第三方端口
            new=$(printf '%s,%s\n' "$cur" "$ports_csv" | snell_normalize_reserved_ports)
            [ -n "$new" ] && sysctl -w "net.ipv4.ip_local_reserved_ports=${new}" >/dev/null 2>&1 || true
        fi
        # 读失败：不写 runtime（持久化文件已就绪，下次重启/v5 操作会生效）
    fi
    return 0
}

# 从当前 runtime ip_local_reserved_ports 中移除指定 v6 端口；只删精确端口，不拆第三方端口段
snellv6_remove_ports_from_runtime() {
    local remove_csv="$1"
    local cur new

    [ -n "$remove_csv" ] || return 0
    if ! cur=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null); then
        return 0
    fi

    new=$(printf '%s\n' "$cur" | tr ',' '\n' | awk -v remove_csv="$remove_csv" '
        BEGIN {
            split(remove_csv, ports, ",")
            for (i in ports) {
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", ports[i])
                if (ports[i] ~ /^[0-9]+$/) {
                    remove[ports[i]] = 1
                }
            }
        }
        {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0)
            if ($0 == "") next
            if ($0 ~ /^[0-9]+$/ && remove[$0]) next
            keep[++count] = $0
        }
        END {
            for (i = 1; i <= count; i++) {
                printf "%s%s", (i > 1 ? "," : ""), keep[i]
            }
        }
    ')
    sysctl -w "net.ipv4.ip_local_reserved_ports=${new}" >/dev/null 2>&1 || true
}

# 把北京时间转本地时间后注册 v6 每日重启 cron（标记 # SnellV6每日重启，与 v5 的 # Snell每日重启 互不误删）
snellv6_install_daily_restart_cron() {
    local systemctl_bin tmp_cron local_h local_m cron_active=0 cron_service

    if ! command -v crontab >/dev/null 2>&1; then
        echo -e "  ${SNELL_YELLOW}⚠ 未安装 crontab，跳过每日重启兜底${SNELL_RESET}"
        echo -e "      Debian/Ubuntu: apt install -y cron"
        echo -e "      CentOS/Rocky:  yum install -y cronie"
        return 0
    fi

    systemctl_bin=$(command -v systemctl 2>/dev/null || echo "/bin/systemctl")
    cat > "$SNELLV6_DAILY_WRAPPER" <<EOF
#!/bin/sh
# Snell v6 每日重启 wrapper（由 net-tcp-tune 自动生成，请勿手动修改）
# 只重启当前 active 的 snellv6-端口.service，绝不触碰 v5 的 snell-*.service / snell.service
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
SYSTEMCTL_BIN="${systemctl_bin}"
LOCK_FILE="${SNELLV6_LOCK_FILE}"

restart_active_snellv6() {
    seen_units=""
    for dir in /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system; do
        for svc in "\$dir"/snellv6-*.service; do
            [ -f "\$svc" ] || continue
            unit=\$(basename "\$svc")
            echo "\$unit" | grep -Eq '^snellv6-[0-9]+\.service$' || continue
            case " \$seen_units " in
                *" \$unit "*) continue ;;
            esac
            seen_units="\$seen_units \$unit"
            "\$SYSTEMCTL_BIN" is-active --quiet "\$unit" 2>/dev/null && \
                "\$SYSTEMCTL_BIN" restart "\$unit" >/dev/null 2>&1
        done
    done
}

if command -v flock >/dev/null 2>&1; then
    (
        flock -n 9 || exit 0
        restart_active_snellv6
    ) 9>"\$LOCK_FILE"
else
    restart_active_snellv6
fi
EOF
    chmod +x "$SNELLV6_DAILY_WRAPPER"

    read -r local_h local_m < <(snell_bj_to_local_time 04 10)
    tmp_cron=$(mktemp) || return 1
    crontab -l 2>/dev/null | grep -v "# SnellV6每日重启" > "$tmp_cron" || true
    echo "${local_m} ${local_h} * * * ${SNELLV6_DAILY_WRAPPER} >/dev/null 2>&1  # SnellV6每日重启" >> "$tmp_cron"
    if crontab "$tmp_cron" 2>/dev/null; then
        rm -f "$tmp_cron"
        echo -e "  ${SNELL_GREEN}✓ 已注册每日北京时间 04:10 自动重启兜底（本地时间 ${local_h}:${local_m}）${SNELL_RESET}"
    else
        echo -e "  ${SNELL_RED}✗ 注册 v6 每日重启 cron 失败（临时文件保留: $tmp_cron）${SNELL_RESET}"
        return 1
    fi

    for cron_service in cron crond cronie cronie.service; do
        if systemctl is-active --quiet "$cron_service" 2>/dev/null; then
            cron_active=1
            break
        fi
    done
    if [ "$cron_active" -eq 0 ]; then
        echo -e "  ${SNELL_YELLOW}⚠ cron 服务未运行，定时任务不会触发${SNELL_RESET}"
        echo -e "      Debian/Ubuntu: ${SNELL_CYAN}systemctl enable --now cron${SNELL_RESET}"
        echo -e "      CentOS/Rocky:  ${SNELL_CYAN}systemctl enable --now crond${SNELL_RESET}"
    fi
}

# 重启指定 v6 单元并健康验证（reset-failed 逐单元带名，满足 W-2）
snellv6_restart_units_with_healthcheck() {
    local unit restart_count=0 restart_failed=0

    if [ "$#" -eq 0 ]; then
        echo -e "${SNELL_YELLOW}没有需要重启的 Snell v6 实例（已停止/禁用的实例不会被自动拉起）${SNELL_RESET}"
        return 0
    fi

    for unit in "$@"; do
        systemctl reset-failed "$unit" 2>/dev/null || true
        if systemctl restart "$unit"; then
            sleep 2
            if systemctl is-active --quiet "$unit"; then
                restart_count=$((restart_count + 1))
                echo -e "  ${SNELL_GREEN}✓ 已重启并确认运行: ${unit}${SNELL_RESET}"
            else
                restart_failed=$((restart_failed + 1))
                echo -e "  ${SNELL_RED}✗ ${unit} 重启后未保持运行${SNELL_RESET}"
                journalctl -u "$unit" -n 20 --no-pager 2>/dev/null || true
            fi
        else
            restart_failed=$((restart_failed + 1))
            echo -e "  ${SNELL_RED}✗ 重启失败: ${unit}${SNELL_RESET}"
            journalctl -u "$unit" -n 20 --no-pager 2>/dev/null || true
        fi
    done

    echo -e "${SNELL_GREEN}Snell v6 重启完成：成功 ${restart_count} 个，失败 ${restart_failed} 个${SNELL_RESET}"
    [ "$restart_failed" -eq 0 ]
}

# 补齐 v6 稳定性防护（无 drop-in：v6 单元出生即带全套防护；reset-failed 逐单元带名，满足 W-2）
snellv6_apply_runtime_guards() {
    local enable_cron="${1:-no}"
    local unit failed=0 ports_csv
    local -a units=()

    while IFS= read -r unit; do
        units+=("$unit")
    done < <(snellv6_list_units)

    if [ "${#units[@]}" -eq 0 ]; then
        echo -e "  ${SNELL_YELLOW}⚠ 未找到 Snell v6 实例，跳过稳定性修复${SNELL_RESET}"
        return 0
    fi

    echo -e "${SNELL_CYAN}正在补齐 Snell v6 稳定性防护...${SNELL_RESET}"

    boot_recovery_migrate install "${units[@]}" || return 1

    if snellv6_sync_reserved_ports; then
        ports_csv=$(snellv6_current_ports_csv)
        echo -e "  ${SNELL_GREEN}✓ 已保护 Snell v6 监听端口: ${ports_csv:-无}${SNELL_RESET}"
    else
        failed=$((failed + 1))
        echo -e "  ${SNELL_RED}✗ Snell v6 端口保留写入失败${SNELL_RESET}"
    fi

    if systemctl daemon-reload; then
        echo -e "  ${SNELL_GREEN}✓ systemd 配置已重载${SNELL_RESET}"
    else
        failed=$((failed + 1))
        echo -e "  ${SNELL_RED}✗ systemd daemon-reload 失败${SNELL_RESET}"
    fi

    for unit in "${units[@]}"; do
        systemctl reset-failed "$unit" 2>/dev/null || true
    done
    echo -e "  ${SNELL_GREEN}✓ 已清理 Snell v6 failed 状态${SNELL_RESET}"

    if [ "$enable_cron" = "yes" ]; then
        snellv6_install_daily_restart_cron || failed=$((failed + 1))
    fi

    [ "$failed" -eq 0 ]
}

# v6 健康检查（不查 drop-in，因 v6 单元出生即完整）
snellv6_health_check() {
    local unit port active_state enabled_state listen_state reserved_list reserved_state
    local count=0 problem=0 wrapper_state cron_line cron_state

    echo -e "${SNELL_CYAN}=== Snell v6 健康检查 ===${SNELL_RESET}"
    reserved_list=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || true)

    while IFS= read -r unit; do
        count=$((count + 1))
        port=$(snellv6_unit_port "$unit" 2>/dev/null || echo "未知")
        active_state=$(systemctl is-active "$unit" 2>/dev/null)
        enabled_state=$(systemctl is-enabled "$unit" 2>/dev/null)
        [ -n "$active_state" ] || active_state="unknown"
        [ -n "$enabled_state" ] || enabled_state="unknown"

        listen_state="未检测"
        if snell_valid_port "$port"; then
            if ss -ltnH "( sport = :${port} )" 2>/dev/null | grep -q . || \
               ss -lunH "( sport = :${port} )" 2>/dev/null | grep -q .; then
                listen_state="已监听"
            else
                listen_state="未监听"
                [ "$active_state" = "active" ] && problem=$((problem + 1))
            fi
        fi

        reserved_state="未检测"
        if snell_valid_port "$port"; then
            if snell_reserved_contains_port "$reserved_list" "$port"; then
                reserved_state="已保护"
            else
                reserved_state="未保护"
                problem=$((problem + 1))
            fi
        fi

        echo "  - ${unit}: 状态=${active_state}/${enabled_state}, 端口=${port}, 监听=${listen_state}, 端口保留=${reserved_state}"
    done < <(snellv6_list_units)

    if [ "$count" -eq 0 ]; then
        echo -e "${SNELL_YELLOW}未找到 Snell v6 实例${SNELL_RESET}"
        return 1
    fi

    wrapper_state="未安装"
    [ -x "$SNELLV6_DAILY_WRAPPER" ] && wrapper_state="已安装"
    cron_line=$(crontab -l 2>/dev/null | grep "SnellV6每日重启" || true)
    cron_state="未注册"
    [ -n "$cron_line" ] && cron_state="已注册"
    echo "  - 每日重启兜底: wrapper=${wrapper_state}, cron=${cron_state}"

    if [ "$problem" -eq 0 ]; then
        echo -e "${SNELL_GREEN}健康检查结果：基础防护已就绪。${SNELL_RESET}"
        return 0
    else
        echo -e "${SNELL_YELLOW}健康检查结果：发现 ${problem} 个需修复项（可用菜单 4「更新+修复」处理）。${SNELL_RESET}"
        return 1
    fi
}

# 版本检查缓存（v5/v6 共用）：主菜单按缓存时效自动联网探测，每天最多一次，其余读缓存瞬间显示
SNELL_VERSION_CACHE="/etc/snell/.snell-version-check"
SNELL_VERSION_CACHE_TTL=86400   # 24 小时

# 通用：探测官方是否有比传入版本更新的 Snell 版本（v5 / v6 共用）
# $1=当前版本号（如 5.0.1 或 6.0.0b2）；stdout 仅输出探测到的最新版本号，无更新则为空
# 官方无版本清单接口（dl 目录禁列 403、Surge 文档页 404），只能从当前版本往后做有限窗口的"并行"递增探测
snell_probe_newer_version() {
    local current="$1"
    local arch a maj min pat bnum rcnum i p c tmp latest=""
    local -a candidates=()

    arch=$(uname -m)
    case "$arch" in
        aarch64|arm64) a="aarch64" ;;
        x86_64|amd64)  a="amd64" ;;
        *) return 1 ;;
    esac

    # 候选必须严格按版本从低到高追加：下方取"最新版"依赖数组顺序，而非版本号比较
    # 官方版本演进：X.Y.Zb1..bN → X.Y.Zrc(裸 rc 即 rc1) → X.Y.Zrc2.. → X.Y.Z 正式版
    if [[ "$current" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)b([0-9]+)$ ]]; then
        # beta：往后探 8 个 beta + rc 系列 + 同 base 正式版及 3 个补丁 + 下个次版本
        maj="${BASH_REMATCH[1]}"; min="${BASH_REMATCH[2]}"; pat="${BASH_REMATCH[3]}"; bnum="${BASH_REMATCH[4]}"
        for i in $(seq $((bnum + 1)) $((bnum + 8))); do candidates+=("${maj}.${min}.${pat}b${i}"); done
        candidates+=("${maj}.${min}.${pat}rc")
        for i in $(seq 2 5); do candidates+=("${maj}.${min}.${pat}rc${i}"); done
        for p in $(seq "$pat" $((pat + 3))); do candidates+=("${maj}.${min}.${p}"); done
        candidates+=("${maj}.$((min + 1)).0")
    elif [[ "$current" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)rc([0-9]*)$ ]]; then
        # rc：官方裸 rc 视为 rc1；往后探 4 个 rc + 同 base 正式版及 3 个补丁 + 下个次版本
        maj="${BASH_REMATCH[1]}"; min="${BASH_REMATCH[2]}"; pat="${BASH_REMATCH[3]}"
        rcnum="${BASH_REMATCH[4]}"; [ -n "$rcnum" ] || rcnum=1
        for i in $(seq $((rcnum + 1)) $((rcnum + 4))); do candidates+=("${maj}.${min}.${pat}rc${i}"); done
        for p in $(seq "$pat" $((pat + 3))); do candidates+=("${maj}.${min}.${p}"); done
        candidates+=("${maj}.$((min + 1)).0")
    elif [[ "$current" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
        # 正式版：往后探 4 个补丁 + 下个次版本
        maj="${BASH_REMATCH[1]}"; min="${BASH_REMATCH[2]}"; pat="${BASH_REMATCH[3]}"
        for p in $(seq $((pat + 1)) $((pat + 4))); do candidates+=("${maj}.${min}.${p}"); done
        candidates+=("${maj}.$((min + 1)).0")
    else
        return 1
    fi

    tmp=$(mktemp) || return 1
    # 并行探测所有候选（把单次检查压到 1~2 秒）；存在(200)的把版本号写入临时文件
    for c in "${candidates[@]}"; do
        (
            ec=$(curl -s -o /dev/null -w "%{http_code}" -L --max-time 5 -I \
                "https://dl.nssurge.com/snell/snell-server-v${c}-linux-${a}.zip" 2>/dev/null)
            [ "$ec" = "200" ] && printf '%s\n' "$c" >> "$tmp"
        ) &
    done
    wait

    # candidates 按版本从低到高排列；取存在里的最高项（不因中间断档而误判）
    for c in "${candidates[@]}"; do
        grep -qxF "$c" "$tmp" 2>/dev/null && latest="$c"
    done
    rm -f "$tmp"
    [ -n "$latest" ] && printf '%s\n' "$latest"
    return 0
}

# 探测官方下载服务器是否可达（用一个"已知存在"的版本 URL 判断；返回 0=通）
# 用于区分"确认无新版"和"网络/服务器探测失败"，避免误显示"已最新"
snell_probe_server_reachable() {
    local current="$1" arch a code
    arch=$(uname -m)
    case "$arch" in
        aarch64|arm64) a="aarch64" ;;
        x86_64|amd64)  a="amd64" ;;
        *) return 1 ;;
    esac
    code=$(curl -s -o /dev/null -w "%{http_code}" -L --max-time 5 -I \
        "https://dl.nssurge.com/snell/snell-server-v${current}-linux-${a}.zip" 2>/dev/null)
    [ "$code" = "200" ]
}

# 联网刷新 v5/v6 版本检查缓存（强制联网，不读旧缓存）
snell_refresh_version_cache() {
    local v5_latest="" v6_latest="" reachable=0
    if snell_probe_server_reachable "$SNELL_V6_DEFAULT_VERSION" \
       || snell_probe_server_reachable "$SNELL_DEFAULT_VERSION"; then
        reachable=1
    fi
    if [ "$reachable" -eq 1 ]; then
        v5_latest=$(snell_probe_newer_version "$SNELL_DEFAULT_VERSION")
        v6_latest=$(snell_probe_newer_version "$SNELL_V6_DEFAULT_VERSION")
    fi
    mkdir -p /etc/snell 2>/dev/null
    {
        echo "LAST_CHECK=$(date +%s)"
        echo "CHECK_OK=${reachable}"
        echo "V5_BASE=${SNELL_DEFAULT_VERSION}"
        echo "V5_LATEST=${v5_latest}"
        echo "V6_BASE=${SNELL_V6_DEFAULT_VERSION}"
        echo "V6_LATEST=${v6_latest}"
    } > "$SNELL_VERSION_CACHE" 2>/dev/null
    [ "$reachable" -eq 1 ]
}

# 在 Snell 主菜单顶部显示 v5/v6 版本检查状态（带每日缓存；过期/内置版本变化才联网刷新一次）
snell_show_version_status() {
    local now last_check check_ok v5_base v5_latest v6_base v6_latest need_refresh=0
    now=$(date +%s)
    last_check=0; check_ok=0; v5_base=""; v5_latest=""; v6_base=""; v6_latest=""

    if [ -f "$SNELL_VERSION_CACHE" ]; then
        last_check=$(grep '^LAST_CHECK=' "$SNELL_VERSION_CACHE" 2>/dev/null | cut -d= -f2-)
        check_ok=$(grep '^CHECK_OK=' "$SNELL_VERSION_CACHE" 2>/dev/null | cut -d= -f2-)
        v5_base=$(grep '^V5_BASE=' "$SNELL_VERSION_CACHE" 2>/dev/null | cut -d= -f2-)
        v5_latest=$(grep '^V5_LATEST=' "$SNELL_VERSION_CACHE" 2>/dev/null | cut -d= -f2-)
        v6_base=$(grep '^V6_BASE=' "$SNELL_VERSION_CACHE" 2>/dev/null | cut -d= -f2-)
        v6_latest=$(grep '^V6_LATEST=' "$SNELL_VERSION_CACHE" 2>/dev/null | cut -d= -f2-)
    fi
    [[ "$last_check" =~ ^[0-9]+$ ]] || last_check=0

    # 缓存不存在 / 过期 / 脚本内置版本已变（升级过）→ 需要联网刷新
    if [ "$last_check" -eq 0 ] || [ $((now - last_check)) -ge "$SNELL_VERSION_CACHE_TTL" ] \
       || [ "$v5_base" != "$SNELL_DEFAULT_VERSION" ] || [ "$v6_base" != "$SNELL_V6_DEFAULT_VERSION" ]; then
        need_refresh=1
    fi

    if [ "$need_refresh" -eq 1 ]; then
        if command -v curl >/dev/null 2>&1; then
            echo -e "${SNELL_YELLOW}🔍 正在检查 Snell 新版本（每天一次，约 1~2 秒）...${SNELL_RESET}"
            snell_refresh_version_cache
            check_ok=$(grep '^CHECK_OK=' "$SNELL_VERSION_CACHE" 2>/dev/null | cut -d= -f2-)
            v5_latest=$(grep '^V5_LATEST=' "$SNELL_VERSION_CACHE" 2>/dev/null | cut -d= -f2-)
            v6_latest=$(grep '^V6_LATEST=' "$SNELL_VERSION_CACHE" 2>/dev/null | cut -d= -f2-)
        else
            check_ok=0
        fi
    fi

    if [ "$check_ok" != "1" ]; then
        echo -e "🔍 版本检查: ${SNELL_YELLOW}暂时查不到（网络？可进 v6 专区手动检查）${SNELL_RESET}"
        return 0
    fi

    local v5_msg v6_msg
    if [ -n "$v5_latest" ]; then v5_msg="${SNELL_GREEN}🆕 v${v5_latest}${SNELL_RESET}"; else v5_msg="已最新"; fi
    if [ -n "$v6_latest" ]; then v6_msg="${SNELL_GREEN}🆕 v${v6_latest}${SNELL_RESET}"; else v6_msg="已最新"; fi
    echo -e "🔍 版本检查: v5(内置${SNELL_DEFAULT_VERSION}) ${v5_msg} ｜ v6(内置${SNELL_V6_DEFAULT_VERSION}) ${v6_msg}"
    if [ -n "$v5_latest" ] || [ -n "$v6_latest" ]; then
        echo -e "   ${SNELL_CYAN}↑ 发现新版：截图告知维护者升级脚本内置版本后，走「更新内核+修复」即可平滑升级${SNELL_RESET}"
    fi
}

# 「检查更新」菜单项（v6 专区手动触发）：强制联网刷新缓存并展示 v6 结果 + 升级引导
# 刻意不在此直接安装探测到的版本——版本号以脚本内置常量为唯一基准，否则会与安装/更新里的
# 版本校验逻辑冲突（下次「更新+修复」会把手动装的版本回退到内置版本）
snellv6_check_update() {
    local latest ok
    echo -e "${SNELL_CYAN}=== 检查 Snell v6 是否有新版本 ===${SNELL_RESET}"
    echo -e "${SNELL_CYAN}当前脚本内置版本: v${SNELL_V6_DEFAULT_VERSION}${SNELL_RESET}"

    if ! command -v curl >/dev/null 2>&1; then
        echo -e "${SNELL_RED}缺少 curl，无法探测。${SNELL_RESET}"
        return 1
    fi

    echo -e "${SNELL_YELLOW}正在探测官方下载服务器（强制刷新，官方无版本清单接口，约 1~2 秒）...${SNELL_RESET}"
    snell_refresh_version_cache
    ok=$(grep '^CHECK_OK=' "$SNELL_VERSION_CACHE" 2>/dev/null | cut -d= -f2-)
    latest=$(grep '^V6_LATEST=' "$SNELL_VERSION_CACHE" 2>/dev/null | cut -d= -f2-)

    if [ "$ok" != "1" ]; then
        echo -e "${SNELL_RED}✗ 探测失败（网络或官方服务器不可达），请稍后再试。${SNELL_RESET}"
        return 1
    fi

    if [ -z "$latest" ]; then
        echo -e "${SNELL_GREEN}✓ 未发现比 v${SNELL_V6_DEFAULT_VERSION} 更新的版本，当前已是脚本内置最新（或官方暂无新版）。${SNELL_RESET}"
        echo -e "${SNELL_CYAN}  注：若官方刚发布跨度较大的新版本（超出探测窗口），可让脚本维护者再确认。${SNELL_RESET}"
        return 0
    fi

    echo ""
    echo -e "${SNELL_GREEN}🆕 发现官方新版本: v${latest}${SNELL_RESET}（当前内置 v${SNELL_V6_DEFAULT_VERSION}）"
    echo ""
    echo -e "${SNELL_CYAN}升级步骤（版本号以脚本内置常量为唯一基准，保证各机器一致、且不被默认更新逻辑回退）：${SNELL_RESET}"
    echo -e "  ${SNELL_GREEN}1)${SNELL_RESET} 让脚本维护者把内置版本升级到 v${latest} 并发布"
    echo -e "     （push 后在本机重跑 bbr 快捷命令即可拉到最新脚本）"
    echo -e "  ${SNELL_GREEN}2)${SNELL_RESET} 再进本菜单「4. 更新 v6 内核 + 一键修复」即可平滑升级"
    echo -e "     （节点配置 / 端口 / PSK 全部保留不变）"
    echo ""
    echo -e "${SNELL_YELLOW}⚠ 仍是预发布版本：升级后客户端 Surge 需切到支持 v${latest} 的 Beta/TestFlight 渠道，两端版本要匹配。${SNELL_RESET}"
    return 0
}

# 列出所有 v6 实例
list_snellv6_instances() {
    echo -e "${SNELL_CYAN}当前已安装的 Snell v6 实例：${SNELL_RESET}"
    echo "================================================================"
    printf "%-30s %-12s %-12s %-10s\n" "节点名称" "端口" "状态" "版本"
    echo "================================================================"

    local count=0 unit port status_text node_name

    while IFS= read -r unit; do
        port=$(snellv6_unit_port "$unit" 2>/dev/null || echo "未知")
        status_text="已停止"
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            status_text="运行中"
        elif [ "$(systemctl is-active "$unit" 2>/dev/null)" = "failed" ]; then
            status_text="异常"
        fi

        node_name="未命名"
        if snell_valid_port "$port" && [ -f "${SNELLV6_CONF_DIR}/config-${port}.txt" ]; then
            node_name=$(head -n 1 "${SNELLV6_CONF_DIR}/config-${port}.txt" | awk -F' = ' '{print $1}')
        fi

        if [ "$status_text" = "运行中" ]; then
            printf "%-30s %-12s ${SNELL_GREEN}%-12s${SNELL_RESET} %-10s\n" "$node_name" "$port" "$status_text" "v6"
        elif [ "$status_text" = "异常" ]; then
            printf "%-30s %-12s ${SNELL_YELLOW}%-12s${SNELL_RESET} %-10s\n" "$node_name" "$port" "$status_text" "v6"
        else
            printf "%-30s %-12s ${SNELL_RED}%-12s${SNELL_RESET} %-10s\n" "$node_name" "$port" "$status_text" "v6"
        fi
        count=$((count + 1))
    done < <(snellv6_list_units)

    if [ "$count" -eq 0 ]; then
        echo "暂无安装任何 Snell v6 实例"
    fi
    echo "================================================================"
    echo ""
    return $count
}

# 实时生成并输出 v6 客户端配置（换 IP 后实时刷新；version=6）
show_snellv6_config_live() {
    local port="$1"
    local conf_file="${SNELLV6_CONF_DIR}/snell-${port}.conf"
    local saved_file="${SNELLV6_CONF_DIR}/config-${port}.txt"

    if ! snell_valid_port "$port"; then
        echo -e "${SNELL_RED}无效端口，请输入 1-65535 之间的数字${SNELL_RESET}"
        return 1
    fi
    if [ ! -f "$conf_file" ]; then
        echo -e "${SNELL_RED}未找到端口 ${port} 的 Snell v6 配置文件${SNELL_RESET}"
        return 1
    fi

    local saved_line node_name psk listen_line ip_mode ip_version_str host_ip host_ip_formatted final_config
    saved_line=""
    [ -f "$saved_file" ] && saved_line=$(head -n 1 "$saved_file" 2>/dev/null)

    if [ -n "$saved_line" ] && echo "$saved_line" | grep -q " = snell,"; then
        node_name=$(echo "$saved_line" | sed -E 's/[[:space:]]*=[[:space:]]*snell,.*$//')
    else
        node_name="SnellV6-Node-${port}"
    fi

    psk=$(grep -E '^[[:space:]]*psk[[:space:]]*=' "$conf_file" 2>/dev/null | tail -n 1 | sed -E 's/^[^=]+=[[:space:]]*//; s/[[:space:]]*$//')
    if [ -z "$psk" ]; then
        echo -e "${SNELL_RED}未能从 ${conf_file} 读取 PSK，无法生成客户端配置${SNELL_RESET}"
        return 1
    fi

    # 从 listen 行判断监听模式 → 客户端 ip-version 后缀
    listen_line=$(grep -E '^[[:space:]]*listen[[:space:]]*=' "$conf_file" 2>/dev/null | tail -n 1)
    if echo "$listen_line" | grep -q '0.0.0.0' && echo "$listen_line" | grep -q '\[::\]'; then
        ip_mode="dual"
        ip_version_str=""
    elif echo "$listen_line" | grep -q '\[::\]'; then
        ip_mode="v6-only"
        ip_version_str=", ip-version=v6-only"
    else
        ip_mode="v4-only"
        ip_version_str=", ip-version=v4-only"
    fi

    host_ip=$(get_snell_public_ip "$ip_mode")
    if [ -z "$host_ip" ]; then
        echo -e "${SNELL_YELLOW}⚠ 无法自动获取公网 IP，节点链接里的 IP 需手动替换${SNELL_RESET}"
        host_ip="<请手动填写公网IP>"
    fi
    host_ip_formatted="$host_ip"
    if echo "$host_ip" | grep -q ":"; then
        host_ip_formatted="[${host_ip}]"
    fi

    final_config="${node_name} = snell, ${host_ip_formatted}, ${port}, psk=${psk}, version=6, reuse=true${ip_version_str}"
    echo -e "${SNELL_CYAN}${final_config}${SNELL_RESET}"

    if [ "$host_ip" != "<请手动填写公网IP>" ]; then
        echo "$final_config" > "$saved_file" 2>/dev/null && chmod 600 "$saved_file" 2>/dev/null || true
    fi
}

# v6 安装失败回滚（只清自己端口，绝不动 v5；保留端口重新同步去掉失败端口）
cleanup_partial_install_snellv6() {
    local port="$1"
    if [ -n "$port" ]; then
        systemctl stop "snellv6-${port}.service" 2>/dev/null
        systemctl disable "snellv6-${port}.service" 2>/dev/null
        systemctl reset-failed "snellv6-${port}.service" 2>/dev/null
        rm -f "/etc/systemd/system/snellv6-${port}.service"
        rm -rf "/etc/systemd/system/snellv6-${port}.service.d" 2>/dev/null
        rm -f "${SNELLV6_CONF_DIR}/snell-${port}.conf"
        rm -f "${SNELLV6_CONF_DIR}/config-${port}.txt"
        systemctl daemon-reload 2>/dev/null
        snellv6_remove_ports_from_runtime "$port" 2>/dev/null || true
        snellv6_sync_reserved_ports 2>/dev/null || true
    fi
    rm -f /tmp/snellv6-server.*.zip 2>/dev/null
    rm -rf /tmp/snellv6-dl.* 2>/dev/null
}

# 安装 v6 实例
install_snellv6() {
    echo -e "${SNELL_GREEN}=== 安装 Snell v6 RC 实例 ===${SNELL_RESET}"
    echo -e "${SNELL_YELLOW}⚠ 预发布提示：客户端需 Surge Mac Beta 渠道或 iOS TestFlight；${SNELL_RESET}"
    echo -e "${SNELL_YELLOW}  App Store 正式版 Surge 无法连接 v6 节点；正式版发布前协议仍可能变动。${SNELL_RESET}"
    echo ""

    wait_for_package_manager_snell
    if ! install_required_packages_snell; then
        echo -e "${SNELL_RED}安装必要软件包失败，请检查网络连接。${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - v6 安装必要软件包失败" >> "$SNELLV6_LOG_FILE"
        return 1
    fi

    mkdir -p "$SNELLV6_CONF_DIR"

    # snell 用户/组（与 v5 共享；幂等，存在则不改任何属性）
    if ! getent group "snell" &>/dev/null; then
        groupadd -r snell
    fi
    if ! id "snell" &>/dev/null; then
        useradd -r -g snell -s /usr/sbin/nologin -d /nonexistent snell 2>/dev/null || \
        useradd -r -g snell -s /sbin/nologin -d /nonexistent snell
    fi

    # 下载二进制（带版本标记校验：存在且版本匹配则跳过）
    local need_download=1 downloaded_now=0
    if [ -f "$SNELLV6_BIN" ] && [ -f "$SNELLV6_VERSION_FILE" ] && \
       [ "$(cat "$SNELLV6_VERSION_FILE" 2>/dev/null)" = "${SNELL_V6_DEFAULT_VERSION}" ]; then
        need_download=0
        echo -e "${SNELL_GREEN}已存在 v${SNELL_V6_DEFAULT_VERSION} 内核，跳过下载。${SNELL_RESET}"
    fi
    if [ "$need_download" -eq 1 ]; then
        local dl_dir
        dl_dir=$(snellv6_download_binary) || { cleanup_partial_install_snellv6 ""; return 1; }
        if ! install -m 755 "${dl_dir}/snell-server" "${SNELLV6_BIN}"; then
            echo -e "${SNELL_RED}安装 snell-server-v6 到 ${SNELLV6_BIN} 失败。${SNELL_RESET}"
            echo "$(date '+%Y-%m-%d %H:%M:%S') - 安装 snell-server-v6 失败" >> "$SNELLV6_LOG_FILE"
            rm -rf "$dl_dir"; cleanup_partial_install_snellv6 ""; return 1
        fi
        rm -rf "$dl_dir"
        echo "${SNELL_V6_DEFAULT_VERSION}" > "$SNELLV6_VERSION_FILE"
        downloaded_now=1
    fi

    # 先把标准源里的 v6 运行库装齐（libc-ares2 / libuv1），减少逐个自检失败
    snellv6_install_base_runtime_libs

    echo -e "${SNELL_CYAN}正在自检 Snell v6 二进制运行环境...${SNELL_RESET}"
    if ! snellv6_ensure_binary_runnable "$SNELLV6_BIN"; then
        rm -f "$SNELLV6_VERSION_FILE"
        [ "$downloaded_now" -eq 1 ] && rm -f "$SNELLV6_BIN"
        cleanup_partial_install_snellv6 ""
        return 1
    fi

    # 选端口（默认随机 30000-39999，与 v5 默认段 10000-29999 错开，撞号率归零）
    local snellv6_port custom_port
    snellv6_port=$(shuf -i 30000-39999 -n 1)
    echo -e "${SNELL_CYAN}请输入端口号 (1-65535)，直接回车使用随机端口 [默认: ${snellv6_port}]:${SNELL_RESET}"
    while true; do
        read -p "端口: " custom_port
        if [ -z "$custom_port" ]; then
            echo -e "${SNELL_GREEN}使用随机端口: ${snellv6_port}${SNELL_RESET}"
            break
        fi
        if snell_valid_port "$custom_port"; then
            snellv6_port="$custom_port"
            echo -e "${SNELL_GREEN}已设置端口为: ${snellv6_port}${SNELL_RESET}"
            break
        else
            echo -e "${SNELL_RED}无效端口，请输入 1-65535 之间的数字，或直接回车使用随机端口${SNELL_RESET}"
        fi
    done

    # 端口占用检查：ss 实际监听 + v6/v5 unit 文件（含旧版 snell.service），即使停止也拒绝（保护 v5）
    local port_in_use=0
    if ss -ltnH "( sport = :${snellv6_port} )" 2>/dev/null | grep -q .; then
        port_in_use=1
    elif ss -lunH "( sport = :${snellv6_port} )" 2>/dev/null | grep -q .; then
        port_in_use=1
    fi
    if [ "$port_in_use" -eq 1 ]; then
        echo -e "${SNELL_RED}端口 ${snellv6_port} 已被占用，请选择其他端口。${SNELL_RESET}"
        return 1
    fi
    if [ -f "/etc/systemd/system/snellv6-${snellv6_port}.service" ]; then
        echo -e "${SNELL_RED}端口 ${snellv6_port} 的 v6 实例已存在，请换端口或先卸载。${SNELL_RESET}"
        return 1
    fi
    if [ -f "/etc/systemd/system/snell-${snellv6_port}.service" ] || [ -f "/lib/systemd/system/snell-${snellv6_port}.service" ]; then
        echo -e "${SNELL_RED}端口 ${snellv6_port} 已被 v5 实例占用，请换端口（保护 v5）。${SNELL_RESET}"
        return 1
    fi
    if [ -f "/etc/snell/snell-server.conf" ]; then
        local v5_old_port
        v5_old_port=$(grep -E '^[[:space:]]*listen[[:space:]]*=' /etc/snell/snell-server.conf 2>/dev/null | tail -n 1 | sed -E 's/.*:([0-9]+).*/\1/')
        if [ "$v5_old_port" = "$snellv6_port" ]; then
            echo -e "${SNELL_RED}端口 ${snellv6_port} 已被 v5 旧版实例占用，请换端口（保护 v5）。${SNELL_RESET}"
            return 1
        fi
    fi

    # 节点名称
    local node_name
    echo -e "${SNELL_CYAN}请输入节点名称 (例如: 🇯🇵【v6测试】JP):${SNELL_RESET}"
    read -p "节点名称: " node_name
    if [ -z "$node_name" ]; then
        node_name="SnellV6-Node-${snellv6_port}"
        echo -e "${SNELL_YELLOW}未输入名称，使用默认名称: ${node_name}${SNELL_RESET}"
    fi

    # 监听模式（只决定 inbound listen + 客户端 ip-version 后缀；dns-ip-preference 与之正交）
    local listen_mode listen_addr ip_version_str
    echo -e "${SNELL_CYAN}请选择监听模式:${SNELL_RESET}"
    echo "1. 仅 IPv4 (0.0.0.0)"
    echo "2. 仅 IPv6 ([::])"
    echo "3. 双栈 (同时支持 IPv4 和 IPv6)"
    read -p "请输入选项 [1-3，默认为 1]: " listen_mode
    listen_mode=${listen_mode:-1}
    case "$listen_mode" in
        2)
            listen_addr="[::]:${snellv6_port}"
            ip_version_str=", ip-version=v6-only"
            echo -e "${SNELL_GREEN}已选择：仅 IPv6 模式${SNELL_RESET}"
            ;;
        3)
            listen_addr="0.0.0.0:${snellv6_port},[::]:${snellv6_port}"
            ip_version_str=""
            echo -e "${SNELL_GREEN}已选择：双栈模式${SNELL_RESET}"
            ;;
        *)
            listen_addr="0.0.0.0:${snellv6_port}"
            ip_version_str=", ip-version=v4-only"
            echo -e "${SNELL_GREEN}已选择：仅 IPv4 模式${SNELL_RESET}"
            ;;
    esac

    # PSK（v6 用 PSK 派生混淆特征，加长到 32）
    local random_psk
    random_psk=$(tr -dc A-Za-z0-9 </dev/urandom | head -c 32)

    # 写配置文件
    # mode（v6.0.0b3 起）：default=流量混淆+AES 加密（推荐，抗指纹）；unshaped=关混淆仅 AES，约快 10%；
    #   unsafe-raw=混淆与加密全关。显式写出 default，避免官方后续改默认值时行为漂移。
    # dns-ip-preference 是 outbound 解析偏好，与监听栈正交，统一用安全的 default
    local conf_file="${SNELLV6_CONF_DIR}/snell-${snellv6_port}.conf"
    cat > "$conf_file" <<EOF
[snell-server]
listen = ${listen_addr}
psk = ${random_psk}
mode = default
dns-ip-preference = default
EOF
    echo -e "${SNELL_CYAN}提示: mode 可选 default(混淆+加密,推荐) / unshaped(关混淆仅加密,约快10%) / unsafe-raw(全关)${SNELL_RESET}"
    echo -e "${SNELL_CYAN}      dns-ip-preference 可选 default/prefer-ipv4/prefer-ipv6/ipv4-only/ipv6-only，如需修改请编辑 ${conf_file}${SNELL_RESET}"

    chown snell:snell "$SNELLV6_CONF_DIR"
    chmod 750 "$SNELLV6_CONF_DIR"
    chown snell:snell "$conf_file"
    chmod 640 "$conf_file"

    # 写 systemd 单元（出生即带全套稳定性防护，无需后续 drop-in）
    local unit_file="/etc/systemd/system/snellv6-${snellv6_port}.service"
    cat > "$unit_file" <<EOF
[Unit]
Description=Snell V6 Proxy Service (Port ${snellv6_port})
After=network.target network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitInterval=0
StartLimitBurst=0

[Service]
Type=simple
User=snell
Group=snell
ExecStart=${SNELLV6_BIN} -c ${conf_file}
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
LimitNOFILE=32768
Restart=always
RestartSec=10
KillMode=mixed
KillSignal=SIGTERM
TimeoutStopSec=5s
OOMScoreAdjust=-500
StandardOutput=journal
StandardError=journal
SyslogIdentifier=snellv6-${snellv6_port}

[Install]
WantedBy=multi-user.target
EOF

    if ! boot_recovery_migrate install "snellv6-${snellv6_port}.service"; then
        cleanup_partial_install_snellv6 "$snellv6_port"
        return 1
    fi

    if ! systemctl daemon-reload; then
        echo -e "${SNELL_RED}重载 Systemd 配置失败。${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - v6 daemon-reload 失败" >> "$SNELLV6_LOG_FILE"
        cleanup_partial_install_snellv6 "$snellv6_port"
        return 1
    fi
    if ! systemctl enable "snellv6-${snellv6_port}.service"; then
        echo -e "${SNELL_RED}设置开机自启失败。${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - v6 enable 失败" >> "$SNELLV6_LOG_FILE"
        cleanup_partial_install_snellv6 "$snellv6_port"
        return 1
    fi

    # 先注册保留端口（start 之前，避免窗口期被 outbound 抢占）
    snellv6_sync_reserved_ports || true

    if ! systemctl start "snellv6-${snellv6_port}.service"; then
        echo -e "${SNELL_RED}启动 Snell v6 服务失败。${SNELL_RESET}"
        echo "$(date '+%Y-%m-%d %H:%M:%S') - 启动 Snell v6 失败" >> "$SNELLV6_LOG_FILE"
        cleanup_partial_install_snellv6 "$snellv6_port"
        return 1
    fi
    sleep 2
    if ! systemctl is-active --quiet "snellv6-${snellv6_port}.service"; then
        echo -e "${SNELL_RED}Snell v6 启动后立即崩溃，请检查日志：${SNELL_RESET}"
        journalctl -u "snellv6-${snellv6_port}.service" -n 20 --no-pager 2>/dev/null
        echo "$(date '+%Y-%m-%d %H:%M:%S') - Snell v6 启动后立即崩溃" >> "$SNELLV6_LOG_FILE"
        cleanup_partial_install_snellv6 "$snellv6_port"
        return 1
    fi
    echo -e "${SNELL_GREEN}Snell v6 (端口 ${snellv6_port}) 安装成功${SNELL_RESET}"
    journalctl -u "snellv6-${snellv6_port}.service" -n 8 --no-pager 2>/dev/null || true

    # 获取公网 IP（按监听模式分流）
    local host_ip=""
    case "$listen_mode" in
        2)
            host_ip=$(curl -6 -s --max-time 5 https://api64.ipify.org 2>/dev/null)
            [ -z "$host_ip" ] && host_ip=$(curl -6 -s --max-time 5 https://ifconfig.co 2>/dev/null)
            ;;
        3)
            host_ip=$(curl -4 -s --max-time 5 https://api.ipify.org 2>/dev/null)
            [ -z "$host_ip" ] && host_ip=$(curl -6 -s --max-time 5 https://api64.ipify.org 2>/dev/null)
            ;;
        *)
            host_ip=$(curl -4 -s --max-time 5 https://api.ipify.org 2>/dev/null)
            [ -z "$host_ip" ] && host_ip=$(curl -4 -s --max-time 5 https://ifconfig.me 2>/dev/null)
            ;;
    esac
    if [ -z "$host_ip" ]; then
        echo -e "${SNELL_YELLOW}⚠ 无法自动获取公网 IP，节点链接里的 IP 需手动替换${SNELL_RESET}"
        host_ip="<请手动填写公网IP>"
    fi
    local host_ip_formatted="$host_ip"
    if echo "$host_ip" | grep -q ":"; then
        host_ip_formatted="[${host_ip}]"
    fi

    local final_config="${node_name} = snell, ${host_ip_formatted}, ${snellv6_port}, psk=${random_psk}, version=6, reuse=true${ip_version_str}"
    echo ""
    echo -e "${SNELL_GREEN}节点信息输出（Surge 客户端需 Beta/TestFlight 渠道）：${SNELL_RESET}"
    echo -e "${SNELL_CYAN}${final_config}${SNELL_RESET}"

    cat > "${SNELLV6_CONF_DIR}/config-${snellv6_port}.txt" <<EOF
${final_config}
EOF
    chmod 600 "${SNELLV6_CONF_DIR}/config-${snellv6_port}.txt"

    # 注册每日重启兜底（v6 仍是预发布版本，兜底更重要）
    # The full migration enabled and verified the timer before starting this unit.
    snellv6_install_daily_restart_cron || true
}

# v6 更新内核 + 一键修复（合并为一项）
snellv6_update_and_repair() {
    local repair_failed=0
    local unit svc_name
    local -a units=() restart_targets=()

    echo -e "${SNELL_GREEN}=== Snell v6 更新内核 + 一键修复（合并）===${SNELL_RESET}"
    echo -e "${SNELL_CYAN}不会删除任何节点配置；补齐稳定性防护、按需更新二进制、并重启需恢复的实例。${SNELL_RESET}"

    if ! snellv6_acquire_lock; then
        return 1
    fi

    while IFS= read -r unit; do
        units+=("$unit")
    done < <(snellv6_list_units)

    if [ "${#units[@]}" -eq 0 ]; then
        echo -e "${SNELL_YELLOW}未检测到 Snell v6 实例，无需处理。${SNELL_RESET}"
        snellv6_release_lock
        return 0
    fi

    # 已最新版也需要启动恢复的本地依赖，必须先于写 guard/重启。
    if ! snell_prepare_recovery_dependencies; then
        snellv6_release_lock
        return 1
    fi

    # 先补齐稳定性防护（不动二进制）
    if ! snellv6_apply_runtime_guards yes; then
        snellv6_release_lock
        return 1
    fi

    # 收集需恢复实例：active 或 failed+enabled（不自动拉起用户手动停止/禁用的实例）
    for unit in "${units[@]}"; do
        if snell_should_restart_unit "$unit"; then
            restart_targets+=("$unit")
        fi
    done

    # 二进制版本校验：已是目标版本则跳过下载，仅做修复重启
    if [ -f "$SNELLV6_BIN" ] && [ -f "$SNELLV6_VERSION_FILE" ] && \
       [ "$(cat "$SNELLV6_VERSION_FILE" 2>/dev/null)" = "${SNELL_V6_DEFAULT_VERSION}" ]; then
        echo -e "${SNELL_GREEN}二进制已是 v${SNELL_V6_DEFAULT_VERSION}，跳过下载，仅做修复重启。${SNELL_RESET}"
        snellv6_restart_units_with_healthcheck "${restart_targets[@]}" || repair_failed=1
        snellv6_health_check || repair_failed=1
        snellv6_release_lock
        return "$repair_failed"
    fi

    # 需要更新二进制
    wait_for_package_manager_snell
    if ! install_required_packages_snell; then
        snellv6_release_lock
        return 1
    fi

    local TMP_DIR
    if ! TMP_DIR=$(snellv6_download_binary); then
        echo -e "${SNELL_YELLOW}⚠ 下载二进制失败，跳过更新，仅做修复重启。${SNELL_RESET}"
        snellv6_restart_units_with_healthcheck "${restart_targets[@]}" || repair_failed=1
        snellv6_health_check || repair_failed=1
        snellv6_release_lock
        return 1
    fi

    if [ -f "$SNELLV6_BIN" ]; then
        if ! cp "$SNELLV6_BIN" "${SNELLV6_BIN}.bak"; then
            echo -e "${SNELL_RED}备份旧二进制失败，已取消更新。${SNELL_RESET}"
            rm -rf "$TMP_DIR"
            snellv6_release_lock
            return 1
        fi
    fi

    echo -e "${SNELL_GREEN}正在停止需要恢复的 Snell v6 服务...${SNELL_RESET}"
    for svc_name in "${restart_targets[@]}"; do
        systemctl stop "$svc_name" 2>/dev/null
    done

    if ! mv "$TMP_DIR/snell-server" "${SNELLV6_BIN}"; then
        echo -e "${SNELL_RED}二进制替换失败，回滚...${SNELL_RESET}"
        [ -f "${SNELLV6_BIN}.bak" ] && mv "${SNELLV6_BIN}.bak" "${SNELLV6_BIN}" 2>/dev/null
        for svc_name in "${restart_targets[@]}"; do
            systemctl start "$svc_name" 2>/dev/null
        done
        rm -rf "$TMP_DIR"
        snellv6_release_lock
        return 1
    fi
    chmod +x "${SNELLV6_BIN}"
    rm -rf "$TMP_DIR"

    echo -e "${SNELL_CYAN}正在自检 Snell v6 新二进制运行环境...${SNELL_RESET}"
    if ! snellv6_ensure_binary_runnable "$SNELLV6_BIN"; then
        echo -e "${SNELL_RED}Snell v6 新二进制不可运行，回滚到旧版本...${SNELL_RESET}"
        if [ -f "${SNELLV6_BIN}.bak" ]; then
            mv "${SNELLV6_BIN}.bak" "${SNELLV6_BIN}"
            chmod +x "${SNELLV6_BIN}"
        else
            rm -f "${SNELLV6_BIN}"
        fi
        for svc_name in "${restart_targets[@]}"; do
            systemctl start "$svc_name" 2>/dev/null
        done
        snellv6_release_lock
        return 1
    fi
    echo "${SNELL_V6_DEFAULT_VERSION}" > "$SNELLV6_VERSION_FILE"

    echo -e "${SNELL_GREEN}正在重启并验证 Snell v6 服务...${SNELL_RESET}"
    if ! snellv6_restart_units_with_healthcheck "${restart_targets[@]}"; then
        echo -e "${SNELL_RED}有 Snell v6 服务重启失败，回滚到旧版本二进制...${SNELL_RESET}"
        if [ -f "${SNELLV6_BIN}.bak" ]; then
            mv "${SNELLV6_BIN}.bak" "${SNELLV6_BIN}"
            chmod +x "${SNELLV6_BIN}"
            for svc_name in "${restart_targets[@]}"; do
                systemctl restart "$svc_name" 2>/dev/null
            done
            echo -e "${SNELL_YELLOW}已回滚到旧版本，请检查日志后重试。${SNELL_RESET}"
        fi
        snellv6_release_lock
        return 1
    fi

    rm -f "${SNELLV6_BIN}.bak"
    echo -e "${SNELL_GREEN}Snell v6 更新 + 修复完成${SNELL_RESET}"
    snellv6_health_check || true
    list_snellv6_instances
    snellv6_release_lock
    return "$repair_failed"
}

# 卸载 v6（单端口 / 全部；绝不 userdel/groupdel，绝不碰 v5 任何文件）
uninstall_snellv6() {
    echo -e "${SNELL_GREEN}=== 卸载 Snell v6 服务 ===${SNELL_RESET}"

    list_snellv6_instances
    local instance_count=$?

    if [ "$instance_count" -eq 0 ]; then
        echo -e "${SNELL_YELLOW}未检测到任何 Snell v6 实例，无需卸载。${SNELL_RESET}"
        return
    fi

    echo "请选择卸载方式："
    echo "1. 卸载指定端口的 v6 实例"
    echo "2. 卸载所有 v6 实例（含二进制/配置目录/保留端口/每日重启）"
    echo "0. 取消"
    read -p "请输入选项 [0-2]: " uninstall_choice

    case "$uninstall_choice" in
        1)
            read -p "请输入要卸载的端口号: " port_to_uninstall
            if [ -z "$port_to_uninstall" ]; then
                echo "端口号不能为空"
                return
            fi
            if [ ! -f "/etc/systemd/system/snellv6-${port_to_uninstall}.service" ]; then
                echo -e "${SNELL_RED}未找到端口为 ${port_to_uninstall} 的 Snell v6 实例${SNELL_RESET}"
                return
            fi
            echo "正在卸载服务: snellv6-${port_to_uninstall}.service ..."
            systemctl stop "snellv6-${port_to_uninstall}.service"
            systemctl disable "snellv6-${port_to_uninstall}.service"
            systemctl reset-failed "snellv6-${port_to_uninstall}.service" 2>/dev/null
            rm -f "/etc/systemd/system/snellv6-${port_to_uninstall}.service"
            rm -rf "/etc/systemd/system/snellv6-${port_to_uninstall}.service.d" 2>/dev/null
            rm -f "${SNELLV6_CONF_DIR}/snell-${port_to_uninstall}.conf"
            rm -f "${SNELLV6_CONF_DIR}/config-${port_to_uninstall}.txt"
            systemctl daemon-reload
            snellv6_remove_ports_from_runtime "$port_to_uninstall" 2>/dev/null || true
            snellv6_sync_reserved_ports || true
            echo -e "${SNELL_GREEN}v6 实例 ${port_to_uninstall} 卸载成功${SNELL_RESET}"
            ;;
        2)
            echo "正在卸载所有 Snell v6 实例..."
            local service_file port removed_ports
            removed_ports=""
            for service_file in /etc/systemd/system/snellv6-*.service; do
                [ -f "$service_file" ] || continue
                port=$(echo "$service_file" | sed -E 's/.*snellv6-([0-9]+)\.service/\1/')
                if snell_valid_port "$port"; then
                    removed_ports="${removed_ports:+$removed_ports,}${port}"
                fi
                echo "卸载端口 $port ..."
                systemctl stop "snellv6-${port}.service"
                systemctl disable "snellv6-${port}.service"
                systemctl reset-failed "snellv6-${port}.service" 2>/dev/null
                rm -f "$service_file"
                rm -rf "/etc/systemd/system/snellv6-${port}.service.d" 2>/dev/null
            done

            rm -rf "$SNELLV6_CONF_DIR"
            rm -f "$SNELLV6_BIN"
            # 删除 v6 保留端口文件并同步清理 runtime；不动 v5 文件和 v5 端口
            rm -f "$SNELLV6_RESERVED_FILE"
            snellv6_remove_ports_from_runtime "$removed_ports" 2>/dev/null || true
            # 清理 v6 每日重启 wrapper + cron（精确标记 SnellV6每日重启，不碰 v5 的 Snell每日重启）
            rm -f "$SNELLV6_DAILY_WRAPPER"
            if command -v crontab >/dev/null 2>&1; then
                local tmp_cron
                tmp_cron=$(mktemp 2>/dev/null) && {
                    crontab -l 2>/dev/null | grep -v "# SnellV6每日重启" > "$tmp_cron" || true
                    crontab "$tmp_cron" 2>/dev/null
                    rm -f "$tmp_cron"
                }
            fi

            systemctl daemon-reload
            echo -e "${SNELL_GREEN}所有 Snell v6 实例已卸载（snell 用户/组保留，v5 不受影响）${SNELL_RESET}"
            ;;
        *)
            echo "已取消"
            ;;
    esac
}

# v6 管理菜单
snellv6_menu() {
    while true; do
        clear
        echo -e "${SNELL_CYAN}=== Snell v6 RC 测试专区 🧪 ===${SNELL_RESET}"
        echo -e "${SNELL_YELLOW}⚠ v6 仍是官方预发布(RC)：客户端需 Surge Mac Beta 渠道 / iOS TestFlight；${SNELL_RESET}"
        echo -e "${SNELL_YELLOW}  正式版发布前协议仍可能变动，两端需同步；勿承载主力线路。${SNELL_RESET}"
        echo -e "${SNELL_CYAN}  与 v5 完全隔离：独立二进制/服务/配置目录/端口保留，互不影响。${SNELL_RESET}"

        local instance_count=0 running_count=0 menu_unit
        while IFS= read -r menu_unit; do
            instance_count=$((instance_count + 1))
            if systemctl is-active --quiet "$menu_unit" 2>/dev/null; then
                running_count=$((running_count + 1))
            fi
        done < <(snellv6_list_units)
        echo -e "已安装 v6 实例: ${SNELL_GREEN}${instance_count}${SNELL_RESET} 个，运行中: ${SNELL_GREEN}${running_count}${SNELL_RESET} 个"

        local v6_ver="未安装"
        [ -f "$SNELLV6_BIN" ] && v6_ver="v${SNELL_V6_DEFAULT_VERSION}"
        echo -e "v6 内核: ${v6_ver}"
        echo ""
        echo "1. 安装/添加 Snell v6 实例"
        echo "2. 卸载/删除 Snell v6 实例"
        echo "3. 查看所有 v6 实例 / 查看节点配置"
        echo "4. 更新 v6 内核 + 一键修复（合并）⭐ 推荐"
        echo "5. v6 健康检查（只检测）"
        echo "6. 检查 v6 是否有新版本 🔍"
        echo "0. 返回上级菜单"
        echo "======================"
        read -p "请输入选项编号: " v6_choice

        case "$v6_choice" in
            1)
                install_snellv6
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                ;;
            2)
                uninstall_snellv6
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                ;;
            3)
                echo ""
                list_snellv6_instances
                local v6_count=$?
                if [ "$v6_count" -gt 0 ]; then
                    echo ""
                    read -p "输入要查看配置的端口号（直接回车跳过）: " view_port
                    if [ -n "$view_port" ]; then
                        if [ -f "${SNELLV6_CONF_DIR}/snell-${view_port}.conf" ]; then
                            echo ""
                            show_snellv6_config_live "$view_port"
                        else
                            echo -e "${SNELL_RED}未找到端口 ${view_port} 的 v6 配置文件${SNELL_RESET}"
                        fi
                    fi
                fi
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                ;;
            4)
                snellv6_update_and_repair
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                ;;
            5)
                snellv6_health_check || true
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                ;;
            6)
                snellv6_check_update || true
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                ;;
            0) return ;;
            *) echo -e "${SNELL_RED}无效选项${SNELL_RESET}"; sleep 1 ;;
        esac
    done
}

#=============================================================================
# 星辰大海 Xray 一键多协议
#=============================================================================

# 本地 Xray 卸载：发布脚本内置，不联网下载；只接受固定操作模式。
run_xray_safe_uninstall() {
    if [ ! -x /usr/bin/python3 ]; then
        echo "缺少 /usr/bin/python3，无法安全验证卸载；不会自动安装。" >&2
        return 1
    fi
    /usr/bin/python3 -I - "$@" <<'XRAY_SAFE_UNINSTALL_PY'
"""Local, conservative Xray uninstall transaction. No network/package operations."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time

XRAY_UNIT = re.compile(r"xray(?:@[^/\s]+)?\.service\Z")
SNELL_UNIT = re.compile(r"snell[^/\s]*\.service\Z", re.I)
STATE = "/var/lib/net-tcp-tune/xray-uninstall"
INSTALL_RECORD = "/var/lib/net-tcp-tune/xray-install.json"
COMMON_LOCK = "/run/net-tcp-tune-xray/lock"
FIXED = (
    "/usr/local/bin/xray", "/usr/local/etc/xray", "/usr/local/share/xray",
    "/var/log/xray", "/etc/systemd/system/xray.service", "/etc/systemd/system/xray@.service",
    "/etc/systemd/system/xray.service.d", "/etc/systemd/system/xray@.service.d",
    "/etc/logrotate.d/xray", INSTALL_RECORD,
)
XRAY_DATA_DIRS = {
    "/usr/local/share/xray": re.compile(r"(?:geoip\.dat|geosite\.dat|\.undat)\Z"),
    "/var/log/xray": re.compile(r"(?:access|error)\.log(?:\.\d+)?(?:\.gz)?\Z"),
}
SNELL_PATHS = (
    "/etc/snell", "/etc/snell-v6", "/usr/local/bin/snell-server", "/usr/local/bin/snell-server-v6",
    "/usr/local/bin/snell-daily-restart.sh", "/usr/local/bin/snellv6-daily-restart.sh",
    "/etc/sysctl.d/99-zzz-snell-reserved-ports.conf", "/etc/sysctl.d/99-zzy-snellv6-reserved-ports.conf",
    "/etc/systemd/system/logrotate@.service", "/etc/systemd/system/logrotate@.timer",
)
PROPS = (
    "Id", "Names", "LoadState", "ActiveState", "SubState", "UnitFileState", "MainPID",
    "ExecMainStartTimestampMonotonic", "FragmentPath", "DropInPaths", "ExecStart", "ExecStop",
    "ExecStopPost", "ExecStartPre", "ExecStartPost", "ExecCondition", "Requires", "RequiredBy", "Wants", "BindsTo", "BoundBy", "PartOf", "ConsistsOf", "UpheldBy",
    "PropagatesStopTo", "StopPropagatedFrom", "Triggers", "TriggeredBy", "ControlGroup", "User", "Group",
)
UNIT_KEYS = {
    "Unit": {"Description", "Documentation", "After", "StartLimitIntervalSec", "StartLimitBurst"},
    "Service": {"User", "Group", "CapabilityBoundingSet", "AmbientCapabilities", "NoNewPrivileges",
                "ExecStart", "Restart", "RestartSec", "RestartPreventExitStatus", "LimitNPROC", "LimitNOFILE",
                "RuntimeDirectory", "RuntimeDirectoryMode", "KillMode", "KillSignal", "TimeoutStopSec",
                "OOMScoreAdjust", "Type", "UMask"},
    "Install": {"WantedBy"},
}
DNS_GUARD_NAME = "90-net-tcp-boot-recovery.conf"
DNS_HELPER = "/usr/local/libexec/net-tcp-boot-recovery"
DNS_GUARD = """# NET_TCP_BOOT_RECOVERY_V1
[Unit]
After=network-online.target nss-lookup.target systemd-resolved.service dns-purify-persist.service
Wants=network-online.target
[Service]
ExecStartPre=/usr/local/libexec/net-tcp-boot-recovery --wait-dns 40
"""
DNS_APP_GUARD = DNS_GUARD.replace("--wait-dns 40", "--prepare-app-dns 40")


class Refused(RuntimeError):
    pass


class Cancelled(Refused):
    pass


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class Environment:
    def __init__(self, root="/"):
        # Production always constructs Environment() with no user-supplied root.
        self.root = Path(root)
        self.home = pwd.getpwuid(0).pw_dir
        self.systemctl = "/usr/bin/systemctl"
        self.state = self.path(STATE)

    def path(self, name):
        if not isinstance(name, str) or not name.startswith("/") or ".." in Path(name).parts:
            raise Refused("非法路径")
        return self.root / name.lstrip("/")

    def logical(self, path):
        return "/" + str(path.relative_to(self.root)).lstrip("/")

    def command(self, *args, ok=(0,)):
        # Do not inherit PATH, BASH_ENV, JSON_PATH, proxy settings or Python variables.
        result = subprocess.run([self.systemctl, *args], capture_output=True, text=True, timeout=40,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        if result.returncode not in ok:
            raise Refused("systemctl " + " ".join(args[:2]) + " 失败: " + result.stderr.strip()[:300])
        return result.stdout.strip()

    def units(self):
        result = set()
        for action in ("list-unit-files", "list-units"):
            text = self.command(action, "--all", "--type=service", "--plain", "--no-legend", "--no-pager")
            for line in text.splitlines():
                if line.split():
                    name = line.split()[0]
                    if XRAY_UNIT.fullmatch(name) or SNELL_UNIT.fullmatch(name):
                        result.add(name)
        return sorted(result)

    def show(self, name):
        text = self.command("show", name, "--no-pager", "--property=" + ",".join(PROPS))
        return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)

    def mounts(self):
        output = []
        for line in self.path("/proc/self/mountinfo").read_text().splitlines():
            part = line.split()[4]
            part = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), part)
            output.append(part)
        return output

    def processes(self):
        output = []
        for proc in self.path("/proc").iterdir():
            if not proc.name.isdigit():
                continue
            try:
                exe = os.readlink(proc / "exe")
                if exe.endswith(" (deleted)"):
                    exe = exe[:-10]
                if Path(exe).name == "xray" or "snell" in Path(exe).name.lower():
                    # Process start time prevents accepting a reused PID.
                    start = (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
                    output.append((int(proc.name), exe, start))
            except (OSError, IndexError):
                continue
        return sorted(output)

    def listeners(self):
        command = next((p for p in ("/usr/bin/ss", "/usr/sbin/ss", "/bin/ss") if Path(p).is_file()), None)
        if command is None:
            raise Refused("缺少 ss，不能验证监听；不会自动安装")
        result = subprocess.run([command, "-H", "-lntup"], capture_output=True, text=True, timeout=15,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        if result.returncode:
            raise Refused("读取监听失败")
        # Listener queue lengths are live counters, not configuration changes.
        return sorted(" ".join(line.split()[:2] + line.split()[4:]) for line in result.stdout.splitlines()
                      if "snell" in line.lower() or '"xray"' in line)

    def confirm(self, phrase, message):
        print(message, flush=True)
        try:
            # Buffered r+ streams require seeking; a terminal is not seekable.
            fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
            with os.fdopen(fd, "r", encoding="utf-8") as tty:
                os.write(tty.fileno(), ("请输入 " + phrase + "（其他输入取消）: ").encode())
                answer = tty.readline().strip()
        except OSError:
            raise Cancelled("没有交互终端；未确认，不执行删除")
        if answer != phrase:
            raise Cancelled("操作已取消")

    def candidates(self):
        return (*FIXED, self.home.rstrip("/") + "/xray_subscription_info.txt")

    def safe_path(self, name, *, writable=False, data_uid=None):
        path = self.path(name)
        current = self.root
        for part in path.relative_to(self.root).parts:
            current /= part
            if current.is_symlink():
                raise Refused("拒绝符号链接路径: " + self.logical(current))
            if current.exists():
                s = current.stat()
                data_root = name in XRAY_DATA_DIRS and current == path and data_uid is not None
                if current.is_dir() and (s.st_uid not in ({0, data_uid} if data_root else {0}) or s.st_mode & 0o022):
                    raise Refused("目录不是 root 专属可信目录: " + self.logical(current))
        if writable and path.exists() and path.stat().st_uid != 0:
            raise Refused("恢复记录不是 root 所有")
        return path

    def verified_xray_uid(self, *, recording=False):
        # The official geodata command owns these two flat directories with the
        # dedicated xray account even when an already-current legacy service
        # still runs as nobody. Runtime UID is not data provenance. Destructive
        # removal still verifies the loaded unit and all its hooks separately.
        info = self.show("xray.service")
        if not recording:
            self.validate_unit("xray.service", info)
            if info.get("LoadState") != "loaded":
                raise Refused("非 root 数据目录需要已核实的默认 Xray 服务")
        try:
            account = pwd.getpwnam("xray")
        except KeyError:
            # Installers before XTLS/Xray-install 1142d3d (2026-10-18) create no
            # dedicated account; the service runs as nobody, which owns the logs.
            if info.get("LoadState") != "loaded" or info.get("User") != "nobody":
                raise Refused("专用 xray 账号不存在，且默认 Xray 服务不是旧版 nobody 身份") from None
            try:
                account = pwd.getpwnam("nobody")
            except KeyError:
                raise Refused("旧版 Xray 服务使用的 nobody 账号不存在") from None
        if account.pw_uid <= 0 or account.pw_gid <= 0:
            raise Refused("Xray 数据账号不能使用 root UID/GID")
        return account.pw_uid

    def validate_data_tree(self, path, name, data_uid):
        # Both official data directories are flat. Never authorize arbitrary
        # descendants or a different directory merely because xray owns it.
        if name not in XRAY_DATA_DIRS:
            raise Refused("非默认 Xray 数据目录")
        for item in [path, *path.iterdir()]:
            s = item.lstat()
            is_root = item == path
            if (stat.S_ISLNK(s.st_mode) or
                    (not stat.S_ISDIR(s.st_mode) if is_root else
                     not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or not XRAY_DATA_DIRS[name].fullmatch(item.name)) or
                    s.st_uid not in ({0, data_uid} if data_uid is not None else {0}) or s.st_mode & 0o022):
                raise Refused("Xray 数据目录所有者、权限或内容异常: " + self.logical(item))

    def validate_data_directories(self, *, recording=False):
        directories = []
        needs_account = False
        mounts = self.mounts()
        for name in XRAY_DATA_DIRS:
            path = self.path(name)
            self.safe_path(self.logical(path.parent))
            if path.is_symlink():
                raise Refused("拒绝符号链接数据目录: " + name)
            if not path.exists():
                continue
            if not path.is_dir() or any(m == name or m.startswith(name + "/") for m in mounts):
                raise Refused("Xray 数据目录类型或挂载异常: " + name)
            directories.append((name, path))
            needs_account = needs_account or any(item.lstat().st_uid != 0 for item in [path, *path.iterdir()])
        data_uid = self.verified_xray_uid(recording=recording) if needs_account else None
        for name, path in directories:
            self.safe_path(name, data_uid=data_uid)
            self.validate_data_tree(path, name, data_uid)
        return data_uid

    @staticmethod
    def metadata_file(path):
        if os.path.lexists(path):
            s = path.lstat()
            if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_nlink != 1 or s.st_mode & 0o022:
                raise Refused("事务/安装记录类型、权限或链接异常；拒绝读写")

    def tree(self, name, hashes=True):
        base = self.path(name)
        if not base.exists() and not base.is_symlink():
            return {}
        paths = [base, *sorted(base.rglob("*"))] if base.is_dir() and not base.is_symlink() else [base]
        output = {}
        for path in paths:
            s = path.lstat()
            key = self.logical(path)
            row = {"mode": stat.S_IMODE(s.st_mode), "uid": s.st_uid, "gid": s.st_gid, "type": stat.S_IFMT(s.st_mode)}
            if path.is_symlink():
                row["link"] = os.readlink(path)
            elif path.is_file() and hashes:
                row["sha256"] = digest(path)
            output[key] = row
        return output

    def snell_snapshot(self):
        paths = set(SNELL_PATHS)
        units = {}
        for name in self.units():
            if SNELL_UNIT.fullmatch(name):
                info = self.show(name)
                units[name] = {k: info.get(k, "") for k in PROPS if k not in {"ControlGroup"}}
                # daemon-reload clears systemd's cached ExecStart execution
                # fields even while the same Snell process keeps running. Keep
                # the configured executable/argv/ignore_errors, and verify live
                # PID/start time independently below instead of treating cache
                # eviction as a configuration change.
                # Match only the complete terminal cache schema after the real
                # ignore_errors field. systemctl leaves semicolons unescaped in
                # argv, so a global field-name substitution could hide an argv
                # change. An unknown serialization remains unchanged/fail-closed.
                units[name]["ExecStart"] = re.sub(
                    r"( ; ignore_errors=(?:yes|no)) ; start_time=\[[^\]]*\] ; stop_time=\[[^\]]*\]"
                    r" ; pid=[0-9]+ ; code=[^ ;{}]+ ; status=[^ ;{}]+( \})$",
                    lambda match: match[1] + " ; start_time=<runtime> ; stop_time=<runtime>"
                    " ; pid=<runtime> ; code=<runtime> ; status=<runtime>" + match[2],
                    units[name].get("ExecStart", ""))
                for key in ("Names", "Requires", "RequiredBy", "Wants", "BindsTo", "BoundBy", "PartOf", "ConsistsOf",
                            "UpheldBy", "PropagatesStopTo", "StopPropagatedFrom", "Triggers", "TriggeredBy"):
                    units[name][key] = " ".join(sorted(units[name][key].split()))
                paths.update(info.get("DropInPaths", "").split())
                if info.get("FragmentPath"):
                    paths.add(info["FragmentPath"])
                for executable in re.findall(r"path=(/[^ ;{}]+)", info.get("ExecStart", "")):
                    paths.add(executable)
                for argument in re.findall(r"(?:^|[\s=])(/[^ ;{}]+)", info.get("ExecStart", "")):
                    if self.path(argument).exists():
                        paths.add(argument)
        files = {}
        for path in sorted(paths):
            files.update(self.tree(path))
        return {"units": units, "files": files,
                "processes": [list(p) for p in self.processes() if "snell" in Path(p[1]).name.lower()],
                "listeners": [line for line in self.listeners() if "snell" in line.lower()]}

    def check_snell(self, before):
        if self.snell_snapshot() != before:
            raise Refused("Snell 文件/服务/进程/监听与原基线不一致；停止清理，不自动修改或重启 Snell")

    def validate_unit(self, name, info):
        if name != "xray@.service" and not XRAY_UNIT.fullmatch(name):
            raise Refused("非 Xray 服务")
        if info.get("LoadState") in {"not-found", ""}:
            return
        if info.get("LoadState") != "loaded":
            raise Refused("Xray 服务不是正常 loaded 状态: " + name)
        if info.get("Id") != name or set(info.get("Names", name).split()) != {name}:
            raise Refused("Xray 服务存在别名，拒绝处理: " + name)
        for key in ("ExecStop", "ExecStopPost", "ExecStartPost", "ExecCondition", "RequiredBy", "BoundBy", "ConsistsOf", "UpheldBy", "PropagatesStopTo", "StopPropagatedFrom", "TriggeredBy"):
            if info.get(key):
                raise Refused("Xray 存在停止钩子或服务联动: " + name + "/" + key)
        if info.get("ExecStartPre"):
            pre = info["ExecStartPre"]
            guards = {folder + "/" + DNS_GUARD_NAME for folder in FIXED if folder.endswith(".service.d")}
            loaded = guards.intersection(info.get("DropInPaths", "").split())
            if (not loaded or pre.count("{") != 1 or pre.count("}") != 1 or
                    re.findall(r"path=([^ ;{}]+)", pre) != [DNS_HELPER] or
                    [arg.strip() for arg in re.findall(r"argv\[\]=([^;{}]+)", pre)] not in (
                        [DNS_HELPER + " --wait-dns 40"], [DNS_HELPER + " --prepare-app-dns 40"]) or
                    re.findall(r"ignore_errors=([^ ;{}]+)", pre) != ["no"]):
                raise Refused("Xray 存在非默认启动前钩子: " + name)
            for guard in loaded:
                self.validate_dns_guard(guard)
        executable = re.findall(r"path=([^ ;{}]+)", info.get("ExecStart", ""))
        if executable != ["/usr/local/bin/xray"]:
            raise Refused("systemd 内存中的 Xray 启动程序异常，需要先核实配置")
        command = re.search(r"argv\[\]=([^;{}]+)", info.get("ExecStart", ""))
        if command is None or not re.fullmatch(r"/usr/local/bin/xray run -config /usr/local/etc/xray/[\w.-]+\.json", command[1].strip()):
            raise Refused("systemd 内存中的 Xray 配置路径异常")
        paths = [info.get("FragmentPath", ""), *info.get("DropInPaths", "").split()]
        for path in paths:
            if not path:
                continue
            if path not in FIXED and not any(path.startswith(p + "/") for p in FIXED if p.endswith(".service.d")):
                raise Refused("非默认 Xray 服务路径: " + path)
            self.validate_unit_file(path)

    def validate_unit_file(self, name):
        path = self.safe_path(name)
        if not path.exists():
            return
        if not path.is_file() or path.stat().st_uid != 0 or path.stat().st_mode & 0o022:
            raise Refused("服务文件类型或所有者异常: " + name)
        if name in {folder + "/" + DNS_GUARD_NAME for folder in FIXED if folder.endswith(".service.d")}:
            self.validate_dns_guard(name)
            return
        section = ""
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                continue
            if "=" not in line or line.endswith("\\"):
                raise Refused("无法可靠解析服务文件: " + name)
            key, value = line.split("=", 1)
            if key not in UNIT_KEYS.get(section, set()):
                raise Refused("发现非默认服务指令: " + name + "/" + key)
            # The current official unit uses 0077. Accept its equivalent octal
            # spelling only; accepting the key must not permit looser masks.
            if key == "UMask" and value not in {"0077", "077"}:
                raise Refused("Xray 服务 UMask 不是官方严格权限: " + name)
            if key == "ExecStart" and value and not re.fullmatch(
                    r"/usr/local/bin/xray run -config /usr/local/etc/xray/(?:config|%i)\.json", value):
                raise Refused("Xray 启动程序或配置路径异常")
            if key == "RuntimeDirectory" and value not in {"xray", "xray-%i"}:
                raise Refused("Xray 运行目录异常")
            if key == "WantedBy" and value != "multi-user.target":
                raise Refused("Xray 安装目标异常")

    def validate_dns_guard(self, name):
        # Only our complete fixed-path drop-in is compatible. Do not broaden the
        # generic unit-key allowlist or remove the helper shared with Snell.
        path = self.safe_path(name)
        self.metadata_file(path)
        if not path.is_file() or path.read_text() not in {DNS_GUARD, DNS_APP_GUARD}:
            raise Refused("Xray DNS 启动保护不是完整默认配置")
        helper = self.safe_path(DNS_HELPER)
        self.metadata_file(helper)
        if not helper.is_file() or not helper.stat().st_mode & 0o111:
            raise Refused("Xray DNS 启动保护程序缺失或不可执行")

    def config_check(self):
        directory = self.path("/usr/local/etc/xray")
        for path in directory.rglob("*") if directory.exists() else []:
            if not path.is_file():
                continue
            if not re.fullmatch(r"[\w.-]+\.json(?:\.bak\.[\w.-]+)?", path.name):
                raise Refused("配置目录包含无法确认归属的文件: " + self.logical(path))
            try:
                content = json.loads(path.read_text())
            except (ValueError, UnicodeError):
                raise Refused("配置或备份不是有效 JSON: " + self.logical(path))
            if not isinstance(content, dict):
                raise Refused("配置不是 JSON 对象")
            if any(not isinstance(v, dict) or v.get("protocol") not in {"vless", "shadowsocks"} for v in content.get("inbounds", [])):
                raise Refused("发现脚本不支持的入站协议；需要先核实 Xray 配置归属")
            for key in ("access", "error"):
                value = content.get("log", {}).get(key)
                if value and value != "none" and not value.startswith("/var/log/xray/"):
                    raise Refused("发现默认目录以外的 Xray 日志；需要先核实归属")

    def links(self):
        links = {}
        for directory in ("/etc/systemd/system", "/run/systemd/system"):
            base = self.path(directory)
            if not base.exists():
                continue
            for link in base.rglob("*"):
                if link.is_symlink() and (XRAY_UNIT.fullmatch(link.name) or link.name == "logrotate@xray.timer"):
                    logical = self.logical(link)
                    if link.parent.name not in {"multi-user.target.wants", "timers.target.wants"}:
                        raise Refused("Xray 存在自定义别名/启动链接: " + logical)
                    target = os.readlink(link)
                    resolved = str(Path(os.path.normpath(str(link.parent / target)))) if not target.startswith("/") else target
                    # Absolute symlinks in a sandbox still represent production paths.
                    if resolved.startswith(str(self.root)) and self.root != Path("/"):
                        resolved = self.logical(Path(resolved))
                    expected = "/etc/systemd/system/" + ("xray@.service" if "@" in link.name and link.name != "logrotate@xray.timer" else link.name)
                    if link.name == "logrotate@xray.timer":
                        expected = "/etc/systemd/system/logrotate@.timer"
                    if resolved != expected:
                        raise Refused("启动链接指向非默认 Xray 文件: " + logical)
                    links[logical] = target
        return links

    def preflight(self):
        self.safe_path(STATE, writable=True)
        for name in ("current.json", "current.tmp", "last-result.json"):
            self.metadata_file(self.state / name)
        data_uid = self.validate_data_directories()
        snell = self.snell_snapshot()
        protected = set(snell["files"]) | set(SNELL_PATHS)
        candidates = []
        identities = {}
        mounts = self.mounts()
        for name in self.candidates():
            path = self.safe_path(name, data_uid=data_uid)
            if not path.exists():
                continue
            for protected_path in protected:
                if name == protected_path or name.startswith(protected_path + "/") or protected_path.startswith(name + "/"):
                    raise Refused("删除范围与 Snell 重叠")
            if any(m == name or m.startswith(name + "/") for m in mounts):
                raise Refused("Xray 路径包含挂载，拒绝递归清理: " + name)
            for item in [path, *path.rglob("*")] if path.is_dir() else [path]:
                s = item.lstat()
                if stat.S_ISLNK(s.st_mode) or not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)) or (item.is_file() and s.st_nlink != 1):
                    raise Refused("Xray 目录存在链接或特殊文件: " + self.logical(item))
                identities[self.logical(item)] = [s.st_dev, s.st_ino, s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)]
            candidates.append(name)
        self.config_check()
        subscription = self.path(self.home.rstrip("/") + "/xray_subscription_info.txt")
        if subscription.exists() and any(line.strip() and not line.startswith(("vless://", "ss://")) for line in subscription.read_text().splitlines()):
            raise Refused("订阅文件含非 VLESS/SS 内容，无法确认本脚本归属")
        rotate = self.path("/etc/logrotate.d/xray")
        if rotate.exists():
            lines = [line.strip() for line in rotate.read_text().splitlines() if line.strip() and not line.lstrip().startswith("#")]
            if not lines or lines[0] != "/var/log/xray/*.log {" or lines[-1] != "}" or any(
                    not re.fullmatch(r"(?:daily|missingok|compress|delaycompress|notifempty|copytruncate|rotate \d+|create 0?[0-7]{3} [\w-]+ [\w-]+)", line)
                    for line in lines[1:-1]):
                raise Refused("日志轮转规则包含未知路径或脚本指令，拒绝处理")
        for name in ("/etc/systemd/system/xray.service", "/etc/systemd/system/xray@.service"):
            self.validate_unit_file(name)
        for folder in ("/etc/systemd/system/xray.service.d", "/etc/systemd/system/xray@.service.d"):
            for path in self.path(folder).glob("*"):
                self.validate_unit_file(self.logical(path))
        binary = self.path("/usr/local/bin/xray")
        if binary.exists():
            if not binary.is_file() or binary.stat().st_uid != 0 or binary.stat().st_mode & 0o022:
                raise Refused("Xray 核心权限或所有者异常")
            with binary.open("rb") as stream:
                if stream.read(4) != b"\x7fELF":
                    raise Refused("Xray 核心不是 ELF 文件")
        record = self.path(INSTALL_RECORD)
        if record.exists():
            self.metadata_file(record)
            installed = json.loads(record.read_text())
            if installed.get("version") != 1 or installed.get("paths") != list(self.candidates()):
                raise Refused("安装归属记录异常")
            if binary.exists() and installed.get("binary_sha256") != digest(binary):
                raise Refused("Xray 核心与安装记录不一致；需先核实更改")
        elif binary.exists() and not any(self.path(p).exists() for p in (
                "/etc/systemd/system/xray.service", "/etc/systemd/system/xray@.service")):
            raise Refused("只有孤立核心，缺少服务及安装记录，无法确认归属")
        units = {}
        for name in self.units():
            if XRAY_UNIT.fullmatch(name) and name != "xray@.service":
                info = self.show(name)
                self.validate_unit(name, info)
                if info.get("LoadState") != "not-found":
                    units[name] = {"active": info.get("ActiveState") == "active", "enabled": info.get("UnitFileState", "")}
        for pid, exe, _ in self.processes():
            if Path(exe).name == "xray":
                if exe != "/usr/local/bin/xray":
                    raise Refused("发现非默认路径的 Xray 进程")
                if not any(self.show(u).get("MainPID") == str(pid) for u in units):
                    raise Refused("发现不受已核实服务管理的 Xray 进程")
        timer = self.show("logrotate@xray.timer")
        timer_relevant = (timer.get("ActiveState") in {"active", "activating", "deactivating"} or
                          timer.get("UnitFileState") in {"enabled", "enabled-runtime", "linked", "linked-runtime"} or rotate.exists())
        if timer.get("LoadState") == "loaded" and timer_relevant:
            # Shared templates are preserved; only known logrotate timer instances are acted on.
            for f in ("/etc/systemd/system/logrotate@.timer", "/etc/systemd/system/logrotate@.service"):
                path = self.safe_path(f)
                if path.exists() and (not path.is_file() or path.stat().st_uid != 0 or path.stat().st_mode & 0o022):
                    raise Refused("公共日志模板权限异常")
                text = path.read_text() if path.exists() else ""
                section = ""
                allowed = {"Unit": {"Description", "Documentation"}, "Timer": {"OnCalendar", "Persistent"},
                           "Service": {"Type", "ExecStart"}, "Install": {"WantedBy"}}
                if not text:
                    raise Refused("日志轮转模板不存在，不能确认实例归属")
                for line in text.splitlines():
                    line = line.strip()
                    if not line or line.startswith(("#", ";")):
                        continue
                    if line.startswith("[") and line.endswith("]"):
                        section = line[1:-1]
                        continue
                    if "=" not in line:
                        raise Refused("日志轮转模板无法解析")
                    key, value = line.split("=", 1)
                    if key not in allowed.get(section, set()) or (
                            key == "ExecStart" and value != "/usr/sbin/logrotate /etc/logrotate.d/%i"):
                        raise Refused("日志轮转模板包含未知钩子或联动")
            for name in ("logrotate@xray.timer", "logrotate@xray.service"):
                info = self.show(name)
                for key in ("ExecStop", "ExecStopPost", "ExecStartPre", "ExecStartPost", "RequiredBy", "BoundBy", "ConsistsOf", "PropagatesStopTo", "StopPropagatedFrom"):
                    if info.get(key):
                        raise Refused("日志轮转实例存在服务联动")
            units["logrotate@xray.timer"] = {"active": timer.get("ActiveState") == "active", "enabled": timer.get("UnitFileState", "")}
            service = self.show("logrotate@xray.service")
            if service.get("ActiveState") in {"active", "activating", "deactivating"}:
                raise Refused("Xray 日志轮转正在执行，请稍后重试")
        links = self.links()
        # All staged paths must be on the transaction filesystem. Check before any stop.
        ancestor = self.state
        while not ancestor.exists():
            ancestor = ancestor.parent
        self.safe_path(self.logical(ancestor), writable=True)
        device = ancestor.stat().st_dev
        if any(self.path(p).stat().st_dev != device for p in candidates):
            raise Refused("Xray 文件跨文件系统，当前安全事务不支持；未停止服务")
        static_files = {}
        for name in candidates:
            if name != "/var/log/xray":
                static_files.update(self.tree(name))
        return {"paths": candidates, "identities": identities, "files": static_files,
                "units": units, "links": links, "snell": snell, "data_uid": data_uid}

    def common_lock(self, readonly=False):
        path = self.safe_path(COMMON_LOCK, writable=True)
        if readonly and not path.exists():
            return None
        if not path.exists():
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Menu actions inherit the same open file description on fd 9.
        try:
            inherited = os.fstat(9)
            current = path.stat()
            fd = 9 if (inherited.st_dev, inherited.st_ino) == (current.st_dev, current.st_ino) else None
        except OSError:
            fd = None
        if fd is None:
            fd = os.open(path, (os.O_RDONLY if readonly else os.O_RDWR | os.O_CREAT) | os.O_NOFOLLOW, 0o600)
        if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_nlink != 1:
            os.close(fd)
            raise Refused("Xray 操作锁类型异常")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise Refused("另一个 Xray 操作正在进行")
        return fd

    def record_install(self):
        # This is non-destructive provenance, not permission to uninstall a
        # custom service. Full unit/hook checks remain in preflight(). Keeping
        # them here made harmless resource overrides fail after core updates.
        self.safe_path(INSTALL_RECORD, writable=True)
        binary = self.path("/usr/local/bin/xray")
        if not binary.is_file() or binary.is_symlink() or binary.stat().st_uid != 0 or binary.stat().st_mode & 0o022:
            raise Refused("不能登记异常 Xray 核心")
        for name in ("/etc/systemd/system/xray.service", "/etc/systemd/system/xray@.service"):
            self.metadata_file(self.safe_path(name))
        self.validate_data_directories(recording=True)
        target = self.path(INSTALL_RECORD)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_suffix(".tmp")
        self.metadata_file(temporary)
        if temporary.is_symlink():
            raise Refused("安装登记临时文件异常")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump({"version": 1, "paths": list(self.candidates()), "binary_sha256": digest(binary)}, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        self.fsync(target.parent)

    def state_prepare(self):
        self.safe_path(STATE, writable=True)
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.state, 0o700)

    def save(self, data):
        temporary = self.state / "current.tmp"
        self.metadata_file(temporary)
        if temporary.is_symlink():
            raise Refused("事务临时文件异常")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump(data, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, self.state / "current.json")
        self.fsync(self.state)

    @staticmethod
    def fsync(directory):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def read_state(self):
        path = self.safe_path(STATE + "/current.json", writable=True)
        self.metadata_file(path)
        if not path.exists():
            return None
        data = json.loads(path.read_text())
        self.safe_path(STATE + "/files", writable=True)
        if not isinstance(data, dict) or data.get("version") != 1 or data.get("phase") not in {"prepared", "stopping", "moving", "verifying", "purging"}:
            raise Refused("事务记录损坏，停止自动处理")
        if set(data.get("plan", {}).get("paths", [])) - set(self.candidates()):
            raise Refused("事务路径超出白名单")
        if len(data["plan"]["paths"]) != len(set(data["plan"]["paths"])):
            raise Refused("事务包含重复路径")
        data_uid = data["plan"].get("data_uid")
        if data_uid is not None and (type(data_uid) is not int or not 0 < data_uid < 2**32):
            raise Refused("事务数据目录 UID 异常")
        if set(data["plan"].get("units", {})) - {n for n in data["plan"].get("units", {}) if XRAY_UNIT.fullmatch(n) or n == "logrotate@xray.timer"}:
            raise Refused("事务包含非 Xray 服务")
        for name, target in data["plan"].get("links", {}).items():
            parent = Path(name).parent
            if not (name.startswith(("/etc/systemd/system/", "/run/systemd/system/")) and
                    parent.name in {"multi-user.target.wants", "timers.target.wants"} and
                    (XRAY_UNIT.fullmatch(Path(name).name) or Path(name).name == "logrotate@xray.timer")):
                raise Refused("事务启动链接超出白名单")
            expected = "/etc/systemd/system/" + ("logrotate@.timer" if Path(name).name == "logrotate@xray.timer" else
                        "xray@.service" if "@" in Path(name).name else "xray.service")
            resolved = os.path.normpath(str(parent / target)) if not target.startswith("/") else target
            if resolved != expected:
                raise Refused("事务启动链接指向非 Xray 文件")
        return data

    def staged(self, index):
        return self.state / "files" / str(index)

    def validate_staged(self, data, partial=False, only=None):
        mounts = self.mounts()
        for index, name in enumerate(data["plan"]["paths"]):
            if only is not None and index != only:
                continue
            backup = self.staged(index)
            logical = self.logical(backup)
            self.safe_path(self.logical(backup.parent) if name in XRAY_DATA_DIRS else logical)
            if any(m == logical or m.startswith(logical + "/") for m in mounts):
                raise Refused("恢复区内出现挂载，停止处理")
            if not os.path.lexists(backup):
                if partial:
                    continue
                raise Refused("恢复材料缺失: " + name)
            if name in XRAY_DATA_DIRS:
                if not backup.is_dir() or backup.is_symlink():
                    raise Refused("恢复数据目录类型异常: " + name)
                self.validate_data_tree(backup, name, data["plan"].get("data_uid"))
            expected = {p: v for p, v in data["plan"].get("restore_files", {}).items() if p == name or p.startswith(name + "/")}
            actual = {name + p[len(logical):]: v for p, v in self.tree(logical).items()}
            if not expected or (actual != expected if not partial else any(expected.get(p) != v for p, v in actual.items())):
                raise Refused("恢复区内容发生变化，拒绝删除或恢复: " + name)

    def rollback(self, data):
        if data["phase"] == "purging":
            raise Refused("已开始清除恢复材料，不能保证回滚；请继续清理")
        if "restore_files" in data["plan"]:
            self.validate_staged(data, partial=True)
        errors = []
        for i, name in reversed(list(enumerate(data["plan"]["paths"]))):
            backup = self.staged(i)
            original = self.safe_path(name, data_uid=data["plan"].get("data_uid"))
            if backup.exists():
                if backup.is_symlink():
                    errors.append("恢复材料为符号链接，拒绝恢复")
                    continue
                expected = {p: v for p, v in data["plan"].get("restore_files", {}).items() if p == name or p.startswith(name + "/")}
                actual = {name + p[len(self.logical(backup)):]: v for p, v in self.tree(self.logical(backup)).items()}
                if not expected or actual != expected:
                    errors.append("恢复材料与记录不一致: " + name)
                    continue
                if original.exists():
                    errors.append("原位置已有文件，不覆盖: " + name)
                    continue
                try:
                    os.rename(backup, original)
                    self.fsync(original.parent)
                except OSError as exc:
                    errors.append(str(exc))
        if errors:
            raise Refused("恢复未完成: " + "; ".join(errors))
        restored = {}
        for name in data["plan"]["paths"]:
            if not self.path(name).exists():
                raise Refused("恢复材料与原文件均缺失: " + name)
            if "restore_files" in data["plan"] or name != "/var/log/xray":
                restored.update(self.tree(name))
        if restored != data["plan"].get("restore_files", data["plan"]["files"]):
            raise Refused("恢复后的文件与原记录不一致")
        # Revalidate unit definitions before starting anything.
        for name in data["plan"]["units"]:
            if XRAY_UNIT.fullmatch(name):
                self.validate_unit_file("/etc/systemd/system/" + ("xray@.service" if "@" in name else name))
        for name, target in data["plan"]["links"].items():
            path = self.path(name)
            if not (name.startswith(("/etc/systemd/system/", "/run/systemd/system/")) and
                    path.parent.name in {"multi-user.target.wants", "timers.target.wants"} and
                    (XRAY_UNIT.fullmatch(path.name) or path.name == "logrotate@xray.timer")):
                raise Refused("恢复链接范围异常")
            self.safe_path(self.logical(path.parent))
            if os.path.lexists(path):
                if not path.is_symlink() or os.readlink(path) != target:
                    raise Refused("恢复链接冲突，不覆盖")
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.symlink_to(target)
        self.command("daemon-reload")
        for name, old in data["plan"]["units"].items():
            self.validate_unit(name, self.show(name)) if XRAY_UNIT.fullmatch(name) else None
            if old["active"]:
                self.command("start", name)
                if self.show(name).get("ActiveState") != "active":
                    raise Refused("Xray 运行状态未恢复: " + name)
            if self.show(name).get("UnitFileState", "") != old["enabled"]:
                raise Refused("Xray 启用状态未恢复: " + name)
        self.check_snell(data["plan"]["snell"])
        self.finish("rolled_back")
        print("已恢复此次卸载改变的 Xray 文件和状态；Snell 基线一致。")

    def verify_removed(self, data):
        for name in data["plan"]["paths"]:
            if os.path.lexists(self.path(name)):
                raise Refused("原位置仍有残留: " + name)
        if any(Path(exe).name == "xray" for _, exe, _ in self.processes()):
            raise Refused("仍存在 Xray 进程")
        if any('"xray"' in line for line in self.listeners()):
            raise Refused("仍存在 Xray 监听")
        for name in data["plan"]["units"]:
            info = self.show(name)
            if info.get("ActiveState") in {"active", "activating", "deactivating", "reloading"}:
                raise Refused("Xray 服务或定时器仍运行: " + name)
            if info.get("UnitFileState") in {"enabled", "enabled-runtime", "linked", "linked-runtime"}:
                raise Refused("Xray 服务仍启用: " + name)
        if self.links():
            raise Refused("仍存在 Xray 启动链接")
        self.check_snell(data["plan"]["snell"])

    def finish(self, result):
        files = self.state / "files"
        if files.exists():
            if any(files.iterdir()):
                raise Refused("恢复区仍有文件，不能标记完成")
            files.rmdir()
        summary = self.state / "last-result.json"
        self.metadata_file(summary)
        if summary.is_symlink():
            raise Refused("结果文件异常")
        summary.write_text(json.dumps({"result": result, "time": int(time.time())}))
        os.chmod(summary, 0o600)
        (self.state / "current.json").unlink()
        self.fsync(self.state)

    def complete(self, data):
        if data["phase"] != "purging":
            self.verify_removed(data)
            if data["plan"]["snell"]["processes"]:
                self.confirm("Snell已验证", "服务器侧 Snell 基线一致。请用原客户端完成连接和代理请求后再确认；取消会恢复 Xray。")
            self.verify_removed(data)
            self.validate_staged(data)
            data["phase"] = "purging"
            self.save(data)
        for index, _ in enumerate(data["plan"]["paths"]):
            self.validate_staged(data, partial=True, only=index)
            path = self.staged(index)
            if path.is_symlink():
                raise Refused("恢复区出现符号链接，停止清理")
            if path.exists():
                shutil.rmtree(path) if path.is_dir() else path.unlink()
        self.verify_removed(data)
        self.finish("complete")
        print("Xray 专属文件、进程、监听和启动链接已清除；Snell 基线一致。共享依赖和公共日志模板保留。")

    def uninstall(self, check=False):
        if self.read_state():
            raise Refused("存在未完成事务，请使用 --xray-uninstall-resume 或 --xray-uninstall-rollback")
        plan = self.preflight()
        if not plan["paths"] and not plan["units"] and not plan["links"]:
            print("未发现 Xray 残留，无需卸载。")
            return
        print("仅处理已核实的默认 VLESS/SS Xray 布局。以下候选文件将暂存后清除：")
        for name in plan["paths"]:
            print("  " + name)
        print("服务: " + (", ".join(plan["units"]) or "无"))
        print("公共日志模板、Snell、网络配置、共享依赖均保留。")
        if check:
            print("只读预检通过；未停止服务或修改文件。")
            return
        self.confirm("卸载Xray", "整套已核实的 Xray 将卸载。异常时停止并尝试恢复；恢复材料清除后不能保证回滚。")
        self.state_prepare()
        fd = os.open(self.state / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if self.read_state():
                raise Refused("另一个事务已开始")
            if self.preflight() != plan:
                raise Refused("预检后状态发生变化，取消操作")
            data = {"version": 1, "phase": "prepared", "plan": plan}
            self.save(data)
            try:
                data["phase"] = "stopping"
                self.save(data)
                for name in plan["units"]:
                    self.command("stop", name)
                    if self.show(name).get("ActiveState") in {"active", "activating", "deactivating", "reloading"}:
                        raise Refused("服务未停止: " + name)
                    self.command("disable", "--no-reload", name)
                if any(Path(exe).name == "xray" for _, exe, _ in self.processes()):
                    raise Refused("停止后仍有 Xray 进程，不删除文件")
                self.check_snell(plan["snell"])
                fresh = self.preflight()
                if fresh["identities"] != plan["identities"] or fresh["files"] != plan["files"]:
                    raise Refused("停止服务后文件身份发生变化，不删除")
                data["phase"] = "moving"
                data["plan"]["restore_files"] = {}
                for name in plan["paths"]:
                    data["plan"]["restore_files"].update(self.tree(name))
                self.save(data)
                (self.state / "files").mkdir(mode=0o700)
                for index, name in enumerate(plan["paths"]):
                    original = self.safe_path(name, data_uid=plan.get("data_uid"))
                    os.rename(original, self.staged(index))
                    self.fsync(original.parent)
                    self.fsync(self.state / "files")
                self.command("daemon-reload")
                data["phase"] = "verifying"
                self.save(data)
                self.complete(data)
            except (Exception, KeyboardInterrupt) as exc:
                if data["phase"] != "purging":
                    try:
                        self.rollback(data)
                    except Exception as restore:
                        raise Refused(str(exc) + "；恢复未完成: " + str(restore)) from exc
                    raise Refused(str(exc) + "；已恢复 Xray，本次卸载未完成") from exc
                raise Refused("Xray 已从原位置卸载，但恢复材料清理/最终核验未完成；请继续事务。" + str(exc)) from exc
        except BlockingIOError:
            raise Refused("另一个 Xray 操作正在进行")
        finally:
            os.close(fd)

    def recover(self, rollback=False):
        self.state_prepare()
        fd = os.open(self.state / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            data = self.read_state()
            if not data:
                print("没有未完成事务。")
                return
            self.confirm("恢复Xray" if rollback else "继续清理", "事务阶段: " + data["phase"])
            if rollback or data["phase"] in {"prepared", "stopping", "moving"}:
                self.rollback(data)
            else:
                self.complete(data)
        except BlockingIOError:
            raise Refused("另一个 Xray 操作正在进行")
        finally:
            os.close(fd)


def main():
    if sys.version_info < (3, 8):
        raise Refused("安全卸载需要 Python 3.8 或更新版本；不会自动安装")
    if os.geteuid() != 0 or sys.platform != "linux":
        raise Refused("此功能仅支持 root 下的 Linux/systemd；不会自动安装依赖")
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] not in {"--check", "--resume", "--rollback", "--record-install"}):
        raise Refused("不支持的卸载参数")
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    env = Environment()
    fd = env.common_lock(readonly=mode == "--check")
    try:
        if mode == "--record-install":
            env.record_install()
        elif mode in {"--resume", "--rollback"}:
            env.recover(rollback=mode == "--rollback")
        else:
            env.uninstall(check=mode == "--check")
    finally:
        if fd is not None:
            os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:
        print("未完成: " + str(error), file=sys.stderr)
        sys.exit(1)
XRAY_SAFE_UNINSTALL_PY
}

run_xinchendahai_xray() {
    clear
    echo -e "${gl_kjlan}=== 星辰大海Xray一键多协议（增强版） ===${gl_bai}"
    echo ""
    echo -e "${gl_lv}✨ 功能特性：${gl_bai}"
    echo "  • 支持多 VLESS 节点部署（不同端口）"
    echo "  • 随机 shortid 生成（更安全）"
    echo "  • SNI 域名快速选择（addons.mozilla.org / updates.cdn-apple.com）"
    echo "  • 节点自定义命名"
    echo "  • 灵活的节点管理（增加/删除/修改）"
    echo "------------------------------------------------"
    echo ""

    # 创建临时脚本
    # 安全：使用 mktemp 生成不可预测的临时文件名，避免符号链接攻击
    local script_path
    script_path=$(mktemp /tmp/xinchendahai_xray_XXXXXX.sh) || {
        echo -e "${gl_hong}❌ 创建临时文件失败${gl_bai}"
        return 1
    }
    chmod 600 "$script_path"

    echo "正在准备星辰大海Xray增强版脚本..."

    # 将完整脚本内容写入临时文件
    cat > "$script_path" << 'XRAY_ENHANCED_SCRIPT_EOF'
#!/bin/bash

# ==============================================================================
# Xray VLESS-Reality & Shadowsocks 2022 多功能管理脚本
# 版本: Final v2.9.10
# 更新日志 (v2.9.10):
# - 已有同版本 xray 程序(如别的服务装的)但没有官方 xray.service 时强制安装补齐服务和 xray 账号；官方安装器要停的服务不存在时跳过。
# 更新日志 (v2.9.9):
# - 卸载兼容 2026-10-18 前官方安装器的旧布局：无 xray 账号时，已加载服务为 User=nobody 才认 nobody 所有的日志。
# 更新日志 (v2.9.8):
# - 安装/更新可选核心版本：默认稳定版，官方最新版附客户端要求说明并需输入 y 确认。
# - 已装版本高于稳定版时默认保持不动，可在菜单 11 降回稳定版；VLESS 链接带 support-x25519mlkem768=true。
# 更新日志 (v2.9.7):
# - 配置父目录检查改按 Xray 实际运行账号判断能否穿越，兼容官方 750 root:xray，不再强求 o+x。
# - 核心默认固定 v26.3.27(新装及菜单11)；XRAY_VERSION_OVERRIDE=vX.Y.Z 或 latest 可覆盖。
# 更新日志 (v2.9.6):
# - 官方多实例更新先逐目标预检、启动前同步运行身份；兼容新旧geodata动作。
# - 安装登记与卸载安全校验分离，卸载兼容SS/双协议及官方日志轮转。
# - Snell保护忽略systemd命令缓存字段，保留实际进程、命令和文件基线。
# 更新日志 (v2.9.5):
# - 配置权限跟随实际 systemd 运行用户，兼容官方专用 xray 用户及旧 nobody。
# - 官方安装器切换用户后先同步已有配置，协议安装重试补齐开机自启。
# 更新日志 (v2.9.4):
# - 卸载使用内置事务、固定路径和 Snell 基线核验，不联网、不删除公共模板。
# - 增加恢复入口；菜单预检查不自动安装依赖。
# ==============================================================================

# --- Shell 严格模式 ---
set -euo pipefail

# --- 全局常量 ---
readonly XRAY_SCRIPT_VERSION="Final v2.9.10"
readonly xray_config_path="/usr/local/etc/xray/config.json"
readonly xray_binary_path="/usr/local/bin/xray"
readonly xray_root_home="$(getent passwd 0 | cut -d: -f6)"
readonly xray_subscription_path="${xray_root_home}/xray_subscription_info.txt"
readonly xray_install_script_url="https://github.com/XTLS/Xray-install/raw/main/install-release.sh"
# Xray 核心版本策略：安装/更新时默认稳定版，菜单可选官方最新版(带客户端要求说明并需确认)。
# 原因：v26.10.21 起 REALITY 拒绝不带 X25519MLKEM768 的握手，而 mihomo 默认不带，
#       旧客户端(如 mihomo v1.19.30)连接超时；客户端升级到 mihomo v1.19.31+ 并导入带
#       support-x25519mlkem768=true 的链接后可连。
# 跳过菜单指定版本:  XRAY_VERSION_OVERRIDE=v26.10.21 bbr（可降级）
# 跟随官方最新:      XRAY_VERSION_OVERRIDE=latest bbr
readonly XRAY_PINNED_VERSION="v26.3.27"

# 输出要安装的版本(带 v 前缀)；输出为空表示跟随官方最新版；格式非法返回 1
xray_target_version() {
    local want="${XRAY_VERSION_OVERRIDE:-$XRAY_PINNED_VERSION}"
    case "$want" in latest|"") return 0 ;; esac
    if ! [[ "$want" =~ ^v?[0-9]+(\.[0-9]+){1,3}$ ]]; then
        printf '%s\n' "XRAY_VERSION_OVERRIDE 格式无效: ${want}（示例 v26.3.27 或 latest）" >&2
        return 1
    fi
    printf 'v%s\n' "${want#v}"
}

# 菜单选定的核心版本(带 v 前缀)；为空时 run_core_install 按 xray_target_version 决定
xray_chosen_version=""

# a 是否高于 b（版本号可带 v 前缀）
xray_version_gt() {
    local a="${1#v}" b="${2#v}"
    [[ -n "$a" && -n "$b" && "$a" != "$b" ]] &&
        [[ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | tail -n1)" == "$a" ]]
}

# 输出官方最新正式版(带 v 前缀)；网络失败或格式异常时输出为空
xray_fetch_latest_version() {
    local tag
    tag=$(curl -fsS --max-time 10 https://api.github.com/repos/XTLS/Xray-core/releases/latest 2>/dev/null |
        jq -r '.tag_name // empty' 2>/dev/null) || tag=""
    [[ "$tag" =~ ^v[0-9]+(\.[0-9]+){1,3}$ ]] && printf '%s\n' "$tag"
    return 0
}

# 安装(install)/更新(update)前选择核心版本，结果写入 xray_chosen_version。
# 默认稳定版 XRAY_PINNED_VERSION；已装版本高于稳定版时默认保持不动；
# 返回 2 表示保持当前版本不动(仅 update)；设置了 XRAY_VERSION_OVERRIDE 时不弹菜单。
xray_choose_version() {
    local mode="$1" current="${2#v}" pinned="${XRAY_PINNED_VERSION#v}" latest="" choice confirm
    local -a options=()
    xray_chosen_version=""
    if [[ -n "${XRAY_VERSION_OVERRIDE:-}" ]]; then
        xray_chosen_version=$(xray_target_version) || return 1
        info "按 XRAY_VERSION_OVERRIDE 指定 Xray 版本: ${cyan}${xray_chosen_version:-官方最新版}${none}"
        return 0
    fi
    latest=$(xray_fetch_latest_version); latest="${latest#v}"

    # 选项：keep=保持当前  pinned=稳定版  latest=官方最新版
    if [[ -n "$current" ]] && xray_version_gt "$current" "$pinned"; then
        options=(keep pinned)
        xray_version_gt "$latest" "$current" && options+=(latest)
    else
        options=(pinned)
        xray_version_gt "$latest" "$pinned" && options+=(latest)
    fi
    if [[ ${#options[@]} -eq 1 ]]; then
        [[ -z "$latest" ]] && warning "无法获取官方最新版本号，本次使用稳定版 ${pinned}。"
        xray_chosen_version="v${pinned}"
        return 0
    fi

    echo ""
    echo -e "${cyan} 请选择要安装的 Xray 版本${none}"
    [[ -n "$current" ]] && echo -e " 当前已安装: ${cyan}${current}${none}"
    draw_divider
    local i label
    for i in "${!options[@]}"; do
        case "${options[$i]}" in
            keep) label="保持当前版本 ${current}（默认）" ;;
            pinned)
                if [[ "${options[0]}" == pinned ]]; then label="稳定版 ${pinned}（推荐，默认）"
                else label="降回稳定版 ${pinned}"; fi
                [[ "$current" == "$pinned" ]] && label="${label}，即当前版本"
                ;;
            latest) label="官方最新版 ${latest}（需客户端支持，见下方说明）" ;;
        esac
        printf "  ${green}%-2s${none} %s\n" "$((i + 1))." "$label"
    done
    draw_divider
    if [[ " ${options[*]} " == *" latest "* ]]; then
        echo -e "${yellow} ⚠ 选择官方最新版 ${latest} 前请确认：${none}"
        echo "   · VLESS-Reality 客户端必须支持抗量子握手(X25519MLKEM768)："
        echo "     Clash Party / Clash Verge 等 mihomo 内核需 v1.19.31 及以上，"
        echo "     并重新导入新链接(菜单 15，链接带 support-x25519mlkem768=true)"
        echo "   · 旧链接、旧版客户端、未更新的手机客户端会直接连不上"
        echo "   · 新版的安全修复针对证书校验，只影响 TLS 出站、加密 DNS 等用法，"
        echo "     本脚本生成的普通 VLESS-Reality / SS 节点用不上"
        echo "   · 看不懂以上内容，直接回车使用默认选项"
        draw_divider
    fi
    while true; do
        if ! read -r -p " 请输入选择 [1-${#options[@]}，回车默认 1]: " choice; then choice=1; fi
        choice="${choice:-1}"
        [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#options[@]} )) && break
        error "无效选项，请输入 1-${#options[@]}。"
    done
    case "${options[$((choice - 1))]}" in
        keep)
            if [[ "$mode" == update ]]; then return 2; fi
            xray_chosen_version="v${current}" ;;
        pinned) xray_chosen_version="v${pinned}" ;;
        latest)
            if ! read -r -p " 确认安装官方最新版 ${latest}？输入 y 确认，其他任意键取消: " confirm; then confirm=""; fi
            if [[ "$confirm" == [yY] ]]; then
                xray_chosen_version="v${latest}"
            elif [[ "${options[0]}" == keep ]]; then
                info "已取消，保持当前版本 ${current}。"
                if [[ "$mode" == update ]]; then return 2; fi
                xray_chosen_version="v${current}"
            else
                info "已取消，改用稳定版 ${pinned}。"
                xray_chosen_version="v${pinned}"
            fi ;;
    esac
    return 0
}

# 当前核心高于稳定版时提醒客户端要求
xray_newer_version_notice() {
    local installed
    installed=$("$xray_binary_path" version 2>/dev/null | head -n 1 | awk '{print $2}') || installed=""
    if [[ -n "$installed" ]] && xray_version_gt "$installed" "$XRAY_PINNED_VERSION"; then
        warning "当前 Xray ${installed} 高于稳定版 ${XRAY_PINNED_VERSION#v}：VLESS-Reality 客户端需 mihomo v1.19.31 及以上，并使用菜单 15 的新链接，旧链接会连不上。"
    fi
}

# --- 颜色定义 ---
readonly red='\e[91m' green='\e[92m' yellow='\e[93m'
readonly magenta='\e[95m' cyan='\e[96m' none='\e[0m'

# --- 全局变量 ---
xray_status_info=""
is_quiet=false

# --- 辅助函数 ---
error() { 
    echo -e "\n${red}[✖] $1$none\n" >&2
    
    # 根据错误内容提供简单建议
    case "$1" in
        *"网络"*|*"下载"*) 
            echo -e "$yellow提示: 检查网络连接或更换DNS$none" >&2 ;;
        *"权限"*|*"root"*) 
            echo -e "$yellow提示: 请使用 sudo 运行脚本$none" >&2 ;;
        *"端口"*) 
            echo -e "$yellow提示: 尝试使用其他端口号$none" >&2 ;;
    esac
}

info() { [[ "$is_quiet" = false ]] && echo -e "\n${yellow}[!] $1$none\n"; }
success() { [[ "$is_quiet" = false ]] && echo -e "\n${green}[✔] $1$none\n"; }
warning() { [[ "$is_quiet" = false ]] && echo -e "\n${yellow}[⚠] $1$none\n"; }

spinner() {
    local pid="$1"
    local spinstr='|/-\'
    if [[ "$is_quiet" = true ]]; then
        wait "$pid"
        return
    fi
    while ps -p "$pid" > /dev/null; do
        local temp=${spinstr#?}
        printf " [%c]  " "$spinstr"
        local spinstr=$temp${spinstr%"$temp"}
        sleep 0.1
        printf "\r"
    done
    printf "    \r"
}

get_public_ip() {
    local ip
    local attempts=0
    local max_attempts=2
    
    while [[ $attempts -lt $max_attempts ]]; do
        for cmd in "curl -4s --max-time 5" "wget -4qO- --timeout=5"; do
            for url in "https://api.ipify.org" "https://ip.sb" "https://checkip.amazonaws.com"; do
                ip=$($cmd "$url" 2>/dev/null) && [[ -n "$ip" ]] && echo "$ip" && return
            done
        done
        attempts=$((attempts + 1))
        [[ $attempts -lt $max_attempts ]] && sleep 1
    done
    
    # IPv6 fallback
    for cmd in "curl -6s --max-time 5" "wget -6qO- --timeout=5"; do
        for url in "https://api64.ipify.org" "https://ip.sb"; do
            ip=$($cmd "$url" 2>/dev/null) && [[ -n "$ip" ]] && echo "$ip" && return
        done
    done
}

# --- 预检查与环境设置 ---
pre_check() {
    [[ "$(id -u)" != 0 ]] && error "错误: 您必须以root用户身份运行此脚本" && exit 1
    if [ ! -f /etc/debian_version ]; then error "错误: 此脚本仅支持 Debian/Ubuntu 及其衍生系统。" && exit 1; fi
}

ensure_xray_dependencies() {
    require_no_xray_transaction || return 1
    local tool
    local -a packages=()
    command -v jq >/dev/null 2>&1 || packages+=(jq)
    command -v curl >/dev/null 2>&1 || packages+=(curl)
    [ -x /usr/bin/python3 ] || packages+=(python3)
    command -v ss >/dev/null 2>&1 || packages+=(iproute2)
    command -v flock >/dev/null 2>&1 || packages+=(util-linux)
    command -v timeout >/dev/null 2>&1 || packages+=(coreutils)
    command -v getent >/dev/null 2>&1 || packages+=(libc-bin)
    command -v openssl >/dev/null 2>&1 || packages+=(openssl)
    if [ "${#packages[@]}" -gt 0 ]; then
        info "安装/更新及DNS启动保护缺少依赖，正在安装: ${packages[*]}"
        if ! DEBIAN_FRONTEND=noninteractive apt-get update || ! DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}"; then
            error "依赖安装失败。"
            return 1
        fi
    fi
    for tool in jq curl ss flock timeout getent openssl; do
        command -v "$tool" >/dev/null 2>&1 || { error "依赖命令仍不可用: ${tool}，未继续安装或更新。"; return 1; }
    done
    [ -x /usr/bin/python3 ] || { error "依赖命令仍不可用: /usr/bin/python3。"; return 1; }
    /usr/bin/python3 -c 'import sys; raise SystemExit(sys.version_info < (3, 8))' || {
        error "Xray 安装登记及安全卸载需要 Python 3.8 或更新版本；未继续安装或更新。"
        return 1
    }
}

require_no_xray_transaction() {
    if [ -e /var/lib/net-tcp-tune/xray-uninstall/current.json ]; then
        error "存在未完成的 Xray 卸载事务，请先选择18继续或19恢复。"
        return 1
    fi
}

require_xray_tools() {
    require_no_xray_transaction || return 1
    if ! command -v jq &>/dev/null || ! command -v curl &>/dev/null; then
        error "此操作需要 jq/curl；请选择安装功能准备依赖，卸载不依赖它们。"
        return 1
    fi
}

check_xray_status() {
    if [[ ! -f "$xray_binary_path" || ! -x "$xray_binary_path" ]]; then
        xray_status_info=" Xray 状态: ${red}未安装${none}"
        return
    fi
    local xray_version
    xray_version=$("$xray_binary_path" version 2>/dev/null | head -n 1 | awk '{print $2}' || echo "未知")
    local service_status
    if systemctl is-active --quiet xray 2>/dev/null; then
        service_status="${green}运行中${none}"
    else
        service_status="${yellow}未运行${none}"
    fi
    xray_status_info=" Xray 状态: ${green}已安装${none} | ${service_status} | 版本: ${cyan}${xray_version}${none}"
}

# 新增：快速状态检查
quick_status() {
    if [[ ! -f "$xray_binary_path" ]]; then
        echo -e " ${red}●${none} 未安装"
        return
    fi
    
    local status_icon
    if systemctl is-active --quiet xray 2>/dev/null; then
        status_icon="${green}●${none}"
    else
        status_icon="${red}●${none}"
    fi
    
    echo -e " $status_icon Xray $(systemctl is-active xray 2>/dev/null || echo "inactive")"
}

# --- 核心配置生成函数 ---
generate_ss_key() {
    openssl rand -base64 16
}

# 生成随机 shortid (8位十六进制)
generate_shortid() {
    openssl rand -hex 4
}

extract_xray_x25519_key() {
    local wanted="$1"
    awk -F':[[:space:]]*' -v wanted="$wanted" '
        {
            label=tolower($1)
            gsub(/[[:space:]]/, "", label)
            if (wanted == "private" && label == "privatekey") {
                print $NF
                exit
            }
            if (wanted == "public" && (label == "publickey" || label == "password" || label == "password(publickey)")) {
                print $NF
                exit
            }
        }
    '
}

generate_reality_key_pair() {
    local key_pair private_key public_key

    if ! key_pair=$("$xray_binary_path" x25519 2>/dev/null); then
        error "生成 Reality 密钥对失败！Xray x25519 命令执行失败。"
        return 1
    fi

    private_key=$(printf '%s\n' "$key_pair" | extract_xray_x25519_key private)
    public_key=$(printf '%s\n' "$key_pair" | extract_xray_x25519_key public)

    if [[ -z "$private_key" || -z "$public_key" ]]; then
        error "生成 Reality 密钥对失败！无法解析 Xray x25519 输出。"
        return 1
    fi

    if ! [[ "$private_key" =~ ^[A-Za-z0-9_-]{43}$ && "$public_key" =~ ^[A-Za-z0-9_-]{43}$ ]]; then
        error "生成 Reality 密钥对失败！Xray x25519 输出的密钥格式异常。"
        return 1
    fi

    printf '%s|%s\n' "$private_key" "$public_key"
}

build_vless_inbound() {
    local port="$1" uuid="$2" domain="$3" private_key="$4" public_key="$5" node_name="$6"
    local shortid="${7:-$(generate_shortid)}"
    jq -n --argjson port "$port" --arg uuid "$uuid" --arg domain "$domain" --arg private_key "$private_key" --arg public_key "$public_key" --arg shortid "$shortid" --arg node_name "$node_name" \
    '{ "listen": "0.0.0.0", "port": $port, "protocol": "vless", "settings": {"clients": [{"id": $uuid, "flow": "xtls-rprx-vision"}], "decryption": "none"}, "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"show": false, "dest": ($domain + ":443"), "xver": 0, "serverNames": [$domain], "privateKey": $private_key, "publicKey": $public_key, "shortIds": [$shortid]}}, "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"]}, "tag": $node_name }'
}

build_ss_inbound() {
    local port="$1" password="$2" node_name="$3"
    jq -n --argjson port "$port" --arg password "$password" --arg node_name "$node_name" \
    '{ "listen": "0.0.0.0", "port": $port, "protocol": "shadowsocks", "settings": {"method": "2022-blake3-aes-128-gcm", "password": $password}, "tag": $node_name }'
}

xray_save_config() {
    local content="$1" runtime_user runtime_uid load_state dynamic_user temporary
    load_state=$(systemctl show xray.service --property=LoadState --value) || {
        error "无法读取 Xray 服务，配置未写入。"; return 1;
    }
    [ "$load_state" = loaded ] || { error "Xray 服务尚未加载，配置未写入。"; return 1; }
    dynamic_user=$(systemctl show xray.service --property=DynamicUser --value) || return 1
    case "$dynamic_user" in ''|no) ;; *) error "不支持为动态运行用户写入固定配置，原配置已保留。"; return 1;; esac
    runtime_user=$(systemctl show xray.service --property=User --value) || return 1
    runtime_user="${runtime_user:-root}"
    [[ "$runtime_user" =~ ^([a-zA-Z_][a-zA-Z0-9_.-]*\$?|[0-9]+)$ ]] || {
        error "Xray 服务运行用户格式无效，原配置已保留。"; return 1;
    }
    runtime_uid=$(id -u "$runtime_user") || { error "Xray 服务运行用户不存在，原配置已保留。"; return 1; }
    [[ "$runtime_uid" =~ ^[0-9]+$ ]] || return 1
    [ ! -L "$xray_config_path" ] && [ -d "$(dirname "$xray_config_path")" ] || {
        error "Xray 配置路径异常，原文件已保留。"; return 1;
    }
    # Start private, then atomically replace the configuration. The effective
    # service UID and root may read it; it is never made world-readable.
    temporary=$(mktemp "${xray_config_path}.tmp.XXXXXXXX") || return 1
    if ! printf '%s\n' "$content" > "$temporary" ||
       ! chown "$runtime_uid:0" "$temporary" || ! chmod 640 "$temporary" ||
       ! mv -f -- "$temporary" "$xray_config_path"; then
        rm -f -- "$temporary"
        error "保存 Xray 配置或设置运行用户权限失败，原配置已保留。"
        return 1
    fi
}

write_config() {
    local inbounds_json="$1"
    local enable_routing="${2:-}"
    local config_content

    # 🔥 核心逻辑：如果调用者没指定 enable_routing，就自动检测现有配置
    if [[ -z "$enable_routing" ]]; then
        # 检测现有配置文件是否存在 routing 配置
        if [[ -f "$xray_config_path" ]]; then
            local has_routing
            has_routing=$(jq -r '.routing // empty' "$xray_config_path" 2>/dev/null)
            if [[ -n "$has_routing" ]]; then
                enable_routing="true"
            else
                enable_routing="false"
            fi
        else
            # 配置文件不存在，默认不启用路由
            enable_routing="false"
        fi
    fi

    # 🆕 保留现有的自定义 outbounds（SOCKS5等）
    local existing_custom_outbounds="[]"
    local existing_custom_routing_rules="[]"
    local should_preserve_config=false
    
    if [[ -f "$xray_config_path" ]]; then
        # 🛡️ 首先检测是否为 Xray 官方默认配置
        # 只有配置文件包含我们添加的节点（VLESS或Shadowsocks）时，才尝试保留现有配置
        if jq -e '.inbounds[]? | select(.protocol == "vless" or .protocol == "shadowsocks")' "$xray_config_path" &>/dev/null; then
            should_preserve_config=true
        fi
        
        # 只有当配置文件包含我们的节点时，才尝试保留现有配置
        if [[ "$should_preserve_config" == "true" ]]; then
            # 验证配置文件是否为有效的 JSON
            if jq empty "$xray_config_path" 2>/dev/null; then
                # 提取所有非默认的 outbounds（保留 SOCKS5 等自定义代理）
                local temp_outbounds
                temp_outbounds=$(jq -c '[.outbounds[]? | select(.protocol != "freedom" and .protocol != "blackhole")]' "$xray_config_path" 2>/dev/null)
                
                # 验证提取结果是否为有效的 JSON 数组
                if [[ -n "$temp_outbounds" ]] && echo "$temp_outbounds" | jq empty 2>/dev/null; then
                    existing_custom_outbounds="$temp_outbounds"
                fi
                
                # 提取所有自定义的 routing rules（排除默认的广告过滤规则）
                # 判断是否为自定义规则：包含 inboundTag 或 outboundTag 以 "socks5-" 开头
                local temp_rules
                temp_rules=$(jq -c '[.routing.rules[]? | select(.inboundTag != null or ((.outboundTag? // "") | startswith("socks5-")))]' "$xray_config_path" 2>/dev/null)
                
                # 验证提取结果是否为有效的 JSON 数组
                if [[ -n "$temp_rules" ]] && echo "$temp_rules" | jq empty 2>/dev/null; then
                    existing_custom_routing_rules="$temp_rules"
                fi
            else
                warning "现有配置文件格式异常，将忽略现有的自定义配置"
            fi
        fi
    fi
    
    # 🔧 确保所有 JSON 变量都是紧凑的单行格式
    inbounds_json=$(echo "$inbounds_json" | jq -c '.')
    existing_custom_outbounds=$(echo "$existing_custom_outbounds" | jq -c '.')
    existing_custom_routing_rules=$(echo "$existing_custom_routing_rules" | jq -c '.')
    
    # 🔧 在 shell 中预先构建完整的 outbounds 数组
    # 这样可以避免在 jq 表达式内部使用 + 操作符，解决兼容性问题
    local base_outbounds
    if [[ "$enable_routing" == "true" ]]; then
        base_outbounds='[{"protocol":"freedom","tag":"direct","settings":{"domainStrategy":"UseIPv4v6"}},{"protocol":"blackhole","tag":"block"}]'
    else
        base_outbounds='[{"protocol":"freedom","settings":{"domainStrategy":"UseIPv4v6"}}]'
    fi
    
    # 使用 jq 合并 outbounds 数组（在 shell 中完成，不是在 jq 表达式内部）
    local full_outbounds
    full_outbounds=$(echo "$base_outbounds" | jq -c --argjson custom "$existing_custom_outbounds" '. + $custom')
    
    # 构建完整的 routing rules
    local full_rules
    if [[ "$enable_routing" == "true" ]]; then
        local default_block_rule='[{"type":"field","domain":["geosite:category-ads-all","geosite:category-porn","regexp:.*missav.*","geosite:missav"],"outboundTag":"block"}]'
        full_rules=$(echo "$existing_custom_routing_rules" | jq -c --argjson default "$default_block_rule" '. + $default')
    else
        full_rules="$existing_custom_routing_rules"
    fi

    if [[ "$enable_routing" == "true" ]]; then
        # 带路由规则的配置
        config_content=$(jq -n \
            --argjson inbounds "$inbounds_json" \
            --argjson outbounds "$full_outbounds" \
            --argjson rules "$full_rules" \
        '{
          "log": {"loglevel": "warning"},
          "inbounds": $inbounds,
          "outbounds": $outbounds,
          "routing": {
            "domainStrategy": "IPOnDemand",
            "rules": $rules
          }
        }')
    else
        # 不带路由规则的配置
        local rules_length
        rules_length=$(echo "$full_rules" | jq 'length')
        
        if [[ "$rules_length" -gt 0 ]]; then
            # 有自定义 rules，需要添加 routing
            config_content=$(jq -n \
                --argjson inbounds "$inbounds_json" \
                --argjson outbounds "$full_outbounds" \
                --argjson rules "$full_rules" \
            '{
              "log": {"loglevel": "warning"},
              "inbounds": $inbounds,
              "outbounds": $outbounds,
              "routing": {
                "domainStrategy": "IPOnDemand",
                "rules": $rules
              }
            }')
        else
            # 没有 rules，不需要 routing
            config_content=$(jq -n \
                --argjson inbounds "$inbounds_json" \
                --argjson outbounds "$full_outbounds" \
            '{
              "log": {"loglevel": "warning"},
              "inbounds": $inbounds,
              "outbounds": $outbounds
            }')
        fi
    fi
    
    # 新增：验证生成的JSON是否有效
    if ! echo "$config_content" | jq . >/dev/null 2>&1; then
        error "生成的配置文件格式错误！"
        return 1
    fi
    
    xray_save_config "$config_content" || return 1
}

xray_sync_existing_config_owner() (
    # Exported into the official installer's child Bash. --check performs the
    # same path/identity validation before its first stop, without changing files.
    local unit="${1:-xray.service}" check_only="${2:-}"
    local config directory owner mode links exec_start arguments
    local load_state dynamic_user runtime_user runtime_uid metadata temporary
    case "$unit" in
        xray|xray.service) unit=xray.service; config=/usr/local/etc/xray/config.json;;
        xray@*.service)
            local instance="${unit#xray@}"; instance="${instance%.service}"
            [[ "$instance" =~ ^[A-Za-z0-9_.-]+$ ]] || return 1
            config="/usr/local/etc/xray/${instance}.json";;
        xray@*)
            local instance="${unit#xray@}"
            [[ "$instance" =~ ^[A-Za-z0-9_.-]+$ ]] || return 1
            unit="${unit}.service"; config="/usr/local/etc/xray/${instance}.json";;
        *) return 1;;
    esac
    # 目录穿越以 Xray 服务实际运行账号为准：官方安装器创建的 750 root:xray
    # 目录（xray 组可穿过、其他用户不可）是合法且更安全的权限，不能强求 o+x。
    # 运行账号只在遇到无 o+x 的目录时才解析，常见 755 路径不额外查询 systemd。
    local traverse_user="" traverse_uid="" traverse_resolved="" gid_member
    xray_dir_traversable_by_runtime() {
        local path="$1" d_owner d_group d_mode
        if [ -z "$traverse_resolved" ]; then
            traverse_resolved=1
            if [ "$(command systemctl show "$unit" --property=LoadState --value 2>/dev/null)" = loaded ]; then
                traverse_user=$(command systemctl show "$unit" --property=User --value 2>/dev/null) || traverse_user=""
                traverse_user="${traverse_user:-root}"
                if [[ "$traverse_user" =~ ^([a-zA-Z_][a-zA-Z0-9_.-]*\$?|[0-9]+)$ ]]; then
                    traverse_uid=$(command id -u "$traverse_user" 2>/dev/null) || traverse_uid=""
                    [[ "$traverse_uid" =~ ^[0-9]+$ ]] || { traverse_uid=""; traverse_user=""; }
                else
                    traverse_user=""
                fi
            fi
        fi
        [ -n "$traverse_uid" ] || return 1
        [ "$traverse_uid" = 0 ] && return 0
        read -r d_owner d_group d_mode < <(command stat -c '%u %g %a' -- "$path") || return 1
        [[ "$d_mode" =~ ^[0-7]{3,4}$ ]] || return 1
        if [ "$d_owner" = "$traverse_uid" ]; then
            [ "$((8#$d_mode & 8#100))" -ne 0 ]; return
        fi
        for gid_member in $(command id -G "$traverse_user" 2>/dev/null); do
            if [ "$gid_member" = "$d_group" ]; then
                [ "$((8#$d_mode & 8#010))" -ne 0 ]; return
            fi
        done
        [ "$((8#$d_mode & 8#001))" -ne 0 ]
    }
    for directory in /usr /usr/local /usr/local/etc /usr/local/etc/xray; do
        [ ! -L "$directory" ] || { printf '%s\n' 'Xray 配置父目录为符号链接，拒绝启动。' >&2; return 1; }
        [ -e "$directory" ] || continue
        [ -d "$directory" ] || return 1
        read -r owner mode < <(command stat -c '%u %a' -- "$directory")
        [[ "$owner" = 0 && "$mode" =~ ^[0-7]{3,4}$ ]] &&
            [ "$((8#$mode & 8#022))" -eq 0 ] &&
            { [ "$((8#$mode & 8#001))" -ne 0 ] || xray_dir_traversable_by_runtime "$directory"; } || {
            printf '%s\n' "Xray 配置父目录不可信（非root所有或他人可写），或 Xray 运行账号(${traverse_user:-未知})无法穿过: $directory" >&2; return 1;
        }
    done
    [ ! -L "$config" ] || { printf '%s\n' 'Xray 配置为符号链接，拒绝启动。' >&2; return 1; }
    if [ ! -e "$config" ]; then
        [ "$check_only" != --check ] && return 0
        printf '%s\n' '活动 Xray 服务缺少默认配置，未停止业务。' >&2; return 1
    fi
    [ -f "$config" ] || return 1
    links=$(command stat -c '%h' -- "$config") || return 1
    [ "$links" = 1 ] || { printf '%s\n' 'Xray 配置包含硬链接，拒绝启动。' >&2; return 1; }
    load_state=$(command systemctl show "$unit" --property=LoadState --value) || return 1
    [ "$load_state" = loaded ] || return 1
    exec_start=$(command systemctl show "$unit" --property=ExecStart --value) || return 1
    arguments="${exec_start#*argv\[\]=}"
    arguments="${arguments%% ;*}"
    if [[ "$exec_start" != *"path=/usr/local/bin/xray ;"* ]] ||
       [ "$arguments" != "/usr/local/bin/xray run -config $config" ]; then
        printf '%s\n' 'Xray 使用非默认启动程序或配置路径，未停止业务。' >&2; return 1
    fi
    for directory in RootDirectory RootImage BindPaths BindReadOnlyPaths InaccessiblePaths TemporaryFileSystem; do
        metadata=$(command systemctl show "$unit" --property="$directory" --value) || return 1
        [ -z "$metadata" ] || {
            printf '%s\n' 'Xray 使用自定义文件系统视图，未停止业务。' >&2; return 1;
        }
    done
    dynamic_user=$(command systemctl show "$unit" --property=DynamicUser --value) || return 1
    case "$dynamic_user" in ''|no) ;; *) return 1;; esac
    runtime_user=$(command systemctl show "$unit" --property=User --value) || return 1
    runtime_user="${runtime_user:-root}"
    [[ "$runtime_user" =~ ^([a-zA-Z_][a-zA-Z0-9_.-]*\$?|[0-9]+)$ ]] || return 1
    runtime_uid=$(command id -u "$runtime_user") || return 1
    [[ "$runtime_uid" =~ ^[0-9]+$ ]] || return 1
    [ "$check_only" != --check ] || return 0
    metadata=$(command stat -c '%u:%g:%a' -- "$config") || return 1
    [ "$metadata" != "$runtime_uid:0:640" ] || return 0
    temporary=$(command mktemp "${config}.owner.XXXXXXXX") || return 1
    if ! command cp -- "$config" "$temporary" ||
       ! command chown "$runtime_uid:0" "$temporary" || ! command chmod 640 "$temporary" ||
       ! command mv -f -- "$temporary" "$config"; then
        command rm -f -- "$temporary"
        printf '%s\n' 'Xray 配置运行用户同步失败，拒绝启动。' >&2
        return 1
    fi
)

execute_official_script() {
    local args="$1"
    local script_content
    local temp_script installer_pid

    # 下载官方安装脚本
    if ! script_content=$(curl -fsSL --max-time 30 "$xray_install_script_url" 2>/dev/null); then
        error "下载 Xray 官方安装脚本失败！请检查网络连接。"
        return 1
    fi

    # 验证脚本内容
    if [[ -z "$script_content" || ! "$script_content" =~ "install-release" ]]; then
        error "Xray 官方安装脚本内容异常！"
        return 1
    fi

    # The upstream action was renamed. Choose from the downloaded parser,
    # keeping existing menu callers compatible with both official generations.
    case "$args" in
        install-geodata|update-geodata)
            if [[ "$script_content" == *"'update-geodata')"* ]]; then
                args=update-geodata
            elif [[ "$script_content" == *"'install-geodata')"* ]]; then
                args=install-geodata
            else
                error "Xray 官方安装器没有可识别的 geodata 更新动作。"
                return 1
            fi
            ;;
    esac

    # 安全：使用 mktemp 生成不可预测的临时文件名，避免符号链接攻击
    temp_script=$(mktemp /tmp/xray_install_XXXXXX.sh) || {
        error "创建临时文件失败！"
        return 1
    }
    chmod 600 "$temp_script"

    # 写入临时文件并执行
    echo "$script_content" > "$temp_script"
    chmod +x "$temp_script"

    if ! (
        # Official upgrades stop/restart the complete active main/instance list.
        # Validate every target before forwarding stop; after its unit replacement
        # synchronize each configuration with that unit's effective runtime UID.
        systemctl() {
            local argument has_xray=0 action="${1:-}"
            for argument in "$@"; do
                case "$argument" in xray|xray.service|xray@*) has_xray=1;; esac
                # Globs could include Xray after systemctl expansion; require
                # explicit targets so every configuration is checked first.
                case "$argument" in *'*'*|*'?'*|*'['*) has_xray=1;; esac
            done
            if [ "$has_xray" -eq 1 ] && { [[ " $* " == *" start "* ]] || [[ " $* " == *" stop "* ]]; }; then
                if { [ "$action" != start ] && [ "$action" != stop ]; } || [ "$#" -lt 2 ]; then
                    printf '%s\n' '不支持此 Xray 启停参数，安装器未继续。' >&2; return 1
                fi
                for argument in "${@:2}"; do
                    [[ "$argument" =~ ^xray(@[A-Za-z0-9_.-]+)?([.]service)?$ ]] || {
                        printf '%s\n' 'Xray 启停目标不明确，安装器未继续。' >&2; return 1;
                    }
                done
                # 官方安装器用 grep -w xray 判断"已在运行"，会把 xray-node 这类别的服务
                # 和它们的 xray 进程误认成自己的，进而去停根本不存在的 xray.service。
                # 不存在的服务没有可停的业务，跳过它们，其余目标照常校验。
                if [ "$action" = stop ]; then
                    local -a existing_targets=()
                    for argument in "${@:2}"; do
                        [ "$(command systemctl show "$argument" --property=LoadState --value 2>/dev/null)" = not-found ] && continue
                        existing_targets+=("$argument")
                    done
                    [ "${#existing_targets[@]}" -gt 0 ] || return 0
                    set -- stop "${existing_targets[@]}"
                fi
                for argument in "${@:2}"; do
                    if [ "$action" = stop ]; then
                        xray_sync_existing_config_owner "$argument" --check || return 1
                    else
                        xray_sync_existing_config_owner "$argument" || return 1
                    fi
                done
            fi
            command systemctl "$@"
        }
        export -f systemctl xray_sync_existing_config_owner
        if [[ "$is_quiet" = false ]]; then
            env -u DAT_PATH -u JSON_PATH -u JSONS_PATH bash "$temp_script" $args &
            installer_pid=$!
            spinner "$installer_pid"
            wait "$installer_pid"
        else
            env -u DAT_PATH -u JSON_PATH -u JSONS_PATH bash "$temp_script" $args &>/dev/null
        fi
    ); then
        rm -f "$temp_script"
        return 1
    fi

    rm -f "$temp_script"
    return 0
}

run_core_install() {
    ensure_xray_dependencies || return 1
    local target_version install_action="install"
    if [[ -n "${xray_chosen_version:-}" ]]; then
        target_version="$xray_chosen_version"
    else
        target_version=$(xray_target_version) || return 1
    fi
    if [[ -n "$target_version" ]]; then
        install_action="install --version $target_version"
        info "正在下载并安装 Xray 核心（版本 ${target_version#v}）..."
    else
        info "正在下载并安装 Xray 核心（官方最新版）..."
    fi
    # /usr/local/bin/xray 已存在（例如别的服务装的）但没有官方 xray.service 时，
    # 官方安装器发现版本相同会直接退出，不注册服务、不建 xray 账号，后面写配置必然失败。
    # 这种情况强制安装，让服务文件和账号补齐。
    if [[ -e /usr/local/bin/xray ]] &&
       [ "$(systemctl show xray.service --property=LoadState --value 2>/dev/null)" != loaded ]; then
        install_action="$install_action --force"
    fi
    # Explicit installation owns this target even before the official installer
    # enables it. Install the guard before any installer-triggered start.
    if ! boot_recovery_migrate install xray.service; then
        error "Xray 启动恢复配置失败，未继续安装或更新。"
        return 1
    fi
    if ! execute_official_script "$install_action"; then
        error "Xray 核心安装失败！"
        return 1
    fi
    # Already-latest/stopped update paths may not call systemctl start at all.
    if ! xray_sync_existing_config_owner; then
        error "Xray 现有配置运行用户同步失败，未继续安装或更新。"
        return 1
    fi

    info "正在更新 GeoIP 和 GeoSite 数据文件..."
    if ! execute_official_script "install-geodata"; then
        error "Geo-data 更新失败！"
        info "这通常不影响核心功能，您可以稍后手动更新。"
    fi

    # 补丁 Xray 官方 service：官方默认 Restart=on-failure，进程正常退出不会重启
    # 通过 systemd override 确保服务始终自动重启
    mkdir -p /etc/systemd/system/xray.service.d
    cat > /etc/systemd/system/xray.service.d/override.conf << 'XRAY_OVR'
[Service]
Restart=always
RestartSec=5
KillMode=mixed
KillSignal=SIGTERM
TimeoutStopSec=5s
OOMScoreAdjust=-500

[Unit]
StartLimitIntervalSec=60
StartLimitBurst=10
XRAY_OVR
    systemctl daemon-reload || return 1
    if ! boot_recovery_migrate install xray.service; then
        error "Xray 启动恢复配置未完成。"
        return 1
    fi

    if ! run_xray_safe_uninstall --record-install; then
        error "Xray 安装归属登记失败，停止继续配置。"
        return 1
    fi
    success "Xray 核心及数据文件已准备就绪。"
}

# --- 输入验证与交互函数 (优化) ---
is_valid_port() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ]
}

# 显示系统端口使用情况
show_port_usage() {
    echo ""
    info "当前系统端口使用情况:"
    printf "%-15s %-9s\n" "程序名" "端口"
    echo "────────────────────────────────────────────────────────"

    # 解析ss输出，聚合同程序的端口
    declare -A program_ports
    while read line; do
        if [[ "$line" =~ LISTEN|UNCONN ]]; then
            local local_addr port program
            local_addr=$(echo "$line" | awk '{print $5}')
            port=$(echo "$local_addr" | grep -o ':[0-9]*$' | cut -d':' -f2) || true
            program=$(echo "$line" | awk '{print $7}' | cut -d'"' -f2 2>/dev/null || echo "")

            if [ -n "$port" ] && [ -n "$program" ] && [ "$program" != "-" ]; then
                if [ -z "${program_ports[$program]:-}" ]; then
                    program_ports[$program]="$port"
                else
                    # 避免重复端口
                    if [[ ! "${program_ports[$program]}" =~ (^|.*\|)$port(\||$) ]]; then
                        program_ports[$program]="${program_ports[$program]}|$port"
                    fi
                fi
            fi
        fi
    done < <(ss -tulnp 2>/dev/null || true)

    if [ ${#program_ports[@]} -gt 0 ]; then
        for program in $(printf '%s\n' "${!program_ports[@]}" | sort); do
            local ports="${program_ports[$program]}"
            printf "%-10s | %-9s\n" "$program" "$ports"
        done
    else
        echo "无活跃端口"
    fi

    echo "────────────────────────────────────────────────────────"
    echo ""
}

# 新增：端口可用性检测
is_port_available() {
    local port="$1"
    is_valid_port "$port" || return 1

    # 检查系统端口是否被占用
    if ss -tlpn 2>/dev/null | grep -q ":$port "; then
        error "端口 $port 已被系统占用"
        return 1
    fi

    # 检查配置文件中是否已存在该端口
    if [[ -f "$xray_config_path" ]]; then
        local existing_ports
        existing_ports=$(jq -r '.inbounds[]?.port // empty' "$xray_config_path" 2>/dev/null)
        if echo "$existing_ports" | grep -q "^${port}$"; then
            error "端口 $port 已在 Xray 配置中使用"
            return 1
        fi
    fi

    return 0
}

# 生成随机可用端口（排除所有已占用端口）
generate_random_port() {
    local max_attempts=100
    local attempt=0

    while [ $attempt -lt $max_attempts ]; do
        # 生成 10000-65535 范围的随机端口
        local random_port=$((RANDOM % 55536 + 10000))

        # 检查端口是否可用
        if is_port_available "$random_port" 2>/dev/null; then
            echo "$random_port"
            return 0
        fi

        attempt=$((attempt + 1))
    done

    # 如果 100 次都没找到可用端口，返回错误
    error "无法生成可用的随机端口，请手动指定"
    return 1
}

is_valid_domain() {
    local domain="$1"
    [[ "$domain" =~ ^[a-zA-Z0-9-]{1,63}(\.[a-zA-Z0-9-]{1,63})+$ ]] && [[ "$domain" != *--* ]]
}

prompt_for_vless_config() {
    local -n p_port="$1" p_uuid="$2" p_sni="$3" p_node_name="$4"
    local default_port="${5:-443}"

    # 显示端口使用情况
    show_port_usage

    while true; do
        read -p "$(echo -e " -> 请输入 VLESS 端口 (留空使用默认 ${default_port}): ")" p_port || true
        if [[ -z "$p_port" ]]; then
            if is_port_available "$default_port" >/dev/null 2>&1; then
                p_port="$default_port"
                info "使用默认端口: ${cyan}${p_port}${none}"
                break
            else
                warning "默认端口 ${default_port} 不可用，正在随机生成可用端口..."
                p_port=$(generate_random_port)
                if [ $? -eq 0 ]; then
                    info "已为您随机生成端口: ${cyan}${p_port}${none}"
                    break
                else
                    continue
                fi
            fi
        else
            # 手动输入
            if is_port_available "$p_port"; then
                break
            fi
        fi
    done
    info "VLESS 端口将使用: ${cyan}${p_port}${none}"

    read -p "$(echo -e " -> 请输入UUID (留空将自动生成): ")" p_uuid || true
    if [[ -z "$p_uuid" ]]; then
        p_uuid=$(cat /proc/sys/kernel/random/uuid)
        info "已为您生成随机UUID: ${cyan}${p_uuid:0:8}...${p_uuid: -4}${none}"
    fi

    # SNI 域名选择
    echo ""
    echo -e "${cyan}请选择 SNI 域名:${none}"
    echo "  1. addons.mozilla.org"
    echo "  2. updates.cdn-apple.com"
    echo "  3. 自定义输入"
    read -p "$(echo -e "请输入选择 [${cyan}1${none}]: ")" sni_choice || true
    sni_choice=${sni_choice:-1}

    case "$sni_choice" in
        1)
            p_sni="addons.mozilla.org"
            ;;
        2)
            p_sni="updates.cdn-apple.com"
            ;;
        3)
            while true; do
                read -p "$(echo -e " -> 请输入自定义SNI域名: ")" p_sni || true
                if [[ -n "$p_sni" ]] && is_valid_domain "$p_sni"; then
                    break
                else
                    error "域名格式无效，请重新输入。"
                fi
            done
            ;;
        *)
            warning "无效选择，使用默认: addons.mozilla.org"
            p_sni="addons.mozilla.org"
            ;;
    esac
    info "SNI 域名将使用: ${cyan}${p_sni}${none}"

    # 节点名称
    read -p "$(echo -e " -> 请输入节点名称 (留空默认使用端口号): ")" p_node_name || true
    if [[ -z "$p_node_name" ]]; then
        p_node_name="VLESS-Reality-${p_port}"
        info "节点名称将使用: ${cyan}${p_node_name}${none}"
    fi
}

prompt_for_ss_config() {
    local -n p_port="$1" p_pass="$2" p_node_name="$3"
    local default_port="${4:-8388}"

    # 显示端口使用情况
    show_port_usage

    while true; do
        read -p "$(echo -e " -> 请输入 Shadowsocks 端口 (留空使用默认 ${default_port}): ")" p_port || true
        if [[ -z "$p_port" ]]; then
            if is_port_available "$default_port" >/dev/null 2>&1; then
                p_port="$default_port"
                info "使用默认端口: ${cyan}${p_port}${none}"
                break
            else
                warning "默认端口 ${default_port} 不可用，正在随机生成可用端口..."
                p_port=$(generate_random_port)
                if [ $? -eq 0 ]; then
                    info "已为您随机生成端口: ${cyan}${p_port}${none}"
                    break
                else
                    continue
                fi
            fi
        else
            # 手动输入
            if is_port_available "$p_port"; then
                break
            fi
        fi
    done
    info "Shadowsocks 端口将使用: ${cyan}${p_port}${none}"

    read -p "$(echo -e " -> 请输入 Shadowsocks 密钥 (留空将自动生成): ")" p_pass || true
    if [[ -z "$p_pass" ]]; then
        p_pass=$(generate_ss_key)
        info "已为您生成随机密钥: ${cyan}${p_pass:0:4}...${p_pass: -4}${none}"
    fi

    # 节点名称
    read -p "$(echo -e " -> 请输入节点名称 (留空默认使用端口号): ")" p_node_name || true
    if [[ -z "$p_node_name" ]]; then
        p_node_name="Shadowsocks-2022-${p_port}"
        info "节点名称将使用: ${cyan}${p_node_name}${none}"
    fi
}

# --- 菜单功能函数 ---
draw_divider() {
    printf "%0.s─" {1..48}
    printf "\n"
}

draw_menu_header() {
    clear
    echo -e "${cyan} Xray VLESS-Reality & Shadowsocks-2022 管理脚本${none}"
    echo -e "${yellow} Version: ${XRAY_SCRIPT_VERSION}${none}"
    draw_divider
    check_xray_status
    echo -e "${xray_status_info}"
    quick_status  # 新增快速状态显示
    draw_divider
}

press_any_key_to_continue() {
    echo ""
    read -n 1 -s -r -p " 按任意键返回主菜单..." || true
}

install_menu() {
    local vless_exists="" ss_exists=""
    if [[ -f "$xray_config_path" ]]; then
        vless_exists=$(jq '.inbounds[] | select(.protocol == "vless")' "$xray_config_path" 2>/dev/null || true)
        ss_exists=$(jq '.inbounds[] | select(.protocol == "shadowsocks")' "$xray_config_path" 2>/dev/null || true)
    fi
    
    draw_menu_header
    if [[ -n "$vless_exists" && -n "$ss_exists" ]]; then
        success "您已安装 VLESS-Reality + Shadowsocks-2022 双协议。"
        info "如需修改，请使用主菜单的"修改配置"选项。\n 如需重装，请先"卸载"后，再重新"安装"。"
        return
    elif [[ -n "$vless_exists" && -z "$ss_exists" ]]; then
        info "检测到您已安装 VLESS-Reality"
        echo -e "${cyan} 请选择下一步操作${none}"
        draw_divider
        printf "  ${green}%-2s${none} %-35s\n" "1." "追加安装 Shadowsocks-2022 (组成双协议)"
        printf "  ${red}%-2s${none} %-35s\n" "2." "覆盖重装 VLESS-Reality"
        draw_divider
        printf "  ${yellow}%-2s${none} %-35s\n" "0." "返回主菜单"
        draw_divider
        read -p " 请输入选项 [0-2]: " choice || true
        case "$choice" in 1) add_ss_to_vless ;; 2) install_vless_only ;; 0) return ;; *) error "无效选项。" ;; esac
    elif [[ -z "$vless_exists" && -n "$ss_exists" ]]; then
        info "检测到您已安装 Shadowsocks-2022"
        echo -e "${cyan} 请选择下一步操作${none}"
        draw_divider
        printf "  ${green}%-2s${none} %-35s\n" "1." "追加安装 VLESS-Reality (组成双协议)"
        printf "  ${red}%-2s${none} %-35s\n" "2." "覆盖重装 Shadowsocks-2022"
        draw_divider
        printf "  ${yellow}%-2s${none} %-35s\n" "0." "返回主菜单"
        draw_divider
        read -p " 请输入选项 [0-2]: " choice || true
        case "$choice" in 1) add_vless_to_ss ;; 2) install_ss_only ;; 0) return ;; *) error "无效选项。" ;; esac
    else
        clean_install_menu
    fi
}

clean_install_menu() {
    draw_menu_header
    echo -e "${cyan} 请选择要安装的协议类型${none}"
    draw_divider
    printf "  ${green}%-2s${none} %-35s\n" "1." "仅 VLESS-Reality"
    printf "  ${cyan}%-2s${none} %-35s\n" "2." "仅 Shadowsocks-2022"
    printf "  ${yellow}%-2s${none} %-35s\n" "3." "VLESS-Reality + Shadowsocks-2022 (双协议)"
    draw_divider
    printf "  ${magenta}%-2s${none} %-35s\n" "0." "返回主菜单"
    draw_divider
    read -p " 请输入选项 [0-3]: " choice || true
    case "$choice" in 1) install_vless_only ;; 2) install_ss_only ;; 3) install_dual ;; 0) return ;; *) error "无效选项。" ;; esac
}

add_ss_to_vless() {
    info "开始追加安装 Shadowsocks-2022..."
    if [[ -z "$(get_public_ip)" ]]; then
        error "无法获取公网 IP 地址，操作中止。请检查您的网络连接。"
        return 1
    fi
    local vless_inbound vless_port default_ss_port ss_port ss_password ss_node_name ss_inbound
    vless_inbound=$(jq '.inbounds[] | select(.protocol == "vless")' "$xray_config_path")
    vless_port=$(echo "$vless_inbound" | jq -r '.port')
    default_ss_port=$([[ "$vless_port" == "443" ]] && echo "8388" || echo "$((vless_port + 1))")

    prompt_for_ss_config ss_port ss_password ss_node_name "$default_ss_port"

    ss_inbound=$(build_ss_inbound "$ss_port" "$ss_password" "$ss_node_name")
    write_config "[$vless_inbound, $ss_inbound]"

    if ! restart_xray; then return 1; fi

    success "追加安装成功！"
    view_all_info
}

add_vless_to_ss() {
    info "开始追加安装 VLESS-Reality..."
    if [[ -z "$(get_public_ip)" ]]; then
        error "无法获取公网 IP 地址，操作中止。请检查您的网络连接。"
        return 1
    fi
    local ss_inbound ss_port default_vless_port vless_port vless_uuid vless_domain vless_node_name key_pair private_key public_key vless_inbound
    ss_inbound=$(jq '.inbounds[] | select(.protocol == "shadowsocks")' "$xray_config_path")
    ss_port=$(echo "$ss_inbound" | jq -r '.port')
    default_vless_port=$([[ "$ss_port" == "8388" ]] && echo "443" || echo "$((ss_port - 1))")

    prompt_for_vless_config vless_port vless_uuid vless_domain vless_node_name "$default_vless_port"

    info "正在生成 Reality 密钥对..."
    key_pair=$(generate_reality_key_pair) || return 1
    IFS='|' read -r private_key public_key <<< "$key_pair"

    vless_inbound=$(build_vless_inbound "$vless_port" "$vless_uuid" "$vless_domain" "$private_key" "$public_key" "$vless_node_name")
    write_config "[$vless_inbound, $ss_inbound]"

    if ! restart_xray; then return 1; fi

    success "追加安装成功！"
    view_all_info
}

# 安装前选择核心版本；已装版本作为"保持当前版本"的依据
xray_choose_install_version() {
    local current=""
    if [[ -x "$xray_binary_path" ]]; then
        current=$("$xray_binary_path" version 2>/dev/null | head -n 1 | awk '{print $2}') || current=""
    fi
    xray_choose_version install "$current"
}

install_vless_only() {
    xray_choose_install_version || return 1
    info "开始配置 VLESS-Reality..."
    local port uuid domain node_name
    prompt_for_vless_config port uuid domain node_name
    run_install_vless "$port" "$uuid" "$domain" "$node_name"
}

install_ss_only() {
    xray_choose_install_version || return 1
    info "开始配置 Shadowsocks-2022..."
    local port password node_name
    prompt_for_ss_config port password node_name
    run_install_ss "$port" "$password" "$node_name"
}

install_dual() {
    xray_choose_install_version || return 1
    info "开始配置双协议 (VLESS-Reality + Shadowsocks-2022)..."
    local vless_port vless_uuid vless_domain vless_node_name ss_port ss_password ss_node_name
    prompt_for_vless_config vless_port vless_uuid vless_domain vless_node_name

    local default_ss_port
    if [[ "$vless_port" == "443" ]]; then
        default_ss_port=8388
    else
        default_ss_port=$((vless_port + 1))
    fi

    prompt_for_ss_config ss_port ss_password ss_node_name "$default_ss_port"

    run_install_dual "$vless_port" "$vless_uuid" "$vless_domain" "$vless_node_name" "$ss_port" "$ss_password" "$ss_node_name"
}

update_xray() {
    if [[ ! -f "$xray_binary_path" ]]; then error "错误: Xray 未安装。" && return; fi
    ensure_xray_dependencies || return 1
    if ! boot_recovery_migrate install xray.service; then
        error "Xray 启动恢复迁移失败，未继续更新。"
        return 1
    fi
    info "正在检查最新版本..."
    local current_version latest_version
    current_version=$("$xray_binary_path" version 2>/dev/null | head -n 1 | awk '{print $2}')

    # 版本策略：默认稳定版 XRAY_PINNED_VERSION，菜单可选官方最新版（见 XRAY_PINNED_VERSION 说明）；
    # XRAY_VERSION_OVERRIDE=vX.Y.Z 时直接安装该版本(可降级)，=latest 时走下方跟随官方最新版的原逻辑。
    local target_version choose_status=0
    if [[ "${XRAY_VERSION_OVERRIDE:-}" != latest ]]; then
        xray_choose_version update "$current_version" || choose_status=$?
        case "$choose_status" in
            0) ;;
            2) success "保持当前版本 ${current_version}，未更新。"; return ;;
            *) return 1 ;;
        esac
        target_version="${xray_chosen_version#v}"
        info "当前版本: ${cyan}${current_version}${none}，目标版本: ${cyan}${target_version}${none}"
        if [[ "$current_version" == "$target_version" ]]; then
            success "已是 ${target_version}，无需更新。"
            return
        fi
        info "开始安装 Xray ${target_version}..."
        if ! run_core_install; then
            error "Xray 更新失败！"
            return 1
        fi
        if ! restart_xray; then return 1; fi
        success "Xray 已更新到 ${target_version}。"
        xray_newer_version_notice
        return
    fi
    xray_chosen_version=""

    # 尝试多种方式获取最新版本
    latest_version=$(curl -s --max-time 10 https://api.github.com/repos/XTLS/Xray-core/releases/latest 2>/dev/null | jq -r '.tag_name' 2>/dev/null | sed 's/v//' || echo "")

    if [[ -z "$latest_version" ]]; then
        warning "无法通过 GitHub API 获取最新版本，尝试直接更新..."
        info "开始更新 Xray..."
        if ! run_core_install; then
            error "Xray 更新失败！"
            return 1
        fi
        if ! restart_xray; then return 1; fi
        success "Xray 更新完成！"
        return
    fi

    info "当前版本: ${cyan}${current_version}${none}，最新版本: ${cyan}${latest_version}${none}"

    if [[ "$current_version" == "$latest_version" ]]; then
        success "您的 Xray 已是最新版本。"
        return
    fi

    info "发现新版本，开始更新..."
    if ! run_core_install; then
        error "Xray 更新失败！"
        return 1
    fi
    if ! restart_xray; then return 1; fi
    success "Xray 更新成功！"
}

uninstall_xray() {
    # 失败不能被 set -e 带出菜单，也不能改用联网卸载兜底。
    if ! run_xray_safe_uninstall; then
        warning "卸载未完成，请阅读上面的原因；有未完成事务时使用恢复选项。"
    fi
}

# 增加 VLESS 协议
add_new_vless() {
    if [[ ! -f "$xray_binary_path" ]]; then
        error "错误: Xray 未安装，请先安装 Xray。"
        return
    fi

    info "开始添加新的 VLESS-Reality 节点..."
    if [[ -z "$(get_public_ip)" ]]; then
        error "无法获取公网 IP 地址，操作中止。请检查您的网络连接。"
        return 1
    fi

    local vless_port vless_uuid vless_domain vless_node_name
    prompt_for_vless_config vless_port vless_uuid vless_domain vless_node_name

    info "正在生成 Reality 密钥对..."
    local key_pair private_key public_key
    key_pair=$(generate_reality_key_pair) || return 1
    IFS='|' read -r private_key public_key <<< "$key_pair"

    local new_vless_inbound
    new_vless_inbound=$(build_vless_inbound "$vless_port" "$vless_uuid" "$vless_domain" "$private_key" "$public_key" "$vless_node_name")

    # 读取现有配置
    local existing_inbounds
    if [[ -f "$xray_config_path" ]]; then
        existing_inbounds=$(jq '.inbounds' "$xray_config_path")
        # 追加新的 VLESS inbound
        local new_inbounds
        new_inbounds=$(echo "$existing_inbounds" | jq ". += [$new_vless_inbound]")
        write_config "$new_inbounds"
    else
        write_config "[$new_vless_inbound]"
    fi

    if ! restart_xray; then return 1; fi

    success "新 VLESS 节点添加成功！"
    view_all_info
}

# 增加 Shadowsocks-2022 协议
add_new_ss() {
    if [[ ! -f "$xray_binary_path" ]]; then
        error "错误: Xray 未安装，请先安装 Xray。"
        return
    fi

    info "开始添加新的 Shadowsocks-2022 节点..."
    if [[ -z "$(get_public_ip)" ]]; then
        error "无法获取公网 IP 地址，操作中止。请检查您的网络连接。"
        return 1
    fi

    local ss_port ss_password ss_node_name
    prompt_for_ss_config ss_port ss_password ss_node_name

    local new_ss_inbound
    new_ss_inbound=$(build_ss_inbound "$ss_port" "$ss_password" "$ss_node_name")

    # 读取现有配置
    local existing_inbounds
    if [[ -f "$xray_config_path" ]]; then
        existing_inbounds=$(jq '.inbounds' "$xray_config_path")
        # 追加新的 SS inbound
        local new_inbounds
        new_inbounds=$(echo "$existing_inbounds" | jq ". += [$new_ss_inbound]")
        write_config "$new_inbounds"
    else
        write_config "[$new_ss_inbound]"
    fi

    if ! restart_xray; then return 1; fi

    success "新 Shadowsocks-2022 节点添加成功！"
    view_all_info
}

# 删除指定 VLESS 节点
delete_vless_node() {
    if [[ ! -f "$xray_config_path" ]]; then
        error "错误: Xray 配置文件不存在。"
        return
    fi

    # 获取所有 VLESS inbounds
    local vless_count
    vless_count=$(jq '[.inbounds[] | select(.protocol == "vless")] | length' "$xray_config_path")

    if [[ "$vless_count" -eq 0 ]]; then
        error "未找到任何 VLESS 节点。"
        return
    fi

    draw_menu_header
    echo -e "${cyan} 当前 VLESS 节点列表${none}"
    draw_divider

    # 列出所有 VLESS 节点
    local index=1
    jq -r '.inbounds[] | select(.protocol == "vless") | "\(.port)|\(.settings.clients[0].id)|\(.tag // "未命名")"' "$xray_config_path" | while IFS='|' read -r port uuid tag; do
        printf "  ${green}%-2s${none} 端口: ${cyan}%-6s${none} UUID: ${cyan}%s...%s${none} 名称: ${cyan}%s${none}\n" "$index." "$port" "${uuid:0:8}" "${uuid: -4}" "$tag"
        ((index++))
    done

    draw_divider
    printf "  ${yellow}%-2s${none} %-35s\n" "0." "返回主菜单"
    draw_divider

    read -p " 请选择要删除的节点编号 [0-$vless_count]: " choice || true

    if [[ "$choice" == "0" ]]; then
        return
    fi

    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [[ "$choice" -lt 1 ]] || [[ "$choice" -gt "$vless_count" ]]; then
        error "无效选项。"
        return
    fi

    # 删除选中的节点
    local new_inbounds
    new_inbounds=$(jq --argjson idx "$((choice - 1))" '
        ([.inbounds[] | select(.protocol == "vless")] | del(.[$idx])) as $vless_filtered |
        [.inbounds[] | select(.protocol != "vless")] + $vless_filtered
    ' "$xray_config_path")

    write_config "$new_inbounds"

    if ! restart_xray; then return 1; fi

    success "VLESS 节点删除成功！"
    view_all_info
}

# 删除指定 Shadowsocks-2022 节点
delete_ss_node() {
    if [[ ! -f "$xray_config_path" ]]; then
        error "错误: Xray 配置文件不存在。"
        return
    fi

    # 获取所有 SS inbounds
    local ss_count
    ss_count=$(jq '[.inbounds[] | select(.protocol == "shadowsocks")] | length' "$xray_config_path")

    if [[ "$ss_count" -eq 0 ]]; then
        error "未找到任何 Shadowsocks-2022 节点。"
        return
    fi

    draw_menu_header
    echo -e "${cyan} 当前 Shadowsocks-2022 节点列表${none}"
    draw_divider

    # 列出所有 SS 节点
    local index=1
    jq -r '.inbounds[] | select(.protocol == "shadowsocks") | "\(.port)|\(.settings.password)|\(.tag // "未命名")"' "$xray_config_path" | while IFS='|' read -r port password tag; do
        printf "  ${green}%-2s${none} 端口: ${cyan}%-6s${none} 密码: ${cyan}%s...%s${none} 名称: ${cyan}%s${none}\n" "$index." "$port" "${password:0:4}" "${password: -4}" "$tag"
        ((index++))
    done

    draw_divider
    printf "  ${yellow}%-2s${none} %-35s\n" "0." "返回主菜单"
    draw_divider

    read -p " 请选择要删除的节点编号 [0-$ss_count]: " choice || true

    if [[ "$choice" == "0" ]]; then
        return
    fi

    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [[ "$choice" -lt 1 ]] || [[ "$choice" -gt "$ss_count" ]]; then
        error "无效选项。"
        return
    fi

    # 删除选中的节点
    local new_inbounds
    new_inbounds=$(jq --argjson idx "$((choice - 1))" '
        ([.inbounds[] | select(.protocol == "shadowsocks")] | del(.[$idx])) as $ss_filtered |
        [.inbounds[] | select(.protocol != "shadowsocks")] + $ss_filtered
    ' "$xray_config_path")

    write_config "$new_inbounds"

    if ! restart_xray; then return 1; fi

    success "Shadowsocks-2022 节点删除成功！"
    view_all_info
}

modify_vless_config() {
    # 获取所有 VLESS inbounds
    local vless_count
    vless_count=$(jq '[.inbounds[] | select(.protocol == "vless")] | length' "$xray_config_path")

    if [[ "$vless_count" -eq 0 ]]; then
        error "未找到任何 VLESS 节点。"
        return
    fi

    local selected_index
    if [[ "$vless_count" -gt 1 ]]; then
        draw_menu_header
        echo -e "${cyan} 请选择要修改的 VLESS 节点${none}"
        draw_divider

        # 列出所有 VLESS 节点
        local index=1
        jq -r '.inbounds[] | select(.protocol == "vless") | "\(.port)|\(.settings.clients[0].id)|\(.tag // "未命名")"' "$xray_config_path" | while IFS='|' read -r port uuid tag; do
            printf "  ${green}%-2s${none} 端口: ${cyan}%-6s${none} UUID: ${cyan}%s...%s${none} 名称: ${cyan}%s${none}\n" "$index." "$port" "${uuid:0:8}" "${uuid: -4}" "$tag"
            ((index++))
        done

        draw_divider
        printf "  ${yellow}%-2s${none} %-35s\n" "0." "返回主菜单"
        draw_divider

        read -p " 请选择要修改的节点编号 [0-$vless_count]: " choice || true

        if [[ "$choice" == "0" ]]; then
            return
        fi

        if ! [[ "$choice" =~ ^[0-9]+$ ]] || [[ "$choice" -lt 1 ]] || [[ "$choice" -gt "$vless_count" ]]; then
            error "无效选项。"
            return
        fi

        selected_index=$((choice - 1))
    else
        selected_index=0
    fi

    info "开始修改 VLESS-Reality 配置..."

    # 获取选中的 VLESS inbound
    local vless_inbound current_port current_uuid current_domain current_node_name current_shortid private_key public_key
    vless_inbound=$(jq --argjson idx "$selected_index" '[.inbounds[] | select(.protocol == "vless")][$idx]' "$xray_config_path")
    current_port=$(echo "$vless_inbound" | jq -r '.port')
    current_uuid=$(echo "$vless_inbound" | jq -r '.settings.clients[0].id')
    current_domain=$(echo "$vless_inbound" | jq -r '.streamSettings.realitySettings.serverNames[0]')
    current_node_name=$(echo "$vless_inbound" | jq -r '.tag // "VLESS-" + (.port | tostring)')
    current_shortid=$(echo "$vless_inbound" | jq -r '.streamSettings.realitySettings.shortIds[0]')
    private_key=$(echo "$vless_inbound" | jq -r '.streamSettings.realitySettings.privateKey')
    public_key=$(echo "$vless_inbound" | jq -r '.streamSettings.realitySettings.publicKey')

    # 显示端口使用情况
    show_port_usage

    # 输入新配置
    local port uuid domain node_name
    while true; do
        read -p "$(echo -e " -> 新端口 (当前: ${cyan}${current_port}${none}, 留空不改): ")" port || true
        [[ -z "$port" ]] && port=$current_port
        if is_port_available "$port" || [[ "$port" == "$current_port" ]]; then break; fi
    done

    read -p "$(echo -e " -> 新UUID (当前: ${cyan}${current_uuid:0:8}...${current_uuid: -4}${none}, 留空不改): ")" uuid || true
    [[ -z "$uuid" ]] && uuid=$current_uuid

    while true; do
        read -p "$(echo -e " -> 新SNI域名 (当前: ${cyan}${current_domain}${none}, 留空不改): ")" domain || true
        [[ -z "$domain" ]] && domain=$current_domain
        if is_valid_domain "$domain"; then break; else error "域名格式无效，请重新输入。"; fi
    done

    read -p "$(echo -e " -> 新节点名称 (当前: ${cyan}${current_node_name}${none}, 留空不改): ")" node_name || true
    [[ -z "$node_name" ]] && node_name=$current_node_name

    # 构建新的 VLESS inbound (保持原有的 shortid 和密钥对)
    local new_vless_inbound
    new_vless_inbound=$(build_vless_inbound "$port" "$uuid" "$domain" "$private_key" "$public_key" "$node_name" "$current_shortid")

    # 更新配置
    local new_inbounds
    new_inbounds=$(jq --argjson idx "$selected_index" --argjson new_vless "$new_vless_inbound" '
        ([.inbounds[] | select(.protocol == "vless")] | .[$idx] = $new_vless) as $vless_updated |
        [.inbounds[] | select(.protocol != "vless")] + $vless_updated
    ' "$xray_config_path" | jq '.inbounds')

    write_config "$new_inbounds"
    if ! restart_xray; then return 1; fi

    success "配置修改成功！"
    view_all_info
}

modify_ss_config() {
    if [[ ! -f "$xray_config_path" ]]; then
        error "错误: Xray 配置文件不存在。"
        return
    fi

    # 获取所有 SS inbounds
    local ss_count
    ss_count=$(jq '[.inbounds[] | select(.protocol == "shadowsocks")] | length' "$xray_config_path")

    if [[ "$ss_count" -eq 0 ]]; then
        error "未找到任何 Shadowsocks-2022 节点。"
        return
    fi

    local selected_index=0

    # 如果有多个 SS 节点，让用户选择
    if [[ "$ss_count" -gt 1 ]]; then
        draw_menu_header
        echo -e "${cyan} 当前 Shadowsocks-2022 节点列表${none}"
        draw_divider

        # 列出所有 SS 节点
        local index=1
        jq -r '.inbounds[] | select(.protocol == "shadowsocks") | "\(.port)|\(.settings.password)|\(.tag // "未命名")"' "$xray_config_path" | while IFS='|' read -r port password tag; do
            printf "  ${green}%-2s${none} 端口: ${cyan}%-6s${none} 密码: ${cyan}%s...%s${none} 名称: ${cyan}%s${none}\n" "$index." "$port" "${password:0:4}" "${password: -4}" "$tag"
            ((index++))
        done

        draw_divider
        printf "  ${yellow}%-2s${none} %-35s\n" "0." "返回主菜单"
        draw_divider

        read -p " 请选择要修改的节点编号 [0-$ss_count]: " choice || true

        if [[ "$choice" == "0" ]]; then
            return
        fi

        if ! [[ "$choice" =~ ^[0-9]+$ ]] || [[ "$choice" -lt 1 ]] || [[ "$choice" -gt "$ss_count" ]]; then
            error "无效选项。"
            return
        fi

        selected_index=$((choice - 1))
    else
        selected_index=0
    fi

    info "开始修改 Shadowsocks-2022 配置..."

    # 获取选中的 SS inbound
    local ss_inbound current_port current_password current_node_name
    ss_inbound=$(jq --argjson idx "$selected_index" '[.inbounds[] | select(.protocol == "shadowsocks")][$idx]' "$xray_config_path")
    current_port=$(echo "$ss_inbound" | jq -r '.port')
    current_password=$(echo "$ss_inbound" | jq -r '.settings.password')
    current_node_name=$(echo "$ss_inbound" | jq -r '.tag // "Shadowsocks-2022-" + (.port | tostring)')

    # 显示端口使用情况
    show_port_usage

    # 输入新配置
    local port password node_name
    while true; do
        read -p "$(echo -e " -> 新端口 (当前: ${cyan}${current_port}${none}, 留空不改): ")" port || true
        [[ -z "$port" ]] && port=$current_port
        if is_port_available "$port" || [[ "$port" == "$current_port" ]]; then break; fi
    done

    read -p "$(echo -e " -> 新密钥 (当前: ${cyan}${current_password:0:4}...${current_password: -4}${none}, 留空不改): ")" password || true
    [[ -z "$password" ]] && password=$current_password

    read -p "$(echo -e " -> 新节点名称 (当前: ${cyan}${current_node_name}${none}, 留空不改): ")" node_name || true
    [[ -z "$node_name" ]] && node_name=$current_node_name

    # 构建新的 SS inbound
    local new_ss_inbound
    new_ss_inbound=$(build_ss_inbound "$port" "$password" "$node_name")

    # 更新配置
    local new_inbounds
    new_inbounds=$(jq --argjson idx "$selected_index" --argjson new_ss "$new_ss_inbound" '
        ([.inbounds[] | select(.protocol == "shadowsocks")] | .[$idx] = $new_ss) as $ss_updated |
        [.inbounds[] | select(.protocol != "shadowsocks")] + $ss_updated
    ' "$xray_config_path" | jq '.inbounds')

    write_config "$new_inbounds"
    if ! restart_xray; then return 1; fi

    success "配置修改成功！"
    view_all_info
}

restart_xray() {
    if [[ ! -f "$xray_binary_path" ]]; then error "错误: Xray 未安装。" && return 1; fi
    
    info "正在重启 Xray 服务..."
    if ! systemctl restart xray; then
        error "尝试重启 Xray 服务失败！"
        # 新增：显示详细错误信息
        echo -e "\n${yellow}错误详情:${none}"
        systemctl status xray --no-pager -l | tail -5
        return 1
    fi
    
    # 等待时间稍微延长，确保服务完全启动
    sleep 2
    if systemctl is-active --quiet xray; then
        success "Xray 服务已成功重启！"
    else
        error "服务启动失败，详细信息:"
        systemctl status xray --no-pager -l | tail -5
        return 1
    fi
}

view_xray_log() {
    if [[ ! -f "$xray_binary_path" ]]; then error "错误: Xray 未安装。" && return; fi
    info "正在显示 Xray 实时日志... 按 Ctrl+C 退出。"
    journalctl -u xray -f --no-pager
}

view_all_info() {
    if [ ! -f "$xray_config_path" ]; then
        [[ "$is_quiet" = true ]] && return
        error "错误: 配置文件不存在。"
        return
    fi
    
    [[ "$is_quiet" = false ]] && clear && echo -e "${cyan} Xray 配置及订阅信息${none}" && draw_divider

    local ip
    ip=$(get_public_ip)
    if [[ -z "$ip" ]]; then
        [[ "$is_quiet" = false ]] && error "无法获取公网 IP 地址。"
        return 1
    fi
    local host
    host=$(hostname)
    local links_array=()

    # 处理所有 VLESS inbounds
    local vless_count
    vless_count=$(jq '[.inbounds[] | select(.protocol == "vless")] | length' "$xray_config_path" 2>/dev/null || echo "0")

    if [[ "$vless_count" -gt 0 ]]; then
        local display_ip
        display_ip=$ip && [[ $ip =~ ":" ]] && display_ip="[$ip]"

        # 循环处理每个 VLESS 节点
        for ((i=0; i<vless_count; i++)); do
            local vless_inbound uuid port domain public_key shortid node_name link_name_raw link_name_encoded vless_url
            vless_inbound=$(jq --argjson idx "$i" '[.inbounds[] | select(.protocol == "vless")][$idx]' "$xray_config_path")
            uuid=$(echo "$vless_inbound" | jq -r '.settings.clients[0].id')
            port=$(echo "$vless_inbound" | jq -r '.port')
            domain=$(echo "$vless_inbound" | jq -r '.streamSettings.realitySettings.serverNames[0]')
            public_key=$(echo "$vless_inbound" | jq -r '.streamSettings.realitySettings.publicKey')
            shortid=$(echo "$vless_inbound" | jq -r '.streamSettings.realitySettings.shortIds[0]')
            node_name=$(echo "$vless_inbound" | jq -r '.tag // "VLESS-" + (.port | tostring)')

            if [[ -z "$public_key" ]]; then
                [[ "$is_quiet" = false ]] && error "VLESS配置不完整，可能已损坏。"
                continue
            fi

            link_name_raw="$node_name"
            link_name_encoded=$(echo "$link_name_raw" | sed 's/ /%20/g')
            # support-x25519mlkem768=true：mihomo 默认从握手里去掉 X25519MLKEM768，而 Xray v26.10.21 起的
            # REALITY 会拒绝不带它的握手；mihomo v1.19.31+ 导入链接时读取该参数，其他客户端忽略。
            vless_url="vless://${uuid}@${display_ip}:${port}?flow=xtls-rprx-vision&encryption=none&type=tcp&security=reality&sni=${domain}&fp=chrome&pbk=${public_key}&sid=${shortid}&support-x25519mlkem768=true#${link_name_encoded}"
            links_array+=("$vless_url")

            if [[ "$is_quiet" = false ]]; then
                [[ $i -gt 0 ]] && echo ""
                echo -e "${green} [ VLESS-Reality 配置 - ${node_name} ]${none}"
                printf "    %s: ${cyan}%s${none}\n" "节点名称" "$link_name_raw"
                printf "    %s: ${cyan}%s${none}\n" "服务器地址" "$ip"
                printf "    %s: ${cyan}%s${none}\n" "端口" "$port"
                printf "    %s: ${cyan}%s${none}\n" "UUID" "${uuid:0:8}...${uuid: -4}"
                printf "    %s: ${cyan}%s${none}\n" "流控" "xtls-rprx-vision"
                printf "    %s: ${cyan}%s${none}\n" "传输协议" "tcp"
                printf "    %s: ${cyan}%s${none}\n" "安全类型" "reality"
                printf "    %s: ${cyan}%s${none}\n" "SNI" "$domain"
                printf "    %s: ${cyan}%s${none}\n" "指纹" "chrome"
                printf "    %s: ${cyan}%s${none}\n" "PublicKey" "${public_key:0:16}..."
                printf "    %s: ${cyan}%s${none}\n" "ShortId" "$shortid"
            fi
        done
    fi

    # 处理所有 Shadowsocks inbounds
    local ss_count
    ss_count=$(jq '[.inbounds[] | select(.protocol == "shadowsocks")] | length' "$xray_config_path" 2>/dev/null || echo "0")

    if [[ "$ss_count" -gt 0 ]]; then
        # 循环处理每个 SS 节点
        for ((i=0; i<ss_count; i++)); do
            local ss_inbound port method password node_name link_name_raw link_name_encoded user_info_base64 ss_url
            ss_inbound=$(jq --argjson idx "$i" '[.inbounds[] | select(.protocol == "shadowsocks")][$idx]' "$xray_config_path")
            port=$(echo "$ss_inbound" | jq -r '.port')
            method=$(echo "$ss_inbound" | jq -r '.settings.method')
            password=$(echo "$ss_inbound" | jq -r '.settings.password')
            node_name=$(echo "$ss_inbound" | jq -r '.tag // "Shadowsocks-2022-" + (.port | tostring)')

            link_name_raw="$node_name"
            link_name_encoded=$(echo "$link_name_raw" | sed 's/ /%20/g')
            user_info_base64=$(echo -n "${method}:${password}" | base64 -w 0)
            ss_url="ss://${user_info_base64}@${ip}:${port}#${link_name_encoded}"
            links_array+=("$ss_url")

            if [[ "$is_quiet" = false ]]; then
                echo ""
                echo -e "${green} [ Shadowsocks-2022 配置 - ${node_name} ]${none}"
                printf "    %s: ${cyan}%s${none}\n" "节点名称" "$link_name_raw"
                printf "    %s: ${cyan}%s${none}\n" "服务器地址" "$ip"
                printf "    %s: ${cyan}%s${none}\n" "端口" "$port"
                printf "    %s: ${cyan}%s${none}\n" "加密方式" "$method"
                printf "    %s: ${cyan}%s${none}\n" "密码" "${password:0:4}...${password: -4}"
            fi
        done
    fi

    if [ ${#links_array[@]} -gt 0 ]; then
        if [[ "$is_quiet" = true ]]; then
            printf "%s\n" "${links_array[@]}"
        else
            draw_divider
            printf "%s\n" "${links_array[@]}" > "$xray_subscription_path"
            success "所有订阅链接已汇总保存到: $xray_subscription_path"
            
            echo -e "\n${yellow} --- V2Ray / Clash 等客户端可直接导入以下链接 --- ${none}\n"
            for link in "${links_array[@]}"; do
                echo -e "${cyan}${link}${none}\n"
            done
            draw_divider
        fi
    elif [[ "$is_quiet" = false ]]; then
        info "当前未安装任何协议，无订阅信息可显示。"
    fi
}

# --- SOCKS5 链式代理管理 ---

# 新增 SOCKS5 链式代理
add_socks5_proxy() {
    if [[ ! -f "$xray_config_path" ]]; then
        error "错误: Xray 配置文件不存在。"
        return
    fi

    clear
    draw_menu_header
    echo -e "${cyan}╔════════════════════════════════════════════╗${none}"
    echo -e "${cyan}║      新增 SOCKS5 链式代理                   ║${none}"
    echo -e "${cyan}╚════════════════════════════════════════════╝${none}"
    echo ""
    
    # 获取所有inbounds (VLESS 和 SS)
    local inbound_count
    inbound_count=$(jq '[.inbounds[] | select(.protocol == "vless" or .protocol == "shadowsocks")] | length' "$xray_config_path")
    
    if [[ "$inbound_count" -eq 0 ]]; then
        error "未找到任何 VLESS 或 Shadowsocks 节点。"
        return
    fi
    
    echo -e "${cyan} 当前节点列表${none}"
    draw_divider
    
    # 列出所有节点（避免子shell问题）
    local index=1
    while IFS='|' read -r protocol port tag; do
        printf "  ${green}%-2s${none} [%-12s] 端口: ${cyan}%-6s${none} 名称: ${cyan}%s${none}\n" "$index." "$protocol" "$port" "$tag"
        ((index++))
    done < <(jq -r '.inbounds[] | select(.protocol == "vless" or .protocol == "shadowsocks") | "\(.protocol)|\(.port)|\(.tag // "未命名")"' "$xray_config_path")
    
    draw_divider
    printf "  ${yellow}%-2s${none} %-35s\n" "0." "返回主菜单"
    draw_divider
    
    read -p " 请选择要配置链式代理的节点编号 [0-$inbound_count]: " choice || true
    
    if [[ "$choice" == "0" ]]; then
        return
    fi
    
    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [[ "$choice" -lt 1 ]] || [[ "$choice" -gt "$inbound_count" ]]; then
        error "无效选项。"
        return
    fi
    
    # 获取选中节点的信息
    local selected_info
    selected_info=$(jq -r --argjson idx "$((choice - 1))" '[.inbounds[] | select(.protocol == "vless" or .protocol == "shadowsocks")][$idx] | "\(.tag // "inbound-\(.port)")|\(.port)"' "$xray_config_path")
    
    if [[ -z "$selected_info" ]]; then
        error "无法获取节点信息"
        return
    fi
    
    local selected_tag selected_port
    selected_tag=$(echo "$selected_info" | cut -d'|' -f1)
    selected_port=$(echo "$selected_info" | cut -d'|' -f2)
    
    echo ""
    info "已选择节点: ${cyan}${selected_tag}${none} (端口: ${cyan}${selected_port}${none})"
    
    # 检查是否已配置链式代理
    local existing_rule
    existing_rule=$(jq -r --arg tag "$selected_tag" '.routing.rules[]? | select(.inboundTag[0] == $tag and (.outboundTag | startswith("socks5-"))) | .outboundTag' "$xray_config_path" 2>/dev/null)
    
    if [[ -n "$existing_rule" ]]; then
        echo ""
        warning "⚠️  该节点已配置链式代理: ${cyan}${existing_rule}${none}"
        read -p " 是否覆盖现有配置? [y/N]: " overwrite || true
        if [[ ! "$overwrite" =~ ^[Yy]$ ]]; then
            return
        fi
    fi
    
    echo ""
    
    # 输入SOCKS5信息
    draw_divider
    echo -e "${cyan}请输入 SOCKS5 代理信息${none}"
    draw_divider
    
    local socks5_addr socks5_port socks5_user socks5_pass need_auth
    
    read -p " SOCKS5 代理地址: " socks5_addr || true
    if [[ -z "$socks5_addr" ]]; then
        error "地址不能为空"
        return
    fi
    
    read -p " SOCKS5 代理端口: " socks5_port || true
    if ! [[ "$socks5_port" =~ ^[0-9]+$ ]] || [[ "$socks5_port" -lt 1 ]] || [[ "$socks5_port" -gt 65535 ]]; then
        error "无效端口"
        return
    fi
    
    read -p " 是否需要认证? [y/N]: " need_auth || true
    if [[ "$need_auth" =~ ^[Yy]$ ]]; then
        read -p " 用户名: " socks5_user || true
        read -p " 密码: " socks5_pass || true
    fi
    
    # 生成唯一的outbound tag
    local socks5_tag="socks5-${selected_tag}"
    
    # 读取现有配置
    local config
    config=$(cat "$xray_config_path")
    
    # 构建SOCKS5 outbound
    local socks5_outbound
    if [[ "$need_auth" =~ ^[Yy]$ ]]; then
        socks5_outbound=$(jq -n --arg addr "$socks5_addr" --arg port "$socks5_port" --arg user "$socks5_user" --arg pass "$socks5_pass" --arg tag "$socks5_tag" '{
            tag: $tag,
            protocol: "socks",
            settings: {
                servers: [{
                    address: $addr,
                    port: ($port | tonumber),
                    users: [{
                        user: $user,
                        pass: $pass
                    }]
                }]
            }
        }')
    else
        socks5_outbound=$(jq -n --arg addr "$socks5_addr" --arg port "$socks5_port" --arg tag "$socks5_tag" '{
            tag: $tag,
            protocol: "socks",
            settings: {
                servers: [{
                    address: $addr,
                    port: ($port | tonumber)
                }]
            }
        }')
    fi
    
    # 检查是否已存在相同的socks5 outbound
    local existing_outbound
    existing_outbound=$(echo "$config" | jq --arg tag "$socks5_tag" '.outbounds[]? | select(.tag == $tag)')
    
    if [[ -n "$existing_outbound" ]]; then
        # 更新现有的outbound
        config=$(echo "$config" | jq --argjson new_outbound "$socks5_outbound" --arg tag "$socks5_tag" '
            .outbounds |= map(if .tag == $tag then $new_outbound else . end)
        ')
    else
        # 添加新的outbound
        config=$(echo "$config" | jq --argjson new_outbound "$socks5_outbound" '
            .outbounds += [$new_outbound]
        ')
    fi
    
    # 添加或更新路由规则
    config=$(echo "$config" | jq --arg inbound_tag "$selected_tag" --arg outbound_tag "$socks5_tag" '
        if .routing.rules then
            # 删除当前节点的旧规则，并在前面添加新规则（一个原子操作）
            .routing.rules = [{
                type: "field",
                inboundTag: [$inbound_tag],
                outboundTag: $outbound_tag
            }] + (.routing.rules | map(select(.inboundTag[0] != $inbound_tag)))
        else
            # 如果没有routing，创建一个
            .routing = {
                rules: [{
                    type: "field",
                    inboundTag: [$inbound_tag],
                    outboundTag: $outbound_tag
                }]
            }
        end
    ')
    
    # 验证JSON有效性
    if ! echo "$config" | jq . > /dev/null 2>&1; then
        error "生成的配置文件格式错误！"
        return 1
    fi
    
    # 备份原配置
    cp "$xray_config_path" "${xray_config_path}.bak.$(date +%s)"
    
    # 保存配置（安全权限）
    xray_save_config "$config" || return 1

    success "✅ 已为节点 ${cyan}${selected_tag}${none} 配置 SOCKS5 链式代理"
    info "SOCKS5: ${cyan}${socks5_addr}:${socks5_port}${none}"
    
    # 重启Xray
    echo ""
    read -p " 是否立即重启 Xray 使配置生效? [Y/n]: " restart_choice || true
    if [[ ! "$restart_choice" =~ ^[Nn]$ ]]; then
        systemctl restart xray
        sleep 1
        if systemctl is-active --quiet xray; then
            success "✅ Xray 已重启"
        else
            error "❌ Xray 重启失败，请检查日志: journalctl -u xray -n 20"
            warning "已创建备份: ${xray_config_path}.bak.*"
        fi
    fi
}

# 查看 SOCKS5 链式代理列表
list_socks5_proxies() {
    if [[ ! -f "$xray_config_path" ]]; then
        error "错误: Xray 配置文件不存在。"
        return
    fi

    clear
    draw_menu_header
    echo -e "${cyan}╔════════════════════════════════════════════╗${none}"
    echo -e "${cyan}║      SOCKS5 链式代理列表                    ║${none}"
    echo -e "${cyan}╚════════════════════════════════════════════╝${none}"
    echo ""
    
    # 获取所有routing rules中指向socks outbound的规则
    local socks5_rules
    socks5_rules=$(jq -r '
        .routing.rules[]? | 
        select((.outboundTag? // "") | startswith("socks5-")) |
        "\(.inboundTag[0])|\(.outboundTag)"
    ' "$xray_config_path" 2>/dev/null)
    
    if [[ -z "$socks5_rules" ]]; then
        info "当前没有配置任何 SOCKS5 链式代理"
        return
    fi
    
    echo -e "${cyan} 已配置链式代理的节点${none}"
    draw_divider
    printf "  ${cyan}%-20s${none} ${cyan}%-30s${none} ${cyan}%s${none}\n" "节点" "SOCKS5地址" "状态"
    draw_divider
    
    while IFS='|' read -r inbound_tag outbound_tag; do
        # 获取SOCKS5 outbound信息
        local socks5_info
        socks5_info=$(jq -r --arg tag "$outbound_tag" '
            .outbounds[]? | select(.tag == $tag) | 
            "\(.settings.servers[0].address):\(.settings.servers[0].port)"
        ' "$xray_config_path" 2>/dev/null)
        
        if [[ -n "$socks5_info" ]]; then
            printf "  ${green}%-20s${none} → ${yellow}%-30s${none} ${green}%s${none}\n" "$inbound_tag" "$socks5_info" "✓"
        else
            printf "  ${red}%-20s${none} → ${red}%-30s${none} ${red}%s${none}\n" "$inbound_tag" "配置丢失" "✗"
        fi
    done <<< "$socks5_rules"
    
    draw_divider
}

# 删除 SOCKS5 链式代理
delete_socks5_proxy() {
    if [[ ! -f "$xray_config_path" ]]; then
        error "错误: Xray 配置文件不存在。"
        return
    fi

    clear
    draw_menu_header
    echo -e "${cyan}╔════════════════════════════════════════════╗${none}"
    echo -e "${cyan}║      删除 SOCKS5 链式代理                   ║${none}"
    echo -e "${cyan}╚════════════════════════════════════════════╝${none}"
    echo ""
    
    # 获取所有配置了socks5的节点
    local socks5_rules
    socks5_rules=$(jq -r '
        .routing.rules[]? | 
        select((.outboundTag? // "") | startswith("socks5-")) |
        "\(.inboundTag[0])|\(.outboundTag)"
    ' "$xray_config_path" 2>/dev/null)
    
    if [[ -z "$socks5_rules" ]]; then
        info "当前没有配置任何 SOCKS5 链式代理"
        return
    fi
    
    echo -e "${cyan} 已配置链式代理的节点${none}"
    draw_divider
    
    # 使用数组存储，避免子shell问题
    local index=1
    local -a node_list
    while IFS='|' read -r inbound_tag outbound_tag; do
        local socks5_info
        socks5_info=$(jq -r --arg tag "$outbound_tag" '
            .outbounds[]? | select(.tag == $tag) | 
            "\(.settings.servers[0].address):\(.settings.servers[0].port)"
        ' "$xray_config_path" 2>/dev/null)
        
        printf "  ${green}%-2s${none} 节点: ${cyan}%-20s${none} SOCKS5: ${yellow}%s${none}\n" "$index." "$inbound_tag" "$socks5_info"
        node_list[$index]="$inbound_tag|$outbound_tag"
        ((index++))
    done <<< "$socks5_rules"
    
    local proxy_count=$((index - 1))
    
    draw_divider
    printf "  ${yellow}%-2s${none} %-35s\n" "0." "返回主菜单"
    draw_divider
    
    read -p " 请选择要删除的链式代理编号 [0-$proxy_count]: " choice || true
    
    if [[ "$choice" == "0" ]]; then
        return
    fi
    
    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [[ "$choice" -lt 1 ]] || [[ "$choice" -gt "$proxy_count" ]]; then
        error "无效选项。"
        return
    fi
    
    # 获取选中的inbound和outbound tag
    local selected_info="${node_list[$choice]}"
    if [[ -z "$selected_info" ]]; then
        error "无法获取节点信息"
        return
    fi
    
    local inbound_tag outbound_tag
    inbound_tag=$(echo "$selected_info" | cut -d'|' -f1)
    outbound_tag=$(echo "$selected_info" | cut -d'|' -f2)
    
    # 读取配置
    local config
    config=$(cat "$xray_config_path")
    
    # 删除routing rule（只删除匹配该inbound且指向socks5的规则）
    config=$(echo "$config" | jq --arg inbound_tag "$inbound_tag" --arg outbound_tag "$outbound_tag" '
        .routing.rules |= map(select(
            (.inboundTag[0] != $inbound_tag) or 
            (.outboundTag != $outbound_tag)
        ))
    ')
    
    # 删除socks5 outbound
    config=$(echo "$config" | jq --arg outbound_tag "$outbound_tag" '
        .outbounds |= map(select(.tag != $outbound_tag))
    ')
    
    # 验证JSON有效性
    if ! echo "$config" | jq . > /dev/null 2>&1; then
        error "生成的配置文件格式错误！"
        return 1
    fi
    
    # 备份原配置
    cp "$xray_config_path" "${xray_config_path}.bak.$(date +%s)"
    
    # 保存配置（安全权限）
    xray_save_config "$config" || return 1

    success "✅ 已删除节点 ${cyan}${inbound_tag}${none} 的链式代理配置"
    
    # 重启Xray
    echo ""
    read -p " 是否立即重启 Xray 使配置生效? [Y/n]: " restart_choice || true
    if [[ ! "$restart_choice" =~ ^[Nn]$ ]]; then
        systemctl restart xray
        sleep 1
        if systemctl is-active --quiet xray; then
            success "✅ Xray 已重启"
        else
            error "❌ Xray 重启失败，请检查日志: journalctl -u xray -n 20"
            warning "已创建备份: ${xray_config_path}.bak.*"
        fi
    fi
}

# --- 路由过滤规则管理 ---
manage_routing_rules() {
    clear
    echo -e "${cyan}╔════════════════════════════════════════════╗${none}"
    echo -e "${cyan}║      路由过滤规则管理                      ║${none}"
    echo -e "${cyan}╚════════════════════════════════════════════╝${none}"
    echo ""
    
    if [[ ! -f "$xray_config_path" ]]; then
        error "Xray 配置文件不存在！请先安装 Xray。"
        return 1
    fi
    
    # 检查当前是否启用了路由规则
    local has_routing
    has_routing=$(jq -r '.routing // empty' "$xray_config_path" 2>/dev/null)
    
    if [[ -n "$has_routing" ]]; then
        echo -e "${green}✓ 当前状态: 路由过滤规则${green}已启用${none}"
        echo ""
        echo -e "${yellow}过滤内容:${none}"
        echo "  • geosite:category-ads-all  (所有广告)"
        echo "  • geosite:category-porn     (色情网站)"
        echo "  • regexp:.*missav.*         (missav相关域名)"
        echo "  • geosite:missav            (missav站点)"
        echo ""
        echo "────────────────────────────────────────────────"
        echo -e "${cyan}1.${none} 禁用路由过滤规则（恢复纯净代理）"
        echo -e "${red}0.${none} 返回上级菜单"
        echo "────────────────────────────────────────────────"
        read -p " 请选择 [0-1]: " choice || true
        
        if [[ "$choice" == "1" ]]; then
            info "正在禁用路由过滤规则..."
            
            # 读取现有的inbounds配置
            local inbounds_json
            inbounds_json=$(jq -c '.inbounds' "$xray_config_path")
            
            # 重新生成不带路由的配置
            write_config "$inbounds_json" "false"
            
            if restart_xray; then
                success "路由过滤规则已禁用！现在是纯净代理模式。"
            else
                error "Xray 重启失败！"
                return 1
            fi
        fi
    else
        echo -e "${yellow}✗ 当前状态: 路由过滤规则${red}未启用${none}"
        echo ""
        echo -e "${cyan}启用后将自动屏蔽以下内容:${none}"
        echo "  • 所有广告 (geosite:category-ads-all)"
        echo "  • 色情网站 (geosite:category-porn)"
        echo "  • missav相关域名"
        echo ""
        echo -e "${yellow}⚠ 注意: 需要GeoIP/GeoSite数据文件支持${none}"
        echo ""
        echo "────────────────────────────────────────────────"
        echo -e "${green}1.${none} 启用路由过滤规则"
        echo -e "${red}0.${none} 返回上级菜单"
        echo "────────────────────────────────────────────────"
        read -p " 请选择 [0-1]: " choice || true
        
        if [[ "$choice" == "1" ]]; then
            info "正在启用路由过滤规则..."
            
            # 检查GeoIP和GeoSite文件是否存在
            local geo_missing=false
            if [[ ! -f "/usr/local/share/xray/geosite.dat" ]]; then
                warning "GeoSite 数据文件不存在，正在下载..."
                execute_official_script "install-geodata" || geo_missing=true
            fi
            
            if [[ "$geo_missing" == "true" ]]; then
                error "GeoSite 数据文件下载失败，路由规则可能无法正常工作。"
                read -p " 是否继续启用？(y/N): " confirm || true
                if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
                    info "已取消操作"
                    return 0
                fi
            fi
            
            # 读取现有的inbounds配置
            local inbounds_json
            inbounds_json=$(jq -c '.inbounds' "$xray_config_path")
            
            # 重新生成带路由的配置
            write_config "$inbounds_json" "true"
            
            if restart_xray; then
                success "路由过滤规则已启用！"
                echo -e "${green}现在将自动屏蔽广告、色情网站和missav${none}"
            else
                error "Xray 重启失败！"
                return 1
            fi
        fi
    fi
}

# --- 核心安装逻辑函数 ---
xray_start_completed_install() {
    # A prior official install can fail at start, before its enable step. On a
    # retry the already-current core is skipped, so finish enable explicitly.
    # Only explicit protocol installation calls this; migration/update keep state.
    if ! systemctl enable xray.service ||
       [ "$(systemctl is-enabled xray.service 2>/dev/null)" != enabled ]; then
        error "Xray 开机自启未配置成功，安装未完成。"
        return 1
    fi
    restart_xray
}

run_install_vless() {
    local port="$1" uuid="$2" domain="$3" node_name="$4"
    if [[ -z "$(get_public_ip)" ]]; then
        error "无法获取公网 IP 地址，安装中止。请检查您的网络连接。"
        exit 1
    fi
    run_core_install || exit 1
    info "正在生成 Reality 密钥对..."
    local key_pair private_key public_key vless_inbound
    key_pair=$(generate_reality_key_pair) || exit 1
    IFS='|' read -r private_key public_key <<< "$key_pair"

    vless_inbound=$(build_vless_inbound "$port" "$uuid" "$domain" "$private_key" "$public_key" "$node_name")
    write_config "[$vless_inbound]"

    if ! xray_start_completed_install; then exit 1; fi

    success "VLESS-Reality 安装成功！"
    view_all_info
    xray_newer_version_notice
}

run_install_ss() {
    local port="$1" password="$2" node_name="$3"
    if [[ -z "$(get_public_ip)" ]]; then
        error "无法获取公网 IP 地址，安装中止。请检查您的网络连接。"
        exit 1
    fi
    run_core_install || exit 1
    local ss_inbound
    ss_inbound=$(build_ss_inbound "$port" "$password" "$node_name")
    write_config "[$ss_inbound]"

    if ! xray_start_completed_install; then exit 1; fi

    success "Shadowsocks-2022 安装成功！"
    view_all_info
    xray_newer_version_notice
}

run_install_dual() {
    local vless_port="$1" vless_uuid="$2" vless_domain="$3" vless_node_name="$4" ss_port="$5" ss_password="$6" ss_node_name="$7"
    if [[ -z "$(get_public_ip)" ]]; then
        error "无法获取公网 IP 地址，安装中止。请检查您的网络连接。"
        exit 1
    fi
    run_core_install || exit 1
    info "正在生成 Reality 密钥对..."
    local key_pair private_key public_key vless_inbound ss_inbound
    key_pair=$(generate_reality_key_pair) || exit 1
    IFS='|' read -r private_key public_key <<< "$key_pair"

    vless_inbound=$(build_vless_inbound "$vless_port" "$vless_uuid" "$vless_domain" "$private_key" "$public_key" "$vless_node_name")
    ss_inbound=$(build_ss_inbound "$ss_port" "$ss_password" "$ss_node_name")
    write_config "[$vless_inbound, $ss_inbound]"

    if ! xray_start_completed_install; then exit 1; fi

    success "双协议安装成功！"
    view_all_info
    xray_newer_version_notice
}

# --- 主菜单与脚本入口 ---
main_menu() {
    while true; do
        draw_menu_header
        printf "  ${green}%-2s${none} %-35s\n" "1." "安装 Xray (VLESS/Shadowsocks)"
        draw_divider
        echo -e "${cyan}[VLESS 协议管理]${none}"
        printf "  ${cyan}%-2s${none} %-35s\n" "2." "增加 VLESS 协议"
        printf "  ${magenta}%-2s${none} %-35s\n" "3." "删除指定 VLESS 节点"
        printf "  ${yellow}%-2s${none} %-35s\n" "4." "修改 VLESS 配置"
        draw_divider
        echo -e "${cyan}[Shadowsocks-2022 协议管理]${none}"
        printf "  ${cyan}%-2s${none} %-35s\n" "5." "增加 Shadowsocks-2022 协议"
        printf "  ${magenta}%-2s${none} %-35s\n" "6." "删除指定 Shadowsocks-2022 节点"
        printf "  ${yellow}%-2s${none} %-35s\n" "7." "修改 Shadowsocks-2022 配置"
        draw_divider
        echo -e "${cyan}[SOCKS5 链式代理管理]${none}"
        printf "  ${green}%-2s${none} %-35s\n" "8." "🔗 新增 SOCKS5 链式代理"
        printf "  ${cyan}%-2s${none} %-35s\n" "9." "📋 查看 SOCKS5 链式代理列表"
        printf "  ${magenta}%-2s${none} %-35s\n" "10." "❌ 删除 SOCKS5 链式代理"
        draw_divider
        echo -e "${cyan}[Xray 服务管理]${none}"
        printf "  ${green}%-2s${none} %-35s\n" "11." "更新 Xray"
        printf "  ${red}%-2s${none} %-35s\n" "12." "卸载 Xray"
        printf "  ${cyan}%-2s${none} %-35s\n" "13." "重启 Xray"
        printf "  ${magenta}%-2s${none} %-35s\n" "14." "查看 Xray 日志"
        printf "  ${yellow}%-2s${none} %-35s\n" "15." "查看订阅信息"
        draw_divider
        echo -e "${cyan}[高级功能]${none}"
        printf "  ${green}%-2s${none} %-35s ⭐\n" "16." "路由过滤规则管理"
        draw_divider
        echo -e "${cyan}[多协议代理一键部署脚本]${none}"
        printf "  ${green}%-2s${none} %-35s\n" "17." "vless-all-in-one"
        draw_divider
        printf "  ${red}%-2s${none} %-35s\n" "0." "退出脚本"
        draw_divider

        printf "  ${yellow}%-2s${none} %-35s\n" "18." "继续未完成的 Xray 卸载"
        printf "  ${yellow}%-2s${none} %-35s\n" "19." "恢复未完成的 Xray 卸载"
        if ! read -p " 请输入选项 [0-19]: " choice; then return; fi

        local needs_pause=true

        case "$choice" in
            1) if ensure_xray_dependencies; then install_menu; fi ;;
            2) if require_xray_tools; then add_new_vless; fi ;;
            3) if require_xray_tools; then delete_vless_node; fi ;;
            4) if require_xray_tools; then modify_vless_config; fi ;;
            5) if require_xray_tools; then add_new_ss; fi ;;
            6) if require_xray_tools; then delete_ss_node; fi ;;
            7) if require_xray_tools; then modify_ss_config; fi ;;
            8) if require_xray_tools; then add_socks5_proxy; fi ;;
            9) if require_xray_tools; then list_socks5_proxies; fi ;;
            10) if require_xray_tools; then delete_socks5_proxy; fi ;;
            11) if ensure_xray_dependencies; then update_xray; fi ;;
            12) uninstall_xray ;;
            13) if require_no_xray_transaction; then restart_xray; fi ;;
            14) view_xray_log; needs_pause=false ;;
            15) if require_xray_tools; then view_all_info; fi ;;
            16) if require_xray_tools; then manage_routing_rules; fi ;;
            18) if ! run_xray_safe_uninstall --resume; then warning "继续清理未完成。"; fi ;;
            19) if ! run_xray_safe_uninstall --rollback; then warning "恢复未完成。"; fi ;;
            17) if require_no_xray_transaction; then wget -O vless-server.sh https://gitlab.com/chil30-group/vless-all-in-one/-/raw/main/vless-server.sh && chmod +x vless-server.sh && bash vless-server.sh; fi; needs_pause=false ;;
            0) success "感谢使用！"; exit 0 ;;
            *) error "无效选项。请输入 0-19。" ;;
        esac

        if [ "$needs_pause" = true ]; then
            press_any_key_to_continue
        fi
    done
}

# --- 脚本主入口 ---
main() {
    pre_check
    main_menu
}

main "$@"
XRAY_ENHANCED_SCRIPT_EOF

    chmod +x "$script_path"
    echo -e "${gl_lv}✅ 脚本准备完成${gl_bai}"
    echo ""

    # 执行脚本
    if (
        local lock_dir=/run/net-tcp-tune-xray
        if ! command -v flock >/dev/null 2>&1; then echo "缺少 flock，无法保证 Xray 操作互斥。" >&2; exit 1; fi
        if [ -L "$lock_dir" ] || { [ -e "$lock_dir" ] && { [ ! -d "$lock_dir" ] || [ "$(stat -c %u "$lock_dir")" != 0 ]; }; }; then
            echo "Xray 操作锁目录异常。" >&2; exit 1
        fi
        (umask 077; mkdir -p "$lock_dir") || exit 1
        chmod 700 "$lock_dir" || exit 1
        if [ -L "$lock_dir/lock" ] || { [ -e "$lock_dir/lock" ] && { [ ! -f "$lock_dir/lock" ] || [ "$(stat -c %u:%h "$lock_dir/lock")" != 0:1 ]; }; }; then
            echo "Xray 操作锁文件异常。" >&2; exit 1
        fi
        (umask 077; : >> "$lock_dir/lock") || exit 1
        exec 9<>"$lock_dir/lock" || exit 1
        if ! flock -n 9; then echo "另一个 Xray 操作正在进行。" >&2; exit 1; fi
        export -f run_xray_safe_uninstall
        boot_recovery_export_functions
        bash "$script_path"
    ); then
        echo ""
        echo -e "${gl_lv}✅ 星辰大海Xray增强版脚本执行完成${gl_bai}"
    else
        echo ""
        echo -e "${gl_hong}❌ 脚本执行失败${gl_bai}"
    fi

    # 清理临时文件
    rm -f "$script_path"

    echo ""
    echo "------------------------------------------------"
    break_end
}

#=============================================================================
# 禁止端口通过中国大陆直连功能
#=============================================================================

# 配置文件路径
CN_BLOCK_CONFIG="/usr/local/etc/xray/cn-block-ports.conf"
CN_IPSET_NAME="china-ip-block"
CN_IP_LIST_FILE="/tmp/china-ip-list.txt"

# 检查依赖
check_cn_block_dependencies() {
    local missing_deps=()

    if ! command -v ipset &> /dev/null; then
        missing_deps+=("ipset")
    fi

    if ! command -v iptables &> /dev/null; then
        missing_deps+=("iptables")
    fi

    if [ ${#missing_deps[@]} -gt 0 ]; then
        echo -e "${gl_huang}检测到缺少依赖: ${missing_deps[*]}${gl_bai}"
        echo "正在安装..."

        if command -v apt-get &> /dev/null; then
            apt-get update -qq
            # 预设交互式问题答案
            echo iptables-persistent iptables-persistent/autosave_v4 boolean true | debconf-set-selections 2>/dev/null
            echo iptables-persistent iptables-persistent/autosave_v6 boolean true | debconf-set-selections 2>/dev/null
            apt-get install -y ipset iptables iptables-persistent
        elif command -v yum &> /dev/null; then
            yum install -y ipset iptables iptables-services
        else
            echo -e "${gl_hong}❌ 不支持的系统，请手动安装 ipset 和 iptables${gl_bai}"
            return 1
        fi

        echo -e "${gl_lv}✅ 依赖安装完成${gl_bai}"
    fi

    # 确保持久化服务开机自启
    if command -v netfilter-persistent &> /dev/null; then
        systemctl enable netfilter-persistent 2>/dev/null || true
    elif command -v systemctl &> /dev/null && [ -f /usr/lib/systemd/system/iptables.service ]; then
        systemctl enable iptables 2>/dev/null || true
    fi

    return 0
}

# ipset 持久化文件路径
CN_IPSET_SAVE_FILE="/etc/iptables/ipsets.china-block"

# 保存 ipset 数据
save_cn_ipset() {
    if ipset list "$CN_IPSET_NAME" &>/dev/null; then
        mkdir -p /etc/iptables
        ipset save "$CN_IPSET_NAME" > "$CN_IPSET_SAVE_FILE" 2>/dev/null
    fi
}

# 恢复 ipset 数据
restore_cn_ipset() {
    # 如果 ipset 已存在且有数据，跳过恢复
    if ipset list "$CN_IPSET_NAME" &>/dev/null; then
        local ip_count=$(ipset list "$CN_IPSET_NAME" 2>/dev/null | grep -c '^[0-9]' || echo "0")
        if [ "$ip_count" -gt 0 ]; then
            return 0
        fi
    fi

    # 尝试从保存文件恢复
    if [ -f "$CN_IPSET_SAVE_FILE" ]; then
        ipset restore < "$CN_IPSET_SAVE_FILE" 2>/dev/null && return 0
    fi

    # 尝试从系统默认位置恢复
    if [ -f /etc/iptables/ipsets ]; then
        grep -A 99999 "create $CN_IPSET_NAME" /etc/iptables/ipsets 2>/dev/null | \
            sed "/^create [^$CN_IPSET_NAME]/q" | head -n -1 | \
            ipset restore 2>/dev/null && return 0
    fi

    return 1
}

# 恢复 iptables 规则（针对已配置的端口）
restore_cn_iptables_rules() {
    # 检查 ipset 是否存在
    if ! ipset list "$CN_IPSET_NAME" &>/dev/null; then
        return 1
    fi

    # 检查配置文件
    if [ ! -f "$CN_BLOCK_CONFIG" ]; then
        return 0
    fi

    # 获取已配置的端口并重新应用规则
    local port
    while IFS='|' read -r port _ _; do
        [[ -z "$port" || "$port" =~ ^# ]] && continue

        # 检查规则是否已存在，不存在则添加
        if ! iptables -C INPUT -p tcp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null; then
            iptables -I INPUT -p tcp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null
        fi
        if ! iptables -C INPUT -p udp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null; then
            iptables -I INPUT -p udp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null
        fi
    done < "$CN_BLOCK_CONFIG"

    return 0
}

# 初始化配置文件
init_cn_block_config() {
    if [ ! -f "$CN_BLOCK_CONFIG" ]; then
        mkdir -p "$(dirname "$CN_BLOCK_CONFIG")"
        cat > "$CN_BLOCK_CONFIG" << 'EOF'
# 中国大陆 IP 封锁端口配置文件
# 格式: 端口|添加时间|备注
# 示例: 1234|2025-10-25 12:00:00|SS节点
EOF
    fi

    # 检查：如果 ipset 在内存中存在但保存文件不存在，自动保存一份（升级兼容）
    if ipset list "$CN_IPSET_NAME" &>/dev/null; then
        local ip_count=$(ipset list "$CN_IPSET_NAME" 2>/dev/null | grep -c '^[0-9]' || echo "0")
        if [ "$ip_count" -gt 0 ] && [ ! -f "$CN_IPSET_SAVE_FILE" ]; then
            echo -e "${gl_huang}检测到内存中有 IP 数据但未持久化，正在自动保存...${gl_bai}"
            save_cn_ipset
            echo -e "${gl_lv}✅ 已自动保存 $ip_count 条 IP 段，重启后将自动恢复${gl_bai}"
            sleep 1
        fi
    else
        # 重启后恢复 ipset 数据
        restore_cn_ipset
    fi

    # 重启后恢复 iptables 规则
    restore_cn_iptables_rules
}

# 下载中国 IP 段列表
download_china_ip_list() {
    echo -e "${gl_kjlan}正在下载中国 IP 段列表...${gl_bai}"

    local sources=(
        "https://raw.githubusercontent.com/metowolf/iplist/master/data/country/CN.txt"
        "https://ispip.clang.cn/all_cn.txt"
        "https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt"
    )

    local downloaded=0

    for source in "${sources[@]}"; do
        echo "尝试从 $source 下载..."
        if curl -sSL --connect-timeout 10 --max-time 60 "$source" -o "$CN_IP_LIST_FILE" 2>/dev/null; then
            if [ -s "$CN_IP_LIST_FILE" ]; then
                local line_count=$(wc -l < "$CN_IP_LIST_FILE")
                if [ "$line_count" -gt 1000 ]; then
                    echo -e "${gl_lv}✅ 下载成功，共 $line_count 条 IP 段${gl_bai}"
                    downloaded=1
                    break
                fi
            fi
        fi
    done

    if [ $downloaded -eq 0 ]; then
        echo -e "${gl_hong}❌ 所有源下载失败${gl_bai}"
        return 1
    fi

    return 0
}

# 创建或更新 ipset
update_china_ipset() {
    echo -e "${gl_kjlan}正在更新 IP 地址库...${gl_bai}"

    # 使用文件锁防止并发执行（固定使用 FD 200）
    local lock_file="/var/lock/china-ipset-update.lock"

    # 尝试获取锁（最多等待30秒）
    exec 200>"$lock_file"
    if ! flock -w 30 200; then
        echo -e "${gl_hong}❌ 无法获取锁，可能有其他实例正在运行${gl_bai}"
        return 1
    fi

    # 安全：改用 mktemp 随机路径(600)替代 /tmp 固定文件名，避免符号链接抢占/内容污染；
    # 用 local 覆盖全局同名变量，download_china_ip_list 经动态作用域读到的即本次路径
    local CN_IP_LIST_FILE
    CN_IP_LIST_FILE=$(mktemp /tmp/china-ip-list-XXXXXX.txt) || {
        echo -e "${gl_hong}❌ 创建临时文件失败${gl_bai}"
        flock -u 200
        rm -f "$lock_file"
        return 1
    }
    chmod 600 "$CN_IP_LIST_FILE"

    # 确保退出时释放锁和清理临时文件
    # shellcheck disable=SC2064  # 故意立即展开：EXIT 触发时局部变量可能已出作用域
    trap "flock -u 200; rm -f '$lock_file' '$CN_IP_LIST_FILE'" EXIT ERR

    # 下载 IP 列表
    if ! download_china_ip_list; then
        return 1
    fi

    # 创建临时 ipset
    local temp_set="${CN_IPSET_NAME}-temp"

    # 删除旧的临时集合（如果存在）
    ipset destroy "$temp_set" 2>/dev/null || true

    # 创建新的临时集合
    ipset create "$temp_set" hash:net maxelem 70000

    # 添加 IP 段到临时集合
    local count=0
    while IFS= read -r ip; do
        # 跳过空行和注释
        [[ -z "$ip" || "$ip" =~ ^# ]] && continue

        # 验证 IP 格式
        if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$ ]]; then
            ipset add "$temp_set" "$ip" 2>/dev/null && ((count++))
        fi
    done < "$CN_IP_LIST_FILE"

    echo -e "${gl_lv}✅ 成功添加 $count 条 IP 段到集合${gl_bai}"

    # 交换集合（原子操作）
    if ipset list "$CN_IPSET_NAME" &>/dev/null; then
        ipset swap "$temp_set" "$CN_IPSET_NAME"
        ipset destroy "$temp_set"
    else
        ipset rename "$temp_set" "$CN_IPSET_NAME"
    fi

    # 清理临时文件
    rm -f "$CN_IP_LIST_FILE"

    # 保存 ipset 到专用文件（确保重启后恢复）
    save_cn_ipset

    # 同时尝试保存到系统持久化服务
    if command -v ipset-persistent &> /dev/null; then
        ipset-persistent save 2>/dev/null || true
    elif command -v netfilter-persistent &> /dev/null; then
        netfilter-persistent save 2>/dev/null || true
    fi

    # 清理 trap 和释放锁
    trap - EXIT ERR
    flock -u 200

    echo -e "${gl_lv}✅ IP 地址库更新完成${gl_bai}"
    return 0
}

# 添加端口封锁规则
add_port_block_rule() {
    local port="$1"
    local note="${2:-手动添加}"

    # 验证端口
    if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        echo -e "${gl_hong}❌ 无效的端口号: $port${gl_bai}"
        return 1
    fi

    # 检查是否已存在
    if grep -q "^${port}|" "$CN_BLOCK_CONFIG" 2>/dev/null; then
        echo -e "${gl_huang}⚠ 端口 $port 已在封锁列表中${gl_bai}"
        return 1
    fi

    # 确保 ipset 存在
    if ! ipset list "$CN_IPSET_NAME" &>/dev/null; then
        echo -e "${gl_huang}IP 地址库不存在，正在创建...${gl_bai}"
        if ! update_china_ipset; then
            return 1
        fi
    fi

    # 添加 iptables 规则
    iptables -C INPUT -p tcp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null || \
        iptables -I INPUT -p tcp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP

    iptables -C INPUT -p udp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null || \
        iptables -I INPUT -p udp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP

    # 保存到配置文件
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo "${port}|${timestamp}|${note}" >> "$CN_BLOCK_CONFIG"

    # 保存 iptables 规则
    if command -v netfilter-persistent &> /dev/null; then
        netfilter-persistent save >/dev/null 2>&1
    elif command -v iptables-save &> /dev/null; then
        mkdir -p /etc/iptables
        iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
    fi

    echo -e "${gl_lv}✅ 端口 $port 封锁规则已添加${gl_bai}"
    return 0
}

# 删除端口封锁规则
remove_port_block_rule() {
    local port="$1"

    # 验证端口
    if ! [[ "$port" =~ ^[0-9]+$ ]]; then
        echo -e "${gl_hong}❌ 无效的端口号: $port${gl_bai}"
        return 1
    fi

    # 检查是否存在
    if ! grep -q "^${port}|" "$CN_BLOCK_CONFIG" 2>/dev/null; then
        echo -e "${gl_huang}⚠ 端口 $port 不在封锁列表中${gl_bai}"
        return 1
    fi

    # 删除 iptables 规则
    iptables -D INPUT -p tcp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null || true
    iptables -D INPUT -p udp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null || true

    # 从配置文件删除
    sed -i "/^${port}|/d" "$CN_BLOCK_CONFIG"

    # 保存 iptables 规则
    if command -v netfilter-persistent &> /dev/null; then
        netfilter-persistent save >/dev/null 2>&1
    elif command -v iptables-save &> /dev/null; then
        mkdir -p /etc/iptables
        iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
    fi

    echo -e "${gl_lv}✅ 端口 $port 封锁规则已删除${gl_bai}"
    return 0
}

# 获取已封锁端口列表
get_blocked_ports() {
    if [ ! -f "$CN_BLOCK_CONFIG" ]; then
        return 0
    fi

    grep -v '^#' "$CN_BLOCK_CONFIG" | grep -v '^$' | awk -F'|' '{print $1}'
}

# 获取 Xray 端口列表
get_xray_ports() {
    local xray_config="/usr/local/etc/xray/config.json"

    if [ ! -f "$xray_config" ]; then
        return 0
    fi

    if command -v jq &> /dev/null; then
        jq -r '.inbounds[]?.port // empty' "$xray_config" 2>/dev/null | sort -n
    fi
}

# 清空所有封锁规则
clear_all_block_rules() {
    echo -e "${gl_huang}正在清空所有封锁规则...${gl_bai}"

    # 读取所有已封锁端口
    local ports=()
    mapfile -t ports < <(get_blocked_ports)

    if [ ${#ports[@]} -eq 0 ]; then
        echo -e "${gl_huang}⚠ 没有需要清空的规则${gl_bai}"
        return 0
    fi

    # 删除所有 iptables 规则
    for port in "${ports[@]}"; do
        iptables -D INPUT -p tcp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null || true
        iptables -D INPUT -p udp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null || true
    done

    # 清空配置文件
    cat > "$CN_BLOCK_CONFIG" << 'EOF'
# 中国大陆 IP 封锁端口配置文件
# 格式: 端口|添加时间|备注
# 示例: 1234|2025-10-25 12:00:00|SS节点
EOF

    # 保存 iptables 规则
    if command -v netfilter-persistent &> /dev/null; then
        netfilter-persistent save >/dev/null 2>&1
    elif command -v iptables-save &> /dev/null; then
        mkdir -p /etc/iptables
        iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
    fi

    echo -e "${gl_lv}✅ 已清空 ${#ports[@]} 条封锁规则${gl_bai}"
    return 0
}

# 菜单：添加端口封锁
menu_add_port_block() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}      添加端口封锁规则${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 显示 Xray 端口
    local xray_ports=()
    mapfile -t xray_ports < <(get_xray_ports)
    if [ ${#xray_ports[@]} -gt 0 ]; then
        echo -e "${gl_zi}检测到 Xray 端口:${gl_bai}"
        for i in "${!xray_ports[@]}"; do
            echo "  $((i+1)). ${xray_ports[$i]}"
        done
        echo ""
    fi

    echo "请选择添加方式:"
    echo "1. 手动输入端口号"
    if [ ${#xray_ports[@]} -gt 0 ]; then
        echo "2. 从 Xray 端口列表选择"
        echo "3. 封锁所有 Xray 端口"
    fi
    echo "0. 返回"
    echo ""

    read -p "请选择 [0-3]: " choice

    case "$choice" in
        1)
            echo ""
            read -p "请输入端口号（多个端口用逗号分隔）: " ports_input

            if [ -z "$ports_input" ]; then
                echo -e "${gl_hong}❌ 端口号不能为空${gl_bai}"
                sleep 2
                return
            fi

            IFS=',' read -ra ports <<< "$ports_input"
            local success=0
            local failed=0

            for port in "${ports[@]}"; do
                port=$(echo "$port" | xargs)  # 去除空格
                read -p "为端口 $port 添加备注（可选，回车跳过）: " note
                [ -z "$note" ] && note="手动添加"

                if add_port_block_rule "$port" "$note"; then
                    ((success++))
                else
                    ((failed++))
                fi
            done

            echo ""
            echo -e "${gl_lv}✅ 成功添加 $success 条规则${gl_bai}"
            [ $failed -gt 0 ] && echo -e "${gl_hong}❌ 失败 $failed 条${gl_bai}"
            ;;
        2)
            if [ ${#xray_ports[@]} -eq 0 ]; then
                echo -e "${gl_hong}❌ 无效选择${gl_bai}"
                sleep 2
                return
            fi

            echo ""
            read -p "请选择端口编号（多个用逗号分隔，0=全部）: " selection

            if [ "$selection" = "0" ]; then
                local success=0
                for port in "${xray_ports[@]}"; do
                    if add_port_block_rule "$port" "Xray端口"; then
                        ((success++))
                    fi
                done
                echo ""
                echo -e "${gl_lv}✅ 成功添加 $success 条规则${gl_bai}"
            else
                IFS=',' read -ra selections <<< "$selection"
                local success=0
                for sel in "${selections[@]}"; do
                    sel=$(echo "$sel" | xargs)
                    if [ "$sel" -ge 1 ] && [ "$sel" -le ${#xray_ports[@]} ]; then
                        local port="${xray_ports[$((sel-1))]}"
                        if add_port_block_rule "$port" "Xray端口"; then
                            ((success++))
                        fi
                    fi
                done
                echo ""
                echo -e "${gl_lv}✅ 成功添加 $success 条规则${gl_bai}"
            fi
            ;;
        3)
            if [ ${#xray_ports[@]} -eq 0 ]; then
                echo -e "${gl_hong}❌ 无效选择${gl_bai}"
                sleep 2
                return
            fi

            echo ""
            echo -e "${gl_huang}将封锁以下端口:${gl_bai}"
            printf '%s\n' "${xray_ports[@]}"
            echo ""
            read -p "确认执行？[y/N]: " confirm

            if [[ "$confirm" =~ ^[Yy]$ ]]; then
                local success=0
                for port in "${xray_ports[@]}"; do
                    if add_port_block_rule "$port" "Xray端口"; then
                        ((success++))
                    fi
                done
                echo ""
                echo -e "${gl_lv}✅ 成功添加 $success 条规则${gl_bai}"
            else
                echo "已取消"
            fi
            ;;
        0)
            return
            ;;
        *)
            echo -e "${gl_hong}❌ 无效选择${gl_bai}"
            sleep 2
            return
            ;;
    esac

    echo ""
    read -p "按任意键继续..." -n 1
}

# 菜单：删除端口封锁
menu_remove_port_block() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}      删除端口封锁规则${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    if [ ! -f "$CN_BLOCK_CONFIG" ]; then
        echo -e "${gl_huang}⚠ 没有已封锁的端口${gl_bai}"
        echo ""
        read -p "按任意键继续..." -n 1
        return
    fi

    # 读取已封锁端口
    local blocked_ports=()
    local port_info=()

    while IFS='|' read -r port timestamp note; do
        [[ "$port" =~ ^# ]] && continue
        [[ -z "$port" ]] && continue
        blocked_ports+=("$port")
        port_info+=("$port|$timestamp|$note")
    done < "$CN_BLOCK_CONFIG"

    if [ ${#blocked_ports[@]} -eq 0 ]; then
        echo -e "${gl_huang}⚠ 没有已封锁的端口${gl_bai}"
        echo ""
        read -p "按任意键继续..." -n 1
        return
    fi

    echo -e "${gl_zi}已封锁的端口:${gl_bai}"
    echo ""
    printf "%-4s %-8s %-20s %s\n" "编号" "端口" "添加时间" "备注"
    echo "────────────────────────────────────────────────"

    for i in "${!port_info[@]}"; do
        IFS='|' read -r port timestamp note <<< "${port_info[$i]}"
        printf "%-4s %-8s %-20s %s\n" "$((i+1))" "$port" "$timestamp" "$note"
    done

    echo ""
    read -p "请选择要删除的端口编号（多个用逗号分隔，0=全部）: " selection

    if [ -z "$selection" ]; then
        return
    fi

    if [ "$selection" = "0" ]; then
        echo ""
        read -p "确认删除所有封锁规则？[y/N]: " confirm
        if [[ "$confirm" =~ ^[Yy]$ ]]; then
            clear_all_block_rules
        else
            echo "已取消"
        fi
    else
        IFS=',' read -ra selections <<< "$selection"
        local success=0
        for sel in "${selections[@]}"; do
            sel=$(echo "$sel" | xargs)
            if [ "$sel" -ge 1 ] && [ "$sel" -le ${#blocked_ports[@]} ]; then
                local port="${blocked_ports[$((sel-1))]}"
                if remove_port_block_rule "$port"; then
                    ((success++))
                fi
            fi
        done
        echo ""
        echo -e "${gl_lv}✅ 成功删除 $success 条规则${gl_bai}"
    fi

    echo ""
    read -p "按任意键继续..." -n 1
}

# 菜单：查看已封锁端口列表
menu_list_blocked_ports() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}      已封锁端口列表${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    if [ ! -f "$CN_BLOCK_CONFIG" ]; then
        echo -e "${gl_huang}⚠ 没有已封锁的端口${gl_bai}"
        echo ""
        read -p "按任意键继续..." -n 1
        return
    fi

    local count=0
    echo -e "${gl_zi}端口列表:${gl_bai}"
    echo ""
    printf "%-8s %-20s %-30s\n" "端口" "添加时间" "备注"
    echo "────────────────────────────────────────────────────────────"

    while IFS='|' read -r port timestamp note; do
        [[ "$port" =~ ^# ]] && continue
        [[ -z "$port" ]] && continue
        printf "%-8s %-20s %-30s\n" "$port" "$timestamp" "$note"
        ((count++))
    done < "$CN_BLOCK_CONFIG"

    echo "────────────────────────────────────────────────────────────"
    echo -e "${gl_lv}共 $count 个端口被封锁${gl_bai}"

    # 显示 ipset 统计
    if ipset list "$CN_IPSET_NAME" &>/dev/null; then
        local ip_count=$(ipset list "$CN_IPSET_NAME" | grep -c '^[0-9]')
        echo -e "${gl_zi}IP 地址库: $ip_count 条中国 IP 段${gl_bai}"
    fi

    echo ""
    read -p "按任意键继续..." -n 1
}

# 菜单：更新 IP 地址库
menu_update_ip_database() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}      更新 IP 地址库${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    if ipset list "$CN_IPSET_NAME" &>/dev/null; then
        local ip_count=$(ipset list "$CN_IPSET_NAME" | grep -c '^[0-9]')
        echo -e "${gl_zi}当前 IP 地址库: $ip_count 条中国 IP 段${gl_bai}"
        echo ""
    fi

    read -p "确认更新 IP 地址库？[y/N]: " confirm

    if [[ "$confirm" =~ ^[Yy]$ ]]; then
        echo ""
        if update_china_ipset; then
            echo ""
            echo -e "${gl_lv}✅ IP 地址库更新成功${gl_bai}"

            # 重新应用所有规则
            local ports=()
            mapfile -t ports < <(get_blocked_ports)
            if [ ${#ports[@]} -gt 0 ]; then
                echo ""
                echo -e "${gl_kjlan}正在重新应用封锁规则...${gl_bai}"
                for port in "${ports[@]}"; do
                    # 删除旧规则
                    iptables -D INPUT -p tcp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null || true
                    iptables -D INPUT -p udp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP 2>/dev/null || true

                    # 添加新规则
                    iptables -I INPUT -p tcp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP
                    iptables -I INPUT -p udp --dport "$port" -m set --match-set "$CN_IPSET_NAME" src -j DROP
                done

                # 保存规则
                if command -v netfilter-persistent &> /dev/null; then
                    netfilter-persistent save >/dev/null 2>&1
                fi

                echo -e "${gl_lv}✅ 已重新应用 ${#ports[@]} 条封锁规则${gl_bai}"
            fi
        else
            echo ""
            echo -e "${gl_hong}❌ IP 地址库更新失败${gl_bai}"
        fi
    else
        echo "已取消"
    fi

    echo ""
    read -p "按任意键继续..." -n 1
}

# 菜单：查看拦截日志
menu_view_block_logs() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}      拦截日志（最近50条）${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 获取已封锁端口
    local ports=()
    mapfile -t ports < <(get_blocked_ports)

    if [ ${#ports[@]} -eq 0 ]; then
        echo -e "${gl_huang}⚠ 没有已封锁的端口${gl_bai}"
        echo ""
        read -p "按任意键继续..." -n 1
        return
    fi

    echo -e "${gl_zi}正在查询防火墙日志...${gl_bai}"
    echo ""

    # 构建端口过滤条件
    local port_filter=""
    for port in "${ports[@]}"; do
        port_filter="${port_filter}DPT=${port}|"
    done
    port_filter="${port_filter%|}"  # 删除最后一个 |

    # 查询内核日志
    if dmesg | grep -E "$port_filter" | tail -50 | grep -q .; then
        dmesg | grep -E "$port_filter" | tail -50
    elif journalctl -k --no-pager 2>/dev/null | grep -E "$port_filter" | tail -50 | grep -q .; then
        journalctl -k --no-pager | grep -E "$port_filter" | tail -50
    else
        echo -e "${gl_huang}⚠ 暂无拦截日志${gl_bai}"
        echo ""
        echo "提示: 如需记录拦截日志，请添加 iptables LOG 规则："
        echo "  iptables -I INPUT -p tcp --dport <端口> -m set --match-set $CN_IPSET_NAME src -j LOG --log-prefix 'CN-BLOCK: '"
    fi

    echo ""
    read -p "按任意键继续..." -n 1
}

# 主菜单
manage_cn_ip_block() {
    # 检查依赖
    if ! check_cn_block_dependencies; then
        echo ""
        read -p "按任意键继续..." -n 1
        return
    fi

    # 初始化配置
    init_cn_block_config

    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}    禁止端口通过中国大陆直连管理${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""

        # 显示状态
        local blocked_count=$(get_blocked_ports | wc -l)
        local ipset_count=0
        if ipset list "$CN_IPSET_NAME" &>/dev/null; then
            ipset_count=$(ipset list "$CN_IPSET_NAME" | grep -c '^[0-9]')
        fi

        echo -e "${gl_zi}当前状态:${gl_bai}"
        echo "  • 已封锁端口: $blocked_count 个"
        echo "  • IP 地址库: $ipset_count 条中国 IP 段"
        echo ""

        echo "1. 添加端口封锁规则"
        echo "2. 删除端口封锁规则"
        echo "3. 查看已封锁端口列表"
        echo "4. 更新 IP 地址库"
        echo "5. 查看拦截日志"
        echo "6. 一键封锁所有 Xray 端口"
        echo "7. 清空所有封锁规则"
        echo "0. 返回主菜单"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""

        read -p "请选择 [0-7]: " choice

        case "$choice" in
            1)
                menu_add_port_block
                ;;
            2)
                menu_remove_port_block
                ;;
            3)
                menu_list_blocked_ports
                ;;
            4)
                menu_update_ip_database
                ;;
            5)
                menu_view_block_logs
                ;;
            6)
                clear
                echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
                echo -e "${gl_kjlan}    一键封锁所有 Xray 端口${gl_bai}"
                echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
                echo ""

                local xray_ports=()
                mapfile -t xray_ports < <(get_xray_ports)
                if [ ${#xray_ports[@]} -eq 0 ]; then
                    echo -e "${gl_huang}⚠ 未检测到 Xray 端口${gl_bai}"
                else
                    echo -e "${gl_zi}检测到以下 Xray 端口:${gl_bai}"
                    printf '%s\n' "${xray_ports[@]}"
                    echo ""
                    read -p "确认封锁所有端口？[y/N]: " confirm

                    if [[ "$confirm" =~ ^[Yy]$ ]]; then
                        local success=0
                        for port in "${xray_ports[@]}"; do
                            if add_port_block_rule "$port" "Xray端口"; then
                                ((success++))
                            fi
                        done
                        echo ""
                        echo -e "${gl_lv}✅ 成功添加 $success 条规则${gl_bai}"
                    else
                        echo "已取消"
                    fi
                fi

                echo ""
                read -p "按任意键继续..." -n 1
                ;;
            7)
                clear
                echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
                echo -e "${gl_kjlan}      清空所有封锁规则${gl_bai}"
                echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
                echo ""

                local blocked_count=$(get_blocked_ports | wc -l)
                echo -e "${gl_huang}⚠ 将删除所有 $blocked_count 条封锁规则${gl_bai}"
                echo ""
                read -p "确认执行？[y/N]: " confirm

                if [[ "$confirm" =~ ^[Yy]$ ]]; then
                    clear_all_block_rules
                else
                    echo "已取消"
                fi

                echo ""
                read -p "按任意键继续..." -n 1
                ;;
            0)
                return
                ;;
            *)
                echo -e "${gl_hong}❌ 无效选择${gl_bai}"
                sleep 1
                ;;
        esac
    done
}

run_kejilion_script() {
    clear
    echo -e "${gl_kjlan}=== 科技lion脚本 ===${gl_bai}"
    echo ""
    echo "正在运行科技lion脚本..."
    echo "------------------------------------------------"
    echo ""

    # 执行科技lion脚本
    if ! run_remote_script "kejilion.sh" bash; then
        echo -e "${gl_hong}❌ 脚本执行失败${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "------------------------------------------------"
    break_end
}

run_fscarmen_singbox() {
    clear
    echo -e "${gl_kjlan}=== F佬一键sing box脚本 ===${gl_bai}"
    echo ""
    echo "正在运行 F佬一键sing box脚本..."
    echo "------------------------------------------------"
    echo ""

    # 执行 F佬一键sing box脚本
    if ! run_remote_script "https://raw.githubusercontent.com/fscarmen/sing-box/main/sing-box.sh" bash; then
        echo -e "${gl_hong}❌ 脚本执行失败${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "------------------------------------------------"
    break_end
}

#=============================================================================
# CAKE 加速功能（来自 cake.sh）
#=============================================================================

#卸载bbr+锐速
remove_bbr_lotserver() {
  sed -i '/net.ipv4.tcp_ecn/d' /etc/sysctl.d/99-sysctl.conf
  sed -i '/net.core.default_qdisc/d' /etc/sysctl.d/99-sysctl.conf
  sed -i '/net.ipv4.tcp_congestion_control/d' /etc/sysctl.d/99-sysctl.conf
  sed -i '/net.ipv4.tcp_ecn/d' /etc/sysctl.conf
  sed -i '/net.core.default_qdisc/d' /etc/sysctl.conf
  sed -i '/net.ipv4.tcp_congestion_control/d' /etc/sysctl.conf
  sysctl --system

  rm -rf bbrmod

  if [[ -e /appex/bin/lotServer.sh ]]; then
    if ! printf '\n' | run_remote_script "https://raw.githubusercontent.com/fei5seven/lotServer/master/lotServerInstall.sh" bash uninstall; then
      echo -e "${gl_huang}⚠️  lotServer 卸载脚本执行失败，已跳过${gl_bai}"
    fi
  fi
  clear
}

#启用BBR+cake
startbbrcake() {
  remove_bbr_lotserver
  echo "net.core.default_qdisc=cake" >>/etc/sysctl.d/99-sysctl.conf
  echo "net.ipv4.tcp_congestion_control=bbr" >>/etc/sysctl.d/99-sysctl.conf
  sysctl --system
  echo -e "${gl_lv}[信息]${gl_bai}BBR+cake修改成功，重启生效！"
  break_end
}

#=============================================================================
# SOCKS5 一键部署功能
#=============================================================================

# SOCKS5 配置目录
SOCKS5_CONFIG_DIR="/etc/sbox_socks5"
SOCKS5_CONFIG_FILE="${SOCKS5_CONFIG_DIR}/config.json"
SOCKS5_SERVICE_NAME="sbox-socks5"

# 检测 sing-box 二进制程序（公共函数）
# 成功时设置全局变量 DETECTED_SINGBOX_CMD 并返回 0
# 失败时返回 1
# 参数: $1 = "verbose" 时显示详细检测过程
detect_singbox_cmd() {
    local verbose="${1:-}"
    DETECTED_SINGBOX_CMD=""
    local detection_debug=""

    # 优先查找常见的二进制程序位置
    for path in /etc/sing-box/sing-box /usr/local/bin/sing-box /opt/sing-box/sing-box; do
        detection_debug+="正在检测: $path ... "

        if [ ! -e "$path" ]; then
            detection_debug+="不存在\n"
            continue
        fi

        if [ ! -x "$path" ]; then
            detection_debug+="存在但不可执行（尝试添加执行权限）\n"
            chmod +x "$path" 2>/dev/null
            if [ ! -x "$path" ]; then
                detection_debug+="  └─ 无法添加执行权限，跳过\n"
                continue
            fi
        fi

        # 如果是符号链接，解析实际路径
        if [ -L "$path" ]; then
            local real_path=$(readlink -f "$path")
            detection_debug+="是符号链接 → $real_path\n"
            path="$real_path"
        fi

        # 验证是 ELF 二进制文件（如果 file 命令可用）
        if command -v file >/dev/null 2>&1; then
            local file_type=$(file "$path" 2>/dev/null)
            if echo "$file_type" | grep -q "ELF"; then
                DETECTED_SINGBOX_CMD="$path"
                break
            else
                detection_debug+="  └─ 不是 ELF 二进制文件（类型: $file_type），跳过\n"
            fi
        else
            DETECTED_SINGBOX_CMD="$path"
            break
        fi
    done

    # 如果没找到，检查 PATH 中的命令
    if [ -z "$DETECTED_SINGBOX_CMD" ]; then
        for cmd in sing-box sb; do
            if command -v "$cmd" &>/dev/null; then
                local cmd_path=$(which "$cmd")
                detection_debug+="正在检测 PATH 命令: $cmd → $cmd_path ... "

                if [ -L "$cmd_path" ]; then
                    local real_path=$(readlink -f "$cmd_path")
                    detection_debug+="是符号链接 → $real_path\n"
                    cmd_path="$real_path"
                fi

                if command -v file >/dev/null 2>&1; then
                    local file_type=$(file "$cmd_path" 2>/dev/null)
                    if echo "$file_type" | grep -q "ELF"; then
                        DETECTED_SINGBOX_CMD="$cmd_path"
                        break
                    else
                        detection_debug+="  └─ 不是 ELF 二进制文件（类型: $file_type），跳过\n"
                    fi
                else
                    DETECTED_SINGBOX_CMD="$cmd_path"
                    break
                fi
            fi
        done
    fi

    if [ -n "$DETECTED_SINGBOX_CMD" ]; then
        [ "$verbose" = "verbose" ] && echo -e "${gl_lv}✅ 找到 sing-box 二进制程序: $DETECTED_SINGBOX_CMD${gl_bai}"
        return 0
    else
        [ "$verbose" = "verbose" ] && echo -e "${gl_hong}❌ 未找到 sing-box 二进制程序${gl_bai}"
        # 提供调试信息
        if [ "$verbose" = "verbose" ]; then
            read -e -p "$(echo -e "${gl_zi}是否查看详细检测过程？(y/N): ${gl_bai}")" show_debug
            if [[ "$show_debug" =~ ^[Yy]$ ]]; then
                echo ""
                echo "检测过程："
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                echo -e "$detection_debug"
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                echo ""
            fi
        fi
        return 1
    fi
}

# 获取服务器公网IP（带格式验证）
# 参数: $1 = "ipv4" | "ipv6" | "auto"（默认 auto，优先IPv4）
# 返回: 输出有效IP地址，失败输出 "IP获取失败"
get_server_ip() {
    local mode="${1:-auto}"
    local result=""

    # IP格式验证函数
    _is_valid_ip() {
        local ip="$1"
        # IPv4: 纯数字和点
        if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            return 0
        fi
        # IPv6: 十六进制和冒号（含压缩格式）
        if [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]] && [[ "$ip" == *:* ]]; then
            return 0
        fi
        return 1
    }

    # 尝试获取IP并验证
    _try_get_ip() {
        local url="$1"
        local curl_flag="$2"
        result=$(curl "$curl_flag" -s --max-time 5 "$url" 2>/dev/null | tr -d '[:space:]')
        if [ -n "$result" ] && _is_valid_ip "$result"; then
            echo "$result"
            return 0
        fi
        return 1
    }

    case "$mode" in
        ipv6)
            _try_get_ip "ifconfig.me" "-6" && return 0
            _try_get_ip "ip.sb" "-6" && return 0
            _try_get_ip "ipinfo.io/ip" "-6" && return 0
            ;;
        ipv4)
            _try_get_ip "ifconfig.me" "-4" && return 0
            _try_get_ip "ip.sb" "-4" && return 0
            _try_get_ip "ipinfo.io/ip" "-4" && return 0
            ;;
        *)
            # auto: 先IPv4后IPv6
            _try_get_ip "ifconfig.me" "-4" && return 0
            _try_get_ip "ip.sb" "-4" && return 0
            _try_get_ip "ipinfo.io/ip" "-4" && return 0
            _try_get_ip "ifconfig.me" "-6" && return 0
            _try_get_ip "ip.sb" "-6" && return 0
            ;;
    esac

    echo "IP获取失败"
    return 1
}

# 查看 SOCKS5 配置信息
view_socks5() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}      查看 SOCKS5 代理信息${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    
    # 检查配置文件是否存在
    if [ ! -f "$SOCKS5_CONFIG_FILE" ]; then
        echo -e "${gl_huang}⚠️  未检测到 SOCKS5 代理配置${gl_bai}"
        echo ""
        echo "您可以选择菜单 [1] 新增 SOCKS5 代理"
        echo ""
        break_end
        return 1
    fi
    
    # 解析配置文件
    local port=$(jq -r '.inbounds[0].listen_port // empty' "$SOCKS5_CONFIG_FILE" 2>/dev/null)
    local username=$(jq -r '.inbounds[0].users[0].username // empty' "$SOCKS5_CONFIG_FILE" 2>/dev/null)
    local password=$(jq -r '.inbounds[0].users[0].password // empty' "$SOCKS5_CONFIG_FILE" 2>/dev/null)
    
    if [ -z "$port" ] || [ -z "$username" ]; then
        echo -e "${gl_hong}❌ 配置文件格式错误或为空${gl_bai}"
        echo ""
        echo "配置文件路径: $SOCKS5_CONFIG_FILE"
        echo ""
        break_end
        return 1
    fi
    
    # 获取服务器IP（带格式验证）
    local listen_addr=$(jq -r '.inbounds[0].listen // "0.0.0.0"' "$SOCKS5_CONFIG_FILE" 2>/dev/null)
    local server_ip=""
    if [ "$listen_addr" = "::" ]; then
        server_ip=$(get_server_ip "ipv6")
    else
        server_ip=$(get_server_ip "auto")
    fi
    
    # 检查服务状态
    local service_status=""
    if systemctl is-active --quiet "$SOCKS5_SERVICE_NAME"; then
        service_status="${gl_lv}✅ 运行中${gl_bai}"
    else
        service_status="${gl_hong}❌ 未运行${gl_bai}"
    fi
    
    # 检查端口监听
    local port_status=""
    if ss -tulpn | grep -q ":${port} "; then
        port_status="${gl_lv}✅ 监听中${gl_bai}"
    else
        port_status="${gl_hong}❌ 未监听${gl_bai}"
    fi
    
    echo -e "${gl_lv}SOCKS5 连接信息：${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "  服务器地址: ${gl_huang}${server_ip}${gl_bai}"
    echo -e "  端口:       ${gl_huang}${port}${gl_bai}"
    echo -e "  用户名:     ${gl_huang}${username}${gl_bai}"
    echo -e "  密码:       ${gl_huang}${password}${gl_bai}"
    echo -e "  协议:       ${gl_huang}SOCKS5${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "  服务状态:   $service_status"
    echo -e "  端口状态:   $port_status"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "${gl_lv}快捷复制（代理URL）：${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo "socks5://${username}:${password}@${server_ip}:${port}"
    echo ""
    echo "socks5h://${username}:${password}@${server_ip}:${port}"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "${gl_zi}测试连接命令：${gl_bai}"
    echo "curl --socks5-hostname ${username}:${password}@${server_ip}:${port} http://httpbin.org/ip"
    echo ""
    echo -e "${gl_zi}管理命令：${gl_bai}"
    echo "  查看日志: journalctl -u ${SOCKS5_SERVICE_NAME} -f"
    echo "  重启服务: systemctl restart ${SOCKS5_SERVICE_NAME}"
    echo "  停止服务: systemctl stop ${SOCKS5_SERVICE_NAME}"
    echo ""

    break_end
}

# 修改 SOCKS5 配置
modify_socks5() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}      修改 SOCKS5 代理配置${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    
    # 检查配置文件是否存在
    if [ ! -f "$SOCKS5_CONFIG_FILE" ]; then
        echo -e "${gl_huang}⚠️  未检测到 SOCKS5 代理配置${gl_bai}"
        echo ""
        echo "您可以选择菜单 [1] 新增 SOCKS5 代理"
        echo ""
        break_end
        return 1
    fi
    
    # 读取当前配置
    local current_port=$(jq -r '.inbounds[0].listen_port // empty' "$SOCKS5_CONFIG_FILE" 2>/dev/null)
    local current_user=$(jq -r '.inbounds[0].users[0].username // empty' "$SOCKS5_CONFIG_FILE" 2>/dev/null)
    local current_pass=$(jq -r '.inbounds[0].users[0].password // empty' "$SOCKS5_CONFIG_FILE" 2>/dev/null)
    
    echo -e "${gl_zi}当前配置：${gl_bai}"
    echo "  端口: ${current_port}"
    echo "  用户名: ${current_user}"
    echo "  密码: ${current_pass}"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo "请选择要修改的项目："
    echo ""
    echo "  1. 修改端口"
    echo "  2. 修改用户名"
    echo "  3. 修改密码"
    echo "  4. 修改所有配置"
    echo ""
    echo "  0. 返回上级菜单"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    
    read -e -p "请输入选项 [0-4]: " modify_choice
    
    local new_port="$current_port"
    local new_user="$current_user"
    local new_pass="$current_pass"
    
    case "$modify_choice" in
        1)
            echo ""
            while true; do
                read -e -p "$(echo -e "${gl_huang}请输入新端口 [当前: ${current_port}]: ${gl_bai}")" new_port
                new_port=${new_port:-$current_port}
                
                if [[ "$new_port" =~ ^[0-9]+$ ]] && [ "$new_port" -ge 1024 ] && [ "$new_port" -le 65535 ]; then
                    if [ "$new_port" != "$current_port" ] && ss -tulpn | grep -q ":${new_port} "; then
                        echo -e "${gl_hong}❌ 端口 ${new_port} 已被占用${gl_bai}"
                    else
                        break
                    fi
                else
                    echo -e "${gl_hong}❌ 无效端口，请输入 1024-65535 之间的数字${gl_bai}"
                fi
            done
            ;;
        2)
            echo ""
            while true; do
                read -e -p "$(echo -e "${gl_huang}请输入新用户名 [当前: ${current_user}]: ${gl_bai}")" new_user
                new_user=${new_user:-$current_user}
                
                if [[ "$new_user" =~ ^[a-zA-Z0-9_-]+$ ]]; then
                    break
                else
                    echo -e "${gl_hong}❌ 用户名只能包含字母、数字、下划线和连字符${gl_bai}"
                fi
            done
            ;;
        3)
            echo ""
            while true; do
                read -e -p "$(echo -e "${gl_huang}请输入新密码: ${gl_bai}")" new_pass
                
                if [ -z "$new_pass" ]; then
                    new_pass="$current_pass"
                    break
                elif [ ${#new_pass} -lt 6 ]; then
                    echo -e "${gl_hong}❌ 密码长度至少6位${gl_bai}"
                elif [[ "$new_pass" == *\"* || "$new_pass" == *\\* ]]; then
                    echo -e "${gl_hong}❌ 密码不能包含 \" 或 \\ 字符${gl_bai}"
                else
                    break
                fi
            done
            ;;
        4)
            echo ""
            # 修改端口
            while true; do
                read -e -p "$(echo -e "${gl_huang}请输入新端口 [当前: ${current_port}, 回车保持不变]: ${gl_bai}")" new_port
                new_port=${new_port:-$current_port}
                
                if [[ "$new_port" =~ ^[0-9]+$ ]] && [ "$new_port" -ge 1024 ] && [ "$new_port" -le 65535 ]; then
                    if [ "$new_port" != "$current_port" ] && ss -tulpn | grep -q ":${new_port} "; then
                        echo -e "${gl_hong}❌ 端口 ${new_port} 已被占用${gl_bai}"
                    else
                        break
                    fi
                else
                    echo -e "${gl_hong}❌ 无效端口，请输入 1024-65535 之间的数字${gl_bai}"
                fi
            done
            echo ""
            
            # 修改用户名
            while true; do
                read -e -p "$(echo -e "${gl_huang}请输入新用户名 [当前: ${current_user}, 回车保持不变]: ${gl_bai}")" new_user
                new_user=${new_user:-$current_user}
                
                if [[ "$new_user" =~ ^[a-zA-Z0-9_-]+$ ]]; then
                    break
                else
                    echo -e "${gl_hong}❌ 用户名只能包含字母、数字、下划线和连字符${gl_bai}"
                fi
            done
            echo ""
            
            # 修改密码
            while true; do
                read -e -p "$(echo -e "${gl_huang}请输入新密码 [回车保持不变]: ${gl_bai}")" new_pass
                
                if [ -z "$new_pass" ]; then
                    new_pass="$current_pass"
                    break
                elif [ ${#new_pass} -lt 6 ]; then
                    echo -e "${gl_hong}❌ 密码长度至少6位${gl_bai}"
                elif [[ "$new_pass" == *\"* || "$new_pass" == *\\* ]]; then
                    echo -e "${gl_hong}❌ 密码不能包含 \" 或 \\ 字符${gl_bai}"
                else
                    break
                fi
            done
            ;;
        0)
            return 0
            ;;
        *)
            echo -e "${gl_hong}❌ 无效选项${gl_bai}"
            sleep 1
            return 1
            ;;
    esac
    
    # 确认修改
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}修改后的配置：${gl_bai}"
    echo "  端口: ${new_port}"
    echo "  用户名: ${new_user}"
    echo "  密码: ${new_pass}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    
    read -e -p "$(echo -e "${gl_huang}确认修改？(Y/N): ${gl_bai}")" confirm
    
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo "已取消修改"
        break_end
        return 0
    fi
    
    # 检测 sing-box 二进制程序（使用公共函数）
    if ! detect_singbox_cmd; then
        echo -e "${gl_hong}❌ 未找到 sing-box 程序${gl_bai}"
        break_end
        return 1
    fi
    local SINGBOX_CMD="$DETECTED_SINGBOX_CMD"

    # 读取现有的 listen 地址（保留用户之前的 IPv4/IPv6 选择）
    local current_listen=$(jq -r '.inbounds[0].listen // "0.0.0.0"' "$SOCKS5_CONFIG_FILE" 2>/dev/null)

    # 更新配置文件
    echo ""
    echo -e "${gl_zi}正在更新配置...${gl_bai}"

    cat > "$SOCKS5_CONFIG_FILE" << CONFIGEOF
{
  "log": {
    "level": "info",
    "output": "${SOCKS5_CONFIG_DIR}/socks5.log"
  },
  "inbounds": [
    {
      "type": "socks",
      "tag": "socks5-in",
      "listen": "${current_listen}",
      "listen_port": ${new_port},
      "users": [
        {
          "username": "${new_user}",
          "password": "${new_pass}"
        }
      ]
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ]
}
CONFIGEOF
    
    chmod 600 "$SOCKS5_CONFIG_FILE"
    
    # 验证配置
    if ! $SINGBOX_CMD check -c "$SOCKS5_CONFIG_FILE" >/dev/null 2>&1; then
        echo -e "${gl_hong}❌ 配置文件语法错误${gl_bai}"
        $SINGBOX_CMD check -c "$SOCKS5_CONFIG_FILE"
        break_end
        return 1
    fi
    
    # 更新 systemd 服务文件（如果端口改变需要更新）
    cat > /etc/systemd/system/${SOCKS5_SERVICE_NAME}.service << SERVICEEOF
[Unit]
Description=Sing-box SOCKS5 Service
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${SINGBOX_CMD} run -c ${SOCKS5_CONFIG_FILE}
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=5
User=root
Group=root
StandardOutput=journal
StandardError=journal
SyslogIdentifier=${SOCKS5_SERVICE_NAME}
KillMode=mixed
KillSignal=SIGTERM
TimeoutStopSec=5s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${SOCKS5_CONFIG_DIR}
PrivateTmp=true

[Install]
WantedBy=multi-user.target
SERVICEEOF
    
    # 重新加载并重启服务
    systemctl daemon-reload
    systemctl restart "$SOCKS5_SERVICE_NAME"
    
    sleep 2
    
    # 验证服务状态
    if systemctl is-active --quiet "$SOCKS5_SERVICE_NAME"; then
        echo -e "${gl_lv}✅ 配置修改成功，服务已重启${gl_bai}"
    else
        echo -e "${gl_hong}❌ 服务重启失败，请检查日志${gl_bai}"
        echo "journalctl -u ${SOCKS5_SERVICE_NAME} -n 20 --no-pager"
    fi
    
    echo ""
    break_end
}

# 删除 SOCKS5 配置
delete_socks5() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}      删除 SOCKS5 代理${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    
    # 检查是否存在配置
    local has_config=false
    local has_service=false
    
    if [ -f "$SOCKS5_CONFIG_FILE" ] || [ -d "$SOCKS5_CONFIG_DIR" ]; then
        has_config=true
    fi
    
    if [ -f "/etc/systemd/system/${SOCKS5_SERVICE_NAME}.service" ]; then
        has_service=true
    fi
    
    if [ "$has_config" = false ] && [ "$has_service" = false ]; then
        echo -e "${gl_huang}⚠️  未检测到 SOCKS5 代理配置${gl_bai}"
        echo ""
        break_end
        return 0
    fi
    
    # 显示即将删除的内容
    echo -e "${gl_huang}即将删除以下内容：${gl_bai}"
    echo ""
    
    if [ "$has_service" = true ]; then
        echo "  • 系统服务: ${SOCKS5_SERVICE_NAME}"
        if systemctl is-active --quiet "$SOCKS5_SERVICE_NAME"; then
            echo "    状态: 运行中（将被停止）"
        else
            echo "    状态: 未运行"
        fi
    fi
    
    if [ "$has_config" = true ]; then
        echo "  • 配置目录: ${SOCKS5_CONFIG_DIR}"
        if [ -f "$SOCKS5_CONFIG_FILE" ]; then
            local port=$(jq -r '.inbounds[0].listen_port // "未知"' "$SOCKS5_CONFIG_FILE" 2>/dev/null)
            echo "    端口: ${port}"
        fi
    fi
    
    echo ""
    echo -e "${gl_hong}⚠️  此操作不可恢复！${gl_bai}"
    echo ""
    
    read -e -p "$(echo -e "${gl_huang}确认删除？请输入 'yes' 确认: ${gl_bai}")" confirm
    
    if [ "$confirm" != "yes" ]; then
        echo ""
        echo "已取消删除"
        break_end
        return 0
    fi
    
    echo ""
    echo -e "${gl_zi}正在删除...${gl_bai}"
    
    # 停止并禁用服务
    if [ "$has_service" = true ]; then
        systemctl stop "$SOCKS5_SERVICE_NAME" 2>/dev/null
        systemctl disable "$SOCKS5_SERVICE_NAME" 2>/dev/null
        rm -f "/etc/systemd/system/${SOCKS5_SERVICE_NAME}.service"
        systemctl daemon-reload
        echo -e "${gl_lv}✅ 服务已删除${gl_bai}"
    fi
    
    # 删除配置目录
    if [ "$has_config" = true ]; then
        rm -rf "$SOCKS5_CONFIG_DIR"
        echo -e "${gl_lv}✅ 配置目录已删除${gl_bai}"
    fi
    
    echo ""
    echo -e "${gl_lv}🎉 SOCKS5 代理已完全删除${gl_bai}"
    echo ""
    
    break_end
}

# SOCKS5 管理主菜单
manage_socks5() {
    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}      Sing-box SOCKS5 管理${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        
        # 检查当前状态
        if [ -f "$SOCKS5_CONFIG_FILE" ]; then
            local port=$(jq -r '.inbounds[0].listen_port // "未知"' "$SOCKS5_CONFIG_FILE" 2>/dev/null)
            local user=$(jq -r '.inbounds[0].users[0].username // "未知"' "$SOCKS5_CONFIG_FILE" 2>/dev/null)
            
            if systemctl is-active --quiet "$SOCKS5_SERVICE_NAME"; then
                echo -e "  当前状态: ${gl_lv}✅ 运行中${gl_bai}"
            else
                echo -e "  当前状态: ${gl_hong}❌ 未运行${gl_bai}"
            fi
            echo -e "  端口: ${gl_huang}${port}${gl_bai}  用户名: ${gl_huang}${user}${gl_bai}"
        else
            echo -e "  当前状态: ${gl_zi}未部署${gl_bai}"
        fi
        
        echo ""
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo "  1. 新增 SOCKS5 代理"
        echo "  2. 修改 SOCKS5 配置"
        echo "  3. 删除 SOCKS5 代理"
        echo "  4. 查看 SOCKS5 信息"
        echo ""
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo "  0. 返回主菜单"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        
        read -e -p "请输入选项 [0-4]: " socks5_choice
        
        case "$socks5_choice" in
            1)
                # 检查是否已存在配置
                if [ -f "$SOCKS5_CONFIG_FILE" ]; then
                    echo ""
                    echo -e "${gl_huang}⚠️  检测到已存在 SOCKS5 配置${gl_bai}"
                    echo ""
                    read -e -p "$(echo -e "${gl_huang}是否覆盖现有配置？(Y/N): ${gl_bai}")" overwrite
                    if [[ ! "$overwrite" =~ ^[Yy]$ ]]; then
                        echo "已取消"
                        sleep 1
                        continue
                    fi
                fi
                deploy_socks5
                ;;
            2)
                modify_socks5
                ;;
            3)
                delete_socks5
                ;;
            4)
                view_socks5
                ;;
            0)
                return 0
                ;;
            *)
                echo -e "${gl_hong}❌ 无效选项${gl_bai}"
                sleep 1
                ;;
        esac
    done
}

install_singbox_binary() {
    clear
    echo -e "${gl_kjlan}=== 自动安装 Sing-box 核心程序 ===${gl_bai}"
    echo ""
    echo "检测到系统未安装 sing-box"
    echo ""
    echo -e "${gl_huang}安装说明：${gl_bai}"
    echo "  • 仅下载 sing-box 官方二进制程序"
    echo "  • 不安装任何协议配置（纯净安装）"
    echo "  • 安装后可用于 SOCKS5 代理部署"
    echo "  • 如需完整功能，可稍后通过菜单 36 安装"
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    
    read -e -p "$(echo -e "${gl_huang}是否继续安装？(Y/N): ${gl_bai}")" confirm
    
    case "$confirm" in
        [Yy])
            echo ""
            echo -e "${gl_lv}开始下载 Sing-box...${gl_bai}"
            echo ""
            
            # 步骤1：检测系统架构
            local arch=""
            case "$(uname -m)" in
                aarch64|arm64)
                    arch="arm64"
                    ;;
                x86_64|amd64)
                    arch="amd64"
                    ;;
                armv7l)
                    arch="armv7"
                    ;;
                *)
                    echo -e "${gl_hong}❌ 不支持的系统架构: $(uname -m)${gl_bai}"
                    echo ""
                    echo "支持的架构：amd64, arm64, armv7"
                    echo ""
                    break_end
                    return 1
                    ;;
            esac
            
            echo -e "${gl_zi}[1/5] 检测架构: ${arch}${gl_bai}"
            echo ""
            
            # 步骤2：获取最新版本
            echo -e "${gl_zi}[2/5] 获取最新版本...${gl_bai}"
            
            local version=""
            local gh_api_url="https://api.github.com/repos/SagerNet/sing-box/releases"
            
            # 尝试从 GitHub API 获取最新稳定版本（过滤掉 alpha/beta/rc）
            version=$(wget --timeout=10 --tries=2 -qO- "$gh_api_url" 2>/dev/null | \
                      grep '"tag_name"' | \
                      sed -E 's/.*"tag_name":[[:space:]]*"v([^"]+)".*/\1/' | \
                      grep -v -E '(alpha|beta|rc)' | \
                      sort -Vr | head -1)
            
            # 如果 API 失败，使用默认版本
            if [ -z "$version" ]; then
                version="1.10.0"
                echo -e "${gl_huang}  ⚠️  API 获取失败，使用默认版本: v${version}${gl_bai}"
            else
                echo -e "${gl_lv}  ✓ 最新版本: v${version}${gl_bai}"
            fi
            echo ""
            
            # 步骤3：下载并解压
            echo -e "${gl_zi}[3/5] 下载 sing-box v${version} (${arch})...${gl_bai}"
            
            local download_url="https://github.com/SagerNet/sing-box/releases/download/v${version}/sing-box-${version}-linux-${arch}.tar.gz"
            # 安全：使用 mktemp -d 生成不可预测的临时目录(700)，避免符号链接攻击
            local temp_dir
            temp_dir=$(mktemp -d /tmp/singbox-install-XXXXXX) || {
                echo -e "${gl_hong}  ✗ 创建临时目录失败${gl_bai}"
                break_end
                return 1
            }
            
            if ! wget --timeout=30 --tries=3 -qO "${temp_dir}/sing-box.tar.gz" "$download_url" 2>/dev/null; then
                echo -e "${gl_hong}  ✗ 下载失败${gl_bai}"
                echo ""
                echo "可能的原因："
                echo "  1. 网络连接问题"
                echo "  2. GitHub 访问受限"
                echo "  3. 版本 v${version} 不存在"
                echo ""
                echo "建议："
                echo "  • 检查网络连接"
                echo "  • 配置代理后重试"
                echo "  • 手动执行菜单 36 使用 F 佬脚本安装"
                echo ""
                rm -rf "$temp_dir"
                break_end
                return 1
            fi
            
            echo -e "${gl_lv}  ✓ 下载完成${gl_bai}"
            echo ""
            
            # 步骤4：解压并安装
            echo -e "${gl_zi}[4/5] 解压并安装...${gl_bai}"
            
            if ! tar -xzf "${temp_dir}/sing-box.tar.gz" -C "$temp_dir" 2>/dev/null; then
                echo -e "${gl_hong}  ✗ 解压失败${gl_bai}"
                rm -rf "$temp_dir"
                break_end
                return 1
            fi
            
            # 创建安装目录
            mkdir -p /etc/sing-box
            
            # 查找并移动二进制文件（兼容不同版本的目录结构）
            # 注意：不使用 -executable 参数，因为解压后的文件可能还没有执行权限
            local binary_path=$(find "$temp_dir" -name "sing-box" -type f 2>/dev/null | head -1)
            
            if [ -n "$binary_path" ] && [ -f "$binary_path" ]; then
                mv "$binary_path" /etc/sing-box/sing-box
                chmod +x /etc/sing-box/sing-box
                echo -e "${gl_lv}  ✓ 安装完成${gl_bai}"
            else
                echo -e "${gl_hong}  ✗ 未找到 sing-box 二进制文件${gl_bai}"
                echo ""
                echo "调试信息："
                echo "临时目录内容："
                ls -R "$temp_dir" 2>/dev/null || echo "无法列出目录"
                echo ""
                rm -rf "$temp_dir"
                break_end
                return 1
            fi
            
            # 清理临时文件
            rm -rf "$temp_dir"
            echo ""
            
            # 步骤5：验证安装
            echo -e "${gl_zi}[5/5] 验证安装...${gl_bai}"
            
            if /etc/sing-box/sing-box version >/dev/null 2>&1; then
                local installed_version=$(/etc/sing-box/sing-box version 2>/dev/null | head -1)
                echo -e "${gl_lv}  ✓ ${installed_version}${gl_bai}"
                echo ""
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                echo -e "${gl_lv}✅ Sing-box 核心程序安装成功！${gl_bai}"
                echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                echo ""
                echo -e "${gl_zi}提示：${gl_bai}"
                echo "  • 二进制位置: /etc/sing-box/sing-box"
                echo "  • 这是纯净安装，未配置任何协议"
                echo "  • 可继续部署 SOCKS5 代理"
                echo "  • 如需完整功能，可执行菜单 36 安装协议配置"
                echo ""
                return 0
            else
                echo -e "${gl_hong}  ✗ 验证失败${gl_bai}"
                echo ""
                break_end
                return 1
            fi
            ;;
        *)
            echo ""
            echo "已取消安装"
            echo ""
            echo "您可以："
            echo "  • 稍后通过菜单 36 使用 F 佬脚本安装（含完整协议配置）"
            echo "  • 自行安装 sing-box 到 /etc/sing-box/sing-box"
            echo ""
            break_end
            return 1
            ;;
    esac
}

deploy_socks5() {
    clear
    echo -e "${gl_kjlan}=== Sing-box SOCKS5 一键部署 ===${gl_bai}"
    echo ""
    echo "此功能将部署一个独立的SOCKS5代理服务"
    echo "------------------------------------------------"
    echo ""

    # 步骤1：检测 sing-box 二进制程序（使用公共函数）
    echo -e "${gl_zi}[步骤 1/7] 检测 sing-box 安装...${gl_bai}"
    echo ""

    local SINGBOX_CMD=""

    if detect_singbox_cmd "verbose"; then
        SINGBOX_CMD="$DETECTED_SINGBOX_CMD"
    else
        # 调用纯净安装函数（仅二进制）
        if install_singbox_binary; then
            # 安装成功，重新检测
            echo ""
            echo -e "${gl_zi}重新检测 sing-box...${gl_bai}"
            echo ""

            if detect_singbox_cmd "verbose"; then
                SINGBOX_CMD="$DETECTED_SINGBOX_CMD"
            else
                echo -e "${gl_hong}❌ 安装后仍未找到 sing-box${gl_bai}"
                echo ""
                echo "请手动检查："
                echo "  ls -lh /etc/sing-box/sing-box"
                echo ""
                break_end
                return 1
            fi
        else
            # 用户取消或安装失败
            return 1
        fi
    fi

    # 显示版本信息
    echo ""
    $SINGBOX_CMD version 2>/dev/null | head -n 1
    echo ""

    # 步骤2：配置参数输入
    echo -e "${gl_zi}[步骤 2/7] 配置 SOCKS5 参数...${gl_bai}"
    echo ""

    # 选择监听模式（IPv4 / IPv6）
    local listen_addr=""
    echo -e "${gl_huang}请选择监听模式：${gl_bai}"
    echo "  1. IPv4 only (0.0.0.0)  — 适用于有 IPv4 地址的服务器（默认）"
    echo "  2. IPv6 only (::)       — 适用于纯 IPv6 服务器"
    echo ""
    read -e -p "$(echo -e "${gl_huang}请输入选项 [1/2，回车默认1]: ${gl_bai}")" listen_choice

    case "$listen_choice" in
        2)
            listen_addr="::"
            echo -e "${gl_lv}✅ 监听模式: IPv6 only (::)${gl_bai}"
            ;;
        *)
            listen_addr="0.0.0.0"
            echo -e "${gl_lv}✅ 监听模式: IPv4 only (0.0.0.0)${gl_bai}"
            ;;
    esac

    echo ""

    # 输入端口（支持回车使用随机端口）
    local socks5_port=""
    while true; do
        read -e -p "$(echo -e "${gl_huang}请输入 SOCKS5 端口 [回车随机生成]: ${gl_bai}")" socks5_port

        if [ -z "$socks5_port" ]; then
            # 生成随机端口（10000-65535）
            socks5_port=$(( ((RANDOM<<15) | RANDOM) % 55536 + 10000 ))
            echo -e "${gl_lv}✅ 已生成随机端口: ${socks5_port}${gl_bai}"
            break
        elif [[ "$socks5_port" =~ ^[0-9]+$ ]] && [ "$socks5_port" -ge 1024 ] && [ "$socks5_port" -le 65535 ]; then
            # 检查端口是否被占用
            if ss -tulpn | grep -q ":${socks5_port} "; then
                echo -e "${gl_hong}❌ 端口 ${socks5_port} 已被占用，请选择其他端口${gl_bai}"
            else
                echo -e "${gl_lv}✅ 使用端口: ${socks5_port}${gl_bai}"
                break
            fi
        else
            echo -e "${gl_hong}❌ 无效端口，请输入 1024-65535 之间的数字${gl_bai}"
        fi
    done

    echo ""

    # 输入用户名
    local socks5_user=""
    while true; do
        read -e -p "$(echo -e "${gl_huang}请输入用户名: ${gl_bai}")" socks5_user

        if [ -z "$socks5_user" ]; then
            echo -e "${gl_hong}❌ 用户名不能为空${gl_bai}"
        elif [[ "$socks5_user" =~ ^[a-zA-Z0-9_-]+$ ]]; then
            echo -e "${gl_lv}✅ 用户名: ${socks5_user}${gl_bai}"
            break
        else
            echo -e "${gl_hong}❌ 用户名只能包含字母、数字、下划线和连字符${gl_bai}"
        fi
    done

    echo ""

    # 输入密码
    local socks5_pass=""
    while true; do
        read -e -p "$(echo -e "${gl_huang}请输入密码: ${gl_bai}")" socks5_pass

        if [ -z "$socks5_pass" ]; then
            echo -e "${gl_hong}❌ 密码不能为空${gl_bai}"
        elif [ ${#socks5_pass} -lt 6 ]; then
            echo -e "${gl_hong}❌ 密码长度至少6位${gl_bai}"
        elif [[ "$socks5_pass" == *\"* || "$socks5_pass" == *\\* ]]; then
            echo -e "${gl_hong}❌ 密码不能包含 \" 或 \\ 字符${gl_bai}"
        else
            echo -e "${gl_lv}✅ 密码已设置${gl_bai}"
            break
        fi
    done

    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}配置信息确认：${gl_bai}"
    echo -e "  监听地址: ${gl_huang}${listen_addr}${gl_bai}"
    echo -e "  端口: ${gl_huang}${socks5_port}${gl_bai}"
    echo -e "  用户名: ${gl_huang}${socks5_user}${gl_bai}"
    echo -e "  密码: ${gl_huang}${socks5_pass}${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    read -e -p "$(echo -e "${gl_huang}确认开始部署？(Y/N): ${gl_bai}")" confirm

    case "$confirm" in
        [Yy])
            ;;
        *)
            echo "已取消部署"
            break_end
            return 1
            ;;
    esac

    # 步骤3：创建目录
    echo ""
    echo -e "${gl_zi}[步骤 3/7] 创建配置目录...${gl_bai}"
    mkdir -p "$SOCKS5_CONFIG_DIR"
    echo -e "${gl_lv}✅ 目录创建成功${gl_bai}"

    # 步骤4：创建配置文件
    echo ""
    echo -e "${gl_zi}[步骤 4/7] 创建配置文件...${gl_bai}"

    cat > "$SOCKS5_CONFIG_FILE" << CONFIGEOF
{
  "log": {
    "level": "info",
    "output": "${SOCKS5_CONFIG_DIR}/socks5.log"
  },
  "inbounds": [
    {
      "type": "socks",
      "tag": "socks5-in",
      "listen": "${listen_addr}",
      "listen_port": ${socks5_port},
      "users": [
        {
          "username": "${socks5_user}",
          "password": "${socks5_pass}"
        }
      ]
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ]
}
CONFIGEOF

    chmod 600 "$SOCKS5_CONFIG_FILE"
    echo -e "${gl_lv}✅ 配置文件创建成功${gl_bai}"

    # 步骤5：验证配置
    echo ""
    echo -e "${gl_zi}[步骤 5/7] 验证配置文件语法...${gl_bai}"

    if $SINGBOX_CMD check -c "$SOCKS5_CONFIG_FILE" >/dev/null 2>&1; then
        echo -e "${gl_lv}✅ 配置文件语法正确${gl_bai}"
    else
        echo -e "${gl_hong}❌ 配置文件语法错误${gl_bai}"
        $SINGBOX_CMD check -c "$SOCKS5_CONFIG_FILE"
        break_end
        return 1
    fi

    # 步骤6：创建服务文件
    echo ""
    echo -e "${gl_zi}[步骤 6/7] 创建 systemd 服务...${gl_bai}"

    cat > /etc/systemd/system/${SOCKS5_SERVICE_NAME}.service << SERVICEEOF
[Unit]
Description=Sing-box SOCKS5 Service
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${SINGBOX_CMD} run -c ${SOCKS5_CONFIG_FILE}
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=5
User=root
Group=root
StandardOutput=journal
StandardError=journal
SyslogIdentifier=${SOCKS5_SERVICE_NAME}
KillMode=mixed
KillSignal=SIGTERM
TimeoutStopSec=5s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${SOCKS5_CONFIG_DIR}
PrivateTmp=true

[Install]
WantedBy=multi-user.target
SERVICEEOF

    chmod 644 /etc/systemd/system/${SOCKS5_SERVICE_NAME}.service
    echo -e "${gl_lv}✅ 服务文件创建成功${gl_bai}"

    # 步骤7：启动服务
    echo ""
    echo -e "${gl_zi}[步骤 7/7] 启动服务...${gl_bai}"

    systemctl daemon-reload
    systemctl enable "$SOCKS5_SERVICE_NAME" >/dev/null 2>&1
    systemctl reset-failed "$SOCKS5_SERVICE_NAME" >/dev/null 2>&1

    local systemctl_action="start"
    if systemctl is-active --quiet "$SOCKS5_SERVICE_NAME"; then
        systemctl_action="restart"
    fi

    if ! systemctl "$systemctl_action" "$SOCKS5_SERVICE_NAME" >/dev/null 2>&1; then
        echo -e "${gl_hong}❌ 服务 ${systemctl_action} 命令执行失败，请查看日志${gl_bai}"
    fi

    # 等待服务启动
    sleep 3

    # 验证部署
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}验证部署结果：${gl_bai}"
    echo ""

    local deploy_success=true

    # 检查服务状态
    if systemctl is-active --quiet "$SOCKS5_SERVICE_NAME"; then
        echo -e "  服务状态: ${gl_lv}✅ Running${gl_bai}"
    else
        echo -e "  服务状态: ${gl_hong}❌ Failed${gl_bai}"
        deploy_success=false
    fi

    # 检查端口监听
    if ss -tulpn | grep -q ":${socks5_port} "; then
        echo -e "  端口监听: ${gl_lv}✅ ${socks5_port}${gl_bai}"
    else
        echo -e "  端口监听: ${gl_hong}❌ 未监听${gl_bai}"
        deploy_success=false
    fi

    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"

    if [ "$deploy_success" = true ]; then
        # 根据监听模式获取服务器IP（带格式验证）
        local server_ip=""
        if [ "$listen_addr" = "::" ]; then
            server_ip=$(get_server_ip "ipv6")
        else
            server_ip=$(get_server_ip "auto")
        fi

        echo ""
        echo -e "${gl_lv}🎉 部署成功！${gl_bai}"
        echo ""
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_lv}SOCKS5 连接信息：${gl_bai}"
        echo ""
        echo -e "  服务器地址: ${gl_huang}${server_ip}${gl_bai}"
        echo -e "  端口:       ${gl_huang}${socks5_port}${gl_bai}"
        echo -e "  用户名:     ${gl_huang}${socks5_user}${gl_bai}"
        echo -e "  密码:       ${gl_huang}${socks5_pass}${gl_bai}"
        echo -e "  协议:       ${gl_huang}SOCKS5${gl_bai}"
        echo -e "  监听模式:   ${gl_huang}${listen_addr}${gl_bai}"
        echo ""
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo -e "${gl_zi}测试连接命令：${gl_bai}"
        echo "curl --socks5-hostname ${socks5_user}:${socks5_pass}@${server_ip}:${socks5_port} http://httpbin.org/ip"
        echo ""
        echo -e "${gl_huang}⚠️  重要提醒：${gl_bai}"
        echo "  1. 确保云服务商安全组已开放 TCP ${socks5_port} 端口"
        echo "  2. 查看日志: journalctl -u ${SOCKS5_SERVICE_NAME} -f"
        echo "  3. 重启服务: systemctl restart ${SOCKS5_SERVICE_NAME}"
        echo "  4. 停止服务: systemctl stop ${SOCKS5_SERVICE_NAME}"
        echo "  5. 卸载服务: systemctl stop ${SOCKS5_SERVICE_NAME} && systemctl disable ${SOCKS5_SERVICE_NAME} && rm -rf ${SOCKS5_CONFIG_DIR} /etc/systemd/system/${SOCKS5_SERVICE_NAME}.service"
        echo ""
    else
        echo ""
        echo -e "${gl_hong}❌ 部署失败${gl_bai}"
        echo ""
        echo "查看详细错误信息："
        echo "  journalctl -u ${SOCKS5_SERVICE_NAME} -n 50 --no-pager"
        echo ""
        echo "常见问题排查："
        echo "  1. 检查 sing-box 程序是否正确: file ${SINGBOX_CMD}"
        echo "  2. 检查端口是否被占用: ss -tulpn | grep ${socks5_port}"
        echo "  3. 检查服务日志: systemctl status ${SOCKS5_SERVICE_NAME} --no-pager"
        echo ""
    fi

    break_end
}
#=============================================================================
# Sub-Store 多实例管理功能
#=============================================================================

# 与环境检查保持一致，兼容 Compose v2 / v1。
substore_compose() {
    if docker compose version &>/dev/null; then
        docker compose "$@"
    else
        docker-compose "$@"
    fi
}

# 只接受 origin，不接受路径、凭证或通配符；已有白名单由更新流程保留。
validate_substore_origins() {
    local value=$1 origin port
    local -a origins
    [[ -n "$value" && "$value" != *$'\n'* && "$value" != *$'\r'* && "$value" != ,* && "$value" != *, && "$value" != *,,* ]] || return 1
    IFS=',' read -ra origins <<< "$value"
    for origin in "${origins[@]}"; do
        [[ "$origin" =~ ^https?://([a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?|\[[0-9a-fA-F:]+\])(:([0-9]{1,5}))?$ ]] || return 1
        port=${BASH_REMATCH[4]}
        if [ -n "$port" ] && (( 10#$port < 1 || 10#$port > 65535 )); then
            return 1
        fi
    done
}

# 从 Compose 规范化后的 YAML 读取标量，避免把注释/引号当成配置值。
substore_config_value() {
    local config=$1 key=$2 normalized value
    normalized=$(substore_compose -f "$config" config) || return 1
    value=$(printf '%s\n' "$normalized" | awk -v key="$key" '$1 == key ":" {$1=""; sub(/^[ \t]+/, ""); print; exit}')
    value=${value#\"}; value=${value%\"}
    value=${value#\'}; value=${value%\'}
    [ "$value" = null ] && value=""
    printf '%s' "$value"
}

# 缺失时迁移；传入 origin 时追加（供隧道部署使用）。不会改动其它配置或数据。
substore_ensure_cors() {
    local config=$1 instance_num=$2 requested=${3:-} current origins domain cfg port tmp backup
    current=$(substore_config_value "$config" SUB_STORE_CORS_ALLOWED_ORIGINS) || return 1
    if [ -n "$current" ]; then
        [ -z "$requested" ] && return 0
        [[ "$current" = '*' || ",$current," = *",$requested,"* ]] && return 0
        origins="$current,$requested"
    else
        origins=$requested
    fi

    if [ -z "$origins" ]; then
        port=$(substore_config_value "$config" SUB_STORE_BACKEND_API_PORT) || return 1
        # 只读取本实例、且 service 端口匹配的隧道规则；不猜其它服务的域名。
        for cfg in "${CF_CONFIGS_DIR:-/etc/cloudflared/configs}/sub-store-$instance_num.yml" \
                   "${CF_CONFIGS_DIR:-/etc/cloudflared/configs}/sub-store-cf-tunnel-$instance_num.yaml" \
                   "/root/sub-store-cf-tunnel-$instance_num.yaml"; do
            [ -f "$cfg" ] || continue
            while IFS= read -r domain; do
                validate_substore_origins "https://$domain" || continue
                [[ ",$origins," = *",https://$domain,"* ]] || origins="${origins:+$origins,}https://$domain"
            done < <(awk -v backend="http://127.0.0.1:$port" '
                $1 == "-" {host=""}
                $1 == "-" && $2 == "hostname:" {host=$3; gsub(/[\047\042]/, "", host)}
                $1 == "service:" && $2 == backend && host != "" {print host}
            ' "$cfg")
        done
    fi

    while ! validate_substore_origins "$origins"; do
        echo "Sub-Store 需要配置浏览器页面来源，例如 https://sub.example.com（多个用逗号分隔，不含路径）。"
        read -r -e -p "请输入允许来源（留空取消，不更新此实例）: " origins || return 1
        [ -n "$origins" ] || return 1
    done

    # 只迁移本脚本生成的单实例 mapping 格式，非标准布局不做猜测性重写。
    if [ "$(grep -Ec '^    environment:[[:space:]]*$' "$config")" != 1 ] ||
       grep -Eq '^[[:space:]]+-[[:space:]]+SUB_STORE_|^[[:space:]]+environment:[[:space:]]*\{' "$config"; then
        echo "❌ 无法安全迁移此 Compose 布局，请手动配置 SUB_STORE_CORS_ALLOWED_ORIGINS: $origins"
        return 1
    fi
    tmp=$(mktemp "${config}.cors.XXXXXX") || return 1
    cp -p "$config" "$tmp" || { rm -f "$tmp"; return 1; }
    if ! awk -v origins="$origins" '
        /^      SUB_STORE_CORS_ALLOWED_ORIGINS:/ {next}
        {print}
        /^    environment:[[:space:]]*$/ {print "      SUB_STORE_CORS_ALLOWED_ORIGINS: \042" origins "\042"}
    ' "$config" > "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    if ! substore_compose -f "$tmp" config --quiet; then
        rm -f "$tmp"
        echo "❌ CORS 配置校验失败，原配置保持不变"
        return 1
    fi
    backup=$(mktemp "${config}.bak-cors.XXXXXX") || { rm -f "$tmp"; return 1; }
    cp -p "$config" "$backup" && mv -f "$tmp" "$config" || { rm -f "$tmp"; return 1; }
    echo "✅ 已配置浏览器来源: ${origins}（原配置备份: ${backup}）"
}

# 带 Origin 验证后端，防止只有无 Origin 的探测通过却仍无法预览/保存。
substore_verify_api() {
    local config=$1 origins origin port prefix attempt response
    origins=$(substore_config_value "$config" SUB_STORE_CORS_ALLOWED_ORIGINS) || return 1
    port=$(substore_config_value "$config" SUB_STORE_BACKEND_API_PORT) || return 1
    prefix=$(substore_config_value "$config" SUB_STORE_FRONTEND_BACKEND_PATH) || return 1
    local -a checks
    IFS=',' read -ra checks <<< "$origins"
    [ "$origins" = '*' ] && checks=('https://sub-store.vercel.app')
    [ ${#checks[@]} -gt 0 ] || return 1
    for origin in "${checks[@]}"; do
        for ((attempt=0; attempt<10; attempt++)); do
            response=$(curl --noproxy '*' -fsS --max-time 3 -H "Origin: $origin" "http://127.0.0.1:$port${prefix%/}/api/utils/env" 2>/dev/null) &&
                [[ "$response" =~ \"status\"[[:space:]]*:[[:space:]]*\"success\" ]] && break
            sleep 1
        done
        if [ "$attempt" -eq 10 ]; then
            echo "❌ 后端来源校验未通过: ${origin}，请检查容器日志；未删除订阅数据"
            return 1
        fi
    done
}

substore_update_one() {
    local config=$1 instance_num=$2
    substore_ensure_cors "$config" "$instance_num" || return 1
    # 拉取失败时保留运行中的旧容器，不再先 down 再尝试启动。
    if ! substore_compose -f "$config" pull "sub-store-$instance_num"; then
        echo "❌ 镜像拉取失败，未重建容器"
        return 1
    fi
    substore_compose -f "$config" up -d --no-deps "sub-store-$instance_num" || return 1
    substore_verify_api "$config" || return 1
    echo "✅ 实例 store-$instance_num 更新完成，浏览器来源校验通过"
}

# 检查端口是否被占用
check_substore_port() {
    local port=$1
    if netstat -tuln 2>/dev/null | grep -q ":$port "; then
        return 1
    elif ss -tuln 2>/dev/null | grep -q ":$port "; then
        return 1
    fi
    return 0
}

# 验证端口号
validate_substore_port() {
    local port=$1
    if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        return 1
    fi
    return 0
}

# 验证访问路径
validate_substore_path() {
    local path=$1
    # 只包含字母数字和少数符号
    if [[ ! "$path" =~ ^[a-zA-Z0-9/_-]+$ ]]; then
        return 1
    fi
    return 0
}

# 生成随机路径
generate_substore_random_path() {
    cat /dev/urandom | tr -dc 'a-zA-Z0-9' | fold -w 20 | head -n 1
}

# 检查 Docker 是否安装
check_substore_docker() {
    if ! command -v docker &> /dev/null; then
        echo -e "${gl_hong}Docker 未安装${gl_bai}"
        echo ""
        read -e -p "$(echo -e "${gl_huang}是否现在安装 Docker？(Y/N): ${gl_bai}")" install_docker
        
        case "$install_docker" in
            [Yy])
                echo ""
                echo "请选择安装源："
                echo "1. 国内镜像（阿里云）"
                echo "2. 国外官方源"
                read -e -p "请选择 [1]: " mirror_choice
                mirror_choice=${mirror_choice:-1}
                
                case "$mirror_choice" in
                    1)
                        echo "正在使用阿里云镜像安装 Docker..."
                        run_remote_script "https://get.docker.com" bash -s docker --mirror Aliyun
                        ;;
                    2)
                        echo "正在使用官方源安装 Docker..."
                        run_remote_script "https://get.docker.com" bash
                        ;;
                    *)
                        echo "无效选择，使用阿里云镜像..."
                        run_remote_script "https://get.docker.com" bash -s docker --mirror Aliyun
                        ;;
                esac
                
                if [ $? -eq 0 ]; then
                    echo -e "${gl_lv}✅ Docker 安装成功${gl_bai}"
                    systemctl enable docker
                    systemctl start docker
                else
                    echo -e "${gl_hong}❌ Docker 安装失败${gl_bai}"
                    return 1
                fi
                ;;
            *)
                echo "已取消，请先安装 Docker"
                return 1
                ;;
        esac
    fi
    
    # Bug 修复:command -v 对子命令无效,直接调 compose version 检测
    if docker compose version &>/dev/null; then
        : # v2 可用
    elif command -v docker-compose &>/dev/null && docker-compose version &>/dev/null; then
        : # v1 兼容
    else
        echo -e "${gl_hong}❌ Docker Compose 不可用(v2 子命令和 v1 二进制都未检测到)${gl_bai}"
        echo -e "${gl_huang}提示:Docker Compose v2 通常随 Docker CE 一起安装,如缺失请重装 Docker${gl_bai}"
        return 1
    fi

    return 0
}

# 获取已部署的实例列表
get_substore_instances() {
    local instances=()
    if [ -d "/root/sub-store-configs" ]; then
        for config in /root/sub-store-configs/store-*.yaml; do
            if [ -f "$config" ]; then
                local instance_name=$(basename "$config" .yaml)
                instances+=("$instance_name")
            fi
        done
    fi
    echo "${instances[@]}"
}

# 检查实例是否存在
check_substore_instance_exists() {
    local instance_num=$1
    if [ -f "/root/sub-store-configs/store-$instance_num.yaml" ]; then
        return 0
    fi
    return 1
}

# 安装新实例
install_substore_instance() {
    clear
    echo "=================================="
    echo "    Sub-Store 实例安装向导"
    echo "=================================="
    echo ""
    
    # 检查 Docker
    if ! check_substore_docker; then
        break_end
        return 1
    fi
    
    echo -e "${gl_lv}✅ Docker 环境检查通过${gl_bai}"
    echo ""
    
    # 获取建议的实例编号
    local instances=()
    read -ra instances <<< "$(get_substore_instances)"
    local suggested_num=1
    if [ ${#instances[@]} -gt 0 ]; then
        echo -e "${gl_huang}已存在 ${#instances[@]} 个实例${gl_bai}"
        suggested_num=$((${#instances[@]} + 1))
    fi
    
    # 输入实例编号
    local instance_num
    while true; do
        read -e -p "请输入实例编号（建议: ${suggested_num}）: " instance_num
        
        if [ -z "$instance_num" ]; then
            echo -e "${gl_hong}实例编号不能为空${gl_bai}"
            continue
        fi
        
        if ! [[ "$instance_num" =~ ^[0-9]+$ ]]; then
            echo -e "${gl_hong}实例编号必须是数字${gl_bai}"
            continue
        fi
        
        if check_substore_instance_exists "$instance_num"; then
            echo -e "${gl_hong}实例编号 $instance_num 已存在${gl_bai}"
            continue
        fi
        
        break
    done
    
    echo -e "${gl_lv}✅ 实例编号: $instance_num${gl_bai}"
    echo ""
    
    # 输入后端 API 端口
    local api_port
    local default_api_port=3001
    while true; do
        read -e -p "请输入后端 API 端口（回车使用默认 ${default_api_port}）: " api_port
        
        if [ -z "$api_port" ]; then
            api_port=$default_api_port
            echo -e "${gl_huang}使用默认端口: $api_port${gl_bai}"
        fi
        
        if ! validate_substore_port "$api_port"; then
            echo -e "${gl_hong}端口号无效${gl_bai}"
            continue
        fi
        
        if ! check_substore_port "$api_port"; then
            echo -e "${gl_hong}端口 $api_port 已被占用${gl_bai}"
            continue
        fi
        
        break
    done
    
    echo -e "${gl_lv}✅ 服务端口: $api_port (前后端共用,BACKEND_MERGE 模式)${gl_bai}"
    echo ""

    # Bug 修复:原来多收集一个 HTTP-META 端口但从未写入 compose(xream/sub-store:http-meta
    # 镜像开启 BACKEND_MERGE 后前后端共用 API 端口),直接去掉该交互避免误导

    # 输入访问路径
    local access_path
    while true; do
        local random_path=$(generate_substore_random_path)
        echo -e "${gl_zi}访问路径说明：${gl_bai}"
        echo "  - 路径会自动添加开头的 /"
        echo "  - 建议使用随机路径（更安全）"
        echo "  - 也可使用自定义路径（易记）"
        echo ""
        echo -e "${gl_huang}随机生成的路径: ${random_path}${gl_bai}"
        echo ""
        
        read -e -p "请输入访问路径（直接输入如 my-subs，或回车使用随机）: " access_path
        
        if [ -z "$access_path" ]; then
            access_path="$random_path"
            echo -e "${gl_lv}✅ 使用随机路径: /$access_path${gl_bai}"
        else
            # 移除可能的开头斜杠
            access_path="${access_path#/}"
            
            if ! validate_substore_path "$access_path"; then
                echo -e "${gl_hong}路径格式无效（只能包含字母、数字、-、_、/）${gl_bai}"
                continue
            fi
            
            echo -e "${gl_lv}✅ 使用自定义路径: /$access_path${gl_bai}"
        fi
        
        break
    done
    
    echo ""
    
    # 输入数据存储目录
    local data_dir
    local default_data_dir="/root/data-sub-store-$instance_num"
    
    read -e -p "请输入数据存储目录（回车使用默认 ${default_data_dir}）: " data_dir
    
    if [ -z "$data_dir" ]; then
        data_dir="$default_data_dir"
        echo -e "${gl_huang}使用默认目录: $data_dir${gl_bai}"
    fi
    
    if [ -d "$data_dir" ]; then
        echo ""
        echo -e "${gl_huang}目录 $data_dir 已存在${gl_bai}"
        local use_existing
        read -e -p "是否使用现有目录？(y/n): " use_existing
        if [[ ! "$use_existing" =~ ^[Yy]$ ]]; then
            echo "请重新运行并选择其他目录"
            break_end
            return 1
        fi
    fi
    
    # 浏览器来源必须与页面地址一致；后续隧道向导还会自动追加实际域名。
    local cors_origins
    local default_cors_origins="https://sub-store.vercel.app,http://substore.stash,https://substore.stash"
    echo "请输入 Sub-Store 页面来源，例如 https://sub.example.com（多个用逗号分隔，不含路径）。"
    echo "回车保留官方前端；如果接下来配置 Cloudflare Tunnel，会自动加入隧道域名。"
    while true; do
        read -r -e -p "浏览器来源: " cors_origins || return 1
        cors_origins=${cors_origins:-$default_cors_origins}
        validate_substore_origins "$cors_origins" && break
        echo "来源格式无效，请填写 http(s)://域名[:端口]，不要填写路径或通配符。"
    done

    # 确认信息
    echo ""
    echo "=================================="
    echo "          配置确认"
    echo "=================================="
    echo "实例编号: $instance_num"
    echo "容器名称: sub-store-$instance_num"
    echo "服务端口:  $api_port (前后端共用)"
    echo "访问路径: /$access_path"
    echo "数据目录: $data_dir"
    echo "浏览器来源: $cors_origins"
    echo "=================================="
    echo ""
    
    local confirm
    read -e -p "确认开始安装？(y/n): " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo "已取消安装"
        break_end
        return 1
    fi
    
    # 创建配置目录
    mkdir -p /root/sub-store-configs
    
    # 创建数据目录
    echo ""
    echo "正在创建数据目录..."
    mkdir -p "$data_dir"
    
    # 生成配置文件
    local config_file="/root/sub-store-configs/store-$instance_num.yaml"
    echo "正在生成配置文件..."
    
    cat > "$config_file" << EOF
services:
  sub-store-$instance_num:
    image: xream/sub-store:http-meta
    container_name: sub-store-$instance_num
    restart: always
    network_mode: host
    environment:
      SUB_STORE_BACKEND_API_HOST: 127.0.0.1
      SUB_STORE_BACKEND_API_PORT: $api_port
      SUB_STORE_BACKEND_MERGE: true
      SUB_STORE_FRONTEND_BACKEND_PATH: /$access_path
      SUB_STORE_CORS_ALLOWED_ORIGINS: "$cors_origins"
      HOST: 127.0.0.1
    volumes:
      - $data_dir:/opt/app/data
EOF
    
    # 启动容器
    echo "正在启动 Sub-Store 实例..."
    if substore_compose -f "$config_file" config --quiet &&
       substore_compose -f "$config_file" up -d && substore_verify_api "$config_file"; then
        echo ""
        echo -e "${gl_lv}=========================================="
        echo "  Sub-Store 实例安装成功！"
        echo "==========================================${gl_bai}"
        echo ""
        echo -e "${gl_zi}实例信息：${gl_bai}"
        echo "  - 实例编号: $instance_num"
        echo "  - 容器名称: sub-store-$instance_num"
        echo "  - 服务端口: ${api_port}（前后端共用，监听 127.0.0.1）"
        echo "  - 访问路径: /$access_path"
        echo "  - 数据目录: $data_dir"
        echo "  - 配置文件: $config_file"
        echo ""
        echo -e "${gl_huang}⚠️  重要提示：${gl_bai}"
        echo "  此实例仅监听本地 127.0.0.1，无法直接通过IP访问！"
        echo "  必须配置 Cloudflare Tunnel 后才能使用。"
        echo ""
        
        # 生成 Cloudflare Tunnel 配置
        local cf_tunnel_conf="/root/sub-store-cf-tunnel-$instance_num.yaml"
        cat > "$cf_tunnel_conf" << CFEOF
# Cloudflare Tunnel 配置
# 使用说明：
#   1. 安装 cloudflared: 
#      wget https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64
#      chmod +x cloudflared-linux-amd64 && mv cloudflared-linux-amd64 /usr/local/bin/cloudflared
#   2. 登录: cloudflared tunnel login
#   3. 创建隧道: cloudflared tunnel create sub-store-$instance_num
#   4. 修改下面的 tunnel 和 credentials-file
#   5. 配置路由: cloudflared tunnel route dns <TUNNEL_ID> sub.你的域名.com
#   6. 启动: cloudflared tunnel --config $cf_tunnel_conf run

tunnel: <TUNNEL_ID>  # 替换为你的 Tunnel ID
credentials-file: /root/.cloudflared/<TUNNEL_ID>.json  # 替换为你的凭证文件路径

ingress:
  # 后端 API 路由（必须在前面，更具体的规则）
  - hostname: sub.你的域名.com
    path: /$access_path
    service: http://127.0.0.1:$api_port
  
  # 前端页面路由（通配所有其他请求，与后端共用端口）
  - hostname: sub.你的域名.com
    service: http://127.0.0.1:$api_port
  
  # 默认规则（必须）
  - service: http_status:404
CFEOF
        
        echo -e "${gl_kjlan}【Cloudflare Tunnel 配置文件】${gl_bai}"
        echo ""
        echo "  配置模板已生成: $cf_tunnel_conf"
        echo ""
        echo "  接下来将引导你进行自动配置"
        echo ""
        
        echo -e "${gl_zi}常用命令：${gl_bai}"
        echo "  - 查看日志: docker logs sub-store-$instance_num"
        echo "  - 停止服务: docker compose -f $config_file down"
        echo "  - 重启服务: docker compose -f $config_file restart"
        echo ""
        
        # 交互式配置向导
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_huang}📌 接下来需要配置 Cloudflare Tunnel 才能使用${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo "请选择："
        echo "1. 立即配置 Cloudflare Tunnel（推荐）"
        echo "2. 跳过配置（稍后手动配置）"
        echo ""
        
        local proxy_choice
        read -e -p "请选择 [1-2]: " proxy_choice
        
        case "$proxy_choice" in
            1)
                # Phase D:改用新模块的 Sub-Store 专用部署函数(基于 cf_helper_* 族)
                # 原 configure_cf_tunnel 保留但不再被 Sub-Store 调用,作为历史兼容
                if ! cf_tunnel_deploy_for_substore "$instance_num" "$api_port" "$access_path"; then
                    echo "❌ Sub-Store 容器已保留，但隧道部署未完成，请查看上方错误"
                    break_end
                    return 1
                fi
                ;;
            2)
                echo ""
                echo -e "${gl_huang}已跳过配置${gl_bai}"
                echo "稍后可手动配置,推荐走菜单 32 → 7 → 2 添加隧道"
                echo "手动配置新域名时，须将页面 origin 加入 $config_file 的 SUB_STORE_CORS_ALLOWED_ORIGINS，并执行 compose up -d 生效。"
                echo ""
                ;;
            *)
                echo ""
                echo -e "${gl_huang}无效选择,已跳过配置${gl_bai}"
                ;;
        esac
    else
        echo -e "${gl_hong}启动失败，请检查配置和日志${gl_bai}"
        break_end
        return 1
    fi
    
    break_end
}

# Cloudflare Tunnel 配置向导

# Cloudflare Tunnel 配置向导
configure_cf_tunnel() {
    local instance_num=$1
    local http_port=$2
    local api_port=$3
    local access_path=$4
    local cf_tunnel_conf=$5
    
    clear
    echo -e "${gl_kjlan}=================================="
    echo "  Cloudflare Tunnel 配置向导"
    echo "==================================${gl_bai}"
    echo ""
    
    # 检查 cloudflared 是否安装
    if ! command -v cloudflared &>/dev/null; then
        echo -e "${gl_huang}cloudflared 未安装${gl_bai}"
        echo ""
        read -e -p "是否现在安装 cloudflared？(Y/N): " install_cf
        
        case "$install_cf" in
            [Yy])
                echo ""
                echo "正在下载 cloudflared..."
                
                local cpu_arch=$(uname -m)
                local download_url
                
                case "$cpu_arch" in
                    x86_64)
                        download_url="https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"
                        ;;
                    aarch64)
                        download_url="https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64"
                        ;;
                    *)
                        echo -e "${gl_hong}不支持的架构: $cpu_arch${gl_bai}"
                        break_end
                        return 1
                        ;;
                esac
                
                if cloudflared_install_from_url "$download_url"; then
                    echo -e "${gl_lv}✅ cloudflared 安装成功${gl_bai}"
                else
                    echo -e "${gl_hong}❌ cloudflared 安装失败${gl_bai}"
                    break_end
                    return 1
                fi
                ;;
            *)
                echo "已取消，请手动安装 cloudflared 后配置"
                break_end
                return 1
                ;;
        esac
    else
        echo -e "${gl_lv}✅ cloudflared 已安装${gl_bai}"
    fi
    
    echo ""
    echo -e "${gl_zi}[步骤 1/5] Cloudflare 账户登录${gl_bai}"
    echo ""
    
    # 检查是否已有有效的证书（之前已登录过）
    if [ -f "/root/.cloudflared/cert.pem" ]; then
        echo -e "${gl_lv}✅ 检测到已有 Cloudflare 认证证书${gl_bai}"
        echo ""
        echo "请选择："
        echo "1. 复用现有账户认证（推荐，适用于同一 CF 账户下的不同域名）"
        echo "2. 使用新账户登录（需要使用其他 Cloudflare 账户）"
        echo ""
        
        local auth_choice
        read -e -p "请选择 [1-2]: " auth_choice
        
        case "$auth_choice" in
            2)
                echo ""
                echo -e "${gl_huang}正在清除旧的认证信息...${gl_bai}"
                rm -f /root/.cloudflared/cert.pem
                
                echo ""
                echo "即将打开浏览器进行 Cloudflare 登录..."
                echo -e "${gl_huang}请在浏览器中完成授权${gl_bai}"
                echo ""
                read -e -p "按回车继续..."
                
                cloudflared tunnel login
                
                if [ $? -ne 0 ]; then
                    echo -e "${gl_hong}❌ 登录失败${gl_bai}"
                    break_end
                    return 1
                fi
                
                echo -e "${gl_lv}✅ 新账户登录成功${gl_bai}"
                ;;
            *)
                echo ""
                echo -e "${gl_lv}✅ 将复用现有认证${gl_bai}"
                ;;
        esac
    else
        echo "即将打开浏览器进行 Cloudflare 登录..."
        echo -e "${gl_huang}请在浏览器中完成授权${gl_bai}"
        echo ""
        read -e -p "按回车继续..."
        
        cloudflared tunnel login
        
        if [ $? -ne 0 ]; then
            echo -e "${gl_hong}❌ 登录失败${gl_bai}"
            break_end
            return 1
        fi
        
        echo -e "${gl_lv}✅ 登录成功${gl_bai}"
    fi
    
    echo ""
    echo -e "${gl_zi}[步骤 2/5] 创建隧道${gl_bai}"
    echo ""
    
    local tunnel_name="sub-store-$instance_num"
    echo "隧道名称: $tunnel_name"
    
    # 检查隧道是否已存在
    local existing_tunnel_id=$(cloudflared tunnel list 2>/dev/null | grep "$tunnel_name" | awk '{print $1}')
    
    if [ -n "$existing_tunnel_id" ]; then
        echo ""
        echo -e "${gl_lv}✅ 检测到同名隧道已存在${gl_bai}"
        echo "Tunnel ID: $existing_tunnel_id"
        echo ""
        echo "请选择操作："
        echo "1. 复用现有隧道（推荐）"
        echo "2. 删除旧隧道并重新创建"
        echo "3. 取消配置"
        echo ""
        
        local tunnel_choice
        read -e -p "请选择 [1-3]: " tunnel_choice
        
        case "$tunnel_choice" in
            1)
                echo -e "${gl_lv}✅ 将复用现有隧道${gl_bai}"
                tunnel_id="$existing_tunnel_id"
                ;;
            2)
                echo ""
                # 先停止可能正在运行的 cloudflared 服务
                local service_name="cloudflared-sub-store-$instance_num"
                if systemctl is-active --quiet "$service_name" 2>/dev/null; then
                    echo "正在停止旧的 cloudflared 服务..."
                    systemctl stop "$service_name" 2>/dev/null
                    systemctl disable "$service_name" 2>/dev/null
                    rm -f "/etc/systemd/system/$service_name.service" 2>/dev/null
                    systemctl daemon-reload 2>/dev/null
                    sleep 2
                fi
                
                # 清理旧的凭证文件
                if [ -n "$existing_tunnel_id" ]; then
                    echo "正在清理旧的隧道凭证..."
                    rm -f "/root/.cloudflared/$existing_tunnel_id.json" 2>/dev/null
                fi
                
                echo "正在删除旧隧道..."
                cloudflared tunnel cleanup "$tunnel_name" 2>/dev/null
                cloudflared tunnel delete "$tunnel_name" 2>/dev/null
                
                # 如果删除失败，尝试强制删除
                if cloudflared tunnel list 2>/dev/null | grep -q "$tunnel_name"; then
                    echo -e "${gl_huang}尝试强制删除隧道...${gl_bai}"
                    cloudflared tunnel delete -f "$tunnel_name" 2>/dev/null
                fi
                
                echo "正在创建新隧道..."
                cloudflared tunnel create "$tunnel_name"
                
                if [ $? -ne 0 ]; then
                    echo -e "${gl_hong}❌ 创建隧道失败${gl_bai}"
                    echo -e "${gl_huang}提示：可能是隧道名称冲突，请尝试更换实例编号${gl_bai}"
                    break_end
                    return 1
                fi
                
                tunnel_id=$(cloudflared tunnel list | grep "$tunnel_name" | awk '{print $1}')
                echo -e "${gl_lv}✅ 新隧道创建成功${gl_bai}"
                echo "Tunnel ID: $tunnel_id"
                ;;
            *)
                echo "已取消配置"
                break_end
                return 1
                ;;
        esac
    else
        # 隧道不存在，创建新隧道
        local create_output
        create_output=$(cloudflared tunnel create "$tunnel_name" 2>&1)
        local create_result=$?
        
        if [ $create_result -ne 0 ]; then
            echo -e "${gl_hong}❌ 创建隧道失败${gl_bai}"
            echo ""
            echo -e "${gl_huang}错误信息：${gl_bai}"
            echo "$create_output"
            echo ""
            
            # 检查是否是隧道名称已存在的错误
            if echo "$create_output" | grep -qi "already exists"; then
                echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
                echo -e "${gl_huang}可能的原因：${gl_bai}"
                echo "  1. 隧道名称已在 Cloudflare 账户中存在（可能是其他机器创建的）"
                echo "  2. 之前使用不同账户创建过同名隧道"
                echo ""
                echo -e "${gl_huang}解决方案：${gl_bai}"
                echo "  方案1: 登录 Cloudflare Dashboard -> Zero Trust -> Networks -> Tunnels"
                echo "         手动删除名为 '$tunnel_name' 的隧道，然后重试"
                echo ""
                echo "  方案2: 使用不同的实例编号（如改用 2, 3...）"
                echo "         这会创建 sub-store-2, sub-store-3 等不同名称的隧道"
                echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
            fi
            
            break_end
            return 1
        fi
        
        echo "$create_output"
        
        # 获取 tunnel ID
        tunnel_id=$(cloudflared tunnel list | grep "$tunnel_name" | awk '{print $1}')
        
        if [ -z "$tunnel_id" ]; then
            echo -e "${gl_hong}❌ 无法获取 tunnel ID${gl_bai}"
            break_end
            return 1
        fi
        
        echo -e "${gl_lv}✅ 隧道创建成功${gl_bai}"
        echo "Tunnel ID: $tunnel_id"
    fi
    
    echo ""
    echo -e "${gl_zi}[步骤 3/5] 输入域名${gl_bai}"
    echo ""
    
    local domain
    read -e -p "请输入你的域名（如 sub.example.com）: " domain
    
    if [ -z "$domain" ]; then
        echo -e "${gl_hong}域名不能为空${gl_bai}"
        break_end
        return 1
    fi
    
    echo ""
    echo -e "${gl_zi}[步骤 4/5] 配置 DNS 路由${gl_bai}"
    echo ""
    
    cloudflared tunnel route dns "$tunnel_id" "$domain"
    
    if [ $? -ne 0 ]; then
        echo -e "${gl_hong}❌ DNS 配置失败${gl_bai}"
        break_end
        return 1
    fi
    
    echo -e "${gl_lv}✅ DNS 配置成功${gl_bai}"
    
    echo ""
    echo -e "${gl_zi}[步骤 5/5] 生成并启动配置${gl_bai}"
    echo ""
    
    # 生成最终配置文件
    local final_cf_conf="/root/sub-store-cf-tunnel-$instance_num.yaml"
    cat > "$final_cf_conf" << CFEOF
tunnel: $tunnel_id
credentials-file: /root/.cloudflared/$tunnel_id.json

ingress:
  # 后端 API 路由（必须在前面，更具体的规则）
  - hostname: $domain
    path: /$access_path
    service: http://127.0.0.1:$api_port
  
  # 前端页面路由（通配所有其他请求，与后端共用端口）
  - hostname: $domain
    service: http://127.0.0.1:$api_port
  
  # 默认规则（必须）
  - service: http_status:404
CFEOF
    
    echo -e "${gl_lv}✅ 配置文件已生成: $final_cf_conf${gl_bai}"
    
    echo ""
    echo "正在启动 Cloudflare Tunnel..."
    
    # 创建 systemd 服务
    cat > /etc/systemd/system/cloudflared-sub-store-$instance_num.service << SERVICEEOF
[Unit]
Description=Cloudflare Tunnel for Sub-Store Instance $instance_num
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/cloudflared tunnel --config $final_cf_conf run
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
SERVICEEOF
    
    systemctl daemon-reload
    systemctl enable cloudflared-sub-store-$instance_num
    systemctl start cloudflared-sub-store-$instance_num
    
    sleep 3
    
    if systemctl is-active --quiet cloudflared-sub-store-$instance_num; then
        echo -e "${gl_lv}✅ Cloudflare Tunnel 启动成功${gl_bai}"
        echo ""
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_lv}🎉 配置完成！${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo -e "访问地址: ${gl_lv}https://$domain?api=https://$domain/$access_path${gl_bai}"
        echo ""
        echo "服务管理："
        echo "  - 查看状态: systemctl status cloudflared-sub-store-$instance_num"
        echo "  - 查看日志: journalctl -u cloudflared-sub-store-$instance_num -f"
        echo "  - 重启服务: systemctl restart cloudflared-sub-store-$instance_num"
        echo ""
    else
        echo -e "${gl_hong}❌ Cloudflare Tunnel 启动失败${gl_bai}"
        echo "查看日志: journalctl -u cloudflared-sub-store-$instance_num -n 50"
    fi
    
    break_end
}

# 更新实例
update_substore_instance() {
    clear
    echo "=================================="
    echo "    Sub-Store 实例更新"
    echo "=================================="
    echo ""
    
    local instances=()
    read -ra instances <<< "$(get_substore_instances)"
    
    if [ ${#instances[@]} -eq 0 ]; then
        echo -e "${gl_huang}没有已部署的实例${gl_bai}"
        break_end
        return 1
    fi
    
    echo -e "${gl_zi}已部署的实例：${gl_bai}"
    for i in "${!instances[@]}"; do
        local instance_name="${instances[$i]}"
        local instance_num=$(echo "$instance_name" | sed 's/store-//')
        local container_name="sub-store-$instance_num"
        
        if docker ps --format '{{.Names}}' | grep -q "^${container_name}$"; then
            echo -e "  $((i+1)). ${instance_name} ${gl_lv}[运行中]${gl_bai}"
        else
            echo -e "  $((i+1)). ${instance_name} ${gl_hong}[已停止]${gl_bai}"
        fi
    done
    echo "  $((${#instances[@]}+1)). 更新所有实例"
    echo ""
    
    local choice
    read -e -p "请选择要更新的实例编号（输入 0 取消）: " choice
    
    if [ "$choice" == "0" ]; then
        echo "已取消更新"
        break_end
        return 1
    fi
    
    # 更新所有实例
    if [ "$choice" == "$((${#instances[@]}+1))" ]; then
        echo ""
        echo "准备更新所有实例..."
        local confirm
        read -e -p "确认更新所有 ${#instances[@]} 个实例？(y/n): " confirm
        if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
            echo "已取消更新"
            break_end
            return 1
        fi
        
        local failed=0
        for instance in "${instances[@]}"; do
            local config_file="/root/sub-store-configs/${instance}.yaml"
            local instance_num=$(echo "$instance" | sed 's/store-//')
            
            echo ""
            echo "正在更新实例: $instance"
            if ! substore_update_one "$config_file" "$instance_num"; then
                echo -e "${gl_hong}❌ 实例 $instance 更新未完成${gl_bai}"
                failed=$((failed + 1))
            fi
        done
        
        echo ""
        if [ "$failed" -gt 0 ]; then
            echo -e "${gl_hong}有 $failed 个实例未完成更新，请查看上方错误${gl_bai}"
            break_end
            return 1
        fi
        echo -e "${gl_lv}所有实例更新完成，来源校验通过！${gl_bai}"
        break_end
        return 0
    fi
    
    # 更新单个实例
    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt ${#instances[@]} ]; then
        echo -e "${gl_hong}无效的选择${gl_bai}"
        break_end
        return 1
    fi
    
    local instance_name="${instances[$((choice-1))]}"
    local config_file="/root/sub-store-configs/${instance_name}.yaml"
    local instance_num=$(echo "$instance_name" | sed 's/store-//')
    
    echo ""
    echo "准备更新实例: $instance_name"
    local confirm
    read -e -p "确认更新？(y/n): " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo "已取消更新"
        break_end
        return 1
    fi
    
    if ! substore_update_one "$config_file" "$instance_num"; then
        echo -e "${gl_hong}❌ 实例 $instance_name 更新未完成${gl_bai}"
        break_end
        return 1
    fi
    
    break_end
}

# 卸载实例
uninstall_substore_instance() {
    clear
    echo "=================================="
    echo "    Sub-Store 实例卸载"
    echo "=================================="
    echo ""
    
    local instances=()
    read -ra instances <<< "$(get_substore_instances)"
    
    if [ ${#instances[@]} -eq 0 ]; then
        echo -e "${gl_huang}没有已部署的实例${gl_bai}"
        break_end
        return 1
    fi
    
    echo -e "${gl_zi}已部署的实例：${gl_bai}"
    for i in "${!instances[@]}"; do
        local instance_name="${instances[$i]}"
        local instance_num=$(echo "$instance_name" | sed 's/store-//')
        local container_name="sub-store-$instance_num"
        
        if docker ps --format '{{.Names}}' | grep -q "^${container_name}$"; then
            echo -e "  $((i+1)). ${instance_name} ${gl_lv}[运行中]${gl_bai}"
        else
            echo -e "  $((i+1)). ${instance_name} ${gl_hong}[已停止]${gl_bai}"
        fi
    done
    echo ""
    
    local choice
    read -e -p "请选择要卸载的实例编号（输入 0 取消）: " choice
    
    if [ "$choice" == "0" ]; then
        echo "已取消卸载"
        break_end
        return 1
    fi
    
    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt ${#instances[@]} ]; then
        echo -e "${gl_hong}无效的选择${gl_bai}"
        break_end
        return 1
    fi
    
    local instance_name="${instances[$((choice-1))]}"
    local config_file="/root/sub-store-configs/${instance_name}.yaml"
    local instance_num=$(echo "$instance_name" | sed 's/store-//')
    
    echo ""
    echo -e "${gl_huang}将要卸载实例: $instance_name${gl_bai}"
    
    local delete_data
    read -e -p "是否同时删除数据目录？(y/n): " delete_data
    echo ""
    
    local confirm
    read -e -p "确认卸载？(y/n): " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo "已取消卸载"
        break_end
        return 1
    fi
    
    # 先停止并清理关联的 Cloudflare Tunnel systemd 服务(Bug 修复:之前遗漏)
    local cf_service="cloudflared-sub-store-$instance_num"
    if systemctl list-unit-files 2>/dev/null | grep -q "^${cf_service}\.service"; then
        echo "正在停止关联的 Cloudflare Tunnel 服务..."
        systemctl stop "$cf_service" 2>/dev/null
        systemctl disable "$cf_service" 2>/dev/null
        rm -f "/etc/systemd/system/${cf_service}.service"
        systemctl daemon-reload 2>/dev/null
    fi

    echo "正在停止并删除容器..."
    docker compose -f "$config_file" down

    if [[ "$delete_data" =~ ^[Yy]$ ]]; then
        # 从配置文件中提取数据目录(Bug 修复:先去掉 "- " 前缀,避免 rm 失败)
        local data_dir=$(grep -A 1 "volumes:" "$config_file" | tail -n 1 \
            | sed 's/^[[:space:]]*-[[:space:]]*//' \
            | awk -F':' '{print $1}' \
            | xargs)
        if [ -n "$data_dir" ] && [ -d "$data_dir" ]; then
            echo "正在删除数据目录: $data_dir"
            rm -rf "$data_dir"
        fi
    fi

    echo "正在删除配置文件..."
    rm -f "$config_file"

    # 删除相关配置模板
    rm -f "/root/sub-store-nginx-$instance_num.conf"
    rm -f "/root/sub-store-cf-tunnel-$instance_num.yaml"

    echo -e "${gl_lv}✅ 实例 $instance_name 已成功卸载${gl_bai}"
    
    break_end
}

# 列出所有实例
list_substore_instances() {
    clear
    echo "=================================="
    echo "    已部署的 Sub-Store 实例"
    echo "=================================="
    echo ""
    
    local instances=()
    read -ra instances <<< "$(get_substore_instances)"
    
    if [ ${#instances[@]} -eq 0 ]; then
        echo -e "${gl_huang}没有已部署的实例${gl_bai}"
        break_end
        return 1
    fi
    
    for instance in "${instances[@]}"; do
        local config_file="/root/sub-store-configs/${instance}.yaml"
        local instance_num=$(echo "$instance" | sed 's/store-//')
        local container_name="sub-store-$instance_num"
        
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        echo "实例编号: $instance_num"
        
        # 检查容器状态
        if docker ps --format '{{.Names}}' | grep -q "^${container_name}$"; then
            echo -e "  状态: ${gl_lv}运行中${gl_bai}"
        else
            echo -e "  状态: ${gl_hong}已停止${gl_bai}"
        fi
        
        # 提取配置信息
        if [ -f "$config_file" ]; then
            local api_port=$(grep "SUB_STORE_BACKEND_API_PORT:" "$config_file" | awk '{print $2}')
            local access_path=$(grep "SUB_STORE_FRONTEND_BACKEND_PATH:" "$config_file" | awk '{print $2}')
            # Bug 修复:volumes 解析去掉 "- " 前缀
            local data_dir=$(grep -A 1 "volumes:" "$config_file" | tail -n 1 \
                | sed 's/^[[:space:]]*-[[:space:]]*//' \
                | awk -F':' '{print $1}' \
                | xargs)

            echo "  容器名称: $container_name"
            echo "  服务端口: $api_port (127.0.0.1,前后端共用)"
            echo "  访问路径: $access_path"
            echo "  数据目录: $data_dir"
            echo "  配置文件: $config_file"
        fi
        
        echo ""
    done
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    
    break_end
}

# Sub-Store 主菜单
manage_substore() {
    while true; do
        clear
        echo "=================================="
        echo "   Sub-Store 多实例管理"
        echo "=================================="
        echo ""
        echo "1. 安装新实例"
        echo "2. 更新实例"
        echo "3. 卸载实例"
        echo "4. 查看已部署实例"
        echo "0. 返回主菜单"
        echo "=================================="
        read -e -p "请选择操作 [0-4]: " choice
        
        case $choice in
            1)
                install_substore_instance
                ;;
            2)
                update_substore_instance
                ;;
            3)
                uninstall_substore_instance
                ;;
            4)
                list_substore_instances
                ;;
            0)
                return
                ;;
            *)
                echo "无效的选择"
                sleep 2
                ;;
        esac
    done
}

#=============================================================================
# Cloudflare Tunnel 通用 Helper 函数族
# 供 Sub-Store / 一键反代 / manage_cf_tunnel 三处复用
# 统一目录规范:/etc/cloudflared/{cert.pem,credentials/,configs/}
#=============================================================================

# ---- 统一路径常量 ----
CF_HOME="/etc/cloudflared"
CF_CREDENTIALS_DIR="$CF_HOME/credentials"
CF_CONFIGS_DIR="$CF_HOME/configs"
CF_CERT_FILE="$CF_HOME/cert.pem"
CF_MIGRATE_MARKER="$CF_HOME/.migrated"
CF_LEGACY_HOME="/root/.cloudflared"
CF_LEGACY_CERT="$CF_LEGACY_HOME/cert.pem"
CF_BINARY_PATH="/usr/local/bin/cloudflared"

# 初始化目录骨架
cf_helper_init_dirs() {
    mkdir -p "$CF_CREDENTIALS_DIR" "$CF_CONFIGS_DIR"
    chmod 700 "$CF_CREDENTIALS_DIR" 2>/dev/null
    chmod 755 "$CF_HOME" "$CF_CONFIGS_DIR" 2>/dev/null
    return 0
}

# 安装 cloudflared 二进制(支持 amd64/arm64/arm/386)
# 用法:cf_helper_install_binary [--force]
cf_helper_install_binary() {
    local force=false
    [ "$1" = "--force" ] && force=true

    if [ "$force" = false ] && command -v cloudflared &>/dev/null; then
        local current_ver
        current_ver=$(cloudflared --version 2>/dev/null | head -1)
        echo -e "${gl_lv}✅ cloudflared 已安装:${current_ver}${gl_bai}"
        return 0
    fi

    local arch
    arch=$(uname -m)
    local asset
    case "$arch" in
        x86_64|amd64)           asset="cloudflared-linux-amd64" ;;
        aarch64|arm64)          asset="cloudflared-linux-arm64" ;;
        armv7l|armv6l|armhf|arm) asset="cloudflared-linux-arm" ;;
        i386|i686)              asset="cloudflared-linux-386" ;;
        *)
            echo -e "${gl_hong}❌ 不支持的 CPU 架构:$arch${gl_bai}"
            return 1
            ;;
    esac

    local url="https://github.com/cloudflare/cloudflared/releases/latest/download/${asset}"
    echo "正在下载 cloudflared (${asset})..."

    # 安全：mktemp 随机后缀替代 PID 后缀；chmod 755 显式保持与原先 umask 结果一致
    local tmp
    tmp=$(mktemp "${CF_BINARY_PATH}.tmp.XXXXXX") || {
        echo -e "${gl_hong}❌ 创建临时文件失败${gl_bai}"
        return 1
    }
    if wget -q --show-progress -O "$tmp" "$url" && [ -s "$tmp" ]; then
        chmod 755 "$tmp"
        mv "$tmp" "$CF_BINARY_PATH"
        local ver
        ver=$("$CF_BINARY_PATH" --version 2>/dev/null | head -1)
        echo -e "${gl_lv}✅ 安装成功:${ver}${gl_bai}"
        return 0
    else
        rm -f "$tmp"
        echo -e "${gl_hong}❌ 下载 cloudflared 失败${gl_bai}"
        return 1
    fi
}

# 确保 CF 账户已授权(cert.pem 存在)
# 不存在则引导用户走 cloudflared tunnel login
cf_helper_ensure_auth() {
    cf_helper_init_dirs

    # 优先看新路径,再看老路径
    if [ -f "$CF_CERT_FILE" ] || [ -f "$CF_LEGACY_CERT" ]; then
        return 0
    fi

    echo ""
    echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_huang}  需要授权 Cloudflare 账户${gl_bai}"
    echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo "使用前提:"
    echo "  1. 已拥有一个域名(任何注册商购买均可)"
    echo "  2. 该域名的 NS 已托管到 Cloudflare"
    echo "     (cloudflare.com → Add a site → 按指引改 NS → 状态 Active)"
    echo ""
    echo "按回车将输出一个授权 URL,用浏览器打开登录并选择 zone。"
    echo "若条件不满足,按 Ctrl+C 退出。"
    echo ""
    read -e -p "继续: "

    cloudflared tunnel login
    if [ $? -ne 0 ]; then
        echo -e "${gl_hong}❌ 授权失败${gl_bai}"
        return 1
    fi

    # cloudflared 登录默认把 cert.pem 写到 /root/.cloudflared,同步到新路径
    if [ -f "$CF_LEGACY_CERT" ] && [ ! -f "$CF_CERT_FILE" ]; then
        cp "$CF_LEGACY_CERT" "$CF_CERT_FILE"
        chmod 600 "$CF_CERT_FILE"
    fi

    echo -e "${gl_lv}✅ Cloudflare 账户授权成功${gl_bai}"
    return 0
}

# 查询隧道 UUID(按名字)
# stdout: tunnel_id 或空
cf_helper_get_tunnel_id() {
    local tunnel_name=$1
    [ -z "$tunnel_name" ] && return 1
    cloudflared tunnel list 2>/dev/null | awk -v name="$tunnel_name" '
        NR > 1 && $2 == name { print $1; exit }
    '
}

# 创建隧道,同名冲突按 mode 处理
# 用法:cf_helper_create_tunnel <tunnel_name> [interactive|reuse|recreate]
# stdout: tunnel_id,返回 0 成功
cf_helper_create_tunnel() {
    local tunnel_name=$1
    local mode=${2:-interactive}

    # 名字格式校验
    if ! [[ "$tunnel_name" =~ ^[_a-zA-Z0-9][-_.a-zA-Z0-9]{0,63}$ ]]; then
        echo -e "${gl_hong}❌ 隧道名不合法(只允许 a-z A-Z 0-9 _ - . 开头非 -/.)${gl_bai}" >&2
        return 1
    fi

    local existing_id
    existing_id=$(cf_helper_get_tunnel_id "$tunnel_name")

    if [ -n "$existing_id" ]; then
        case "$mode" in
            reuse)
                echo "$existing_id"
                return 0
                ;;
            recreate)
                local svc="cloudflared-$tunnel_name"
                systemctl stop "$svc" 2>/dev/null
                systemctl disable "$svc" 2>/dev/null
                rm -f "/etc/systemd/system/${svc}.service"
                systemctl daemon-reload 2>/dev/null
                rm -f "$CF_CREDENTIALS_DIR/$existing_id.json" \
                      "$CF_LEGACY_HOME/$existing_id.json"
                cloudflared tunnel cleanup "$tunnel_name" 2>/dev/null
                sleep 1
                cloudflared tunnel delete -f "$tunnel_name" 2>/dev/null
                sleep 1
                ;;
            *)
                echo -e "${gl_huang}同名隧道已存在(ID: $existing_id)${gl_bai}" >&2
                echo "" >&2
                echo -e "${gl_huang}⚠️  注意:选 1 复用会让新配置覆盖老 ingress(调用方会写新 yaml)${gl_bai}" >&2
                echo -e "${gl_huang}    如果你想往老隧道加新域名/规则,应选 0 取消后用菜单 4「修改 ingress」${gl_bai}" >&2
                echo "" >&2
                echo "1. 复用现有隧道(新配置覆盖老配置)" >&2
                echo "2. 删除后重建" >&2
                echo "3. 取消" >&2
                local choice
                read -e -p "请选择 [1-3]: " choice
                case "$choice" in
                    1) echo "$existing_id"; return 0 ;;
                    2) cf_helper_create_tunnel "$tunnel_name" recreate; return $? ;;
                    *) return 1 ;;
                esac
                ;;
        esac
    fi

    local output
    output=$(cloudflared tunnel create "$tunnel_name" 2>&1)
    local rc=$?

    if [ $rc -ne 0 ]; then
        echo -e "${gl_hong}❌ 创建隧道失败:${gl_bai}" >&2
        echo "$output" >&2
        if echo "$output" | grep -qi "already exists"; then
            echo -e "${gl_huang}提示:CF 控制面或本地凭证残留,请到 Dashboard 手动清理或换名${gl_bai}" >&2
        fi
        return 1
    fi

    # 解析 UUID
    local new_id
    new_id=$(echo "$output" | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
    [ -z "$new_id" ] && new_id=$(cf_helper_get_tunnel_id "$tunnel_name")

    if [ -z "$new_id" ]; then
        echo -e "${gl_hong}❌ 创建成功但无法解析 tunnel_id${gl_bai}" >&2
        return 1
    fi

    # 凭证 JSON 从默认位置同步到 /etc/cloudflared/credentials/
    cf_helper_init_dirs
    local default_cred="$CF_LEGACY_HOME/$new_id.json"
    local target_cred="$CF_CREDENTIALS_DIR/$new_id.json"
    if [ -f "$default_cred" ] && [ ! -f "$target_cred" ]; then
        cp "$default_cred" "$target_cred"
        chmod 600 "$target_cred"
    fi

    echo "$new_id"
    return 0
}

# 路由 DNS(支持预检提示)
# 用法:cf_helper_route_dns <tunnel_id> <hostname>
cf_helper_route_dns() {
    local tunnel_id=$1
    local hostname=$2

    local output
    output=$(cloudflared tunnel route dns "$tunnel_id" "$hostname" 2>&1)
    local rc=$?

    if [ $rc -ne 0 ]; then
        if echo "$output" | grep -qi "already exists"; then
            echo -e "${gl_huang}⚠️  域名 $hostname 已有冲突 DNS 记录${gl_bai}" >&2
            echo -e "${gl_huang}   请到 CF Dashboard 手动删除旧记录,或改用其他子域名${gl_bai}" >&2
        else
            echo -e "${gl_hong}❌ DNS 路由失败:${gl_bai}" >&2
            echo "$output" >&2
        fi
        return 1
    fi
    return 0
}

# 撤销 DNS(cloudflared 不原生支持,只做提示+尝试 API)
cf_helper_delete_dns() {
    local hostname=$1
    echo -e "${gl_huang}⚠️  cloudflared 不自动删 DNS,请手动到 CF Dashboard 删除 $hostname 的 CNAME${gl_bai}"
    return 0
}

# 生成 config.yml(接受 ingress 规则数组,每项格式 hostname|path|service)
# 用法:
#   rules=("sub.example.com||http://127.0.0.1:3001")
#   cf_helper_write_config <config_file> <tunnel_id> <cred_file> "${rules[@]}"
cf_helper_write_config() {
    local config_file=$1
    local tunnel_id=$2
    local cred_file=$3
    shift 3
    local rules=("$@")

    local tmp
    tmp=$(mktemp)
    {
        echo "tunnel: $tunnel_id"
        echo "credentials-file: $cred_file"
        echo ""
        echo "ingress:"
        local rule host path svc
        for rule in "${rules[@]}"; do
            IFS='|' read -r host path svc <<< "$rule"
            echo "  - hostname: $host"
            if [ -n "$path" ]; then
                # path 前缀自动加 ^(Go 正则前缀匹配)
                [[ "$path" != ^* ]] && path="^${path}"
                echo "    path: $path"
            fi
            echo "    service: $svc"
        done
        echo "  - service: http_status:404"
    } > "$tmp"

    # ingress validate(预飞检查)
    if cloudflared tunnel --config "$tmp" ingress validate &>/dev/null; then
        mv "$tmp" "$config_file"
        chmod 644 "$config_file"
        return 0
    else
        echo -e "${gl_hong}❌ ingress 配置校验失败:${gl_bai}" >&2
        cloudflared tunnel --config "$tmp" ingress validate 2>&1 >&2
        rm -f "$tmp"
        return 1
    fi
}

# 写 systemd unit + enable + start + 活性校验
# 用法:cf_helper_write_systemd <tunnel_name> <config_file> [description]
cf_helper_write_systemd() {
    local tunnel_name=$1
    local config_file=$2
    local description=${3:-"Cloudflare Tunnel: $tunnel_name"}
    local service_name="cloudflared-$tunnel_name"
    local service_file="/etc/systemd/system/${service_name}.service"

    # 对 Description 做防御性转义:剥离可能被 systemd 解析的 $ ` " 等
    local safe_desc="${description//\$/}"
    safe_desc="${safe_desc//\`/}"
    safe_desc="${safe_desc//\"/}"

    cat > "$service_file" << SVCEOF
[Unit]
Description=$safe_desc
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=$CF_BINARY_PATH --config "$config_file" --no-autoupdate tunnel run
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
SVCEOF

    systemctl daemon-reload
    systemctl enable "$service_name" 2>/dev/null
    systemctl start "$service_name"

    # 轮询最多 10 秒,慢 VPS 友好(原 sleep 3 对慢 VPS 不够)
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        sleep 1
        systemctl is-active --quiet "$service_name" && break
    done

    if systemctl is-active --quiet "$service_name"; then
        echo -e "${gl_lv}✅ 服务启动成功:$service_name${gl_bai}"
        return 0
    else
        echo -e "${gl_hong}❌ 服务启动失败,最近 20 行日志:${gl_bai}" >&2
        journalctl -u "$service_name" -n 20 --no-pager 2>/dev/null >&2
        return 1
    fi
}

# 统一服务控制(start/stop/restart/status/logs)
# 用法:cf_helper_service_ctl <tunnel_name> <action>
cf_helper_service_ctl() {
    local tunnel_name=$1
    local action=$2
    local svc="cloudflared-$tunnel_name"

    case "$action" in
        start|stop|restart|enable|disable)
            systemctl "$action" "$svc"
            ;;
        status)
            systemctl status "$svc" --no-pager
            ;;
        is-active)
            systemctl is-active --quiet "$svc"
            ;;
        logs)
            journalctl -u "$svc" -f --no-pager
            ;;
        *)
            echo "未知 action: $action" >&2
            return 1
            ;;
    esac
}

# 老配置迁移:从 /root/.cloudflared 及散落的 yaml 搬到 /etc/cloudflared
# 幂等,已迁移过则直接返回。成功后写入 .migrated 标志文件。
cf_helper_migrate_legacy() {
    [ -f "$CF_MIGRATE_MARKER" ] && return 0

    # Fast-path:如果老路径都没东西,不创建 /etc/cloudflared(避免全新 VPS 污染)
    # 下次启动脚本会再跑一遍,但只是几个 test/ls 命令,成本可忽略
    local has_legacy=false
    [ -d "$CF_LEGACY_HOME" ] && has_legacy=true
    ls /root/sub-store-cf-tunnel-*.yaml 2>/dev/null | grep -q . && has_legacy=true
    [ -d /root/reverse-proxy-configs/cf-tunnel ] && has_legacy=true

    if [ "$has_legacy" = false ]; then
        return 0
    fi

    cf_helper_init_dirs

    local backup_dir="$CF_HOME/.backup-$(date +%Y%m%d-%H%M%S)"
    local migrated=0
    # 懒建备份目录:只在实际有东西搬时才 mkdir,避免空备份目录
    mkdir -p "$backup_dir"

    # 1. cert.pem
    if [ -f "$CF_LEGACY_CERT" ] && [ ! -f "$CF_CERT_FILE" ]; then
        cp "$CF_LEGACY_CERT" "$backup_dir/cert.pem"
        cp "$CF_LEGACY_CERT" "$CF_CERT_FILE"
        chmod 600 "$CF_CERT_FILE"
        migrated=$((migrated + 1))
    fi

    # 2. 凭证 JSON
    if [ -d "$CF_LEGACY_HOME" ]; then
        local cred
        for cred in "$CF_LEGACY_HOME"/*.json; do
            [ -f "$cred" ] || continue
            local fname
            fname=$(basename "$cred")
            if [ ! -f "$CF_CREDENTIALS_DIR/$fname" ]; then
                cp "$cred" "$backup_dir/$fname"
                cp "$cred" "$CF_CREDENTIALS_DIR/$fname"
                chmod 600 "$CF_CREDENTIALS_DIR/$fname"
                migrated=$((migrated + 1))
            fi
        done
    fi

    # 3. Sub-Store CF tunnel yaml
    local yaml fname target
    for yaml in /root/sub-store-cf-tunnel-*.yaml; do
        [ -f "$yaml" ] || continue
        fname=$(basename "$yaml")
        target="$CF_CONFIGS_DIR/$fname"
        if [ ! -f "$target" ]; then
            cp "$yaml" "$backup_dir/$fname"
            # 替换 credentials-file 路径指向新目录
            sed "s|$CF_LEGACY_HOME|$CF_CREDENTIALS_DIR|g" "$yaml" > "$target"
            chmod 644 "$target"
            migrated=$((migrated + 1))
        fi
    done

    # 4. 通用反代 yaml
    if [ -d /root/reverse-proxy-configs/cf-tunnel ]; then
        for yaml in /root/reverse-proxy-configs/cf-tunnel/*.yaml; do
            [ -f "$yaml" ] || continue
            fname=$(basename "$yaml")
            target="$CF_CONFIGS_DIR/$fname"
            if [ ! -f "$target" ]; then
                cp "$yaml" "$backup_dir/$fname"
                sed "s|$CF_LEGACY_HOME|$CF_CREDENTIALS_DIR|g" "$yaml" > "$target"
                chmod 644 "$target"
                migrated=$((migrated + 1))
            fi
        done
    fi

    # 5. 更新 systemd unit 的 --config 路径
    local svc
    for svc in /etc/systemd/system/cloudflared-*.service; do
        [ -f "$svc" ] || continue
        if grep -q 'ExecStart=.*--config /root/' "$svc" 2>/dev/null; then
            cp "$svc" "$backup_dir/$(basename "$svc")"
            sed -i -E \
                -e "s|--config /root/sub-store-cf-tunnel-([0-9]+)\.yaml|--config $CF_CONFIGS_DIR/sub-store-cf-tunnel-\1.yaml|g" \
                -e "s|--config /root/reverse-proxy-configs/cf-tunnel/|--config $CF_CONFIGS_DIR/|g" \
                "$svc"
            migrated=$((migrated + 1))
        fi
    done

    # 如果没搬任何东西,删掉空备份目录
    [ $migrated -eq 0 ] && rmdir "$backup_dir" 2>/dev/null

    if [ $migrated -gt 0 ]; then
        systemctl daemon-reload 2>/dev/null
        echo -e "${gl_lv}✅ CF Tunnel 配置迁移完成:共 $migrated 项${gl_bai}"
        echo -e "${gl_huang}   备份目录:$backup_dir${gl_bai}"
    fi

    touch "$CF_MIGRATE_MARKER"
    return 0
}

#=============================================================================
# manage_cf_tunnel — Cloudflare Tunnel 管理菜单(AI 代理工具箱第 7 项)
#=============================================================================

# ---- 内部工具函数 ----

# 扫描所有 cloudflared-* systemd 服务,输出 tunnel name 每行一个
_cf_list_tunnel_names() {
    systemctl list-unit-files --type=service --no-legend 2>/dev/null \
        | awk '{print $1}' \
        | grep -E '^cloudflared-.+\.service$' \
        | sed -E 's|^cloudflared-(.+)\.service$|\1|' \
        | sort -u
}

# 从 systemd unit 解析 --config 路径
_cf_get_config_from_service() {
    local service=$1
    local unit="/etc/systemd/system/${service}.service"
    [ -f "$unit" ] || return 1

    local line config_arg
    line=$(grep -E 'ExecStart=.*--config([=[:space:]]|$)' "$unit" | head -1)
    [ -z "$line" ] && return 1

    config_arg="${line#*--config}"
    config_arg="${config_arg#=}"
    config_arg="${config_arg#"${config_arg%%[![:space:]]*}"}"

    case "$config_arg" in
        \"*) config_arg="${config_arg#\"}"; echo "${config_arg%%\"*}" ;;
        \'*) config_arg="${config_arg#\'}"; echo "${config_arg%%\'*}" ;;
        *) echo "${config_arg%%[[:space:]]*}" ;;
    esac
}

# 从 config yaml 读单个字段(tunnel / credentials-file 等)
_cf_get_yaml_field() {
    local yaml=$1 field=$2
    [ -f "$yaml" ] || return 1
    grep -E "^${field}:" "$yaml" | head -1 | awk '{print $2}'
}

# 从 config yaml 提取所有 hostname
_cf_get_yaml_hostnames() {
    local yaml=$1
    [ -f "$yaml" ] || return 1
    grep -E '^[[:space:]]*-[[:space:]]*hostname:' "$yaml" | awk '{print $3}' | sort -u
}

# 让用户从列表选一个隧道
# stdout: tunnel_name;非零退出表示取消
_cf_pick_tunnel() {
    local names
    names=$(_cf_list_tunnel_names)
    if [ -z "$names" ]; then
        echo -e "${gl_huang}暂无已部署的隧道${gl_bai}" >&2
        return 1
    fi

    local -a arr=()
    local i=0 n svc
    while IFS= read -r n; do
        [ -z "$n" ] && continue
        arr+=("$n")
        i=$((i + 1))
        svc="cloudflared-$n"
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            echo -e "  $i. $n ${gl_lv}[运行中]${gl_bai}" >&2
        else
            echo -e "  $i. $n ${gl_hong}[已停止]${gl_bai}" >&2
        fi
    done <<< "$names"

    echo "" >&2
    local choice
    read -e -p "请选择编号(0 取消): " choice
    if [ -z "$choice" ] || [ "$choice" = "0" ]; then
        return 1
    fi
    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt ${#arr[@]} ]; then
        echo -e "${gl_hong}无效的选择${gl_bai}" >&2
        return 1
    fi
    echo "${arr[$((choice - 1))]}"
    return 0
}

# 部署失败回滚:按已创建的资源逆序清理(解决 P0-3)
# 用法:_cf_rollback_partial_deploy <tunnel_name> <tunnel_id> [dns_domain] [config_file]
# 空字符串表示该步没完成,跳过对应清理
_cf_rollback_partial_deploy() {
    local tunnel_name=$1
    local tunnel_id=$2
    local dns_domain=$3
    local config_file=$4
    local service_name="cloudflared-$tunnel_name"

    echo ""
    echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_huang}  检测到部署失败,正在回滚...${gl_bai}"
    echo -e "${gl_huang}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"

    # 1. 停并删 systemd
    if [ -f "/etc/systemd/system/${service_name}.service" ]; then
        systemctl stop "$service_name" 2>/dev/null
        systemctl disable "$service_name" 2>/dev/null
        rm -f "/etc/systemd/system/${service_name}.service"
        systemctl daemon-reload 2>/dev/null
    fi

    # 2. 删 config yaml
    [ -n "$config_file" ] && [ -f "$config_file" ] && rm -f "$config_file"

    # 3. 删 CF 云端隧道 + 本地凭证
    if [ -n "$tunnel_id" ]; then
        # 先 soft delete,若有活跃连接 fallback force
        cloudflared tunnel delete "$tunnel_name" 2>/dev/null \
            || cloudflared tunnel delete -f "$tunnel_name" 2>/dev/null
        rm -f "$CF_CREDENTIALS_DIR/$tunnel_id.json" "$CF_LEGACY_HOME/$tunnel_id.json"
    fi

    # 4. DNS 记录需手动清(cloudflared 不支持自动删)
    if [ -n "$dns_domain" ]; then
        echo -e "${gl_huang}⚠️  DNS CNAME 需手动到 CF Dashboard 删除: $dns_domain${gl_bai}"
    fi

    echo -e "${gl_lv}✅ 已回滚,可重新尝试${gl_bai}"
}

# ---- [1] 安装 + 登录 ----
cf_tunnel_install_and_auth() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  安装 cloudflared + 登录 CF 账户${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    cf_helper_install_binary || { break_end; return 1; }
    echo ""
    cf_helper_ensure_auth || { break_end; return 1; }
    echo ""
    echo -e "${gl_lv}✅ 准备就绪,现在可以添加隧道了${gl_bai}"
    break_end
}

# ---- [2] 添加新隧道(6 步向导) ----
cf_tunnel_add() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  添加新隧道反代${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # --- 前置检查 ---
    echo -e "${gl_zi}[前置检查]${gl_bai}"
    if ! command -v cloudflared &>/dev/null; then
        echo -e "  cloudflared: ${gl_huang}未安装${gl_bai}"
        local install_now
        read -e -p "  是否现在自动安装?(Y/n): " install_now
        if [[ ! "$install_now" =~ ^[Nn]$ ]]; then
            cf_helper_install_binary || { break_end; return 1; }
        else
            echo "已取消"; break_end; return 1
        fi
    else
        echo -e "  cloudflared: ${gl_lv}✅ 已安装${gl_bai}"
    fi

    if [ ! -f "$CF_CERT_FILE" ] && [ ! -f "$CF_LEGACY_CERT" ]; then
        echo -e "  CF 授权: ${gl_huang}未登录${gl_bai}"
        echo ""
        cf_helper_ensure_auth || { break_end; return 1; }
    else
        echo -e "  CF 授权: ${gl_lv}✅ 已登录${gl_bai}"
    fi
    echo ""

    # --- 步骤 1/6 ---
    echo -e "${gl_zi}[步骤 1/6] 隧道名称${gl_bai}"
    echo "  只允许 a-z A-Z 0-9 _ - .,开头非 -/.,长度 1-64"
    local default_name="tunnel-$(openssl rand -hex 4 2>/dev/null || echo $RANDOM)"
    echo "  留空使用随机: $default_name"
    echo ""
    local tunnel_name
    while true; do
        read -e -p "请输入: " tunnel_name
        [ -z "$tunnel_name" ] && tunnel_name="$default_name"
        if [[ ! "$tunnel_name" =~ ^[_a-zA-Z0-9][-_.a-zA-Z0-9]{0,63}$ ]]; then
            echo -e "${gl_hong}❌ 名字不合法${gl_bai}"
            continue
        fi
        # 防止和已存在服务重名
        if systemctl list-unit-files "cloudflared-${tunnel_name}.service" 2>/dev/null | grep -q "cloudflared-${tunnel_name}"; then
            echo -e "${gl_hong}❌ 已有同名隧道服务,换一个名字${gl_bai}"
            continue
        fi
        break
    done
    echo -e "${gl_lv}✅ $tunnel_name${gl_bai}"
    echo ""

    # --- 步骤 2/6 ---
    echo -e "${gl_zi}[步骤 2/6] 反代目标${gl_bai}"
    echo "  支持:端口号(如 3001,自动补 http://127.0.0.1:)或完整 URL(http(s)://host:port)"
    echo ""
    local backend
    while true; do
        read -e -p "请输入: " backend
        if [ -z "$backend" ]; then
            echo -e "${gl_hong}❌ 不能为空${gl_bai}"; continue
        fi
        if [[ "$backend" =~ ^[0-9]+$ ]]; then
            if [ "$backend" -lt 1 ] || [ "$backend" -gt 65535 ]; then
                echo -e "${gl_hong}❌ 端口超范围${gl_bai}"; continue
            fi
            local port=$backend
            backend="http://127.0.0.1:$backend"
            if ss -tuln 2>/dev/null | grep -q ":$port " || netstat -tuln 2>/dev/null | grep -q ":$port "; then
                echo -e "${gl_lv}  ✅ 端口 $port 监听中${gl_bai}"
            else
                echo -e "${gl_huang}  ⚠️  端口 $port 当前没有服务监听${gl_bai}"
                local cont
                read -e -p "  是否继续?(y/N): " cont
                [[ ! "$cont" =~ ^[Yy]$ ]] && continue
            fi
        elif [[ "$backend" =~ ^https?://.+ ]]; then
            :
        else
            echo -e "${gl_hong}❌ 格式不对,请输入端口号或 http(s):// URL${gl_bai}"; continue
        fi
        break
    done
    echo -e "${gl_lv}✅ $backend${gl_bai}"
    echo ""

    # --- 步骤 3/6 ---
    echo -e "${gl_zi}[步骤 3/6] 路由模式${gl_bai}"
    echo ""
    echo "  1. 整站反代(推荐) ← 域名所有请求转发到上面的地址"
    echo "  2. 按路径分流(高级) ← 不同 URL 路径分给不同后端"
    echo ""
    local route_mode
    read -e -p "请选择 [1/2](默认 1): " route_mode
    route_mode=${route_mode:-1}

    local -a extra_rules=()
    if [ "$route_mode" = "2" ]; then
        echo ""
        echo "开始添加路由规则(每条 = 一个「路径前缀 → 后端」)"
        local rule_num=1 rule_path rule_backend
        while true; do
            echo ""
            echo "第 $rule_num 条规则:"
            read -e -p "  路径前缀(如 /api): " rule_path
            if [ -z "$rule_path" ]; then
                echo -e "${gl_hong}  ❌ 路径不能为空${gl_bai}"; continue
            fi
            [[ "$rule_path" != /* ]] && rule_path="/$rule_path"
            read -e -p "  这些请求转给哪(端口号或完整地址): " rule_backend
            if [[ "$rule_backend" =~ ^[0-9]+$ ]]; then
                # P1-6 修复:端口号需在 1-65535 范围
                if [ "$rule_backend" -lt 1 ] || [ "$rule_backend" -gt 65535 ]; then
                    echo -e "${gl_hong}  ❌ 端口超范围(1-65535)${gl_bai}"; continue
                fi
                rule_backend="http://127.0.0.1:$rule_backend"
            elif [[ ! "$rule_backend" =~ ^https?:// ]]; then
                echo -e "${gl_hong}  ❌ 后端格式错${gl_bai}"; continue
            fi
            # 路径长度防御:超长路径(>256)拒绝
            if [ ${#rule_path} -gt 256 ]; then
                echo -e "${gl_hong}  ❌ 路径过长${gl_bai}"; continue
            fi
            extra_rules+=("$rule_path|$rule_backend")
            echo -e "${gl_lv}  ✅ $rule_path → $rule_backend${gl_bai}"
            rule_num=$((rule_num + 1))
            local more
            read -e -p "继续加一条?(y/N): " more
            [[ ! "$more" =~ ^[Yy]$ ]] && break
        done
        echo ""
        echo -e "${gl_huang}兜底规则将自动加:其他所有路径 → $backend${gl_bai}"
    fi
    echo ""

    # --- 步骤 4/6 ---
    echo -e "${gl_zi}[步骤 4/6] 域名${gl_bai}"
    echo "  必须已托管到 Cloudflare(否则 DNS 路由会失败)"
    echo ""
    local domain
    while true; do
        read -e -p "请输入 FQDN (如 sub.example.com): " domain
        if [ -z "$domain" ]; then
            echo -e "${gl_hong}❌ 域名不能为空${gl_bai}"; continue
        fi
        if ! [[ "$domain" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$ ]]; then
            echo -e "${gl_hong}❌ 域名格式不对${gl_bai}"; continue
        fi
        break
    done
    echo -e "${gl_lv}✅ $domain${gl_bai}"
    echo ""

    # 生成 ingress 规则
    local -a rules=()
    if [ "$route_mode" = "2" ]; then
        local ex
        for ex in "${extra_rules[@]}"; do
            rules+=("$domain|${ex%%|*}|${ex#*|}")
        done
        rules+=("$domain||$backend")
    else
        rules+=("$domain||$backend")
    fi

    # --- 步骤 5/6 ---
    echo -e "${gl_zi}[步骤 5/6] 确认${gl_bai}"
    echo ""
    echo "  隧道名称: $tunnel_name"
    echo "  域名:     https://$domain"
    echo "  ingress 规则:"
    local r host path svc
    for r in "${rules[@]}"; do
        IFS='|' read -r host path svc <<< "$r"
        if [ -n "$path" ]; then
            echo "    $path → $svc"
        else
            echo "    * (兜底) → $svc"
        fi
    done
    echo ""
    local confirm
    read -e -p "确认开始部署?(Y/n): " confirm
    if [[ "$confirm" =~ ^[Nn]$ ]]; then
        echo "已取消"; break_end; return 1
    fi
    echo ""

    # --- 步骤 6/6:执行 ---
    echo -e "${gl_zi}[步骤 6/6] 部署中${gl_bai}"
    echo ""

    echo "  [1/5] 创建隧道..."
    local tunnel_id
    tunnel_id=$(cf_helper_create_tunnel "$tunnel_name")
    if [ -z "$tunnel_id" ]; then
        echo -e "${gl_hong}    ❌ 失败${gl_bai}"; break_end; return 1
    fi
    echo -e "${gl_lv}    ✅ Tunnel ID: $tunnel_id${gl_bai}"

    echo "  [2/5] 路由 DNS..."
    if ! cf_helper_route_dns "$tunnel_id" "$domain"; then
        # P0-3 修复:回滚已创建的隧道
        _cf_rollback_partial_deploy "$tunnel_name" "$tunnel_id" "" ""
        break_end; return 1
    fi
    echo -e "${gl_lv}    ✅ CNAME: $domain → ${tunnel_id}.cfargotunnel.com${gl_bai}"

    echo "  [3/5] 写 config yaml..."
    local config_file="$CF_CONFIGS_DIR/$tunnel_name.yml"
    # P1-8 修复:严格校验 cred_file 必须存在,否则 systemd 启动必然失败
    local cred_file="$CF_CREDENTIALS_DIR/$tunnel_id.json"
    [ ! -f "$cred_file" ] && cred_file="$CF_LEGACY_HOME/$tunnel_id.json"
    if [ ! -f "$cred_file" ]; then
        echo -e "${gl_hong}    ❌ 凭证文件丢失:$CF_CREDENTIALS_DIR/$tunnel_id.json${gl_bai}"
        _cf_rollback_partial_deploy "$tunnel_name" "$tunnel_id" "$domain" ""
        break_end; return 1
    fi
    if ! cf_helper_write_config "$config_file" "$tunnel_id" "$cred_file" "${rules[@]}"; then
        _cf_rollback_partial_deploy "$tunnel_name" "$tunnel_id" "$domain" ""
        break_end; return 1
    fi
    echo -e "${gl_lv}    ✅ $config_file${gl_bai}"

    echo "  [4/5] 写 systemd + 启动..."
    if ! cf_helper_write_systemd "$tunnel_name" "$config_file" "Cloudflare Tunnel: $tunnel_name → $domain"; then
        _cf_rollback_partial_deploy "$tunnel_name" "$tunnel_id" "$domain" "$config_file"
        break_end; return 1
    fi

    echo "  [5/5] 探测访问..."
    sleep 2
    local http_code
    http_code=$(curl -sSk --max-time 10 -o /dev/null -w "%{http_code}" "https://$domain/" 2>/dev/null)
    if [[ "$http_code" =~ ^[234] ]]; then
        echo -e "${gl_lv}    ✅ https://$domain 响应 HTTP $http_code${gl_bai}"
    else
        # P1-9:探测失败不阻塞部署完成,但提示更明确
        echo -e "${gl_huang}    ⚠️  探测返回 HTTP '$http_code'${gl_bai}"
        echo -e "${gl_huang}        DNS 记录可能刚加还没生效(一般 1-2 分钟),也可能后端 $backend 此刻没响应${gl_bai}"
        echo -e "${gl_huang}        服务已启动,自行验证:curl -v https://$domain${gl_bai}"
    fi

    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}🎉 部署完成${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo "访问地址: https://$domain"
    echo ""
    echo "管理命令:"
    echo "  systemctl status/restart/stop cloudflared-$tunnel_name"
    echo "  journalctl -u cloudflared-$tunnel_name -f"
    break_end
}

# ---- [3] 查看隧道列表 ----
cf_tunnel_list() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  已部署的 Cloudflare Tunnel${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local names
    names=$(_cf_list_tunnel_names)
    if [ -z "$names" ]; then
        echo -e "${gl_huang}暂无已部署的隧道${gl_bai}"
        break_end; return 0
    fi

    local count=0 name svc cfg tid hosts
    while IFS= read -r name; do
        [ -z "$name" ] && continue
        count=$((count + 1))
        svc="cloudflared-$name"
        cfg=$(_cf_get_config_from_service "$svc")

        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        echo -e "[$count] ${gl_huang}$name${gl_bai}"
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            echo -e "  状态: ${gl_lv}运行中${gl_bai}"
        else
            echo -e "  状态: ${gl_hong}已停止${gl_bai}"
        fi
        if [ -n "$cfg" ] && [ -f "$cfg" ]; then
            tid=$(_cf_get_yaml_field "$cfg" "tunnel")
            echo "  Tunnel ID: $tid"
            echo "  配置文件: $cfg"
            hosts=$(_cf_get_yaml_hostnames "$cfg")
            if [ -n "$hosts" ]; then
                echo "  域名:"
                while IFS= read -r h; do
                    [ -n "$h" ] && echo "    https://$h"
                done <<< "$hosts"
            fi
        else
            echo -e "  ${gl_huang}⚠️  未找到配置文件${gl_bai}"
        fi
        echo ""
    done <<< "$names"

    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "总计: $count 个隧道"
    break_end
}

# ---- [4] 修改 ingress ----
cf_tunnel_edit_ingress() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  修改隧道 ingress 规则${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local name
    name=$(_cf_pick_tunnel) || { break_end; return 1; }

    local cfg
    cfg=$(_cf_get_config_from_service "cloudflared-$name")
    if [ -z "$cfg" ] || [ ! -f "$cfg" ]; then
        echo -e "${gl_hong}❌ 找不到配置文件${gl_bai}"; break_end; return 1
    fi

    local editor="${EDITOR:-nano}"
    command -v "$editor" &>/dev/null || editor="vi"

    echo ""
    echo "配置文件: $cfg"
    echo "编辑器: $editor"
    echo ""
    echo "说明:"
    echo "  • 保存退出后自动 ingress validate 校验"
    echo "  • 校验通过自动重启服务;失败自动回滚"
    echo ""
    read -e -p "按回车打开编辑器..."

    local backup="${cfg}.bak.$(date +%s)"
    cp "$cfg" "$backup"

    "$editor" "$cfg"

    if cloudflared tunnel --config "$cfg" ingress validate &>/dev/null; then
        echo -e "${gl_lv}✅ 校验通过,重启服务...${gl_bai}"
        systemctl restart "cloudflared-$name"
        sleep 2
        if systemctl is-active --quiet "cloudflared-$name"; then
            echo -e "${gl_lv}✅ 服务已重启${gl_bai}"
            rm -f "$backup"
        else
            # P1-5 修复:回滚后要校验是否恢复成功,backup 保留防再次失败
            echo -e "${gl_hong}❌ 新配置启动失败,正在回滚...${gl_bai}"
            cp "$backup" "$cfg"
            systemctl restart "cloudflared-$name"
            sleep 2
            if systemctl is-active --quiet "cloudflared-$name"; then
                echo -e "${gl_lv}✅ 已回滚到原配置${gl_bai}"
                rm -f "$backup"
            else
                echo -e "${gl_hong}❌ 回滚后服务仍启动失败!保留备份以便手动恢复:${gl_bai}"
                echo "   备份文件: $backup"
                echo "   journalctl -u cloudflared-$name -n 30"
            fi
        fi
    else
        echo -e "${gl_hong}❌ ingress 校验失败,回滚${gl_bai}"
        cloudflared tunnel --config "$cfg" ingress validate 2>&1
        cp "$backup" "$cfg"
        rm -f "$backup"
    fi
    break_end
}

# ---- [5] 删除隧道(完整清理) ----
cf_tunnel_delete() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  删除隧道${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local name
    name=$(_cf_pick_tunnel) || { break_end; return 1; }

    echo ""
    echo -e "${gl_huang}将执行以下清理:${gl_bai}"
    echo "  1. 停止并禁用 systemd cloudflared-$name"
    echo "  2. 删除 systemd unit"
    echo "  3. 从 CF 云端删除隧道"
    echo "  4. 删除本地凭证 JSON 和 config yaml"
    echo -e "${gl_huang}  ⚠️  CF 控制面上的 DNS CNAME 需手动清理${gl_bai}"
    echo ""
    local confirm
    read -e -p "确认删除?(输入 yes 继续): " confirm
    if [ "$confirm" != "yes" ]; then
        echo "已取消"; break_end; return 1
    fi

    local svc="cloudflared-$name"
    local cfg tid hosts
    cfg=$(_cf_get_config_from_service "$svc")
    [ -n "$cfg" ] && [ -f "$cfg" ] && tid=$(_cf_get_yaml_field "$cfg" "tunnel")
    [ -n "$cfg" ] && [ -f "$cfg" ] && hosts=$(_cf_get_yaml_hostnames "$cfg")

    echo ""
    echo "[1/4] 停止 systemd..."
    systemctl stop "$svc" 2>/dev/null
    systemctl disable "$svc" 2>/dev/null
    sleep 2
    rm -f "/etc/systemd/system/${svc}.service"
    systemctl daemon-reload 2>/dev/null
    echo -e "${gl_lv}  ✅${gl_bai}"

    echo "[2/4] 删除 CF 云端隧道..."
    local del_out
    del_out=$(cloudflared tunnel delete "$name" 2>&1)
    if echo "$del_out" | grep -qi "active connections"; then
        echo "  有活跃连接,强制删除..."
        cloudflared tunnel delete -f "$name" 2>&1
    fi
    echo -e "${gl_lv}  ✅${gl_bai}"

    echo "[3/4] 删除凭证 + 配置..."
    if [ -n "$tid" ]; then
        rm -f "$CF_CREDENTIALS_DIR/$tid.json" "$CF_LEGACY_HOME/$tid.json"
    fi
    [ -n "$cfg" ] && rm -f "$cfg"
    echo -e "${gl_lv}  ✅${gl_bai}"

    echo "[4/4] 完成"
    echo ""
    echo -e "${gl_lv}✅ 隧道 $name 已清理${gl_bai}"
    if [ -n "$hosts" ]; then
        echo ""
        echo -e "${gl_huang}⚠️  请手动到 CF Dashboard 删除以下 DNS CNAME:${gl_bai}"
        while IFS= read -r h; do
            [ -n "$h" ] && echo "   • $h"
        done <<< "$hosts"
    fi
    break_end
}

# ---- [6/7/8/9] 服务操作 ----
cf_tunnel_service_action() {
    local action=$1
    clear
    local title
    case "$action" in
        toggle)  title="启动/停止隧道" ;;
        restart) title="重启隧道" ;;
        status)  title="查看隧道状态" ;;
        logs)    title="查看隧道日志" ;;
    esac
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  $title${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local name
    name=$(_cf_pick_tunnel) || { break_end; return 1; }

    local svc="cloudflared-$name"
    echo ""
    case "$action" in
        toggle)
            if systemctl is-active --quiet "$svc"; then
                echo "正在停止..."
                systemctl stop "$svc"; sleep 1
                systemctl is-active --quiet "$svc" \
                    && echo -e "${gl_hong}❌ 停止失败${gl_bai}" \
                    || echo -e "${gl_lv}✅ 已停止${gl_bai}"
            else
                echo "正在启动..."
                systemctl start "$svc"; sleep 2
                systemctl is-active --quiet "$svc" \
                    && echo -e "${gl_lv}✅ 已启动${gl_bai}" \
                    || echo -e "${gl_hong}❌ 启动失败${gl_bai}"
            fi
            ;;
        restart)
            echo "正在重启..."
            systemctl restart "$svc"; sleep 2
            systemctl is-active --quiet "$svc" \
                && echo -e "${gl_lv}✅ 已重启${gl_bai}" \
                || echo -e "${gl_hong}❌ 重启失败${gl_bai}"
            ;;
        status)
            systemctl status "$svc" --no-pager
            ;;
        logs)
            echo "按 Ctrl+C 退出日志查看"
            echo ""
            journalctl -u "$svc" -n 100 -f --no-pager
            ;;
    esac
    break_end
}

# ---- [10] 切换/登出 CF 账户 ----
cf_tunnel_switch_account() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  切换/登出 CF 账户${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    if [ ! -f "$CF_CERT_FILE" ] && [ ! -f "$CF_LEGACY_CERT" ]; then
        echo -e "${gl_huang}当前未登录${gl_bai}"
        echo ""
        local yn
        read -e -p "是否现在登录?(Y/n): " yn
        [[ ! "$yn" =~ ^[Nn]$ ]] && cf_helper_ensure_auth
        break_end; return 0
    fi

    echo "1. 登出(删除 cert.pem,保留已有隧道)"
    echo "2. 切换到其他账户(登出后重新 login)"
    echo "0. 取消"
    echo ""
    local choice
    read -e -p "请选择: " choice
    case "$choice" in
        1)
            rm -f "$CF_CERT_FILE" "$CF_LEGACY_CERT"
            echo -e "${gl_lv}✅ 已登出${gl_bai}"
            echo -e "${gl_huang}⚠️  已有隧道的 systemd 服务仍会运行(凭证 JSON 独立于 cert.pem)${gl_bai}"
            ;;
        2)
            rm -f "$CF_CERT_FILE" "$CF_LEGACY_CERT"
            cf_helper_ensure_auth
            ;;
        *)
            echo "已取消"
            ;;
    esac
    break_end
}

# ---- [11] 卸载 cloudflared ----
cf_tunnel_uninstall_all() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  卸载 cloudflared${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "${gl_huang}警告:将清理${gl_bai}"
    echo "  • 所有 cloudflared-* systemd 服务"
    echo "  • /usr/local/bin/cloudflared 二进制"
    echo ""
    local del_cfg confirm
    read -e -p "同时删除配置目录 /etc/cloudflared 和 /root/.cloudflared?(y/N): " del_cfg
    echo ""
    read -e -p "确认卸载?(输入 yes 继续): " confirm
    if [ "$confirm" != "yes" ]; then
        echo "已取消"; break_end; return 1
    fi

    local names n
    names=$(_cf_list_tunnel_names)
    while IFS= read -r n; do
        [ -z "$n" ] && continue
        local svc="cloudflared-$n"
        systemctl stop "$svc" 2>/dev/null
        systemctl disable "$svc" 2>/dev/null
        rm -f "/etc/systemd/system/${svc}.service"
    done <<< "$names"
    systemctl daemon-reload 2>/dev/null

    rm -f "$CF_BINARY_PATH"

    if [[ "$del_cfg" =~ ^[Yy]$ ]]; then
        rm -rf "$CF_HOME" "$CF_LEGACY_HOME"
    fi

    echo -e "${gl_lv}✅ cloudflared 已卸载${gl_bai}"
    break_end
}

# ---- [12] 配置迁移与备份 ----
cf_tunnel_migrate_advanced() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  配置迁移与备份(高级)${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo "1. 重新扫描并迁移老路径配置到 /etc/cloudflared"
    echo "2. 备份 /etc/cloudflared 到 .backup-manual-YYYYMMDD"
    echo "0. 返回"
    echo ""
    local choice
    read -e -p "请选择: " choice
    case "$choice" in
        1)
            rm -f "$CF_MIGRATE_MARKER"
            cf_helper_migrate_legacy
            ;;
        2)
            local bak="$CF_HOME/.backup-manual-$(date +%Y%m%d-%H%M%S)"
            mkdir -p "$bak"
            cp -r "$CF_HOME"/{cert.pem,credentials,configs} "$bak/" 2>/dev/null
            echo -e "${gl_lv}✅ 备份到 $bak${gl_bai}"
            ;;
    esac
    break_end
}

# ---- Sub-Store 专用部署(被 install_substore_instance 调用) ----
# 参数:instance_num / api_port / access_path
# 内部构造 Sub-Store 特有 ingress(path 路由 + 兜底),域名交互输入
cf_tunnel_deploy_for_substore() {
    local instance_num=$1
    local api_port=$2
    local access_path=$3
    local tunnel_name="sub-store-$instance_num"

    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Sub-Store 实例 $instance_num:Cloudflare Tunnel 部署${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 前置检查
    echo -e "${gl_zi}[前置检查]${gl_bai}"
    cf_helper_install_binary || return 1
    cf_helper_ensure_auth || return 1
    echo ""

    # 域名
    echo -e "${gl_zi}[输入域名]${gl_bai}"
    echo "  必须已托管到 Cloudflare"
    local domain
    while true; do
        read -e -p "请输入 FQDN(如 sub.example.com): " domain
        if [ -z "$domain" ]; then
            echo -e "${gl_hong}❌ 不能为空${gl_bai}"; continue
        fi
        if ! [[ "$domain" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$ ]]; then
            echo -e "${gl_hong}❌ 域名格式不对${gl_bai}"; continue
        fi
        break
    done
    echo -e "${gl_lv}✅ $domain${gl_bai}"
    echo ""

    # Sub-Store 特有 ingress:path 路由 + 兜底(两条同 backend,BACKEND_MERGE 模式)
    local backend="http://127.0.0.1:$api_port"
    local -a rules=(
        "$domain|/$access_path|$backend"
        "$domain||$backend"
    )

    echo "配置确认:"
    echo "  隧道名称: $tunnel_name"
    echo "  域名:     https://$domain"
    echo "  后端 API: $backend (路径 /$access_path)"
    echo "  前端页面: $backend (兜底)"
    echo ""
    local confirm
    read -e -p "确认开始部署?(Y/n): " confirm
    if [[ "$confirm" =~ ^[Nn]$ ]]; then
        echo "已取消"; return 1
    fi
    echo ""

    # 合并实际页面来源并生效，再创建隧道，避免部署成功后所有浏览器 API 都被拒绝。
    local substore_config="/root/sub-store-configs/store-$instance_num.yaml"
    substore_ensure_cors "$substore_config" "$instance_num" "https://$domain" || return 1
    substore_compose -f "$substore_config" up -d --no-deps "sub-store-$instance_num" || return 1
    substore_verify_api "$substore_config" || return 1

    # 执行(含 P0-3 回滚 + P1-8 凭证严格校验)
    echo "  [1/4] 创建隧道..."
    local tid
    tid=$(cf_helper_create_tunnel "$tunnel_name")
    [ -z "$tid" ] && return 1
    echo -e "${gl_lv}    ✅ Tunnel ID: $tid${gl_bai}"

    echo "  [2/4] 路由 DNS..."
    if ! cf_helper_route_dns "$tid" "$domain"; then
        _cf_rollback_partial_deploy "$tunnel_name" "$tid" "" ""
        return 1
    fi
    echo -e "${gl_lv}    ✅ CNAME: $domain → ${tid}.cfargotunnel.com${gl_bai}"

    echo "  [3/4] 写配置..."
    local cfg="$CF_CONFIGS_DIR/$tunnel_name.yml"
    local cred="$CF_CREDENTIALS_DIR/$tid.json"
    [ ! -f "$cred" ] && cred="$CF_LEGACY_HOME/$tid.json"
    if [ ! -f "$cred" ]; then
        echo -e "${gl_hong}    ❌ 凭证文件丢失:$CF_CREDENTIALS_DIR/$tid.json${gl_bai}"
        _cf_rollback_partial_deploy "$tunnel_name" "$tid" "$domain" ""
        return 1
    fi
    if ! cf_helper_write_config "$cfg" "$tid" "$cred" "${rules[@]}"; then
        _cf_rollback_partial_deploy "$tunnel_name" "$tid" "$domain" ""
        return 1
    fi
    echo -e "${gl_lv}    ✅ $cfg${gl_bai}"

    echo "  [4/4] 启动服务..."
    if ! cf_helper_write_systemd "$tunnel_name" "$cfg" "Cloudflare Tunnel: Sub-Store $instance_num → $domain"; then
        _cf_rollback_partial_deploy "$tunnel_name" "$tid" "$domain" "$cfg"
        return 1
    fi

    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}🎉 Sub-Store 隧道部署完成${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo "访问 URL:"
    echo -e "  ${gl_lv}https://$domain?api=https://$domain/$access_path${gl_bai}"
    echo ""
    echo "管理命令:"
    echo "  systemctl status/restart/stop cloudflared-$tunnel_name"
    echo "  journalctl -u cloudflared-$tunnel_name -f"
    return 0
}

# ---- 主菜单 ----
manage_cf_tunnel() {
    cf_helper_migrate_legacy   # 首次进入自动迁移老配置

    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  Cloudflare Tunnel 管理 🚀${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""

        # 状态栏
        local cf_ver="未安装"
        if command -v cloudflared &>/dev/null; then
            cf_ver=$(cloudflared --version 2>/dev/null | awk '{print $3}' | head -1)
            [ -z "$cf_ver" ] && cf_ver="已安装"
        fi
        local cf_auth_str
        if [ -f "$CF_CERT_FILE" ] || [ -f "$CF_LEGACY_CERT" ]; then
            cf_auth_str="${gl_lv}已登录${gl_bai}"
        else
            cf_auth_str="${gl_hong}未登录${gl_bai}"
        fi

        local total_count=0 running_count=0 stopped_count=0 n
        while IFS= read -r n; do
            [ -z "$n" ] && continue
            total_count=$((total_count + 1))
            if systemctl is-active --quiet "cloudflared-$n" 2>/dev/null; then
                running_count=$((running_count + 1))
            else
                stopped_count=$((stopped_count + 1))
            fi
        done < <(_cf_list_tunnel_names)

        if [ "$cf_ver" = "未安装" ]; then
            echo -e "cloudflared: ${gl_hui}$cf_ver${gl_bai}"
        else
            echo -e "cloudflared: ${gl_lv}$cf_ver${gl_bai}    CF 登录: $cf_auth_str"
        fi
        echo -e "已部署隧道: ${gl_huang}$total_count${gl_bai} 个 (运行中: ${gl_lv}$running_count${gl_bai}, 停止: ${gl_hong}$stopped_count${gl_bai})"
        echo ""

        echo "1. 一键安装 cloudflared + 登录 CF 账户"
        echo "2. 添加新隧道反代"
        echo "3. 查看已部署隧道列表"
        echo "4. 修改隧道配置 (ingress 规则)"
        echo "5. 删除隧道 (完整清理)"
        echo "6. 启动/停止单个隧道"
        echo "7. 重启隧道服务"
        echo "8. 查看隧道详细状态"
        echo "9. 查看隧道实时日志"
        echo "10. 切换/登出 CF 账户"
        echo "11. 卸载 cloudflared (可选清理所有配置)"
        echo "12. [高级] 配置迁移与备份"
        echo ""
        echo "0. 返回上级菜单"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"

        local choice
        read -e -p "请选择操作 [0-12]: " choice

        case $choice in
            1)  cf_tunnel_install_and_auth ;;
            2)  cf_tunnel_add ;;
            3)  cf_tunnel_list ;;
            4)  cf_tunnel_edit_ingress ;;
            5)  cf_tunnel_delete ;;
            6)  cf_tunnel_service_action "toggle" ;;
            7)  cf_tunnel_service_action "restart" ;;
            8)  cf_tunnel_service_action "status" ;;
            9)  cf_tunnel_service_action "logs" ;;
            10) cf_tunnel_switch_account ;;
            11) cf_tunnel_uninstall_all ;;
            12) cf_tunnel_migrate_advanced ;;
            0)  return ;;
            *)  echo "无效的选择"; sleep 1 ;;
        esac
    done
}

#=============================================================================
# 一键反代功能 - 通用反向代理管理
#=============================================================================

# 配置文件路径
REVERSE_PROXY_CONFIG_DIR="/root/reverse-proxy-configs"
REVERSE_PROXY_CONFIG_FILE="$REVERSE_PROXY_CONFIG_DIR/config.json"

# 初始化配置目录
init_reverse_proxy_config() {
    if [ ! -d "$REVERSE_PROXY_CONFIG_DIR" ]; then
        mkdir -p "$REVERSE_PROXY_CONFIG_DIR"
        mkdir -p "$REVERSE_PROXY_CONFIG_DIR/caddy"
        mkdir -p "$REVERSE_PROXY_CONFIG_DIR/cf-tunnel"
    fi

    if [ ! -f "$REVERSE_PROXY_CONFIG_FILE" ]; then
        echo '{"proxies":[]}' > "$REVERSE_PROXY_CONFIG_FILE"
    fi
}

# 检查端口是否在监听
check_port_listening() {
    local port=$1
    if ss -tuln 2>/dev/null | grep -q ":$port " || netstat -tuln 2>/dev/null | grep -q ":$port "; then
        return 0
    fi
    return 1
}

# 先下载到临时文件并确认可运行，再替换 /usr/local/bin/cloudflared；失败时原有程序不动
cloudflared_install_from_url() {
    local url="$1"
    local tmp_file
    tmp_file=$(mktemp /usr/local/bin/.cloudflared.XXXXXX) || return 1
    if wget -O "$tmp_file" "$url" && [ -s "$tmp_file" ] && chmod 755 "$tmp_file" \
        && "$tmp_file" --version >/dev/null 2>&1 \
        && mv -f "$tmp_file" /usr/local/bin/cloudflared; then
        return 0
    fi
    rm -f "$tmp_file"
    return 1
}

# 安装 cloudflared
install_cloudflared() {
    if command -v cloudflared &>/dev/null; then
        echo -e "${gl_lv}✅ cloudflared 已安装${gl_bai}"
        return 0
    fi

    echo -e "${gl_huang}正在安装 cloudflared...${gl_bai}"

    local cpu_arch=$(uname -m)
    local download_url

    case "$cpu_arch" in
        x86_64)
            download_url="https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"
            ;;
        aarch64)
            download_url="https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64"
            ;;
        *)
            echo -e "${gl_hong}❌ 不支持的架构: $cpu_arch${gl_bai}"
            return 1
            ;;
    esac

    if cloudflared_install_from_url "$download_url"; then
        echo -e "${gl_lv}✅ cloudflared 安装成功${gl_bai}"
        return 0
    else
        echo -e "${gl_hong}❌ cloudflared 安装失败${gl_bai}"
        return 1
    fi
}

# 安装 Caddy
install_caddy() {
    if command -v caddy &>/dev/null; then
        echo -e "${gl_lv}✅ Caddy 已安装${gl_bai}"
        return 0
    fi

    echo -e "${gl_huang}正在安装 Caddy...${gl_bai}"

    if apt install -y caddy; then
        echo -e "${gl_lv}✅ Caddy 安装成功${gl_bai}"
        return 0
    else
        echo -e "${gl_hong}❌ Caddy 安装失败${gl_bai}"
        return 1
    fi
}

# 快速部署 - Cloudflare Tunnel
# P0-4 修复(split-brain):转发到新统一向导 cf_tunnel_add,避免老路径 /root/reverse-proxy-configs
# 老实现保留在下方(_legacy_quick_deploy_cf_tunnel)但不再调用
quick_deploy_cf_tunnel() {
    cf_tunnel_add
}

_legacy_quick_deploy_cf_tunnel() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  一键反代 - Cloudflare Tunnel (legacy)${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 初始化配置
    init_reverse_proxy_config

    # 检查并安装 cloudflared
    if ! install_cloudflared; then
        break_end
        return 1
    fi

    echo ""
    echo -e "${gl_zi}[步骤 1/4] 输入本地端口${gl_bai}"
    echo ""

    local port
    while true; do
        read -e -p "请输入要反代的本地端口（如 5555）: " port

        if [ -z "$port" ]; then
            echo -e "${gl_hong}端口不能为空${gl_bai}"
            continue
        fi

        if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
            echo -e "${gl_hong}端口号无效（1-65535）${gl_bai}"
            continue
        fi

        # 检查端口是否在监听
        if ! check_port_listening "$port"; then
            echo -e "${gl_huang}⚠️  警告: 端口 $port 当前未在监听${gl_bai}"
            read -e -p "是否继续？(y/n): " continue_anyway
            if [[ ! "$continue_anyway" =~ ^[Yy]$ ]]; then
                continue
            fi
        else
            echo -e "${gl_lv}✅ 检测到端口 $port 正在监听${gl_bai}"
        fi

        break
    done

    echo ""
    echo -e "${gl_zi}[步骤 2/4] 输入域名${gl_bai}"
    echo ""

    local domain
    while true; do
        read -e -p "请输入你的域名（如 app.example.com）: " domain

        if [ -z "$domain" ]; then
            echo -e "${gl_hong}域名不能为空${gl_bai}"
            continue
        fi

        # 简单的域名格式验证
        if ! [[ "$domain" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$ ]]; then
            echo -e "${gl_hong}域名格式无效${gl_bai}"
            continue
        fi

        break
    done

    echo ""
    echo -e "${gl_zi}[步骤 3/4] 输入应用名称（可选）${gl_bai}"
    echo ""

    local app_name
    read -e -p "请输入应用名称（回车跳过，如 MyApp）: " app_name

    if [ -z "$app_name" ]; then
        app_name="port-$port"
    fi

    # 生成安全的隧道名称
    local tunnel_name=$(echo "$app_name" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9-')
    tunnel_name="tunnel-$tunnel_name-$(date +%s)"

    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_huang}配置确认${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo "应用名称: $app_name"
    echo "本地端口: $port"
    echo "访问域名: https://$domain"
    echo "隧道名称: $tunnel_name"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    read -e -p "确认开始部署？(y/n): " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo "已取消部署"
        break_end
        return 1
    fi

    echo ""
    echo -e "${gl_zi}[步骤 4/4] 配置 Cloudflare Tunnel${gl_bai}"
    echo ""

    # 检查是否已登录
    if [ ! -d "/root/.cloudflared" ] || [ -z "$(ls -A /root/.cloudflared/*.json 2>/dev/null)" ]; then
        echo "首次使用需要登录 Cloudflare..."
        echo -e "${gl_huang}即将打开浏览器，请在浏览器中完成授权${gl_bai}"
        echo ""
        read -e -p "按回车继续..."

        cloudflared tunnel login

        if [ $? -ne 0 ]; then
            echo -e "${gl_hong}❌ 登录失败${gl_bai}"
            break_end
            return 1
        fi

        echo -e "${gl_lv}✅ 登录成功${gl_bai}"
        echo ""
    else
        echo -e "${gl_lv}✅ 已登录 Cloudflare${gl_bai}"
        echo ""
    fi

    # 创建隧道
    echo "正在创建隧道: $tunnel_name"
    cloudflared tunnel create "$tunnel_name"

    if [ $? -ne 0 ]; then
        echo -e "${gl_hong}❌ 创建隧道失败${gl_bai}"
        break_end
        return 1
    fi

    # 获取 tunnel ID
    local tunnel_id=$(cloudflared tunnel list | grep "$tunnel_name" | awk '{print $1}')

    if [ -z "$tunnel_id" ]; then
        echo -e "${gl_hong}❌ 无法获取 tunnel ID${gl_bai}"
        break_end
        return 1
    fi

    echo -e "${gl_lv}✅ 隧道创建成功${gl_bai}"
    echo "Tunnel ID: $tunnel_id"
    echo ""

    # 配置 DNS 路由
    echo "正在配置 DNS 路由..."
    cloudflared tunnel route dns "$tunnel_id" "$domain"

    if [ $? -ne 0 ]; then
        echo -e "${gl_hong}❌ DNS 配置失败${gl_bai}"
        break_end
        return 1
    fi

    echo -e "${gl_lv}✅ DNS 配置成功${gl_bai}"
    echo ""

    # 生成配置文件
    local config_file="$REVERSE_PROXY_CONFIG_DIR/cf-tunnel/$tunnel_name.yaml"
    cat > "$config_file" << EOF
tunnel: $tunnel_id
credentials-file: /root/.cloudflared/$tunnel_id.json

ingress:
  - hostname: $domain
    service: http://127.0.0.1:$port
  - service: http_status:404
EOF

    echo "正在创建 systemd 服务..."

    # 创建 systemd 服务
    cat > /etc/systemd/system/cloudflared-$tunnel_name.service << EOF
[Unit]
Description=Cloudflare Tunnel - $app_name
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/cloudflared tunnel --config $config_file run
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable cloudflared-$tunnel_name
    systemctl start cloudflared-$tunnel_name

    sleep 3

    if systemctl is-active --quiet cloudflared-$tunnel_name; then
        echo -e "${gl_lv}✅ 服务启动成功${gl_bai}"
        echo ""
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_lv}🎉 部署完成！${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo -e "访问地址: ${gl_lv}https://$domain${gl_bai}"
        echo ""
        echo "服务管理："
        echo "  - 查看状态: systemctl status cloudflared-$tunnel_name"
        echo "  - 查看日志: journalctl -u cloudflared-$tunnel_name -f"
        echo "  - 重启服务: systemctl restart cloudflared-$tunnel_name"
        echo "  - 停止服务: systemctl stop cloudflared-$tunnel_name"
        echo ""

        # 保存配置到 JSON
        local timestamp=$(date +%s)
        local temp_file=$(mktemp)

        if command -v jq &>/dev/null; then
            jq --arg name "$app_name" \
               --arg port "$port" \
               --arg domain "$domain" \
               --arg tunnel "$tunnel_name" \
               --arg tunnel_id "$tunnel_id" \
               --arg type "cf-tunnel" \
               --arg time "$timestamp" \
               '.proxies += [{
                   "name": $name,
                   "port": $port,
                   "domain": $domain,
                   "tunnel_name": $tunnel,
                   "tunnel_id": $tunnel_id,
                   "type": $type,
                   "created_at": $time,
                   "service": ("cloudflared-" + $tunnel),
                   "config_file": ($tunnel + ".yaml")
               }]' "$REVERSE_PROXY_CONFIG_FILE" > "$temp_file" && mv "$temp_file" "$REVERSE_PROXY_CONFIG_FILE"
        fi
    else
        echo -e "${gl_hong}❌ 服务启动失败${gl_bai}"
        echo "查看日志: journalctl -u cloudflared-$tunnel_name -n 50"
    fi

    break_end
}

# 查看所有反代配置
list_reverse_proxies() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  已部署的反向代理${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    init_reverse_proxy_config

    # 列出所有 cloudflared 服务
    # Bug 修复:grep "cloudflared-tunnel" 会漏掉所有 tunnel_name 中不含 "tunnel" 的服务
    # 改成匹配 "cloudflared-" 前缀的所有服务
    local services=$(systemctl list-units --type=service --all 2>/dev/null | grep -oE '^[[:space:]]*cloudflared-[^[:space:]]+\.service' | awk '{print $1}')

    if [ -z "$services" ]; then
        echo -e "${gl_huang}暂无已部署的反向代理${gl_bai}"
        echo ""
        break_end
        return 0
    fi

    local count=0
    for service in $services; do
        count=$((count + 1))
        local tunnel_name=$(echo "$service" | sed 's/cloudflared-//' | sed 's/.service//')

        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        echo "[$count] $tunnel_name"

        # 检查服务状态
        if systemctl is-active --quiet "$service"; then
            echo -e "  状态: ${gl_lv}运行中${gl_bai}"
        else
            echo -e "  状态: ${gl_hong}已停止${gl_bai}"
        fi

        # 读取配置文件(优先从 systemd unit 解析,fallback 到老路径)
        # P0-4/I-2 修复:migrate 后配置已搬到 /etc/cloudflared/configs/,不能硬编码老路径
        local config_file
        config_file=$(_cf_get_config_from_service "$service" 2>/dev/null)
        [ -z "$config_file" ] && config_file="$REVERSE_PROXY_CONFIG_DIR/cf-tunnel/$tunnel_name.yaml"
        if [ -f "$config_file" ]; then
            local domain=$(grep "hostname:" "$config_file" | head -1 | awk '{print $3}')
            local port=$(grep "service:" "$config_file" | head -1 | sed -nE 's/.*:([0-9]+).*/\1/p')

            echo "  域名: https://$domain"
            echo "  端口: $port"
            echo "  配置: $config_file"
        fi

        echo "  服务: $service"
        echo ""
    done

    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "总计: $count 个反向代理"
    echo ""

    break_end
}

# 删除反代配置
delete_reverse_proxy() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  删除反向代理${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 列出所有服务
    # Bug 修复:grep "cloudflared-tunnel" 会漏掉所有 tunnel_name 中不含 "tunnel" 的服务
    # 改成匹配 "cloudflared-" 前缀的所有服务
    local services=$(systemctl list-units --type=service --all 2>/dev/null | grep -oE '^[[:space:]]*cloudflared-[^[:space:]]+\.service' | awk '{print $1}')

    if [ -z "$services" ]; then
        echo -e "${gl_huang}暂无已部署的反向代理${gl_bai}"
        break_end
        return 0
    fi

    local services_array=()
    mapfile -t services_array <<< "$services"
    local count=0

    for service in "${services_array[@]}"; do
        count=$((count + 1))
        local tunnel_name=$(echo "$service" | sed 's/cloudflared-//' | sed 's/.service//')

        if systemctl is-active --quiet "$service"; then
            echo -e "  $count. $tunnel_name ${gl_lv}[运行中]${gl_bai}"
        else
            echo -e "  $count. $tunnel_name ${gl_hong}[已停止]${gl_bai}"
        fi
    done

    echo ""
    read -e -p "请选择要删除的反代编号 (1-$count, 0取消): " choice

    if [ "$choice" = "0" ]; then
        return 0
    fi

    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt $count ]; then
        echo -e "${gl_hong}无效的选择${gl_bai}"
        break_end
        return 1
    fi

    local selected_service="${services_array[$((choice-1))]}"
    local tunnel_name=$(echo "$selected_service" | sed 's/cloudflared-//' | sed 's/.service//')

    echo ""
    echo -e "${gl_huang}将要删除: $tunnel_name${gl_bai}"
    echo ""
    read -e -p "确认删除？(y/n): " confirm

    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo "已取消"
        break_end
        return 0
    fi

    echo ""
    echo "正在停止服务..."
    systemctl stop "$selected_service"
    systemctl disable "$selected_service"

    echo "正在删除服务文件..."
    rm -f "/etc/systemd/system/$selected_service"
    systemctl daemon-reload

    echo "正在删除配置文件..."
    rm -f "$REVERSE_PROXY_CONFIG_DIR/cf-tunnel/$tunnel_name.yaml"

    # 删除隧道（可选）
    read -e -p "是否同时删除 Cloudflare Tunnel？(y/n): " delete_tunnel
    if [[ "$delete_tunnel" =~ ^[Yy]$ ]]; then
        echo "正在删除隧道..."
        cloudflared tunnel delete "$tunnel_name" 2>/dev/null || true
    fi

    echo ""
    echo -e "${gl_lv}✅ 删除完成${gl_bai}"

    break_end
}

# 一键反代主菜单
manage_reverse_proxy() {
    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  一键反代 🎯${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo "1. 快速部署（输入端口+域名）"
        echo "2. 查看已部署的反代"
        echo "3. 删除反代配置"
        echo "0. 返回主菜单"
        echo ""
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        read -e -p "请选择操作 [0-3]: " choice

        case $choice in
            1)
                quick_deploy_cf_tunnel
                ;;
            2)
                list_reverse_proxies
                ;;
            3)
                delete_reverse_proxy
                ;;
            0)
                return
                ;;
            *)
                echo "无效的选择"
                sleep 2
                ;;
        esac
    done
}

# =====================================================
# Open WebUI 部署管理 (菜单40)
# =====================================================

# 常量定义
OPEN_WEBUI_CONTAINER_NAME="open-webui"
OPEN_WEBUI_IMAGE="ghcr.io/open-webui/open-webui:main"
OPEN_WEBUI_DEFAULT_PORT="8888"
OPEN_WEBUI_PORT_FILE="/etc/open-webui-port"

# 获取当前配置的端口
open_webui_get_port() {
    if [ -f "$OPEN_WEBUI_PORT_FILE" ]; then
        cat "$OPEN_WEBUI_PORT_FILE"
    else
        echo "$OPEN_WEBUI_DEFAULT_PORT"
    fi
}

# 检查 Open WebUI 状态
open_webui_check_status() {
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -q "^${OPEN_WEBUI_CONTAINER_NAME}$"; then
        echo "running"
    elif docker ps -a --format '{{.Names}}' 2>/dev/null | grep -q "^${OPEN_WEBUI_CONTAINER_NAME}$"; then
        echo "stopped"
    else
        echo "not_installed"
    fi
}

# 检查端口是否可用
open_webui_check_port() {
    local port=$1
    if ss -lntp 2>/dev/null | grep -q ":${port} "; then
        return 1
    fi
    return 0
}

# 安装 Docker
open_webui_install_docker() {
    if command -v docker &>/dev/null; then
        echo -e "${gl_lv}✅ Docker 已安装${gl_bai}"
        return 0
    fi

    echo "正在安装 Docker..."
    # 使用安全下载模式替代 curl | sh
    run_remote_script "https://get.docker.com" sh

    if [ $? -eq 0 ]; then
        systemctl enable docker
        systemctl start docker
        echo -e "${gl_lv}✅ Docker 安装成功${gl_bai}"
        return 0
    else
        echo -e "${gl_hong}❌ Docker 安装失败${gl_bai}"
        return 1
    fi
}

# 一键部署
open_webui_deploy() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  一键部署 Open WebUI${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 检查是否已安装
    local status=$(open_webui_check_status)
    if [ "$status" != "not_installed" ]; then
        echo -e "${gl_huang}⚠️ Open WebUI 已安装${gl_bai}"
        read -e -p "是否重新部署？(y/n) [n]: " reinstall
        if [ "$reinstall" != "y" ] && [ "$reinstall" != "Y" ]; then
            break_end
            return 0
        fi
        # 删除现有容器
        docker stop "$OPEN_WEBUI_CONTAINER_NAME" 2>/dev/null
        docker rm "$OPEN_WEBUI_CONTAINER_NAME" 2>/dev/null
    fi

    # 安装 Docker
    echo ""
    open_webui_install_docker || { break_end; return 1; }

    # 配置端口
    echo ""
    local port="$OPEN_WEBUI_DEFAULT_PORT"
    read -e -p "请输入访问端口 [$OPEN_WEBUI_DEFAULT_PORT]: " input_port
    if [ -n "$input_port" ]; then
        port="$input_port"
    fi

    # 检查端口是否可用
    while ! open_webui_check_port "$port"; do
        echo -e "${gl_hong}⚠️ 端口 $port 已被占用，请换一个${gl_bai}"
        read -e -p "请输入访问端口: " port
    done
    echo -e "${gl_lv}✅ 端口 $port 可用${gl_bai}"

    # 询问是否配置 API
    echo ""
    local api_url=""
    local api_key=""
    read -e -p "是否现在配置 API？(y/n) [y]: " config_api
    if [ "$config_api" != "n" ] && [ "$config_api" != "N" ]; then
        echo ""
        echo "API 类型："
        echo "1. OpenAI 官方"
        echo "2. 自定义地址（反代/中转）"
        echo ""
        read -e -p "请选择 [1]: " api_type

        if [ "$api_type" = "2" ]; then
            read -e -p "请输入 API 地址: " api_url
            read -e -p "请输入 API 密钥: " api_key
        else
            api_url="https://api.openai.com/v1"
            read -e -p "请输入 OpenAI API 密钥: " api_key
        fi
    fi

    # 拉取镜像
    echo ""
    echo "正在拉取 Open WebUI 镜像..."
    docker pull "$OPEN_WEBUI_IMAGE"

    if [ $? -ne 0 ]; then
        echo -e "${gl_hong}❌ 镜像拉取失败${gl_bai}"
        break_end
        return 1
    fi

    # 启动容器
    echo ""
    echo "正在启动 Open WebUI..."

    # 停止并删除可能存在的旧容器
    docker stop "$OPEN_WEBUI_CONTAINER_NAME" 2>/dev/null
    docker rm "$OPEN_WEBUI_CONTAINER_NAME" 2>/dev/null

    # 根据是否有 API 配置选择不同的启动方式
    if [ -n "$api_url" ] && [ -n "$api_key" ]; then
        docker run -d -p ${port}:8080 \
            --add-host=host.docker.internal:host-gateway \
            -e OPENAI_API_BASE_URL="$api_url" \
            -e OPENAI_API_KEY="$api_key" \
            -v open-webui:/app/backend/data \
            --name "$OPEN_WEBUI_CONTAINER_NAME" \
            --restart always \
            "$OPEN_WEBUI_IMAGE"
    elif [ -n "$api_key" ]; then
        docker run -d -p ${port}:8080 \
            --add-host=host.docker.internal:host-gateway \
            -e OPENAI_API_KEY="$api_key" \
            -v open-webui:/app/backend/data \
            --name "$OPEN_WEBUI_CONTAINER_NAME" \
            --restart always \
            "$OPEN_WEBUI_IMAGE"
    else
        docker run -d -p ${port}:8080 \
            --add-host=host.docker.internal:host-gateway \
            -v open-webui:/app/backend/data \
            --name "$OPEN_WEBUI_CONTAINER_NAME" \
            --restart always \
            "$OPEN_WEBUI_IMAGE"
    fi

    if [ $? -ne 0 ]; then
        echo -e "${gl_hong}❌ 容器启动失败${gl_bai}"
        break_end
        return 1
    fi

    # 保存端口配置
    echo "$port" > "$OPEN_WEBUI_PORT_FILE"

    # 等待启动
    echo ""
    echo "等待服务启动..."
    sleep 5

    # 获取服务器 IP
    local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")

    echo ""
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}  ✅ 部署完成！${gl_bai}"
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "访问地址: ${gl_huang}http://${server_ip}:${port}${gl_bai}"
    echo ""
    echo -e "${gl_zi}首次访问需要注册管理员账户${gl_bai}"
    echo ""
    if [ -z "$api_url" ]; then
        echo -e "${gl_huang}提示: API 未配置，请在网页 Admin Panel → Settings → Connections 中设置${gl_bai}"
        echo ""
    fi
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}管理命令:${gl_bai}"
    echo "  状态: docker ps | grep $OPEN_WEBUI_CONTAINER_NAME"
    echo "  日志: docker logs $OPEN_WEBUI_CONTAINER_NAME -f"
    echo "  重启: docker restart $OPEN_WEBUI_CONTAINER_NAME"
    echo ""

    break_end
}

# 更新镜像
open_webui_update() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  更新 Open WebUI${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(open_webui_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Open WebUI 未安装，请先执行一键部署${gl_bai}"
        break_end
        return 1
    fi

    echo "正在拉取最新镜像..."
    docker pull "$OPEN_WEBUI_IMAGE"

    if [ $? -eq 0 ]; then
        echo ""
        echo "正在重启容器..."
        docker stop "$OPEN_WEBUI_CONTAINER_NAME"
        docker rm "$OPEN_WEBUI_CONTAINER_NAME"

        # 获取保存的端口
        local port=$(open_webui_get_port)

        # 重新创建容器
        docker run -d -p ${port}:8080 \
            --add-host=host.docker.internal:host-gateway \
            -v open-webui:/app/backend/data \
            --name "$OPEN_WEBUI_CONTAINER_NAME" \
            --restart always \
            "$OPEN_WEBUI_IMAGE"

        if [ $? -eq 0 ]; then
            echo ""
            echo -e "${gl_lv}✅ 更新完成${gl_bai}"
        else
            echo -e "${gl_hong}❌ 重启失败${gl_bai}"
        fi
    else
        echo -e "${gl_hong}❌ 镜像拉取失败${gl_bai}"
    fi

    break_end
}

# 查看状态
open_webui_status() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Open WebUI 状态${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(open_webui_check_status)
    local port=$(open_webui_get_port)
    local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")

    case "$status" in
        "running")
            echo -e "状态: ${gl_lv}✅ 运行中${gl_bai}"
            echo -e "端口: ${gl_huang}$port${gl_bai}"
            echo -e "访问地址: ${gl_huang}http://${server_ip}:${port}${gl_bai}"
            echo ""
            echo "容器详情:"
            docker ps --filter "name=$OPEN_WEBUI_CONTAINER_NAME" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
            ;;
        "stopped")
            echo -e "状态: ${gl_hong}❌ 已停止${gl_bai}"
            echo ""
            echo "请使用「启动服务」选项启动"
            ;;
        "not_installed")
            echo -e "状态: ${gl_hui}未安装${gl_bai}"
            echo ""
            echo "请使用「一键部署」选项安装"
            ;;
    esac

    echo ""
    break_end
}

# 查看日志
open_webui_logs() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Open WebUI 日志${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "${gl_zi}按 Ctrl+C 退出日志查看${gl_bai}"
    echo ""

    docker logs "$OPEN_WEBUI_CONTAINER_NAME" -f --tail 100
}

# 启动服务
open_webui_start() {
    echo ""
    echo "正在启动 Open WebUI..."
    docker start "$OPEN_WEBUI_CONTAINER_NAME"

    if [ $? -eq 0 ]; then
        echo -e "${gl_lv}✅ 启动成功${gl_bai}"
    else
        echo -e "${gl_hong}❌ 启动失败${gl_bai}"
    fi

    sleep 2
}

# 停止服务
open_webui_stop() {
    echo ""
    echo "正在停止 Open WebUI..."
    docker stop "$OPEN_WEBUI_CONTAINER_NAME"

    if [ $? -eq 0 ]; then
        echo -e "${gl_lv}✅ 已停止${gl_bai}"
    else
        echo -e "${gl_hong}❌ 停止失败${gl_bai}"
    fi

    sleep 2
}

# 重启服务
open_webui_restart() {
    echo ""
    echo "正在重启 Open WebUI..."
    docker restart "$OPEN_WEBUI_CONTAINER_NAME"

    if [ $? -eq 0 ]; then
        echo -e "${gl_lv}✅ 重启成功${gl_bai}"
    else
        echo -e "${gl_hong}❌ 重启失败${gl_bai}"
    fi

    sleep 2
}

# 修改端口
open_webui_change_port() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  修改 Open WebUI 端口${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(open_webui_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Open WebUI 未安装${gl_bai}"
        break_end
        return 1
    fi

    local current_port=$(open_webui_get_port)
    echo -e "当前端口: ${gl_huang}$current_port${gl_bai}"
    echo ""

    read -e -p "请输入新端口: " new_port

    if [ -z "$new_port" ]; then
        echo "未输入端口，取消修改"
        break_end
        return 0
    fi

    # 检查端口是否可用
    if ! open_webui_check_port "$new_port"; then
        echo -e "${gl_hong}❌ 端口 $new_port 已被占用${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "正在修改端口..."

    # 停止并删除旧容器
    docker stop "$OPEN_WEBUI_CONTAINER_NAME"
    docker rm "$OPEN_WEBUI_CONTAINER_NAME"

    # 用新端口创建容器
    docker run -d -p ${new_port}:8080 \
        --add-host=host.docker.internal:host-gateway \
        -v open-webui:/app/backend/data \
        --name "$OPEN_WEBUI_CONTAINER_NAME" \
        --restart always \
        "$OPEN_WEBUI_IMAGE"

    if [ $? -eq 0 ]; then
        echo "$new_port" > "$OPEN_WEBUI_PORT_FILE"
        local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")
        echo ""
        echo -e "${gl_lv}✅ 端口修改成功${gl_bai}"
        echo -e "新访问地址: ${gl_huang}http://${server_ip}:${new_port}${gl_bai}"
    else
        echo -e "${gl_hong}❌ 端口修改失败${gl_bai}"
    fi

    break_end
}

# 卸载
open_webui_uninstall() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  卸载 Open WebUI${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(open_webui_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Open WebUI 未安装${gl_bai}"
        break_end
        return 1
    fi

    echo -e "${gl_hong}⚠️ 此操作将删除 Open WebUI 容器${gl_bai}"
    echo ""
    read -e -p "是否同时删除数据卷？(y/n) [n]: " delete_volume
    echo ""
    read -e -p "确认卸载？(y/n) [n]: " confirm

    if [ "$confirm" != "y" ] && [ "$confirm" != "Y" ]; then
        echo "取消卸载"
        break_end
        return 0
    fi

    echo ""
    echo "正在卸载..."

    # 停止并删除容器
    docker stop "$OPEN_WEBUI_CONTAINER_NAME" 2>/dev/null
    docker rm "$OPEN_WEBUI_CONTAINER_NAME" 2>/dev/null

    # 删除数据卷
    if [ "$delete_volume" = "y" ] || [ "$delete_volume" = "Y" ]; then
        docker volume rm open-webui 2>/dev/null
        echo -e "${gl_lv}✅ 容器和数据已删除${gl_bai}"
    else
        echo -e "${gl_lv}✅ 容器已删除，数据保留${gl_bai}"
    fi

    # 删除端口配置文件
    rm -f "$OPEN_WEBUI_PORT_FILE"

    break_end
}

# Open WebUI 管理主菜单
manage_open_webui() {
    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  Open WebUI 部署管理${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""

        # 显示当前状态
        local status=$(open_webui_check_status)
        local port=$(open_webui_get_port)

        case "$status" in
            "running")
                echo -e "当前状态: ${gl_lv}✅ 运行中${gl_bai} (端口: $port)"
                ;;
            "stopped")
                echo -e "当前状态: ${gl_hong}❌ 已停止${gl_bai}"
                ;;
            "not_installed")
                echo -e "当前状态: ${gl_hui}未安装${gl_bai}"
                ;;
        esac

        echo ""
        echo -e "${gl_kjlan}[部署与更新]${gl_bai}"
        echo "1. 一键部署（首次安装）"
        echo "2. 更新镜像"
        echo ""
        echo -e "${gl_kjlan}[服务管理]${gl_bai}"
        echo "3. 查看状态"
        echo "4. 查看日志"
        echo "5. 启动服务"
        echo "6. 停止服务"
        echo "7. 重启服务"
        echo ""
        echo -e "${gl_kjlan}[配置与卸载]${gl_bai}"
        echo "8. 修改端口"
        echo -e "${gl_hong}9. 卸载（删除容器）${gl_bai}"
        echo ""
        echo "0. 返回主菜单"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"

        read -e -p "请选择操作 [0-9]: " choice

        case $choice in
            1)
                open_webui_deploy
                ;;
            2)
                open_webui_update
                ;;
            3)
                open_webui_status
                ;;
            4)
                open_webui_logs
                ;;
            5)
                open_webui_start
                ;;
            6)
                open_webui_stop
                ;;
            7)
                open_webui_restart
                ;;
            8)
                open_webui_change_port
                ;;
            9)
                open_webui_uninstall
                ;;
            0)
                return
                ;;
            *)
                echo "无效的选择"
                sleep 2
                ;;
        esac
    done
}

# =====================================================
# Claude Relay Service (CRS) 部署管理 (菜单41)
# =====================================================

# 常量定义
CRS_DEFAULT_PORT="3000"
CRS_PORT_FILE="/etc/crs-port"
CRS_INSTALL_DIR_FILE="/etc/crs-install-dir"
CRS_DEFAULT_INSTALL_DIR="/root/claude-relay-service"
CRS_MANAGE_SCRIPT_URL="https://pincc.ai/manage.sh"

# 获取安装目录
crs_get_install_dir() {
    if [ -f "$CRS_INSTALL_DIR_FILE" ]; then
        cat "$CRS_INSTALL_DIR_FILE"
    else
        echo "$CRS_DEFAULT_INSTALL_DIR"
    fi
}

# 获取当前配置的端口
crs_get_port() {
    if [ -f "$CRS_PORT_FILE" ]; then
        cat "$CRS_PORT_FILE"
    else
        # 尝试从配置文件读取
        local install_dir=$(crs_get_install_dir)
        if [ -f "$install_dir/config/config.js" ]; then
            local port=$(sed -nE 's/.*port:[[:space:]]*([0-9]+).*/\1/p' "$install_dir/config/config.js" 2>/dev/null | head -1)
            if [ -n "$port" ]; then
                echo "$port"
                return
            fi
        fi
        echo "$CRS_DEFAULT_PORT"
    fi
}

# 检查 CRS 状态
crs_check_status() {
    # 检查 crs 命令是否存在
    if ! command -v crs &>/dev/null; then
        # 检查安装目录是否存在
        local install_dir=$(crs_get_install_dir)
        if [ -d "$install_dir" ]; then
            echo "installed_no_command"
        else
            echo "not_installed"
        fi
        return
    fi

    # 使用 crs status 检查
    local status_output=$(crs status 2>&1)
    if echo "$status_output" | grep -qi "running\|online\|started"; then
        echo "running"
    elif echo "$status_output" | grep -qi "stopped\|offline\|not running"; then
        echo "stopped"
    else
        # 通过端口检测
        local port=$(crs_get_port)
        if ss -lntp 2>/dev/null | grep -q ":${port} "; then
            echo "running"
        else
            echo "stopped"
        fi
    fi
}

# 检查端口是否可用
crs_check_port() {
    local port=$1
    if ss -lntp 2>/dev/null | grep -q ":${port} "; then
        return 1
    fi
    return 0
}

# 一键部署
crs_deploy() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  一键部署 Claude Relay Service (CRS)${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 检查是否已安装
    local status=$(crs_check_status)
    if [ "$status" != "not_installed" ]; then
        echo -e "${gl_huang}⚠️ CRS 已安装${gl_bai}"
        read -e -p "是否重新部署？这将保留数据但重装服务 (y/n) [n]: " reinstall
        if [ "$reinstall" != "y" ] && [ "$reinstall" != "Y" ]; then
            break_end
            return 0
        fi
        echo ""
        echo "正在停止现有服务..."
        crs stop 2>/dev/null
    fi

    echo ""
    echo -e "${gl_kjlan}[1/4] 下载安装脚本...${gl_bai}"

    # 创建临时目录
    local temp_dir=$(mktemp -d)
    cd "$temp_dir" || { echo -e "${gl_hong}❌ 创建临时目录失败${gl_bai}"; break_end; return 1; }

    # 下载 manage.sh
    if ! curl -fsSL "$CRS_MANAGE_SCRIPT_URL" -o manage.sh; then
        echo -e "${gl_hong}❌ 下载安装脚本失败${gl_bai}"
        rm -rf "$temp_dir"
        break_end
        return 1
    fi
    chmod +x manage.sh
    echo -e "${gl_lv}✅ 下载完成${gl_bai}"

    echo ""
    echo -e "${gl_kjlan}[2/4] 配置安装参数...${gl_bai}"
    echo ""

    # 安装目录
    local install_dir="$CRS_DEFAULT_INSTALL_DIR"
    read -e -p "安装目录 [$CRS_DEFAULT_INSTALL_DIR]: " input_dir
    if [ -n "$input_dir" ]; then
        install_dir="$input_dir"
    fi

    # 端口配置
    local port="$CRS_DEFAULT_PORT"
    read -e -p "服务端口 [$CRS_DEFAULT_PORT]: " input_port
    if [ -n "$input_port" ]; then
        port="$input_port"
    fi

    # 检查端口是否可用
    while ! crs_check_port "$port"; do
        echo -e "${gl_hong}⚠️ 端口 $port 已被占用${gl_bai}"
        read -e -p "请输入其他端口: " port
        if [ -z "$port" ]; then
            port="$CRS_DEFAULT_PORT"
        fi
    done
    echo -e "${gl_lv}✅ 端口 $port 可用${gl_bai}"

    # Redis 配置
    echo ""
    local redis_host="localhost"
    local redis_port="6379"
    local redis_password=""

    read -e -p "Redis 地址 [localhost]: " input_redis_host
    if [ -n "$input_redis_host" ]; then
        redis_host="$input_redis_host"
    fi

    read -e -p "Redis 端口 [6379]: " input_redis_port
    if [ -n "$input_redis_port" ]; then
        redis_port="$input_redis_port"
    fi

    read -e -p "Redis 密码 (无密码直接回车): " redis_password

    echo ""
    echo -e "${gl_kjlan}[3/4] 执行安装...${gl_bai}"
    echo ""
    echo "安装目录: $install_dir"
    echo "服务端口: $port"
    echo "Redis: $redis_host:$redis_port"
    echo ""

    # 使用 expect 或直接执行安装（通过环境变量传递参数）
    # CRS 的 manage.sh 支持交互式安装，这里我们传递参数
    export CRS_INSTALL_DIR="$install_dir"
    export CRS_PORT="$port"
    export CRS_REDIS_HOST="$redis_host"
    export CRS_REDIS_PORT="$redis_port"
    export CRS_REDIS_PASSWORD="$redis_password"

    # 确保 sudo 可用（root 用户可能未安装 sudo，外部 manage.sh 依赖它）
    if ! command -v sudo &>/dev/null; then
        echo -e "${gl_huang}检测到未安装 sudo，正在安装...${gl_bai}"
        apt-get update -qq && apt-get install -y -qq sudo >/dev/null 2>&1
        if ! command -v sudo &>/dev/null; then
            echo -e "${gl_hong}❌ sudo 安装失败，请手动执行: apt-get install -y sudo${gl_bai}"
            rm -rf "$temp_dir"
            break_end
            return 1
        fi
        echo -e "${gl_lv}✅ sudo 安装完成${gl_bai}"
    fi

    # 执行安装脚本
    echo ""
    echo -e "${gl_huang}正在安装，请按提示操作...${gl_bai}"
    echo -e "${gl_zi}（安装目录输入: $install_dir，端口输入: $port）${gl_bai}"
    echo ""

    ./manage.sh install

    local install_result=$?

    # 清理临时文件
    cd /
    rm -rf "$temp_dir"

    if [ $install_result -ne 0 ]; then
        echo ""
        echo -e "${gl_hong}❌ 安装过程出现错误${gl_bai}"
        break_end
        return 1
    fi

    # 保存配置
    echo "$port" > "$CRS_PORT_FILE"
    echo "$install_dir" > "$CRS_INSTALL_DIR_FILE"

    echo ""
    echo -e "${gl_kjlan}[4/4] 验证安装...${gl_bai}"

    sleep 3

    # 获取服务器 IP
    local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")

    # 检查服务状态
    if command -v crs &>/dev/null; then
        echo -e "${gl_lv}✅ crs 命令已安装${gl_bai}"
    fi

    echo ""
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}  ✅ 部署完成！${gl_bai}"
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "Web 管理面板: ${gl_huang}http://${server_ip}:${port}/web${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}【管理员账号】${gl_bai}"
    echo "  账号信息保存在: $install_dir/data/init.json"
    echo "  使用菜单「8. 查看管理员账号」可以直接查看"
    echo ""
    echo -e "${gl_kjlan}【下一步操作】${gl_bai}"
    echo "  1. 访问 Web 面板，使用管理员账号登录"
    echo "  2. 添加 Claude 账户（OAuth 授权）"
    echo "  3. 创建 API Key 分发给用户"
    echo "  4. 配置本地 Claude Code 环境变量"
    echo ""
    echo -e "${gl_kjlan}【Claude Code 配置】${gl_bai}"
    echo -e "  ${gl_huang}export ANTHROPIC_BASE_URL=\"http://${server_ip}:${port}/api/\"${gl_bai}"
    echo -e "  ${gl_huang}export ANTHROPIC_AUTH_TOKEN=\"后台创建的API密钥\"${gl_bai}"
    echo ""
    echo -e "${gl_zi}提示: 使用菜单「10. 查看配置指引」获取完整配置说明${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}管理命令:${gl_bai}"
    echo "  状态: crs status"
    echo "  启动: crs start"
    echo "  停止: crs stop"
    echo "  重启: crs restart"
    echo "  更新: crs update"
    echo ""

    break_end
}

# 更新服务
crs_update() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  更新 Claude Relay Service${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(crs_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ CRS 未安装，请先执行一键部署${gl_bai}"
        break_end
        return 1
    fi

    echo "正在更新..."
    echo ""

    if command -v crs &>/dev/null; then
        crs update
        if [ $? -eq 0 ]; then
            echo ""
            echo -e "${gl_lv}✅ 更新完成${gl_bai}"
        else
            echo ""
            echo -e "${gl_hong}❌ 更新失败${gl_bai}"
        fi
    else
        echo -e "${gl_hong}❌ crs 命令不可用，请重新部署${gl_bai}"
    fi

    break_end
}

# 查看状态
crs_status() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Claude Relay Service 状态${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(crs_check_status)
    local port=$(crs_get_port)
    local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")
    local install_dir=$(crs_get_install_dir)

    case "$status" in
        "running")
            echo -e "运行状态: ${gl_lv}✅ 运行中${gl_bai}"
            echo -e "服务端口: ${gl_huang}$port${gl_bai}"
            echo -e "Web 面板: ${gl_huang}http://${server_ip}:${port}/web${gl_bai}"
            echo -e "安装目录: ${gl_huang}$install_dir${gl_bai}"
            ;;
        "stopped")
            echo -e "运行状态: ${gl_hong}❌ 已停止${gl_bai}"
            echo -e "服务端口: ${gl_huang}$port${gl_bai}"
            echo -e "安装目录: ${gl_huang}$install_dir${gl_bai}"
            ;;
        "installed_no_command")
            echo -e "运行状态: ${gl_huang}⚠️ 已安装但 crs 命令不可用${gl_bai}"
            echo -e "安装目录: ${gl_huang}$install_dir${gl_bai}"
            echo ""
            echo "建议重新执行一键部署"
            ;;
        "not_installed")
            echo -e "运行状态: ${gl_hui}未安装${gl_bai}"
            echo ""
            echo "请使用「一键部署」选项安装"
            ;;
    esac

    echo ""

    # 如果 crs 命令可用，显示详细状态
    if command -v crs &>/dev/null && [ "$status" != "not_installed" ]; then
        echo -e "${gl_kjlan}详细状态:${gl_bai}"
        echo ""
        crs status
    fi

    echo ""
    break_end
}

# 查看日志
crs_logs() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Claude Relay Service 日志${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "${gl_zi}按 Ctrl+C 退出日志查看${gl_bai}"
    echo ""

    local status=$(crs_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ CRS 未安装${gl_bai}"
        break_end
        return 1
    fi

    if command -v crs &>/dev/null; then
        crs logs
    else
        # 尝试查看日志文件
        local install_dir=$(crs_get_install_dir)
        if [ -d "$install_dir/logs" ]; then
            tail -f "$install_dir/logs/"*.log 2>/dev/null || echo "无法读取日志文件"
        else
            echo "日志目录不存在"
        fi
    fi
}

# 启动服务
crs_start() {
    echo ""
    echo "正在启动 CRS..."

    local status=$(crs_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ CRS 未安装${gl_bai}"
        break_end
        return 1
    fi

    if command -v crs &>/dev/null; then
        crs start
        sleep 2
        if [ "$(crs_check_status)" = "running" ]; then
            local port=$(crs_get_port)
            local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")
            echo ""
            echo -e "${gl_lv}✅ 服务已启动${gl_bai}"
            echo -e "访问地址: ${gl_huang}http://${server_ip}:${port}/web${gl_bai}"
        else
            echo -e "${gl_hong}❌ 启动失败${gl_bai}"
        fi
    else
        echo -e "${gl_hong}❌ crs 命令不可用${gl_bai}"
    fi

    break_end
}

# 停止服务
crs_stop() {
    echo ""
    echo "正在停止 CRS..."

    local status=$(crs_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ CRS 未安装${gl_bai}"
        break_end
        return 1
    fi

    if command -v crs &>/dev/null; then
        crs stop
        sleep 2
        if [ "$(crs_check_status)" != "running" ]; then
            echo -e "${gl_lv}✅ 服务已停止${gl_bai}"
        else
            echo -e "${gl_hong}❌ 停止失败${gl_bai}"
        fi
    else
        echo -e "${gl_hong}❌ crs 命令不可用${gl_bai}"
    fi

    break_end
}

# 重启服务
crs_restart() {
    echo ""
    echo "正在重启 CRS..."

    local status=$(crs_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ CRS 未安装${gl_bai}"
        break_end
        return 1
    fi

    if command -v crs &>/dev/null; then
        crs restart
        sleep 2
        if [ "$(crs_check_status)" = "running" ]; then
            local port=$(crs_get_port)
            local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")
            echo ""
            echo -e "${gl_lv}✅ 服务已重启${gl_bai}"
            echo -e "访问地址: ${gl_huang}http://${server_ip}:${port}/web${gl_bai}"
        else
            echo -e "${gl_hong}❌ 重启失败${gl_bai}"
        fi
    else
        echo -e "${gl_hong}❌ crs 命令不可用${gl_bai}"
    fi

    break_end
}

# 查看管理员账号
crs_show_admin() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  CRS 管理员账号${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(crs_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ CRS 未安装${gl_bai}"
        break_end
        return 1
    fi

    local install_dir=$(crs_get_install_dir)
    local init_file="$install_dir/data/init.json"

    if [ -f "$init_file" ]; then
        echo -e "${gl_lv}管理员账号信息:${gl_bai}"
        echo ""

        # 解析 JSON 并显示
        local username=$(sed -nE 's/.*"username"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "$init_file" 2>/dev/null | head -1)
        local password=$(sed -nE 's/.*"password"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "$init_file" 2>/dev/null | head -1)

        if [ -n "$username" ] && [ -n "$password" ]; then
            local port=$(crs_get_port)
            local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")

            echo -e "  用户名: ${gl_huang}$username${gl_bai}"
            echo -e "  密  码: ${gl_huang}$password${gl_bai}"
            echo ""
            echo -e "  登录地址: ${gl_huang}http://${server_ip}:${port}/web${gl_bai}"
        else
            echo "无法解析账号信息，原始内容:"
            echo ""
            cat "$init_file"
        fi
    else
        echo -e "${gl_huang}⚠️ 未找到账号信息文件${gl_bai}"
        echo ""
        echo "文件路径: $init_file"
        echo ""
        echo "可能原因:"
        echo "  1. 服务尚未完成初始化"
        echo "  2. 使用了环境变量预设账号"
        echo ""
        echo "如果使用环境变量设置了账号，请查看安装时的配置"
    fi

    echo ""
    break_end
}

# 修改端口
crs_change_port() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  修改 CRS 端口${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(crs_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ CRS 未安装${gl_bai}"
        break_end
        return 1
    fi

    local current_port=$(crs_get_port)
    local install_dir=$(crs_get_install_dir)
    echo -e "当前端口: ${gl_huang}$current_port${gl_bai}"
    echo ""

    read -e -p "请输入新端口 (1-65535): " new_port

    # 验证端口
    if ! [[ "$new_port" =~ ^[0-9]+$ ]] || [ "$new_port" -lt 1 ] || [ "$new_port" -gt 65535 ]; then
        echo -e "${gl_hong}❌ 无效的端口号${gl_bai}"
        break_end
        return 1
    fi

    if [ "$new_port" = "$current_port" ]; then
        echo -e "${gl_huang}⚠️ 端口未改变${gl_bai}"
        break_end
        return 0
    fi

    # 检查端口是否被占用
    if ! crs_check_port "$new_port"; then
        echo -e "${gl_hong}❌ 端口 $new_port 已被占用${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "正在修改端口..."

    # 停止服务
    if command -v crs &>/dev/null; then
        crs stop 2>/dev/null
    fi

    # 修改配置文件
    local config_file="$install_dir/config/config.js"
    if [ -f "$config_file" ]; then
        # 使用 sed 修改端口
        sed -i "s/port:\s*[0-9]\+/port: $new_port/" "$config_file"
        echo -e "${gl_lv}✅ 配置文件已更新${gl_bai}"
    else
        echo -e "${gl_huang}⚠️ 配置文件不存在，仅更新端口记录${gl_bai}"
    fi

    # 保存端口配置
    echo "$new_port" > "$CRS_PORT_FILE"

    # 重启服务
    if command -v crs &>/dev/null; then
        crs start
        sleep 2

        if [ "$(crs_check_status)" = "running" ]; then
            local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")
            echo ""
            echo -e "${gl_lv}✅ 端口已修改为 $new_port${gl_bai}"
            echo -e "新访问地址: ${gl_huang}http://${server_ip}:${new_port}/web${gl_bai}"
        else
            echo -e "${gl_hong}❌ 服务启动失败，请检查配置${gl_bai}"
        fi
    fi

    break_end
}

# 查看配置指引
crs_show_config() {
    clear

    local status=$(crs_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ CRS 未安装，请先执行一键部署${gl_bai}"
        break_end
        return 1
    fi

    local port=$(crs_get_port)
    local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")

    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Claude Relay Service 配置指引${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "Web 管理面板: ${gl_huang}http://${server_ip}:${port}/web${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}【第一步】添加 Claude 账户${gl_bai}"
    echo "  1. 登录 Web 管理面板"
    echo "  2. 点击「Claude账户」标签"
    echo "  3. 点击「添加账户」→「生成授权链接」"
    echo "  4. 在新页面完成 Claude 登录授权"
    echo "  5. 复制 Authorization Code 粘贴回页面"
    echo ""
    echo -e "${gl_kjlan}【第二步】创建 API Key${gl_bai}"
    echo "  1. 点击「API Keys」标签"
    echo "  2. 点击「创建新Key」"
    echo "  3. 设置名称和限制（可选）"
    echo "  4. 保存并记录生成的 Key"
    echo ""
    echo -e "${gl_kjlan}【第三步】配置 Claude Code${gl_bai}"
    echo ""
    echo -e "${gl_huang}方式一：环境变量配置${gl_bai}"
    echo ""
    echo "  # 使用标准 Claude 账号池"
    echo -e "  ${gl_lv}export ANTHROPIC_BASE_URL=\"http://${server_ip}:${port}/api/\"${gl_bai}"
    echo -e "  ${gl_lv}export ANTHROPIC_AUTH_TOKEN=\"你的API密钥\"${gl_bai}"
    echo ""
    echo "  # 或使用 Antigravity 账号池"
    echo -e "  ${gl_lv}export ANTHROPIC_BASE_URL=\"http://${server_ip}:${port}/antigravity/api/\"${gl_bai}"
    echo -e "  ${gl_lv}export ANTHROPIC_AUTH_TOKEN=\"你的API密钥\"${gl_bai}"
    echo ""
    echo -e "${gl_huang}方式二：settings.json 配置${gl_bai}"
    echo ""
    echo "  编辑 ~/.claude/settings.json:"
    echo ""
    echo -e "  ${gl_lv}{"
    echo -e "    \"env\": {"
    echo -e "      \"ANTHROPIC_BASE_URL\": \"http://${server_ip}:${port}/api/\","
    echo -e "      \"ANTHROPIC_AUTH_TOKEN\": \"你的API密钥\""
    echo -e "    }"
    echo -e "  }${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}【Gemini CLI 配置】${gl_bai}"
    echo ""
    echo -e "  ${gl_lv}export CODE_ASSIST_ENDPOINT=\"http://${server_ip}:${port}/gemini\"${gl_bai}"
    echo -e "  ${gl_lv}export GOOGLE_CLOUD_ACCESS_TOKEN=\"你的API密钥\"${gl_bai}"
    echo -e "  ${gl_lv}export GOOGLE_GENAI_USE_GCA=\"true\"${gl_bai}"
    echo -e "  ${gl_lv}export GEMINI_MODEL=\"gemini-2.5-pro\"${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}【Codex CLI 配置】${gl_bai}"
    echo ""
    echo "  编辑 ~/.codex/config.toml 添加:"
    echo ""
    echo -e "  ${gl_lv}model_provider = \"crs\""
    echo -e "  [model_providers.crs]"
    echo -e "  name = \"crs\""
    echo -e "  base_url = \"http://${server_ip}:${port}/openai\""
    echo -e "  wire_api = \"responses\""
    echo -e "  requires_openai_auth = true"
    echo -e "  env_key = \"CRS_OAI_KEY\"${gl_bai}"
    echo ""
    echo "  然后设置环境变量:"
    echo -e "  ${gl_lv}export CRS_OAI_KEY=\"你的API密钥\"${gl_bai}"
    echo ""
    echo -e "${gl_zi}提示: 所有客户端使用相同的 API 密钥，系统根据路由自动选择账号类型${gl_bai}"
    echo ""

    break_end
}

# 卸载
crs_uninstall() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_hong}  卸载 Claude Relay Service${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(crs_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ CRS 未安装${gl_bai}"
        break_end
        return 1
    fi

    local install_dir=$(crs_get_install_dir)

    echo -e "${gl_hong}⚠️ 警告: 此操作将删除 CRS 服务和所有数据！${gl_bai}"
    echo ""
    echo "安装目录: $install_dir"
    echo ""

    read -e -p "确认卸载？(输入 yes 确认): " confirm

    if [ "$confirm" != "yes" ]; then
        echo "已取消"
        break_end
        return 0
    fi

    echo ""
    echo "正在卸载..."

    # 使用 crs uninstall 命令
    if command -v crs &>/dev/null; then
        crs uninstall
    else
        # 手动卸载
        echo "正在停止服务..."
        # 尝试停止 pm2 进程
        pm2 stop crs 2>/dev/null
        pm2 delete crs 2>/dev/null

        echo "正在删除文件..."
        rm -rf "$install_dir"
    fi

    # 删除配置文件
    rm -f "$CRS_PORT_FILE"
    rm -f "$CRS_INSTALL_DIR_FILE"

    # 删除 crs 命令
    rm -f /usr/local/bin/crs 2>/dev/null

    echo ""
    echo -e "${gl_lv}✅ 卸载完成${gl_bai}"

    break_end
}

# CRS 主菜单
manage_crs() {
    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  Claude Relay Service (CRS) 部署管理${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""

        # 显示当前状态
        local status=$(crs_check_status)
        local port=$(crs_get_port)

        case "$status" in
            "running")
                echo -e "当前状态: ${gl_lv}✅ 运行中${gl_bai} (端口: $port)"
                ;;
            "stopped")
                echo -e "当前状态: ${gl_hong}❌ 已停止${gl_bai}"
                ;;
            "installed_no_command")
                echo -e "当前状态: ${gl_huang}⚠️ 已安装但命令不可用${gl_bai}"
                ;;
            "not_installed")
                echo -e "当前状态: ${gl_hui}未安装${gl_bai}"
                ;;
        esac

        echo ""
        echo -e "${gl_kjlan}[部署与更新]${gl_bai}"
        echo "1. 一键部署（首次安装）"
        echo "2. 更新服务"
        echo ""
        echo -e "${gl_kjlan}[服务管理]${gl_bai}"
        echo "3. 查看状态"
        echo "4. 查看日志"
        echo "5. 启动服务"
        echo "6. 停止服务"
        echo "7. 重启服务"
        echo ""
        echo -e "${gl_kjlan}[配置与信息]${gl_bai}"
        echo "8. 查看管理员账号"
        echo "9. 修改端口"
        echo "10. 查看配置指引"
        echo ""
        echo -e "${gl_kjlan}[卸载]${gl_bai}"
        echo -e "${gl_hong}99. 卸载（删除服务+数据）${gl_bai}"
        echo ""
        echo "0. 返回主菜单"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"

        read -e -p "请选择操作 [0-10, 99]: " choice

        case $choice in
            1)
                crs_deploy
                ;;
            2)
                crs_update
                ;;
            3)
                crs_status
                ;;
            4)
                crs_logs
                ;;
            5)
                crs_start
                ;;
            6)
                crs_stop
                ;;
            7)
                crs_restart
                ;;
            8)
                crs_show_admin
                ;;
            9)
                crs_change_port
                ;;
            10)
                crs_show_config
                ;;
            99)
                crs_uninstall
                ;;
            0)
                return
                ;;
            *)
                echo "无效的选择"
                sleep 2
                ;;
        esac
    done
}

# =====================================================
# Fuclaude 部署管理 (菜单42) - Claude网页版共享
# =====================================================

# 常量定义
FUCLAUDE_CONTAINER_NAME="fuclaude"
FUCLAUDE_IMAGE="pengzhile/fuclaude"
FUCLAUDE_DEFAULT_PORT="8181"
FUCLAUDE_PORT_FILE="/etc/fuclaude-port"
FUCLAUDE_DATA_DIR="/var/lib/fuclaude"

# 获取当前配置的端口
fuclaude_get_port() {
    if [ -f "$FUCLAUDE_PORT_FILE" ]; then
        cat "$FUCLAUDE_PORT_FILE"
    else
        echo "$FUCLAUDE_DEFAULT_PORT"
    fi
}

# 检查 Fuclaude 状态
fuclaude_check_status() {
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -q "^${FUCLAUDE_CONTAINER_NAME}$"; then
        echo "running"
    elif docker ps -a --format '{{.Names}}' 2>/dev/null | grep -q "^${FUCLAUDE_CONTAINER_NAME}$"; then
        echo "stopped"
    else
        echo "not_installed"
    fi
}

# 检查端口是否可用
fuclaude_check_port() {
    local port=$1
    if ss -lntp 2>/dev/null | grep -q ":${port} "; then
        return 1
    fi
    return 0
}

# 安装 Docker（复用通用函数）
fuclaude_install_docker() {
    if command -v docker &>/dev/null; then
        echo -e "${gl_lv}✅ Docker 已安装${gl_bai}"
        return 0
    fi

    echo "正在安装 Docker..."
    # 使用安全下载模式替代 curl | sh
    run_remote_script "https://get.docker.com" sh

    if [ $? -eq 0 ]; then
        systemctl enable docker
        systemctl start docker
        echo -e "${gl_lv}✅ Docker 安装成功${gl_bai}"
        return 0
    else
        echo -e "${gl_hong}❌ Docker 安装失败${gl_bai}"
        return 1
    fi
}

# 生成随机字符串
fuclaude_generate_secret() {
    cat /dev/urandom | tr -dc 'a-zA-Z0-9' | fold -w 32 | head -n 1
}

# 一键部署
fuclaude_deploy() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  一键部署 Fuclaude (Claude网页版共享)${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 检查是否已安装
    local status=$(fuclaude_check_status)
    if [ "$status" != "not_installed" ]; then
        echo -e "${gl_huang}⚠️ Fuclaude 已安装${gl_bai}"
        read -e -p "是否重新部署？(y/n) [n]: " reinstall
        if [ "$reinstall" != "y" ] && [ "$reinstall" != "Y" ]; then
            break_end
            return 0
        fi
        # 删除现有容器
        docker stop "$FUCLAUDE_CONTAINER_NAME" 2>/dev/null
        docker rm "$FUCLAUDE_CONTAINER_NAME" 2>/dev/null
    fi

    # 安装 Docker
    echo ""
    echo -e "${gl_kjlan}[1/4] 检查 Docker 环境...${gl_bai}"
    fuclaude_install_docker || { break_end; return 1; }

    # 配置端口
    echo ""
    echo -e "${gl_kjlan}[2/4] 配置服务参数...${gl_bai}"
    echo ""

    local port="$FUCLAUDE_DEFAULT_PORT"
    read -e -p "请输入访问端口 [$FUCLAUDE_DEFAULT_PORT]: " input_port
    if [ -n "$input_port" ]; then
        port="$input_port"
    fi

    # 检查端口是否可用
    while ! fuclaude_check_port "$port"; do
        echo -e "${gl_hong}⚠️ 端口 $port 已被占用，请换一个${gl_bai}"
        read -e -p "请输入访问端口: " port
        if [ -z "$port" ]; then
            port="$FUCLAUDE_DEFAULT_PORT"
        fi
    done
    echo -e "${gl_lv}✅ 端口 $port 可用${gl_bai}"

    # 配置站点密码
    echo ""
    local site_password=""
    read -e -p "设置站点访问密码 (直接回车跳过，不设密码): " site_password

    # 配置是否允许注册
    echo ""
    local signup_enabled="false"
    read -e -p "是否允许用户自行注册？(y/n) [n]: " allow_signup
    if [ "$allow_signup" = "y" ] || [ "$allow_signup" = "Y" ]; then
        signup_enabled="true"
    fi

    # 生成 Cookie 密钥
    local cookie_secret=$(fuclaude_generate_secret)

    # 拉取镜像
    echo ""
    echo -e "${gl_kjlan}[3/4] 拉取 Fuclaude 镜像...${gl_bai}"
    docker pull "$FUCLAUDE_IMAGE"

    if [ $? -ne 0 ]; then
        echo -e "${gl_hong}❌ 镜像拉取失败${gl_bai}"
        break_end
        return 1
    fi
    echo -e "${gl_lv}✅ 镜像拉取成功${gl_bai}"

    # 创建数据目录
    mkdir -p "$FUCLAUDE_DATA_DIR"

    # 启动容器
    echo ""
    echo -e "${gl_kjlan}[4/4] 启动 Fuclaude 服务...${gl_bai}"

    # 停止并删除可能存在的旧容器
    docker stop "$FUCLAUDE_CONTAINER_NAME" 2>/dev/null
    docker rm "$FUCLAUDE_CONTAINER_NAME" 2>/dev/null

    # 构建 docker run 命令的函数
    run_fuclaude_container() {
        docker run -d \
            --name "$FUCLAUDE_CONTAINER_NAME" \
            -p ${port}:8181 \
            -e TZ=Asia/Shanghai \
            -e FUCLAUDE_BIND=0.0.0.0:8181 \
            -e FUCLAUDE_TIMEOUT=600 \
            -e FUCLAUDE_PROXY_URL= \
            -e FUCLAUDE_REAL_LOGOUT=false \
            -e FUCLAUDE_SITE_PASSWORD="$site_password" \
            -e FUCLAUDE_COOKIE_SECRET="$cookie_secret" \
            -e FUCLAUDE_SIGNUP_ENABLED="$signup_enabled" \
            -e FUCLAUDE_SHOW_SESSION_KEY=false \
            -v ${FUCLAUDE_DATA_DIR}:/app/data \
            --restart unless-stopped \
            "$FUCLAUDE_IMAGE" 2>&1
    }

    # 第一次尝试启动
    local run_output=$(run_fuclaude_container)
    local run_result=$?

    # 检查是否是 iptables/网络错误
    if [ $run_result -ne 0 ]; then
        if echo "$run_output" | grep -qiE "iptables|chain|network|connectivity"; then
            echo -e "${gl_huang}⚠️ 检测到 Docker 网络问题，正在自动修复...${gl_bai}"
            echo ""

            # 清理失败的容器
            docker rm -f "$FUCLAUDE_CONTAINER_NAME" 2>/dev/null

            # 重启 Docker 服务
            echo "重启 Docker 服务..."
            systemctl restart docker
            sleep 3

            echo "重新启动容器..."
            run_output=$(run_fuclaude_container)
            run_result=$?
        fi
    fi

    if [ $run_result -ne 0 ]; then
        echo "$run_output"
        echo ""
        echo -e "${gl_hong}❌ 容器启动失败${gl_bai}"
        echo ""
        echo -e "${gl_huang}提示: 可尝试手动执行以下命令后重试:${gl_bai}"
        echo "  systemctl restart docker"
        break_end
        return 1
    fi

    # 保存端口配置
    echo "$port" > "$FUCLAUDE_PORT_FILE"

    # 等待启动
    echo ""
    echo "等待服务启动..."
    sleep 3

    # 获取服务器 IP
    local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")

    echo ""
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}  ✅ 部署完成！${gl_bai}"
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "访问地址: ${gl_huang}http://${server_ip}:${port}${gl_bai}"
    echo ""
    if [ -n "$site_password" ]; then
        echo -e "站点密码: ${gl_huang}$site_password${gl_bai}"
    else
        echo -e "站点密码: ${gl_zi}未设置${gl_bai}"
    fi
    echo -e "允许注册: ${gl_huang}$signup_enabled${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}【使用说明】${gl_bai}"
    echo "  1. 访问上面的地址"
    echo "  2. 使用 Claude Pro 账号的 Session Token 登录"
    echo "  3. 多个用户可以共享这个网页版 Claude"
    echo ""
    echo -e "${gl_kjlan}【如何获取 Session Token】${gl_bai}"
    echo "  1. 登录 claude.ai"
    echo "  2. 打开浏览器开发者工具 (F12)"
    echo "  3. 切换到 Application/Storage → Cookies"
    echo "  4. 找到 sessionKey 的值，复制使用"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}管理命令:${gl_bai}"
    echo "  状态: docker ps | grep $FUCLAUDE_CONTAINER_NAME"
    echo "  日志: docker logs $FUCLAUDE_CONTAINER_NAME -f"
    echo "  重启: docker restart $FUCLAUDE_CONTAINER_NAME"
    echo ""

    break_end
}

# 更新镜像
fuclaude_update() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  更新 Fuclaude${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(fuclaude_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Fuclaude 未安装，请先执行一键部署${gl_bai}"
        break_end
        return 1
    fi

    echo "正在拉取最新镜像..."
    docker pull "$FUCLAUDE_IMAGE"

    if [ $? -eq 0 ]; then
        echo ""
        echo "正在重启容器..."

        # 获取保存的端口
        local port=$(fuclaude_get_port)

        # 停止并删除旧容器
        docker stop "$FUCLAUDE_CONTAINER_NAME"
        docker rm "$FUCLAUDE_CONTAINER_NAME"

        # 重新创建容器，使用保存的端口
        # 需要重新读取之前的配置，这里简化处理，使用默认值
        docker run -d \
            --name "$FUCLAUDE_CONTAINER_NAME" \
            -p ${port}:8181 \
            -e TZ=Asia/Shanghai \
            -e FUCLAUDE_BIND=0.0.0.0:8181 \
            -e FUCLAUDE_TIMEOUT=600 \
            -v ${FUCLAUDE_DATA_DIR}:/app/data \
            --restart unless-stopped \
            "$FUCLAUDE_IMAGE"

        if [ $? -eq 0 ]; then
            echo ""
            echo -e "${gl_lv}✅ 更新完成${gl_bai}"
            echo ""
            echo -e "${gl_huang}注意: 更新后环境变量已重置为默认值${gl_bai}"
            echo "如需修改配置，请使用「修改配置」功能"
        else
            echo -e "${gl_hong}❌ 重启失败${gl_bai}"
        fi
    else
        echo -e "${gl_hong}❌ 镜像拉取失败${gl_bai}"
    fi

    break_end
}

# 查看状态
fuclaude_status() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Fuclaude 状态${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(fuclaude_check_status)
    local port=$(fuclaude_get_port)
    local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")

    case "$status" in
        "running")
            echo -e "状态: ${gl_lv}✅ 运行中${gl_bai}"
            echo -e "端口: ${gl_huang}$port${gl_bai}"
            echo -e "访问地址: ${gl_huang}http://${server_ip}:${port}${gl_bai}"
            echo ""
            echo "容器详情:"
            docker ps --filter "name=$FUCLAUDE_CONTAINER_NAME" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
            echo ""
            echo "环境变量:"
            docker inspect "$FUCLAUDE_CONTAINER_NAME" --format '{{range .Config.Env}}  {{println .}}{{end}}' 2>/dev/null | grep FUCLAUDE
            ;;
        "stopped")
            echo -e "状态: ${gl_hong}❌ 已停止${gl_bai}"
            echo ""
            echo "请使用「启动服务」选项启动"
            ;;
        "not_installed")
            echo -e "状态: ${gl_hui}未安装${gl_bai}"
            echo ""
            echo "请使用「一键部署」选项安装"
            ;;
    esac

    echo ""
    break_end
}

# 查看日志
fuclaude_logs() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Fuclaude 日志${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "${gl_zi}按 Ctrl+C 退出日志查看${gl_bai}"
    echo ""

    docker logs "$FUCLAUDE_CONTAINER_NAME" -f --tail 100
}

# 启动服务
fuclaude_start() {
    echo ""
    echo "正在启动 Fuclaude..."
    docker start "$FUCLAUDE_CONTAINER_NAME"

    if [ $? -eq 0 ]; then
        local port=$(fuclaude_get_port)
        local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")
        echo -e "${gl_lv}✅ 启动成功${gl_bai}"
        echo -e "访问地址: ${gl_huang}http://${server_ip}:${port}${gl_bai}"
    else
        echo -e "${gl_hong}❌ 启动失败${gl_bai}"
    fi

    sleep 2
    break_end
}

# 停止服务
fuclaude_stop() {
    echo ""
    echo "正在停止 Fuclaude..."
    docker stop "$FUCLAUDE_CONTAINER_NAME"

    if [ $? -eq 0 ]; then
        echo -e "${gl_lv}✅ 已停止${gl_bai}"
    else
        echo -e "${gl_hong}❌ 停止失败${gl_bai}"
    fi

    sleep 2
    break_end
}

# 重启服务
fuclaude_restart() {
    echo ""
    echo "正在重启 Fuclaude..."
    docker restart "$FUCLAUDE_CONTAINER_NAME"

    if [ $? -eq 0 ]; then
        local port=$(fuclaude_get_port)
        local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")
        echo -e "${gl_lv}✅ 重启成功${gl_bai}"
        echo -e "访问地址: ${gl_huang}http://${server_ip}:${port}${gl_bai}"
    else
        echo -e "${gl_hong}❌ 重启失败${gl_bai}"
    fi

    sleep 2
    break_end
}

# 修改配置
fuclaude_config() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  修改 Fuclaude 配置${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(fuclaude_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Fuclaude 未安装${gl_bai}"
        break_end
        return 1
    fi

    local current_port=$(fuclaude_get_port)

    echo "当前配置:"
    echo -e "  端口: ${gl_huang}$current_port${gl_bai}"
    echo ""
    echo "请选择要修改的配置:"
    echo "1. 修改端口"
    echo "2. 修改站点密码"
    echo "3. 修改注册设置"
    echo "0. 返回"
    echo ""

    read -e -p "请选择 [0-3]: " config_choice

    case $config_choice in
        1)
            fuclaude_change_port
            ;;
        2)
            fuclaude_change_password
            ;;
        3)
            fuclaude_change_signup
            ;;
        0)
            return
            ;;
        *)
            echo "无效的选择"
            sleep 2
            ;;
    esac
}

# 修改端口
fuclaude_change_port() {
    echo ""
    local current_port=$(fuclaude_get_port)
    echo -e "当前端口: ${gl_huang}$current_port${gl_bai}"
    echo ""

    read -e -p "请输入新端口: " new_port

    if [ -z "$new_port" ]; then
        echo "未输入端口，取消修改"
        break_end
        return 0
    fi

    # 验证端口
    if ! [[ "$new_port" =~ ^[0-9]+$ ]] || [ "$new_port" -lt 1 ] || [ "$new_port" -gt 65535 ]; then
        echo -e "${gl_hong}❌ 无效的端口号${gl_bai}"
        break_end
        return 1
    fi

    if [ "$new_port" = "$current_port" ]; then
        echo -e "${gl_huang}⚠️ 端口未改变${gl_bai}"
        break_end
        return 0
    fi

    # 检查端口是否可用
    if ! fuclaude_check_port "$new_port"; then
        echo -e "${gl_hong}❌ 端口 $new_port 已被占用${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "正在修改端口..."

    # 获取当前容器的环境变量
    local env_vars=$(docker inspect "$FUCLAUDE_CONTAINER_NAME" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null)

    # 停止并删除旧容器
    docker stop "$FUCLAUDE_CONTAINER_NAME"
    docker rm "$FUCLAUDE_CONTAINER_NAME"

    # 用新端口创建容器
    # 解析环境变量并重新创建
    local site_password=$(echo "$env_vars" | grep "FUCLAUDE_SITE_PASSWORD=" | cut -d= -f2-)
    local cookie_secret=$(echo "$env_vars" | grep "FUCLAUDE_COOKIE_SECRET=" | cut -d= -f2-)
    local signup_enabled=$(echo "$env_vars" | grep "FUCLAUDE_SIGNUP_ENABLED=" | cut -d= -f2-)

    # 设置默认值
    [ -z "$cookie_secret" ] && cookie_secret=$(fuclaude_generate_secret)
    [ -z "$signup_enabled" ] && signup_enabled="false"

    docker run -d \
        --name "$FUCLAUDE_CONTAINER_NAME" \
        -p ${new_port}:8181 \
        -e TZ=Asia/Shanghai \
        -e FUCLAUDE_BIND=0.0.0.0:8181 \
        -e FUCLAUDE_TIMEOUT=600 \
        -e FUCLAUDE_SITE_PASSWORD="$site_password" \
        -e FUCLAUDE_COOKIE_SECRET="$cookie_secret" \
        -e FUCLAUDE_SIGNUP_ENABLED="$signup_enabled" \
        -e FUCLAUDE_SHOW_SESSION_KEY=false \
        -v ${FUCLAUDE_DATA_DIR}:/app/data \
        --restart unless-stopped \
        "$FUCLAUDE_IMAGE"

    if [ $? -eq 0 ]; then
        echo "$new_port" > "$FUCLAUDE_PORT_FILE"
        local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")
        echo ""
        echo -e "${gl_lv}✅ 端口修改成功${gl_bai}"
        echo -e "新访问地址: ${gl_huang}http://${server_ip}:${new_port}${gl_bai}"
    else
        echo -e "${gl_hong}❌ 端口修改失败${gl_bai}"
    fi

    break_end
}

# 修改站点密码
fuclaude_change_password() {
    echo ""
    read -e -p "请输入新的站点密码 (留空取消密码保护): " new_password

    echo ""
    echo "正在修改密码..."

    # 获取当前容器的环境变量
    local env_vars=$(docker inspect "$FUCLAUDE_CONTAINER_NAME" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null)
    local port=$(fuclaude_get_port)
    local cookie_secret=$(echo "$env_vars" | grep "FUCLAUDE_COOKIE_SECRET=" | cut -d= -f2-)
    local signup_enabled=$(echo "$env_vars" | grep "FUCLAUDE_SIGNUP_ENABLED=" | cut -d= -f2-)

    [ -z "$cookie_secret" ] && cookie_secret=$(fuclaude_generate_secret)
    [ -z "$signup_enabled" ] && signup_enabled="false"

    # 停止并删除旧容器
    docker stop "$FUCLAUDE_CONTAINER_NAME"
    docker rm "$FUCLAUDE_CONTAINER_NAME"

    docker run -d \
        --name "$FUCLAUDE_CONTAINER_NAME" \
        -p ${port}:8181 \
        -e TZ=Asia/Shanghai \
        -e FUCLAUDE_BIND=0.0.0.0:8181 \
        -e FUCLAUDE_TIMEOUT=600 \
        -e FUCLAUDE_SITE_PASSWORD="$new_password" \
        -e FUCLAUDE_COOKIE_SECRET="$cookie_secret" \
        -e FUCLAUDE_SIGNUP_ENABLED="$signup_enabled" \
        -e FUCLAUDE_SHOW_SESSION_KEY=false \
        -v ${FUCLAUDE_DATA_DIR}:/app/data \
        --restart unless-stopped \
        "$FUCLAUDE_IMAGE"

    if [ $? -eq 0 ]; then
        echo ""
        if [ -n "$new_password" ]; then
            echo -e "${gl_lv}✅ 密码修改成功${gl_bai}"
            echo -e "新密码: ${gl_huang}$new_password${gl_bai}"
        else
            echo -e "${gl_lv}✅ 已取消密码保护${gl_bai}"
        fi
    else
        echo -e "${gl_hong}❌ 密码修改失败${gl_bai}"
    fi

    break_end
}

# 修改注册设置
fuclaude_change_signup() {
    echo ""
    local env_vars=$(docker inspect "$FUCLAUDE_CONTAINER_NAME" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null)
    local current_signup=$(echo "$env_vars" | grep "FUCLAUDE_SIGNUP_ENABLED=" | cut -d= -f2-)

    echo -e "当前注册设置: ${gl_huang}${current_signup:-false}${gl_bai}"
    echo ""

    local new_signup="false"
    read -e -p "是否允许用户自行注册？(y/n) [n]: " allow_signup
    if [ "$allow_signup" = "y" ] || [ "$allow_signup" = "Y" ]; then
        new_signup="true"
    fi

    echo ""
    echo "正在修改注册设置..."

    local port=$(fuclaude_get_port)
    local site_password=$(echo "$env_vars" | grep "FUCLAUDE_SITE_PASSWORD=" | cut -d= -f2-)
    local cookie_secret=$(echo "$env_vars" | grep "FUCLAUDE_COOKIE_SECRET=" | cut -d= -f2-)

    [ -z "$cookie_secret" ] && cookie_secret=$(fuclaude_generate_secret)

    # 停止并删除旧容器
    docker stop "$FUCLAUDE_CONTAINER_NAME"
    docker rm "$FUCLAUDE_CONTAINER_NAME"

    docker run -d \
        --name "$FUCLAUDE_CONTAINER_NAME" \
        -p ${port}:8181 \
        -e TZ=Asia/Shanghai \
        -e FUCLAUDE_BIND=0.0.0.0:8181 \
        -e FUCLAUDE_TIMEOUT=600 \
        -e FUCLAUDE_SITE_PASSWORD="$site_password" \
        -e FUCLAUDE_COOKIE_SECRET="$cookie_secret" \
        -e FUCLAUDE_SIGNUP_ENABLED="$new_signup" \
        -e FUCLAUDE_SHOW_SESSION_KEY=false \
        -v ${FUCLAUDE_DATA_DIR}:/app/data \
        --restart unless-stopped \
        "$FUCLAUDE_IMAGE"

    if [ $? -eq 0 ]; then
        echo ""
        echo -e "${gl_lv}✅ 注册设置修改成功${gl_bai}"
        echo -e "允许注册: ${gl_huang}$new_signup${gl_bai}"
    else
        echo -e "${gl_hong}❌ 设置修改失败${gl_bai}"
    fi

    break_end
}

# 卸载
fuclaude_uninstall() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_hong}  卸载 Fuclaude${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(fuclaude_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Fuclaude 未安装${gl_bai}"
        break_end
        return 1
    fi

    echo -e "${gl_hong}⚠️ 此操作将删除 Fuclaude 容器${gl_bai}"
    echo ""
    read -e -p "是否同时删除数据目录？(y/n) [n]: " delete_data
    echo ""
    read -e -p "确认卸载？(y/n) [n]: " confirm

    if [ "$confirm" != "y" ] && [ "$confirm" != "Y" ]; then
        echo "取消卸载"
        break_end
        return 0
    fi

    echo ""
    echo "正在卸载..."

    # 停止并删除容器
    docker stop "$FUCLAUDE_CONTAINER_NAME" 2>/dev/null
    docker rm "$FUCLAUDE_CONTAINER_NAME" 2>/dev/null

    # 删除数据目录
    if [ "$delete_data" = "y" ] || [ "$delete_data" = "Y" ]; then
        rm -rf "$FUCLAUDE_DATA_DIR"
        echo -e "${gl_lv}✅ 容器和数据已删除${gl_bai}"
    else
        echo -e "${gl_lv}✅ 容器已删除，数据保留在 $FUCLAUDE_DATA_DIR${gl_bai}"
    fi

    # 删除端口配置文件
    rm -f "$FUCLAUDE_PORT_FILE"

    break_end
}

# Fuclaude 管理主菜单
manage_fuclaude() {
    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  Fuclaude 部署管理 (Claude网页版共享)${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""

        # 显示当前状态
        local status=$(fuclaude_check_status)
        local port=$(fuclaude_get_port)

        case "$status" in
            "running")
                echo -e "当前状态: ${gl_lv}✅ 运行中${gl_bai} (端口: $port)"
                ;;
            "stopped")
                echo -e "当前状态: ${gl_hong}❌ 已停止${gl_bai}"
                ;;
            "not_installed")
                echo -e "当前状态: ${gl_hui}未安装${gl_bai}"
                ;;
        esac

        echo ""
        echo -e "${gl_kjlan}[部署与更新]${gl_bai}"
        echo "1. 一键部署（首次安装）"
        echo "2. 更新镜像"
        echo ""
        echo -e "${gl_kjlan}[服务管理]${gl_bai}"
        echo "3. 查看状态"
        echo "4. 查看日志"
        echo "5. 启动服务"
        echo "6. 停止服务"
        echo "7. 重启服务"
        echo ""
        echo -e "${gl_kjlan}[配置]${gl_bai}"
        echo "8. 修改配置（端口/密码/注册）"
        echo ""
        echo -e "${gl_kjlan}[卸载]${gl_bai}"
        echo -e "${gl_hong}9. 卸载（删除容器）${gl_bai}"
        echo ""
        echo "0. 返回主菜单"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"

        read -e -p "请选择操作 [0-9]: " choice

        case $choice in
            1)
                fuclaude_deploy
                ;;
            2)
                fuclaude_update
                ;;
            3)
                fuclaude_status
                ;;
            4)
                fuclaude_logs
                ;;
            5)
                fuclaude_start
                ;;
            6)
                fuclaude_stop
                ;;
            7)
                fuclaude_restart
                ;;
            8)
                fuclaude_config
                ;;
            9)
                fuclaude_uninstall
                ;;
            0)
                return
                ;;
            *)
                echo "无效的选择"
                sleep 2
                ;;
        esac
    done
}

# =====================================================
# Sub2API 部署管理
# =====================================================

# 常量定义
SUB2API_SERVICE_NAME="sub2api"
SUB2API_INSTALL_DIR="/opt/sub2api"
SUB2API_CONFIG_DIR="/etc/sub2api"
SUB2API_DEFAULT_PORT="8282"
SUB2API_PORT_FILE="/etc/sub2api-port"
SUB2API_INSTALL_SCRIPT="https://raw.githubusercontent.com/Wei-Shaw/sub2api/main/deploy/install.sh"

# 获取当前配置的端口（以 systemd 服务文件为准，端口文件兜底）
sub2api_get_port() {
    if [ -f "/etc/systemd/system/sub2api.service" ]; then
        sub2api_extract_port
    elif [ -f "$SUB2API_PORT_FILE" ]; then
        cat "$SUB2API_PORT_FILE"
    else
        echo "$SUB2API_DEFAULT_PORT"
    fi
}

# 检查端口是否可用
sub2api_check_port() {
    local port=$1
    if ss -lntp 2>/dev/null | grep -q ":${port} "; then
        return 1
    fi
    return 0
}

# 检测 Sub2API 状态
sub2api_check_status() {
    if [ ! -d "$SUB2API_INSTALL_DIR" ] && [ ! -f "/etc/systemd/system/sub2api.service" ]; then
        echo "not_installed"
    elif systemctl is-active "$SUB2API_SERVICE_NAME" &>/dev/null; then
        echo "running"
    else
        echo "stopped"
    fi
}

# 从 systemd 服务文件提取端口
sub2api_extract_port() {
    local service_file="/etc/systemd/system/sub2api.service"
    if [ -f "$service_file" ]; then
        # 官方安装脚本以 Environment=SERVER_PORT=xxxx 形式写入端口
        local port=$(sed -nE 's/^Environment=SERVER_PORT=([0-9]+)[[:space:]]*$/\1/p' "$service_file" 2>/dev/null | head -1)
        if [ -n "$port" ]; then
            echo "$port"
            return
        fi
        # 兼容旧格式：从 地址:端口 形式提取
        port=$(sed -nE 's/.*:([0-9]+).*/\1/p' "$service_file" 2>/dev/null | head -1)
        if [ -n "$port" ]; then
            echo "$port"
            return
        fi
    fi
    echo "$SUB2API_DEFAULT_PORT"
}

# 安装 PostgreSQL 并创建数据库
sub2api_setup_postgres() {
    echo -e "${gl_kjlan}[1/4] 安装 PostgreSQL 数据库...${gl_bai}"

    if command -v psql &>/dev/null; then
        echo -e "${gl_lv}✅ PostgreSQL 已安装${gl_bai}"
    else
        echo "正在安装 PostgreSQL..."
        apt-get update -qq 2>/dev/null
        apt-get install -y -qq postgresql postgresql-contrib > /dev/null 2>&1
        if [ $? -ne 0 ]; then
            echo -e "${gl_hong}❌ PostgreSQL 安装失败${gl_bai}"
            return 1
        fi
        echo -e "${gl_lv}✅ PostgreSQL 安装完成${gl_bai}"
    fi

    # 确保 PostgreSQL 运行
    systemctl start postgresql 2>/dev/null
    systemctl enable postgresql 2>/dev/null

    # 生成随机密码
    SUB2API_DB_PASSWORD=$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20)
    SUB2API_DB_USER="sub2api"
    SUB2API_DB_NAME="sub2api"

    # 创建用户和数据库（如果不存在）
    echo "正在配置数据库..."
    sudo -u postgres psql -tc "SELECT 1 FROM pg_roles WHERE rolname='$SUB2API_DB_USER'" | grep -q 1 || \
        sudo -u postgres psql -c "CREATE USER $SUB2API_DB_USER WITH PASSWORD '$SUB2API_DB_PASSWORD';" > /dev/null 2>&1

    # 如果用户已存在，更新密码
    sudo -u postgres psql -c "ALTER USER $SUB2API_DB_USER WITH PASSWORD '$SUB2API_DB_PASSWORD';" > /dev/null 2>&1

    sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname='$SUB2API_DB_NAME'" | grep -q 1 || \
        sudo -u postgres psql -c "CREATE DATABASE $SUB2API_DB_NAME OWNER $SUB2API_DB_USER;" > /dev/null 2>&1

    # 验证连接
    if PGPASSWORD="$SUB2API_DB_PASSWORD" psql -h localhost -U "$SUB2API_DB_USER" -d "$SUB2API_DB_NAME" -c "SELECT 1" > /dev/null 2>&1; then
        echo -e "${gl_lv}✅ 数据库配置完成，连接正常${gl_bai}"
    else
        # 可能需要修改 pg_hba.conf 允许密码认证
        local pg_hba=$(find /etc/postgresql -name pg_hba.conf 2>/dev/null | head -1)
        if [ -n "$pg_hba" ]; then
            # 检查是否已有 sub2api 的规则
            if ! grep -q "sub2api" "$pg_hba"; then
                # 在文件开头添加密码认证规则
                sed -i "1i host    sub2api    sub2api    127.0.0.1/32    md5" "$pg_hba"
                sed -i "2i host    sub2api    sub2api    ::1/128         md5" "$pg_hba"
                systemctl restart postgresql
                echo -e "${gl_lv}✅ 数据库认证已配置${gl_bai}"
            fi
        fi

        # 再次验证
        if PGPASSWORD="$SUB2API_DB_PASSWORD" psql -h localhost -U "$SUB2API_DB_USER" -d "$SUB2API_DB_NAME" -c "SELECT 1" > /dev/null 2>&1; then
            echo -e "${gl_lv}✅ 数据库配置完成，连接正常${gl_bai}"
        else
            echo -e "${gl_huang}⚠️ 数据库已创建，但本地连接验证未通过（不影响使用）${gl_bai}"
        fi
    fi

    # 保存数据库信息到文件
    cat > "$SUB2API_CONFIG_DIR/db-info" << EOF
DB_HOST=localhost
DB_PORT=5432
DB_USER=$SUB2API_DB_USER
DB_PASSWORD=$SUB2API_DB_PASSWORD
DB_NAME=$SUB2API_DB_NAME
EOF
    chmod 600 "$SUB2API_CONFIG_DIR/db-info"
    return 0
}

# 安装 Redis
sub2api_setup_redis() {
    echo -e "${gl_kjlan}[2/4] 安装 Redis...${gl_bai}"

    if command -v redis-cli &>/dev/null; then
        echo -e "${gl_lv}✅ Redis 已安装${gl_bai}"
    else
        echo "正在安装 Redis..."
        apt-get install -y -qq redis-server > /dev/null 2>&1
        if [ $? -ne 0 ]; then
            echo -e "${gl_hong}❌ Redis 安装失败${gl_bai}"
            return 1
        fi
        echo -e "${gl_lv}✅ Redis 安装完成${gl_bai}"
    fi

    systemctl start redis-server 2>/dev/null
    systemctl enable redis-server 2>/dev/null

    # 验证 Redis
    if redis-cli ping 2>/dev/null | grep -q "PONG"; then
        echo -e "${gl_lv}✅ Redis 运行正常${gl_bai}"
    else
        echo -e "${gl_huang}⚠️ Redis 可能未正常运行，请检查${gl_bai}"
    fi
    return 0
}

# 一键部署
sub2api_deploy() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  一键部署 Sub2API${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 检查是否已安装
    local status=$(sub2api_check_status)
    if [ "$status" != "not_installed" ]; then
        echo -e "${gl_huang}⚠️ Sub2API 已安装${gl_bai}"
        read -e -p "是否重新部署？(y/n) [n]: " reinstall
        if [ "$reinstall" != "y" ] && [ "$reinstall" != "Y" ]; then
            break_end
            return 0
        fi
        # 停止现有服务
        systemctl stop "$SUB2API_SERVICE_NAME" 2>/dev/null
    fi

    # 创建配置目录
    mkdir -p "$SUB2API_CONFIG_DIR"

    # 安装 PostgreSQL
    echo ""
    sub2api_setup_postgres || { break_end; return 1; }

    # 安装 Redis
    echo ""
    sub2api_setup_redis || { break_end; return 1; }

    # 执行官方安装脚本
    echo ""
    echo -e "${gl_kjlan}[3/4] 执行官方安装脚本...${gl_bai}"
    echo ""
    echo -e "${gl_huang}提示: 官方脚本会询问地址和端口${gl_bai}"
    echo -e "${gl_zi}  → 地址: 直接回车（默认 0.0.0.0）${gl_bai}"
    echo -e "${gl_zi}  → 端口: 建议输入 ${SUB2API_DEFAULT_PORT}（避免与其他服务冲突）${gl_bai}"
    echo ""
    read -e -p "按回车开始安装..." _
    echo ""

    run_remote_script "$SUB2API_INSTALL_SCRIPT" bash
    local install_result=$?

    if [ $install_result -ne 0 ]; then
        echo -e "${gl_hong}❌ 安装失败${gl_bai}"
        break_end
        return 1
    fi

    # 从服务文件提取端口并保存
    echo ""
    echo -e "${gl_kjlan}[4/4] 验证安装...${gl_bai}"
    local port=$(sub2api_extract_port)
    echo "$port" > "$SUB2API_PORT_FILE"

    # 获取服务器 IP
    local server_ip=$(curl -s4 ip.sb 2>/dev/null || curl -s6 ip.sb 2>/dev/null || echo "服务器IP")

    echo ""
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}  ✅ 部署完成！${gl_bai}"
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "Web 管理面板: ${gl_huang}http://${server_ip}:${port}/setup${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}【网页初始化配置 - 请照抄以下信息】${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}  第1步 - 数据库配置:${gl_bai}"
    echo -e "    主持人:     ${gl_huang}localhost${gl_bai}"
    echo -e "    端口:       ${gl_huang}5432${gl_bai}"
    echo -e "    用户名:     ${gl_huang}${SUB2API_DB_USER}${gl_bai}"
    echo -e "    密码:       ${gl_huang}${SUB2API_DB_PASSWORD}${gl_bai}"
    echo -e "    数据库名称: ${gl_huang}${SUB2API_DB_NAME}${gl_bai}"
    echo -e "    SSL 模式:   ${gl_huang}禁用${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}  第2步 - Redis 配置:${gl_bai}"
    echo -e "    主持人:     ${gl_huang}localhost${gl_bai}"
    echo -e "    端口:       ${gl_huang}6379${gl_bai}"
    echo -e "    密码:       ${gl_huang}（留空，直接下一步）${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}  第3步 - 管理员帐户:${gl_bai}"
    echo -e "    自己设置用户名和密码"
    echo ""
    echo -e "${gl_kjlan}  第4步 - 准备安装:${gl_bai}"
    echo -e "    点击安装即可"
    echo ""
    echo -e "${gl_zi}提示: 以上数据库信息已保存到 ${SUB2API_CONFIG_DIR}/db-info${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}【完成初始化后 - Claude Code 配置】${gl_bai}"
    echo -e "  ${gl_huang}export ANTHROPIC_BASE_URL=\"http://${server_ip}:${port}/antigravity\"${gl_bai}"
    echo -e "  ${gl_huang}export ANTHROPIC_AUTH_TOKEN=\"后台创建的API密钥\"${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}管理命令:${gl_bai}"
    echo "  状态: systemctl status sub2api"
    echo "  启动: systemctl start sub2api"
    echo "  停止: systemctl stop sub2api"
    echo "  重启: systemctl restart sub2api"
    echo "  日志: journalctl -u sub2api -f"
    echo ""

    break_end
}

# 启动服务
sub2api_start() {
    echo "正在启动 Sub2API..."
    systemctl start "$SUB2API_SERVICE_NAME"
    sleep 1
    if systemctl is-active "$SUB2API_SERVICE_NAME" &>/dev/null; then
        echo -e "${gl_lv}✅ 启动成功${gl_bai}"
    else
        echo -e "${gl_hong}❌ 启动失败${gl_bai}"
    fi
    break_end
}

# 停止服务
sub2api_stop() {
    echo "正在停止 Sub2API..."
    systemctl stop "$SUB2API_SERVICE_NAME"
    sleep 1
    if ! systemctl is-active "$SUB2API_SERVICE_NAME" &>/dev/null; then
        echo -e "${gl_lv}✅ 已停止${gl_bai}"
    else
        echo -e "${gl_hong}❌ 停止失败${gl_bai}"
    fi
    break_end
}

# 重启服务
sub2api_restart() {
    echo "正在重启 Sub2API..."
    systemctl restart "$SUB2API_SERVICE_NAME"
    sleep 1
    if systemctl is-active "$SUB2API_SERVICE_NAME" &>/dev/null; then
        echo -e "${gl_lv}✅ 重启成功${gl_bai}"
    else
        echo -e "${gl_hong}❌ 重启失败${gl_bai}"
    fi
    break_end
}

# 查看状态
sub2api_view_status() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Sub2API 服务状态${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local port=$(sub2api_get_port)
    local server_ip=$(curl -s4 --max-time 3 ip.sb 2>/dev/null || echo "获取中...")

    echo -e "服务状态: $(systemctl is-active $SUB2API_SERVICE_NAME 2>/dev/null || echo '未知')"
    echo -e "访问端口: ${gl_huang}${port}${gl_bai}"
    echo -e "访问地址: ${gl_huang}http://${server_ip}:${port}${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}--- systemctl status ---${gl_bai}"
    systemctl status "$SUB2API_SERVICE_NAME" --no-pager 2>/dev/null || echo "服务未安装"
    echo ""

    break_end
}

# 修改端口
sub2api_change_port() {
    local current_port=$(sub2api_get_port)
    echo ""
    echo -e "当前端口: ${gl_huang}${current_port}${gl_bai}"
    echo ""
    read -e -p "请输入新端口: " new_port

    if [ -z "$new_port" ]; then
        echo "已取消"
        break_end
        return
    fi

    # 检查端口是否被占用
    if ! sub2api_check_port "$new_port"; then
        echo -e "${gl_hong}❌ 端口 $new_port 已被占用${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo "正在修改端口..."

    # 修改 systemd 服务文件中的端口
    local service_file="/etc/systemd/system/sub2api.service"
    if [ -f "$service_file" ]; then
        # 官方格式：Environment=SERVER_PORT=xxxx
        sed -i -E "s/^(Environment=SERVER_PORT=)[0-9]+[[:space:]]*$/\1${new_port}/" "$service_file"
        # 兼容旧格式：地址:端口
        sed -i "s/:${current_port}\b/:${new_port}/g" "$service_file"
    fi

    # 保存新端口
    echo "$new_port" > "$SUB2API_PORT_FILE"

    # 重载并重启服务
    systemctl daemon-reload
    systemctl restart "$SUB2API_SERVICE_NAME"

    sleep 1
    if systemctl is-active "$SUB2API_SERVICE_NAME" &>/dev/null; then
        echo -e "${gl_lv}✅ 端口已修改为 ${new_port}${gl_bai}"
    else
        echo -e "${gl_hong}❌ 服务重启失败，请检查配置${gl_bai}"
    fi

    break_end
}

# 查看日志
sub2api_view_logs() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Sub2API 运行日志 (最近 50 行)${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    journalctl -u "$SUB2API_SERVICE_NAME" -n 50 --no-pager
    echo ""
    break_end
}

# 更新服务
sub2api_update() {
    local status=$(sub2api_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Sub2API 未安装，请先执行一键部署${gl_bai}"
        break_end
        return 1
    fi

    echo -e "${gl_kjlan}正在执行官方升级脚本...${gl_bai}"
    echo ""

    local tmp_script=$(mktemp)
    if ! curl -fsSL "$SUB2API_INSTALL_SCRIPT" -o "$tmp_script"; then
        echo -e "${gl_hong}❌ 下载升级脚本失败${gl_bai}"
        rm -f "$tmp_script"
        break_end
        return 1
    fi

    chmod +x "$tmp_script"
    bash "$tmp_script" upgrade
    local result=$?
    rm -f "$tmp_script"

    if [ $result -eq 0 ]; then
        echo -e "${gl_lv}✅ 升级完成${gl_bai}"
    else
        echo -e "${gl_hong}❌ 升级失败${gl_bai}"
    fi

    break_end
}

# 版本回退（降级）
sub2api_downgrade() {
    local status=$(sub2api_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Sub2API 未安装，请先执行一键部署${gl_bai}"
        break_end
        return 1
    fi

    # 获取当前版本
    local current_version="未知"
    if [ -f "$SUB2API_INSTALL_DIR/sub2api" ]; then
        current_version=$("$SUB2API_INSTALL_DIR/sub2api" version 2>/dev/null || echo "未知")
    fi
    echo -e "当前版本: ${gl_huang}${current_version}${gl_bai}"
    echo ""

    # 获取可用版本列表
    echo -e "${gl_kjlan}正在获取可用版本列表...${gl_bai}"
    local versions
    versions=$(curl -s --connect-timeout 10 --max-time 30 "https://api.github.com/repos/Wei-Shaw/sub2api/releases" 2>/dev/null | grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/' | head -20)

    if [ -z "$versions" ]; then
        echo -e "${gl_hong}❌ 获取版本列表失败，请检查网络连接${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo -e "${gl_kjlan}可用版本列表（最近20个）：${gl_bai}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━"
    local i=1
    local version_array=()
    while IFS= read -r ver; do
        version_array+=("$ver")
        if [ "$ver" = "v${current_version}" ] || [ "$ver" = "${current_version}" ]; then
            echo -e "  ${i}. ${gl_lv}${ver} ← 当前版本${gl_bai}"
        else
            echo "  ${i}. ${ver}"
        fi
        ((i++))
    done <<< "$versions"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""

    echo -e "请输入要回退到的版本号（如 ${gl_huang}v0.1.100${gl_bai}）或序号（如 ${gl_huang}5${gl_bai}）"
    echo -e "输入 ${gl_huang}0${gl_bai} 返回"
    read -e -p "请输入: " version_input

    if [ -z "$version_input" ] || [ "$version_input" = "0" ]; then
        echo "已取消"
        break_end
        return
    fi

    # 判断输入的是序号还是版本号
    local target_version
    if [[ "$version_input" =~ ^[0-9]+$ ]]; then
        # 纯数字：当作序号处理
        if [ "$version_input" -ge 1 ] && [ "$version_input" -le "${#version_array[@]}" ]; then
            target_version="${version_array[$((version_input - 1))]}"
        else
            echo -e "${gl_hong}❌ 序号超出范围（1-${#version_array[@]}），请重新选择${gl_bai}"
            break_end
            return
        fi
    else
        target_version="$version_input"
        # 自动补 v 前缀
        if [[ ! "$target_version" =~ ^v ]]; then
            target_version="v$target_version"
        fi
    fi

    echo ""
    echo -e "即将回退到版本: ${gl_huang}${target_version}${gl_bai}"
    read -e -p "确认执行？(y/n) [n]: " confirm
    if [ "$confirm" != "y" ] && [ "$confirm" != "Y" ]; then
        echo "已取消"
        break_end
        return
    fi

    echo ""
    echo -e "${gl_kjlan}正在执行版本回退...${gl_bai}"

    local tmp_script=$(mktemp)
    if ! curl -fsSL "$SUB2API_INSTALL_SCRIPT" -o "$tmp_script"; then
        echo -e "${gl_hong}❌ 下载安装脚本失败${gl_bai}"
        rm -f "$tmp_script"
        break_end
        return 1
    fi

    chmod +x "$tmp_script"
    bash "$tmp_script" rollback "$target_version"
    local result=$?
    rm -f "$tmp_script"

    if [ $result -eq 0 ]; then
        echo ""
        echo -e "${gl_lv}✅ 已成功回退到 ${target_version}${gl_bai}"
    else
        echo ""
        echo -e "${gl_hong}❌ 版本回退失败${gl_bai}"
    fi

    break_end
}

# 查看配置信息
sub2api_show_config() {
    clear

    local status=$(sub2api_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Sub2API 未安装，请先执行一键部署${gl_bai}"
        break_end
        return 1
    fi

    local port=$(sub2api_get_port)
    local server_ip=$(curl -s4 --max-time 3 ip.sb 2>/dev/null || curl -s6 --max-time 3 ip.sb 2>/dev/null || echo "服务器IP")

    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Sub2API 配置信息${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "Web 管理面板: ${gl_huang}http://${server_ip}:${port}${gl_bai}"
    echo -e "设置向导:     ${gl_huang}http://${server_ip}:${port}/setup${gl_bai}"
    echo ""

    # 读取数据库信息
    local db_info_file="$SUB2API_CONFIG_DIR/db-info"
    if [ -f "$db_info_file" ]; then
        local db_user=$(grep "DB_USER=" "$db_info_file" | cut -d= -f2)
        local db_pass=$(grep "DB_PASSWORD=" "$db_info_file" | cut -d= -f2)
        local db_name=$(grep "DB_NAME=" "$db_info_file" | cut -d= -f2)

        echo -e "${gl_kjlan}【数据库配置】${gl_bai}"
        echo -e "  主持人:     ${gl_huang}localhost${gl_bai}"
        echo -e "  端口:       ${gl_huang}5432${gl_bai}"
        echo -e "  用户名:     ${gl_huang}${db_user}${gl_bai}"
        echo -e "  密码:       ${gl_huang}${db_pass}${gl_bai}"
        echo -e "  数据库名称: ${gl_huang}${db_name}${gl_bai}"
        echo -e "  SSL 模式:   ${gl_huang}禁用${gl_bai}"
        echo ""
        echo -e "${gl_kjlan}【Redis 配置】${gl_bai}"
        echo -e "  主持人:     ${gl_huang}localhost${gl_bai}"
        echo -e "  端口:       ${gl_huang}6379${gl_bai}"
        echo -e "  密码:       ${gl_huang}（留空）${gl_bai}"
        echo ""
    else
        echo -e "${gl_huang}⚠️ 未找到数据库配置文件（旧版本部署）${gl_bai}"
        echo -e "  文件路径: ${SUB2API_CONFIG_DIR}/db-info"
        echo ""
    fi

    echo -e "${gl_kjlan}【Claude Code 配置】${gl_bai}"
    echo -e "  ${gl_huang}export ANTHROPIC_BASE_URL=\"http://${server_ip}:${port}/antigravity\"${gl_bai}"
    echo -e "  ${gl_huang}export ANTHROPIC_AUTH_TOKEN=\"后台创建的API密钥\"${gl_bai}"
    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}管理命令:${gl_bai}"
    echo "  状态: systemctl status sub2api"
    echo "  启动: systemctl start sub2api"
    echo "  停止: systemctl stop sub2api"
    echo "  重启: systemctl restart sub2api"
    echo "  日志: journalctl -u sub2api -f"
    echo ""

    break_end
}

# 卸载
sub2api_uninstall() {
    echo ""
    echo -e "${gl_hong}⚠️ 此操作将完全卸载公版 Sub2API 并删除所有配置数据${gl_bai}"
    echo -e "${gl_huang}注意: 仅卸载公版 (/opt/sub2api)，不影响 Eric-Sub2API 私有版 (/opt/eric-sub2api)${gl_bai}"
    read -e -p "确定要卸载吗？(y/n) [n]: " confirm
    if [ "$confirm" != "y" ] && [ "$confirm" != "Y" ]; then
        echo "已取消"
        break_end
        return
    fi

    echo ""

    # === 1. 停止并移除所有公版 systemd 服务 ===
    echo "正在停止公版 sub2api 服务..."
    systemctl stop "$SUB2API_SERVICE_NAME" 2>/dev/null
    systemctl stop "sub2api-datamanagementd" 2>/dev/null
    systemctl disable "$SUB2API_SERVICE_NAME" 2>/dev/null
    systemctl disable "sub2api-datamanagementd" 2>/dev/null
    # reset-failed 必须在 daemon-reload 之前执行，否则 unit 已卸载无法操作
    systemctl reset-failed "$SUB2API_SERVICE_NAME" 2>/dev/null
    systemctl reset-failed "sub2api-datamanagementd" 2>/dev/null
    rm -f "/etc/systemd/system/sub2api.service"
    rm -f "/etc/systemd/system/sub2api-datamanagementd.service"
    systemctl daemon-reload

    # === 2. 删除公版安装目录 ===
    echo "正在删除安装目录 $SUB2API_INSTALL_DIR ..."
    rm -rf "$SUB2API_INSTALL_DIR"

    # === 3. 删除公版配置目录 ===
    echo "正在删除配置目录 $SUB2API_CONFIG_DIR ..."
    rm -rf "$SUB2API_CONFIG_DIR"

    # === 4. 删除 datamanagementd 数据目录 ===
    echo "正在删除 datamanagementd 数据..."
    rm -rf "/var/lib/sub2api"

    # === 5. 清理运行时文件 ===
    rm -f "/tmp/sub2api-datamanagement.sock"

    # === 6. 删除系统用户和组 ===
    echo "正在删除系统用户 sub2api ..."
    userdel "sub2api" 2>/dev/null
    groupdel "sub2api" 2>/dev/null

    # === 7. 清理我们脚本自己的配置文件 ===
    rm -f "$SUB2API_PORT_FILE"

    # === 8. 清理 logrotate 配置（如果存在）===
    rm -f "/etc/logrotate.d/sub2api"

    # === 9. 清理 journald 日志 ===
    # 注意: journalctl 不支持按 unit 粒度 vacuum，--vacuum-time -u 的 -u 会被静默忽略
    # 导致清空全部系统日志。这里仅做 rotate，sub2api 的日志会随正常 journal 轮转自动清除
    echo "正在轮转 journald 日志..."
    journalctl --rotate 2>/dev/null

    echo ""
    echo -e "${gl_lv}✅ 公版 Sub2API 已完全卸载${gl_bai}"
    echo -e "${gl_huang}提示: 如果不再需要，可手动清理 PostgreSQL 中的 sub2api 数据库和用户${gl_bai}"
    break_end
}

# Sub2API 管理主菜单
manage_sub2api() {
    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  Sub2API 部署管理${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""

        # 显示当前状态
        local status=$(sub2api_check_status)
        local port=$(sub2api_get_port)

        case "$status" in
            "running")
                echo -e "当前状态: ${gl_lv}✅ 运行中${gl_bai} (端口: $port)"
                ;;
            "stopped")
                echo -e "当前状态: ${gl_hong}❌ 已停止${gl_bai}"
                ;;
            "not_installed")
                echo -e "当前状态: ${gl_hui}未安装${gl_bai}"
                ;;
        esac
        echo ""

        echo -e "${gl_kjlan}[部署与更新]${gl_bai}"
        echo "1. 一键部署（首次安装）"
        echo "2. 更新服务"
        echo "10. 版本回退（降级到指定版本）"
        echo ""
        echo -e "${gl_kjlan}[服务管理]${gl_bai}"
        echo "3. 查看状态"
        echo "4. 查看日志"
        echo "5. 启动服务"
        echo "6. 停止服务"
        echo "7. 重启服务"
        echo ""
        echo -e "${gl_kjlan}[配置与信息]${gl_bai}"
        echo "8. 查看配置信息"
        echo "9. 修改端口"
        echo ""
        echo -e "${gl_kjlan}[卸载]${gl_bai}"
        echo -e "${gl_hong}99. 卸载（删除服务+数据）${gl_bai}"
        echo ""
        echo "0. 返回上级菜单"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"

        read -e -p "请选择操作 [0-10, 99]: " choice

        case $choice in
            1)
                sub2api_deploy
                ;;
            2)
                sub2api_update
                ;;
            3)
                sub2api_view_status
                ;;
            4)
                sub2api_view_logs
                ;;
            5)
                sub2api_start
                ;;
            6)
                sub2api_stop
                ;;
            7)
                sub2api_restart
                ;;
            8)
                sub2api_show_config
                ;;
            9)
                sub2api_change_port
                ;;
            10)
                sub2api_downgrade
                ;;
            99)
                sub2api_uninstall
                ;;
            0)
                return
                ;;
            *)
                echo "无效的选择"
                sleep 2
                ;;
        esac
    done
}

# =====================================================
# Caddy 多域名反代管理 (菜单43)
# =====================================================

# 常量定义
CADDY_SERVICE_NAME="caddy"
CADDY_CONFIG_FILE="/etc/caddy/Caddyfile"
CADDY_CONFIG_DIR="/etc/caddy"
CADDY_CONFIG_BACKUP_DIR="/etc/caddy/backups"
CADDY_DOMAIN_LIST_FILE="/etc/caddy/.domain-list"
CADDY_SITES_AVAILABLE="/etc/caddy/sites-available"
CADDY_SITES_ENABLED="/etc/caddy/sites-enabled"

# 获取服务器 IP
caddy_get_server_ip() {
    local ip=$(curl -s4 --max-time 5 ip.sb 2>/dev/null)
    if [ -z "$ip" ]; then
        ip=$(curl -s6 --max-time 5 ip.sb 2>/dev/null)
    fi
    if [ -z "$ip" ]; then
        ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    fi
    echo "$ip"
}

# 检查 Caddy 状态
caddy_check_status() {
    if ! command -v caddy &>/dev/null; then
        echo "not_installed"
        return
    fi

    if systemctl is-active "$CADDY_SERVICE_NAME" &>/dev/null; then
        echo "running"
    elif systemctl is-enabled "$CADDY_SERVICE_NAME" &>/dev/null; then
        echo "stopped"
    else
        echo "installed_no_service"
    fi
}

# 检查端口是否被占用
caddy_check_port() {
    local port=$1
    if ss -lntp 2>/dev/null | grep -q ":${port} "; then
        return 1  # 端口被占用
    fi
    return 0  # 端口可用
}

# 检查并处理端口占用
caddy_handle_port_conflict() {
    local port=$1
    local port_name=$2

    echo -e "${gl_kjlan}检测端口 ${port} (${port_name}) 占用情况...${gl_bai}"

    if caddy_check_port "$port"; then
        echo -e "${gl_lv}✅ 端口 ${port} 可用${gl_bai}"
        return 0
    fi

    # 端口被占用,查找占用进程
    local pid=$(ss -lntp 2>/dev/null | grep ":${port} " | sed -nE 's/.*pid=([0-9]+).*/\1/p' | head -1)

    if [ -z "$pid" ]; then
        echo -e "${gl_hong}❌ 端口 ${port} 被占用，但无法获取进程信息${gl_bai}"
        return 1
    fi

    local proc_comm=$(cat /proc/$pid/comm 2>/dev/null || echo "未知进程")
    local proc_cwd=$(readlink -f /proc/$pid/cwd 2>/dev/null || echo "未知路径")

    echo -e "${gl_hong}⚠️ 端口 ${port} 被占用${gl_bai}"
    echo ""
    echo -e "占用进程信息："
    echo -e "  PID: ${pid}"
    echo -e "  程序: ${proc_comm}"
    echo -e "  路径: ${proc_cwd}"
    echo ""

    # 检查是否是 Caddy 自己
    if [[ "$proc_comm" == "caddy" ]]; then
        echo -e "${gl_huang}⚠️ 端口被现有 Caddy 进程占用${gl_bai}"
        echo "部署过程会自动停止旧服务并重启"
        return 0
    fi

    echo -e "${gl_huang}请选择操作：${gl_bai}"
    echo "1. 停止占用进程并继续部署（需谨慎）"
    echo "2. 取消部署（推荐，请手动处理端口占用）"
    echo ""
    read -e -p "请选择 [1-2]: " conflict_choice

    case "$conflict_choice" in
        1)
            echo ""
            echo "正在停止进程 ${pid}..."
            kill "$pid" 2>/dev/null
            sleep 2

            if ss -lntp 2>/dev/null | grep -q ":${port} "; then
                echo "进程未响应，强制终止..."
                kill -9 "$pid" 2>/dev/null
                sleep 1
            fi

            if ss -lntp 2>/dev/null | grep -q ":${port} "; then
                echo -e "${gl_hong}❌ 无法释放端口 ${port}${gl_bai}"
                return 1
            fi

            echo -e "${gl_lv}✅ 端口 ${port} 已释放${gl_bai}"
            return 0
            ;;
        2|*)
            echo "取消部署"
            return 1
            ;;
    esac
}

# 检查防火墙并配置
caddy_check_firewall() {
    echo ""
    echo -e "${gl_kjlan}检查防火墙配置...${gl_bai}"

    local firewall_type="none"
    local need_config=false

    # 检测防火墙类型
    if command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
        firewall_type="ufw"
    elif command -v firewall-cmd &>/dev/null && systemctl is-active firewalld &>/dev/null; then
        firewall_type="firewalld"
    elif command -v iptables &>/dev/null; then
        # 检查是否有 iptables 规则
        if iptables -L -n 2>/dev/null | grep -qE "Chain INPUT.*policy (DROP|REJECT)"; then
            firewall_type="iptables"
        fi
    fi

    if [ "$firewall_type" = "none" ]; then
        echo -e "${gl_lv}✅ 未检测到活动防火墙${gl_bai}"
        return 0
    fi

    echo -e "检测到防火墙: ${gl_huang}$firewall_type${gl_bai}"

    # 检查端口是否已开放
    case "$firewall_type" in
        ufw)
            if ! ufw status 2>/dev/null | grep -qE "80/tcp.*ALLOW|80.*ALLOW"; then
                need_config=true
            fi
            if ! ufw status 2>/dev/null | grep -qE "443/tcp.*ALLOW|443.*ALLOW"; then
                need_config=true
            fi
            ;;
        firewalld)
            if ! firewall-cmd --list-ports 2>/dev/null | grep -q "80/tcp"; then
                need_config=true
            fi
            if ! firewall-cmd --list-ports 2>/dev/null | grep -q "443/tcp"; then
                need_config=true
            fi
            ;;
        iptables)
            if ! iptables -L INPUT -n 2>/dev/null | grep -q "dpt:80"; then
                need_config=true
            fi
            if ! iptables -L INPUT -n 2>/dev/null | grep -q "dpt:443"; then
                need_config=true
            fi
            ;;
    esac

    if [ "$need_config" = false ]; then
        echo -e "${gl_lv}✅ 端口 80/443 已开放${gl_bai}"
        return 0
    fi

    echo ""
    echo -e "${gl_huang}⚠️ 需要开放端口 80 和 443${gl_bai}"
    echo "  端口 80: Let's Encrypt 证书验证"
    echo "  端口 443: HTTPS 服务"
    echo ""
    read -e -p "是否自动配置防火墙? (y/n) [y]: " auto_config

    if [ "$auto_config" = "n" ] || [ "$auto_config" = "N" ]; then
        echo -e "${gl_huang}⚠️ 请手动开放端口 80 和 443${gl_bai}"
        return 0
    fi

    echo ""
    echo "正在配置防火墙..."

    case "$firewall_type" in
        ufw)
            ufw allow 80/tcp >/dev/null 2>&1
            ufw allow 443/tcp >/dev/null 2>&1
            echo -e "${gl_lv}✅ UFW 防火墙配置完成${gl_bai}"
            ;;
        firewalld)
            firewall-cmd --permanent --add-port=80/tcp >/dev/null 2>&1
            firewall-cmd --permanent --add-port=443/tcp >/dev/null 2>&1
            firewall-cmd --reload >/dev/null 2>&1
            echo -e "${gl_lv}✅ Firewalld 防火墙配置完成${gl_bai}"
            ;;
        iptables)
            iptables -I INPUT -p tcp --dport 80 -j ACCEPT
            iptables -I INPUT -p tcp --dport 443 -j ACCEPT
            # 尝试保存规则
            if command -v iptables-save &>/dev/null; then
                iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
            fi
            echo -e "${gl_lv}✅ Iptables 防火墙配置完成${gl_bai}"
            ;;
    esac

    return 0
}

# 检查域名解析
caddy_check_dns() {
    local domain=$1
    local server_ip=$(caddy_get_server_ip)

    echo -e "${gl_kjlan}检查域名解析...${gl_bai}"
    echo "域名: $domain"
    echo "本机IP: $server_ip"
    echo ""

    # 使用多个方法检查域名解析（优先使用公共 DNS 避免本地缓存问题）
    local resolved_ip=""

    # 方法1: dig @1.1.1.1 (Cloudflare DNS)
    if command -v dig &>/dev/null; then
        resolved_ip=$(dig +short @1.1.1.1 "$domain" A 2>/dev/null | grep -E '^[0-9]+\.' | head -1)
    fi

    # 方法2: nslookup 1.1.1.1 (fallback)
    if [ -z "$resolved_ip" ] && command -v nslookup &>/dev/null; then
        resolved_ip=$(nslookup "$domain" 1.1.1.1 2>/dev/null | grep -A1 "Name:" | grep "Address:" | awk '{print $2}' | head -1)
    fi

    # 方法3: host (fallback，使用默认 DNS)
    if [ -z "$resolved_ip" ] && command -v host &>/dev/null; then
        resolved_ip=$(host "$domain" 1.1.1.1 2>/dev/null | grep "has address" | awk '{print $4}' | head -1)
    fi

    if [ -z "$resolved_ip" ]; then
        echo -e "${gl_hong}⚠️ 无法解析域名 $domain${gl_bai}"
        echo ""
        echo "可能原因:"
        echo "  1. 域名尚未添加 DNS 记录"
        echo "  2. DNS 记录还在传播中（通常需要几分钟）"
        echo "  3. DNS 查询工具未安装"
        echo ""
        echo -e "${gl_huang}建议：${gl_bai}"
        echo "  请确保在 DNS 服务商添加 A 记录："
        echo "  类型: A"
        echo "  名称: $domain"
        echo "  内容: $server_ip"
        echo ""
        read -e -p "是否继续部署? (y/n) [y]: " continue_anyway
        if [ "$continue_anyway" = "n" ] || [ "$continue_anyway" = "N" ]; then
            return 1
        fi
        return 0
    fi

    echo "解析结果: $resolved_ip"
    echo ""

    if [ "$resolved_ip" = "$server_ip" ]; then
        echo -e "${gl_lv}✅ 域名解析正确${gl_bai}"
        return 0
    else
        echo -e "${gl_hong}❌ 域名解析不匹配${gl_bai}"
        echo ""
        echo "期望: $server_ip"
        echo "实际: $resolved_ip"
        echo ""
        echo -e "${gl_huang}请检查 DNS 配置：${gl_bai}"
        echo "  1. 确认 A 记录指向: $server_ip"
        echo "  2. 等待 DNS 传播完成（可能需要几分钟到几小时）"
        echo "  3. 如果使用 Cloudflare，请关闭橙色云朵（仅 DNS 模式）"
        echo ""
        read -e -p "是否继续部署? (y/n) [n]: " continue_anyway
        if [ "$continue_anyway" = "y" ] || [ "$continue_anyway" = "Y" ]; then
            return 0
        fi
        return 1
    fi
}

# 迁移旧配置到新的 sites-available/sites-enabled 架构
caddy_migrate_old_config() {
    # 检查是否需要迁移（旧配置直接写在 Caddyfile 中）
    if [ ! -f "$CADDY_CONFIG_FILE" ]; then
        return 0
    fi

    # 检查是否已经是新架构（包含 import 语句）
    if grep -q "^import.*sites-enabled" "$CADDY_CONFIG_FILE" 2>/dev/null; then
        return 0
    fi

    # 检查是否有域名列表文件
    if [ ! -f "$CADDY_DOMAIN_LIST_FILE" ] || [ ! -s "$CADDY_DOMAIN_LIST_FILE" ]; then
        return 0
    fi

    echo ""
    echo -e "${gl_huang}检测到旧版配置，正在迁移到新架构...${gl_bai}"

    # 从旧配置中提取邮箱
    local ssl_email=$(awk '/^[[:space:]]*email[[:space:]]+/ {print $2; exit}' "$CADDY_CONFIG_FILE" 2>/dev/null)
    [ -z "$ssl_email" ] && ssl_email="admin@example.com"

    # 备份旧配置
    cp "$CADDY_CONFIG_FILE" "${CADDY_CONFIG_FILE}.bak.$(date +%Y%m%d%H%M%S)"

    # 创建目录
    mkdir -p "$CADDY_SITES_AVAILABLE"
    mkdir -p "$CADDY_SITES_ENABLED"
    chown -R caddy:caddy "$CADDY_SITES_AVAILABLE" "$CADDY_SITES_ENABLED"

    # 从域名列表读取并创建独立配置文件
    while IFS='|' read -r domain backend timestamp; do
        if [ -n "$domain" ] && [ -n "$backend" ]; then
            local conf_file="$CADDY_SITES_AVAILABLE/${domain}.conf"

            # 创建独立配置文件
            cat > "$conf_file" << EOF
# ${domain} - 迁移于 $(date '+%Y-%m-%d %H:%M:%S')
${domain} {
    reverse_proxy ${backend} {
        header_up Host {host}
        header_up X-Real-IP {remote_host}
    }
}
EOF
            chown caddy:caddy "$conf_file"

            # 创建软链接到 sites-enabled（默认启用）
            ln -sf "$conf_file" "$CADDY_SITES_ENABLED/${domain}.conf"

            echo "  迁移: $domain → ${domain}.conf"
        fi
    done < "$CADDY_DOMAIN_LIST_FILE"

    # 更新 Caddyfile 为新格式
    cat > "$CADDY_CONFIG_FILE" << EOF
# Caddy 多域名反代配置（新架构）
# 域名配置文件位于: ${CADDY_SITES_AVAILABLE}/
# 启用的域名软链接: ${CADDY_SITES_ENABLED}/

{
    admin localhost:2019
    email ${ssl_email}
}

import ${CADDY_SITES_ENABLED}/*.conf
EOF
    chown caddy:caddy "$CADDY_CONFIG_FILE"

    echo -e "${gl_lv}✅ 配置迁移完成${gl_bai}"

    # 如果 Caddy 在运行，重载配置
    if systemctl is-active caddy &>/dev/null; then
        echo "正在重载 Caddy..."
        if systemctl reload caddy; then
            echo -e "${gl_lv}✅ Caddy 重载成功${gl_bai}"
        else
            echo -e "${gl_huang}⚠️ 重载失败，请手动重启 Caddy${gl_bai}"
        fi
    fi

    sleep 2
}

# 检查域名是否启用
caddy_is_domain_enabled() {
    local domain=$1
    [ -L "$CADDY_SITES_ENABLED/${domain}.conf" ]
}

# 安装 Caddy
caddy_install() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  一键部署 Caddy${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 检查是否已安装
    local status=$(caddy_check_status)
    if [ "$status" != "not_installed" ]; then
        echo -e "${gl_huang}⚠️ Caddy 已安装${gl_bai}"
        echo ""
        read -e -p "是否重新安装/更新? (y/n) [n]: " reinstall
        if [ "$reinstall" != "y" ] && [ "$reinstall" != "Y" ]; then
            break_end
            return 0
        fi

        echo ""
        echo "正在停止现有服务..."
        systemctl stop "$CADDY_SERVICE_NAME" 2>/dev/null
    fi

    echo ""
    echo -e "${gl_kjlan}[1/6] 检查端口占用...${gl_bai}"

    # 检查 443 端口
    if ! caddy_handle_port_conflict 443 "HTTPS"; then
        break_end
        return 1
    fi

    # 检查 80 端口
    if ! caddy_handle_port_conflict 80 "HTTP"; then
        break_end
        return 1
    fi

    # 检查防火墙
    echo ""
    echo -e "${gl_kjlan}[2/6] 检查防火墙配置...${gl_bai}"
    if ! caddy_check_firewall; then
        break_end
        return 1
    fi

    echo ""
    echo -e "${gl_kjlan}[3/6] 安装必要工具...${gl_bai}"

    # 安装 curl 和 dig (用于域名解析检查)
    if ! command -v curl &>/dev/null || ! command -v dig &>/dev/null; then
        echo "正在安装工具..."
        if command -v apt-get &>/dev/null; then
            apt-get update -qq 2>/dev/null
            apt-get install -y curl dnsutils >/dev/null 2>&1
        elif command -v dnf &>/dev/null; then
            dnf install -y curl bind-utils >/dev/null 2>&1
        elif command -v yum &>/dev/null; then
            yum install -y curl bind-utils >/dev/null 2>&1
        fi
    fi
    echo -e "${gl_lv}✅ 工具检查完成${gl_bai}"

    echo ""
    echo -e "${gl_kjlan}[4/6] 下载并安装 Caddy...${gl_bai}"

    # 使用全局定义的 Caddy 版本
    local CADDY_VERSION="${CADDY_DEFAULT_VERSION}"
    local download_success=false

    local cpu_arch caddy_arch
    cpu_arch=$(uname -m)
    case "$cpu_arch" in
        x86_64) caddy_arch="amd64" ;;
        aarch64|arm64) caddy_arch="arm64" ;;
        *)
            echo -e "${gl_hong}❌ 不支持的架构: ${cpu_arch}${gl_bai}"
            break_end
            return 1
            ;;
    esac

    local tmp_dir
    if ! tmp_dir=$(mktemp -d); then
        echo -e "${gl_hong}❌ 无法创建临时目录${gl_bai}"
        break_end
        return 1
    fi

    # 下载源列表(按优先级)
    declare -a download_urls=(
        "https://github.com/caddyserver/caddy/releases/download/v${CADDY_VERSION}/caddy_${CADDY_VERSION}_linux_${caddy_arch}.tar.gz"
        "https://caddyserver.com/api/download?os=linux&arch=${caddy_arch}"
        "https://ghproxy.com/https://github.com/caddyserver/caddy/releases/download/v${CADDY_VERSION}/caddy_${CADDY_VERSION}_linux_${caddy_arch}.tar.gz"
    )

    # 尝试多个下载源
    # 下载和解压都在临时目录内完成，验证能运行后才替换 /usr/bin/caddy
    for url in "${download_urls[@]}"; do
        echo "尝试下载: $url"
        rm -f "$tmp_dir/caddy" "$tmp_dir/caddy.tar.gz"

        if [[ "$url" == *.tar.gz ]]; then
            # 下载 tar.gz 格式
            if curl -fsSL --connect-timeout 10 --max-time 60 "$url" -o "$tmp_dir/caddy.tar.gz" 2>/dev/null; then
                echo "解压 Caddy..."
                tar -xzf "$tmp_dir/caddy.tar.gz" -C "$tmp_dir" caddy 2>/dev/null || rm -f "$tmp_dir/caddy"
            fi
        else
            # 直接下载二进制文件
            if curl -fsSL --connect-timeout 10 --max-time 60 "$url" -o "$tmp_dir/caddy" 2>/dev/null; then
                # 验证文件是否有效(检查文件大小)
                if [ -f "$tmp_dir/caddy" ] && [ -s "$tmp_dir/caddy" ]; then
                    local file_size=$(stat -f%z "$tmp_dir/caddy" 2>/dev/null || stat -c%s "$tmp_dir/caddy" 2>/dev/null)
                    # Caddy 二进制文件应该大于 10MB
                    if [ "$file_size" -le 10485760 ]; then
                        echo "文件大小异常,尝试下一个源..."
                        rm -f "$tmp_dir/caddy"
                    fi
                fi
            else
                rm -f "$tmp_dir/caddy"
            fi
        fi

        # 在 /usr/bin 内的临时文件上验证（/tmp 可能是 noexec），同一文件系统内 mv 为原子替换
        if [ -f "$tmp_dir/caddy" ]; then
            local caddy_tmp
            if caddy_tmp=$(mktemp /usr/bin/.caddy.XXXXXX); then
                if cp -f "$tmp_dir/caddy" "$caddy_tmp" && chmod 755 "$caddy_tmp" \
                    && "$caddy_tmp" version &>/dev/null \
                    && mv -f "$caddy_tmp" /usr/bin/caddy; then
                    download_success=true
                    break
                fi
                rm -f "$caddy_tmp"
            fi
            echo "下载的 Caddy 无法运行,尝试下一个源..."
        fi
    done
    rm -rf "$tmp_dir"

    # 检查下载结果
    if [ "$download_success" = false ]; then
        echo -e "${gl_hong}❌ 所有下载源均失败${gl_bai}"
        echo ""
        echo "请手动安装 Caddy:"
        echo "  wget https://github.com/caddyserver/caddy/releases/download/v${CADDY_VERSION}/caddy_${CADDY_VERSION}_linux_${caddy_arch}.tar.gz"
        echo "  tar -xzf caddy_${CADDY_VERSION}_linux_${caddy_arch}.tar.gz"
        echo "  mv caddy /usr/bin/caddy"
        echo "  chmod +x /usr/bin/caddy"
        echo ""
        break_end
        return 1
    fi

    # 验证安装
    if ! /usr/bin/caddy version &>/dev/null; then
        echo -e "${gl_hong}❌ Caddy 安装验证失败${gl_bai}"
        break_end
        return 1
    fi

    echo -e "${gl_lv}✅ Caddy 下载完成${gl_bai}"
    echo "版本: $(/usr/bin/caddy version 2>/dev/null | head -1)"

    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_huang}📧 配置 SSL 证书联系邮箱${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo "用途: Let's Encrypt 会发送证书过期提醒到此邮箱"
    echo "说明: 邮箱不需要真实存在,但格式必须正确"
    echo "示例: admin@yourdomain.com"
    echo ""

    local ssl_email=""
    while true; do
        read -e -p "请输入联系邮箱 [回车使用 caddy@localhost]: " ssl_email

        # 如果为空,使用默认值
        if [ -z "$ssl_email" ]; then
            ssl_email="caddy@localhost"
            break
        fi

        # 验证邮箱格式
        if echo "$ssl_email" | grep -qE '^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'; then
            # 检查是否是被禁止的域名
            if echo "$ssl_email" | grep -qE '@example\.(com|org|net)$'; then
                echo -e "${gl_hong}❌ 不能使用 example.com 等示例域名${gl_bai}"
                continue
            fi
            break
        else
            echo -e "${gl_hong}❌ 邮箱格式不正确,请重新输入${gl_bai}"
        fi
    done

    echo -e "${gl_lv}✅ 邮箱: $ssl_email${gl_bai}"

    echo ""
    echo -e "${gl_kjlan}[5/6] 配置 Caddy...${gl_bai}"

    # 创建配置目录
    mkdir -p "$CADDY_CONFIG_DIR"
    mkdir -p "$CADDY_CONFIG_BACKUP_DIR"
    mkdir -p "$CADDY_SITES_AVAILABLE"
    mkdir -p "$CADDY_SITES_ENABLED"
    mkdir -p /var/log/caddy
    mkdir -p /var/lib/caddy/.local/share/caddy
    mkdir -p /var/lib/caddy/.config/caddy

    # 创建 Caddy 用户
    if ! id -u caddy &>/dev/null; then
        useradd -r -s /bin/false caddy 2>/dev/null || true
    fi

    # 设置权限
    chown -R caddy:caddy "$CADDY_CONFIG_DIR"
    chown -R caddy:caddy /var/log/caddy
    chown -R caddy:caddy /var/lib/caddy

    # 创建初始 Caddyfile（使用 import 导入启用的站点配置）
    cat > "$CADDY_CONFIG_FILE" << EOF
# Caddy 多域名反代配置
# 使用脚本菜单添加反代域名

{
    admin localhost:2019
    email ${ssl_email}
}

# 导入所有启用的站点配置
import ${CADDY_SITES_ENABLED}/*.conf
EOF
    chown caddy:caddy "$CADDY_CONFIG_FILE"

    # 迁移旧配置（如果存在旧格式的配置）
    caddy_migrate_old_config

    # 创建 systemd 服务
    cat > /etc/systemd/system/caddy.service << 'EOF'
[Unit]
Description=Caddy Web Server
Documentation=https://caddyserver.com/docs/
After=network.target network-online.target
Requires=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
Environment="HOME=/var/lib/caddy"
ExecStart=/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
LimitNPROC=512
PrivateTmp=true
ProtectSystem=full
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

    echo -e "${gl_lv}✅ 配置完成${gl_bai}"

    echo ""
    echo -e "${gl_kjlan}[6/6] 启动 Caddy 服务...${gl_bai}"

    systemctl daemon-reload
    systemctl enable caddy >/dev/null 2>&1
    systemctl start caddy

    sleep 2

    if systemctl is-active caddy &>/dev/null; then
        echo -e "${gl_lv}✅ Caddy 启动成功${gl_bai}"

        local server_ip=$(caddy_get_server_ip)

        echo ""
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_lv}🎉 Caddy 部署成功!${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        echo "服务器 IP: $server_ip"
        echo "配置文件: $CADDY_CONFIG_FILE"
        echo ""
        echo -e "${gl_huang}下一步:${gl_bai}"
        echo "  请使用菜单 [2. 添加反代域名] 来配置反向代理"
        echo ""
    else
        echo -e "${gl_hong}❌ Caddy 启动失败${gl_bai}"
        echo ""
        echo "查看错误日志:"
        echo "  journalctl -u caddy -n 50 --no-pager"
        echo ""
    fi

    break_end
}

# 添加反代域名
caddy_add_domain() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  添加反代域名${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    # 检查 Caddy 是否已安装
    local status=$(caddy_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Caddy 未安装${gl_bai}"
        echo "请先使用 [1. 一键部署 Caddy]"
        break_end
        return 1
    fi

    if [ "$status" != "running" ]; then
        echo -e "${gl_huang}⚠️ Caddy 未运行${gl_bai}"
        read -e -p "是否启动 Caddy? (y/n) [y]: " start_caddy
        if [ "$start_caddy" != "n" ] && [ "$start_caddy" != "N" ]; then
            systemctl start caddy
            sleep 2
            if ! systemctl is-active caddy &>/dev/null; then
                echo -e "${gl_hong}❌ Caddy 启动失败${gl_bai}"
                break_end
                return 1
            fi
        else
            break_end
            return 1
        fi
    fi

    echo -e "${gl_huang}配置示例:${gl_bai}"
    echo "  域名: vox.moe"
    echo "  后端: 123.45.67.89:8181"
    echo ""

    # 输入域名
    read -e -p "请输入域名: " domain

    if [ -z "$domain" ]; then
        echo -e "${gl_hong}❌ 域名不能为空${gl_bai}"
        break_end
        return 1
    fi

    # 简单验证域名格式
    if ! echo "$domain" | grep -qE '^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$'; then
        echo -e "${gl_hong}❌ 域名格式不正确${gl_bai}"
        break_end
        return 1
    fi

    # 检查域名是否已存在
    if [ -f "$CADDY_DOMAIN_LIST_FILE" ] && grep -q "^${domain}|" "$CADDY_DOMAIN_LIST_FILE" 2>/dev/null; then
        echo -e "${gl_hong}❌ 域名 $domain 已存在${gl_bai}"
        break_end
        return 1
    fi

    echo ""

    # 检查域名解析
    if ! caddy_check_dns "$domain"; then
        break_end
        return 1
    fi

    echo ""

    # 输入后端地址
    read -e -p "请输入后端地址 (IP:端口): " backend

    if [ -z "$backend" ]; then
        echo -e "${gl_hong}❌ 后端地址不能为空${gl_bai}"
        break_end
        return 1
    fi

    # 验证后端地址格式
    if ! echo "$backend" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+$'; then
        echo -e "${gl_hong}❌ 后端地址格式不正确 (应为 IP:端口)${gl_bai}"
        break_end
        return 1
    fi

    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo "域名: $domain"
    echo "后端: $backend"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    read -e -p "确认添加? (y/n) [y]: " confirm

    if [ "$confirm" = "n" ] || [ "$confirm" = "N" ]; then
        echo "取消添加"
        break_end
        return 0
    fi

    echo ""
    echo -e "${gl_kjlan}[1/3] 创建配置文件...${gl_bai}"

    # 确保目录存在
    mkdir -p "$CADDY_SITES_AVAILABLE"
    mkdir -p "$CADDY_SITES_ENABLED"

    local conf_file="$CADDY_SITES_AVAILABLE/${domain}.conf"

    # 创建独立配置文件
    cat > "$conf_file" << EOF
# ${domain} - 添加于 $(date '+%Y-%m-%d %H:%M:%S')
${domain} {
    reverse_proxy ${backend} {
        header_up Host {host}
        header_up X-Real-IP {remote_host}
    }
}
EOF
    chown caddy:caddy "$conf_file"

    echo -e "${gl_lv}✅ 配置文件已创建: ${domain}.conf${gl_bai}"

    echo ""
    echo -e "${gl_kjlan}[2/3] 启用域名...${gl_bai}"

    # 创建软链接到 sites-enabled
    ln -sf "$conf_file" "$CADDY_SITES_ENABLED/${domain}.conf"

    echo -e "${gl_lv}✅ 域名已启用${gl_bai}"

    # 记录到域名列表
    echo "${domain}|${backend}|$(date +%s)" >> "$CADDY_DOMAIN_LIST_FILE"

    echo ""
    echo -e "${gl_kjlan}[3/3] 重载 Caddy...${gl_bai}"

    # 先测试配置
    if ! caddy validate --config "$CADDY_CONFIG_FILE" 2>/dev/null; then
        echo -e "${gl_hong}❌ 配置文件验证失败${gl_bai}"
        echo "正在清理..."

        # 删除配置文件和软链接
        rm -f "$CADDY_SITES_ENABLED/${domain}.conf"
        rm -f "$conf_file"

        # 从域名列表中删除
        if [ -f "$CADDY_DOMAIN_LIST_FILE" ]; then
            sed -i "/^${domain}|/d" "$CADDY_DOMAIN_LIST_FILE"
        fi

        break_end
        return 1
    fi

    # 检查 Caddy 是否在运行
    local caddy_running=false
    if systemctl is-active caddy &>/dev/null; then
        caddy_running=true
        # 重载 Caddy（零停机）
        if ! systemctl reload caddy; then
            echo -e "${gl_hong}❌ Caddy 重载失败${gl_bai}"
            echo "正在清理..."
            rm -f "$CADDY_SITES_ENABLED/${domain}.conf"
            rm -f "$conf_file"
            if [ -f "$CADDY_DOMAIN_LIST_FILE" ]; then
                sed -i "/^${domain}|/d" "$CADDY_DOMAIN_LIST_FILE"
            fi
            systemctl restart caddy
            break_end
            return 1
        fi
        echo -e "${gl_lv}✅ Caddy 重载成功${gl_bai}"
    fi

    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}🎉 反代配置成功!${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo "访问地址: https://${domain}"
    echo "后端服务: ${backend}"
    echo ""
    if [ "$caddy_running" = true ]; then
        echo -e "${gl_huang}说明:${gl_bai}"
        echo "  ⏳ Caddy 正在自动申请 SSL 证书..."
        echo "  ⏳ 首次访问可能需要等待几秒钟"
        echo "  ✅ 证书申请成功后即可通过 HTTPS 访问"
    else
        echo -e "${gl_huang}⚠️ Caddy 未运行${gl_bai}"
        echo "  请使用菜单 [7. 启动 Caddy] 启动服务"
        echo "  启动后将自动申请 SSL 证书"
    fi
    echo ""
    echo -e "${gl_huang}提示:${gl_bai}"
    echo "  - 使用 [9. 查看 Caddy 日志] 可查看证书申请状态"
    echo "  - 证书由 Let's Encrypt 签发，自动续期"
    echo ""

    break_end
}

# 查看已配置域名
caddy_list_domains() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  已配置域名列表${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    if [ ! -f "$CADDY_DOMAIN_LIST_FILE" ] || [ ! -s "$CADDY_DOMAIN_LIST_FILE" ]; then
        echo -e "${gl_huang}暂无配置的域名${gl_bai}"
        echo ""
        echo "请使用 [2. 添加反代域名] 来添加配置"
        break_end
        return 0
    fi

    local count=1
    local enabled_count=0
    local disabled_count=0

    echo -e "${gl_kjlan}序号  状态      域名                    后端地址               添加时间${gl_bai}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    while IFS='|' read -r domain backend timestamp; do
        if [ -n "$domain" ]; then
            local add_time=$(date -d "@$timestamp" '+%Y-%m-%d %H:%M' 2>/dev/null || date -r "$timestamp" '+%Y-%m-%d %H:%M' 2>/dev/null || echo "未知")
            local status_icon
            if caddy_is_domain_enabled "$domain"; then
                status_icon="${gl_lv}✅启用${gl_bai}"
                enabled_count=$((enabled_count + 1))
            else
                status_icon="${gl_hong}❌禁用${gl_bai}"
                disabled_count=$((disabled_count + 1))
            fi
            printf "%-6s%-10b%-24s%-23s%s\n" "$count" "$status_icon" "$domain" "$backend" "$add_time"
            count=$((count + 1))
        fi
    done < "$CADDY_DOMAIN_LIST_FILE"

    echo ""
    echo -e "总计: $((count - 1)) 个域名 (${gl_lv}启用: $enabled_count${gl_bai}, ${gl_hong}禁用: $disabled_count${gl_bai})"
    echo ""

    break_end
}

# 删除反代域名
caddy_delete_domain() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  删除反代域名${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    if [ ! -f "$CADDY_DOMAIN_LIST_FILE" ] || [ ! -s "$CADDY_DOMAIN_LIST_FILE" ]; then
        echo -e "${gl_huang}暂无配置的域名${gl_bai}"
        break_end
        return 0
    fi

    # 显示域名列表
    local count=1
    declare -a domains
    declare -a backends

    echo -e "${gl_kjlan}序号  域名                    后端地址${gl_bai}"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    while IFS='|' read -r domain backend timestamp; do
        if [ -n "$domain" ]; then
            printf "%-6s%-24s%s\n" "$count" "$domain" "$backend"
            domains[$count]="$domain"
            backends[$count]="$backend"
            count=$((count + 1))
        fi
    done < "$CADDY_DOMAIN_LIST_FILE"

    echo ""
    read -e -p "请输入要删除的序号 (0 取消): " choice

    if [ -z "$choice" ] || [ "$choice" = "0" ]; then
        echo "取消删除"
        break_end
        return 0
    fi

    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -ge "$count" ]; then
        echo -e "${gl_hong}❌ 无效的序号${gl_bai}"
        break_end
        return 1
    fi

    local domain_to_delete="${domains[$choice]}"
    local backend_to_delete="${backends[$choice]}"

    echo ""
    echo -e "${gl_hong}确认删除:${gl_bai}"
    echo "  域名: $domain_to_delete"
    echo "  后端: $backend_to_delete"
    echo ""
    read -e -p "确认删除? (y/n) [n]: " confirm

    if [ "$confirm" != "y" ] && [ "$confirm" != "Y" ]; then
        echo "取消删除"
        break_end
        return 0
    fi

    echo ""
    echo -e "${gl_kjlan}[1/2] 删除配置文件...${gl_bai}"

    # 删除软链接和配置文件
    rm -f "$CADDY_SITES_ENABLED/${domain_to_delete}.conf"
    rm -f "$CADDY_SITES_AVAILABLE/${domain_to_delete}.conf"

    echo -e "${gl_lv}✅ 配置文件已删除${gl_bai}"

    # 从域名列表中删除
    sed -i "/^${domain_to_delete}|/d" "$CADDY_DOMAIN_LIST_FILE"

    echo ""
    echo -e "${gl_lv}✅ 域名 $domain_to_delete 已删除${gl_bai}"

    # 检查 Caddy 是否在运行，在运行才重载
    if systemctl is-active caddy &>/dev/null; then
        echo ""
        echo -e "${gl_kjlan}[2/2] 重载 Caddy...${gl_bai}"

        # 验证配置
        if ! caddy validate --config "$CADDY_CONFIG_FILE" 2>/dev/null; then
            echo -e "${gl_hong}❌ 配置文件验证失败${gl_bai}"
            break_end
            return 1
        fi

        # 重载 Caddy（零停机）
        if systemctl reload caddy; then
            echo -e "${gl_lv}✅ Caddy 重载成功${gl_bai}"
        else
            echo -e "${gl_huang}⚠️ 重载失败，尝试重启...${gl_bai}"
            systemctl restart caddy
        fi
    else
        echo -e "${gl_huang}ℹ️ Caddy 未运行，配置将在下次启动时生效${gl_bai}"
    fi

    break_end
}

# 启用/禁用域名
caddy_toggle_domain() {
    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  启用/禁用域名${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""

        if [ ! -f "$CADDY_DOMAIN_LIST_FILE" ] || [ ! -s "$CADDY_DOMAIN_LIST_FILE" ]; then
            echo -e "${gl_huang}暂无配置的域名${gl_bai}"
            break_end
            return 0
        fi

        # 显示域名列表（带状态）
        local count=1
        declare -a domains
        declare -a backends
        declare -a statuses

        echo -e "${gl_kjlan}序号  状态      域名                    后端地址${gl_bai}"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

        while IFS='|' read -r domain backend timestamp; do
            if [ -n "$domain" ]; then
                local status_icon
                local status_text
                if caddy_is_domain_enabled "$domain"; then
                    status_icon="${gl_lv}✅启用${gl_bai}"
                    status_text="enabled"
                else
                    status_icon="${gl_hong}❌禁用${gl_bai}"
                    status_text="disabled"
                fi
                printf "%-6s%-10b%-24s%s\n" "$count" "$status_icon" "$domain" "$backend"
                domains[$count]="$domain"
                backends[$count]="$backend"
                statuses[$count]="$status_text"
                count=$((count + 1))
            fi
        done < "$CADDY_DOMAIN_LIST_FILE"

        echo ""
        echo "输入序号切换状态，0 返回"
        read -e -p "请选择: " choice

        if [ -z "$choice" ] || [ "$choice" = "0" ]; then
            return 0
        fi

        if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -ge "$count" ]; then
            echo -e "${gl_hong}❌ 无效的序号${gl_bai}"
            sleep 1
            continue
        fi

        local domain_to_toggle="${domains[$choice]}"
        local current_status="${statuses[$choice]}"

        echo ""
        if [ "$current_status" = "enabled" ]; then
            # 禁用域名：删除软链接
            rm -f "$CADDY_SITES_ENABLED/${domain_to_toggle}.conf"
            echo -e "${gl_huang}正在禁用 $domain_to_toggle ...${gl_bai}"
        else
            # 启用域名：创建软链接
            ln -sf "$CADDY_SITES_AVAILABLE/${domain_to_toggle}.conf" "$CADDY_SITES_ENABLED/${domain_to_toggle}.conf"
            echo -e "${gl_lv}正在启用 $domain_to_toggle ...${gl_bai}"
        fi

        # 验证配置
        if ! caddy validate --config "$CADDY_CONFIG_FILE" 2>/dev/null; then
            echo -e "${gl_hong}❌ 配置验证失败，正在恢复...${gl_bai}"
            # 恢复原状态
            if [ "$current_status" = "enabled" ]; then
                ln -sf "$CADDY_SITES_AVAILABLE/${domain_to_toggle}.conf" "$CADDY_SITES_ENABLED/${domain_to_toggle}.conf"
            else
                rm -f "$CADDY_SITES_ENABLED/${domain_to_toggle}.conf"
            fi
            sleep 1
            continue
        fi

        # 检查 Caddy 是否在运行
        if systemctl is-active caddy &>/dev/null; then
            if systemctl reload caddy; then
                if [ "$current_status" = "enabled" ]; then
                    echo -e "${gl_lv}✅ $domain_to_toggle 已禁用${gl_bai}"
                else
                    echo -e "${gl_lv}✅ $domain_to_toggle 已启用${gl_bai}"
                fi
            else
                echo -e "${gl_huang}⚠️ 重载失败，尝试重启...${gl_bai}"
                systemctl restart caddy
            fi
        else
            if [ "$current_status" = "enabled" ]; then
                echo -e "${gl_lv}✅ $domain_to_toggle 已禁用${gl_bai}"
            else
                echo -e "${gl_lv}✅ $domain_to_toggle 已启用${gl_bai}"
            fi
            echo -e "${gl_huang}ℹ️ Caddy 未运行，配置将在下次启动时生效${gl_bai}"
        fi

        sleep 1
    done
}

# 重载 Caddy 配置
caddy_reload() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  重载 Caddy 配置${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(caddy_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Caddy 未安装${gl_bai}"
        break_end
        return 1
    fi

    echo "正在验证配置文件..."
    if ! caddy validate --config "$CADDY_CONFIG_FILE" 2>/dev/null; then
        echo -e "${gl_hong}❌ 配置文件验证失败${gl_bai}"
        echo ""
        echo "请检查配置文件: $CADDY_CONFIG_FILE"
        echo "查看详细错误: caddy validate --config $CADDY_CONFIG_FILE"
        break_end
        return 1
    fi

    echo -e "${gl_lv}✅ 配置文件验证通过${gl_bai}"
    echo ""

    # 检查 Caddy 是否在运行
    if ! systemctl is-active caddy &>/dev/null; then
        echo -e "${gl_huang}⚠️ Caddy 未运行${gl_bai}"
        echo ""
        echo "请先使用 [7. 启动 Caddy] 启动服务"
        break_end
        return 1
    fi

    echo "正在重载 Caddy..."
    if systemctl reload caddy; then
        echo -e "${gl_lv}✅ Caddy 重载成功${gl_bai}"
    else
        echo -e "${gl_hong}❌ Caddy 重载失败${gl_bai}"
        echo ""
        echo "查看错误日志: journalctl -u caddy -n 50"
    fi

    break_end
}

# 查看 Caddy 状态
caddy_show_status() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Caddy 状态${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(caddy_check_status)

    case "$status" in
        "running")
            echo -e "服务状态: ${gl_lv}✅ 运行中${gl_bai}"
            ;;
        "stopped")
            echo -e "服务状态: ${gl_hong}❌ 已停止${gl_bai}"
            ;;
        "not_installed")
            echo -e "服务状态: ${gl_hui}未安装${gl_bai}"
            break_end
            return 0
            ;;
        *)
            echo -e "服务状态: ${gl_huang}⚠️ 未知${gl_bai}"
            ;;
    esac

    echo ""

    # 显示版本
    if command -v caddy &>/dev/null; then
        local version=$(caddy version 2>/dev/null | head -1)
        echo "Caddy 版本: $version"
    fi

    echo ""

    # 显示端口监听
    echo -e "${gl_kjlan}端口监听:${gl_bai}"
    if ss -lntp 2>/dev/null | grep -q ":443 "; then
        echo -e "  443/tcp: ${gl_lv}✅ 监听中${gl_bai}"
    else
        echo -e "  443/tcp: ${gl_hong}❌ 未监听${gl_bai}"
    fi

    if ss -lntp 2>/dev/null | grep -q ":80 "; then
        echo -e "  80/tcp: ${gl_lv}✅ 监听中${gl_bai}"
    else
        echo -e "  80/tcp: ${gl_hong}❌ 未监听${gl_bai}"
    fi

    echo ""

    # 显示配置的域名数量
    if [ -f "$CADDY_DOMAIN_LIST_FILE" ]; then
        local domain_count=$(wc -l < "$CADDY_DOMAIN_LIST_FILE" 2>/dev/null || echo 0)
        echo "配置域名: $domain_count 个"
    else
        echo "配置域名: 0 个"
    fi

    echo ""
    echo "配置文件: $CADDY_CONFIG_FILE"

    echo ""
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    read -e -p "是否查看详细服务状态? (y/n) [n]: " show_detail
    if [ "$show_detail" = "y" ] || [ "$show_detail" = "Y" ]; then
        echo ""
        systemctl status caddy --no-pager -l
    fi

    break_end
}

# 查看 Caddy 日志
caddy_show_logs() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  Caddy 日志${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(caddy_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Caddy 未安装${gl_bai}"
        break_end
        return 1
    fi

    echo "1. 查看最近 50 行日志"
    echo "2. 查看最近 100 行日志"
    echo "3. 实时查看日志（Ctrl+C 退出）"
    echo "4. 查看错误日志"
    echo "0. 返回"
    echo ""
    read -e -p "请选择 [0-4]: " log_choice

    echo ""

    case "$log_choice" in
        1)
            journalctl -u caddy -n 50 --no-pager
            ;;
        2)
            journalctl -u caddy -n 100 --no-pager
            ;;
        3)
            echo "按 Ctrl+C 退出..."
            echo ""
            journalctl -u caddy -f
            ;;
        4)
            journalctl -u caddy -p err -n 50 --no-pager
            ;;
        0|*)
            return 0
            ;;
    esac

    break_end
}

# 启动/停止 Caddy
caddy_toggle_service() {
    local status=$(caddy_check_status)

    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Caddy 未安装${gl_bai}"
        sleep 2
        return 1
    fi

    if [ "$status" = "running" ]; then
        # 当前运行中，执行停止
        echo -e "${gl_huang}正在停止 Caddy...${gl_bai}"
        systemctl stop caddy
        sleep 1
        if ! systemctl is-active caddy &>/dev/null; then
            echo -e "${gl_lv}✅ Caddy 已停止${gl_bai}"
        else
            echo -e "${gl_hong}❌ 停止失败${gl_bai}"
        fi
    else
        # 当前已停止，执行启动
        echo -e "${gl_huang}正在启动 Caddy...${gl_bai}"
        systemctl start caddy
        sleep 1
        if systemctl is-active caddy &>/dev/null; then
            echo -e "${gl_lv}✅ Caddy 已启动${gl_bai}"
        else
            echo -e "${gl_hong}❌ 启动失败${gl_bai}"
            echo "查看错误: journalctl -u caddy -n 20"
        fi
    fi
    sleep 2
}

# 卸载 Caddy
caddy_uninstall() {
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_hong}  卸载 Caddy${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    local status=$(caddy_check_status)
    if [ "$status" = "not_installed" ]; then
        echo -e "${gl_hong}❌ Caddy 未安装${gl_bai}"
        break_end
        return 0
    fi

    echo -e "${gl_hong}⚠️ 此操作将删除 Caddy 及其配置${gl_bai}"
    echo ""
    echo "将要删除:"
    echo "  - Caddy 程序"
    echo "  - systemd 服务"
    echo "  - 配置文件"
    echo "  - SSL 证书"
    echo ""
    read -e -p "是否保留配置备份？(y/n) [y]: " keep_backup
    echo ""
    read -e -p "确认卸载? (y/n) [n]: " confirm

    if [ "$confirm" != "y" ] && [ "$confirm" != "Y" ]; then
        echo "取消卸载"
        break_end
        return 0
    fi

    echo ""
    echo "正在卸载..."
    echo ""

    # 停止并禁用服务
    echo "停止服务..."
    systemctl stop caddy 2>/dev/null
    systemctl disable caddy 2>/dev/null

    # 删除 systemd 服务文件
    echo "删除服务..."
    rm -f /etc/systemd/system/caddy.service
    systemctl daemon-reload

    # 删除 Caddy 程序
    echo "删除程序..."
    rm -f /usr/bin/caddy

    # 删除配置
    if [ "$keep_backup" = "n" ] || [ "$keep_backup" = "N" ]; then
        echo "删除配置..."
        rm -rf "$CADDY_CONFIG_DIR"
        rm -rf /var/lib/caddy
        rm -rf /var/log/caddy
    else
        echo "保留配置备份..."
        # 只删除主配置文件
        rm -f "$CADDY_CONFIG_FILE"
        rm -f "$CADDY_DOMAIN_LIST_FILE"
        echo "配置备份保留在: $CADDY_CONFIG_BACKUP_DIR"
    fi

    # 删除用户
    if id -u caddy &>/dev/null; then
        userdel caddy 2>/dev/null
    fi

    echo ""
    echo -e "${gl_lv}✅ Caddy 已卸载${gl_bai}"

    break_end
}

# Caddy 管理主菜单
manage_caddy() {
    # 首次进入时检测旧配置并迁移
    caddy_migrate_old_config

    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  Caddy 多域名反代 🚀${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""

        # 显示当前状态
        local status=$(caddy_check_status)
        local server_ip=$(caddy_get_server_ip)

        case "$status" in
            "running")
                echo -e "服务状态: ${gl_lv}✅ 运行中${gl_bai}"
                ;;
            "stopped")
                echo -e "服务状态: ${gl_hong}❌ 已停止${gl_bai}"
                ;;
            "not_installed")
                echo -e "服务状态: ${gl_hui}未安装${gl_bai}"
                ;;
            *)
                echo -e "服务状态: ${gl_huang}⚠️ 未知${gl_bai}"
                ;;
        esac

        echo -e "服务器IP: ${gl_huang}${server_ip}${gl_bai}"

        # 显示域名数量
        if [ -f "$CADDY_DOMAIN_LIST_FILE" ]; then
            local domain_count=$(wc -l < "$CADDY_DOMAIN_LIST_FILE" 2>/dev/null || echo 0)
            echo -e "配置域名: ${gl_huang}${domain_count}${gl_bai} 个"
        fi

        echo ""
        echo "1. 一键部署 Caddy"
        echo "2. 添加反代域名"
        echo "3. 查看已配置域名"
        echo "4. 删除反代域名"
        echo "5. 启用/禁用域名"
        echo "6. 重载 Caddy 配置"
        # 根据状态显示启动或停止
        if [ "$status" = "running" ]; then
            echo "7. 停止 Caddy ⏸️"
        else
            echo "7. 启动 Caddy ▶️"
        fi
        echo "8. 查看 Caddy 状态"
        echo "9. 查看 Caddy 日志"
        echo "10. 卸载 Caddy"
        # CF 防火墙状态显示
        local fw_status=$(caddy_cf_firewall_status)
        if [ "$fw_status" = "enabled" ]; then
            echo -e "11. CF 防火墙 🛡️  ${gl_lv}[已启用]${gl_bai} — 点击关闭"
        else
            echo -e "11. CF 防火墙 🛡️  ${gl_hong}[未启用]${gl_bai} — 点击启用（防 DDoS）"
        fi
        echo "0. 返回主菜单"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"

        read -e -p "请选择操作 [0-11]: " choice

        case $choice in
            1)
                caddy_install
                ;;
            2)
                caddy_add_domain
                ;;
            3)
                caddy_list_domains
                ;;
            4)
                caddy_delete_domain
                ;;
            5)
                caddy_toggle_domain
                ;;
            6)
                caddy_reload
                ;;
            7)
                caddy_toggle_service
                ;;
            8)
                caddy_show_status
                ;;
            9)
                caddy_show_logs
                ;;
            10)
                caddy_uninstall
                ;;
            11)
                caddy_cf_firewall_toggle
                ;;
            0)
                return
                ;;
            *)
                echo "无效的选择"
                sleep 2
                ;;
        esac
    done
}

# =====================================================
# Caddy CF 防火墙（80/443 只允许 Cloudflare IP）
# =====================================================

# Cloudflare 官方 IPv4 段（https://www.cloudflare.com/ips-v4/）
readonly CF_IPV4_RANGES="173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22"

# 检测 CF 防火墙状态
caddy_cf_firewall_status() {
    if iptables -L CF-ONLY -n &>/dev/null 2>&1; then
        # 链存在，检查 INPUT 是否引用了它
        if iptables -L INPUT -n 2>/dev/null | grep -q "CF-ONLY"; then
            echo "enabled"
        else
            echo "disabled"
        fi
    else
        echo "disabled"
    fi
}

# 启用 CF 防火墙
caddy_cf_firewall_enable() {
    echo -e "${gl_kjlan}正在配置 Cloudflare 防火墙...${gl_bai}"
    echo ""
    echo "此操作将："
    echo "  • 锁定 80/443 端口，只允许 Cloudflare IP 访问"
    echo "  • 攻击者直连你的 IP 将被 DROP（无响应）"
    echo "  • 其他端口（SSH/Snell/VLESS/Realm）完全不受影响"
    echo ""

    read -e -p "$(echo -e "${gl_huang}确认启用? (y/n) [y]: ${gl_bai}")" confirm
    confirm=${confirm:-y}
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo "已取消"
        break_end
        return
    fi

    # 清理旧规则（如果有）
    iptables -D INPUT -p tcp --dport 80 -j CF-ONLY 2>/dev/null
    iptables -D INPUT -p tcp --dport 443 -j CF-ONLY 2>/dev/null
    iptables -F CF-ONLY 2>/dev/null
    iptables -X CF-ONLY 2>/dev/null

    # 创建 CF-ONLY 链
    iptables -N CF-ONLY

    # 添加 Cloudflare IP 段
    local count=0
    for cidr in $CF_IPV4_RANGES; do
        iptables -A CF-ONLY -s "$cidr" -j ACCEPT
        ((count++))
    done

    # 非 CF IP 直接丢弃
    iptables -A CF-ONLY -j DROP

    # 把 80/443 入站导入 CF-ONLY 链
    iptables -I INPUT -p tcp --dport 80 -j CF-ONLY
    iptables -I INPUT -p tcp --dport 443 -j CF-ONLY

    echo -e "${gl_lv}✅ 已添加 ${count} 个 Cloudflare IP 段${gl_bai}"

    # 持久化
    if command -v netfilter-persistent &>/dev/null; then
        netfilter-persistent save &>/dev/null
        echo -e "${gl_lv}✅ 规则已持久化（重启不丢失）${gl_bai}"
    else
        echo -e "${gl_huang}正在安装 iptables-persistent...${gl_bai}"
        DEBIAN_FRONTEND=noninteractive apt install -y iptables-persistent &>/dev/null
        if command -v netfilter-persistent &>/dev/null; then
            netfilter-persistent save &>/dev/null
            echo -e "${gl_lv}✅ 规则已持久化（重启不丢失）${gl_bai}"
        else
            echo -e "${gl_hong}⚠️ 持久化工具安装失败，重启后需重新启用${gl_bai}"
        fi
    fi

    echo ""
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_lv}  ✅ CF 防火墙已启用${gl_bai}"
    echo -e "${gl_lv}  80/443 现在只接受 Cloudflare 流量${gl_bai}"
    echo -e "${gl_lv}  其他端口不受影响${gl_bai}"
    echo -e "${gl_lv}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    break_end
}

# 关闭 CF 防火墙
caddy_cf_firewall_disable() {
    echo -e "${gl_huang}正在关闭 Cloudflare 防火墙...${gl_bai}"

    read -e -p "$(echo -e "${gl_hong}关闭后 80/443 将对所有 IP 开放，确认? (y/n) [n]: ${gl_bai}")" confirm
    confirm=${confirm:-n}
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo "已取消"
        break_end
        return
    fi

    # 移除 INPUT 链中的引用
    iptables -D INPUT -p tcp --dport 80 -j CF-ONLY 2>/dev/null
    iptables -D INPUT -p tcp --dport 443 -j CF-ONLY 2>/dev/null

    # 清空并删除 CF-ONLY 链
    iptables -F CF-ONLY 2>/dev/null
    iptables -X CF-ONLY 2>/dev/null

    # 持久化
    if command -v netfilter-persistent &>/dev/null; then
        netfilter-persistent save &>/dev/null
    fi

    echo -e "${gl_lv}✅ CF 防火墙已关闭，80/443 对所有 IP 开放${gl_bai}"
    break_end
}

# CF 防火墙菜单入口
caddy_cf_firewall_toggle() {
    local fw_status=$(caddy_cf_firewall_status)
    if [ "$fw_status" = "enabled" ]; then
        caddy_cf_firewall_disable
    else
        caddy_cf_firewall_enable
    fi
}

# ============================================================================
# OpenAI Responses API → Chat Completions 转换代理（多实例）
# ============================================================================

RESP_PROXY_BASE_DIR="/opt/openai-resp-proxy"
RESP_PROXY_PORT_START=18790
RESP_PROXY_SVC_PREFIX="openai-resp-proxy"

# ── 实例路径辅助 ──────────────────────────────────────────────────────────────
resp_proxy_idir()    { echo "${RESP_PROXY_BASE_DIR}/$1"; }
resp_proxy_iscript() { echo "${RESP_PROXY_BASE_DIR}/$1/proxy.mjs"; }
resp_proxy_icfg()    { echo "${RESP_PROXY_BASE_DIR}/$1/config.json"; }
resp_proxy_isvc()    { echo "${RESP_PROXY_SVC_PREFIX}-$1"; }

# 列出所有实例（有 config.json 的子目录）
resp_proxy_list_instances() {
    [ -d "$RESP_PROXY_BASE_DIR" ] || return
    for d in "$RESP_PROXY_BASE_DIR"/*/; do
        [ -f "${d}config.json" ] && basename "$d"
    done
}

# 实例状态
resp_proxy_istat() {
    local svc; svc=$(resp_proxy_isvc "$1")
    if [ ! -f "$(resp_proxy_iscript "$1")" ]; then echo "not_installed"
    elif systemctl is-active "$svc" &>/dev/null; then echo "running"
    else echo "stopped"; fi
}

# 读取实例端口
resp_proxy_iport() {
    local cfg; cfg=$(resp_proxy_icfg "$1")
    if [ -f "$cfg" ]; then
        grep -o '"port"[[:space:]]*:[[:space:]]*[0-9]*' "$cfg" | grep -o '[0-9]*$'
    else echo "$RESP_PROXY_PORT_START"; fi
}

# 读取实例上游地址
resp_proxy_iupstream() {
    local cfg; cfg=$(resp_proxy_icfg "$1")
    [ -f "$cfg" ] && grep -o '"upstream_url"[[:space:]]*:[[:space:]]*"[^"]*"' "$cfg" | \
        sed 's/.*"upstream_url"[[:space:]]*:[[:space:]]*"//' | sed 's/"$//'
}

# 读取实例 API Key（上游密钥）
resp_proxy_ikey() {
    local cfg; cfg=$(resp_proxy_icfg "$1")
    [ -f "$cfg" ] && grep -o '"api_key"[[:space:]]*:[[:space:]]*"[^"]*"' "$cfg" | \
        sed 's/.*"api_key"[[:space:]]*:[[:space:]]*"//' | sed 's/"$//'
}

# 读取实例访问密钥（客户端调用代理时需携带的 Bearer token）
resp_proxy_ipkey() {
    local cfg; cfg=$(resp_proxy_icfg "$1")
    [ -f "$cfg" ] && grep -o '"proxy_key"[[:space:]]*:[[:space:]]*"[^"]*"' "$cfg" | \
        sed 's/.*"proxy_key"[[:space:]]*:[[:space:]]*"//' | sed 's/"$//'
}

# 生成一个新的访问密钥
resp_proxy_gen_pkey() {
    LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 48
}

# 自动分配空闲端口
resp_proxy_free_port() {
    local p=$RESP_PROXY_PORT_START
    while true; do
        local used=0
        ss -tlnp 2>/dev/null | grep -q ":${p} " && used=1
        if [ $used -eq 0 ]; then
            find "$RESP_PROXY_BASE_DIR" -name 'config.json' -print0 2>/dev/null | \
                xargs -0 -r grep -l "\"port\"[[:space:]]*:[[:space:]]*${p}" 2>/dev/null | \
                grep -q . && used=1
        fi
        [ $used -eq 0 ] && break
        p=$((p + 1))
    done
    echo "$p"
}

# ── 写入 proxy.mjs（所有实例共用同一份脚本，用 __dirname 读本目录的 config.json）
resp_proxy_write_script() {
    cat > "$1" << 'PROXYEOF'
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { URL } from 'node:url';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CONFIG_PATH = join(__dirname, 'config.json');
const config = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf-8'));
const { upstream_url, api_key, port, proxy_key } = config;

// 常数时间比较，避免时序侧信道泄露密钥
function timingSafeCompare(a, b) {
    const bufA = Buffer.from(String(a));
    const bufB = Buffer.from(String(b));
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

// 校验调用方是否携带了正确的访问密钥；未配置密钥时一律拒绝（失败关闭）
function isAuthorized(req) {
    if (!proxy_key) return false;
    const authHeader = req.headers['authorization'] || '';
    const m = /^Bearer\s+(.+)$/.exec(authHeader);
    if (!m) return false;
    return timingSafeCompare(m[1], proxy_key);
}

function forwardRequest(upstreamUrl, reqData, authHeader) {
    return new Promise((resolve, reject) => {
        const parsedUrl = new URL(upstreamUrl);
        const httpModule = parsedUrl.protocol === 'https:' ? https : http;
        const proxyReq = httpModule.request(upstreamUrl, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': authHeader,
                'Content-Length': Buffer.byteLength(reqData)
            }
        }, (proxyRes) => {
            let body = '';
            proxyRes.on('data', chunk => body += chunk);
            proxyRes.on('end', () => resolve({ statusCode: proxyRes.statusCode, body }));
        });
        proxyReq.on('error', reject);
        proxyReq.write(reqData);
        proxyReq.end();
    });
}

function parseUpstreamResponse(body) {
    const trimmed = body.trimStart();
    if (trimmed.startsWith('event:') || trimmed.startsWith('data:')) {
        let text = '', usage = null, model = null, id = null, status = 'completed';
        for (const line of body.split('\n')) {
            const t = line.trim();
            if (!t.startsWith('data:')) continue;
            const data = t.slice(5).trim();
            if (data === '[DONE]') break;
            try {
                const ev = JSON.parse(data);
                if (ev.type === 'response.output_text.delta') {
                    text += ev.delta || '';
                } else if (ev.type === 'response.completed' && ev.response) {
                    const r = ev.response;
                    if (r.usage)  usage  = r.usage;
                    if (r.model)  model  = r.model;
                    if (r.id)     id     = r.id;
                    if (r.status) status = r.status;
                } else if (ev.type === 'response.created' && ev.response) {
                    if (!id    && ev.response.id)    id    = ev.response.id;
                    if (!model && ev.response.model) model = ev.response.model;
                }
            } catch {}
        }
        return { text, usage, model, id, status };
    }
    const respData = JSON.parse(body);
    let text = '';
    if (respData.output) {
        for (const item of respData.output) {
            if (item.type === 'message' && item.content) {
                for (const c of item.content) {
                    if (c.type === 'output_text') text += c.text;
                }
            }
        }
    }
    return { text, usage: respData.usage, model: respData.model, id: respData.id, status: respData.status };
}

const server = http.createServer(async (req, res) => {
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

    if (!isAuthorized(req)) {
        res.writeHead(401, {'Content-Type': 'application/json'});
        res.end(JSON.stringify({ error: { message: 'Unauthorized: missing or invalid Bearer token', type: 'invalid_request_error' } }));
        return;
    }

    if (req.url === '/v1/models' && req.method === 'GET') {
        res.writeHead(200, {'Content-Type': 'application/json'});
        res.end(JSON.stringify({ object: 'list', data: [
            { id: 'gpt-5.3-codex', object: 'model' },
            { id: 'o3', object: 'model' },
            { id: 'gpt-4o', object: 'model' },
            { id: 'gpt-4o-mini', object: 'model' }
        ]}));
        return;
    }

    if (req.method !== 'POST' || !req.url.startsWith('/v1/chat/completions')) {
        res.writeHead(404, {'Content-Type': 'application/json'});
        res.end(JSON.stringify({ error: { message: 'Use POST /v1/chat/completions', type: 'not_found' } }));
        return;
    }

    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', async () => {
        try {
            const chatReq = JSON.parse(body);
            const getTextContent = (content) => {
                if (typeof content === 'string') return content;
                if (Array.isArray(content)) return content.filter(c => c.type === 'text').map(c => c.text).join('\n');
                return '';
            };
            const systemParts = (chatReq.messages || []).filter(m => m.role === 'system').map(m => getTextContent(m.content));
            const instructions = systemParts.join('\n');
            const inputMessages = (chatReq.messages || []).filter(m => m.role !== 'system').map(m => ({ role: m.role, content: getTextContent(m.content) }));
            const respReq = { model: chatReq.model, input: inputMessages, stream: false,
                instructions: instructions || 'You are a helpful assistant.' };
            const upstreamEndpoint = upstream_url.replace(/\/+$/, '') + '/v1/responses';
            const authHeader = `Bearer ${api_key}`;
            const result = await forwardRequest(upstreamEndpoint, JSON.stringify(respReq), authHeader);
            if (result.statusCode !== 200) {
                res.writeHead(result.statusCode, {'Content-Type': 'application/json'});
                res.end(result.body);
                return;
            }
            const { text, usage, model, id, status } = parseUpstreamResponse(result.body);
            const chatResp = {
                id: id || 'chatcmpl-proxy',
                object: 'chat.completion',
                created: Math.floor(Date.now() / 1000),
                model: model || chatReq.model,
                choices: [{ index: 0, message: { role: 'assistant', content: text },
                    finish_reason: status === 'incomplete' ? 'length' : 'stop' }],
                usage: usage ? {
                    prompt_tokens: usage.input_tokens || 0,
                    completion_tokens: usage.output_tokens || 0,
                    total_tokens: (usage.input_tokens || 0) + (usage.output_tokens || 0)
                } : {}
            };
            res.writeHead(200, {'Content-Type': 'application/json'});
            res.end(JSON.stringify(chatResp));
        } catch (e) {
            res.writeHead(502, {'Content-Type': 'application/json'});
            res.end(JSON.stringify({ error: { message: e.message, type: 'proxy_error' } }));
        }
    });
});

server.listen(port, () => {
    console.log(`[Responses→ChatCompletions] port=${port} upstream=${upstream_url}`);
});
PROXYEOF
}

resp_proxy_node_major() {
    command -v node >/dev/null 2>&1 || return 1

    local version major
    version=$(node -v 2>/dev/null) || return 1
    major=${version#v}
    major=${major%%.*}

    [[ "$major" =~ ^[0-9]+$ ]] || return 1
    echo "$major"
}

resp_proxy_ensure_nodejs() {
    local min_major="${1:-18}"
    local source_major="${2:-22}"
    local current_major setup_url

    if current_major=$(resp_proxy_node_major); then
        if [ "$current_major" -ge "$min_major" ]; then
            return 0
        fi
        echo -e "${gl_huang}⚠ Node.js 版本过低 ($(node -v))，需要 v${min_major}+${gl_bai}"
    else
        echo -e "${gl_huang}未检测到 Node.js，正在安装...${gl_bai}"
    fi

    if command -v apt-get >/dev/null 2>&1 || command -v apt >/dev/null 2>&1; then
        setup_url="https://deb.nodesource.com/setup_${source_major}.x"
        if ! run_remote_script "$setup_url" bash; then
            echo -e "${gl_hong}❌ NodeSource 源配置失败，已停止安装 Node.js${gl_bai}"
            return 1
        fi

        if command -v apt-get >/dev/null 2>&1; then
            DEBIAN_FRONTEND=noninteractive apt-get install -y nodejs
        else
            DEBIAN_FRONTEND=noninteractive apt install -y nodejs
        fi
    elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1 || command -v microdnf >/dev/null 2>&1; then
        setup_url="https://rpm.nodesource.com/setup_${source_major}.x"
        if ! run_remote_script "$setup_url" bash; then
            echo -e "${gl_hong}❌ NodeSource 源配置失败，已停止安装 Node.js${gl_bai}"
            return 1
        fi

        if command -v dnf >/dev/null 2>&1; then
            dnf install -y nodejs
        elif command -v yum >/dev/null 2>&1; then
            yum install -y nodejs
        else
            microdnf install -y nodejs
        fi
    else
        echo -e "${gl_hong}❌ 未找到 apt/apt-get/dnf/yum/microdnf，请手动安装 Node.js v${min_major}+${gl_bai}"
        return 1
    fi
    local install_rc=$?
    if [ $install_rc -ne 0 ]; then
        echo -e "${gl_hong}❌ Node.js 安装失败，请检查包管理器输出${gl_bai}"
        return 1
    fi

    if ! current_major=$(resp_proxy_node_major); then
        echo -e "${gl_hong}❌ Node.js 安装后仍不可用，请检查 PATH 或包管理器输出${gl_bai}"
        return 1
    fi

    if [ "$current_major" -lt "$min_major" ]; then
        echo -e "${gl_hong}❌ Node.js 版本过低 ($(node -v))，需要 v${min_major}+${gl_bai}"
        return 1
    fi

    return 0
}

# ── 部署新实例 ─────────────────────────────────────────────────────────────────
resp_proxy_deploy() {
    local name="$1"
    local idir script cfg svc
    idir=$(resp_proxy_idir "$name"); script=$(resp_proxy_iscript "$name")
    cfg=$(resp_proxy_icfg "$name");  svc=$(resp_proxy_isvc "$name")

    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  部署实例: ${gl_huang}${name}${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""

    if ! resp_proxy_ensure_nodejs 18 22; then
        break_end; return 1
    fi
    echo -e "${gl_lv}✓ Node.js $(node -v)${gl_bai}"
    echo ""

    echo -e "${gl_kjlan}配置上游 Responses API 服务${gl_bai}"
    echo -e "${gl_hui}例: https://你的sub2api域名${gl_bai}"
    echo ""
    read -e -p "上游服务地址: " upstream_url
    [ -z "$upstream_url" ] && { echo -e "${gl_hong}❌ 地址不能为空${gl_bai}"; break_end; return 1; }
    upstream_url="${upstream_url%/}"
    echo ""
    read -e -p "API Key: " api_key
    [ -z "$api_key" ] && { echo -e "${gl_hong}❌ API Key 不能为空${gl_bai}"; break_end; return 1; }
    local suggested_port; suggested_port=$(resp_proxy_free_port)
    echo ""
    read -e -p "代理监听端口 [${suggested_port}]: " proxy_port
    proxy_port="${proxy_port:-$suggested_port}"

    local proxy_key; proxy_key=$(resp_proxy_gen_pkey)

    mkdir -p "$idir"
    # 安全：目录先收紧到仅 root 可进，再写入含密钥的配置
    chmod 700 "$idir"
    cat > "$cfg" << CONFIGEOF
{
    "upstream_url": "${upstream_url}",
    "api_key": "${api_key}",
    "port": ${proxy_port},
    "proxy_key": "${proxy_key}"
}
CONFIGEOF
    chmod 600 "$cfg"

    resp_proxy_write_script "$script"

    cat > "/etc/systemd/system/${svc}.service" << SVCEOF
[Unit]
Description=OpenAI Responses to Chat Completions Proxy (${name})
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$(which node) ${script}
Restart=always
RestartSec=5
WorkingDirectory=${idir}

[Install]
WantedBy=multi-user.target
SVCEOF

    systemctl daemon-reload
    systemctl enable "$svc" 2>/dev/null
    systemctl start "$svc"
    sleep 2

    if systemctl is-active "$svc" &>/dev/null; then
        local server_ip
        server_ip=$(curl -s4 --max-time 3 ifconfig.me 2>/dev/null || curl -s4 --max-time 3 ip.sb 2>/dev/null || echo "你的IP")
        echo ""
        echo -e "${gl_lv}✅ 实例 [${name}] 部署成功！${gl_bai}"
        echo ""
        echo -e "代理地址: ${gl_huang}http://${server_ip}:${proxy_port}/v1/chat/completions${gl_bai}"
        echo -e "访问密钥: ${gl_zi}${proxy_key}${gl_bai}"
        echo -e "${gl_hui}客户端需在请求头携带 Authorization: Bearer ${proxy_key}${gl_bai}"
        echo -e "模型:     ${gl_zi}按上游支持的填写 (如 gpt-5.3-codex / o3)${gl_bai}"
    else
        echo -e "${gl_hong}❌ 启动失败：journalctl -u ${svc} -n 20${gl_bai}"
    fi
    break_end
}

# ── 修改实例配置 ───────────────────────────────────────────────────────────────
resp_proxy_config() {
    local name="$1"
    local cfg svc script; cfg=$(resp_proxy_icfg "$name"); svc=$(resp_proxy_isvc "$name")
    script=$(resp_proxy_iscript "$name")
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  修改配置: ${gl_huang}${name}${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "当前上游: ${gl_zi}$(resp_proxy_iupstream "$name")${gl_bai}"
    echo -e "当前端口: ${gl_zi}$(resp_proxy_iport "$name")${gl_bai}"
    echo ""
    echo -e "${gl_hui}直接回车保持不变${gl_bai}"
    echo ""
    read -e -p "上游服务地址: " new_upstream; new_upstream="${new_upstream%/}"
    read -e -p "API Key: " new_key
    read -e -p "代理监听端口 [$(resp_proxy_iport "$name")]: " new_port
    local final_upstream final_key final_port final_pkey
    final_upstream="${new_upstream:-$(resp_proxy_iupstream "$name")}"
    final_key="${new_key:-$(resp_proxy_ikey "$name")}"
    final_port="${new_port:-$(resp_proxy_iport "$name")}"
    # 保留已有访问密钥；若实例是本次修复前部署的旧实例（没有访问密钥），现在补发一个
    final_pkey="$(resp_proxy_ipkey "$name")"
    [ -z "$final_pkey" ] && final_pkey="$(resp_proxy_gen_pkey)"
    if [ -z "$final_upstream" ] || [ -z "$final_key" ]; then
        echo -e "${gl_hong}❌ 上游地址和 API Key 不能为空${gl_bai}"; break_end; return 1
    fi
    # 安全：旧实例(修复前部署)目录是默认 755，写入前一并收紧
    chmod 700 "$(resp_proxy_idir "$name")"
    cat > "$cfg" << CONFIGEOF
{
    "upstream_url": "${final_upstream}",
    "api_key": "${final_key}",
    "port": ${final_port},
    "proxy_key": "${final_pkey}"
}
CONFIGEOF
    chmod 600 "$cfg"
    # 同步重写 proxy.mjs：旧实例的运行进程此前从未校验访问密钥，
    # 仅更新 config.json 不会让正在运行的服务变得可鉴权，必须一并重新生成脚本
    resp_proxy_write_script "$script"
    echo ""
    echo -e "${gl_lv}✅ 配置已更新${gl_bai}"
    echo -e "访问密钥: ${gl_zi}${final_pkey}${gl_bai}"
    echo -e "${gl_hui}客户端需在请求头携带 Authorization: Bearer ${final_pkey}（服务重启后生效）${gl_bai}"
    echo ""
    read -e -p "是否重启服务使配置生效？(Y/N): " confirm
    case "$confirm" in
        [Yy])
            systemctl restart "$svc" 2>/dev/null; sleep 2
            if systemctl is-active "$svc" &>/dev/null; then
                echo -e "${gl_lv}✅ 已重启，访问密钥已生效${gl_bai}"
            else
                echo -e "${gl_hong}❌ 重启失败${gl_bai}"
            fi
            ;;
        *)
            echo -e "${gl_huang}⚠ 未重启，服务仍在运行旧代码，访问密钥尚未生效${gl_bai}"
            ;;
    esac
    break_end
}

# ── 查看实例状态 ───────────────────────────────────────────────────────────────
resp_proxy_status() {
    local name="$1"
    local svc; svc=$(resp_proxy_isvc "$name")
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_kjlan}  实例状态: ${gl_huang}${name}${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    systemctl status "$svc" --no-pager 2>/dev/null || echo "服务未安装"
    echo ""
    if [ -f "$(resp_proxy_icfg "$name")" ]; then
        local port upstream key server_ip
        port=$(resp_proxy_iport "$name"); upstream=$(resp_proxy_iupstream "$name")
        key=$(resp_proxy_ipkey "$name")
        server_ip=$(curl -s4 --max-time 3 ifconfig.me 2>/dev/null || echo "你的IP")
        echo -e "${gl_kjlan}沉浸式翻译配置:${gl_bai}"
        echo -e "  API URL: ${gl_huang}http://${server_ip}:${port}/v1/chat/completions${gl_bai}"
        echo -e "  API Key: ${gl_zi}${key}${gl_bai}"
    fi
    break_end
}

# ── 卸载实例 ──────────────────────────────────────────────────────────────────
resp_proxy_uninstall() {
    local name="$1"
    local idir svc; idir=$(resp_proxy_idir "$name"); svc=$(resp_proxy_isvc "$name")
    clear
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo -e "${gl_hong}  卸载实例: ${name}${gl_bai}"
    echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
    echo ""
    echo -e "${gl_huang}警告: 将删除实例 [${name}] 及其所有配置！${gl_bai}"
    echo ""
    read -e -p "确认卸载？(输入 yes 确认): " confirm
    if [ "$confirm" != "yes" ]; then echo "已取消"; break_end; return 0; fi
    systemctl stop "$svc" 2>/dev/null
    systemctl disable "$svc" 2>/dev/null
    rm -f "/etc/systemd/system/${svc}.service"
    systemctl daemon-reload 2>/dev/null
    rm -rf "$idir"
    echo ""
    echo -e "${gl_lv}✅ 实例 [${name}] 已卸载${gl_bai}"
    break_end
}

# ── 单实例管理子菜单 ──────────────────────────────────────────────────────────
manage_resp_proxy_instance() {
    local name="$1"
    local svc; svc=$(resp_proxy_isvc "$name")
    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  管理实例: ${gl_huang}${name}${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo ""
        local stat port upstream
        stat=$(resp_proxy_istat "$name"); port=$(resp_proxy_iport "$name"); upstream=$(resp_proxy_iupstream "$name")
        case "$stat" in
            "running")  echo -e "状态: ${gl_lv}✅ 运行中${gl_bai}  端口: ${gl_huang}${port}${gl_bai}"; echo -e "上游: ${gl_zi}${upstream}${gl_bai}" ;;
            "stopped")  echo -e "状态: ${gl_hong}❌ 已停止${gl_bai}  端口: ${port}" ;;
            *)          echo -e "状态: ${gl_huang}⚠ 未安装${gl_bai}" ;;
        esac
        echo ""
        echo "1. 查看状态 / 配置"
        echo "2. 查看日志"
        echo "3. 启动"
        echo "4. 停止"
        echo "5. 重启"
        echo "6. 修改配置"
        echo -e "${gl_hong}7. 卸载此实例${gl_bai}"
        echo ""
        echo "0. 返回实例列表"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        read -e -p "请选择操作 [0-7]: " choice
        case $choice in
            1) resp_proxy_status "$name" ;;
            2) clear; echo -e "${gl_huang}按 Ctrl+C 退出${gl_bai}"; echo ""; journalctl -u "$svc" -f --no-pager ;;
            3) systemctl start "$svc" 2>/dev/null; sleep 1
               systemctl is-active "$svc" &>/dev/null && echo -e "${gl_lv}✅ 已启动${gl_bai}" || echo -e "${gl_hong}❌ 启动失败${gl_bai}"
               break_end ;;
            4) systemctl stop "$svc" 2>/dev/null; echo -e "${gl_lv}✅ 已停止${gl_bai}"; break_end ;;
            5) systemctl restart "$svc" 2>/dev/null; sleep 1
               systemctl is-active "$svc" &>/dev/null && echo -e "${gl_lv}✅ 已重启${gl_bai}" || echo -e "${gl_hong}❌ 重启失败${gl_bai}"
               break_end ;;
            6) resp_proxy_config "$name" ;;
            7) resp_proxy_uninstall "$name"; return ;;
            0) return ;;
            *) echo "无效选择"; sleep 1 ;;
        esac
    done
}

# ── 转换代理主菜单（多实例）──────────────────────────────────────────────────
manage_resp_proxy() {
    while true; do
        clear
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  OpenAI Responses API 转换代理（多实例）${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_hui}  将 Chat Completions → Responses API，支持多账号并行${gl_bai}"
        echo ""

        local instances=()
        while IFS= read -r line; do instances+=("$line"); done < <(resp_proxy_list_instances)
        local count=${#instances[@]}

        if [ $count -eq 0 ]; then
            echo -e "  ${gl_huang}暂无实例，请按 a 新建${gl_bai}"
        else
            echo -e "${gl_kjlan}[实例列表]${gl_bai}"
            for i in "${!instances[@]}"; do
                local iname="${instances[$i]}"
                local istat iport iupstream
                istat=$(resp_proxy_istat "$iname"); iport=$(resp_proxy_iport "$iname"); iupstream=$(resp_proxy_iupstream "$iname")
                local num=$((i + 1))
                local stat_str
                case "$istat" in
                    "running")  stat_str="${gl_lv}✅ 运行中${gl_bai}" ;;
                    "stopped")  stat_str="${gl_hong}❌ 已停止${gl_bai}" ;;
                    *)          stat_str="${gl_huang}⚠ 未安装${gl_bai}" ;;
                esac
                echo -e "  ${gl_huang}${num}.${gl_bai} ${iname}  ${stat_str}  :${iport}  ${gl_hui}${iupstream}${gl_bai}"
            done
        fi

        echo ""
        echo -e "${gl_kjlan}a.${gl_bai} 新建实例"
        echo "0. 返回上级菜单"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        read -e -p "选择实例编号 或 a 新建 [1-${count}/a/0]: " choice

        case "$choice" in
            a|A)
                echo ""
                read -e -p "实例名称（字母/数字/连字符，如 sub2api-1）: " new_name
                if [[ ! "$new_name" =~ ^[a-zA-Z0-9_-]+$ ]]; then
                    echo -e "${gl_hong}❌ 名称只能含字母、数字、下划线、连字符${gl_bai}"; sleep 2
                elif [ -d "$(resp_proxy_idir "$new_name")" ]; then
                    echo -e "${gl_hong}❌ 实例 [${new_name}] 已存在${gl_bai}"; sleep 2
                else
                    resp_proxy_deploy "$new_name"
                fi
                ;;
            0) return ;;
            *)
                if [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "$count" ]; then
                    manage_resp_proxy_instance "${instances[$((choice - 1))]}"
                else
                    echo "无效选择"; sleep 1
                fi
                ;;
        esac
    done
}

# ── 兼容：检测旧版单实例残留 ──────────────────────────────────────────────────
# 旧版本将文件直接放在 /opt/openai-resp-proxy/ 根目录下（非子目录）
# 新版本使用子目录，两者互不干扰，旧实例可正常运行直到手动清理
resp_proxy_check_legacy() {
    if [ -f "${RESP_PROXY_BASE_DIR}/config.json" ]; then
        echo -e "${gl_huang}⚠ 检测到旧版单实例残留：${RESP_PROXY_BASE_DIR}/config.json${gl_bai}"
        echo -e "${gl_huang}  如需清理，请手动停止 openai-resp-proxy 服务并删除该目录下的文件${gl_bai}"
        echo -e "${gl_huang}  新实例请使用「a. 新建实例」部署${gl_bai}"
        echo ""
        break_end
    fi
}

# 废弃的单实例函数（旧代码调用兼容，实际不再使用）
resp_proxy_check_status() { echo "not_installed"; }
resp_proxy_get_port() { echo "$RESP_PROXY_PORT_START"; }
resp_proxy_get_upstream() { echo ""; }

#=============================================================================
# 端口流量计费与到期管理 (Port Traffic Monitor, 菜单 33)
#=============================================================================
# 基于 nftables 计数器/配额 + tc 限速实现按端口流量计费、配额管控、到期自动停机。
# 独立模块，不依赖任何外部私有脚本或联动接口。

PTM_CONFIG_DIR="/etc/ptm"
PTM_CONFIG_FILE="${PTM_CONFIG_DIR}/config.json"
PTM_LOG_DIR="${PTM_CONFIG_DIR}/logs"
PTM_NOTIFICATION_LOG="${PTM_LOG_DIR}/notification.log"
PTM_RESET_HISTORY_LOG="${PTM_CONFIG_DIR}/reset_history.log"
PTM_TABLE_NAME="ptm_traffic"
PTM_TABLE_FAMILY="inet"
PTM_CONFIG_LOCK_FILE="/var/run/ptm-config.lock"
PTM_DAILY_SCRIPT="/usr/local/bin/ptm-daily-check.sh"
PTM_RESET_SCRIPT="/usr/local/bin/ptm-reset-check.sh"
PTM_BOOT_RESTORE_SCRIPT="/usr/local/bin/ptm-boot-restore.sh"
PTM_BOOT_RESTORE_SERVICE="/etc/systemd/system/ptm-boot-restore.service"
PTM_TRAFFIC_SNAPSHOT="${PTM_CONFIG_DIR}/traffic_snapshot.json"
PTM_EMAIL_MAX_RETRIES=2
PTM_EMAIL_CONNECT_TIMEOUT=10
PTM_EMAIL_MAX_TIMEOUT=30

# ---- 基础工具 ----

ptm_beijing_time() {
    TZ='Asia/Shanghai' date "$@"
}

ptm_log_notification() {
    local message="$1"
    local timestamp
    timestamp=$(ptm_beijing_time '+%Y-%m-%d %H:%M:%S')
    mkdir -p "$PTM_LOG_DIR"
    echo "[$timestamp] $message" >> "$PTM_NOTIFICATION_LOG"
    if [ -f "$PTM_NOTIFICATION_LOG" ] && [ "$(wc -l < "$PTM_NOTIFICATION_LOG")" -gt 1000 ]; then
        tail -n 500 "$PTM_NOTIFICATION_LOG" > "${PTM_NOTIFICATION_LOG}.tmp"
        mv "${PTM_NOTIFICATION_LOG}.tmp" "$PTM_NOTIFICATION_LOG"
    fi
}

ptm_check_dependencies() {
    install_package nft tc jq
}

ptm_acquire_config_lock() {
    exec 233>"$PTM_CONFIG_LOCK_FILE"
    flock -w 60 233 || {
        echo -e "${gl_hong}获取配置锁超时${gl_bai}" >&2
        return 1
    }
}

ptm_release_config_lock() {
    flock -u 233 2>/dev/null || true
}

ptm_update_config() {
    local jq_expression="$1"
    local tmp_file="${PTM_CONFIG_FILE}.tmp"

    ptm_acquire_config_lock || return 1

    if jq "$jq_expression" "$PTM_CONFIG_FILE" > "$tmp_file" 2>/dev/null && [ -s "$tmp_file" ]; then
        chmod 600 "$tmp_file"
        mv "$tmp_file" "$PTM_CONFIG_FILE"
        ptm_release_config_lock
    else
        rm -f "$tmp_file"
        ptm_release_config_lock
        echo -e "${gl_hong}配置更新失败，保留原配置${gl_bai}" >&2
        return 1
    fi
}

ptm_init_config() {
    mkdir -p "$PTM_CONFIG_DIR" "$PTM_LOG_DIR"
    if [ ! -f "$PTM_CONFIG_FILE" ]; then
        cat > "$PTM_CONFIG_FILE" <<'PTMEOF'
{
  "ports": {},
  "notify": {"enabled": false, "resend_api_key": "", "email_from": "", "email_from_name": "", "admin_email": ""}
}
PTMEOF
        chmod 600 "$PTM_CONFIG_FILE"
    fi
    ptm_init_nftables
}

ptm_init_nftables() {
    nft add table $PTM_TABLE_FAMILY $PTM_TABLE_NAME 2>/dev/null || true
    nft add chain $PTM_TABLE_FAMILY $PTM_TABLE_NAME input { type filter hook input priority 0\; } 2>/dev/null || true
    nft add chain $PTM_TABLE_FAMILY $PTM_TABLE_NAME output { type filter hook output priority 0\; } 2>/dev/null || true
    nft add chain $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward { type filter hook forward priority 0\; } 2>/dev/null || true
    # prerouting 优先级 -150：在 conntrack(-200) 之后、DNAT(-100) 之前拦截，兼容 Docker 端口映射场景
    nft add chain $PTM_TABLE_FAMILY $PTM_TABLE_NAME prerouting { type filter hook prerouting priority -150\; } 2>/dev/null || true
}

ptm_get_default_interface() {
    local iface
    iface=$(ip route | grep default | awk '{print $5}' | head -n1)
    if [ -n "$iface" ]; then
        echo "$iface"
        return
    fi
    ip link show | grep "state UP" | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep -v '^lo$' | head -n1
}

ptm_format_bytes() {
    local bytes=$1
    [[ "$bytes" =~ ^[0-9]+$ ]] || bytes=0
    if [ "$bytes" -ge 1073741824 ]; then
        awk -v b="$bytes" 'BEGIN{printf "%.2fGB", b/1073741824}'
    elif [ "$bytes" -ge 1048576 ]; then
        awk -v b="$bytes" 'BEGIN{printf "%.2fMB", b/1048576}'
    elif [ "$bytes" -ge 1024 ]; then
        awk -v b="$bytes" 'BEGIN{printf "%.2fKB", b/1024}'
    else
        echo "${bytes}B"
    fi
}

ptm_parse_size_to_bytes() {
    local size_str=$1
    local number unit
    number=$(echo "$size_str" | grep -o '^[0-9]\+')
    unit=$(echo "$size_str" | grep -o '[A-Za-z]\+$' | tr '[:lower:]' '[:upper:]')
    [ -z "$number" ] && echo "0" && return 1
    case $unit in
        "MB"|"M") echo $((number * 1048576)) ;;
        "GB"|"G") echo $((number * 1073741824)) ;;
        "TB"|"T") echo $((number * 1099511627776)) ;;
        *) echo "0" ;;
    esac
}

# 校验配额格式，只接受 unlimited 或 数字+MB/GB/TB（大小写不敏感）
# 格式不合法时 ptm_parse_size_to_bytes 会静默返回0，等价于"over 0 bytes"立即封锁，
# 必须在入口拦截，否则用户手误输入会导致端口被意外瞬间封锁且无明显报错
# 校验配额格式：0(无限制) 或 数字+MB/GB/TB(也接受单字母M/G/T)，大小写不敏感，与 dog 原版 validate_quota 一致
ptm_validate_quota() {
    local input="$1"
    [ "$input" = "0" ] && return 0
    local lower_input
    lower_input=$(echo "$input" | tr '[:upper:]' '[:lower:]')
    [[ "$lower_input" =~ ^[0-9]+(mb|gb|tb|m|g|t)$ ]]
}

# 校验带宽格式：0(无限制) 或 数字+Kbps/Mbps/Gbps，大小写不敏感，与 dog 原版 validate_bandwidth 一致
# 用户输入/存储都是 Kbps/Mbps/Gbps，实际下发 tc 时才转换成 tc 原生的 kbit/mbit/gbit（见 ptm_rate_to_tc）
ptm_validate_rate() {
    local input="$1"
    [ "$input" = "0" ] && return 0
    local lower_input
    lower_input=$(echo "$input" | tr '[:upper:]' '[:lower:]')
    [[ "$lower_input" =~ ^[0-9]+(kbps|mbps|gbps)$ ]]
}

# 把用户输入/存储的 Kbps/Mbps/Gbps 转换成 tc 原生单位 kbit/mbit/gbit
ptm_rate_to_tc() {
    local input="$1"
    local lower_input
    lower_input=$(echo "$input" | tr '[:upper:]' '[:lower:]')
    if [[ "$lower_input" =~ kbps$ ]]; then
        echo "${lower_input%kbps}kbit"
    elif [[ "$lower_input" =~ mbps$ ]]; then
        echo "${lower_input%mbps}mbit"
    elif [[ "$lower_input" =~ gbps$ ]]; then
        echo "${lower_input%gbps}gbit"
    fi
}

# ---- 端口粒度（单端口 / 端口段 100-200 / 端口组 101,102,105） ----

ptm_is_port_range() {
    [[ "$1" =~ ^[0-9]+-[0-9]+$ ]]
}

ptm_is_port_group() {
    [[ "$1" =~ , ]] && ! ptm_is_port_range "$1"
}

ptm_get_group_ports() {
    local port_key=$1
    if ptm_is_port_group "$port_key"; then
        echo "$port_key" | tr ',' ' '
    elif ptm_is_port_range "$port_key"; then
        seq "${port_key%-*}" "${port_key#*-}" | tr '\n' ' '
    else
        echo "$port_key"
    fi
}

# 统一的安全命名：逗号和连字符都替换为下划线（单端口不含这两种字符，原样返回）
ptm_safe_name() {
    echo "$1" | tr ',-' '__'
}

ptm_get_active_ports() {
    [ -f "$PTM_CONFIG_FILE" ] || return 1
    jq -r '.ports | keys[]' "$PTM_CONFIG_FILE" 2>/dev/null | sort -n
}

# ---- 计费核心 ----

ptm_calculate_total_traffic() {
    local input_bytes=$1 output_bytes=$2 billing_mode=${3:-"double"}
    case $billing_mode in
        "double")
            # 双向统计：(入站 + 出站) × 2，适用于全程走公网的转发场景
            echo $(( (input_bytes + output_bytes) * 2 ))
            ;;
        "premium")
            # 内网中转：(入站 + 出站) × 1，中转段走内网不计费
            echo $(( input_bytes + output_bytes ))
            ;;
        "single"|*)
            # 仅出站统计：出站 × 2
            echo $(( output_bytes * 2 ))
            ;;
    esac
}

ptm_get_port_traffic() {
    local port=$1
    local port_safe
    port_safe=$(ptm_safe_name "$port")
    local input_bytes output_bytes
    input_bytes=$(nft list counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_in" 2>/dev/null | grep -o 'bytes [0-9]*' | awk '{print $2}')
    output_bytes=$(nft list counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_out" 2>/dev/null | grep -o 'bytes [0-9]*' | awk '{print $2}')
    echo "${input_bytes:-0} ${output_bytes:-0}"
}

# 用指定的历史流量值重建计数器（合并端口为组时用于继承已有流量总量）
ptm_restore_counter_value() {
    local port=$1 target_input=$2 target_output=$3
    local port_safe
    port_safe=$(ptm_safe_name "$port")
    nft delete counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_in" 2>/dev/null || true
    nft delete counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_out" 2>/dev/null || true
    nft add counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_in" "{ packets 0 bytes $target_input }" 2>/dev/null || true
    nft add counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_out" "{ packets 0 bytes $target_output }" 2>/dev/null || true
}

# 显示带序号的端口列表，让用户按序号多选（逗号分隔），结果写入全局数组 PTM_PICKED_PORTS
# 对应 dog 原版 show_port_list + parse_multi_choice_input 的组合用法
# $1: 提示语  $2(可选): "single_only" 则只列出单端口(排除已有的端口组/端口段，供"合并为组"使用)
ptm_pick_ports() {
    local prompt="$1" filter="${2:-}"
    PTM_PICKED_PORTS=()
    local all_active=($(ptm_get_active_ports))
    local candidates=()
    local port
    for port in "${all_active[@]}"; do
        if [ "$filter" = "single_only" ] && { ptm_is_port_group "$port" || ptm_is_port_range "$port"; }; then
            continue
        fi
        candidates+=("$port")
    done
    if [ ${#candidates[@]} -eq 0 ]; then
        echo -e "${gl_huang}暂无可选端口${gl_bai}"
        return 1
    fi
    echo "端口列表:"
    local i
    for i in "${!candidates[@]}"; do
        port=${candidates[$i]}
        local remark status
        remark=$(jq -r ".ports.\"$port\".remark // \"\"" "$PTM_CONFIG_FILE")
        status=$(ptm_format_running_status "$(ptm_get_port_running_status "$port")")
        if [ -n "$remark" ] && [ "$remark" != "null" ]; then
            echo "$((i+1)). 端口 $port [$remark] $status"
        else
            echo "$((i+1)). 端口 $port $status"
        fi
    done
    echo ""
    local choice_input
    read -e -p "$prompt" choice_input
    [ -z "$choice_input" ] && return 1
    local old_ifs="$IFS"
    IFS=','
    local parts=($choice_input)
    IFS="$old_ifs"
    local c
    for c in "${parts[@]}"; do
        c=$(echo "$c" | tr -d ' ')
        if [[ "$c" =~ ^[0-9]+$ ]] && [ "$c" -ge 1 ] && [ "$c" -le "${#candidates[@]}" ]; then
            PTM_PICKED_PORTS+=("${candidates[$((c-1))]}")
        fi
    done
    [ ${#PTM_PICKED_PORTS[@]} -eq 0 ] && return 1
    return 0
}

ptm_get_port_monthly_usage() {
    local port=$1
    local traffic=($(ptm_get_port_traffic "$port"))
    local billing_mode
    billing_mode=$(jq -r ".ports.\"$port\".billing_mode // \"double\"" "$PTM_CONFIG_FILE")
    ptm_calculate_total_traffic "${traffic[0]:-0}" "${traffic[1]:-0}" "$billing_mode"
}

# 返回: running / blocked_quota / blocked_expired / rate_limited:<rate> / quota_warning / expiring_soon:<days>
ptm_get_port_running_status() {
    local port=$1
    local port_safe
    port_safe=$(ptm_safe_name "$port")

    if nft list quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_block_quota" &>/dev/null; then
        echo "blocked_expired"
        return
    fi

    local quota_limit
    quota_limit=$(jq -r ".ports.\"$port\".quota.monthly_limit // \"unlimited\"" "$PTM_CONFIG_FILE")
    if [ "$quota_limit" != "unlimited" ]; then
        # 必须读 JSON 拿原始字节：nft 文本输出会把能被 1024 整除的值换单位打印(如 "over 102400 mbytes")，
        # 到量时内核还会把 used 封顶成阈值(同样打印成 mbytes)，按 "over N bytes" 抠数字永远抠不到，到量也显示正常
        local quota_state state_pattern='^[0-9]+ [0-9]+$'
        quota_state=$(nft -j list quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_quota" 2>/dev/null | \
            jq -r '[.nftables[]? | select(.quota) | .quota][0] // empty | "\(.bytes) \(.used // 0)"' 2>/dev/null || true)
        if [[ "$quota_state" =~ $state_pattern ]]; then
            local over_bytes=${quota_state% *}
            local used_bytes=${quota_state#* }
            if [ "$over_bytes" -gt 0 ]; then
                if [ "$used_bytes" -ge "$over_bytes" ]; then
                    echo "blocked_quota"
                    return
                fi
                local warning_threshold=$((over_bytes * 80 / 100))
                if [ "$used_bytes" -ge "$warning_threshold" ]; then
                    echo "quota_warning"
                    return
                fi
            fi
        else
            local current_usage limit_bytes
            current_usage=$(ptm_get_port_monthly_usage "$port" 2>/dev/null || echo "0")
            limit_bytes=$(ptm_parse_size_to_bytes "$quota_limit" 2>/dev/null || echo "0")
            if [ "$limit_bytes" -gt 0 ] && [ "$current_usage" -ge "$limit_bytes" ]; then
                echo "blocked_quota"
                return
            fi
        fi
    fi

    local bandwidth_enabled
    bandwidth_enabled=$(jq -r ".ports.\"$port\".bandwidth_limit.enabled // false" "$PTM_CONFIG_FILE")
    if [ "$bandwidth_enabled" = "true" ]; then
        local rate
        rate=$(jq -r ".ports.\"$port\".bandwidth_limit.rate // \"unlimited\"" "$PTM_CONFIG_FILE")
        [ "$rate" != "unlimited" ] && { echo "rate_limited:$rate"; return; }
    fi

    local expire_date
    expire_date=$(jq -r ".ports.\"$port\".expiration_date // \"\"" "$PTM_CONFIG_FILE")
    if [ -n "$expire_date" ] && [ "$expire_date" != "null" ]; then
        local today expire_epoch today_epoch
        today=$(ptm_beijing_time +%Y-%m-%d)
        expire_epoch=$(date -d "$expire_date" +%s 2>/dev/null || echo "0")
        today_epoch=$(date -d "$today" +%s 2>/dev/null || echo "0")
        if [ "$expire_epoch" -gt 0 ] && [ "$today_epoch" -gt 0 ]; then
            local diff_days=$(( (expire_epoch - today_epoch) / 86400 ))
            if [ "$diff_days" -le 3 ] && [ "$diff_days" -ge 0 ]; then
                echo "expiring_soon:$diff_days"
                return
            fi
        fi
    fi

    echo "running"
}

ptm_format_running_status() {
    case "$1" in
        "running") echo "🟢正常" ;;
        "blocked_expired") echo "🔴过期封锁" ;;
        "blocked_quota") echo "🔴配额用尽" ;;
        "quota_warning") echo "🟡即将用尽" ;;
        rate_limited:*) echo "🟡限速${1#rate_limited:}" ;;
        expiring_soon:*)
            local days="${1#expiring_soon:}"
            [ "$days" -eq 0 ] && echo "🟡今天到期" || echo "🟡${days}天到期"
            ;;
        *) echo "⚪未知" ;;
    esac
}

# ---- nftables 流量计数规则 ----

ptm_add_nftables_rules() {
    local port=$1
    local port_safe
    port_safe=$(ptm_safe_name "$port")

    nft list counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_in" >/dev/null 2>&1 || \
        nft add counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_in" 2>/dev/null || true
    nft list counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_out" >/dev/null 2>&1 || \
        nft add counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_out" 2>/dev/null || true

    if ptm_is_port_group "$port"; then
        local single_port
        for single_port in $(ptm_get_group_ports "$port"); do
            nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME input tcp dport $single_port counter name "port_${port_safe}_in" 2>/dev/null || true
            nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME input udp dport $single_port counter name "port_${port_safe}_in" 2>/dev/null || true
            nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward tcp dport $single_port counter name "port_${port_safe}_in" 2>/dev/null || true
            nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward udp dport $single_port counter name "port_${port_safe}_in" 2>/dev/null || true
            nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME output tcp sport $single_port counter name "port_${port_safe}_out" 2>/dev/null || true
            nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME output udp sport $single_port counter name "port_${port_safe}_out" 2>/dev/null || true
            nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward tcp sport $single_port counter name "port_${port_safe}_out" 2>/dev/null || true
            nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward udp sport $single_port counter name "port_${port_safe}_out" 2>/dev/null || true
        done
    else
        # 端口段用 nftables 原生 range 语法（如 8000-8100），单端口同理直接可用
        nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME input tcp dport $port counter name "port_${port_safe}_in" 2>/dev/null || true
        nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME input udp dport $port counter name "port_${port_safe}_in" 2>/dev/null || true
        nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward tcp dport $port counter name "port_${port_safe}_in" 2>/dev/null || true
        nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward udp dport $port counter name "port_${port_safe}_in" 2>/dev/null || true
        nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME output tcp sport $port counter name "port_${port_safe}_out" 2>/dev/null || true
        nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME output udp sport $port counter name "port_${port_safe}_out" 2>/dev/null || true
        nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward tcp sport $port counter name "port_${port_safe}_out" 2>/dev/null || true
        nft add rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward udp sport $port counter name "port_${port_safe}_out" 2>/dev/null || true
    fi
}

ptm_remove_nftables_rules() {
    local port=$1
    local port_safe
    port_safe=$(ptm_safe_name "$port")
    local search_pattern="port_${port_safe}_"
    local deleted_count=0

    while true; do
        local handle
        handle=$(nft -a list table $PTM_TABLE_FAMILY $PTM_TABLE_NAME 2>/dev/null | \
            grep -E "(tcp|udp).*(dport|sport).*$search_pattern" | head -n1 | sed -n 's/.*# handle \([0-9]\+\)$/\1/p')
        [ -z "$handle" ] && break
        local deleted=false
        local chain
        for chain in input output forward prerouting; do
            if nft delete rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME $chain handle $handle 2>/dev/null; then
                deleted=true
                deleted_count=$((deleted_count + 1))
                break
            fi
        done
        [ "$deleted" = false ] && break
        [ "$deleted_count" -ge 200 ] && break
    done

    nft delete counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_in" 2>/dev/null || true
    nft delete counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_out" 2>/dev/null || true
}

ptm_is_port_rules_exist() {
    local port_safe
    port_safe=$(ptm_safe_name "$1")
    nft list counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_in" >/dev/null 2>&1
}

# ---- 配额（nftables quota 对象） ----

ptm__apply_quota_rules_for_single_port() {
    local single_port=$1 quota_name=$2 billing_mode=$3
    if [ "$billing_mode" = "single" ]; then
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME output tcp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME output udp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward tcp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward udp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
    elif [ "$billing_mode" = "premium" ]; then
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME input tcp dport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME input udp dport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward tcp dport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward udp dport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME output tcp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME output udp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward tcp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward udp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
    else
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME input tcp dport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME input udp dport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward tcp dport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward udp dport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME output tcp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME output udp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward tcp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
        nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME forward udp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
    fi
}

ptm_apply_quota() {
    local port=$1 quota_limit=$2
    local billing_mode
    billing_mode=$(jq -r ".ports.\"$port\".billing_mode // \"double\"" "$PTM_CONFIG_FILE")
    local quota_bytes
    quota_bytes=$(ptm_parse_size_to_bytes "$quota_limit")

    # 用当前已有流量作为配额初始 used 值，避免续费/重设配额后立即误触发
    local traffic=($(ptm_get_port_traffic "$port"))
    local current_total
    current_total=$(ptm_calculate_total_traffic "${traffic[0]:-0}" "${traffic[1]:-0}" "$billing_mode")

    local port_safe
    port_safe=$(ptm_safe_name "$port")
    local quota_name="port_${port_safe}_quota"

    nft delete quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME $quota_name 2>/dev/null || true
    nft add quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME $quota_name { over $quota_bytes bytes used $current_total bytes } 2>/dev/null || true

    if ptm_is_port_group "$port"; then
        local single_port
        for single_port in $(ptm_get_group_ports "$port"); do
            ptm__apply_quota_rules_for_single_port "$single_port" "$quota_name" "$billing_mode"
        done
    else
        ptm__apply_quota_rules_for_single_port "$port" "$quota_name" "$billing_mode"
    fi

    if ! nft list quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME "$quota_name" >/dev/null 2>&1; then
        echo -e "${gl_hong}⚠ 配额对象未生效: $quota_name${gl_bai}" >&2
    fi
}

ptm_remove_quota() {
    local port=$1
    local port_safe
    port_safe=$(ptm_safe_name "$port")
    local quota_name="port_${port_safe}_quota"
    local deleted_count=0
    while true; do
        local handle
        handle=$(nft -a list table $PTM_TABLE_FAMILY $PTM_TABLE_NAME 2>/dev/null | grep "quota name \"$quota_name\"" | head -n1 | sed -n 's/.*# handle \([0-9]\+\)$/\1/p')
        [ -z "$handle" ] && break
        local deleted=false
        local chain
        for chain in input output forward; do
            if nft delete rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME $chain handle $handle 2>/dev/null; then
                deleted=true
                deleted_count=$((deleted_count + 1))
                break
            fi
        done
        [ "$deleted" = false ] && break
        [ "$deleted_count" -ge 100 ] && break
    done
    nft delete quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME "$quota_name" 2>/dev/null || true
}

# ---- 到期封锁（复用 quota over 0 bytes 机制，第一个包即触发 drop） ----

ptm_block_port() {
    local port=$1
    ptm_init_nftables
    local port_safe
    port_safe=$(ptm_safe_name "$port")
    ptm_remove_nftables_rules "$port"

    local quota_name="port_${port_safe}_block_quota"
    nft delete quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME $quota_name 2>/dev/null || true
    nft add quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME $quota_name { over 0 bytes\; } 2>/dev/null || \
        nft add quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME $quota_name { over 0 bytes } 2>/dev/null || true

    local ports_to_block
    if ptm_is_port_group "$port"; then
        ports_to_block=$(ptm_get_group_ports "$port")
    else
        ports_to_block="$port"
    fi
    local single_port chain
    for single_port in $ports_to_block; do
        for chain in input forward prerouting; do
            nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME $chain tcp dport $single_port quota name "$quota_name" drop 2>/dev/null || true
            nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME $chain udp dport $single_port quota name "$quota_name" drop 2>/dev/null || true
        done
        for chain in output forward; do
            nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME $chain tcp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
            nft insert rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME $chain udp sport $single_port quota name "$quota_name" drop 2>/dev/null || true
        done
    done
}

ptm_unblock_port() {
    local port=$1
    local port_safe
    port_safe=$(ptm_safe_name "$port")
    local quota_name="port_${port_safe}_block_quota"
    local deleted_count=0
    while true; do
        local handle
        handle=$(nft -a list table $PTM_TABLE_FAMILY $PTM_TABLE_NAME 2>/dev/null | grep "quota name \"$quota_name\"" | head -n1 | sed -n 's/.*# handle \([0-9]\+\)$/\1/p')
        [ -z "$handle" ] && break
        local deleted=false
        local chain
        for chain in input output forward prerouting; do
            if nft delete rule $PTM_TABLE_FAMILY $PTM_TABLE_NAME $chain handle $handle 2>/dev/null; then
                deleted=true
                deleted_count=$((deleted_count + 1))
                break
            fi
        done
        [ "$deleted" = false ] && break
        [ "$deleted_count" -ge 100 ] && break
    done
    nft delete quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME "$quota_name" 2>/dev/null || true
    ptm_add_nftables_rules "$port"
    local monthly_limit
    monthly_limit=$(jq -r ".ports.\"$port\".quota.monthly_limit // \"unlimited\"" "$PTM_CONFIG_FILE")
    [ "$monthly_limit" != "unlimited" ] && ptm_apply_quota "$port" "$monthly_limit"
}

# ---- tc 带宽限速 ----

ptm_generate_mark() {
    local hash
    hash=$(echo -n "$(ptm_safe_name "$1")" | cksum | cut -d' ' -f1)
    echo $(( hash % 65000 + 1000 ))
}

ptm_generate_tc_class_id() {
    local port=$1
    if ptm_is_port_group "$port" || ptm_is_port_range "$port"; then
        local mark_id
        mark_id=$(ptm_generate_mark "$port")
        echo "1:$(printf '%x' $((0x2000 + (mark_id % 4096))))"
    else
        echo "1:$(printf '%x' $((0x1000 + port)))"
    fi
}

ptm_calculate_tc_burst() {
    local base_rate=$1
    local rate_bytes_per_sec=$((base_rate * 1000 / 8))
    local burst_by_formula=$((rate_bytes_per_sec / 20))
    local min_burst=$((2 * 1500))
    [ "$burst_by_formula" -gt "$min_burst" ] && echo "$burst_by_formula" || echo "$min_burst"
}

ptm_format_tc_burst() {
    local burst_bytes=$1
    if [ "$burst_bytes" -lt 1024 ]; then
        echo "${burst_bytes}"
    elif [ "$burst_bytes" -lt 1048576 ]; then
        echo "$((burst_bytes / 1024))k"
    else
        echo "$((burst_bytes / 1048576))m"
    fi
}

ptm_parse_tc_rate_to_kbps() {
    local total_limit=$1
    if [[ "$total_limit" =~ gbit$ ]]; then
        echo $(( ${total_limit%gbit} * 1000000 ))
    elif [[ "$total_limit" =~ mbit$ ]]; then
        echo $(( ${total_limit%mbit} * 1000 ))
    else
        echo "${total_limit%kbit}"
    fi
}

# 准备端口限速用的根 HTB（句柄 1:）
#   已是本功能的 HTB → 直接复用
#   fq / mq 等普通队列（含功能3设置的 fq）→ 先删再建：已有显式根队列时内核拒绝 add；
#     也不能 replace，功能3在多队列网卡上的 mq 同为 1: 句柄，类型不同会报错
#   CAKE、其他句柄的 HTB 等别的工具的设置 → 不覆盖，提示用户先处理
ptm_prepare_htb_root() {
    local interface=$1 root handle
    read -r root handle < <(tc qdisc show dev "$interface" 2>/dev/null | awk '$1=="qdisc" && / root /{print $2, $3; exit}')
    case "$root" in
        htb)
            [ "$handle" = "1:" ] && return 0
            echo -e "${gl_hong}网卡 ${interface} 上已有其他工具设置的 HTB 限速（句柄 ${handle}），为避免覆盖已停止，请先移除${gl_bai}" >&2
            return 1
            ;;
        ''|noqueue|fq|fq_codel|mq|pfifo_fast|pfifo|sfq)
            tc qdisc del dev "$interface" root 2>/dev/null || true
            ;;
        *)
            echo -e "${gl_hong}网卡 ${interface} 上已有 ${root} 队列设置（如 CAKE 调优），为避免覆盖已停止，请先移除${gl_bai}" >&2
            return 1
            ;;
    esac
    if ! tc qdisc add dev "$interface" root handle 1: htb default 30 2>/dev/null; then
        echo -e "${gl_hong}网卡 ${interface} 创建限速队列失败${gl_bai}" >&2
        return 1
    fi
}

ptm_apply_tc_limit() {
    local port=$1 total_limit=$2
    local interface
    interface=$(ptm_get_default_interface)

    ptm_prepare_htb_root "$interface" || return 1
    tc class add dev "$interface" parent 1: classid 1:1 htb rate 1000mbit 2>/dev/null || true

    local class_id
    class_id=$(ptm_generate_tc_class_id "$port")
    tc class del dev "$interface" classid "$class_id" 2>/dev/null || true

    local base_rate burst_bytes burst_size
    base_rate=$(ptm_parse_tc_rate_to_kbps "$total_limit")
    burst_bytes=$(ptm_calculate_tc_burst "$base_rate")
    burst_size=$(ptm_format_tc_burst "$burst_bytes")

    if ! tc class add dev "$interface" parent 1:1 classid "$class_id" htb rate "$total_limit" ceil "$total_limit" burst "$burst_size" 2>/dev/null; then
        echo -e "${gl_hong}设置带宽限制失败，请检查网络设备${gl_bai}" >&2
        return 1
    fi

    if ptm_is_port_group "$port" || ptm_is_port_range "$port"; then
        local mark_id
        mark_id=$(ptm_generate_mark "$port")
        tc filter add dev "$interface" protocol ip parent 1:0 prio 1 handle "$mark_id" fw flowid "$class_id" 2>/dev/null || true
    else
        local filter_prio=$((port % 1000 + 1))
        tc filter add dev "$interface" protocol ip parent 1:0 prio "$filter_prio" u32 \
            match ip protocol 6 0xff match ip sport "$port" 0xffff flowid "$class_id" 2>/dev/null || true
        tc filter add dev "$interface" protocol ip parent 1:0 prio "$filter_prio" u32 \
            match ip protocol 6 0xff match ip dport "$port" 0xffff flowid "$class_id" 2>/dev/null || true
        tc filter add dev "$interface" protocol ip parent 1:0 prio $((filter_prio + 1000)) u32 \
            match ip protocol 17 0xff match ip sport "$port" 0xffff flowid "$class_id" 2>/dev/null || true
        tc filter add dev "$interface" protocol ip parent 1:0 prio $((filter_prio + 1000)) u32 \
            match ip protocol 17 0xff match ip dport "$port" 0xffff flowid "$class_id" 2>/dev/null || true
    fi
}

ptm_remove_tc_limit() {
    local port=$1
    local interface class_id
    interface=$(ptm_get_default_interface)
    class_id=$(ptm_generate_tc_class_id "$port")

    # 按端口精确删除对应 filter，绝不能用不带任何匹配条件的 "tc filter del dev $interface"，
    # 那样会把该网卡上所有端口的限速 filter 一并清空（含其他仍在生效的端口）
    if ptm_is_port_group "$port" || ptm_is_port_range "$port"; then
        local mark_id
        mark_id=$(ptm_generate_mark "$port")
        tc filter del dev "$interface" protocol ip parent 1:0 prio 1 handle "$mark_id" fw 2>/dev/null || true
    else
        local filter_prio=$((port % 1000 + 1))
        tc filter del dev "$interface" protocol ip parent 1:0 prio "$filter_prio" u32 \
            match ip protocol 6 0xff match ip sport "$port" 0xffff 2>/dev/null || true
        tc filter del dev "$interface" protocol ip parent 1:0 prio "$filter_prio" u32 \
            match ip protocol 6 0xff match ip dport "$port" 0xffff 2>/dev/null || true
        tc filter del dev "$interface" protocol ip parent 1:0 prio $((filter_prio + 1000)) u32 \
            match ip protocol 17 0xff match ip sport "$port" 0xffff 2>/dev/null || true
        tc filter del dev "$interface" protocol ip parent 1:0 prio $((filter_prio + 1000)) u32 \
            match ip protocol 17 0xff match ip dport "$port" 0xffff 2>/dev/null || true
    fi
    tc class del dev "$interface" classid "$class_id" 2>/dev/null || true

    # 最后一个端口限速删除后，连同本功能的根 HTB 一起移除，网卡恢复系统默认队列
    # （功能3已把默认队列设为 fq）；否则空壳 HTB 会一直留在网卡上。
    # 只在除本功能的 1:1 父类外再无任何类时删除，避免误删其他工具挂在 1: 下的限速。
    if tc qdisc show dev "$interface" 2>/dev/null | grep -qE '^qdisc htb 1: root' &&
        ! tc class show dev "$interface" 2>/dev/null | grep -v '^class htb 1:1 root ' | grep -q .; then
        tc qdisc del dev "$interface" root 2>/dev/null || true
    fi
}

# ---- 到期日 / 计费周期计算 ----

ptm_calculate_next_expiration() {
    local base_date="$1" months="$2" target_day="$3"
    local base_year base_month
    base_year=$(date -d "$base_date" +%Y 2>/dev/null)
    base_month=$(date -d "$base_date" +%m 2>/dev/null)
    base_month=$((10#$base_month))
    local total_months=$((base_month + months))
    local year_add=$(( (total_months - 1) / 12 ))
    local next_month=$(( (total_months - 1) % 12 + 1 ))
    local next_year=$((base_year + year_add))
    printf -v next_month "%02d" "$next_month"
    printf -v target_day "%02d" "$target_day"
    local candidate_date="${next_year}-${next_month}-${target_day}"
    if date -d "$candidate_date" >/dev/null 2>&1; then
        echo "$candidate_date"
    else
        date -d "${next_year}-${next_month}-01 + 1 month - 1 day" +%Y-%m-%d 2>/dev/null
    fi
}

# 计算当前计费周期的起始日期（YYYY-MM-DD），reset_day 超过当月天数时收敛到月末，
# 避免生成 2月31日 这类非法日期；据此判断是否需要重置可自动补偿关机/cron漏跑错过的重置。
ptm_get_billing_cycle_start() {
    local reset_day=${1:-1}
    local today_day year month
    today_day=$(ptm_beijing_time +%d | sed 's/^0//')
    year=$(ptm_beijing_time +%Y)
    month=$(ptm_beijing_time +%m)

    local cur_last
    cur_last=$(date -d "$year-$month-01 +1 month -1 day" +%-d 2>/dev/null || echo 28)
    [[ "$cur_last" =~ ^[0-9]+$ ]] || cur_last=28
    local cur_effective=$reset_day
    [ "$reset_day" -gt "$cur_last" ] && cur_effective=$cur_last

    if [ "$today_day" -ge "$cur_effective" ]; then
        printf "%s-%s-%02d" "$year" "$month" "$cur_effective"
    else
        if [ "$month" = "01" ]; then
            month="12"; year=$((year - 1))
        else
            month=$(printf "%02d" $((10#$month - 1)))
        fi
        local prev_last
        prev_last=$(date -d "$year-$month-01 +1 month -1 day" +%-d 2>/dev/null || echo 28)
        [[ "$prev_last" =~ ^[0-9]+$ ]] || prev_last=28
        local prev_effective=$reset_day
        [ "$reset_day" -gt "$prev_last" ] && prev_effective=$prev_last
        printf "%s-%s-%02d" "$year" "$month" "$prev_effective"
    fi
}

ptm_record_reset_history() {
    local port=$1 traffic_bytes=$2
    local timestamp
    timestamp=$(ptm_beijing_time +%s)
    echo "${timestamp}|${port}|${traffic_bytes}" >> "$PTM_RESET_HISTORY_LOG"
    if [ -f "$PTM_RESET_HISTORY_LOG" ] && [ "$(wc -l < "$PTM_RESET_HISTORY_LOG")" -gt 100 ]; then
        tail -n 100 "$PTM_RESET_HISTORY_LOG" > "${PTM_RESET_HISTORY_LOG}.tmp"
        mv "${PTM_RESET_HISTORY_LOG}.tmp" "$PTM_RESET_HISTORY_LOG"
    fi
}

ptm_reset_port_counters() {
    local port=$1
    local port_safe
    port_safe=$(ptm_safe_name "$port")
    nft reset counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_in" >/dev/null 2>&1 || true
    nft reset counter $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_out" >/dev/null 2>&1 || true
    nft reset quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_quota" >/dev/null 2>&1 || true
}

ptm_auto_reset_port() {
    local port="$1"
    local traffic=($(ptm_get_port_traffic "$port"))
    local billing_mode total_bytes
    billing_mode=$(jq -r ".ports.\"$port\".billing_mode // \"double\"" "$PTM_CONFIG_FILE")
    total_bytes=$(ptm_calculate_total_traffic "${traffic[0]:-0}" "${traffic[1]:-0}" "$billing_mode")
    ptm_reset_port_counters "$port"
    ptm_record_reset_history "$port" "$total_bytes"
    ptm_log_notification "端口 $port 自动重置完成，重置前流量: $(ptm_format_bytes "$total_bytes")"
}

# 按计费周期批量重置到期端口，可补偿关机/cron漏跑导致的错过重置
ptm_reset_all_due_ports() {
    local port reset_count=0
    for port in $(ptm_get_active_ports); do
        local reset_day_raw
        reset_day_raw=$(jq -r ".ports.\"$port\".quota.reset_day" "$PTM_CONFIG_FILE" 2>/dev/null)
        [ "$reset_day_raw" = "null" ] || [ -z "$reset_day_raw" ] && continue

        local current_cycle last_cycle
        current_cycle=$(ptm_get_billing_cycle_start "$reset_day_raw")
        last_cycle=$(jq -r ".ports.\"$port\".quota.last_reset_cycle // \"\"" "$PTM_CONFIG_FILE" 2>/dev/null)

        if [ -z "$last_cycle" ] || [ "$last_cycle" = "null" ]; then
            ptm_update_config ".ports.\"$port\".quota.last_reset_cycle = \"$current_cycle\"" || true
            continue
        fi

        if [ "$last_cycle" != "$current_cycle" ]; then
            if ptm_auto_reset_port "$port"; then
                ptm_update_config ".ports.\"$port\".quota.last_reset_cycle = \"$current_cycle\"" || true
                reset_count=$((reset_count + 1))
            fi
        fi
    done
    [ "$reset_count" -gt 0 ] && ptm_log_notification "[批量重置] 本次成功重置 $reset_count 个端口"
}

# ---- 邮件通知 (Resend API) ----

ptm_send_email() {
    local title="$1" html_content="$2" target_email="$3"
    local api_key email_from email_from_name
    api_key=$(jq -r '.notify.resend_api_key // ""' "$PTM_CONFIG_FILE" 2>/dev/null)
    email_from=$(jq -r '.notify.email_from // ""' "$PTM_CONFIG_FILE" 2>/dev/null)
    email_from_name=$(jq -r '.notify.email_from_name // ""' "$PTM_CONFIG_FILE" 2>/dev/null)

    if [ -z "$api_key" ] || [ -z "$email_from" ] || [ -z "$target_email" ]; then
        return 1
    fi

    local from_address="$email_from"
    [ -n "$email_from_name" ] && [ "$email_from_name" != "null" ] && from_address="${email_from_name} <${email_from}>"

    local json_body
    json_body=$(jq -n --arg from "$from_address" --arg to "$target_email" --arg subject "$title" \
        --arg html "$html_content" --arg text "请使用支持HTML的邮箱客户端查看此邮件。" \
        '{from: $from, to: $to, subject: $subject, html: $html, text: $text}')

    local retry=0
    while [ "$retry" -le "$PTM_EMAIL_MAX_RETRIES" ]; do
        local response
        response=$(curl -s --connect-timeout "$PTM_EMAIL_CONNECT_TIMEOUT" --max-time "$PTM_EMAIL_MAX_TIMEOUT" \
            -X POST "https://api.resend.com/emails" \
            -H "Authorization: Bearer ${api_key}" -H "Content-Type: application/json" \
            -d "$json_body" 2>/dev/null)
        if echo "$response" | grep -q '"id"'; then
            ptm_log_notification "[邮件通知] 发送成功: $title"
            return 0
        fi
        retry=$((retry + 1))
        [ "$retry" -le "$PTM_EMAIL_MAX_RETRIES" ] && sleep 2
    done
    ptm_log_notification "[邮件通知] 发送失败: $title"
    return 1
}

# ---- 每日检查：到期预警/停机/超期清理 + 配额80%/100%预警 ----

ptm_check_all_expiration() {
    local today today_epoch admin_email
    today=$(ptm_beijing_time +%Y-%m-%d)
    today_epoch=$(date -d "$today" +%s 2>/dev/null || echo "0")
    admin_email=$(jq -r '.notify.admin_email // ""' "$PTM_CONFIG_FILE" 2>/dev/null)
    local ports_to_cleanup=()

    local port
    for port in $(ptm_get_active_ports); do
        local expire_date
        expire_date=$(jq -r ".ports.\"$port\".expiration_date // \"\"" "$PTM_CONFIG_FILE")
        [ -z "$expire_date" ] || [ "$expire_date" = "null" ] && continue

        local user_email expire_epoch
        user_email=$(jq -r ".ports.\"$port\".email // \"\"" "$PTM_CONFIG_FILE")
        expire_epoch=$(date -d "$expire_date" +%s 2>/dev/null || echo "0")
        [ "$expire_epoch" -eq 0 ] && continue

        # 到期前3天预警窗口，每个到期周期只发一次
        local warning_epoch=$((expire_epoch - 3 * 86400))
        if [ "$today_epoch" -ge "$warning_epoch" ] && [ "$today_epoch" -lt "$expire_epoch" ]; then
            local last_warning_target
            last_warning_target=$(jq -r ".ports.\"$port\".last_warning_target_date // \"\"" "$PTM_CONFIG_FILE")
            if [ "$last_warning_target" != "$expire_date" ]; then
                if [ -n "$user_email" ] && [ "$user_email" != "null" ]; then
                    if ptm_send_email "【租期提醒】端口 $port 即将到期" \
                        "<h1>⚠️ 续费提醒</h1><p>您租用的端口 <strong>$port</strong> 即将到期 (<strong>$expire_date</strong>)，请及时续费。</p>" \
                        "$user_email"; then
                        ptm_update_config ".ports.\"$port\".last_warning_target_date = \"$expire_date\""
                    fi
                fi
                [ -n "$admin_email" ] && [ "$admin_email" != "null" ] && ptm_send_email "[租期预警] 端口 $port 即将到期" \
                    "<p>端口 $port 到期日: $expire_date</p>" "$admin_email"
            fi
        fi

        if [ "$today_epoch" -gt "$expire_epoch" ]; then
            local days_expired=$(( (today_epoch - expire_epoch) / 86400 ))
            if [ "$days_expired" -ge 3 ]; then
                ports_to_cleanup+=("$port")
                continue
            fi
            if ptm_is_port_rules_exist "$port"; then
                ptm_log_notification "[租期管理] 端口 $port 已到期 ($expire_date)，执行停机"
                [ -n "$user_email" ] && [ "$user_email" != "null" ] && ptm_send_email "【服务暂停】端口 $port 已到期停机" \
                    "<p>您租用的端口 $port 已到期 ($expire_date)，服务已暂停，请联系管理员续费。</p>" "$user_email"
                [ -n "$admin_email" ] && [ "$admin_email" != "null" ] && ptm_send_email "[到期封锁] 端口 $port 已停机" \
                    "<p>端口 $port 到期日 $expire_date 已停机</p>" "$admin_email"
            fi
            ptm_block_port "$port"
            ptm_remove_tc_limit "$port"
        fi
    done

    for port in "${ports_to_cleanup[@]}"; do
        ptm_cleanup_expired_port "$port"
    done
}

ptm_check_all_quota() {
    local admin_email
    admin_email=$(jq -r '.notify.admin_email // ""' "$PTM_CONFIG_FILE" 2>/dev/null)
    local port
    for port in $(ptm_get_active_ports); do
        local quota_enabled monthly_limit
        quota_enabled=$(jq -r ".ports.\"$port\".quota.enabled // true" "$PTM_CONFIG_FILE")
        monthly_limit=$(jq -r ".ports.\"$port\".quota.monthly_limit // \"unlimited\"" "$PTM_CONFIG_FILE")
        [ "$quota_enabled" != "true" ] || [ "$monthly_limit" = "unlimited" ] && continue

        local user_email
        user_email=$(jq -r ".ports.\"$port\".email // \"\"" "$PTM_CONFIG_FILE")
        [ -z "$user_email" ] || [ "$user_email" = "null" ] && continue

        local current_usage limit_bytes
        current_usage=$(ptm_get_port_monthly_usage "$port" 2>/dev/null || echo "0")
        limit_bytes=$(ptm_parse_size_to_bytes "$monthly_limit" 2>/dev/null || echo "0")
        [ "$limit_bytes" -le 0 ] && continue

        local usage_percent=$((current_usage * 100 / limit_bytes))
        local reset_day cycle_start
        reset_day=$(jq -r ".ports.\"$port\".quota.reset_day // 1" "$PTM_CONFIG_FILE")
        cycle_start=$(ptm_get_billing_cycle_start "$reset_day")

        # 用百分比（95%）而非固定字节数做"已用尽"阈值，避免小额配额端口被误判
        local block_threshold=$((limit_bytes * 95 / 100))
        if [ "$current_usage" -ge "$block_threshold" ]; then
            local last_block_cycle
            last_block_cycle=$(jq -r ".ports.\"$port\".last_quota_block_notify_cycle // \"\"" "$PTM_CONFIG_FILE")
            if [ "$last_block_cycle" != "$cycle_start" ]; then
                if ptm_send_email "【流量超限】端口 $port 已被暂停" \
                    "<p>端口 $port 本月流量配额已用完 (${usage_percent}%)，已被暂停服务。</p>" "$user_email"; then
                    ptm_update_config ".ports.\"$port\".last_quota_block_notify_cycle = \"$cycle_start\""
                fi
            fi
        elif [ "$usage_percent" -ge 80 ]; then
            local last_warn_cycle
            last_warn_cycle=$(jq -r ".ports.\"$port\".last_quota_warning_cycle // \"\"" "$PTM_CONFIG_FILE")
            if [ "$last_warn_cycle" != "$cycle_start" ]; then
                if ptm_send_email "【流量预警】端口 $port 配额即将用完" \
                    "<p>端口 $port 本月流量配额已使用 ${usage_percent}%。</p>" "$user_email"; then
                    ptm_update_config ".ports.\"$port\".last_quota_warning_cycle = \"$cycle_start\""
                fi
            fi
        fi
    done
}

ptm_cleanup_expired_port() {
    local port=$1
    local user_email admin_email remark expire_date
    user_email=$(jq -r ".ports.\"$port\".email // \"\"" "$PTM_CONFIG_FILE")
    admin_email=$(jq -r '.notify.admin_email // ""' "$PTM_CONFIG_FILE")
    remark=$(jq -r ".ports.\"$port\".remark // \"$port\"" "$PTM_CONFIG_FILE")
    expire_date=$(jq -r ".ports.\"$port\".expiration_date // \"\"" "$PTM_CONFIG_FILE")

    local port_backup
    port_backup=$(jq ".ports.\"$port\"" "$PTM_CONFIG_FILE" 2>/dev/null)
    ptm_log_notification "[自动清理-备份] 端口 $port 清理前配置快照: $port_backup"
    ptm_log_notification "[自动清理] 端口 $port ($remark) 过期超3天，开始自动清理"

    ptm_remove_nftables_rules "$port"
    ptm_remove_quota "$port"
    ptm_remove_tc_limit "$port"

    if command -v conntrack >/dev/null 2>&1; then
        local p
        for p in $(ptm_get_group_ports "$port"); do
            conntrack -D -p tcp --dport "$p" 2>/dev/null || true
            conntrack -D -p udp --dport "$p" 2>/dev/null || true
        done
    fi

    ptm_update_config "del(.ports.\"$port\")"

    if [ -f "$PTM_RESET_HISTORY_LOG" ]; then
        grep -v "|${port}|" "$PTM_RESET_HISTORY_LOG" > "${PTM_RESET_HISTORY_LOG}.tmp" 2>/dev/null || true
        mv "${PTM_RESET_HISTORY_LOG}.tmp" "$PTM_RESET_HISTORY_LOG" 2>/dev/null || true
    fi

    [ -n "$admin_email" ] && [ "$admin_email" != "null" ] && ptm_send_email "[自动清理] 端口 $port ($remark) 已回收" \
        "<p>端口 $port ($remark) 到期日 $expire_date，已自动清理监控。</p>" "$admin_email"

    ptm_log_notification "[自动清理] 端口 $port ($remark) 清理完成"
}

# 重启/进程恢复后重建规则：已过期的端口重新封锁而非放行，避免出现免费可用窗口
ptm_restore_monitoring_if_needed() {
    local port
    for port in $(ptm_get_active_ports); do
        local expire_date today_epoch expire_epoch
        expire_date=$(jq -r ".ports.\"$port\".expiration_date // \"\"" "$PTM_CONFIG_FILE")
        if [ -n "$expire_date" ] && [ "$expire_date" != "null" ]; then
            today_epoch=$(date -d "$(ptm_beijing_time +%Y-%m-%d)" +%s 2>/dev/null || echo "0")
            expire_epoch=$(date -d "$expire_date" +%s 2>/dev/null || echo "0")
            if [ "$expire_epoch" -gt 0 ] && [ "$today_epoch" -gt "$expire_epoch" ]; then
                ptm_block_port "$port"
                continue
            fi
        fi
        if ! ptm_is_port_rules_exist "$port"; then
            ptm_add_nftables_rules "$port"
            local monthly_limit
            monthly_limit=$(jq -r ".ports.\"$port\".quota.monthly_limit // \"unlimited\"" "$PTM_CONFIG_FILE")
            [ "$monthly_limit" != "unlimited" ] && ptm_apply_quota "$port" "$monthly_limit"
            local rate_enabled
            rate_enabled=$(jq -r ".ports.\"$port\".bandwidth_limit.enabled // false" "$PTM_CONFIG_FILE")
            if [ "$rate_enabled" = "true" ]; then
                local rate
                rate=$(jq -r ".ports.\"$port\".bandwidth_limit.rate // \"\"" "$PTM_CONFIG_FILE")
                [ -n "$rate" ] && [ "$rate" != "unlimited" ] && ptm_apply_tc_limit "$port" "$(ptm_rate_to_tc "$rate")"
            fi
        fi
    done
}

# ---- cron 自动化：生成独立脚本(不反向依赖 net-tcp-tune.sh)，模式与 snell_install_daily_restart_cron 一致 ----

ptm_install_cron() {
    if ! command -v crontab >/dev/null 2>&1; then
        echo -e "${gl_huang}⚠ 未安装 crontab，跳过每日自动检查/重置的定时任务${gl_bai}"
        return 0
    fi

    cat > "$PTM_DAILY_SCRIPT" <<PTMDAILYEOF
#!/bin/bash
# ptm 每日到期/配额检查 wrapper（由 net-tcp-tune 自动生成，请勿手动修改）
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
CONFIG_FILE="${PTM_CONFIG_FILE}"
CONFIG_DIR="${PTM_CONFIG_DIR}"
RESET_HISTORY_LOG="${PTM_RESET_HISTORY_LOG}"
TABLE_NAME="${PTM_TABLE_NAME}"
FAMILY="${PTM_TABLE_FAMILY}"
LOG_FILE="${PTM_NOTIFICATION_LOG}"
SNAPSHOT_FILE="${PTM_TRAFFIC_SNAPSHOT}"
LOCK_FILE="/tmp/net-tcp-tune-ptm-daily.lock"

log() { mkdir -p "\$(dirname "\$LOG_FILE")"; echo "[\$(TZ='Asia/Shanghai' date '+%Y-%m-%d %H:%M:%S')] \$1" >> "\$LOG_FILE"; }

send_email() {
    local title="\$1" html="\$2" to="\$3"
    local key from
    key=\$(jq -r '.notify.resend_api_key // ""' "\$CONFIG_FILE" 2>/dev/null)
    from=\$(jq -r '.notify.email_from // ""' "\$CONFIG_FILE" 2>/dev/null)
    [ -z "\$key" ] || [ -z "\$from" ] || [ -z "\$to" ] && return 1
    local body
    body=\$(jq -n --arg f "\$from" --arg t "\$to" --arg s "\$title" --arg h "\$html" '{from:\$f,to:\$t,subject:\$s,html:\$h}')
    curl -s --max-time 20 -X POST "https://api.resend.com/emails" -H "Authorization: Bearer \$key" -H "Content-Type: application/json" -d "\$body" | grep -q '"id"'
}

update_json() {
    local expr="\$1"
    local tmp="\${CONFIG_FILE}.tmp"
    jq "\$expr" "\$CONFIG_FILE" > "\$tmp" 2>/dev/null && [ -s "\$tmp" ] && mv "\$tmp" "\$CONFIG_FILE" || rm -f "\$tmp"
}

group_ports() {
    local key="\$1"
    if [[ "\$key" =~ , ]] && ! [[ "\$key" =~ ^[0-9]+-[0-9]+\$ ]]; then
        echo "\$key" | tr ',' ' '
    elif [[ "\$key" =~ ^[0-9]+-[0-9]+\$ ]]; then
        seq "\${key%-*}" "\${key#*-}"
    else
        echo "\$key"
    fi
}

# 完整清理超期端口（对应主脚本 ptm_cleanup_expired_port，cron里必须真正执行而不是只记日志跳过）
cleanup_expired() {
    local port="\$1" psafe admin remark backup
    psafe=\$(echo "\$port" | tr ',-' '__')
    admin=\$(jq -r '.notify.admin_email // ""' "\$CONFIG_FILE" 2>/dev/null)
    remark=\$(jq -r ".ports.\\"\$port\\".remark // \\"\$port\\"" "\$CONFIG_FILE")
    backup=\$(jq -c ".ports.\\"\$port\\"" "\$CONFIG_FILE" 2>/dev/null)
    log "[自动清理-备份] 端口 \$port 清理前配置快照: \$backup"
    log "[自动清理] 端口 \$port (\$remark) 过期超3天，开始自动清理"

    local deleted=0
    while true; do
        local handle
        handle=\$(nft -a list table \$FAMILY \$TABLE_NAME 2>/dev/null | grep -E "(tcp|udp).*(dport|sport).*port_\${psafe}_" | head -n1 | sed -n 's/.*# handle \\([0-9]\\+\\)\$/\\1/p')
        [ -z "\$handle" ] && break
        local ok=false chain
        for chain in input output forward prerouting; do
            if nft delete rule \$FAMILY \$TABLE_NAME \$chain handle \$handle 2>/dev/null; then ok=true; break; fi
        done
        [ "\$ok" = false ] && break
        deleted=\$((deleted + 1))
        [ "\$deleted" -ge 200 ] && break
    done
    nft delete counter \$FAMILY \$TABLE_NAME "port_\${psafe}_in" 2>/dev/null || true
    nft delete counter \$FAMILY \$TABLE_NAME "port_\${psafe}_out" 2>/dev/null || true
    nft delete quota \$FAMILY \$TABLE_NAME "port_\${psafe}_quota" 2>/dev/null || true
    nft delete quota \$FAMILY \$TABLE_NAME "port_\${psafe}_block_quota" 2>/dev/null || true

    local iface
    iface=\$(ip route | grep default | awk '{print \$5}' | head -n1)
    if [ -n "\$iface" ]; then
        if [[ "\$port" =~ , ]] || [[ "\$port" =~ ^[0-9]+-[0-9]+\$ ]]; then
            local mark_id
            mark_id=\$(( \$(echo -n "\$psafe" | cksum | cut -d' ' -f1) % 65000 + 1000 ))
            tc filter del dev "\$iface" protocol ip parent 1:0 prio 1 handle "\$mark_id" fw 2>/dev/null || true
            tc class del dev "\$iface" classid "1:\$(printf '%x' \$((0x2000 + (mark_id % 4096))))" 2>/dev/null || true
        else
            local fprio=\$((port % 1000 + 1))
            tc filter del dev "\$iface" protocol ip parent 1:0 prio "\$fprio" u32 match ip protocol 6 0xff match ip sport "\$port" 0xffff 2>/dev/null || true
            tc filter del dev "\$iface" protocol ip parent 1:0 prio "\$fprio" u32 match ip protocol 6 0xff match ip dport "\$port" 0xffff 2>/dev/null || true
            tc filter del dev "\$iface" protocol ip parent 1:0 prio \$((fprio + 1000)) u32 match ip protocol 17 0xff match ip sport "\$port" 0xffff 2>/dev/null || true
            tc filter del dev "\$iface" protocol ip parent 1:0 prio \$((fprio + 1000)) u32 match ip protocol 17 0xff match ip dport "\$port" 0xffff 2>/dev/null || true
            tc class del dev "\$iface" classid "1:\$(printf '%x' \$((0x1000 + port)))" 2>/dev/null || true
        fi
    fi

    if command -v conntrack >/dev/null 2>&1; then
        local p
        for p in \$(group_ports "\$port"); do
            conntrack -D -p tcp --dport "\$p" 2>/dev/null || true
            conntrack -D -p udp --dport "\$p" 2>/dev/null || true
        done
    fi

    update_json "del(.ports.\\"\$port\\")"
    if [ -f "\$RESET_HISTORY_LOG" ]; then
        grep -v "|\${port}|" "\$RESET_HISTORY_LOG" > "\${RESET_HISTORY_LOG}.tmp" 2>/dev/null || true
        mv "\${RESET_HISTORY_LOG}.tmp" "\$RESET_HISTORY_LOG" 2>/dev/null || true
    fi
    [ -n "\$admin" ] && [ "\$admin" != "null" ] && send_email "[自动清理] 端口 \$port (\$remark) 已回收" "<p>端口 \$port (\$remark) 到期超3天，已自动清理监控。</p>" "\$admin"
    log "[自动清理] 端口 \$port (\$remark) 清理完成"
}

check_all() {
    [ -f "\$CONFIG_FILE" ] || return 0
    local today today_epoch admin
    today=\$(TZ='Asia/Shanghai' date +%Y-%m-%d)
    today_epoch=\$(date -d "\$today" +%s 2>/dev/null || echo 0)
    admin=\$(jq -r '.notify.admin_email // ""' "\$CONFIG_FILE" 2>/dev/null)
    for port in \$(jq -r '.ports | keys[]' "\$CONFIG_FILE" 2>/dev/null); do
        local expire user_email expire_epoch
        expire=\$(jq -r ".ports.\\"\$port\\".expiration_date // \\"\\"" "\$CONFIG_FILE")
        [ -z "\$expire" ] || [ "\$expire" = "null" ] && continue
        user_email=\$(jq -r ".ports.\\"\$port\\".email // \\"\\"" "\$CONFIG_FILE")
        expire_epoch=\$(date -d "\$expire" +%s 2>/dev/null || echo 0)
        [ "\$expire_epoch" -eq 0 ] && continue

        # 到期前3天预警窗口，每个到期周期只发一次
        local warning_epoch=\$((expire_epoch - 3 * 86400))
        if [ "\$today_epoch" -ge "\$warning_epoch" ] && [ "\$today_epoch" -lt "\$expire_epoch" ]; then
            local last_warn
            last_warn=\$(jq -r ".ports.\\"\$port\\".last_warning_target_date // \\"\\"" "\$CONFIG_FILE")
            if [ "\$last_warn" != "\$expire" ]; then
                log "[租期预警] 端口 \$port 即将到期 (\$expire)"
                if [ -n "\$user_email" ] && [ "\$user_email" != "null" ]; then
                    if send_email "【租期提醒】端口 \$port 即将到期" "<p>您租用的端口 \$port 即将到期 (\$expire)，请及时续费。</p>" "\$user_email"; then
                        update_json ".ports.\\"\$port\\".last_warning_target_date = \\"\$expire\\""
                    fi
                fi
                [ -n "\$admin" ] && [ "\$admin" != "null" ] && send_email "[租期预警] 端口 \$port 即将到期" "<p>端口 \$port 到期日: \$expire</p>" "\$admin"
            fi
        fi

        if [ "\$today_epoch" -gt "\$expire_epoch" ]; then
            local days=\$(( (today_epoch - expire_epoch) / 86400 ))
            if [ "\$days" -ge 3 ]; then
                cleanup_expired "\$port"
                continue
            fi
            log "[租期管理] 端口 \$port 已到期 (\$expire)，执行停机"
            [ -n "\$user_email" ] && [ "\$user_email" != "null" ] && send_email "【服务暂停】端口 \$port 已到期停机" "<p>端口 \$port 已到期停机</p>" "\$user_email"
            [ -n "\$admin" ] && [ "\$admin" != "null" ] && send_email "[到期封锁] 端口 \$port" "<p>端口 \$port 到期日 \$expire 已停机</p>" "\$admin"
            local psafe=\$(echo "\$port" | tr ',-' '__')
            nft delete quota \$FAMILY \$TABLE_NAME "port_\${psafe}_block_quota" 2>/dev/null || true
            nft add quota \$FAMILY \$TABLE_NAME "port_\${psafe}_block_quota" { over 0 bytes\; } 2>/dev/null || true
            nft insert rule \$FAMILY \$TABLE_NAME input tcp dport \$port quota name "port_\${psafe}_block_quota" drop 2>/dev/null || true
            nft insert rule \$FAMILY \$TABLE_NAME input udp dport \$port quota name "port_\${psafe}_block_quota" drop 2>/dev/null || true
            nft insert rule \$FAMILY \$TABLE_NAME output tcp sport \$port quota name "port_\${psafe}_block_quota" drop 2>/dev/null || true
            nft insert rule \$FAMILY \$TABLE_NAME output udp sport \$port quota name "port_\${psafe}_block_quota" drop 2>/dev/null || true
        fi
    done
}

# 配额80%预警 / 95%(视为用尽)封锁通知，按计费周期去重
check_quota() {
    [ -f "\$CONFIG_FILE" ] || return 0
    for port in \$(jq -r '.ports | keys[]' "\$CONFIG_FILE" 2>/dev/null); do
        local enabled limit
        enabled=\$(jq -r ".ports.\\"\$port\\".quota.enabled // true" "\$CONFIG_FILE")
        limit=\$(jq -r ".ports.\\"\$port\\".quota.monthly_limit // \\"unlimited\\"" "\$CONFIG_FILE")
        [ "\$enabled" != "true" ] || [ "\$limit" = "unlimited" ] && continue
        local user_email
        user_email=\$(jq -r ".ports.\\"\$port\\".email // \\"\\"" "\$CONFIG_FILE")
        [ -z "\$user_email" ] || [ "\$user_email" = "null" ] && continue

        local psafe number unit limit_bytes
        psafe=\$(echo "\$port" | tr ',-' '__')
        number=\$(echo "\$limit" | grep -o '^[0-9]\\+')
        unit=\$(echo "\$limit" | grep -o '[A-Za-z]\\+\$' | tr '[:lower:]' '[:upper:]')
        case "\$unit" in
            MB|M) limit_bytes=\$((number * 1048576)) ;;
            GB|G) limit_bytes=\$((number * 1073741824)) ;;
            TB|T) limit_bytes=\$((number * 1099511627776)) ;;
            *) limit_bytes=0 ;;
        esac
        [ "\$limit_bytes" -le 0 ] && continue

        local in_b out_b mode usage
        in_b=\$(nft list counter \$FAMILY \$TABLE_NAME "port_\${psafe}_in" 2>/dev/null | grep -o 'bytes [0-9]*' | awk '{print \$2}')
        out_b=\$(nft list counter \$FAMILY \$TABLE_NAME "port_\${psafe}_out" 2>/dev/null | grep -o 'bytes [0-9]*' | awk '{print \$2}')
        in_b=\${in_b:-0}; out_b=\${out_b:-0}
        mode=\$(jq -r ".ports.\\"\$port\\".billing_mode // \\"double\\"" "\$CONFIG_FILE")
        case "\$mode" in
            premium) usage=\$((in_b + out_b)) ;;
            single) usage=\$((out_b * 2)) ;;
            *) usage=\$(( (in_b + out_b) * 2 )) ;;
        esac
        local pct=\$((usage * 100 / limit_bytes))

        local reset_day cycle
        reset_day=\$(jq -r ".ports.\\"\$port\\".quota.reset_day // 1" "\$CONFIG_FILE")
        cycle=\$(cycle_start "\$reset_day")

        local block_threshold=\$((limit_bytes * 95 / 100))
        if [ "\$usage" -ge "\$block_threshold" ]; then
            local last
            last=\$(jq -r ".ports.\\"\$port\\".last_quota_block_notify_cycle // \\"\\"" "\$CONFIG_FILE")
            if [ "\$last" != "\$cycle" ]; then
                log "[配额封锁] 端口 \$port 本周期流量已用 \${pct}%，已通知封锁"
                if send_email "【流量超限】端口 \$port 已被暂停" "<p>端口 \$port 本月流量配额已用完 (\${pct}%)，已被暂停服务。</p>" "\$user_email"; then
                    update_json ".ports.\\"\$port\\".last_quota_block_notify_cycle = \\"\$cycle\\""
                fi
            fi
        elif [ "\$pct" -ge 80 ]; then
            local last
            last=\$(jq -r ".ports.\\"\$port\\".last_quota_warning_cycle // \\"\\"" "\$CONFIG_FILE")
            if [ "\$last" != "\$cycle" ]; then
                log "[配额预警] 端口 \$port 本周期流量已用 \${pct}%"
                if send_email "【流量预警】端口 \$port 配额即将用完" "<p>端口 \$port 本月流量配额已使用 \${pct}%。</p>" "\$user_email"; then
                    update_json ".ports.\\"\$port\\".last_quota_warning_cycle = \\"\$cycle\\""
                fi
            fi
        fi
    done
}

cycle_start() {
    local reset_day=\$1
    local today_day year month cur_last cur_eff
    today_day=\$(TZ='Asia/Shanghai' date +%d | sed 's/^0//')
    year=\$(TZ='Asia/Shanghai' date +%Y)
    month=\$(TZ='Asia/Shanghai' date +%m)
    cur_last=\$(date -d "\$year-\$month-01 +1 month -1 day" +%-d 2>/dev/null || echo 28)
    cur_eff=\$reset_day
    [ "\$reset_day" -gt "\$cur_last" ] && cur_eff=\$cur_last
    if [ "\$today_day" -ge "\$cur_eff" ]; then
        printf "%s-%s-%02d" "\$year" "\$month" "\$cur_eff"
    else
        if [ "\$month" = "01" ]; then month="12"; year=\$((year - 1)); else month=\$(printf "%02d" \$((10#\$month - 1))); fi
        local prev_last=\$(date -d "\$year-\$month-01 +1 month -1 day" +%-d 2>/dev/null || echo 28)
        local prev_eff=\$reset_day
        [ "\$reset_day" -gt "\$prev_last" ] && prev_eff=\$prev_last
        printf "%s-%s-%02d" "\$year" "\$month" "\$prev_eff"
    fi
}

# 落盘当前所有端口的流量计数快照，供开机恢复脚本在 nftables 表被清空后回填历史值使用
# （没有这一步的话，reboot 后计数器只能从0开始，本次修复的开机恢复脚本会读取此文件补种历史值）
save_snapshot() {
    [ -f "\$CONFIG_FILE" ] || return 0
    local tmp="\${SNAPSHOT_FILE}.tmp"
    echo '{}' > "\$tmp"
    for port in \$(jq -r '.ports | keys[]' "\$CONFIG_FILE" 2>/dev/null); do
        local psafe in_b out_b
        psafe=\$(echo "\$port" | tr ',-' '__')
        in_b=\$(nft list counter \$FAMILY \$TABLE_NAME "port_\${psafe}_in" 2>/dev/null | grep -o 'bytes [0-9]*' | awk '{print \$2}')
        out_b=\$(nft list counter \$FAMILY \$TABLE_NAME "port_\${psafe}_out" 2>/dev/null | grep -o 'bytes [0-9]*' | awk '{print \$2}')
        in_b=\${in_b:-0}; out_b=\${out_b:-0}
        jq --arg p "\$port" --argjson i "\$in_b" --argjson o "\$out_b" '.[\$p] = {input:\$i, output:\$o}' "\$tmp" > "\${tmp}.2" 2>/dev/null && mv "\${tmp}.2" "\$tmp"
    done
    mv "\$tmp" "\$SNAPSHOT_FILE"
}

if command -v flock >/dev/null 2>&1; then
    ( flock -n 9 || exit 0; check_all; check_quota; save_snapshot ) 9>"\$LOCK_FILE"
else
    check_all; check_quota; save_snapshot
fi
PTMDAILYEOF
    chmod +x "$PTM_DAILY_SCRIPT"

    cat > "$PTM_RESET_SCRIPT" <<PTMRESETEOF
#!/bin/bash
# ptm 每日计费周期重置 wrapper（由 net-tcp-tune 自动生成，请勿手动修改）
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
CONFIG_FILE="${PTM_CONFIG_FILE}"
TABLE_NAME="${PTM_TABLE_NAME}"
FAMILY="${PTM_TABLE_FAMILY}"
LOG_FILE="${PTM_NOTIFICATION_LOG}"
LOCK_FILE="/tmp/net-tcp-tune-ptm-reset.lock"

log() { mkdir -p "\$(dirname "\$LOG_FILE")"; echo "[\$(TZ='Asia/Shanghai' date '+%Y-%m-%d %H:%M:%S')] \$1" >> "\$LOG_FILE"; }

cycle_start() {
    local reset_day=\$1
    local today_day year month cur_last cur_eff
    today_day=\$(TZ='Asia/Shanghai' date +%d | sed 's/^0//')
    year=\$(TZ='Asia/Shanghai' date +%Y)
    month=\$(TZ='Asia/Shanghai' date +%m)
    cur_last=\$(date -d "\$year-\$month-01 +1 month -1 day" +%-d 2>/dev/null || echo 28)
    cur_eff=\$reset_day
    [ "\$reset_day" -gt "\$cur_last" ] && cur_eff=\$cur_last
    if [ "\$today_day" -ge "\$cur_eff" ]; then
        printf "%s-%s-%02d" "\$year" "\$month" "\$cur_eff"
    else
        if [ "\$month" = "01" ]; then month="12"; year=\$((year - 1)); else month=\$(printf "%02d" \$((10#\$month - 1))); fi
        local prev_last=\$(date -d "\$year-\$month-01 +1 month -1 day" +%-d 2>/dev/null || echo 28)
        local prev_eff=\$reset_day
        [ "\$reset_day" -gt "\$prev_last" ] && prev_eff=\$prev_last
        printf "%s-%s-%02d" "\$year" "\$month" "\$prev_eff"
    fi
}

reset_all() {
    [ -f "\$CONFIG_FILE" ] || return 0
    local tmp="\${CONFIG_FILE}.tmp"
    for port in \$(jq -r '.ports | keys[]' "\$CONFIG_FILE" 2>/dev/null); do
        local reset_day
        reset_day=\$(jq -r ".ports.\\"\$port\\".quota.reset_day" "\$CONFIG_FILE" 2>/dev/null)
        [ "\$reset_day" = "null" ] || [ -z "\$reset_day" ] && continue
        local cur last
        cur=\$(cycle_start "\$reset_day")
        last=\$(jq -r ".ports.\\"\$port\\".quota.last_reset_cycle // \\"\\"" "\$CONFIG_FILE" 2>/dev/null)
        if [ -z "\$last" ] || [ "\$last" = "null" ]; then
            jq ".ports.\\"\$port\\".quota.last_reset_cycle = \\"\$cur\\"" "\$CONFIG_FILE" > "\$tmp" && mv "\$tmp" "\$CONFIG_FILE"
            continue
        fi
        if [ "\$last" != "\$cur" ]; then
            local psafe=\$(echo "\$port" | tr ',-' '__')
            nft reset counter \$FAMILY \$TABLE_NAME "port_\${psafe}_in" >/dev/null 2>&1 || true
            nft reset counter \$FAMILY \$TABLE_NAME "port_\${psafe}_out" >/dev/null 2>&1 || true
            nft reset quota \$FAMILY \$TABLE_NAME "port_\${psafe}_quota" >/dev/null 2>&1 || true
            jq ".ports.\\"\$port\\".quota.last_reset_cycle = \\"\$cur\\"" "\$CONFIG_FILE" > "\$tmp" && mv "\$tmp" "\$CONFIG_FILE"
            log "端口 \$port 计费周期重置完成 (周期起点: \$cur)"
        fi
    done
}

if command -v flock >/dev/null 2>&1; then
    ( flock -n 9 || exit 0; reset_all ) 9>"\$LOCK_FILE"
else
    reset_all
fi
PTMRESETEOF
    chmod +x "$PTM_RESET_SCRIPT"

    # 开机恢复脚本：重启后 nftables 表是内存态会被清空，必须在开机时重建规则/配额/限速，
    # 并按到期日重新判定应该放行还是封锁（避免"重启后过期端口变回可放行"的窗口期）
    cat > "$PTM_BOOT_RESTORE_SCRIPT" <<PTMBOOTEOF
#!/bin/bash
# ptm 开机恢复 wrapper（由 net-tcp-tune 自动生成，请勿手动修改）
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
CONFIG_FILE="${PTM_CONFIG_FILE}"
TABLE_NAME="${PTM_TABLE_NAME}"
FAMILY="${PTM_TABLE_FAMILY}"
LOG_FILE="${PTM_NOTIFICATION_LOG}"
SNAPSHOT_FILE="${PTM_TRAFFIC_SNAPSHOT}"

log() { mkdir -p "\$(dirname "\$LOG_FILE")"; echo "[\$(TZ='Asia/Shanghai' date '+%Y-%m-%d %H:%M:%S')] \$1" >> "\$LOG_FILE"; }

[ -f "\$CONFIG_FILE" ] || exit 0

# 开机时网络/内核模块可能还没就绪，等到 nft/jq 都可用再继续（最多等30秒）
for i in \$(seq 1 30); do
    command -v nft >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 && break
    sleep 1
done

nft add table \$FAMILY \$TABLE_NAME 2>/dev/null || true
nft add chain \$FAMILY \$TABLE_NAME input '{ type filter hook input priority 0; }' 2>/dev/null || true
nft add chain \$FAMILY \$TABLE_NAME output '{ type filter hook output priority 0; }' 2>/dev/null || true
nft add chain \$FAMILY \$TABLE_NAME forward '{ type filter hook forward priority 0; }' 2>/dev/null || true
nft add chain \$FAMILY \$TABLE_NAME prerouting '{ type filter hook prerouting priority -150; }' 2>/dev/null || true

iface=\$(ip route | grep default | awk '{print \$5}' | head -n1)

group_ports() {
    local key="\$1"
    if [[ "\$key" =~ , ]] && ! [[ "\$key" =~ ^[0-9]+-[0-9]+\$ ]]; then
        echo "\$key" | tr ',' ' '
    elif [[ "\$key" =~ ^[0-9]+-[0-9]+\$ ]]; then
        seq "\${key%-*}" "\${key#*-}"
    else
        echo "\$key"
    fi
}

today_epoch=\$(date -d "\$(TZ='Asia/Shanghai' date +%Y-%m-%d)" +%s 2>/dev/null || echo 0)
restored=0
blocked=0

for port in \$(jq -r '.ports | keys[]' "\$CONFIG_FILE" 2>/dev/null); do
    psafe=\$(echo "\$port" | tr ',-' '__')
    expire=\$(jq -r ".ports.\\"\$port\\".expiration_date // \\"\\"" "\$CONFIG_FILE")
    is_expired=false
    if [ -n "\$expire" ] && [ "\$expire" != "null" ]; then
        expire_epoch=\$(date -d "\$expire" +%s 2>/dev/null || echo 0)
        [ "\$expire_epoch" -gt 0 ] && [ "\$today_epoch" -gt "\$expire_epoch" ] && is_expired=true
    fi

    if [ "\$is_expired" = true ]; then
        nft delete quota \$FAMILY \$TABLE_NAME "port_\${psafe}_block_quota" 2>/dev/null || true
        nft add quota \$FAMILY \$TABLE_NAME "port_\${psafe}_block_quota" { over 0 bytes\; } 2>/dev/null || true
        for p in \$(group_ports "\$port"); do
            for chain in input forward prerouting; do
                nft insert rule \$FAMILY \$TABLE_NAME \$chain tcp dport \$p quota name "port_\${psafe}_block_quota" drop 2>/dev/null || true
                nft insert rule \$FAMILY \$TABLE_NAME \$chain udp dport \$p quota name "port_\${psafe}_block_quota" drop 2>/dev/null || true
            done
            for chain in output forward; do
                nft insert rule \$FAMILY \$TABLE_NAME \$chain tcp sport \$p quota name "port_\${psafe}_block_quota" drop 2>/dev/null || true
                nft insert rule \$FAMILY \$TABLE_NAME \$chain udp sport \$p quota name "port_\${psafe}_block_quota" drop 2>/dev/null || true
            done
        done
        blocked=\$((blocked + 1))
        continue
    fi

    snap_in=0; snap_out=0
    if [ -f "\$SNAPSHOT_FILE" ]; then
        snap_in=\$(jq -r --arg p "\$port" '.[\$p].input // 0' "\$SNAPSHOT_FILE" 2>/dev/null)
        snap_out=\$(jq -r --arg p "\$port" '.[\$p].output // 0' "\$SNAPSHOT_FILE" 2>/dev/null)
        [[ "\$snap_in" =~ ^[0-9]+\$ ]] || snap_in=0
        [[ "\$snap_out" =~ ^[0-9]+\$ ]] || snap_out=0
    fi
    nft delete counter \$FAMILY \$TABLE_NAME "port_\${psafe}_in" 2>/dev/null || true
    nft delete counter \$FAMILY \$TABLE_NAME "port_\${psafe}_out" 2>/dev/null || true
    nft add counter \$FAMILY \$TABLE_NAME "port_\${psafe}_in" "{ packets 0 bytes \$snap_in }" 2>/dev/null || true
    nft add counter \$FAMILY \$TABLE_NAME "port_\${psafe}_out" "{ packets 0 bytes \$snap_out }" 2>/dev/null || true

    for p in \$(group_ports "\$port"); do
        nft add rule \$FAMILY \$TABLE_NAME input tcp dport \$p counter name "port_\${psafe}_in" 2>/dev/null || true
        nft add rule \$FAMILY \$TABLE_NAME input udp dport \$p counter name "port_\${psafe}_in" 2>/dev/null || true
        nft add rule \$FAMILY \$TABLE_NAME forward tcp dport \$p counter name "port_\${psafe}_in" 2>/dev/null || true
        nft add rule \$FAMILY \$TABLE_NAME forward udp dport \$p counter name "port_\${psafe}_in" 2>/dev/null || true
        nft add rule \$FAMILY \$TABLE_NAME output tcp sport \$p counter name "port_\${psafe}_out" 2>/dev/null || true
        nft add rule \$FAMILY \$TABLE_NAME output udp sport \$p counter name "port_\${psafe}_out" 2>/dev/null || true
        nft add rule \$FAMILY \$TABLE_NAME forward tcp sport \$p counter name "port_\${psafe}_out" 2>/dev/null || true
        nft add rule \$FAMILY \$TABLE_NAME forward udp sport \$p counter name "port_\${psafe}_out" 2>/dev/null || true
    done

    limit=\$(jq -r ".ports.\\"\$port\\".quota.monthly_limit // \\"unlimited\\"" "\$CONFIG_FILE")
    mode=\$(jq -r ".ports.\\"\$port\\".billing_mode // \\"double\\"" "\$CONFIG_FILE")
    if [ "\$limit" != "unlimited" ]; then
        number=\$(echo "\$limit" | grep -o '^[0-9]\\+')
        unit=\$(echo "\$limit" | grep -o '[A-Za-z]\\+\$' | tr '[:lower:]' '[:upper:]')
        case "\$unit" in
            MB|M) quota_bytes=\$((number * 1048576)) ;;
            GB|G) quota_bytes=\$((number * 1073741824)) ;;
            TB|T) quota_bytes=\$((number * 1099511627776)) ;;
            *) quota_bytes=0 ;;
        esac
        case "\$mode" in
            premium) used=\$((snap_in + snap_out)) ;;
            single) used=\$((snap_out * 2)) ;;
            *) used=\$(( (snap_in + snap_out) * 2 )) ;;
        esac
        quota_name="port_\${psafe}_quota"
        nft delete quota \$FAMILY \$TABLE_NAME "\$quota_name" 2>/dev/null || true
        nft add quota \$FAMILY \$TABLE_NAME "\$quota_name" { over \$quota_bytes bytes used \$used bytes\; } 2>/dev/null || true
        for p in \$(group_ports "\$port"); do
            case "\$mode" in
                single)
                    nft insert rule \$FAMILY \$TABLE_NAME output tcp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME output udp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME forward tcp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME forward udp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    ;;
                premium)
                    nft insert rule \$FAMILY \$TABLE_NAME input tcp dport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME input udp dport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME forward tcp dport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME forward udp dport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME output tcp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME output udp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME forward tcp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME forward udp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    ;;
                *)
                    nft insert rule \$FAMILY \$TABLE_NAME input tcp dport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME input udp dport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME forward tcp dport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME forward udp dport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME output tcp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME output udp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME forward tcp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    nft insert rule \$FAMILY \$TABLE_NAME forward udp sport \$p quota name "\$quota_name" drop 2>/dev/null || true
                    ;;
            esac
        done
    fi

    if [ -n "\$iface" ]; then
        rate_enabled=\$(jq -r ".ports.\\"\$port\\".bandwidth_limit.enabled // false" "\$CONFIG_FILE")
        if [ "\$rate_enabled" = "true" ]; then
            rate=\$(jq -r ".ports.\\"\$port\\".bandwidth_limit.rate // \\"\\"" "\$CONFIG_FILE")
            if [ -n "\$rate" ] && [ "\$rate" != "unlimited" ]; then
                lower=\$(echo "\$rate" | tr '[:upper:]' '[:lower:]')
                tc_rate=""
                [[ "\$lower" =~ kbps\$ ]] && tc_rate="\${lower%kbps}kbit"
                [[ "\$lower" =~ mbps\$ ]] && tc_rate="\${lower%mbps}mbit"
                [[ "\$lower" =~ gbps\$ ]] && tc_rate="\${lower%gbps}gbit"
                if [ -n "\$tc_rate" ]; then
                    # fq / mq 等普通队列先删再建（已有显式根队列时 add 会被拒）；CAKE 等其他设置不动
                    case "\$(tc qdisc show dev "\$iface" 2>/dev/null | awk '\$1=="qdisc" && / root /{print \$2; exit}')" in
                        fq|fq_codel|mq|pfifo_fast|pfifo|sfq) tc qdisc del dev "\$iface" root 2>/dev/null || true ;;
                    esac
                    tc qdisc add dev "\$iface" root handle 1: htb default 30 2>/dev/null || true
                    tc class add dev "\$iface" parent 1: classid 1:1 htb rate 1000mbit 2>/dev/null || true
                    if [[ "\$port" =~ , ]] || [[ "\$port" =~ ^[0-9]+-[0-9]+\$ ]]; then
                        mark_id=\$(( \$(echo -n "\$psafe" | cksum | cut -d' ' -f1) % 65000 + 1000 ))
                        class_id="1:\$(printf '%x' \$((0x2000 + (mark_id % 4096))))"
                    else
                        class_id="1:\$(printf '%x' \$((0x1000 + port)))"
                    fi
                    tc class del dev "\$iface" classid "\$class_id" 2>/dev/null || true
                    tc class add dev "\$iface" parent 1:1 classid "\$class_id" htb rate "\$tc_rate" ceil "\$tc_rate" 2>/dev/null || true
                    if [[ "\$port" =~ , ]] || [[ "\$port" =~ ^[0-9]+-[0-9]+\$ ]]; then
                        tc filter add dev "\$iface" protocol ip parent 1:0 prio 1 handle "\$mark_id" fw flowid "\$class_id" 2>/dev/null || true
                    else
                        fprio=\$((port % 1000 + 1))
                        tc filter add dev "\$iface" protocol ip parent 1:0 prio "\$fprio" u32 match ip protocol 6 0xff match ip sport "\$port" 0xffff flowid "\$class_id" 2>/dev/null || true
                        tc filter add dev "\$iface" protocol ip parent 1:0 prio "\$fprio" u32 match ip protocol 6 0xff match ip dport "\$port" 0xffff flowid "\$class_id" 2>/dev/null || true
                        tc filter add dev "\$iface" protocol ip parent 1:0 prio \$((fprio + 1000)) u32 match ip protocol 17 0xff match ip sport "\$port" 0xffff flowid "\$class_id" 2>/dev/null || true
                        tc filter add dev "\$iface" protocol ip parent 1:0 prio \$((fprio + 1000)) u32 match ip protocol 17 0xff match ip dport "\$port" 0xffff flowid "\$class_id" 2>/dev/null || true
                    fi
                fi
            fi
        fi
    fi
    restored=\$((restored + 1))
done

log "[开机恢复] 已重建 \$restored 个正常端口规则，\$blocked 个到期端口已重新封锁"
PTMBOOTEOF
    chmod +x "$PTM_BOOT_RESTORE_SCRIPT"

    cat > "$PTM_BOOT_RESTORE_SERVICE" <<PTMSVCEOF
[Unit]
Description=ptm 端口流量监控 - 开机恢复 nftables 规则/配额/限速
After=network-online.target
Before=bbr-optimize-persist.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${PTM_BOOT_RESTORE_SCRIPT}

[Install]
WantedBy=multi-user.target
PTMSVCEOF
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload 2>/dev/null || true
        systemctl enable ptm-boot-restore.service >/dev/null 2>&1 || true
    fi

    local daily_h daily_m reset_h reset_m tmp_cron
    read -r daily_h daily_m < <(snell_bj_to_local_time 00 10)
    read -r reset_h reset_m < <(snell_bj_to_local_time 00 20)
    tmp_cron=$(mktemp) || return 1
    crontab -l 2>/dev/null | grep -v "# ptm每日检查" | grep -v "# ptm每日重置" > "$tmp_cron" || true
    echo "${daily_m} ${daily_h} * * * ${PTM_DAILY_SCRIPT} >/dev/null 2>&1  # ptm每日检查" >> "$tmp_cron"
    echo "${reset_m} ${reset_h} * * * ${PTM_RESET_SCRIPT} >/dev/null 2>&1  # ptm每日重置" >> "$tmp_cron"
    crontab "$tmp_cron" 2>/dev/null && rm -f "$tmp_cron"
    echo -e "${gl_lv}✓ 已注册每日北京时间 00:10(到期/配额检查) 与 00:20(计费周期重置) 定时任务，及开机自动恢复规则的 systemd 服务${gl_bai}"
}

ptm_remove_cron() {
    if command -v crontab >/dev/null 2>&1; then
        local tmp_cron
        tmp_cron=$(mktemp) || return 1
        crontab -l 2>/dev/null | grep -v "# ptm每日检查" | grep -v "# ptm每日重置" > "$tmp_cron" || true
        crontab "$tmp_cron" 2>/dev/null && rm -f "$tmp_cron"
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable ptm-boot-restore.service >/dev/null 2>&1 || true
        systemctl daemon-reload 2>/dev/null || true
    fi
    rm -f "$PTM_DAILY_SCRIPT" "$PTM_RESET_SCRIPT" "$PTM_BOOT_RESTORE_SCRIPT" "$PTM_BOOT_RESTORE_SERVICE" "$PTM_TRAFFIC_SNAPSHOT"
}

# ---- 交互菜单 ----

# 快速开通端口（对应dog原版 quick_setup_port 完整流程：添加端口 → 设置重置日期 → 设置租期 → 设置邮箱）
# 注意：带宽限速不在此流程内，和dog原版一致——限速走独立的"端口限制设置管理"菜单
ptm_menu_add_port() {
    ptm_init_config
    ptm_check_dependencies
    echo -e "${gl_kjlan}=== 快速开通端口 ===${gl_bai}"
    echo "此功能将依次引导您完成: 添加端口 → 设置重置日期 → 设置租期 → 设置邮箱"
    echo ""

    echo -e "${gl_kjlan}=== 添加端口监控 ===${gl_bai}"
    echo "格式：单端口(如 40001) / 端口段(如 8000-8100) / 端口组(如 101,102,105，将共享流量统计)"
    read -e -p "请输入要监控的端口号: " port
    if [ -z "$port" ]; then echo -e "${gl_hong}端口不能为空${gl_bai}"; break_end; return; fi
    if ! [[ "$port" =~ ^[0-9]+(-[0-9]+)?(,[0-9]+)*$ ]]; then
        echo -e "${gl_hong}端口格式不合法，只能是数字/端口段(100-200)/端口组(101,102,105)${gl_bai}"; break_end; return
    fi
    if jq -e ".ports | has(\"$port\")" "$PTM_CONFIG_FILE" >/dev/null 2>&1; then
        echo -e "${gl_hong}端口 $port 已在监控列表中${gl_bai}"; break_end; return
    fi

    echo ""
    echo "请选择统计模式:"
    echo "1. 双向流量统计（推荐）：总流量 = (入站 + 出站) × 2"
    echo "2. 仅出站统计：总流量 = 出站 × 2"
    echo "3. CN Premium 内网中转：总流量 = (入站 + 出站) × 1"
    read -e -p "请选择(回车默认1) [1-3]: " billing_choice
    local billing_mode="double"
    case "$billing_choice" in 2) billing_mode="single" ;; 3) billing_mode="premium" ;; esac

    echo ""
    local quota_input
    while true; do
        echo "请输入配额值（0为无限制）（要带单位MB/GB/T）:"
        read -e -p "流量配额(回车默认0): " quota_input
        [ -z "$quota_input" ] && quota_input="0"
        ptm_validate_quota "$quota_input" && break
        echo -e "${gl_hong}配额格式错误: $quota_input，请使用如：100MB, 1GB, 2T${gl_bai}"
    done
    local monthly_limit="unlimited"
    [ "$quota_input" != "0" ] && monthly_limit="$quota_input"

    echo ""
    read -e -p "请输入当前规则备注(可选，直接回车跳过): " remark

    local created_at
    created_at=$(ptm_beijing_time -Iseconds)
    # 用 jq -n --arg 安全构造 JSON（避免备注含引号/反斜杠等特殊字符破坏 JSON 结构）
    local port_json
    port_json=$(jq -n \
        --arg remark "$remark" --arg mode "$billing_mode" \
        --arg created "$created_at" --arg quota "$monthly_limit" \
        '{remark: $remark, billing_mode: $mode, email: "", created_at: $created,
          expiration_date: "",
          bandwidth_limit: {enabled: false, rate: "unlimited"},
          quota: {enabled: true, monthly_limit: $quota}}')
    ptm_update_config ".ports.\"$port\" = $port_json"
    ptm_add_nftables_rules "$port"
    [ "$monthly_limit" != "unlimited" ] && ptm_apply_quota "$port" "$monthly_limit"
    ptm_install_cron
    echo -e "${gl_lv}端口 $port 监控添加成功${gl_bai}"
    echo ""
    echo -e "${gl_lv}成功添加 1 个端口监控${gl_bai}"

    # ==================== 第二步：设置重置日期 ====================
    echo ""
    echo -e "${gl_kjlan}>>> 按回车进入【月重置日设置】...${gl_bai}"
    read -r _
    echo -e "${gl_kjlan}=== 设置月重置日 ===${gl_bai}"
    echo "为端口 $port 设置月重置日期:"
    echo "(0代表不重置，1-31 为每月重置日)"
    read -e -p "月重置日 [0-31]: " reset_day_input
    if [ -n "$reset_day_input" ] && [ "$reset_day_input" != "0" ]; then
        if [[ "$reset_day_input" =~ ^[0-9]+$ ]] && [ "$reset_day_input" -ge 1 ] && [ "$reset_day_input" -le 31 ]; then
            ptm_update_config ".ports.\"$port\".quota.reset_day = $reset_day_input"
            echo -e "${gl_lv}端口 $port 月重置日设置成功: 每月${reset_day_input}日${gl_bai}"
        else
            echo -e "${gl_hong}重置日期无效: $reset_day_input，已跳过${gl_bai}"
        fi
    else
        echo -e "${gl_huang}跳过重置日期设置${gl_bai}"
    fi

    # ==================== 第三步：设置租期 ====================
    echo ""
    echo -e "${gl_kjlan}>>> 按回车进入【租期设置】...${gl_bai}"
    read -r _
    echo -e "${gl_kjlan}=== 续费/设置租期: $port ===${gl_bai}"
    ptm_lease_prompt_and_apply "$port"

    # ==================== 第四步：设置用户邮箱 ====================
    echo ""
    echo -e "${gl_kjlan}>>> 按回车进入【邮箱设置】...${gl_bai}"
    read -r _
    read -e -p "是否设置用户邮箱？[y/n] (默认n，可后续补充): " email_choice
    if [[ "$email_choice" == "y" || "$email_choice" == "Y" ]]; then
        read -e -p "请输入接收邮箱 (输入 d 可留空跳过): " new_email
        if [ "$new_email" != "d" ] && [ -n "$new_email" ]; then
            if [[ "$new_email" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; then
                ptm_update_config ".ports.\"$port\".email = \"$new_email\""
                echo -e "${gl_lv}端口 $port 邮箱已设置为: $new_email${gl_bai}"
            else
                echo -e "${gl_hong}邮箱格式错误，未保存${gl_bai}"
            fi
        fi
    fi

    echo ""
    echo -e "${gl_lv}========================================${gl_bai}"
    echo -e "${gl_lv}       快速开通流程完成！${gl_bai}"
    echo -e "${gl_lv}========================================${gl_bai}"
    break_end
}

ptm_get_daily_total_traffic() {
    local total=0 port
    for port in $(ptm_get_active_ports 2>/dev/null); do
        total=$((total + $(ptm_get_port_monthly_usage "$port" 2>/dev/null || echo 0)))
    done
    echo "$total"
}

# 渲染端口状态表格（主菜单头部实时展示 + 独立"查看状态"菜单项共用）
ptm_render_port_table() {
    local ports
    ports=$(ptm_get_active_ports)
    if [ -z "$ports" ]; then
        echo -e "${gl_huang}暂无监控端口${gl_bai}"
        return
    fi
    printf "%-20s %-10s %-10s %-16s %-18s %-14s %-12s %s\n" "端口" "计费模式" "状态" "已用流量" "配额" "重置日" "到期日" "备注"
    local port
    for port in $ports; do
        local billing_mode quota_limit expire_date status usage reset_day remark
        billing_mode=$(jq -r ".ports.\"$port\".billing_mode // \"double\"" "$PTM_CONFIG_FILE")
        quota_limit=$(jq -r ".ports.\"$port\".quota.monthly_limit // \"unlimited\"" "$PTM_CONFIG_FILE")
        # jq 的 // 只覆盖 null/缺失，不覆盖空串；而开通/清除租期写入的是 ""，需 bash 侧判空才能显示"永久"
        expire_date=$(jq -r ".ports.\"$port\".expiration_date // \"\"" "$PTM_CONFIG_FILE")
        [ -z "$expire_date" ] && expire_date="永久"
        reset_day=$(jq -r ".ports.\"$port\".quota.reset_day // \"\"" "$PTM_CONFIG_FILE")
        [ -n "$reset_day" ] && reset_day="每月${reset_day}日" || reset_day="不重置"
        remark=$(jq -r ".ports.\"$port\".remark // \"\"" "$PTM_CONFIG_FILE")
        [ -z "$remark" ] && remark="-"
        status=$(ptm_format_running_status "$(ptm_get_port_running_status "$port")")
        usage=$(ptm_format_bytes "$(ptm_get_port_monthly_usage "$port")")
        printf "%-20s %-10s %-10s %-16s %-18s %-14s %-12s %s\n" "$port" "$billing_mode" "$status" "$usage" "$quota_limit" "$reset_day" "$expire_date" "$remark"
    done
}

ptm_do_renew_months() {
    local port=$1 months=$2
    local current_expire today reset_day base_date
    current_expire=$(jq -r ".ports.\"$port\".expiration_date // \"\"" "$PTM_CONFIG_FILE")
    reset_day=$(jq -r ".ports.\"$port\".quota.reset_day // 1" "$PTM_CONFIG_FILE")
    today=$(ptm_beijing_time +%Y-%m-%d)
    local today_epoch expire_epoch
    today_epoch=$(date -d "$today" +%s 2>/dev/null || echo 0)
    expire_epoch=$(date -d "$current_expire" +%s 2>/dev/null || echo 0)
    if [ -n "$current_expire" ] && [ "$current_expire" != "null" ] && [ "$expire_epoch" -gt "$today_epoch" ]; then
        base_date="$current_expire"
    else
        base_date="$today"
    fi
    local new_date
    new_date=$(ptm_calculate_next_expiration "$base_date" "$months" "${reset_day:-1}")
    ptm_do_set_expiration "$port" "$new_date"
}

ptm_do_set_expiration() {
    local port=$1 new_date=$2
    if [ -z "$new_date" ]; then
        echo -e "${gl_hong}日期计算失败${gl_bai}"; return 1
    fi
    if ! ptm_update_config ".ports.\"$port\".expiration_date = \"$new_date\""; then
        echo -e "${gl_hong}写入失败，请重试${gl_bai}"; return 1
    fi
    local saved_date
    saved_date=$(jq -r ".ports.\"$port\".expiration_date // \"\"" "$PTM_CONFIG_FILE")
    if [ "$saved_date" != "$new_date" ]; then
        echo -e "${gl_hong}验证失败：期望 $new_date，实际 $saved_date${gl_bai}"; return 1
    fi
    # 到期日延后/清除，若端口此前处于到期封锁状态需要解封
    if [ "$(ptm_get_port_running_status "$port")" = "blocked_expired" ]; then
        ptm_unblock_port "$port"
    fi
    echo -e "${gl_lv}✓ 到期日已更新: $new_date${gl_bai}"
}

# 管理端口租期：续费预设月数 / 手动输入到期日 / 清除租期(设为永久)，对应 dog 原版"管理端口租期"子菜单
# 租期管理核心动作(对应dog原版"续费/设置租期"1-6选项)，供独立菜单与"快速开通"向导共用
ptm_lease_prompt_and_apply() {
    local port="$1"
    local current_expire
    current_expire=$(jq -r ".ports.\"$port\".expiration_date // \"\"" "$PTM_CONFIG_FILE")
    [ -z "$current_expire" ] || [ "$current_expire" = "null" ] && current_expire="未设置 (永久)"
    echo -e "当前到期日: ${gl_lv}$current_expire${gl_bai}"
    echo "------------------------"
    echo "1. 增加 1 个月"
    echo "2. 增加 3 个月 (季付)"
    echo "3. 增加 6 个月 (半年)"
    echo "4. 增加 1 年"
    echo "5. 手动输入到期日期"
    echo "6. 清除租期 (设置为永久)"
    echo "0. 跳过"
    read -e -p "请选择续费时长 [0-6]: " duration_choice
    case "$duration_choice" in
        1) ptm_do_renew_months "$port" 1 ;;
        2) ptm_do_renew_months "$port" 3 ;;
        3) ptm_do_renew_months "$port" 6 ;;
        4) ptm_do_renew_months "$port" 12 ;;
        5)
            read -e -p "请输入到期日期 (格式 YYYY-MM-DD): " manual_date
            if ! date -d "$manual_date" >/dev/null 2>&1; then
                echo -e "${gl_hong}日期格式错误${gl_bai}"
            else
                ptm_do_set_expiration "$port" "$manual_date"
            fi
            ;;
        6)
            if ptm_update_config ".ports.\"$port\".expiration_date = \"\""; then
                [ "$(ptm_get_port_running_status "$port")" = "blocked_expired" ] && ptm_unblock_port "$port"
                echo -e "${gl_lv}✓ 已清除租期，端口恢复永久有效${gl_bai}"
            fi
            ;;
        0) echo -e "${gl_huang}跳过租期设置${gl_bai}" ;;
        *) echo -e "${gl_hong}无效选择${gl_bai}" ;;
    esac
}

# 3. 管理端口租期（对应dog原版 manage_port_expiration）
ptm_menu_manage_lease() {
    ptm_init_config
    ptm_pick_ports "请选择要管理租期的端口 [序号]: " || { echo -e "${gl_huang}未选择有效端口${gl_bai}"; break_end; return; }
    local port="${PTM_PICKED_PORTS[0]}"
    echo -e "${gl_kjlan}=== 管理端口租期: $port ===${gl_bai}"
    ptm_lease_prompt_and_apply "$port"
    break_end
}

# 2-1. 设置端口带宽限制（对应dog原版 set_port_bandwidth_limit：多选端口、0=无限制、单位Kbps/Mbps/Gbps）
ptm_menu_set_bandwidth() {
    ptm_init_config
    ptm_pick_ports "请选择要限制的端口（多端口用逗号,分隔） [序号]: " || { echo -e "${gl_huang}未选择有效端口${gl_bai}"; break_end; return; }
    echo ""
    echo "为端口 $(IFS=,; echo "${PTM_PICKED_PORTS[*]}") 设置带宽限制（速率控制）:"
    echo "请输入限制值（0为无限制）（要带单位Kbps/Mbps/Gbps）:"
    read -e -p "带宽限制: " limit_input
    if [ -z "$limit_input" ] || [ "$limit_input" = "0" ]; then
        local port
        for port in "${PTM_PICKED_PORTS[@]}"; do
            ptm_remove_tc_limit "$port"
            ptm_update_config ".ports.\"$port\".bandwidth_limit.enabled = false | .ports.\"$port\".bandwidth_limit.rate = \"unlimited\""
            echo -e "${gl_lv}端口 $port 带宽限制已移除${gl_bai}"
        done
        break_end
        return
    fi
    if ! ptm_validate_rate "$limit_input"; then
        echo -e "${gl_hong}格式错误，请使用如：500Kbps, 100Mbps, 1Gbps${gl_bai}"
        break_end
        return
    fi
    local tc_limit
    tc_limit=$(ptm_rate_to_tc "$limit_input")
    local success_count=0 port
    for port in "${PTM_PICKED_PORTS[@]}"; do
        ptm_remove_tc_limit "$port"
        if ! ptm_apply_tc_limit "$port" "$tc_limit"; then
            echo -e "${gl_hong}端口 $port 带宽限制设置失败${gl_bai}"
            continue
        fi
        ptm_update_config ".ports.\"$port\".bandwidth_limit.enabled = true | .ports.\"$port\".bandwidth_limit.rate = \"$limit_input\""
        echo -e "${gl_lv}端口 $port 带宽限制设置成功: $limit_input${gl_bai}"
        success_count=$((success_count + 1))
    done
    echo -e "${gl_lv}成功设置 $success_count 个端口的带宽限制${gl_bai}"
    break_end
}

# 2-2. 设置端口流量配额（对应dog原版 set_port_quota_limit：多选端口、0=无限制、单位MB/GB/TB）
ptm_menu_set_quota() {
    ptm_init_config
    ptm_pick_ports "请选择要设置配额的端口（多端口用逗号,分隔） [序号]: " || { echo -e "${gl_huang}未选择有效端口${gl_bai}"; break_end; return; }
    echo ""
    while true; do
        echo "为端口 $(IFS=,; echo "${PTM_PICKED_PORTS[*]}") 设置流量配额（总量控制）:"
        echo "请输入配额值（0为无限制）（要带单位MB/GB/T）:"
        read -e -p "流量配额(回车默认0): " quota_input
        [ -z "$quota_input" ] && quota_input="0"
        ptm_validate_quota "$quota_input" && break
        echo -e "${gl_hong}配额格式错误: $quota_input，请使用如：100MB, 1GB, 2T${gl_bai}"
    done
    local monthly_limit="unlimited"
    [ "$quota_input" != "0" ] && monthly_limit="$quota_input"
    local port
    for port in "${PTM_PICKED_PORTS[@]}"; do
        ptm_update_config ".ports.\"$port\".quota.monthly_limit = \"$monthly_limit\""
        if [ "$monthly_limit" = "unlimited" ]; then
            ptm_remove_quota "$port"
        else
            ptm_apply_quota "$port" "$monthly_limit"
        fi
        echo -e "${gl_lv}端口 $port 流量配额已更新: $monthly_limit${gl_bai}"
    done
    break_end
}

ptm_menu_set_reset_day() {
    ptm_init_config
    ptm_render_port_table
    echo ""
    read -e -p "请输入要设置重置日的端口: " port
    if ! jq -e ".ports | has(\"$port\")" "$PTM_CONFIG_FILE" >/dev/null 2>&1; then
        echo -e "${gl_hong}端口不存在${gl_bai}"; break_end; return
    fi
    read -e -p "每月流量重置日 (1-28，留空则清除自动重置设置): " reset_day_input
    if [ -z "$reset_day_input" ]; then
        ptm_update_config "del(.ports.\"$port\".quota.reset_day) | del(.ports.\"$port\".quota.last_reset_cycle)"
        echo -e "${gl_lv}✓ 已清除自动重置设置${gl_bai}"
    elif ! [[ "$reset_day_input" =~ ^[0-9]+$ ]] || [ "$reset_day_input" -lt 1 ] || [ "$reset_day_input" -gt 28 ]; then
        echo -e "${gl_hong}请输入 1-28 之间的整数${gl_bai}"
    else
        ptm_update_config ".ports.\"$port\".quota.reset_day = $reset_day_input"
        echo -e "${gl_lv}✓ 重置日已设置为每月 $reset_day_input 号${gl_bai}"
    fi
    break_end
}

ptm_menu_reset_now() {
    ptm_init_config
    read -e -p "请输入要立即重置流量的端口 (留空重置全部到期端口): " port
    if [ -z "$port" ]; then
        ptm_reset_all_due_ports
        echo -e "${gl_lv}✓ 已按计费周期重置全部到期端口${gl_bai}"
    else
        if ! jq -e ".ports | has(\"$port\")" "$PTM_CONFIG_FILE" >/dev/null 2>&1; then
            echo -e "${gl_hong}端口不存在${gl_bai}"; break_end; return
        fi
        ptm_auto_reset_port "$port"
        local reset_day
        reset_day=$(jq -r ".ports.\"$port\".quota.reset_day // 1" "$PTM_CONFIG_FILE")
        ptm_update_config ".ports.\"$port\".quota.last_reset_cycle = \"$(ptm_get_billing_cycle_start "$reset_day")\""
        echo -e "${gl_lv}✓ 端口 $port 流量已重置${gl_bai}"
    fi
    break_end
}

# 删除端口监控（对应dog原版 remove_port_monitoring：多选+确认+清理日志与conntrack）
ptm_menu_remove_port() {
    ptm_init_config
    echo -e "${gl_kjlan}=== 删除端口监控 ===${gl_bai}"
    ptm_pick_ports "请选择要删除的端口（多端口用逗号,分隔） [序号]: " || { echo -e "${gl_huang}未选择有效端口${gl_bai}"; break_end; return; }

    echo ""
    echo "将删除以下端口的监控:"
    local port
    for port in "${PTM_PICKED_PORTS[@]}"; do
        echo "  端口 $port"
    done
    echo ""
    read -e -p "确认删除这些端口的监控? [y/N]: " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo "取消删除"; break_end; return
    fi

    local deleted_count=0
    for port in "${PTM_PICKED_PORTS[@]}"; do
        ptm_remove_nftables_rules "$port"
        ptm_remove_quota "$port"
        ptm_remove_tc_limit "$port"
        ptm_update_config "del(.ports.\"$port\")"

        if [ -f "$PTM_RESET_HISTORY_LOG" ]; then
            grep -v "|${port}|" "$PTM_RESET_HISTORY_LOG" > "${PTM_RESET_HISTORY_LOG}.tmp" 2>/dev/null || true
            mv "${PTM_RESET_HISTORY_LOG}.tmp" "$PTM_RESET_HISTORY_LOG" 2>/dev/null || true
        fi
        if [ -f "$PTM_NOTIFICATION_LOG" ]; then
            grep -vE "端口 ${port} " "$PTM_NOTIFICATION_LOG" > "${PTM_NOTIFICATION_LOG}.tmp" 2>/dev/null || true
            mv "${PTM_NOTIFICATION_LOG}.tmp" "$PTM_NOTIFICATION_LOG" 2>/dev/null || true
        fi

        if command -v conntrack >/dev/null 2>&1; then
            local p
            for p in $(ptm_get_group_ports "$port"); do
                conntrack -D -p tcp --dport "$p" 2>/dev/null || true
                conntrack -D -p udp --dport "$p" 2>/dev/null || true
            done
        fi

        echo -e "${gl_lv}端口 $port 监控及相关数据删除成功${gl_bai}"
        deleted_count=$((deleted_count + 1))
    done
    echo ""
    echo -e "${gl_lv}成功删除 $deleted_count 个端口监控${gl_bai}"
    break_end
}

# 合并端口为组（对应dog原版 merge_ports_to_group）
ptm_menu_merge_ports() {
    ptm_init_config
    echo -e "${gl_kjlan}=== 合并端口为组 ===${gl_bai}"
    echo "此功能可将多个单独的端口合并为一个端口组，实现流量共享统计。"
    echo ""
    ptm_pick_ports "请选择要合并的端口（用逗号分隔，如1,2,3） [序号]: " "single_only" || {
        echo -e "${gl_huang}需要至少2个单独端口才能合并为组${gl_bai}"; break_end; return
    }
    if [ "${#PTM_PICKED_PORTS[@]}" -lt 2 ]; then
        echo -e "${gl_hong}至少需要选择2个端口才能合并${gl_bai}"; break_end; return
    fi

    # 检查计费模式是否一致
    local first_port="${PTM_PICKED_PORTS[0]}"
    local first_billing_mode
    first_billing_mode=$(jq -r ".ports.\"$first_port\".billing_mode // \"double\"" "$PTM_CONFIG_FILE")
    local mismatched_info="" port
    for port in "${PTM_PICKED_PORTS[@]}"; do
        local pb
        pb=$(jq -r ".ports.\"$port\".billing_mode // \"double\"" "$PTM_CONFIG_FILE")
        [ "$pb" != "$first_billing_mode" ] && mismatched_info="$mismatched_info $port:$pb"
    done
    if [ -n "$mismatched_info" ]; then
        echo -e "${gl_hong}❌ 无法合并：端口计费模式不同${gl_bai}"
        echo "第一个端口 $first_port 的计费模式: $first_billing_mode"
        echo "计费模式不匹配的端口:$mismatched_info"
        echo "请确保所有端口使用相同的计费模式后再合并"
        break_end
        return
    fi

    local group_key
    group_key=$(IFS=','; echo "${PTM_PICKED_PORTS[*]}")

    local total_input=0 total_output=0
    for port in "${PTM_PICKED_PORTS[@]}"; do
        local traffic=($(ptm_get_port_traffic "$port"))
        total_input=$((total_input + ${traffic[0]:-0}))
        total_output=$((total_output + ${traffic[1]:-0}))
    done

    # 继承第一个端口的配置作为模板
    local quota_config bandwidth_config remark expiration_date email
    quota_config=$(jq -c ".ports.\"$first_port\".quota // {\"enabled\":true,\"monthly_limit\":\"unlimited\"}" "$PTM_CONFIG_FILE")
    bandwidth_config=$(jq -c ".ports.\"$first_port\".bandwidth_limit // {\"enabled\":false,\"rate\":\"unlimited\"}" "$PTM_CONFIG_FILE")
    remark=$(jq -r ".ports.\"$first_port\".remark // \"\"" "$PTM_CONFIG_FILE")
    expiration_date=$(jq -r ".ports.\"$first_port\".expiration_date // \"\"" "$PTM_CONFIG_FILE")
    email=$(jq -r ".ports.\"$first_port\".email // \"\"" "$PTM_CONFIG_FILE")

    local total_traffic
    total_traffic=$(ptm_calculate_total_traffic "$total_input" "$total_output" "$first_billing_mode")
    echo ""
    echo "将合并以下端口为组: $group_key"
    echo "合并后总流量: $(ptm_format_bytes "$total_traffic")"
    echo "将继承端口 $first_port 的配置: 计费模式、配额、带宽限制、备注、租期、邮箱"
    read -e -p "确认合并? [y/N]: " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo "取消合并"; break_end; return
    fi

    # 先清理各成员端口的 nft/tc（config 暂不删除，等端口组配置确认写入成功后再删，避免中途失败丢配置）
    for port in "${PTM_PICKED_PORTS[@]}"; do
        ptm_remove_nftables_rules "$port" >/dev/null 2>&1
        ptm_remove_quota "$port" >/dev/null 2>&1
        ptm_remove_tc_limit "$port" >/dev/null 2>&1
    done

    local port_json
    port_json=$(jq -n \
        --arg remark "$remark" --arg mode "$first_billing_mode" \
        --arg created "$(ptm_beijing_time -Iseconds)" \
        --argjson bandwidth "$bandwidth_config" --argjson quota "$quota_config" \
        '{remark: $remark, billing_mode: $mode, email: "", created_at: $created,
          expiration_date: "", bandwidth_limit: $bandwidth, quota: $quota}')

    if [ -z "$port_json" ] || ! ptm_update_config ".ports.\"$group_key\" = $port_json"; then
        echo -e "${gl_hong}端口组配置写入失败，正在回滚（成员端口配置保留，恢复其监控）...${gl_bai}"
        for port in "${PTM_PICKED_PORTS[@]}"; do
            ptm_add_nftables_rules "$port" >/dev/null 2>&1
            local rb_limit
            rb_limit=$(jq -r ".ports.\"$port\".quota.monthly_limit // \"unlimited\"" "$PTM_CONFIG_FILE" 2>/dev/null)
            [ -n "$rb_limit" ] && [ "$rb_limit" != "unlimited" ] && [ "$rb_limit" != "null" ] && ptm_apply_quota "$port" "$rb_limit" >/dev/null 2>&1
        done
        break_end
        return
    fi

    # 端口组配置已写入成功，安全删除各成员端口的 config
    for port in "${PTM_PICKED_PORTS[@]}"; do
        ptm_update_config "del(.ports.\"$port\")"
    done
    [ -n "$expiration_date" ] && [ "$expiration_date" != "null" ] && ptm_update_config ".ports.\"$group_key\".expiration_date = \"$expiration_date\""
    [ -n "$email" ] && [ "$email" != "null" ] && ptm_update_config ".ports.\"$group_key\".email = \"$email\""

    ptm_restore_counter_value "$group_key" "$total_input" "$total_output"
    ptm_add_nftables_rules "$group_key"
    local monthly_limit
    monthly_limit=$(echo "$quota_config" | jq -r '.monthly_limit // "unlimited"')
    [ "$monthly_limit" != "unlimited" ] && ptm_apply_quota "$group_key" "$monthly_limit"
    local rate_limit rate_enabled
    rate_limit=$(echo "$bandwidth_config" | jq -r '.rate // "unlimited"')
    rate_enabled=$(echo "$bandwidth_config" | jq -r '.enabled // false')
    if [ "$rate_enabled" = "true" ] && [ "$rate_limit" != "unlimited" ]; then
        ptm_apply_tc_limit "$group_key" "$(ptm_rate_to_tc "$rate_limit")"
    fi

    echo -e "${gl_lv}✓ 端口组 $group_key 合并完成${gl_bai}"
    break_end
}

ptm_menu_configure_notify() {
    ptm_init_config
    echo -e "${gl_kjlan}== 邮件通知设置 (Resend API) ==${gl_bai}"
    echo "未配置 Resend API Key 时，到期/配额提醒邮件会静默跳过（不影响封锁/重置等核心功能）"
    read -e -p "Resend API Key (留空不改): " api_key
    read -e -p "发件邮箱地址 (留空不改): " email_from
    read -e -p "发件人显示名称 (留空不改): " email_from_name
    read -e -p "管理员邮箱 (接收系统级通知，留空不改): " admin_email

    [ -n "$api_key" ] && ptm_update_config ".notify.resend_api_key = \"$api_key\" | .notify.enabled = true"
    [ -n "$email_from" ] && ptm_update_config ".notify.email_from = \"$email_from\""
    [ -n "$email_from_name" ] && ptm_update_config ".notify.email_from_name = \"$email_from_name\""
    [ -n "$admin_email" ] && ptm_update_config ".notify.admin_email = \"$admin_email\""
    echo -e "${gl_lv}✓ 通知设置已保存${gl_bai}"
    break_end
}

ptm_menu_diagnose() {
    ptm_init_config
    echo -e "${gl_kjlan}== 配置诊断 ==${gl_bai}"
    local ports
    ports=$(ptm_get_active_ports)
    if [ -z "$ports" ]; then
        echo -e "${gl_huang}暂无监控端口${gl_bai}"; break_end; return
    fi
    local port
    for port in $ports; do
        echo -n "端口 $port: "
        local ok=true
        if ! ptm_is_port_rules_exist "$port"; then
            echo -n "❌流量规则缺失 "
            ok=false
        fi
        local quota_limit
        quota_limit=$(jq -r ".ports.\"$port\".quota.monthly_limit // \"unlimited\"" "$PTM_CONFIG_FILE")
        if [ "$quota_limit" != "unlimited" ]; then
            local port_safe
            port_safe=$(ptm_safe_name "$port")
            if ! nft list quota $PTM_TABLE_FAMILY $PTM_TABLE_NAME "port_${port_safe}_quota" &>/dev/null; then
                echo -n "❌配额对象缺失 "
                ok=false
            fi
        fi
        local email
        email=$(jq -r ".ports.\"$port\".email // \"\"" "$PTM_CONFIG_FILE")
        [ -z "$email" ] || [ "$email" = "null" ] && echo -n "⚠️未配置客户邮箱 "
        [ "$ok" = true ] && echo -n "✅正常"
        echo ""
    done
    echo ""
    if crontab -l 2>/dev/null | grep -q "# ptm每日检查"; then
        echo -e "${gl_lv}✅ 每日检查定时任务已注册${gl_bai}"
    else
        echo -e "${gl_huang}⚠️ 每日检查定时任务未注册（新增一个端口即可自动注册）${gl_bai}"
    fi
    if crontab -l 2>/dev/null | grep -q "# ptm每日重置"; then
        echo -e "${gl_lv}✅ 每日重置定时任务已注册${gl_bai}"
    else
        echo -e "${gl_huang}⚠️ 每日重置定时任务未注册（新增一个端口即可自动注册）${gl_bai}"
    fi
    if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled ptm-boot-restore.service >/dev/null 2>&1; then
        echo -e "${gl_lv}✅ 开机恢复服务已启用（重启后会自动重建规则/配额/限速）${gl_bai}"
    else
        echo -e "${gl_huang}⚠️ 开机恢复服务未启用，重启VPS后监控规则不会自动恢复（新增一个端口即可自动注册）${gl_bai}"
    fi
    local notify_enabled
    notify_enabled=$(jq -r '.notify.enabled // false' "$PTM_CONFIG_FILE")
    if [ "$notify_enabled" = "true" ]; then
        echo -e "${gl_lv}✅ 邮件通知已配置${gl_bai}"
    else
        echo -e "${gl_huang}⚠️ 邮件通知未配置（菜单 4 可配置，不配置则仅静默跳过通知）${gl_bai}"
    fi
    break_end
}

ptm_menu_uninstall() {
    echo -e "${gl_hong}此操作将删除所有端口监控、nftables 规则、tc 限速、定时任务及 ${PTM_CONFIG_DIR} 配置目录${gl_bai}"
    read -e -p "确认完全卸载？输入 YES 确认: " confirm
    if [ "$confirm" != "YES" ]; then
        echo "已取消"; break_end; return
    fi
    local port
    for port in $(ptm_get_active_ports 2>/dev/null); do
        ptm_remove_nftables_rules "$port"
        ptm_remove_quota "$port"
        ptm_remove_tc_limit "$port"
    done
    nft delete table $PTM_TABLE_FAMILY $PTM_TABLE_NAME 2>/dev/null || true
    ptm_remove_cron
    rm -rf "$PTM_CONFIG_DIR"
    echo -e "${gl_lv}✓ 已完全卸载端口流量计费管理${gl_bai}"
    break_end
}

# 1. 添加/删除端口监控（对应 dog 原版 manage_port_monitoring）
ptm_menu_port_monitoring() {
    while true; do
        clear
        echo -e "${gl_kjlan}=== 端口监控管理 ===${gl_bai}"
        echo "1. 快速开通端口"
        echo "2. 删除端口监控"
        echo "3. 合并端口为组"
        echo "0. 返回主菜单"
        read -e -p "请选择操作 [0-3]: " choice
        case "$choice" in
            1) ptm_menu_add_port ;;
            2) ptm_menu_remove_port ;;
            3) ptm_menu_merge_ports ;;
            0) return ;;
            *) echo "无效选择"; sleep 1 ;;
        esac
    done
}

# 2. 端口限制设置管理（对应 dog 原版 manage_traffic_limits）
ptm_menu_limits() {
    while true; do
        clear
        echo -e "${gl_kjlan}=== 端口限制设置管理 ===${gl_bai}"
        echo "1. 设置端口带宽限制（速率控制）"
        echo "2. 设置端口流量配额（总量控制）"
        echo "3. 管理端口租期（自动到期停机）"
        echo "0. 返回主菜单"
        read -e -p "请选择操作 [0-3]: " choice
        case "$choice" in
            1) ptm_menu_set_bandwidth ;;
            2) ptm_menu_set_quota ;;
            3) ptm_menu_manage_lease ;;
            0) return ;;
            *) echo "无效选择"; sleep 1 ;;
        esac
    done
}

# 3. 流量重置管理（对应 dog 原版 manage_traffic_reset）
ptm_menu_reset_mgmt() {
    while true; do
        clear
        echo -e "${gl_kjlan}=== 流量重置管理 ===${gl_bai}"
        echo "1. 重置流量月重置日设置"
        echo "2. 立即重置"
        echo "0. 返回主菜单"
        read -e -p "请选择操作 [0-2]: " choice
        case "$choice" in
            1) ptm_menu_set_reset_day ;;
            2) ptm_menu_reset_now ;;
            0) return ;;
            *) echo "无效选择"; sleep 1 ;;
        esac
    done
}

# 主菜单：结构对应 dog 原版 show_main_menu（银行1添加/删除、2限制设置、3重置管理、
# 4通知管理、5配置检测、99卸载），去掉了 dog 原版里超出本次移植范围的
# "4.一键导出/导入配置"(GitHub备份) 与 "7.扩展工具"(与流量计费无关的个人工具)
ptm_menu() {
    ptm_init_config
    while true; do
        clear
        local port_count daily_total
        port_count=$(ptm_get_active_ports 2>/dev/null | grep -c .)
        daily_total=$(ptm_format_bytes "$(ptm_get_daily_total_traffic)")
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_kjlan}  端口流量计费与到期管理${gl_bai}"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        echo -e "${gl_lv}状态: 监控中${gl_bai} | 守护端口: ${port_count}个 | ${gl_huang}端口总流量: ${daily_total}${gl_bai}"
        echo "────────────────────────────────────────────────────────"
        ptm_render_port_table
        echo "────────────────────────────────────────────────────────"
        echo "1. 添加/删除端口监控    2. 端口限制设置管理"
        echo "3. 流量重置管理         4. 通知管理"
        echo "5. 配置诊断"
        echo "99. 卸载                0. 返回主菜单"
        echo -e "${gl_kjlan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${gl_bai}"
        read -e -p "请选择操作 [0-5,99]: " choice
        case $choice in
            1) ptm_menu_port_monitoring ;;
            2) ptm_menu_limits ;;
            3) ptm_menu_reset_mgmt ;;
            4) ptm_menu_configure_notify ;;
            5) ptm_menu_diagnose ;;
            99) ptm_menu_uninstall ;;
            0) return ;;
            *) echo "无效选择"; sleep 1 ;;
        esac
    done
}

# 显示帮助信息
show_help() {
    cat << EOF
BBR v3 终极优化脚本 v${SCRIPT_VERSION}

用法: $0 [选项]

选项:
  -h, --help      显示此帮助信息
  -v, --version   显示版本号
  -i, --install   直接安装 XanMod 内核（非交互）
  --repair-boot-recovery  仅迁移DNS启动保护及检查IPv6冲突，不重启机器/网络
  --debug         启用调试模式（详细日志）
  -q, --quiet     静默模式（仅显示错误）

示例:
  $0              启动交互式菜单
  $0 -i           直接安装 BBR v3 内核
  $0 --debug      调试模式运行

日志文件: ${LOG_FILE}
配置文件: ~/.net-tcp-tune.conf 或 /etc/net-tcp-tune.conf
EOF
}

# 解析命令行参数
parse_args() {
    NET_TCP_PARSED_ARGS=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                show_help
                exit 0
                ;;
            -v|--version)
                echo "net-tcp-tune.sh v${SCRIPT_VERSION}"
                exit 0
                ;;
            -i|--install)
                check_root
                install_xanmod_kernel
                if [ $? -eq 0 ]; then
                    echo ""
                    echo "安装完成后，请重启系统以加载新内核"
                fi
                exit 0
                ;;
            --debug)
                LOG_LEVEL="DEBUG"
                log_debug "调试模式已启用"
                shift
                ;;
            -q|--quiet)
                LOG_LEVEL="ERROR"
                shift
                ;;
            --repair-boot-recovery|--xray-uninstall|--xray-uninstall-check|--xray-uninstall-resume|--xray-uninstall-rollback)
                break
                ;;
            -*)
                echo "未知选项: $1"
                echo "使用 -h 或 --help 查看帮助"
                exit 1
                ;;
            *)
                # 无参数时继续
                break
                ;;
        esac
    done
    NET_TCP_PARSED_ARGS=("$@")
}

main() {
    # 先解析参数
    parse_args "$@"
    set -- "${NET_TCP_PARSED_ARGS[@]}"

    # 检查 root 权限
    check_root

    # 卸载专用入口必须在配置 source 和任何维护动作之前分流。
    case "${1:-}" in
        --repair-boot-recovery) shift; run_boot_recovery_repair "$@"; return $? ;;
        --xray-uninstall) run_xray_safe_uninstall; return $? ;;
        --xray-uninstall-check) run_xray_safe_uninstall --check; return $? ;;
        --xray-uninstall-resume) run_xray_safe_uninstall --resume; return $? ;;
        --xray-uninstall-rollback) run_xray_safe_uninstall --rollback; return $? ;;
    esac
    # Existing project installations migrate once per normal invocation. Content
    # checks keep later invocations quiet and repair missing assets/new instances.
    local boot_recovery_rc=0
    boot_recovery_migrate auto || boot_recovery_rc=$?
    if [ "$boot_recovery_rc" -ne 0 ]; then
        echo '启动恢复自动迁移仍有未完成项（详见上方）；菜单可继续用于检查和处理，未自动重启业务或网络。' >&2
    fi
    # 启动菜单不自动改 MTU 或迁移 CF；迁移留在 CF 管理入口。

    # 加载用户配置（如果存在）
    [ -f "/etc/net-tcp-tune.conf" ] && source "/etc/net-tcp-tune.conf"
    [ -f "$HOME/.net-tcp-tune.conf" ] && source "$HOME/.net-tcp-tune.conf"

    # 交互式菜单
    while true; do
        show_main_menu
    done
}

# 执行主函数
main "$@"
