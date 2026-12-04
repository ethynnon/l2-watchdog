#!/usr/bin/env bash
# ==============================================================================
# l2-watchdog — L2 Leakage, CAM Overflow & ARP Broadcast Storm Analyzer
# Automated diagnostic & early-drop protection for Linux VPS / Dedicated Nodes
# ==============================================================================
set -u

VERSION="1.0.0"
DURATION="${DURATION:-30}"
IFACE=""
MODE="scan"

# Colors (disable if not a TTY)
if [[ -t 1 ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m'
  C_CYAN=$'\033[36m'
  C_WHITE=$'\033[97m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_RED="" C_GREEN="" C_YELLOW="" C_BLUE="" C_CYAN="" C_WHITE=""
fi

usage() {
  cat <<EOF
${C_BOLD}l2-watchdog v${VERSION}${C_RESET} — L2 Leakage, CAM Overflow & ARP Storm Analyzer

Usage:
  sudo bash l2-watchdog.sh [options]
  curl -sSL https://raw.githubusercontent.com/ethynnon/l2-watchdog/main/l2-watchdog.sh | sudo bash [-s -- options]

Options:
  -d, --duration <sec>     Capture duration in seconds (default: 30)
  -i, --interface <iface>  Network interface to inspect (default: auto-detect)
      --protect            Enable early nftables netdev ingress filter + sysctl ARP hardening
      --unprotect          Remove nftables netdev l2_watchdog table
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -d|--duration)
      [[ -n "${2:-}" && "$2" =~ ^[0-9]+$ && "$2" -gt 0 ]] || { echo "Error: --duration requires a positive integer." >&2; exit 1; }
      DURATION="$2"
      shift 2
      ;;
    -i|--interface)
      [[ -n "${2:-}" ]] || { echo "Error: --interface requires a device name." >&2; exit 1; }
      IFACE="$2"
      shift 2
      ;;
    --protect)
      MODE="protect"
      shift
      ;;
    --unprotect)
      MODE="unprotect"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo -e "${C_RED}[ERROR]${C_RESET} Root privileges are required. Run with ${C_BOLD}sudo${C_RESET}." >&2
  exit 1
fi

# Auto-detect default external interface if not provided
if [[ -z "$IFACE" ]]; then
  IFACE=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  if [[ -z "$IFACE" ]]; then
    IFACE=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  fi
fi

if [[ -z "$IFACE" || ! -d "/sys/class/net/$IFACE" ]]; then
  echo -e "${C_RED}[ERROR]${C_RESET} Could not detect active network interface. Pass it explicitly via -i <iface>." >&2
  exit 1
fi

# Gather interface metadata
mapfile -t IPV4_LIST < <(ip -4 -o addr show dev "$IFACE" scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}')
mapfile -t IPV6_LIST < <(ip -6 -o addr show dev "$IFACE" scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}')

if [[ "${#IPV4_LIST[@]}" -eq 0 ]]; then
  echo -e "${C_RED}[ERROR]${C_RESET} No global IPv4 address found on interface ${IFACE}." >&2
  exit 1
fi

PRIMARY_IP="${IPV4_LIST[0]}"
OUR_MAC=$(tr '[:upper:]' '[:lower:]' < "/sys/class/net/$IFACE/address" 2>/dev/null || echo "00:00:00:00:00:00")
GATEWAY=$(ip -4 route show default dev "$IFACE" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')
GATEWAY="${GATEWAY:-N/A}"
DRIVER=$(basename "$(readlink -f "/sys/class/net/$IFACE/device/driver" 2>/dev/null)" 2>/dev/null || echo "virtual")

# --unprotect mode
if [[ "$MODE" == "unprotect" ]]; then
  if command -v nft >/dev/null 2>&1; then
    if nft list table netdev l2_watchdog >/dev/null 2>&1; then
      nft delete table netdev l2_watchdog
      echo -e "${C_GREEN}[OK]${C_RESET} Removed nftables table ${C_BOLD}netdev l2_watchdog${C_RESET}."
    else
      echo -e "${C_YELLOW}[INFO]${C_RESET} Table ${C_BOLD}netdev l2_watchdog${C_RESET} is not active."
    fi
  else
    echo -e "${C_RED}[ERROR]${C_RESET} nftables (nft) is not installed." >&2
    exit 1
  fi
  exit 0
fi

# --protect mode
if [[ "$MODE" == "protect" ]]; then
  if ! command -v nft >/dev/null 2>&1; then
    echo -e "${C_YELLOW}[INFO]${C_RESET} Installing nftables..."
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get install -y -qq nftables >/dev/null
  fi

  IP_SET=$(IFS=", "; echo "${IPV4_LIST[*]}")
  echo -e "${C_CYAN}[INFO]${C_RESET} Applying early-drop shield on ${C_BOLD}${IFACE}${C_RESET} (IP: ${PRIMARY_IP})..."

  # Safety rollback timer for 120s in case of SSH lock-out
  if command -v systemd-run >/dev/null 2>&1; then
    systemctl stop l2-watchdog-rollback.timer >/dev/null 2>&1 || true
    systemctl reset-failed l2-watchdog-rollback >/dev/null 2>&1 || true
    systemd-run --on-active=120 --unit=l2-watchdog-rollback nft delete table netdev l2_watchdog >/dev/null 2>&1 || true
  fi

  nft delete table netdev l2_watchdog >/dev/null 2>&1 || true
  nft -f - <<EOF
table netdev l2_watchdog {
    chain ingress {
        type filter hook ingress device "$IFACE" priority -500; policy accept;

        # Drop foreign ARP requests/replies not targeting our IP(s)
        arp daddr ip != { $IP_SET } counter drop

        # Drop foreign unicast (CAM leakage not destined to our MAC)
        meta pkttype other counter drop

        # Drop incoming IPv6/ICMPv6 noise if IPv6 is disabled on the node
        meta protocol ip6 counter drop
    }
}
EOF

  # Sysctl ARP table hardening
  sysctl -w net.ipv4.conf.all.arp_ignore=1 >/dev/null 2>&1 || true
  sysctl -w "net.ipv4.conf.${IFACE}.arp_ignore=1" >/dev/null 2>&1 || true
  sysctl -w net.ipv4.conf.all.arp_accept=0 >/dev/null 2>&1 || true
  sysctl -w "net.ipv4.conf.${IFACE}.arp_accept=0" >/dev/null 2>&1 || true

  if command -v systemd-run >/dev/null 2>&1; then
    systemctl stop l2-watchdog-rollback.timer >/dev/null 2>&1 || true
    systemctl reset-failed l2-watchdog-rollback >/dev/null 2>&1 || true
  fi

  echo -e "${C_GREEN}[OK]${C_RESET} Early-drop table ${C_BOLD}netdev l2_watchdog${C_RESET} & sysctl ARP hardening applied!"
  echo -e "${C_DIM}Note: tcpdump captures before netdev ingress; verify dropped packets via: sudo nft list table netdev l2_watchdog${C_RESET}"
  exit 0
fi

# Ensure tcpdump is installed for scan mode
if ! command -v tcpdump >/dev/null 2>&1; then
  echo -e "${C_YELLOW}[INFO]${C_RESET} tcpdump not found. Installing..."
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get install -y -qq tcpdump >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q tcpdump >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q tcpdump >/dev/null
  else
    echo -e "${C_RED}[ERROR]${C_RESET} Cannot install tcpdump automatically. Please install it manually." >&2
    exit 1
  fi
fi

# Build BPF filter excluding all global IPs on this interface
ALL_HOSTS=("${IPV4_LIST[@]}" "${IPV6_LIST[@]}")
BPF_EXPR="host ${ALL_HOSTS[0]}"
for ((i=1; i<${#ALL_HOSTS[@]}; i++)); do
  BPF_EXPR+=" or host ${ALL_HOSTS[$i]}"
done
BPF_FILTER="not (${BPF_EXPR})"

# Check nftables netdev shield status
SHIELD_STATUS="${C_DIM}OFF${C_RESET}"
if command -v nft >/dev/null 2>&1 && nft list table netdev l2_watchdog >/dev/null 2>&1; then
  SHIELD_STATUS="${C_GREEN}ACTIVE (netdev ingress)${C_RESET}"
fi

# Helpers for kernel stats
get_uptime_ms() {
  awk '{printf "%.0f", $1 * 1000}' /proc/uptime
}

get_net_rx_softirq() {
  awk '/NET_RX:/ {s=0; for(i=2;i<=NF;i++) s+=$i; print s; exit}' /proc/softirqs 2>/dev/null || echo 0
}

get_rx_drops() {
  local d1 d2
  d1=$(cat "/sys/class/net/$IFACE/statistics/rx_dropped" 2>/dev/null || echo 0)
  d2=$(cat "/sys/class/net/$IFACE/statistics/rx_missed_errors" 2>/dev/null || echo 0)
  echo $((d1 + d2))
}

format_bw() {
  local bytes="$1"
  local secs="$2"
  awk -v b="$bytes" -v s="$secs" 'BEGIN {
    if (s <= 0) s = 1;
    bps = (b * 8) / s;
    if (bps >= 1000000) printf "%.2f Mbps", bps / 1000000;
    else if (bps >= 1000) printf "%.1f Kbps", bps / 1000;
    else printf "%.0f bps", bps;
  }'
}

format_bytes() {
  local b="$1"
  awk -v b="$b" 'BEGIN {
    if (b >= 1073741824) printf "%.2f GB", b / 1073741824;
    else if (b >= 1048576) printf "%.2f MB", b / 1048576;
    else if (b >= 1024) printf "%.1f KB", b / 1024;
    else printf "%d B", b;
  }'
}

make_bar() {
  local pct="$1"
  local width="$2"
  awk -v p="$pct" -v w="$width" 'BEGIN {
    if (p < 0) p = 0;
    if (p > 100) p = 100;
    filled = int((p * w) / 100 + 0.5);
    s = "";
    for (i = 0; i < filled; i++) s = s "#";
    for (i = filled; i < w; i++) s = s "-";
    printf "%s", s;
  }'
}

TMP_DIR=$(mktemp -d /tmp/l2-watchdog.XXXXXX)
STATE_FILE="${TMP_DIR}/state"
TOP_ARP_FILE="${TMP_DIR}/top_arp"
echo "0 0 0 0 0 0 0" > "$STATE_FILE"
echo "N/A 0" > "$TOP_ARP_FILE"

CAPTURE_PID=""
TUI_DRAWN=0

cleanup() {
  local rc=$?
  if [[ -n "$CAPTURE_PID" ]] && kill -0 "$CAPTURE_PID" 2>/dev/null; then
    kill "$CAPTURE_PID" 2>/dev/null || true
    wait "$CAPTURE_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
  if [[ -t 1 ]]; then
    printf '\033[?25h'
  fi
  exit "$rc"
}
trap cleanup INT TERM EXIT

# Header banner
echo ""
echo -e "${C_CYAN}${C_BOLD}==================================================================${C_RESET}"
echo -e "${C_WHITE}${C_BOLD}  L2-WATCHDOG v${VERSION}${C_RESET} ${C_DIM}// Foreign L2 Leakage & ARP Storm Analyzer${C_RESET}"
echo -e "${C_CYAN}${C_BOLD}==================================================================${C_RESET}"
echo -e "  Interface : ${C_BOLD}${IFACE}${C_RESET} (${DRIVER})   MAC: ${C_DIM}${OUR_MAC}${C_RESET}"
echo -e "  Host IP   : ${C_BOLD}${PRIMARY_IP}${C_RESET}   Gateway: ${C_DIM}${GATEWAY}${C_RESET}"
echo -e "  BPF Mode  : ${C_GREEN}-p (no-promisc)${C_RESET}   Shield: ${SHIELD_STATUS}"
echo -e "  Duration  : ${C_BOLD}${DURATION}s${C_RESET}"
echo -e "${C_CYAN}------------------------------------------------------------------${C_RESET}"

# Start tcpdump -> POSIX/mawk parser pipeline in background
(
  timeout --signal=INT "${DURATION}" tcpdump -l -p -e -nn -tt -i "$IFACE" "$BPF_FILTER" </dev/null 2>/dev/null | \
  awk -v our_mac="$OUR_MAC" -v state_file="$STATE_FILE" -v top_file="$TOP_ARP_FILE" '
  BEGIN {
    total=0; bytes=0; arp=0; unicast=0; mdns=0; ipv6=0; other=0;
    last_dump=0;
    tmp_s = state_file ".tmp";
    tmp_a = top_file ".tmp";
  }
  {
    ts = $1 + 0;
    src_mac = tolower($2);
    if (src_mac == our_mac) next;

    dst_mac = tolower($4);
    sub(/,$/, "", dst_mac);

    pkt_len = 60;
    if (match($0, /length [0-9]+:/)) {
      pkt_len = substr($0, RSTART + 7, RLENGTH - 8) + 0;
    }

    total++;
    bytes += pkt_len;

    if ($0 ~ /ethertype ARP|\(0x0806\)/) {
      arp++;
      if (match($0, /tell [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) {
        sip = substr($0, RSTART + 5, RLENGTH - 5);
        arp_src[sip]++;
      }
    } else if ($0 ~ /\.5353:/) {
      mdns++;
    } else if ($0 ~ /ethertype IPv6|\(0x86dd\)/) {
      ipv6++;
    } else if (dst_mac != "ff:ff:ff:ff:ff:ff" && substr(dst_mac, 2, 1) !~ /^[13579bdf]$/) {
      unicast++;
    } else {
      other++;
    }

    if (ts - last_dump >= 0.25) {
      last_dump = ts;
      printf "%d %d %d %d %d %d %d\n", total, bytes, arp, unicast, mdns, ipv6, other > tmp_s;
      close(tmp_s);
      system("mv -f " tmp_s " " state_file);
    }
  }
  END {
    printf "%d %d %d %d %d %d %d\n", total, bytes, arp, unicast, mdns, ipv6, other > tmp_s;
    close(tmp_s);
    system("mv -f " tmp_s " " state_file);

    max_ip = "N/A"; max_cnt = 0;
    for (ip in arp_src) {
      if (arp_src[ip] > max_cnt) {
        max_cnt = arp_src[ip];
        max_ip = ip;
      }
    }
    printf "%s %d\n", max_ip, max_cnt > tmp_a;
    close(tmp_a);
    system("mv -f " tmp_a " " top_file);
  }'
) &
CAPTURE_PID=$!

START_MS=$(get_uptime_ms)
DUR_MS=$((DURATION * 1000))
START_SOFTIRQ=$(get_net_rx_softirq)
START_DROPS=$(get_rx_drops)

PREV_TOTAL=0
PREV_BYTES=0
PREV_MS=$START_MS
PREV_SOFTIRQ=$START_SOFTIRQ

SPINNER_CHARS=('|' '/' '-' '\')
SPIN_IDX=0
TUI_LINES=12

if [[ -t 1 ]]; then
  printf '\033[?25l'
fi

draw_tui() {
  local elapsed_s="$1"
  local pct="$2"
  local spin="$3"
  local tot="$4"
  local tot_bytes="$5"
  local arp="$6"
  local uni="$7"
  local mdns="$8"
  local ip6="$9"
  local oth="${10}"
  local inst_pps="${11}"
  local avg_pps="${12}"
  local bw_str="${13}"
  local rx_sirq_s="${14}"
  local drop_delta="${15}"

  local bar
  bar=$(make_bar "$pct" 28)

  local u_pct a_pct m_pct i_pct o_pct
  if [[ "$tot" -gt 0 ]]; then
    u_pct=$((uni * 100 / tot))
    a_pct=$((arp * 100 / tot))
    m_pct=$((mdns * 100 / tot))
    i_pct=$((ip6 * 100 / tot))
    o_pct=$((oth * 100 / tot))
  else
    u_pct=0; a_pct=0; m_pct=0; i_pct=0; o_pct=0
  fi

  local u_bar a_bar m_bar i_bar o_bar
  u_bar=$(make_bar "$u_pct" 14)
  a_bar=$(make_bar "$a_pct" 14)
  m_bar=$(make_bar "$m_pct" 14)
  i_bar=$(make_bar "$i_pct" 14)
  o_bar=$(make_bar "$o_pct" 14)

  if [[ "$TUI_DRAWN" -eq 1 && -t 1 ]]; then
    printf "\033[${TUI_LINES}A"
  fi

  if [[ -t 1 ]]; then
    printf "\033[2K  ${C_CYAN}[%s]${C_RESET} [${C_GREEN}%s${C_RESET}] ${C_BOLD}%3d%%${C_RESET}  (%4.1fs / %ds)\n" "$spin" "$bar" "$pct" "$elapsed_s" "$DURATION"
    printf "\033[2K  Live Rate : ${C_BOLD}${C_YELLOW}%7s pps${C_RESET}   Avg: ${C_BOLD}%7s pps${C_RESET}   Noise BW: ${C_BOLD}%s${C_RESET}\n" "$inst_pps" "$avg_pps" "$bw_str"
    printf "\033[2K  Kernel RX : ${C_BOLD}%7s softirq/s${C_RESET}   NIC Drops: ${C_BOLD}+%d${C_RESET}   Total Pkts: ${C_BOLD}%d${C_RESET}\n" "$rx_sirq_s" "$drop_delta" "$tot"
    printf "\033[2K  ${C_DIM}----------------------------------------------------------------${C_RESET}\n"
    printf "\033[2K  ${C_RED}*${C_RESET} Foreign Unicast (CAM Leak) : %7d  [%s] %3d%%\n" "$uni" "$u_bar" "$u_pct"
    printf "\033[2K  ${C_YELLOW}*${C_RESET} ARP Broadcast Storm        : %7d  [%s] %3d%%\n" "$arp" "$a_bar" "$a_pct"
    printf "\033[2K  ${C_BLUE}*${C_RESET} mDNS Multicast (UDP 5353)  : %7d  [%s] %3d%%\n" "$mdns" "$m_bar" "$m_pct"
    printf "\033[2K  ${C_CYAN}*${C_RESET} IPv6 / ICMPv6 Noise        : %7d  [%s] %3d%%\n" "$ip6" "$i_bar" "$i_pct"
    printf "\033[2K  ${C_DIM}*${C_RESET} Other L2 Noise             : %7d  [%s] %3d%%\n" "$oth" "$o_bar" "$o_pct"
    printf "\033[2K  ${C_DIM}----------------------------------------------------------------${C_RESET}\n"
    printf "\033[2K  ${C_DIM}Capturing without promiscuous mode (-p). Press Ctrl+C to abort.${C_RESET}\n"
    printf "\033[2K\n"
    TUI_DRAWN=1
  fi
}

# Live animation loop while capture is running
while kill -0 "$CAPTURE_PID" 2>/dev/null; do
  NOW_MS=$(get_uptime_ms)
  ELAPSED_MS=$((NOW_MS - START_MS))
  [[ "$ELAPSED_MS" -lt 1 ]] && ELAPSED_MS=1

  PCT=$((ELAPSED_MS * 100 / DUR_MS))
  [[ "$PCT" -gt 100 ]] && PCT=100
  ELAPSED_S=$(awk -v e="$ELAPSED_MS" 'BEGIN {printf "%.1f", e/1000}')

  read -r TOT TOT_BYTES ARP UNI MDNS IP6 OTH < "$STATE_FILE" 2>/dev/null || true
  TOT="${TOT:-0}"; TOT_BYTES="${TOT_BYTES:-0}"; ARP="${ARP:-0}"; UNI="${UNI:-0}"; MDNS="${MDNS:-0}"; IP6="${IP6:-0}"; OTH="${OTH:-0}"

  DT_MS=$((NOW_MS - PREV_MS))
  [[ "$DT_MS" -lt 1 ]] && DT_MS=250

  NOW_SOFTIRQ=$(get_net_rx_softirq)
  NOW_DROPS=$(get_rx_drops)

  INST_PPS=$(awk -v d="$((TOT - PREV_TOTAL))" -v dt="$DT_MS" 'BEGIN {printf "%.1f", (d * 1000) / dt}')
  AVG_PPS=$(awk -v t="$TOT" -v e="$ELAPSED_MS" 'BEGIN {printf "%.1f", (t * 1000) / e}')
  RX_SIRQ_S=$(awk -v d="$((NOW_SOFTIRQ - PREV_SOFTIRQ))" -v dt="$DT_MS" 'BEGIN {printf "%.0f", (d * 1000) / dt}')
  BW_STR=$(format_bw "$TOT_BYTES" "$(awk -v e="$ELAPSED_MS" 'BEGIN {printf "%.3f", e/1000}')")
  DROP_DELTA=$((NOW_DROPS - START_DROPS))

  SPIN="${SPINNER_CHARS[$SPIN_IDX]}"
  SPIN_IDX=$(( (SPIN_IDX + 1) % 4 ))

  draw_tui "$ELAPSED_S" "$PCT" "$SPIN" "$TOT" "$TOT_BYTES" "$ARP" "$UNI" "$MDNS" "$IP6" "$OTH" "$INST_PPS" "$AVG_PPS" "$BW_STR" "$RX_SIRQ_S" "$DROP_DELTA"

  PREV_TOTAL=$TOT
  PREV_BYTES=$TOT_BYTES
  PREV_MS=$NOW_MS
  PREV_SOFTIRQ=$NOW_SOFTIRQ

  sleep 0.25
done

wait "$CAPTURE_PID" 2>/dev/null || true
CAPTURE_PID=""

# Final read after END block flush
END_MS=$(get_uptime_ms)
ACTUAL_MS=$((END_MS - START_MS))
[[ "$ACTUAL_MS" -gt "$DUR_MS" ]] && ACTUAL_MS=$DUR_MS
[[ "$ACTUAL_MS" -lt 1000 ]] && ACTUAL_MS=$DUR_MS
ACTUAL_S=$(awk -v m="$ACTUAL_MS" 'BEGIN {printf "%.2f", m/1000}')

read -r TOT TOT_BYTES ARP UNI MDNS IP6 OTH < "$STATE_FILE" 2>/dev/null || true
read -r TOP_ARP_IP TOP_ARP_CNT < "$TOP_ARP_FILE" 2>/dev/null || true
TOT="${TOT:-0}"; TOT_BYTES="${TOT_BYTES:-0}"; ARP="${ARP:-0}"; UNI="${UNI:-0}"; MDNS="${MDNS:-0}"; IP6="${IP6:-0}"; OTH="${OTH:-0}"
TOP_ARP_IP="${TOP_ARP_IP:-N/A}"; TOP_ARP_CNT="${TOP_ARP_CNT:-0}"

END_DROPS=$(get_rx_drops)
DROP_DELTA=$((END_DROPS - START_DROPS))

AVG_PPS=$(awk -v t="$TOT" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')
UNI_PPS=$(awk -v t="$UNI" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')
ARP_PPS=$(awk -v t="$ARP" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')
MDNS_PPS=$(awk -v t="$MDNS" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')
IP6_PPS=$(awk -v t="$IP6" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')
OTH_PPS=$(awk -v t="$OTH" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')

FINAL_BW=$(format_bw "$TOT_BYTES" "$ACTUAL_S")
FINAL_SIZE=$(format_bytes "$TOT_BYTES")

if [[ "$TUI_DRAWN" -eq 1 && -t 1 ]]; then
  printf "\033[${TUI_LINES}A"
  for ((l=0; l<TUI_LINES; l++)); do
    printf "\033[2K\n"
  done
  printf "\033[${TUI_LINES}A"
fi

if [[ -t 1 ]]; then
  printf '\033[?25h'
fi

# Print clean final report
echo -e "  ${C_BOLD}FINAL REPORT${C_RESET} (${ACTUAL_S}s on ${IFACE} / ${PRIMARY_IP})"
echo -e "  Total Foreign Leakage : ${C_BOLD}${TOT}${C_RESET} pkts (${FINAL_SIZE}) | Rate: ${C_BOLD}${AVG_PPS} pps${C_RESET} (${FINAL_BW})"
echo -e "  NIC RX Drops / Missed : ${C_BOLD}+${DROP_DELTA}${C_RESET}"
echo -e "${C_CYAN}------------------------------------------------------------------${C_RESET}"
printf "  • Foreign Unicast (CAM Leakage) : %7d  (%6s pps)\n" "$UNI" "$UNI_PPS"
printf "  • ARP Broadcast Storm           : %7d  (%6s pps)\n" "$ARP" "$ARP_PPS"
printf "  • mDNS Multicast (UDP 5353)     : %7d  (%6s pps)\n" "$MDNS" "$MDNS_PPS"
printf "  • IPv6 / ICMPv6 Noise           : %7d  (%6s pps)\n" "$IP6" "$IP6_PPS"
printf "  • Other L2 Noise                : %7d  (%6s pps)\n" "$OTH" "$OTH_PPS"
if [[ "$ARP" -gt 0 && "$TOP_ARP_IP" != "N/A" ]]; then
  echo -e "  • Top ARP Storm Target IP       : ${C_YELLOW}${TOP_ARP_IP}${C_RESET} (${TOP_ARP_CNT} requests)"
fi
echo -e "${C_CYAN}==================================================================${C_RESET}"

# Automated Verdict
UNI_INT=$(awk -v p="$UNI_PPS" 'BEGIN {printf "%.0f", p}')
ARP_INT=$(awk -v p="$ARP_PPS" 'BEGIN {printf "%.0f", p}')

if [[ "$UNI_INT" -ge 20 ]]; then
  echo -e "  VERDICT: ${C_RED}${C_BOLD}CRITICAL CAM TABLE OVERFLOW / L2 LEAKAGE${C_RESET}"
  echo -e "  ${C_RED}Foreign unicast (${UNI_PPS} pps) is flooding your VM port with heavy${C_RESET}"
  echo -e "  ${C_RED}neighbor frames. This causes virtio queue stalls and video/QUIC lag.${C_RESET}"
  echo -e "  Action : Escalate to DC for Port Isolation, or migrate off this host."
elif [[ "$ARP_INT" -ge 300 ]]; then
  echo -e "  VERDICT: ${C_YELLOW}${C_BOLD}HIGH ARP BROADCAST STORM${C_RESET}"
  echo -e "  ${C_YELLOW}Noisy L2 bridge (${ARP_PPS} pps ARP). Kernel CPU wastes cycles in arp_process().${C_RESET}"
  echo -e "  Action : Apply early-drop shield (--protect) and ask DC for ARP suppression."
elif [[ "$ARP_INT" -ge 30 || "$UNI_INT" -ge 3 ]]; then
  echo -e "  VERDICT: ${C_YELLOW}${C_BOLD}MODERATE L2 BACKGROUND NOISE${C_RESET}"
  echo -e "  Noticeable L2 leakage, usually harmless unless it spikes at peak hours."
else
  echo -e "  VERDICT: ${C_GREEN}${C_BOLD}CLEAN L2 ISOLATION${C_RESET}"
  echo -e "  Port isolation on the hypervisor bridge looks healthy."
fi

if [[ "$UNI_INT" -ge 20 || "$ARP_INT" -ge 300 ]]; then
  echo -e "${C_CYAN}------------------------------------------------------------------${C_RESET}"
  echo -e "  ${C_BOLD}Quick local shield (drops garbage before Linux network stack):${C_RESET}"
  echo -e "  curl -sSL https://raw.githubusercontent.com/ethynnon/l2-watchdog/main/l2-watchdog.sh | sudo bash -s -- --protect"
  echo ""
  echo -e "  ${C_BOLD}Ready-to-paste DC ticket:${C_RESET}"
  echo -e "  ${C_DIM}Hello! On VM ${PRIMARY_IP} (${IFACE}) we observe continuous L2 leakage on the${C_RESET}"
  echo -e "  ${C_DIM}shared bridge: ${ARP_PPS} pps foreign ARP broadcasts and ${UNI_PPS} pps foreign unicast${C_RESET}"
  echo -e "  ${C_DIM}(CAM/FDB leakage, ${FINAL_BW}). Please enable Port Isolation (isolated=1) and${C_RESET}"
  echo -e "  ${C_DIM}ARP suppression on our hypervisor bridge port.${C_RESET}"
fi
echo -e "${C_CYAN}==================================================================${C_RESET}"
echo ""