#!/usr/bin/env bash
# ==============================================================================
# l2-watchdog — L2 Leakage, CAM Overflow & ARP Broadcast Storm Analyzer
# Read-only real-time network telemetry for Linux VPS / Dedicated Nodes
# ==============================================================================
set -u
export LC_ALL=C.UTF-8 2>/dev/null || export LC_ALL=en_US.UTF-8 2>/dev/null || true
shopt -s extglob

VERSION="2.0.1"
DURATION="${DURATION:-30}"
IFACE=""

# Soft, presentation-grade 256-color palette (easy on the eyes, broadly compatible)
if [[ -t 1 ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[38;5;245m'
  C_BAR_IDLE=$'\033[38;5;238m'
  C_BORDER=$'\033[38;5;74m'
  C_CYAN=$'\033[38;5;117m'
  C_GREEN=$'\033[38;5;78m'
  C_YELLOW=$'\033[38;5;215m'
  C_RED=$'\033[38;5;203m'
  C_TEXT=$'\033[38;5;252m'
  C_WHITE=$'\033[97m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_BAR_IDLE="" C_BORDER=""
  C_CYAN="" C_GREEN="" C_YELLOW="" C_RED="" C_TEXT="" C_WHITE=""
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

# Ensure tcpdump is installed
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

# Box drawing helpers (fixed 74 chars outer width: 70 inner chars)
BOX_INNER=70
H_LINE="────────────────────────────────────────────────────────────────────────"

box_top() {
  printf "\033[2K${C_BORDER}╭%s╮${C_RESET}\n" "$H_LINE"
}

box_sep() {
  printf "\033[2K${C_BORDER}├%s┤${C_RESET}\n" "$H_LINE"
}

box_bottom() {
  printf "\033[2K${C_BORDER}╰%s╯${C_RESET}\n" "$H_LINE"
}

box_row() {
  local raw="$1"
  local plain="${raw//$'\033'\[+([0-9;])m/}"
  local len="${#plain}"
  if (( len > BOX_INNER )); then
    raw="${plain:0:$BOX_INNER}"
    len=$BOX_INNER
  fi
  local pad_len=$((BOX_INNER - len))
  local pad=""
  if (( pad_len > 0 )); then
    printf -v pad "%*s" "$pad_len" ""
  fi
  printf "\033[2K${C_BORDER}│${C_RESET} %s%s ${C_BORDER}│${C_RESET}\n" "$raw" "$pad"
}

# Helpers for kernel stats & formatting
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
  local fill_col="$3"
  local filled
  filled=$(awk -v p="$pct" -v w="$width" 'BEGIN {
    if (p < 0) p = 0;
    if (p > 100) p = 100;
    printf "%d", int((p * w) / 100 + 0.5);
  }')
  local empty=$((width - filled))
  local f_str="" e_str=""
  for ((i=0; i<filled; i++)); do f_str+="█"; done
  for ((i=0; i<empty; i++)); do e_str+="░"; done
  printf "%s%s%s%s%s%s" "$fill_col" "$f_str" "$C_RESET" "$C_BAR_IDLE" "$e_str" "$C_RESET"
}

metric_color() {
  local kind="$1"
  local pps_int="$2"
  local pkts="$3"
  case "$kind" in
    unicast)
      if (( pps_int >= 20 )); then printf "%s" "$C_RED"
      elif (( pps_int >= 3 )); then printf "%s" "$C_YELLOW"
      elif (( pkts > 0 )); then printf "%s" "$C_GREEN"
      else printf "%s" "$C_DIM"
      fi
      ;;
    arp)
      if (( pps_int >= 300 )); then printf "%s" "$C_RED"
      elif (( pps_int >= 50 )); then printf "%s" "$C_YELLOW"
      elif (( pkts > 0 )); then printf "%s" "$C_GREEN"
      else printf "%s" "$C_DIM"
      fi
      ;;
    *)
      if (( pps_int >= 100 )); then printf "%s" "$C_RED"
      elif (( pps_int >= 20 )); then printf "%s" "$C_YELLOW"
      elif (( pkts > 0 )); then printf "%s" "$C_CYAN"
      else printf "%s" "$C_DIM"
      fi
      ;;
  esac
}

overall_status_color() {
  local u_pps="$1"
  local a_pps="$2"
  local tot_pps="$3"
  if (( u_pps >= 20 || a_pps >= 1500 )); then
    printf "%s" "$C_RED"
  elif (( a_pps >= 300 || u_pps >= 3 )); then
    printf "%s" "$C_YELLOW"
  elif (( a_pps >= 50 || tot_pps >= 50 )); then
    printf "%s" "$C_YELLOW"
  else
    printf "%s" "$C_GREEN"
  fi
}

# Sparkline buffer (36 points)
SPARK_LEN=36
SPARK_HIST=()
for ((i=0; i<SPARK_LEN; i++)); do
  SPARK_HIST+=(0)
done

push_spark() {
  local val="$1"
  SPARK_HIST=("${SPARK_HIST[@]:1}" "$val")
}

render_spark() {
  local peak="$1"
  local blocks=('▁' '▂' '▃' '▄' '▅' '▆' '▇' '█')
  local out=""
  local max_v="$peak"
  (( max_v < 10 )) && max_v=10
  for v in "${SPARK_HIST[@]}"; do
    if (( v <= 0 )); then
      out+="▁"
    else
      local idx=$(( v * 7 / max_v ))
      (( idx > 7 )) && idx=7
      (( idx < 0 )) && idx=0
      out+="${blocks[$idx]}"
    fi
  done
  printf "%s" "$out"
}

# Use RAM-backed /dev/shm if available to eliminate disk I/O at 10 FPS
SHM_BASE="/tmp"
[[ -d "/dev/shm" && -w "/dev/shm" ]] && SHM_BASE="/dev/shm"
TMP_DIR=$(mktemp -d "${SHM_BASE}/l2-watchdog.XXXXXX")
STATE_FILE="${TMP_DIR}/state"
TOP_ARP_FILE="${TMP_DIR}/top_arp"
echo "0 0 0 0 0 0 0 OK" > "$STATE_FILE"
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

if [[ -t 1 ]]; then
  printf '\033[?25l'
fi

# Animated pre-flight check (TTY only)
if [[ -t 1 ]]; then
  echo ""
  local_steps=(
    "Interface & Driver   : ${IFACE} (${DRIVER})"
    "Host IPv4 & Gateway  : ${PRIMARY_IP} -> ${GATEWAY}"
    "BPF Capture Filter   : -p (no-promisc), excluding ${#ALL_HOSTS[@]} host IP(s)"
    "Telemetry Engine     : tcpdump + POSIX awk + /proc/softirqs"
  )
  for step in "${local_steps[@]}"; do
    printf "  ${C_CYAN}⠋${C_RESET} %s\r" "$step"
    sleep 0.07
    printf "\033[2K  ${C_GREEN}✓${C_RESET} ${C_DIM}%s${C_RESET}\n" "$step"
  done
  sleep 0.12
  printf "\033[4A"
  for ((i=0; i<4; i++)); do printf "\033[2K\n"; done
  printf "\033[4A"
fi

# Static top card header
echo ""
box_top
box_row "${C_WHITE}${C_BOLD}L2-WATCHDOG${C_RESET} ${C_CYAN}v${VERSION}${C_RESET}  ${C_DIM}// Foreign L2 Leakage & ARP Storm Telemetry${C_RESET}"
box_sep
box_row "${C_DIM}Interface :${C_RESET} ${C_WHITE}${C_BOLD}${IFACE}${C_RESET} ${C_DIM}(${DRIVER})${C_RESET}   ${C_DIM}MAC:${C_RESET} ${C_TEXT}${OUR_MAC}${C_RESET}"
box_row "${C_DIM}Host IP   :${C_RESET} ${C_WHITE}${C_BOLD}${PRIMARY_IP}${C_RESET}   ${C_DIM}GW:${C_RESET} ${C_TEXT}${GATEWAY}${C_RESET}   ${C_DIM}Mode:${C_RESET} ${C_GREEN}no-promisc${C_RESET}"
box_sep

# Start tcpdump -> POSIX/mawk parser pipeline in background (zero child processes per frame)
(
  timeout --signal=INT "${DURATION}" tcpdump -l -p -e -nn -tt -i "$IFACE" "$BPF_FILTER" </dev/null 2>/dev/null | \
  awk -v our_mac="$OUR_MAC" -v state_file="$STATE_FILE" -v top_file="$TOP_ARP_FILE" '
  BEGIN {
    total=0; bytes=0; arp=0; unicast=0; mdns=0; ipv6=0; other=0;
    last_dump=0;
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

    if (ts - last_dump >= 0.10) {
      last_dump = ts;
      printf "%d %d %d %d %d %d %d OK\n", total, bytes, arp, unicast, mdns, ipv6, other > state_file;
      close(state_file);
    }
  }
  END {
    printf "%d %d %d %d %d %d %d OK\n", total, bytes, arp, unicast, mdns, ipv6, other > state_file;
    close(state_file);

    max_ip = "N/A"; max_cnt = 0;
    for (ip in arp_src) {
      if (arp_src[ip] > max_cnt) {
        max_cnt = arp_src[ip];
        max_ip = ip;
      }
    }
    printf "%s %d\n", max_ip, max_cnt > top_file;
    close(top_file);
  }'
) &
CAPTURE_PID=$!

START_MS=$(get_uptime_ms)
DUR_MS=$((DURATION * 1000))
START_SOFTIRQ=$(get_net_rx_softirq)
START_DROPS=$(get_rx_drops)

PREV_TOTAL=0
PREV_MS=$START_MS
PREV_SOFTIRQ=$START_SOFTIRQ
PEAK_PPS=0
TOT=0 TOT_BYTES=0 ARP=0 UNI=0 MDNS=0 IP6=0 OTH=0

BRAILLE=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
SPIN_IDX=0
TUI_LINES=12

draw_tui() {
  local elapsed_s="$1"
  local pct="$2"
  local spin="$3"
  local inst_pps="$4"
  local avg_pps="$5"
  local peak_pps="$6"
  local bw_str="$7"
  local rx_sirq_s="$8"
  local drop_delta="$9"
  local spark="${10}"

  local bar
  bar=$(make_bar "$pct" 36 "$C_GREEN")

  local u_pct=0 a_pct=0 m_pct=0 i_pct=0 o_pct=0
  if (( TOT > 0 )); then
    u_pct=$((UNI * 100 / TOT))
    a_pct=$((ARP * 100 / TOT))
    m_pct=$((MDNS * 100 / TOT))
    i_pct=$((IP6 * 100 / TOT))
    o_pct=$((OTH * 100 / TOT))
  fi

  local es_int="${elapsed_s%.*}"
  (( es_int < 1 )) && es_int=1
  local u_pps_i=$((UNI / es_int))
  local a_pps_i=$((ARP / es_int))
  local m_pps_i=$((MDNS / es_int))
  local i_pps_i=$((IP6 / es_int))
  local o_pps_i=$((OTH / es_int))
  local avg_i="${avg_pps%.*}"

  local cu ca cm ci co c_rate
  cu=$(metric_color "unicast" "$u_pps_i" "$UNI")
  ca=$(metric_color "arp"     "$a_pps_i" "$ARP")
  cm=$(metric_color "other"   "$m_pps_i" "$MDNS")
  ci=$(metric_color "other"   "$i_pps_i" "$IP6")
  co=$(metric_color "other"   "$o_pps_i" "$OTH")
  c_rate=$(overall_status_color "$u_pps_i" "$a_pps_i" "$avg_i")

  local u_bar a_bar m_bar i_bar o_bar
  u_bar=$(make_bar "$u_pct" 14 "$cu")
  a_bar=$(make_bar "$a_pct" 14 "$ca")
  m_bar=$(make_bar "$m_pct" 14 "$cm")
  i_bar=$(make_bar "$i_pct" 14 "$ci")
  o_bar=$(make_bar "$o_pct" 14 "$co")

  local line_prog line_spark line_rate line_kern
  printf -v line_prog  "${C_CYAN}%s${C_RESET} %s ${C_WHITE}${C_BOLD}%3d%%${C_RESET}  ${C_DIM}(%5.1fs / %ds)${C_RESET}" "$spin" "$bar" "$pct" "$elapsed_s" "$DURATION"
  printf -v line_spark "${C_DIM}Wave:${C_RESET} ${C_CYAN}%s${C_RESET}   ${C_DIM}Peak:${C_RESET} ${C_WHITE}%5d pps${C_RESET}" "$spark" "$peak_pps"
  printf -v line_rate  "${c_rate}●${C_RESET} ${C_DIM}Rate:${C_RESET} ${C_WHITE}${C_BOLD}%7s pps${C_RESET}  ${C_DIM}Avg:${C_RESET} ${C_TEXT}%7s pps${C_RESET}  ${C_DIM}BW:${C_RESET} ${C_CYAN}%s${C_RESET}" "$inst_pps" "$avg_pps" "$bw_str"
  printf -v line_kern  "  ${C_DIM}Kern:${C_RESET} ${C_TEXT}%6s sirq/s${C_RESET}  ${C_DIM}Drops:${C_RESET} ${C_TEXT}+%-5d${C_RESET}  ${C_DIM}Pkts:${C_RESET} ${C_TEXT}%8d${C_RESET}" "$rx_sirq_s" "$drop_delta" "$TOT"

  local r_u r_a r_m r_i r_o
  printf -v r_u "${cu}●${C_RESET} ${C_TEXT}Foreign Unicast (CAM Leak)${C_RESET} : ${C_WHITE}%8d${C_RESET}  %s %3d%%" "$UNI" "$u_bar" "$u_pct"
  printf -v r_a "${ca}●${C_RESET} ${C_TEXT}ARP Broadcast Storm${C_RESET}        : ${C_WHITE}%8d${C_RESET}  %s %3d%%" "$ARP" "$a_bar" "$a_pct"
  printf -v r_m "${cm}●${C_RESET} ${C_TEXT}mDNS Multicast (UDP 5353)${C_RESET}  : ${C_WHITE}%8d${C_RESET}  %s %3d%%" "$MDNS" "$m_bar" "$m_pct"
  printf -v r_i "${ci}●${C_RESET} ${C_TEXT}IPv6 / ICMPv6 Noise${C_RESET}        : ${C_WHITE}%8d${C_RESET}  %s %3d%%" "$IP6" "$i_bar" "$i_pct"
  printf -v r_o "${co}●${C_RESET} ${C_TEXT}Other L2 Noise${C_RESET}             : ${C_WHITE}%8d${C_RESET}  %s %3d%%" "$OTH" "$o_bar" "$o_pct"

  if [[ "$TUI_DRAWN" -eq 1 ]]; then
    printf "\033[${TUI_LINES}A"
  fi

  box_row "$line_prog"
  box_row "$line_spark"
  box_row "$line_rate"
  box_row "$line_kern"
  box_sep
  box_row "$r_u"
  box_row "$r_a"
  box_row "$r_m"
  box_row "$r_i"
  box_row "$r_o"
  box_bottom
  printf "\033[2K  ${C_DIM}Sampling L2 frames... Press Ctrl+C to abort.${C_RESET}\n"
  TUI_DRAWN=1
}

# 10 FPS live animation loop
while kill -0 "$CAPTURE_PID" 2>/dev/null; do
  NOW_MS=$(get_uptime_ms)
  ELAPSED_MS=$((NOW_MS - START_MS))
  (( ELAPSED_MS < 1 )) && ELAPSED_MS=1

  PCT=$((ELAPSED_MS * 100 / DUR_MS))
  (( PCT > 100 )) && PCT=100
  ELAPSED_S=$(awk -v e="$ELAPSED_MS" 'BEGIN {printf "%.1f", e/1000}')

  read -r r_tot r_bytes r_arp r_uni r_mdns r_ip6 r_oth r_mark < "$STATE_FILE" 2>/dev/null || true
  if [[ "${r_mark:-}" == "OK" ]]; then
    TOT="$r_tot"; TOT_BYTES="$r_bytes"; ARP="$r_arp"; UNI="$r_uni"
    MDNS="$r_mdns"; IP6="$r_ip6"; OTH="$r_oth"
  fi

  DT_MS=$((NOW_MS - PREV_MS))
  (( DT_MS < 50 )) && DT_MS=100

  NOW_SOFTIRQ=$(get_net_rx_softirq)
  NOW_DROPS=$(get_rx_drops)

  INST_PPS=$(awk -v d="$((TOT - PREV_TOTAL))" -v dt="$DT_MS" 'BEGIN {printf "%.1f", (d * 1000) / dt}')
  INST_INT=$(awk -v d="$((TOT - PREV_TOTAL))" -v dt="$DT_MS" 'BEGIN {printf "%.0f", (d * 1000) / dt}')
  (( INST_INT > PEAK_PPS )) && PEAK_PPS="$INST_INT"

  AVG_PPS=$(awk -v t="$TOT" -v e="$ELAPSED_MS" 'BEGIN {printf "%.1f", (t * 1000) / e}')
  RX_SIRQ_S=$(awk -v d="$((NOW_SOFTIRQ - PREV_SOFTIRQ))" -v dt="$DT_MS" 'BEGIN {printf "%.0f", (d * 1000) / dt}')
  BW_STR=$(format_bw "$TOT_BYTES" "$(awk -v e="$ELAPSED_MS" 'BEGIN {printf "%.3f", e/1000}')")
  DROP_DELTA=$((NOW_DROPS - START_DROPS))

  push_spark "$INST_INT"
  SPARK_STR=$(render_spark "$PEAK_PPS")

  SPIN="${BRAILLE[$SPIN_IDX]}"
  SPIN_IDX=$(( (SPIN_IDX + 1) % 10 ))

  if [[ -t 1 ]]; then
    draw_tui "$ELAPSED_S" "$PCT" "$SPIN" "$INST_PPS" "$AVG_PPS" "$PEAK_PPS" "$BW_STR" "$RX_SIRQ_S" "$DROP_DELTA" "$SPARK_STR"
  fi

  PREV_TOTAL=$TOT
  PREV_MS=$NOW_MS
  PREV_SOFTIRQ=$NOW_SOFTIRQ

  sleep 0.1
done

wait "$CAPTURE_PID" 2>/dev/null || true
CAPTURE_PID=""

# Final read after END block flush
END_MS=$(get_uptime_ms)
ACTUAL_MS=$((END_MS - START_MS))
(( ACTUAL_MS > DUR_MS )) && ACTUAL_MS=$DUR_MS
(( ACTUAL_MS < 1000 )) && ACTUAL_MS=$DUR_MS
ACTUAL_S=$(awk -v m="$ACTUAL_MS" 'BEGIN {printf "%.2f", m/1000}')

read -r r_tot r_bytes r_arp r_uni r_mdns r_ip6 r_oth r_mark < "$STATE_FILE" 2>/dev/null || true
if [[ "${r_mark:-}" == "OK" ]]; then
  TOT="$r_tot"; TOT_BYTES="$r_bytes"; ARP="$r_arp"; UNI="$r_uni"
  MDNS="$r_mdns"; IP6="$r_ip6"; OTH="$r_oth"
fi
read -r TOP_ARP_IP TOP_ARP_CNT < "$TOP_ARP_FILE" 2>/dev/null || true
TOP_ARP_IP="${TOP_ARP_IP:-N/A}"; TOP_ARP_CNT="${TOP_ARP_CNT:-0}"

END_SOFTIRQ=$(get_net_rx_softirq)
AVG_SIRQ_S=$(awk -v d="$((END_SOFTIRQ - START_SOFTIRQ))" -v s="$ACTUAL_S" 'BEGIN {printf "%.0f", d/s}')
END_DROPS=$(get_rx_drops)
DROP_DELTA=$((END_DROPS - START_DROPS))

AVG_PPS=$(awk -v t="$TOT" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')
UNI_PPS=$(awk -v t="$UNI" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')
ARP_PPS=$(awk -v t="$ARP" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')
MDNS_PPS=$(awk -v t="$MDNS" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')
IP6_PPS=$(awk -v t="$IP6" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')
OTH_PPS=$(awk -v t="$OTH" -v s="$ACTUAL_S" 'BEGIN {printf "%.1f", t/s}')

(( ${AVG_PPS%.*} > PEAK_PPS )) && PEAK_PPS="${AVG_PPS%.*}"

FINAL_BW=$(format_bw "$TOT_BYTES" "$ACTUAL_S")
FINAL_SIZE=$(format_bytes "$TOT_BYTES")
SPARK_STR=$(render_spark "$PEAK_PPS")

u_pct=0 a_pct=0 m_pct=0 i_pct=0 o_pct=0
if (( TOT > 0 )); then
  u_pct=$((UNI * 100 / TOT))
  a_pct=$((ARP * 100 / TOT))
  m_pct=$((MDNS * 100 / TOT))
  i_pct=$((IP6 * 100 / TOT))
  o_pct=$((OTH * 100 / TOT))
fi

UNI_INT=$(awk -v p="$UNI_PPS" 'BEGIN {printf "%.0f", p}')
ARP_INT=$(awk -v p="$ARP_PPS" 'BEGIN {printf "%.0f", p}')
MDNS_INT=$(awk -v p="$MDNS_PPS" 'BEGIN {printf "%.0f", p}')
IP6_INT=$(awk -v p="$IP6_PPS" 'BEGIN {printf "%.0f", p}')
OTH_INT=$(awk -v p="$OTH_PPS" 'BEGIN {printf "%.0f", p}')
AVG_INT=$(awk -v p="$AVG_PPS" 'BEGIN {printf "%.0f", p}')

cu=$(metric_color "unicast" "$UNI_INT" "$UNI")
ca=$(metric_color "arp"     "$ARP_INT" "$ARP")
cm=$(metric_color "other"   "$MDNS_INT" "$MDNS")
ci=$(metric_color "other"   "$IP6_INT" "$IP6")
co=$(metric_color "other"   "$OTH_INT" "$OTH")
c_avg=$(overall_status_color "$UNI_INT" "$ARP_INT" "$AVG_INT")

u_bar=$(make_bar "$u_pct" 12 "$cu")
a_bar=$(make_bar "$a_pct" 12 "$ca")
m_bar=$(make_bar "$m_pct" 12 "$cm")
i_bar=$(make_bar "$i_pct" 12 "$ci")
o_bar=$(make_bar "$o_pct" 12 "$co")

# Clear live TUI rows to replace with clean final presentation card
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

# Final Presentation Card
printf -v f_sum1 "${C_DIM}Duration  :${C_RESET} ${C_TEXT}%-8s${C_RESET}   ${C_DIM}Volume:${C_RESET} ${C_TEXT}%-10s${C_RESET}   ${C_DIM}Drops:${C_RESET} ${C_TEXT}+%d${C_RESET}" "${ACTUAL_S}s" "$FINAL_SIZE" "$DROP_DELTA"
printf -v f_sum2 "${c_avg}●${C_RESET} ${C_DIM}Avg Flood:${C_RESET} ${C_WHITE}${C_BOLD}%-10s${C_RESET}  ${C_DIM}Peak:${C_RESET} ${C_TEXT}%-10s${C_RESET}   ${C_DIM}BW:${C_RESET} ${C_CYAN}%s${C_RESET}" "${AVG_PPS} pps" "${PEAK_PPS} pps" "$FINAL_BW"
printf -v f_sum3 "${C_DIM}Waveform  :${C_RESET} ${C_CYAN}%s${C_RESET}   ${C_DIM}NET_RX:${C_RESET} ${C_TEXT}%s/s${C_RESET}" "$SPARK_STR" "$AVG_SIRQ_S"

box_row "$f_sum1"
box_row "$f_sum2"
box_row "$f_sum3"
box_sep
box_row "${C_WHITE}${C_BOLD}TRAFFIC BREAKDOWN${C_RESET}                          ${C_DIM}PKTS      RATE       SHARE${C_RESET}"

printf -v f_u "${cu}●${C_RESET} ${C_TEXT}Foreign Unicast (CAM Leak)${C_RESET}  ${C_WHITE}%8d${C_RESET}  %6s/s  %s %3d%%" "$UNI" "$UNI_PPS" "$u_bar" "$u_pct"
printf -v f_a "${ca}●${C_RESET} ${C_TEXT}ARP Broadcast Storm${C_RESET}         ${C_WHITE}%8d${C_RESET}  %6s/s  %s %3d%%" "$ARP" "$ARP_PPS" "$a_bar" "$a_pct"
printf -v f_m "${cm}●${C_RESET} ${C_TEXT}mDNS Multicast (UDP 5353)${C_RESET}   ${C_WHITE}%8d${C_RESET}  %6s/s  %s %3d%%" "$MDNS" "$MDNS_PPS" "$m_bar" "$m_pct"
printf -v f_i "${ci}●${C_RESET} ${C_TEXT}IPv6 / ICMPv6 Noise${C_RESET}         ${C_WHITE}%8d${C_RESET}  %6s/s  %s %3d%%" "$IP6" "$IP6_PPS" "$i_bar" "$i_pct"
printf -v f_o "${co}●${C_RESET} ${C_TEXT}Other L2 Noise${C_RESET}              ${C_WHITE}%8d${C_RESET}  %6s/s  %s %3d%%" "$OTH" "$OTH_PPS" "$o_bar" "$o_pct"

box_row "$f_u"
box_row "$f_a"
box_row "$f_m"
box_row "$f_i"
box_row "$f_o"

if (( ARP > 0 )) && [[ "$TOP_ARP_IP" != "N/A" ]]; then
  printf -v f_top "${C_DIM}Top ARP Target IP:${C_RESET} ${C_YELLOW}%-15s${C_RESET} ${C_DIM}(%d Who-Has requests)${C_RESET}" "$TOP_ARP_IP" "$TOP_ARP_CNT"
  box_row "$f_top"
fi

box_sep

if (( UNI_INT >= 20 )); then
  box_row "${C_RED}${C_BOLD}● STATUS: CRITICAL CAM TABLE OVERFLOW / L2 LEAKAGE${C_RESET}"
  box_row "${C_DIM}Heavy neighbor unicast (${UNI_PPS} pps) is flooding the VM port.${C_RESET}"
elif (( ARP_INT >= 1500 )); then
  box_row "${C_RED}${C_BOLD}● STATUS: SEVERE ARP BROADCAST STORM${C_RESET}"
  box_row "${C_DIM}Extreme L2 broadcast flood (${ARP_PPS} pps) on the shared bridge.${C_RESET}"
elif (( ARP_INT >= 300 )); then
  box_row "${C_YELLOW}${C_BOLD}● STATUS: HIGH ARP BROADCAST STORM${C_RESET}"
  box_row "${C_DIM}Unisolated L2 bridge (${ARP_PPS} pps ARP Who-Has flood).${C_RESET}"
elif (( ARP_INT >= 50 || UNI_INT >= 3 )); then
  box_row "${C_YELLOW}${C_BOLD}● STATUS: MODERATE L2 BACKGROUND NOISE${C_RESET}"
  box_row "${C_DIM}Noticeable L2 leakage (${AVG_PPS} pps), monitor during peak hours.${C_RESET}"
else
  box_row "${C_GREEN}${C_BOLD}● STATUS: CLEAN L2 ISOLATION${C_RESET}"
  box_row "${C_DIM}Hypervisor bridge isolation looks healthy (${AVG_PPS} pps total).${C_RESET}"
fi

box_bottom
echo ""