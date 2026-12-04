# l2-watchdog

> Real-time **L2 Leakage**, **CAM Table Overflow**, and **ARP Broadcast Storm** telemetry analyzer for Linux VPS & Dedicated nodes.

Non-intrusive, read-only diagnostic tool with a live 10 FPS terminal UI, real-time pps waveform sparkline, kernel `NET_RX` softirq tracking, and NIC RX drop counters.

---

## Quick Start

Run a 30-second diagnostic on any Linux server with a single command:

```bash
curl -sSL https://raw.githubusercontent.com/ethynnon/l2-watchdog/main/l2-watchdog.sh | sudo bash
```

### Options

```bash
# Custom capture duration (e.g. 60 seconds)
curl -sSL https://raw.githubusercontent.com/ethynnon/l2-watchdog/main/l2-watchdog.sh | sudo bash -s -- -d 60

# Specific network interface
curl -sSL https://raw.githubusercontent.com/ethynnon/l2-watchdog/main/l2-watchdog.sh | sudo bash -s -- -i ens3
```

---

## Preview

```text
╭────────────────────────────────────────────────────────────────────╮
│ L2-WATCHDOG v2.0.0  // Foreign L2 Leakage & ARP Storm Telemetry    │
├────────────────────────────────────────────────────────────────────┤
│ Interface : eth0 (virtio_net)   MAC: 52:54:00:xx:xx:xx             │
│ Host IP   : 13.143.176.165   GW: 13.143.176.1   Mode: -p (no-prom) │
├────────────────────────────────────────────────────────────────────┤
│ Duration  : 30.00s    Volume: 2.54 MB     Drops: +0                │
│ Avg Flood : 2122.3 pps  Peak : 2490 pps    BW: 693.6 Kbps          │
│ Waveform  : ▅▆▆▇▆▅▆▇█▇▆▆▅▆▇▆▅▆▇▆▅▆▇█▇▆▅▆▇▆▅▆▇▆▅▆  NET_RX: 2340/s   │
├────────────────────────────────────────────────────────────────────┤
│ TRAFFIC BREAKDOWN                         PKTS       RATE    SHARE │
│ ● Foreign Unicast (CAM Leak)       242     8.1/s  ░░░░░░░░░░░░   0%│
│ ● ARP Broadcast Storm            63316  2110.5/s  ████████████  99%│
│ ● mDNS Multicast (UDP 5353)          1     0.0/s  ░░░░░░░░░░░░   0%│
│ ● IPv6 / ICMPv6 Noise              109     3.6/s  ░░░░░░░░░░░░   0%│
│ ● Other L2 Noise                     1     0.0/s  ░░░░░░░░░░░░   0%│
│ Top ARP Target IP: 13.143.178.44   (1420 Who-Has requests)         │
├────────────────────────────────────────────────────────────────────┤
│ ▲ STATUS: HIGH ARP BROADCAST STORM                                 │
│ Unisolated L2 bridge (2110.5 pps ARP Who-Has flood).               │
╰────────────────────────────────────────────────────────────────────╯
```

---

## Metrics Explained

| Metric | Meaning |
| :--- | :--- |
| **Foreign Unicast (CAM Leak)** | Frames addressed to neighbor VMs leaking into your port due to switch/bridge MAC table overflow. High rates (20+ pps of full-MTU frames) saturate `virtio` queues and cause TCP/QUIC stuttering. |
| **ARP Broadcast Storm** | Unisolated L2 subnets flooding your NIC with `ARP Who-Has` broadcasts for scanned or unassigned IPs. |
| **mDNS / IPv6 Noise** | Multicast chatter (UDP 5353, Neighbor Discovery, Router Advertisements) leaking across neighbors. |
| **Waveform & Peak** | Live 10 FPS pps sparkline and burst peak recorded during the capture window. |
| **NET_RX & Drops** | Kernel `NET_RX` softirq rate (`/proc/softirqs`) and hardware/driver `rx_dropped` + `rx_missed_errors`. |