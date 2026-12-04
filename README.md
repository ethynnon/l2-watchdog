# l2-watchdog

Automated **L2 Leakage**, **CAM Table Overflow**, and **ARP Broadcast Storm** analyzer for Linux VPS / Dedicated nodes (with live TUI progress and optional `nftables netdev ingress` early-drop shield).

## Quick Start (One-liner)

Run a 30-second non-promiscuous L2 diagnostic on any Linux server:

```bash
curl -sSL https://raw.githubusercontent.com/ethynnon/l2-watchdog/main/l2-watchdog.sh | sudo bash
```

### Custom Duration (e.g. 60 seconds)

```bash
curl -sSL https://raw.githubusercontent.com/ethynnon/l2-watchdog/main/l2-watchdog.sh | sudo bash -s -- -d 60
```

### Enable Local Early-Drop Shield (`nftables netdev ingress`)

Drops foreign ARP broadcasts, foreign unicast (`meta pkttype other` / CAM leakage), and IPv6 noise **at the NIC driver hook** before the Linux kernel routing/ARP stack processes them, plus hardens `sysctl` (`arp_ignore=1`, `arp_accept=0`):

```bash
curl -sSL https://raw.githubusercontent.com/ethynnon/l2-watchdog/main/l2-watchdog.sh | sudo bash -s -- --protect
```

To remove the shield:

```bash
curl -sSL https://raw.githubusercontent.com/ethynnon/l2-watchdog/main/l2-watchdog.sh | sudo bash -s -- --unprotect
```

## What It Detects

* **Foreign Unicast (CAM Leakage):** Neighbor VM traffic leaking into your port due to switch/bridge MAC table overflow. Even 200–400 pps of full-MTU (1500B) neighbor frames can saturate `virtio` RX queues and cause packet drops / video & QUIC stuttering.
* **ARP Broadcast Storm:** Unisolated L2 subnets flooding your NIC with `ARP Who-has` broadcasts for dead/scanned IPs.
* **mDNS (UDP 5353) & IPv6/ICMPv6 Noise:** Multicast chatter from unisolated neighbor VMs.
* **Live Kernel Metrics:** `NET_RX` softirq rate (`/proc/softirqs`) and NIC `rx_dropped` / `rx_missed_errors`.
