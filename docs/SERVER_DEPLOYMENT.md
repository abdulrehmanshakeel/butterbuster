# ButterBuster Zero-Logs Multi-Hop VPS Deployment Guide

Deploy lightweight Entry + Exit relays on any \$5–\$20/month Linux VPS (Ubuntu 24.04 / Debian 12 / Alpine) using [`server/relays/`](../server/relays).

---

## 1. Prerequisites
- Docker Engine + Docker Compose plugin
- Open firewall ports: `8443/tcp` (SOCKS5-over-TLS), `51820/udp` (WireGuard), `22/tcp` (SSH)
- TLS certificate & private key placed in `server/relays/certs/relay.crt` and `server/relays/certs/relay.key`

---

## 2. Apply Zero-Logs Firewall & Start Relay
```bash
cd server/relays
chmod +x firewall-hardening.sh
sudo ./firewall-hardening.sh
docker compose up -d --build
```

### Zero-Logs & Anti-Abuse Guarantees
- **`logging: driver: "none"`** + `stunnel` `output = /dev/null` (`debug = 0`): Zero access logs or IP addresses written to disk.
- **`read_only: true` + `tmpfs`**: Container rootfs is immutable.
- **Port 25 Blocked**: Outbound SMTP (`tcp/25`) is dropped in `iptables` (`OUTPUT` and `FORWARD`).
- **Rate Limiting**: In-memory `hashlimit` caps new connections per source IP without logging.

---

## 3. Connect Desktop & Android (`MultiHopPro`)
1. Activate Pro on Desktop/Android (`16-digit account code` or Google Play subscription).
2. Set `RoutingMode::MultiHopPro`:
   - **Entry Relay**: `<VPS_PUBLIC_IP>:8443`
   - **Entry SNI**: `<your-relay-domain>`
   - **Protocol**: `Socks5OverTls` (or `WireGuard` via `51820/udp`).
