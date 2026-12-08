#!/bin/sh
# ButterBuster Zero-Logs Relay Anti-Abuse Firewall Hardening
# Blocks outbound SMTP port 25, disables IPv6 forwarding, and applies in-memory rate limits
# without writing any user IP addresses to disk or syslog.

set -eu

# 1. Disable IPv6 to prevent dual-stack leaks
sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null
sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null

# 2. Block outbound SMTP (port 25) to prevent spam abuse
iptables -C OUTPUT -p tcp --dport 25 -j DROP 2>/dev/null || iptables -A OUTPUT -p tcp --dport 25 -j DROP
iptables -C FORWARD -p tcp --dport 25 -j DROP 2>/dev/null || iptables -A FORWARD -p tcp --dport 25 -j DROP

# 3. Rate-limit new TCP/UDP connections on relay ports (in-memory hashlimit, zero logging)
iptables -C INPUT -p tcp --dport 8443 -m state --state NEW -m hashlimit \
  --hashlimit-name bb_tls --hashlimit-above 60/min --hashlimit-burst 30 \
  --hashlimit-mode srcip -j DROP 2>/dev/null || \
iptables -A INPUT -p tcp --dport 8443 -m state --state NEW -m hashlimit \
  --hashlimit-name bb_tls --hashlimit-above 60/min --hashlimit-burst 30 \
  --hashlimit-mode srcip -j DROP

iptables -C INPUT -p udp --dport 51820 -m hashlimit \
  --hashlimit-name bb_wg --hashlimit-above 120/min --hashlimit-burst 60 \
  --hashlimit-mode srcip -j DROP 2>/dev/null || \
iptables -A INPUT -p udp --dport 51820 -m hashlimit \
  --hashlimit-name bb_wg --hashlimit-above 120/min --hashlimit-burst 60 \
  --hashlimit-mode srcip -j DROP

echo "ButterBuster relay firewall hardening applied (zero-logs mode)."
