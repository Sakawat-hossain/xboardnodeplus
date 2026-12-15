# XboardNodePlus

<div align="center">

![Go](https://img.shields.io/badge/Go-1.26-00ADD8.svg)
![Cores](https://img.shields.io/badge/Kernels-sing--box%20%2B%20Xray--core-blue.svg)
[![License](https://img.shields.io/badge/License-MPL--2.0-orange.svg)](./NOTICE.md)

</div>

## 📖 Introduction

**XboardNodePlus** is a hardened Go node runner for **XboardPlus** that embeds both **`sing-box`** and **`xray-core`**, combining WebSocket + REST synchronization, authoritative panel device leases, PROXY Protocol v2 termination, and strict SSRF protections into a single binary.

---

## ✨ Features

- ⚙️ **Dual Embedded Kernels:** Hot-swaps users without dropping active connections on `sing-box` and `xray-core` across VLESS, VMess, Trojan, Shadowsocks, AnyTLS, Hysteria/Hysteria2, TUIC, Naive, SOCKS, HTTP, and Mieru.
- 🛡️ **PROXY Protocol v2 Bridge + Trusted CIDRs:** Fronts `sing-box` TCP & V2Ray transports (`ws`, `grpc`, `httpupgrade`, `h2`) with `go-proxyproto` (`sing-box` 1.6+ compatible), preserves spoof-proof client IPs into `ConnTracker` / `admission.Manager`, and optionally restricts peers via `proxy_protocol_trusted_cidrs`.
- 🔒 **SSRF Hardening & `SO_REUSEPORT`:** Blocks `0.0.0.0/8` alongside private/loopback/link-local CIDRs in both kernels and preserves `sockopt.reusePort` across Xray stream settings.
- 👥 **Accurate Multi-Protocol Device Tracking:** Fixes `Naive` decimal user ID lookup so speed limits, device limits, and alive-IP reporting work identically across UUID-based and ID-based protocols.
- 🔄 **Zero-Downtime Lifecycle:** Handles 0-user initial boot and `0 ↔ >0` user transitions, triggers ACME certificate reloads while WebSocket is connected (with `Reconfigure` rollback on error), syncs sessions on `SingBox.Reload`, and pre-populates Xray limits before listeners start.
- 🚦 **Resilient Concurrency & Admission:** Deep-copies flushed alive-IP maps per consumer, fixes rate-limiter `io.ErrShortWrite` / `rate.InfDuration` hangs in `conntracker.go`, cleans up expired local leases, and fails-open on panel outage for unlimited users (`DeviceLimit <= 0`) while keeping limited users (`DeviceLimit > 0`) fail-closed.

---

## 🧩 XboardPlus Ecosystem

| Component | Repository | Role |
|---|---|---|
| **Control Panel** | [Sakawat-hossain/XboardPlus](https://github.com/Sakawat-hossain/XboardPlus) | Subscription billing, user database, WebSocket/REST panel & device leases |
| **VPN Node Agent** | [Sakawat-hossain/xboardnodeplus](https://github.com/Sakawat-hossain/xboardnodeplus) | Dual-core (`sing-box` + `xray-core`) node daemon (`xboard-node` + `xbctl`) |
| **L4 Relay & Panel** | [Sakawat-hossain/xboardrelayplus](https://github.com/Sakawat-hossain/xboardrelayplus) | Linux TCP/UDP relay with 2-hop PROXY v2 forwarding & SSH panel |

---

## 🚀 Quick Start

### One-Line Install (Linux systemd)

Machine mode (recommended for multi-protocol hosts managed from `XboardPlus`):

```bash
curl -fsSL https://raw.githubusercontent.com/Sakawat-hossain/xboardnodeplus/main/install.sh | sudo bash -s -- --mode machine --panel 'https://panel.example.com' --token 'MACHINE_TOKEN' --machine-id 1
```

Single-node mode:

```bash
curl -fsSL https://raw.githubusercontent.com/Sakawat-hossain/xboardnodeplus/main/install.sh | sudo bash -s -- --panel 'https://panel.example.com' --token 'SERVER_TOKEN' --node-id 1
```

### Manual Build

```bash
git clone https://github.com/Sakawat-hossain/xboardnodeplus.git && \
cd xboardnodeplus && \
go build -trimpath -o xboardnodeplus ./cmd/xboard-node && \
go build -trimpath -o xpctl ./cmd/xbctl
```

Cross-compile for Linux `amd64`:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o build/xboard-node-linux-amd64 ./cmd/xboard-node
```

### Configure & Run

```bash
cp config.yml.example config.yml
# Set your private panel.url, panel.token (or machine credentials), and node_id in config.yml
./xboardnodeplus -c config.yml
```

> Health endpoints bind to loopback (`127.0.0.1`) only. Never commit your private `config.yml` (already listed in `.gitignore`).

---

## 🧪 Verification & Testing

```bash
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./internal/tracker/... ./internal/admission/... ./internal/service/... ./internal/cert/... ./internal/kernel/singbox/...
```

---

## 📖 Documentation

- [Custom Outbounds Guide](./docs-custom-outbounds.md) — forward egress over WireGuard / VLESS / Hysteria2 tunnels (ideal for entry-terminated multi-protocol setups)
- [Custom Routes Guide](./docs-custom-routes.md)
- [DNS Providers Guide](./docs-dns-providers.md)
- [Verification Notes](./VERIFICATION.md)
- [Attribution & Provenance](./NOTICE.md)

---

## 🔔 Important Notes

1. **Trusted Relay Firewalling:** When `accept_proxy_protocol: true` is enabled on a node, restrict the node's `proxy_protocol_trusted_cidrs` setting **and** host firewall to trusted relay IPs only so unauthenticated clients cannot forge PROXY v2 headers.
2. **All-Protocol Device Counting Behind Relays:** L4 PROXY Protocol v2 carries real client IPs for TCP protocols; for UDP/QUIC protocols (`Hysteria2`, `TUIC`), deploy `xboardnodeplus` directly on the entry VPS and tunnel egress via `custom_outbounds` to preserve real client IPs cleanly.

---

## 📄 License & Attribution

Upstream `xboard-node` provenance and third-party MPL-2.0 / dependency licenses are documented in [NOTICE.md](./NOTICE.md).

## 📈 Star History

<a href="https://www.star-history.com/#Sakawat-hossain/xboardnodeplus&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/image?repos=Sakawat-hossain/xboardnodeplus&type=date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/image?repos=Sakawat-hossain/xboardnodeplus&type=date" />
   <img alt="Star History Chart" src="https://api.star-history.com/image?repos=Sakawat-hossain/xboardnodeplus&type=date" />
 </picture>
</a>
