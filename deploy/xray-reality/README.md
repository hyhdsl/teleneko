# Optional VLESS + XTLS-Vision + REALITY Transport Templates

This directory provides locked-down reference templates for tunneling **teleneko**'s native **TLS 1.3** binary protocol through an external, process-isolated `xray-core` (`VLESS + XTLS-Vision + REALITY`) transport.

> [!IMPORTANT]
> **End-to-End Security Preserved**: The outer REALITY tunnel provides active-probe resistance and TLS fingerprint camouflage only. **teleneko** keeps its inner **TLS 1.3** handshake, certificate SAN/IP verification, **SPKI SHA-256 pinning**, Track A `DualKeyEnvelope`, and Track B `Double Ratchet` completely intact. Using `flow: "xtls-rprx-vision"` pads inner TLS 1.3 handshake records to mitigate TLS-in-TLS traffic-analysis signatures.

## Security Boundaries Built Into These Templates

1. **No Open Relay / No SSRF (Server Side)**: `server-xray-reality.json.example` uses a strict routing allowlist that permits forwarding **only** to `127.0.0.1:7443` (`teleneko-server`'s TLS binary port). All public IPs, private LAN ranges, local database ports (e.g., MySQL `3306`), control-plane HTTP endpoints, and cloud metadata addresses (`169.254.169.254`) are dropped via `blackhole`.
2. **Single-Purpose Client Inbound (Client Side)**: `client-xray-reality.json.example` binds only to `127.0.0.1:10808` and routes **only** traffic targeting the configured `teleneko-server` endpoint through the VLESS/REALITY outbound; all other destinations are dropped via `blackhole`.
3. **Process & License Isolation**: `xray-core` (MPL-2.0) runs as an independent external process rather than being linked into `teleneko` (AGPL-3.0-only).

## Quick Setup

1. **Generate credentials on the server**:
   ```bash
   xray uuid
   xray x25519
   openssl rand -hex 8   # shortId (1..16 hex chars)
   ```
2. **Configure the server**:
   - Copy `server-xray-reality.json.example` to `/etc/xray/teleneko-reality.json` (`chmod 0600`).
   - Replace every `<REPLACE_WITH_...>` placeholder.
   - Bind `teleneko-server` TLS listener to `127.0.0.1:7443` (or keep it firewalled behind your REALITY host).
3. **Configure the client**:
   - Copy `client-xray-reality.json.example` to a private user config path (`chmod 0600`) and replace every `<REPLACE_WITH_...>` placeholder.
   - Start `xray run -c client-xray-reality.json`.
   - Set `[server] proxy_url` in your `client.toml`:
     ```toml
     [server]
     host = "127.0.0.1"
     port = 7443
     proxy_url = "socks5h://<LOCAL_SOCKS_USER>:<LOCAL_SOCKS_PASSWORD>@127.0.0.1:10808"
     pinned_server_spki_sha256s = "<YOUR_SERVER_TLS_SPKI_SHA256>"
     ```
   - Alternatively, `client-core` also supports standard `http://[user:pass@]host:port` (`HTTP CONNECT`) and `socks5h://[user:pass@]host:port` proxies (including Tor or corporate proxies).
