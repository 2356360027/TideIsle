# AI Agent Instructions — PrivateLink

When the user asks you to set up a newly purchased VPS and configure this Windows VPN client, **read and follow [`AI_SETUP_GUIDE.md`](./AI_SETUP_GUIDE.md) end-to-end**.

## Key Invariants
1. **Never expose secrets**: Never print SSH passwords, REALITY private keys, UUIDs, Hysteria2/TUIC passwords, or full share URIs to terminal output, chat replies, or Git-tracked files. Keep server metadata files `0600` on the VPS and delete local plaintext metadata immediately after importing into DPAPI (`profiles.dpapi`).
2. **Never break SSH or existing services**: Do not edit SSH config/ports or flush unknown firewall rules. If TCP 443 is already used by nginx/caddy, pass `--vision-port 9443` to `privatelink-bootstrap.sh`.
3. **Standard deployment workflow**:
   - Provision VPS with `scripts/server/privatelink-bootstrap.sh` (official `sing-box 1.14.0`, VLESS Vision + h2mux) and `scripts/server/privatelink-hy2.sh` (recommended primary: Hysteria2 UDP 443 + port hopping `20000-20999`). Optionally add TUIC (`privatelink-tuic.sh`), TCP BBR (`privatelink-net.sh`), and dual-stack IPv6 (`privatelink-ipv6.sh`).
   - Prepare Windows runtime (`sing-box.exe` 1.14.0 + `wintun.dll` 0.14.1) via `scripts/Download-Runtime.ps1` (if GitHub is unreachable locally, download the official zips on the VPS, `scp` them back, and pass `-SingBoxZip` / `-WintunZip` for SHA-256 verified extraction).
   - Build client via `scripts/Build-App.ps1` and verify/import nodes via `scripts/Import-Node.ps1` (runs isolated exit-IP preflight before writing encrypted `app\data\profiles.dpapi`).
4. **No insecure TLS**: Hysteria2 and TUIC self-signed certificates must use `pinSHA256` (`certificate_public_key_sha256`), never `insecure=1`.
