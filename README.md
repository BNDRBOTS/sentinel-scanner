# SENTINEL — Forensic Literal Scanner

A clean, user-friendly, defensive forensic tool that inventories **every socket your OS will disclose**, attributes it to a process where permitted, classifies the destination against a local service / Terms-of-Service registry, flags anomalies, and writes a **SHA-256 hash-chained evidence log** you can verify later.

It is *not* malware and does not intercept anyone else's traffic. It watches **this machine's** metadata.

## Run it (your computer)

Requirements: Python 3.10+. Optional: `pip install psutil` (falls back to `ss` on Linux).

```bash
# Dashboard (recommended)
python3 app.py            # open http://localhost:8765
# Windows:  py app.py
# For FULL process attribution run elevated:
#   Windows: right-click Terminal → Run as administrator → py app.py
#   macOS/Linux: sudo python3 app.py
```

CLI:

```bash
python3 scanner.py snapshot                 # one inventory + anomalies
python3 scanner.py watch --interval 5 --minutes 10
python3 scanner.py report                   # evidence/forensic_report.html + .json
python3 scanner.py verify                   # check the evidence hash chain
```

## What it does

1. **Live inventory** — TCP/UDP sockets, direction (outbound / listening / loopback), local+remote IP:port, status, owning process (name, PID, exe path, cmdline, start time).
2. **Destination resolution** — reverse DNS (cached, time-boxed) → domain, matched against `known_services.json`.
3. **Service / ToS matching** — each known service carries its owner, category, declared data, and its own privacy-policy + terms URLs. Unknown destinations are flagged *because* there is no policy on file to check against.
4. **Anomaly engine** — first-seen destinations, unknown parties, ad/tracker endpoints contacted by non-browser apps, cleartext ports (FTP/Telnet/HTTP…), high-risk non-standard ports, IP-only connections, high-abuse TLDs, generated-looking domains, periodic beacon-like contact, exposed `0.0.0.0` listeners, volume spikes, unattributed sockets.
5. **Legal-review flags** — where a transfer *may* engage notification/consent duties (unknown recipient, tracker mismatch, cleartext personal-data risk, suspected unauthorised access), it is flagged for human + counsel review **with the reason stated**. This is not a legal finding and not legal advice.
6. **Evidence integrity** — every snapshot/anomaly is appended to `evidence/evidence.jsonl` with `hash = SHA256(seq+ts+kind+prev_hash+payload)`. Any later edit breaks `python3 scanner.py verify`.

## What it cannot do — the gaps (shown in-app, highest level)

- **Encrypted payloads are invisible.** HTTPS/TLS/QUIC/VPN hide content. SENTINEL proves who→where→when→port, not what was said. Decryption would need an admin MITM proxy + trusted CA — a separate, deliberate authorisation.
- **Privilege ceiling.** Without Administrator/root, other users'/system sockets are unattributed; kernel rootkits can hide sockets from user-space APIs entirely.
- **Polling misses** connections shorter than the poll interval. Packet capture (Npcap/tcpdump, admin + drivers) is the next tier.
- **DoH / hardcoded IPs / shared CDN IPs** collapse domain attribution — IP ≠ identity.
- **Process ≠ behaviour.** Code injected into a trusted process inherits its name.
- **ToS matching is heuristic.** Only counsel can decide breach/notification duties (GDPR, CCPA/CPRA, sector law).
- Containers/VMs/VPNs encapsulate inner traffic; per-socket byte counts aren't exposed by the OS; proxies/NAT hide the origin.

## Security hardening (v1.1.0 — see CHANGELOG.md)

- The dashboard API rejects non-allowlisted `Host` headers and cross-origin POSTs
  (DNS-rebinding/CSRF defence). Localhost, LAN IP literals and the Arena preview host
  work as before; a custom hostname needs `SENTINEL_ALLOWED_HOSTS=myhost`.
- **Before exposing the dashboard beyond your own machine, set a token:**
  `SENTINEL_TOKEN=<long-random-string> python3 app.py` (the dashboard prompts for it once
  per browser session). Default is off for local-only use — on a shared network that is
  a known residual risk, not a silent one.
- Process cmdlines are secret-redacted at collection (`--token=`, passwords, Bearer/Basic
  auth, URL passwords), errors are surfaced in the dashboard/API (`errors`) instead of
  swallowed, and the evidence chain is locked across both threads *and* processes
  (safe to run `scanner.py snapshot` while the dashboard is up).
- **Deprecated: none. Removed: none.** Full patch list, residuals, and regression
  evidence: `CHANGELOG.md`. The forensic audit pairs behind the patch: `AUDIT_QA.json`.

## Make it yours

- Edit `known_services.json`: add every app/service you use, its domains, category, and the privacy-policy URL **+ date you captured it**. Unknowns then mean something.
- Establish a **baseline on a known-clean state**, then watch for *first-seen* destinations.
- Export `evidence/forensic_report.html` and keep the `.jsonl` chain untouched for chain-of-custody.

## Files

| File | Purpose |
|---|---|
| `app.py` | Dashboard server (stdlib only, port 8765) |
| `scanner.py` | Engine + CLI |
| `known_services.json` | Editable service/ToS registry (seed generated on first run) |
| `evidence/evidence.jsonl` | Hash-chained evidence log |
| `evidence/forensic_report.html/.json` | Exportable report |
| `data/baseline.json` | Seen-destination baseline |
