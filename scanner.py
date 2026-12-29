#!/usr/bin/env python3
"""
SENTINEL — Forensic Literal Network Scanner
============================================
Defensive forensic tool: inventories every socket this OS will disclose,
attributes it to a process where permitted, classifies the destination
against a local Service / Terms-of-Service registry, flags anomalies,
and writes a SHA-256 hash-chained evidence log.

It observes METADATA (who, where, when, port, status, volume deltas).
It does NOT decrypt TLS/HTTPS, does NOT intercept other machines,
and does NOT make legal findings. See GAPS in the dashboard / README.

Usage:
  python3 scanner.py snapshot            # one inventory + anomalies
  python3 scanner.py watch --interval 5 --minutes 10
  python3 scanner.py report              # forensic_report.html + .json
  python3 scanner.py verify              # verify evidence hash chain
  python3 app.py                         # dashboard on http://0.0.0.0:8765
"""
import argparse, contextlib, hashlib, html, ipaddress, json, os, re, socket, sys, threading, time
try:
    import fcntl
except ImportError:
    fcntl = None  # Windows: msvcrt used in _evidence_lock
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout
from datetime import datetime, timezone
from pathlib import Path

try:
    import psutil
except ImportError:
    psutil = None

BASE = Path(__file__).resolve().parent
EVIDENCE = BASE / "evidence" / "evidence.jsonl"
STATE_FILE = BASE / "data" / "baseline.json"
REGISTRY_FILE = BASE / "known_services.json"

def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()

# ---- surfaced (not swallowed) errors: deduped, capped, shown in state()
ERRORS = []
def note_error(where, exc, loud=False):
    msg = f"{where}: {type(exc).__name__}: {exc}" if isinstance(exc, BaseException) else f"{where}: {exc}"
    if ERRORS and ERRORS[-1]["message"] == msg:
        ERRORS[-1]["count"] = ERRORS[-1].get("count", 1) + 1; ERRORS[-1]["ts"] = now_iso(); return
    ERRORS.append({"ts": now_iso(), "where": str(where), "message": msg, "count": 1})
    del ERRORS[:-100]
    if loud: print(f"[error] {msg}", file=sys.stderr, flush=True)

def atomic_write_text(path, text):
    """Write via temp file + fsync + os.replace so a crash cannot truncate evidence inputs."""
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w") as f:
        f.write(text); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path)

_SECRET_PATTERNS = [
    # scheme tokens first, or the generic key=value rule would consume only the word "Bearer"/"Basic"
    (re.compile(r"(?i)\b(bearer|basic)\s+\S+"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)(https?://[^/\s:@]+:)[^/\s:@]+@"), r"\1[REDACTED]@"),
    (re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|token|password|passwd|pwd|secret|client[_-]?secret|authorization)(\s*[=: ]\s*|\s+)(\S+)"), r"\1\2[REDACTED]"),
]
def redact_cmdline(text: str) -> str:
    """Redact CLI-carried secrets at the source so API state, HTML and JSON reports are all covered."""
    out = text or ""
    for pat, repl in _SECRET_PATTERNS: out = pat.sub(repl, out)
    return out

_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
def is_internal_ip(rip: str) -> bool:
    """Private/loopback/link-local, excluding RFC5737/3849 documentation ranges that ip.is_private mislabels."""
    if not rip: return False
    try: ip = ipaddress.ip_address(rip)
    except Exception: return False
    if any(ip in n for n in _DOC_NETS): return False
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local)

# ---------------------------------------------------------------- registry
# Local, editable seed registry. This is a HEURISTIC mapping aid, not a
# legal determination. Add the apps/services you actually use, with the
# privacy-policy URL + version/date you captured them.
DEFAULT_REGISTRY = [
    {"name":"Google / Alphabet","owner":"Google LLC","category":"Cloud & Productivity / Advertising","domains":["google.com","googleapis.com","gstatic.com","googletagmanager.com","google-analytics.com","analytics.google.com","doubleclick.net","googlesyndication.com","youtube.com","ytimg.com","gmail.com"],"risk_terms":["doubleclick.net","googlesyndication.com","google-analytics.com","analytics.google.com"],"privacy_url":"https://policies.google.com/privacy","terms_url":"https://policies.google.com/terms","declared":"Account, usage, device, location (if enabled)","notes":"AdTech domains present inside a non-browser process is a mismatch worth review."},
    {"name":"Microsoft","owner":"Microsoft Corp.","category":"OS / Cloud / Productivity","domains":["microsoft.com","windows.com","windows.net","live.com","office.com","office365.com","azure.com","msn.com","bing.com"],"privacy_url":"https://privacy.microsoft.com/privacystatement","terms_url":"https://www.microsoft.com/en-us/servicesagreement","declared":"Account, device, diagnostics/telemetry","notes":"Telemetry endpoints are expected for Windows diagnostics; volume/frequency spikes are not."},
    {"name":"Apple","owner":"Apple Inc.","category":"OS / Cloud","domains":["apple.com","icloud.com","mzstatic.com","cdn-apple.com"],"privacy_url":"https://www.apple.com/legal/privacy/","terms_url":"https://www.apple.com/legal/internet-services/terms/site.html","declared":"Account, device, iCloud content you store","notes":""},
    {"name":"Amazon AWS / Alexa","owner":"Amazon.com Inc.","category":"Cloud / Voice / Commerce","domains":["amazonaws.com","amazon.com","images-amazon.com","alexa.com"],"privacy_url":"https://www.amazon.com/gp/help/customer/display.html?nodeId=GX7NJQ4ZB8MHFR71","terms_url":"https://www.amazon.com/gp/help/customer/display.html?nodeId=508088","declared":"Account, orders, voice recordings (Alexa), device","notes":"Many unrelated apps host on AWS — 'AWS' alone does not identify the app."},
    {"name":"Cloudflare","owner":"Cloudflare Inc.","category":"CDN / DNS / Security","domains":["cloudflare.com","cloudflare.net","workers.dev","pages.dev"],"privacy_url":"https://www.cloudflare.com/privacypolicy/","terms_url":"https://www.cloudflare.com/terms/","declared":"Network, security & performance logs","notes":"Shared CDN: thousands of customers share IPs. Domain attribution is often impossible from IP alone."},
    {"name":"Meta (Facebook / Instagram)","owner":"Meta Platforms","category":"Social / Advertising","domains":["facebook.com","fbcdn.net","instagram.com","cdninstagram.com","meta.com"],"risk_terms":["facebook.com"],"privacy_url":"https://www.facebook.com/privacy/policy/","terms_url":"https://www.facebook.com/legal/terms","declared":"Account, content, location, device, off-platform activity (Meta Pixel)","notes":"Pixel/analytics receiving data from an unrelated local app is a classic mismatch."},
    {"name":"TikTok / ByteDance","owner":"TikTok Pte. Ltd.","category":"Social / Entertainment","domains":["tiktok.com","tiktokcdn.com","byteoversea.com","ibytedtos.com","musical.ly"],"privacy_url":"https://www.tiktok.com/legal/page/global/tiktok-privacy-policy/en","terms_url":"https://www.tiktok.com/legal/page/global/terms-of-service/en","declared":"Account, content, device, browsing/video behaviour","notes":""},
    {"name":"Netflix","owner":"Netflix Inc.","category":"Streaming","domains":["netflix.com","nflxvideo.net","nflximg.net"],"privacy_url":"https://help.netflix.com/legal/privacy","terms_url":"https://help.netflix.com/legal/termsofuse","declared":"Account, viewing history, device","notes":"High sustained downstream volume from a streamer is expected."},
    {"name":"Spotify","owner":"Spotify AB","category":"Streaming / Music","domains":["spotify.com","scdn.co","spotifycdn.com"],"privacy_url":"https://www.spotify.com/legal/privacy-policy/","terms_url":"https://www.spotify.com/legal/end-user-agreement/","declared":"Account, listening, device","notes":""},
    {"name":"Mozilla Firefox","owner":"Mozilla Corp.","category":"Browser","domains":["mozilla.org","mozilla.net","firefox.com","mozaws.net"],"privacy_url":"https://www.mozilla.org/en-US/privacy/","terms_url":"https://www.mozilla.org/en-US/about/legal/terms/firefox/","declared":"Minimal telemetry (configurable), account sync","notes":""},
    {"name":"GitHub","owner":"GitHub / Microsoft","category":"Developer / Cloud","domains":["github.com","githubusercontent.com","githubassets.com"],"privacy_url":"https://docs.github.com/en/site-policy/privacy-policies/github-privacy-statement","terms_url":"https://docs.github.com/en/site-policy/github-terms/github-terms-of-service","declared":"Account, repositories, usage","notes":""},
    {"name":"OpenAI","owner":"OpenAI","category":"AI Service","domains":["openai.com","chatgpt.com","oaistatic.com","oaiusercontent.com"],"privacy_url":"https://openai.com/policies/privacy-policy","terms_url":"https://openai.com/policies/terms-of-use","declared":"Account, prompts/content you submit, device/usage","notes":"Anything typed into an AI app leaves the machine — that is the declared function, review data entered."},
    {"name":"Anthropic","owner":"Anthropic","category":"AI Service","domains":["anthropic.com","claude.ai","claudeusercontent.com"],"privacy_url":"https://www.anthropic.com/legal/privacy","terms_url":"https://www.anthropic.com/legal/terms","declared":"Account, prompts/content you submit, device/usage","notes":"Same caution as other AI services."},
    {"name":"Discord","owner":"Discord Inc.","category":"Messaging / Voice","domains":["discord.com","discordapp.net","discordcdn.com"],"privacy_url":"https://discord.com/privacy","terms_url":"https://discord.com/terms","declared":"Account, messages, voice, device","notes":"Persistent QUIC/UDP voice ports are expected during calls."},
    {"name":"Slack","owner":"Slack / Salesforce","category":"Messaging / Productivity","domains":["slack.com","slack-edge.com","slack-msgs.com"],"privacy_url":"https://slack.com/privacy","terms_url":"https://slack.com/terms-of-service","declared":"Account, workspace content, device/usage","notes":""},
    {"name":"Zoom","owner":"Zoom Video Communications","category":"Video Conferencing","domains":["zoom.us","zoom.com","zoomgov.com"],"privacy_url":"https://zoom.us/privacy","terms_url":"https://zoom.us/terms","declared":"Account, meetings, device/network","notes":""},
    {"name":"Adobe","owner":"Adobe Inc.","category":"Productivity / Cloud","domains":["adobe.com","adobedc.net","adobe.io"],"privacy_url":"https://www.adobe.com/privacy/policy.html","terms_url":"https://www.adobe.com/legal/terms.html","declared":"Account, documents, device/telemetry","notes":"Adobe apps commonly phone home for licensing/telemetry — documented behaviour."},
    {"name":"Docker / Kubernetes endpoints","owner":"Docker Inc. / CNCF","category":"Developer Infrastructure","domains":["docker.com","docker.io","registry.docker.io","k8s.io","kubernetes.io"],"privacy_url":"https://www.docker.com/legal/privacy-policy","terms_url":"https://www.docker.com/legal/terms","declared":"Account, image/plugin metadata","notes":"Localhost listeners for Docker Desktop are normal; LAN-exposed ones are not."},
    {"name":"Ubuntu / Canonical","owner":"Canonical Ltd.","category":"OS Update","domains":["ubuntu.com","canonical.com","archive.ubuntu.com","ports.ubuntu.com"],"privacy_url":"https://ubuntu.com/legal/data-privacy","terms_url":"https://ubuntu.com/legal/terms-and-policies","declared":"Update/telemetry (configurable)","notes":""},
    {"name":"Known AdTech / Trackers (catch-all)","owner":"Various","category":"Advertising / Tracking","domains":["doubleclick.net","googlesyndication.com","taboola.com","outbrain.com","criteo.com","scorecardresearch.com","quantserve.com","amazon-adsystem.com","adsrvr.org","pubmatic.com","rubiconproject.com","sharethrough.com","moatads.com","adsafeprotected.com"],"privacy_url":"","terms_url":"","declared":"Cross-site browsing / device identifiers for ad targeting","notes":"Presence inside a non-browser, non-ad-supported app = flag for review. No single ToS — depends on publisher."},
]

def load_registry():
    if REGISTRY_FILE.exists():
        try:
            data = json.loads(REGISTRY_FILE.read_text())
            if isinstance(data, list) and data and all(isinstance(x, dict) for x in data): return data
            note_error("load_registry", "known_services.json is not a non-empty list of objects; using built-in defaults in memory only, file left untouched", loud=True)
        except Exception as e:
            # Never overwrite the operator's file on a parse error (v1 silently destroyed it).
            note_error("load_registry", e, loud=True)
        return DEFAULT_REGISTRY
    try: atomic_write_text(REGISTRY_FILE, json.dumps(DEFAULT_REGISTRY, indent=2))
    except Exception as e: note_error("load_registry seed write", e, loud=True)
    return DEFAULT_REGISTRY

REGISTRY = load_registry()

def classify(domain: str, ip: str):
    d = (domain or "").lower().strip(".")
    for svc in REGISTRY:
        if d and any(d == dom or d.endswith("." + dom) for dom in svc.get("domains", [])):
            is_risk = any(d == r or d.endswith("." + r) for r in svc.get("risk_terms", [])) or svc.get("category") == "Advertising / Tracking"
            return svc, is_risk
    return None, False

# ---------------------------------------------------------------- reverse DNS (cached, time-boxed)
_dns_cache = {}
_dns_lock = threading.Lock()
def reverse_dns(ip: str, timeout=0.9):
    if not ip or ip in ("127.0.0.1","::1","0.0.0.0",""): return "localhost" if ip in ("127.0.0.1","::1") else ""
    with _dns_lock:
        if ip in _dns_cache: return _dns_cache[ip]
    result = {}
    def _lookup():
        try: result["name"] = socket.gethostbyaddr(ip)[0]
        except Exception: result["name"] = ""
    # Daemon thread + timed join: the caller is never held hostage by a slow
    # resolver (v1's executor shutdown(wait=True) defeated result(timeout=...)).
    t = threading.Thread(target=_lookup, daemon=True); t.start(); t.join(timeout)
    name = result.get("name", "") if not t.is_alive() else ""
    with _dns_lock:
        if len(_dns_cache) >= 4096: _dns_cache.clear()  # bounded: evict wholesale rather than leak
        _dns_cache[ip] = name
    return name

# ---------------------------------------------------------------- evidence chain
@contextlib.contextmanager
def _evidence_lock():
    """Cross-process exclusive lock (fcntl on POSIX, msvcrt on Windows) around
    re-read-tail + append, so CLI and dashboard processes cannot fork the chain."""
    EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    f = open(EVIDENCE.parent / ".evidence.lock", "a+")
    try:
        if fcntl is not None:
            fcntl.flock(f, fcntl.LOCK_EX)
        else:
            import msvcrt; f.seek(0); msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
        yield
    finally:
        try:
            if fcntl is not None: fcntl.flock(f, fcntl.LOCK_UN)
            else:
                import msvcrt; f.seek(0); msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        except Exception: pass
        f.close()

class EvidenceLog:
    def __init__(self):
        self.seq = 0; self.prev = "GENESIS"; self._lock = threading.Lock()
        EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
        if EVIDENCE.exists():
            try:
                lines = EVIDENCE.read_text().strip().splitlines()
                if lines:
                    last = json.loads(lines[-1]); self.seq = last.get("seq",0); self.prev = last.get("hash","GENESIS")
            except Exception as e:
                note_error("EvidenceLog init (last record unreadable; verify() will report chain state)", e, loud=True)
    def append(self, kind, payload):
        with self._lock, _evidence_lock():  # in-process lock + cross-process lockfile, re-sync tail under both
            try:
                if EVIDENCE.exists():
                    lines = EVIDENCE.read_text().strip().splitlines()
                    if lines:
                        last = json.loads(lines[-1])
                        if isinstance(last.get("seq"), int) and last["seq"] >= self.seq and last.get("hash"):
                            self.seq = last["seq"]; self.prev = last["hash"]  # adopt disk tail written by another process
            except Exception as e:
                note_error("EvidenceLog.append re-read tail (continuing with in-memory head; verify() will surface any break)", e)
            self.seq += 1
            rec = {"seq":self.seq,"ts":now_iso(),"kind":kind,"prev_hash":self.prev,"payload":payload}
            rec["hash"] = sha256(json.dumps({k:rec[k] for k in ("seq","ts","kind","prev_hash","payload")}, sort_keys=True, default=str))
            self.prev = rec["hash"]
            with open(EVIDENCE,"a") as f:
                f.write(json.dumps(rec, default=str)+"\n"); f.flush(); os.fsync(f.fileno())
            return rec
    def verify(self):
        prev = "GENESIS"; count = 0
        if not EVIDENCE.exists(): return {"ok":True,"records":0,"established":False,"detail":"No evidence recorded yet — chain not established."}
        with _evidence_lock(): lines = EVIDENCE.read_text().splitlines()
        for line in lines:
            if not line.strip(): continue
            count += 1
            try: r = json.loads(line)
            except Exception: return {"ok":False,"records":count,"detail":f"Line {count}: invalid JSON — chain broken."}
            if r.get("prev_hash") != prev: return {"ok":False,"records":count,"detail":f"Record {r.get('seq')}: prev_hash mismatch — chain broken."}
            calc = sha256(json.dumps({k:r[k] for k in ("seq","ts","kind","prev_hash","payload")}, sort_keys=True, default=str))
            if calc != r.get("hash"): return {"ok":False,"records":count,"detail":f"Record {r.get('seq')}: hash mismatch — payload altered."}
            prev = r["hash"]
        return {"ok":True,"records":count,"established":True,"detail":f"{count} records verified. Chain intact from GENESIS to {prev[:16]}…","head":prev}
    def tail(self, n=120):
        if not EVIDENCE.exists(): return []
        with _evidence_lock(): lines = EVIDENCE.read_text().strip().splitlines()[-n:]
        out=[]
        for l in lines:
            try: out.append(json.loads(l))
            except Exception as e: note_error("EvidenceLog.tail (skipped unreadable line)", e)
        return out

# ---------------------------------------------------------------- scanner engine
RISK_PORTS = {1337,31337,4444,5555,6666,6667,6668,6669,7777,8888,9999,12345,54321,18080,8080,8443}
PLAIN_PORTS = {21:"FTP (cleartext)",23:"Telnet (cleartext)",80:"HTTP (cleartext)",110:"POP3 (cleartext)",143:"IMAP (cleartext)",25:"SMTP (cleartext)"}
INFRA_PORTS = {53:"DNS",443:"HTTPS",853:"DNS-over-TLS",784:"QUIC/HTTP3 alt",8443:"HTTPS-alt",3478:"STUN (WebRTC)",5349:"TURNS",500:"IPsec",4500:"IPsec NAT-T",1701:"L2TP"}
SUSPECT_TLDS = (".xyz",".top",".click",".buzz",".club",".online",".site",".fun",".live",".store",".info",".ru",".su",".tk",".ml",".ga",".cf",".gq")
BROWSER_PROCS = ("chrome","firefox","edge","brave","safari","opera","arc","chromium","vivaldi")
PRODUCTIVITY_HINT = ("chrome","firefox","edge","brave","safari","code","word","excel","powerpoint","acrobat","reader","notion","obsidian","slack","teams","zoom","outlook")

class Scanner:
    def __init__(self):
        self.evidence = EvidenceLog()
        self.monitoring = False
        self.interval = 5
        self.seen_dests = set()
        self.first_seen = {}       # key -> ts
        self.contact_times = {}    # key -> [ts,...] for beacon detection
        self.last_anomaly_sig = {} # sig -> ts (dedupe 90s)
        self.snapshots = []
        self.anomalies = []
        self.current = None
        self._load_baseline()
        self._prev_io = None
        self.thread = None
        self._scan_lock = threading.Lock()

    def _load_baseline(self):
        if STATE_FILE.exists():
            try:
                d = json.loads(STATE_FILE.read_text())
                # normalise legacy ::ffff: keys so the v1.1 key format does not mass re-flag
                self.seen_dests = {(k[7:] if isinstance(k, str) and k.lower().startswith("::ffff:") else k) for k in d.get("seen_dests", [])}
            except Exception as e:
                note_error(f"_load_baseline ({STATE_FILE} unreadable; first-seen detection starts empty this run)", e, loud=True)
    def _save_baseline(self):
        try: atomic_write_text(STATE_FILE, json.dumps({"seen_dests": sorted(self.seen_dests), "updated": now_iso()}, indent=2))
        except Exception as e: note_error("_save_baseline", e, loud=True)

    # ---- collection
    def collect(self):
        ts = time.time(); iso = now_iso()
        conns = []
        io_total = None
        if psutil:
            try:
                c = psutil.net_io_counters()
                io_total = {"bytes_sent": c.bytes_sent, "bytes_recv": c.bytes_recv, "packets_sent": c.packets_sent, "packets_recv": c.packets_recv}
            except Exception as e: note_error("net_io_counters", e)
            raw = []
            try: raw = psutil.net_connections(kind="inet")
            except Exception as e:
                note_error("net_connections(inet) falling back to (all)", e)
                try: raw = psutil.net_connections(kind="all")
                except Exception as e2: note_error("net_connections(all)", e2, loud=True); raw = []
            # process cache
            pcache = {}
            def proc_info(pid):
                if not pid: return {}
                if pid in pcache: return pcache[pid]
                info = {}
                try: p = psutil.Process(pid)
                except Exception as e:
                    note_error(f"Process({pid})", e); pcache[pid] = {"name": "", "error": type(e).__name__}; return pcache[pid]
                # granular: one denied attribute must not lose the others (v1 lost all if exe() raised)
                for key, fn in (("name", p.name), ("exe", p.exe), ("status", p.status)):
                    try: info[key] = fn()
                    except Exception as e: note_error(f"Process({pid}).{key}", e); info[key] = ""
                try: info["cmdline"] = redact_cmdline(" ".join(p.cmdline())[:240])
                except Exception as e: note_error(f"Process({pid}).cmdline", e); info["cmdline"] = ""
                try: info["created"] = datetime.fromtimestamp(p.create_time(), timezone.utc).astimezone().isoformat(timespec="seconds")
                except Exception as e: note_error(f"Process({pid}).create_time", e)
                pcache[pid] = info; return info
            for conn in raw:
                try:
                    laddr = conn.laddr; raddr = conn.raddr
                    lip, lport = (laddr.ip, laddr.port) if laddr else ("",0)
                    rip, rport = (raddr.ip, raddr.port) if raddr else ("",0)
                    # normalise IPv4-mapped IPv6 at the source so local/remote/dest-keys are consistent everywhere
                    if lip.lower().startswith("::ffff:"): lip = lip[7:]
                    if rip.lower().startswith("::ffff:"): rip = rip[7:]
                except Exception: continue
                direction = "LISTEN" if conn.status == psutil.CONN_LISTEN else ("OUTBOUND" if rip else "LOCAL")
                if conn.status == psutil.CONN_LISTEN: direction = "INBOUND-LISTEN"
                elif rip and rip not in ("127.0.0.1","::1","0.0.0.0"): direction = "OUTBOUND"
                elif rip: direction = "LOOPBACK"
                pinfo = proc_info(conn.pid)
                conns.append({
                    "family": str(conn.family).split(".")[-1], "type": "UDP" if conn.type==socket.SOCK_DGRAM else "TCP",
                    "status": conn.status, "direction": direction,
                    "local": f"{lip}:{lport}", "local_ip": lip, "local_port": lport,
                    "remote": f"{rip}:{rport}" if rip else "", "remote_ip": rip, "remote_port": rport,
                    "pid": conn.pid, "process": pinfo.get("name","") or f"pid {conn.pid}" if conn.pid else "unknown / not permitted",
                    "exe": pinfo.get("exe",""), "cmdline": pinfo.get("cmdline",""), "proc_created": pinfo.get("created",""),
                })
        else:
            conns = self._collect_via_ss()
        # enrich in parallel (dns + classify); only public IPs need PTR lookups
        check_ips = list({c["remote_ip"] for c in conns if c["remote_ip"] and c["direction"]=="OUTBOUND" and not is_internal_ip(c["remote_ip"].removeprefix("::ffff:"))})
        dns_map = {}
        if check_ips:
            with ThreadPoolExecutor(max_workers=12) as ex:
                for ip, name in zip(check_ips, ex.map(reverse_dns, check_ips)):
                    dns_map[ip] = name
        for c in conns:
            # normalise IPv4-mapped IPv6 (::ffff:10.0.0.1 -> 10.0.0.1)
            rip = c["remote_ip"] or ""
            if rip.lower().startswith("::ffff:"): rip = rip[7:]
            c["remote_ip"] = rip
            if rip and ":" not in c["remote"]: c["remote"] = f"{rip}:{c['remote_port']}" if c.get("remote_port") else rip
            c["is_private"] = is_internal_ip(rip)  # key name kept for compatibility; RFC5737 doc ranges now count as public
            # only resolve DNS for public IPs (private lookups just spin/timeout)
            dom = "" if c["is_private"] else dns_map.get(c["remote_ip"],"") if c["remote_ip"] else ""
            c["remote_domain"] = dom
            svc, is_risk = (None, False) if c["is_private"] else classify(dom, c["remote_ip"])
            c["service"] = svc["name"] if svc else ("Internal / private network" if c["is_private"] else "Unknown")
            c["service_category"] = svc.get("category","") if svc else ("Internal network" if c["is_private"] else "")
            c["service_owner"] = svc.get("owner","") if svc else ""
            c["privacy_url"] = svc.get("privacy_url","") if svc else ""
            c["terms_url"] = svc.get("terms_url","") if svc else ""
            c["tracker_risk"] = bool(is_risk)
            c["port_label"] = INFRA_PORTS.get(c["remote_port"],"") or PLAIN_PORTS.get(c["remote_port"],"") or ("Non-standard port" if c["direction"]=="OUTBOUND" and c["remote_port"] else "")
        # io delta
        io_delta = None
        if io_total and self._prev_io:
            io_delta = {"bytes_sent": io_total["bytes_sent"]-self._prev_io["bytes_sent"], "bytes_recv": io_total["bytes_recv"]-self._prev_io["bytes_recv"]}
        if io_total: self._prev_io = io_total
        snap = {"ts": iso, "epoch": ts, "connections": conns, "io_total": io_total, "io_delta": io_delta,
                "count": len(conns), "outbound": sum(1 for c in conns if c["direction"]=="OUTBOUND"),
                "listeners": sum(1 for c in conns if c["direction"]=="INBOUND-LISTEN"),
                "unique_dests": len({c["remote"] for c in conns if c["remote"]}),
                "unique_procs": len({c["process"] for c in conns}),
                "privileged": (os.geteuid()==0 if hasattr(os,"geteuid") else False)}
        self.current = snap
        return snap

    def _collect_via_ss(self):
        import subprocess
        out=[]
        try:
            txt = subprocess.run(["ss","-tunap"], capture_output=True, text=True, timeout=8).stdout
            for line in txt.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 5: continue
                out.append({"family":"?","type":parts[0],"status":parts[1],"direction":"OUTBOUND" if parts[4] else "LISTEN","local":parts[4],"local_ip":parts[4].rsplit(":",1)[0],"local_port":0,"remote":parts[5] if len(parts)>5 else "","remote_ip":(parts[5].rsplit(":",1)[0] if len(parts)>5 else ""),"remote_port":0,"pid":None,"process":"ss fallback","exe":"","cmdline":"","proc_created":""})
        except Exception as e: note_error("_collect_via_ss", e, loud=True)
        return out

    # ---- anomaly engine
    def analyse(self, snap):
        found=[]; ts=snap["epoch"]
        def add(sev, rule, title, detail, conn=None, legal=False, legal_reason=""):
            sig = f"{rule}|{(conn or {}).get('remote','')}|{(conn or {}).get('process','')}"
            if time.time() - self.last_anomaly_sig.get(sig,0) < 90: return
            self.last_anomaly_sig[sig]=time.time()
            found.append({"id": sha256(sig+str(ts))[:12], "ts": snap["ts"], "severity":sev, "rule":rule, "title":title,
                          "detail":detail, "process":(conn or {}).get("process",""), "remote":(conn or {}).get("remote",""),
                          "domain":(conn or {}).get("remote_domain",""), "service":(conn or {}).get("service",""),
                          "category":(conn or {}).get("service_category",""), "legal_review":legal, "legal_reason":legal_reason,
                          "privacy_url":(conn or {}).get("privacy_url",""), "connection":conn})
        for c in snap["connections"]:
            dest_key = f"{c['remote_ip']}:{c['remote_port']}"
            proc_l = (c["process"] or "").lower()
            if c["direction"]=="OUTBOUND":
                # beacon / contact tracking
                key = f"{c['process']}|{dest_key}"
                times = self.contact_times.setdefault(key, [])
                if not times or ts - times[-1] > 20: times.append(ts)
                if key not in self.first_seen: self.first_seen[key]=ts
                # NEW destination (public only — private/LAN peers are routine)
                if not c.get("is_private") and dest_key not in self.seen_dests:
                    add("medium","NEW_DESTINATION","First-seen external destination",
                        f"{c['process']} opened a connection to {c['remote']}" + (f" ({c['remote_domain']})" if c.get("remote_domain") else " (IP-only, no reverse DNS)") + f" — service: {c['service']}. Not in baseline. Verify you recognise this endpoint; new ≠ malicious, but unexplained new egress is the first forensic question.", c, legal=(c["service"]=="Unknown"), legal_reason="Destination is not in your local ToS registry, so there is no declared policy on file to check this transfer against.")
                # UNKNOWN service
                if c["service"]=="Unknown" and not c.get("is_private"):
                    add("high","UNKNOWN_DESTINATION","External destination not in any known-service registry",
                        f"{c['process']} → {c['remote']}{(' ('+c['remote_domain']+')') if c.get('remote_domain') else ''}. No matching service/ToS entry. Could be a CDN-shared IP, a niche API, or something that should not be talking at all.", c, legal=True, legal_reason="No service or privacy policy could be matched locally — data leaving to an unidentified party cannot be verified against any declared terms.")
                # TRACKER mismatch
                if c.get("tracker_risk") and not any(b in proc_l for b in BROWSER_PROCS):
                    add("high","TRACKER_MISMATCH","Advertising/tracking destination contacted by non-browser app",
                        f"{c['process']} contacted {c.get('remote_domain') or c['remote']} ({c['service']}). AdTech endpoints inside a non-browser app are a recognised mismatch pattern: data may leave under a different declared purpose than the app's apparent function.", c, legal=True, legal_reason="Transfer to an advertising/tracking category destination may fall under privacy-consent / disclosure duties (e.g. GDPR/CCPA-CPRA concepts). Requires human + counsel review — this tool does not decide legality.")
                elif c.get("tracker_risk"):
                    add("low","TRACKER_CONTACT","Advertising/tracking destination contacted by browser",
                        f"Browser contacted {c.get('remote_domain') or c['remote']}. Common on the web; noted for completeness.", c)
                # PLAIN port
                if c["remote_port"] in PLAIN_PORTS:
                    add("high","CLEARTEXT_PORT",f"Cleartext protocol in use ({PLAIN_PORTS[c['remote_port']]})",
                        f"{c['process']} → {c['remote']}. This protocol sends content without TLS encryption — credentials/personal data, if any, are readable on the path. Modern legitimate use is rare outside legacy/intranet contexts.", c, legal=True, legal_reason="Cleartext transfer increases breach-notification and data-protection exposure if personal data is in the payload — payload contents are NOT visible to this scanner (see Gaps).")
                # RISK port
                if c["remote_port"] in RISK_PORTS:
                    add("critical","NONSTANDARD_PORT",f"Outbound connection to high-risk non-standard port {c['remote_port']}",
                        f"{c['process']} → {c['remote']}. Ports in this set appear frequently in commodity malware / reverse-shell tooling and have no mainstream app justification. Investigate the process first.", c, legal=True, legal_reason="If this is unauthorised access/exfiltration it may trigger incident/breach notification duties. Preserve evidence and escalate — do not just close it.")
                # IP-only + suspect TLD
                if not c.get("remote_domain") and c["remote_ip"] and not c.get("is_private"):
                    add("medium","IP_ONLY","IP-only connection (no domain name)",
                        f"{c['process']} → {c['remote']}. Legitimate apps normally resolve a hostname first. IP-literal connections occur in malware, hardcoded C2, and some VPN/games — needs explanation.", c)
                dom=(c.get("remote_domain") or "").lower()
                if dom and dom.endswith(SUSPECT_TLDS):
                    add("medium","SUSPECT_TLD","Destination domain uses a high-abuse TLD",
                        f"{dom} uses a TLD with disproportionately high abuse rates. Not proof of malice — a risk signal only.", c)
                if len(dom) > 55 or (dom.count("-")>=4 and len(dom)>35):
                    add("medium","LONG_DOMAIN","Unusually long / generated-looking domain",
                        f"{dom} — length/structure resembles domain-generation (DGA) or DNS-tunnelling patterns. Check first-seen and process again.", c)
                # BEACONING
                if len(times) >= 6:
                    intervals=[times[i+1]-times[i] for i in range(len(times)-1)]
                    mean=sum(intervals)/len(intervals)
                    if mean and mean>=20:
                        var=sum((x-mean)**2 for x in intervals)/len(intervals)
                        if var**0.5 < mean*0.25:
                            add("high","BEACONING",f"Periodic beacon-like contact (every ~{mean:.0f}s, low jitter)",
                                f"{c['process']} has contacted {c['remote']} {len(times)} times at near-regular intervals. Regular small-interval callbacks are a classic C2/telemetry beacon shape — telemetry does this legitimately; unexplained beaconing does not get the benefit of the doubt.", c, legal=(c["service"]=="Unknown"))
            if c["direction"]=="INBOUND-LISTEN":
                lip=c["local_ip"]
                if lip in ("0.0.0.0","::","*"):
                    add("medium","EXPOSED_LISTENER","Service listening on all interfaces (0.0.0.0 / ::)",
                        f"{c['process']} is listening on {c['local']} — reachable from the local network, not just this machine. Confirm this service should be network-exposed and firewalled.", c)
            if c["pid"] is None and c["direction"]=="OUTBOUND" and not c.get("is_private"):
                # only once per scan window — handled by dedupe sig
                add("low","UNATTRIBUTED","Connection could not be attributed to a process",
                    f"{c['remote']} — OS denied process attribution (typically needs Administrator/root). Full attribution gap: see Coverage Gaps. Re-run elevated for complete evidence.", c)
        # VOLUME spike
        d = snap.get("io_delta")
        if d and (d["bytes_sent"] > 50_000_000 or d["bytes_recv"] > 200_000_000):
            add("medium","VOLUME_SPIKE",f"Unusually large transfer window (+{d['bytes_sent']/1e6:.0f} MB up / +{d['bytes_recv']/1e6:.0f} MB down since last poll)",
                "System-wide counters only (per-socket byte counts are not exposed by the OS API). Correlate with the process list before concluding.", None)
        # persist baseline AFTER analysis
        for c in snap["connections"]:
            if c["remote"]: self.seen_dests.add(f"{c['remote_ip']}:{c['remote_port']}")
        self._save_baseline()
        return found

    def scan_once(self, record=True):
        with self._scan_lock:  # one scan at a time: watcher + API POSTs can no longer interleave evidence/baseline writes
            snap = self.collect()
            anomalies = self.analyse(snap)
            self.anomalies = anomalies + self.anomalies
            self.anomalies = self.anomalies[:400]
            self.snapshots.append(snap); self.snapshots = self.snapshots[-60:]
            if record:
                self.evidence.append("snapshot", {"ts":snap["ts"],"count":snap["count"],"outbound":snap["outbound"],"listeners":snap["listeners"],"unique_dests":snap["unique_dests"],"unique_procs":snap["unique_procs"],"io_delta":snap.get("io_delta")})
                for a in anomalies:
                    self.evidence.append("anomaly", {k:a[k] for k in ("id","ts","severity","rule","title","process","remote","domain","service","legal_review")})
            snap["new_anomalies"] = anomalies
            return snap

    def watch_loop(self):
        while self.monitoring:
            try: self.scan_once()
            except Exception as e:
                self.evidence.append("error", {"error": str(e)})
            for _ in range(int(self.interval*2)):
                if not self.monitoring: break
                time.sleep(0.5)

    def start(self):
        if self.monitoring: return
        self.monitoring=True
        self.thread=threading.Thread(target=self.watch_loop, daemon=True); self.thread.start()
    def stop(self): self.monitoring=False

    def state(self):
        cur = self.current or {"connections":[],"count":0,"outbound":0,"listeners":0,"unique_dests":0,"unique_procs":0,"ts":None,"io_total":None,"io_delta":None,"privileged":False}
        sev = {"critical":0,"high":0,"medium":0,"low":0}
        for a in self.anomalies: sev[a["severity"]] = sev.get(a["severity"],0)+1
        # process map
        pmap={}
        for c in cur["connections"]:
            p = pmap.setdefault(c["process"], {"process":c["process"],"exe":c.get("exe",""),"pid":c.get("pid"),"total":0,"outbound":0,"listeners":0,"dests":[],"services":[]})
            p["total"]+=1
            if c["direction"]=="OUTBOUND":
                p["outbound"]+=1
                label = c["remote"] + (f" ({c['remote_domain']})" if c.get("remote_domain") else "")
                if label not in p["dests"]: p["dests"].append(label)
                if c["service"] not in p["services"]: p["services"].append(c["service"])
            if c["direction"]=="INBOUND-LISTEN": p["listeners"]+=1
        procs = sorted(pmap.values(), key=lambda x:-x["outbound"])
        return {
            "generated": now_iso(), "monitoring": self.monitoring, "privileged": cur.get("privileged", False),
            "snapshot": {k:cur.get(k) for k in ("ts","count","outbound","listeners","unique_dests","unique_procs","io_total","io_delta")},
            "connections": cur["connections"], "processes": procs,
            "anomalies": self.anomalies[:200], "severity_counts": sev,
            "legal_review_count": sum(1 for a in self.anomalies if a.get("legal_review")),
            "evidence_chain": self.evidence.verify(),
            "errors": ERRORS[-50:],
            "evidence_tail": list(reversed(self.evidence.tail(40))),
            "registry": REGISTRY, "gaps": GAPS, "history": [{"ts":s["ts"],"outbound":s["outbound"],"listeners":s["listeners"],"unique_dests":s["unique_dests"]} for s in self.snapshots[-30:]],
        }

GAPS = [
    {"level":"CRITICAL","title":"Encrypted payloads are a blind spot","detail":"HTTPS/TLS 1.3, QUIC and VPN tunnels hide content. This scanner proves WHO talked to WHERE, WHEN and on WHAT PORT — not WHAT was said. Reading payloads would require an admin-installed MITM proxy with a trusted CA, which changes the machine's trust store and breaks certificate pinning. That is a deliberate, separately-authorised step — not something to enable silently."},
    {"level":"CRITICAL","title":"You only see what the OS will show your privilege level","detail":"Without Administrator (Windows) / root (Mac/Linux), sockets owned by other users and system processes show as 'unknown / not permitted'. Full attribution needs an elevated run. Kernel-level malware (rootkits) can hide sockets entirely from user-space APIs like psutil."},
    {"level":"HIGH","title":"Polling can miss short-lived connections","detail":"A 5-second poll misses connections that open and close between polls. True packet-level capture (tcpdump/Wireshark/Npcap, needs admin + drivers) closes this gap but adds legal/privilege requirements on networks you don't own."},
    {"level":"HIGH","title":"DNS-over-HTTPS hides the name behind the IP","detail":"Browsers and apps increasingly use encrypted DNS (DoH/DoT) or hardcoded IPs. Then attribution collapses to IP-only, and shared CDN IPs (Cloudflare/AWS) may host thousands of unrelated services — IP ≠ identity."},
    {"level":"HIGH","title":"Process ≠ behaviour","detail":"Malware injected into a legitimate process (e.g. browser, svchost) inherits that process's good name. A trusted name talking to a strange destination is flagged here — but a trusted name talking to its normal destination while carrying stolen data is NOT detectable at metadata level."},
    {"level":"HIGH","title":"ToS matching is a heuristic, not a legal finding","detail":"The registry maps domains to likely owners and their published privacy policies (with URLs, captured locally). It cannot prove a transfer breached a specific clause, consent state, or jurisdiction (GDPR, CCPA/CPRA, state privacy laws, sector rules). 'Flagged for legal review' means a human + counsel must look — it is not a violation verdict and not legal advice."},
    {"level":"MEDIUM","title":"Containers, VMs and VPNs encapsulate traffic","detail":"Inside Docker/WSL/a VM, or inside a VPN tunnel, you see the outer tunnel only. Inner app-to-app traffic needs instrumentation inside that boundary."},
    {"level":"MEDIUM","title":"No per-socket byte counts from the OS","detail":"Windows/Linux expose system and per-process I/O counters, not reliable bytes-per-socket. Volume anomalies here are system-wide deltas — correlate with process activity before attributing exfiltration."},
    {"level":"MEDIUM","title":"IPv6, NAT and proxies blur the counterparty","detail":"Behind a corporate/VPN proxy or carrier NAT, the visible peer is the proxy, not the origin. The true API endpoint then requires proxy/app logs, not endpoint metadata."},
    {"level":"MEDIUM","title":"Baseline is only as good as day one","detail":"'First-seen destination' is only meaningful after a clean baseline run on a known-good machine state. Baseline + registry are stored locally in data/ and known_services.json — edit them; they are evidence inputs, so changes should be dated."},
]

SCANNER = Scanner()

def write_report():
    st = SCANNER.state()
    e = lambda v: html.escape(str(v), quote=True)  # PTR/process data is attacker-influencable: never interpolate raw into HTML
    out_json = BASE / "evidence" / "forensic_report.json"
    atomic_write_text(out_json, json.dumps(st, indent=2, default=str))
    rows = "".join(f"<tr><td>{e(a['severity'])}</td><td>{e(a['rule'])}</td><td>{e(a['title'])}</td><td>{e(a['process'])} → {e(a['remote'])} {e(a['domain'])}</td><td>{'YES — review' if a['legal_review'] else '—'}</td></tr>" for a in st["anomalies"])
    conns = "".join(f"<tr><td>{e(c['direction'])}</td><td>{e(c['process'])}</td><td>{e(c['local'])}</td><td>{e(c['remote'])} {e(c['remote_domain'])}</td><td>{e(c['service'])}</td><td>{e(c['status'])}</td></tr>" for c in st["connections"])
    gaps_html = "".join(f"<li><b>[{e(g['level'])}] {e(g['title'])}</b> — {e(g['detail'])}</li>" for g in GAPS)
    report_html = f"""<!doctype html><html><head><meta charset=utf-8><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Forensic Report — {e(st['generated'])}</title>
<style>body{{font-family:system-ui,Arial;max-width:1100px;margin:40px auto;padding:0 20px;color:#12212b}}table{{border-collapse:collapse;width:100%;font-size:13px}}td,th{{border:1px solid #d7e0e7;padding:6px 8px;text-align:left}}th{{background:#0f2b3a;color:#fff}}h1{{color:#0f2b3a}}code{{font-size:12px}}</style></head>
<body><h1>Forensic Literal Scan Report</h1><p>Generated {e(st['generated'])} · Privileged/elevated: {e(st['privileged'])} · Monitoring: {e(st['monitoring'])}</p>
<p>Evidence chain: <code>{e(st['evidence_chain'].get('detail',''))}</code></p>
<h2>Anomalies ({len(st['anomalies'])})</h2><table><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Flow</th><th>Legal review?</th></tr>{rows}</table>
<h2>Connections at snapshot</h2><table><tr><th>Direction</th><th>Process</th><th>Local</th><th>Remote</th><th>Service</th><th>Status</th></tr>{conns}</table>
<h2>Coverage gaps (read before drawing conclusions)</h2><ul>{gaps_html}</ul>
<p><i>This report records network metadata and heuristic flags. It does not prove payload contents, intent, or legal violations.</i></p></body></html>"""
    out_html = BASE / "evidence" / "forensic_report.html"
    atomic_write_text(out_html, report_html)
    return out_html, out_json

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="SENTINEL forensic literal network scanner")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("snapshot")
    w = sub.add_parser("watch"); w.add_argument("--interval", type=int, default=5); w.add_argument("--minutes", type=int, default=10)
    sub.add_parser("report"); sub.add_parser("verify")
    args = ap.parse_args()
    if args.cmd == "snapshot":
        snap = SCANNER.scan_once()
        print(f"[{snap['ts']}] connections={snap['count']} outbound={snap['outbound']} listeners={snap['listeners']} unique_dests={snap['unique_dests']} procs={snap['unique_procs']}")
        for c in snap["connections"]:
            if c["direction"] in ("OUTBOUND","INBOUND-LISTEN"):
                print(f"  {c['direction']:<15} {c['process']:<28} {c['local']:<24} -> {c['remote']:<24} {c.get('remote_domain','')} [{c['service']}]")
        for a in snap.get("new_anomalies",[]):
            print(f"  !! [{a['severity'].upper()}] {a['title']} — {a['detail']}")
        print(f"Evidence: {EVIDENCE}")
    elif args.cmd == "watch":
        SCANNER.interval = args.interval; SCANNER.start()
        print(f"Watching every {args.interval}s for {args.minutes} min. Ctrl+C to stop.")
        try: time.sleep(args.minutes*60)
        except KeyboardInterrupt: pass
        SCANNER.stop(); print(SCANNER.evidence.verify())
    elif args.cmd == "report":
        SCANNER.scan_once(); h,j = write_report(); print(f"Report: {h}\nJSON: {j}")
    elif args.cmd == "verify":
        print(json.dumps(SCANNER.evidence.verify(), indent=2))
