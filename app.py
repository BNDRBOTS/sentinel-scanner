#!/usr/bin/env python3
"""SENTINEL dashboard server — stdlib only. Binds 0.0.0.0:8765"""
import hmac, ipaddress, json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from scanner import SCANNER, write_report, note_error

BASE = Path(__file__).resolve().parent
PORT = int(os.environ.get("PORT", "8765"))
# Optional but recommended when bound beyond your own machine:
#   SENTINEL_TOKEN=<long-random-string> python3 app.py
TOKEN = os.environ.get("SENTINEL_TOKEN", "").strip()
EXTRA_HOSTS = {h.strip().lower() for h in os.environ.get("SENTINEL_ALLOWED_HOSTS", "").split(",") if h.strip()}

def _bare_host(host_header):
    h = (host_header or "").strip().lower()
    if h.startswith("["):  # IPv6 literal
        return h[1:].split("]")[0]
    return h.split(":")[0].rstrip(".")

def host_ok(host_header):
    """Allow localhost, private/loopback IP literals, the Arena preview suffix, and env extras. Blocks DNS-rebinding names."""
    h = _bare_host(host_header)
    if not h: return False
    if h in ("localhost", "127.0.0.1", "::1") or h in EXTRA_HOSTS: return True
    if h.endswith(".e2b.app"): return True
    try:
        ip = ipaddress.ip_address(h)
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local)
    except Exception:
        return False

def origin_ok(headers):
    """Reject cross-origin browser POSTs. Absent Origin+Referer (local CLI/curl) is allowed."""
    for hdr in ("Origin", "Referer"):
        v = headers.get(hdr)
        if v:
            return host_ok(urlparse(v).hostname or "")
    return True

def token_ok(headers):
    if not TOKEN: return True
    supplied = headers.get("X-Sentinel-Token", "")
    auth = headers.get("Authorization", "")
    if auth.lower().startswith("bearer "): supplied = auth[7:].strip()
    return bool(supplied) and hmac.compare_digest(supplied, TOKEN)

HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SENTINEL — Forensic Literal Scanner</title>
<style>
:root{--ink:#13222c;--muted:#64748b;--line:#dbe4ea;--teal:#0e7c7b;--navy:#0e2433;--bg:#f4f7f9;--card:#fff;--red:#b42318;--amber:#b54708;--gold:#8a6d00;--ok:#067647}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,Arial;color:var(--ink);background:var(--bg)}
header{background:var(--navy);color:#fff;padding:14px 22px;display:flex;gap:16px;align-items:center;flex-wrap:wrap;position:sticky;top:0;z-index:5}
.logo{font-weight:800;letter-spacing:.18em;font-size:18px}.logo span{color:#3dd6c6}
.sub{color:#9fb6c6;font-size:12px}
.btn{background:#12414f;color:#fff;border:1px solid #2a6b7d;padding:8px 14px;border-radius:8px;cursor:pointer;font-weight:600}
.btn:hover{background:#18566b}.btn.primary{background:var(--teal);border-color:var(--teal)}
.btn.ghost{background:transparent}
main{max-width:1280px;margin:22px auto;padding:0 18px 60px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:12px;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px}
.card .n{font-size:28px;font-weight:800}.card .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.grid{display:grid;grid-template-columns:1.65fr 1fr;gap:14px}@media(max-width:900px){.grid{grid-template-columns:1fr}}
table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{color:var(--muted);text-transform:uppercase;font-size:10.5px;letter-spacing:.05em}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.badge{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11px;font-weight:700;border:1px solid}
.sev-critical{color:var(--red);border-color:#f2b8b0;background:#fef3f2}.sev-high{color:var(--red);border-color:#f2b8b0;background:#fff4f3}
.sev-medium{color:var(--amber);border-color:#f5d6a7;background:#fffaeb}.sev-low{color:var(--muted);border-color:var(--line);background:#f8fafc}
.tag{font-size:11px;background:#eef4f7;border:1px solid var(--line);border-radius:6px;padding:1px 6px;color:#34506a}
input,select{border:1px solid var(--line);border-radius:8px;padding:8px 10px;background:#fff}
.section{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:14px}
h2{font-size:16px;margin:2px 0 10px}h3{font-size:13px;margin:14px 0 6px;color:#21435a}
small,.muted{color:var(--muted)}.pill{border-radius:99px;padding:2px 9px;background:#dcfae6;color:var(--ok);font-size:12px;font-weight:700}
.pill.off{background:#fee4e2;color:var(--red)}
.anom{border:1px solid var(--line);border-left:4px solid #cbd5e1;border-radius:10px;padding:11px 12px;margin:0 0 10px;background:#fbfdff}
.anom.critical,.anom.high{border-left-color:var(--red)}.anom.medium{border-left-color:#dc6803}.anom.low{border-left-color:#94a3b8}
.legal{background:#fffaeb;border:1px solid #f5d6a7;color:#7a3b00;border-radius:8px;padding:7px 9px;font-size:12.5px;margin-top:7px}
a{color:#0b6e6d}
.scroll{max-height:560px;overflow:auto}
.warnbar{background:#fff7e6;border:1px solid #f0cf8a;border-radius:10px;padding:10px 12px;margin-bottom:14px}
</style></head><body>
<header><div><div class="logo">SENTINEL<span> /// </span>FORENSIC</div><div class="sub">Literal network scanner · who → where → when · hash-chained evidence</div></div>
<span id="livePill" class="pill off">● NOT MONITORING</span><span id="privPill" class="tag"></span>
<div style="margin-left:auto;display:flex;gap:8px;flex-wrap:wrap">
<button class="btn primary" onclick="scanNow()">▶ Run scan now</button>
<button class="btn" id="monBtn" onclick="toggleMon()">Start monitoring</button>
<button class="btn ghost" onclick="exportReport()">Export report</button>
<button class="btn ghost" onclick="verifyChain()">Verify evidence chain</button></div></header>
<main>
<div class="warnbar"><b>How to read this:</b> SENTINEL proves <b>metadata</b> — process, destination, port, timing, regularity — and flags mismatches against a local service/ToS registry. It cannot read encrypted (HTTPS) payloads and does not decide legality. “Legal review” = a human/counsel must look, not a violation finding. <span id="privMsg" class="muted"></span><div id="errs"></div></div>
<div class="cards" id="stats"></div>
<div class="grid"><div>
<div class="section"><h2>⚠ Anomaly inbox <span class="muted" id="anomCount"></span></h2><div class="muted" style="margin-bottom:10px">New destinations, unknown parties, tracker mismatches, cleartext ports, exposed listeners, beacon-like regularity. Deduplicated per 90s.</div><div id="anomalies" class="scroll"></div></div>
<div class="section"><h2>Live connections</h2><div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap"><input id="q" placeholder="Filter process / IP / domain / service…" style="flex:1;min-width:200px" oninput="render()"><select id="dirF" onchange="render()"><option value="">All directions</option><option>OUTBOUND</option><option>INBOUND-LISTEN</option><option>LOOPBACK</option></select></div><div class="scroll"><table><thead><tr><th>Direction</th><th>Process</th><th>Local</th><th>Remote → domain</th><th>Service / category</th><th>Status</th></tr></thead><tbody id="conns"></tbody></table></div></div>
</div><div>
<div class="section"><h2>Process map</h2><div id="procs" class="scroll"></div></div>
<div class="section"><h2>🔗 Evidence chain</h2><div id="chain" class="mono" style="word-break:break-all"></div><div id="tail" class="mono muted" style="margin-top:8px"></div></div>
<div class="section"><h2>📜 Service &amp; ToS registry</h2><div class="muted">Local heuristic mapping — edit <code>known_services.json</code>. URLs are the publishers' own policy pages.</div><div id="registry" class="scroll" style="margin-top:8px"></div></div>
</div></div>
<div class="section"><h2>🧩 Coverage gaps — highest level (read before concluding anything)</h2><div id="gaps"></div></div>
<div class="section"><h2>📈 Scan history</h2><div id="hist" class="mono"></div></div>
<p class="muted">Run elevated (Administrator / sudo) for full process attribution. SENTINEL collects metadata on this machine only. It does not intercept other people's traffic, decrypt TLS, or upload data anywhere by default. Evidence: <code>evidence/evidence.jsonl</code> · Report: <code>evidence/forensic_report.html</code></p>
</main>
<script>
let S=null;
const esc=s=>(s??"").toString().replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function api(p,m="GET"){let tok=sessionStorage.getItem("sentinel_token")||"";let o={method:m,headers:tok?{"X-Sentinel-Token":tok}:{}};let r=await fetch(p,o);if(r.status===401){tok=prompt("Token-protected dashboard — enter SENTINEL_TOKEN:")||"";if(tok){sessionStorage.setItem("sentinel_token",tok);o.headers={"X-Sentinel-Token":tok};r=await fetch(p,o)}}return r.json()}
async function refresh(){S=await api("/api/state");render()}
async function scanNow(){await api("/api/scan","POST");await refresh()}
async function toggleMon(){await api(S.monitoring?"/api/monitor/stop":"/api/monitor/start","POST");await refresh()}
async function exportReport(){const r=await api("/api/report","POST");alert("Report written:\n"+r.html+"\n"+r.json)}
async function verifyChain(){const r=await api("/api/verify","POST");alert(r.detail||JSON.stringify(r));await refresh()}
function render(){if(!S)return;
 const s=S.snapshot||{}, sev=S.severity_counts||{};
 document.getElementById("livePill").className="pill"+(S.monitoring?"":" off");document.getElementById("livePill").textContent=S.monitoring?"● MONITORING LIVE":"● NOT MONITORING";
 document.getElementById("monBtn").textContent=S.monitoring?"Stop monitoring":"Start monitoring";
 document.getElementById("privPill").textContent=S.privileged?"ELEVATED ✓ full attribution":"NOT ELEVATED — some processes hidden";
 document.getElementById("privMsg").textContent=S.privileged?"":"Tip: re-run as Administrator/root for complete process attribution (see Gaps).";
 document.getElementById("errs").innerHTML=(S.errors&&S.errors.length)?`<div style="margin-top:8px"><b>⚠ Scanner-reported errors (not silently swallowed):</b><br>`+S.errors.slice(-3).map(x=>`<span class="mono">${esc(x.ts)} ${esc(x.message)}${x.count>1?` ×${x.count}`:""}</span>`).join("<br>")+"</div>":"";
 const card=(n,l)=>`<div class="card"><div class="n">${n}</div><div class="l">${l}</div></div>`;
 document.getElementById("stats").innerHTML=
  card(s.count||0,"Sockets visible")+card(s.outbound||0,"Outbound")+card(s.unique_dests||0,"Unique destinations")+card(s.unique_procs||0,"Processes talking")+card((sev.critical||0)+(sev.high||0),"Critical + High anomalies")+card(S.legal_review_count||0,"Flagged for legal review")+card(s.listeners||0,"Listeners")+card(S.evidence_chain?.ok?"✓":"✗","Evidence chain");
 // anomalies
 document.getElementById("anomCount").textContent=`(${S.anomalies.length} retained)`;
 document.getElementById("anomalies").innerHTML=S.anomalies.length?S.anomalies.map(a=>`<div class="anom ${esc(a.severity)}"><span class="badge sev-${esc(a.severity)}">${esc(a.severity.toUpperCase())}</span> <span class="tag">${esc(a.rule)}</span> <b>${esc(a.title)}</b> <span class="muted mono">${esc(a.ts||"")}</span><div>${esc(a.detail)}</div><div class="mono muted">${esc(a.process||"—")} → ${esc(a.remote||"—")} ${esc(a.domain||"")} · ${esc(a.service||"")}</div>${a.legal_review?`<div class="legal">⚖ <b>Flagged for legal/privacy review:</b> ${esc(a.legal_reason||"")} ${a.privacy_url?`Policy on file: <a href="${esc(a.privacy_url)}" target="_blank" rel="noopener">${esc(a.privacy_url)}</a>`:"No policy matched locally."}</div>`:""}</div>`).join(""):'<p class="muted">No anomalies in the current window. Run a scan / start monitoring. Note: absence of flags ≠ proof of safety (see Gaps).</p>';
 // connections
 const q=(document.getElementById("q").value||"").toLowerCase(), df=document.getElementById("dirF").value;
 const rows=(S.connections||[]).filter(c=>(!df||c.direction===df)&&(!q||JSON.stringify(c).toLowerCase().includes(q)));
 document.getElementById("conns").innerHTML=rows.map(c=>`<tr><td><span class="tag">${esc(c.direction)}</span></td><td><b>${esc(c.process)}</b>${c.pid?` <span class="muted">pid ${c.pid}</span>`:""}${c.exe?`<div class="mono muted">${esc(c.exe)}</div>`:""}</td><td class="mono">${esc(c.local)}</td><td class="mono">${esc(c.remote||"—")}${c.remote_domain?`<div>${esc(c.remote_domain)}</div>`:""}${c.tracker_risk?` <span class="badge sev-high">TRACKER</span>`:""}</td><td>${esc(c.service)}<div class="muted">${esc(c.service_category||"")}</div></td><td>${esc(c.status)}<div class="muted">${esc(c.port_label||"")}</div></td></tr>`).join("")||'<tr><td colspan=6 class=muted>No sockets matched.</td></tr>';
 // processes
 document.getElementById("procs").innerHTML=(S.processes||[]).map(p=>`<div style="border-bottom:1px solid var(--line);padding:8px 0"><b>${esc(p.process)}</b> ${p.pid?`<span class="muted">pid ${p.pid}</span>`:""} <span class="tag">${p.outbound} out</span> ${p.listeners?`<span class="tag">${p.listeners} listen</span>`:""}${p.exe?`<div class="mono muted">${esc(p.exe)}</div>`:""}${p.dests.length?`<div class="mono">${p.dests.slice(0,8).map(esc).join("<br>")}</div>`:""}</div>`).join("")||'<span class=muted>—</span>';
 // chain
 const ch=S.evidence_chain||{};document.getElementById("chain").innerHTML=`<b>${ch.ok?"✓ INTACT":"✗ BROKEN"}</b> — ${esc(ch.detail||"")}`;
 document.getElementById("tail").innerHTML=(S.evidence_tail||[]).slice(0,12).map(r=>`#${r.seq} ${esc(r.ts)} ${esc(r.kind)} <span title="${esc(r.hash||"")}">${esc((r.hash||"").slice(0,16))}…</span>`).join("<br>");
 // registry
 document.getElementById("registry").innerHTML=(S.registry||[]).map(x=>`<div style="border-bottom:1px solid var(--line);padding:7px 0"><b>${esc(x.name)}</b> <span class="tag">${esc(x.category)}</span><div class="muted">${esc(x.owner)} · Declared: ${esc(x.declared||"")}</div>${x.privacy_url?`<a href="${esc(x.privacy_url)}" target="_blank" rel="noopener">Privacy policy ↗</a> `:""}${x.terms_url?`<a href="${esc(x.terms_url)}" target="_blank" rel="noopener">Terms ↗</a>`:""}${x.notes?`<div class="muted">${esc(x.notes)}</div>`:""}</div>`).join("");
 // gaps
 document.getElementById("gaps").innerHTML=(S.gaps||[]).map(g=>`<div class="anom ${g.level==="CRITICAL"?"critical":g.level==="HIGH"?"high":g.level==="MEDIUM"?"medium":"low"}"><span class="badge sev-${g.level==="CRITICAL"?"critical":g.level==="HIGH"?"high":g.level==="MEDIUM"?"medium":"low"}">${esc(g.level)}</span> <b>${esc(g.title)}</b><div>${esc(g.detail)}</div></div>`).join("");
 document.getElementById("hist").innerHTML=(S.history||[]).slice().reverse().map(h=>`${esc(h.ts)} · outbound ${h.outbound} · listeners ${h.listeners} · dests ${h.unique_dests}`).join("<br>")||"—";
}
refresh();setInterval(refresh,4000);
</script></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200):
        b=json.dumps(obj, default=str).encode()
        self.send_response(code); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(b)))
        self.send_header("X-Content-Type-Options","nosniff"); self.send_header("Cache-Control","no-store"); self.send_header("Referrer-Policy","no-referrer")
        self.end_headers(); self.wfile.write(b)
    def _guard(self, mutating=False):
        """Host + (for POST) Origin + optional token gate for /api/* except /api/health. Returns True if allowed."""
        if not self.path.startswith("/api/") or self.path == "/api/health": return True
        if not host_ok(self.headers.get("Host", "")):
            self.send_json({"error":"Host not allowed"}, 403); return False
        if mutating and not origin_ok(self.headers):
            self.send_json({"error":"Cross-origin request rejected"}, 403); return False
        if not token_ok(self.headers):
            self.send_json({"error":"token required"}, 401); return False
        return True
    def do_GET(self):
        if self.path in ("/","/index.html"):
            b=HTML.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(b)))
            self.send_header("X-Content-Type-Options","nosniff"); self.send_header("Cache-Control","no-store"); self.send_header("Referrer-Policy","no-referrer")
            # NOTE: no frame-ancestors/X-Frame-Options on purpose — they would break the Arena live-preview iframe. Documented residual risk.
            self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'self'")
            self.end_headers(); self.wfile.write(b)
        elif self.path=="/api/state":
            if self._guard():
                try: self.send_json(SCANNER.state())
                except Exception as e: note_error("GET /api/state", e, loud=True); self.send_json({"error":type(e).__name__}, 500)
        elif self.path=="/api/health": self.send_json({"ok":True})
        else: self.send_json({"error":"not found"},404)
    def do_POST(self):
        if not self._guard(mutating=True): return
        try:
            if self.path=="/api/scan":
                snap=SCANNER.scan_once(); self.send_json({"ts":snap["ts"],"count":snap["count"],"new_anomalies":len(snap.get("new_anomalies",[]))})
            elif self.path=="/api/monitor/start": SCANNER.start(); self.send_json({"monitoring":True})
            elif self.path=="/api/monitor/stop": SCANNER.stop(); self.send_json({"monitoring":False})
            elif self.path=="/api/report":
                h,j=write_report(); self.send_json({"html":str(h),"json":str(j)})
            elif self.path=="/api/verify": self.send_json(SCANNER.evidence.verify())
            else: self.send_json({"error":"not found"},404)
        except Exception as e:
            note_error(f"POST {self.path}", e, loud=True); self.send_json({"error":type(e).__name__}, 500)

if __name__=="__main__":
    SCANNER.scan_once()
    srv=ThreadingHTTPServer(("0.0.0.0",PORT),H)
    print(f"SENTINEL dashboard http://0.0.0.0:{PORT}  (evidence: {BASE/'evidence'/'evidence.jsonl'})", flush=True)
    srv.serve_forever()
