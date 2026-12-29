# SENTINEL Changelog

## v1.1.0 — forensic audit patch (December 2026)

Audit method: the 5-pair forensic Q&A mandate supplied by the operator was executed in
full against `scanner.py` + `app.py`; the resulting pairs (with Detection Amplifiers and
follow-ups) are preserved verbatim in `AUDIT_QA.json`. Provenance note, stated plainly:
the linked Reddit post (r/OpenAI/s/fSJjvwUd7w) returned HTTP 403 to every automated
fetch tried (fetch_page, curl, old.reddit.com, api.reddit.com, web search) and its body
could **not** be retrieved — the audit therefore used the mandate prompt pasted in the
operator's message, not unseen post content.

### Deprecated: NONE. Removed: NONE. Renamed: NONE.
No endpoint, CLI command, file format, or state key was removed. All v1.0 keys remain;
additions are additive only (`state.errors`, `evidence_chain.established`).

### Patches (each mapped to an audit pair)
1. **Dashboard trust boundary** (`app.py`): Host allowlist for `/api/*` (localhost,
   private/loopback IP literals, `*.e2b.app` preview, or `SENTINEL_ALLOWED_HOSTS`),
   Origin/Referer rejection on POST, optional `SENTINEL_TOKEN` (Bearer/X-Sentinel-Token,
   dashboard prompts once and keeps it in sessionStorage), `nosniff`/`no-store`/
   `no-referrer` headers, CSP without frame restrictions, and 500-with-error-type
   handling instead of dropped connections. *Behaviour change, intentional:* API calls
   arriving with a public custom hostname now get 403 — use localhost, a LAN IP literal,
   or add the host to `SENTINEL_ALLOWED_HOSTS`.
2. **Stored XSS in exported report** (`scanner.py:write_report`): every interpolated
   field (process, PTR domain, service, status, timestamps, chain detail, gaps) is now
   `html.escape`d; report HTML carries `default-src 'none'` CSP and is written atomically.
3. **DNS timeout illusion + unbounded cache**: resolver runs on a daemon thread joined
   with a timeout (executor `shutdown(wait=True)` no longer waits out blocked lookups);
   cache capped at 4096 entries.
4. **Silently swallowed errors**: registry/baseline/process/`ss`/evidence-tail failures
   now go to a deduped, capped `ERRORS` list surfaced in `/api/state` (`errors`) and a
   small dashboard "Scanner-reported errors" line. A corrupt `known_services.json` is
   **no longer overwritten** with defaults (v1 destroyed custom registries on any parse
   error); defaults load in memory only and the error is reported. Baseline/registry/
   report writes are atomic (temp + fsync + `os.replace`).
5. **Secret leakage via argv**: `cmdline` is redacted at collection time
   (`--token=`, `--password`, `api_key`, `Authorization: Bearer/Basic…`, URL passwords)
   so `/api/state`, `forensic_report.json` and the HTML report are all covered.
   Proved end-to-end with a dummy `--api-key=…` process.
6. **Evidence-chain races**: in-process scan lock + evidence lock + **cross-process
   lockfile with re-read-tail-under-lock** (`fcntl`/`msvcrt`), fsync per record.
   Regression testing across concurrent CLI + server processes exposed a v1 fork at
   record 59 in this sandbox: the broken v1 file is preserved verbatim as
   `evidence/evidence_v1_BROKEN_at_record59_preserved.jsonl` (not rewritten) and a fresh
   v1.1 chain was started with a `chain_start` record saying exactly that. If your own
   v1 chain ever shows a mismatch, preserve it the same way — never edit it closed.
7. **Consistency fixes**: `::ffff:` IPv4-mapped addresses normalised at parse time for
   local/remote/destination keys; legacy baseline keys normalised on load; RFC5737/3849
   documentation ranges (e.g. 192.0.2.0/24) no longer misclassified as internal;
   process attribution is granular (a denied `exe()` no longer loses name/cmdline).

### Deliberately NOT done (not silent omissions — residuals)
- No `X-Frame-Options` / CSP `frame-ancestors`: would break the Arena live-preview
  iframe. On a standalone deployment consider adding them.
- `SENTINEL_TOKEN` is opt-in (default off) to avoid breaking existing local use —
  **enable it before exposing the dashboard beyond your own machine.**
- Regex redaction cannot catch every secret format; report files remain sensitive.
- Abandoned DNS daemon threads linger until the OS resolver times out (bounded by
  the scan pool); baseline updates from two processes at once are atomic but can
  lose an update (the evidence chain itself is lock-protected).
- The `is_private` state key name is retained for compatibility; its semantics now
  exclude documentation ranges (see 7).

### Regression evidence (run on the patched build)
CLI `snapshot`/`verify`/`report`; API keys before vs after (14 → 15, additive `errors`
only); all POST endpoints 200 same-origin; evil Host 403; evil Origin 403;
preview-style Host 200; token instance 401/401/200; parallel scans + 3-process append
probe → chain verifies, no duplicate seq outside the preserved pre-fix fork;
registry-corruption, XSS-injection, DNS-slow (0.3s timeout honoured), and secret-argv
probes pass.
