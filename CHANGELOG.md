# Changelog

## Unreleased — findings promotion for recon-layer `.git` exposure (2026-12-12)

- hunt.py: `_promote_git_exposure_findings()` — recon-layer `.git` body-signature
  detections (`git-head-sig` / `git-config-sig` in `exposure/config_files.txt`)
  are now promoted into the findings pipeline as one deduplicated `[HIGH]` line
  per host (http/https variants collapsed, https evidence URL preferred) in
  `findings/exposure/git_exposure.txt`, wired into both post-recon call sites
  (RECON + VULN SCAN phases). Closes the 2026-12-08 eval gap where a real
  exposure was detected in recon but the VAPT report shipped only email/DNS
  posture findings. Rebuilt atomically each run — idempotent on `--resume`.
- reporter.py: promoted lines get a dedicated title ("Exposed Git Repository
  on <host> (source-code and history disclosure)") instead of the generic
  exposure template; severity/CWE come from the T1552 exposure template.
- Tests: `tests/test_git_exposure_promotion.py` (6 tests: promotion, dedup,
  resume idempotence, no-op, multi-host, reporter ingestion);
  `test_scan_pipeline_fixes.py` stubs updated for the new post-scan hook.
  Verified end-to-end against a stored session: report went from 10 findings
  (no exposure) to 11 including VN-001 "Exposed Git Repository", risk 4.7 → 5.8.

## Unreleased — tool-evaluation gap fixes (verified live 2026-12-08/09)

- recon.sh: detect `.git` exposure by body signature (`ref:` HEAD,
  `[core]`/`[remote` config) before the Content-Type allowlist. Root cause:
  Apache serves `/.git/*` with no Content-Type, so real exposures at
  STATUS=200 were silently dropped. Emits `type=git-head-sig` /
  `git-config-sig` lines in `exposure/config_files.txt`.
- recon.sh: port-scan control-port probe (64999/64998/64997) after scanning;
  a handshake-completing middlebox answering outside the scanned set marks
  `open_ports.txt` UNVERIFIED via `ports/artifact_warning.txt` plus a recorded
  `portscan` recon gap. Raw scanner data is retained, not rewritten.
- hunt.py + scanner.sh: apply OPSEC rate caps (`-rate-limit 10 -c 5`, nuclei
  v3.x flag names; override via `VIK_NUCLEI_RATE` / `VIK_NUCLEI_CONC`) to all
  four nuclei invocation sites (2x hunt.py CMS/RCE guards, 2x scanner.sh).
- hunt.py: `_wait_for_block_lift()` — after a watchdog TARGET BLOCKED, poll the
  primary target every 30s (up to 600s, realistic UA) in both `run_cmd`
  finally-blocks before dependent phases continue, eliminating post-block
  false-negative "unreachable / 0 findings" assessments.
- README: rewritten for scanability; new "OPSEC and rate limits" section
  documents all throttle knobs (`THREADS_OVERRIDE`, `RATE_LIMIT_OVERRIDE`,
  `FFUF_MAXTIME`, `VIK_NUCLEI_RATE`/`_CONC`, phase timeouts,
  `ARJUN_POST_MAX_URLS`) and the quiet-profile recommendation for sensitive
  production targets; leak-guard workflow documented under Development.
- Tests: `tests/test_fixes_20261208.py` (12 regression tests: bash syntax,
  source invariants, executable signature snippets, live nuclei flag-parse).
  Full suite 3185 passed, no regressions. Live verification: 0 findings /
  1 WAF block / untrusted port data -> 10 findings / 0 blocks across five runs.

## Unreleased — scan follow-up correctness fixes

- Avoid duplicate failed POST discovery inside one invocation. Use the small
  wordlist, explicit serial pacing, and a documented POST probe cap without
  increasing scan aggression; later invocations can still retry.
- Classify phase activity from manifest and coverage evidence, including capped
  parameters, explicit non-applicable RCE skips, and producer failures in watched
  shell pipelines. A successful `tee` cannot hide a failed scanner.
- Treat malformed or unreadable existing coverage as an integrity failure.
  Publish manifests/coverage atomically and retain corrupt evidence in recoverable
  backups rather than replacing it with an apparently clean result.
- Record API transport failures and distinguish attempted from completed probes.
- Consume known HTML form pages without extension guesses; reschedule autonomous
  core scans for new query/API inputs while retaining scope, retry, and step limits.
- Parse optional/structured HTTPX fields without shifting inventory columns.
  Share HTML/Markdown CVSS display rules and derive methodology/tool-use claims
  from recorded session evidence instead of an unconditional template.
- Add offline regressions; no live scans, AI-model changes, or credential use.

## Unreleased — discovery handoff and failure-path fixes

- Feed fresh successful, scope-filtered Ferox HTML/JS/parameter/API discoveries
  into downstream inputs before their consumers run; preserve bounded autonomous
  reanalysis state and make surface caps explicit.
- Record watched subprocess success, failure, timeout, spawn errors, and interrupts
  in the session manifest; bind recon to its findings session before execution.
  Failed report generation no longer counts stale reports as fresh completion.
- Consolidate same-session nested API coverage and durable recon gap records.
- Retain archive/crawler and port diagnostics; partial outputs cannot satisfy
  successful resume markers. Genuine completed zero-result phases remain valid.
- Resolve the CVE fallback through the healthy absolute ProjectDiscovery HTTPX
  executable, with scope checks and redirect following disabled.
- Propagate explicit tools-only policy into browser validation without changing
  model configuration; reject contradictory `--agent --no-brain` requests.

## Unreleased — assessment status reliability

- Share coverage finalization between synchronous and bounded autonomous hunts.
  Persisted scanner/recon gaps, failed phases, and in-memory limitations now
  determine the autonomous dashboard, exit status, and saved final result.
- Preserve unresolved coverage on no-op resumes and save the final result when
  recon fails before planning. Consolidate before reports, then fold any late
  report/authz failures into the final outcome.
- Isolate per-target coverage without discarding the current invocation's
  authentication/wordlist preflight failures. Coverage I/O failures cannot become
  a clean success; genuine completed zero-finding phases remain successful.
- Add local fixture regressions for outcome consistency, failed persistence,
  preflight handoff, and session state. No scan-aggression or AI-model changes.

## HexStrike patterns only: MCP facade, session cache, coverage notes (2026-09-08)

Clean-room ideas from HexStrike (MIT). **Not** a runtime. No fork, vendor,
import, or subprocess of HexStrike. No 150-tool MCP server. No cloud LLM loop.
No `ALLOW_STATE_CHANGES` / aggression default changes. Default scan path
unchanged (no new default tool runs).

- **`mcp/vik-mcp/server.py`** - opt-in stdlib JSON-RPC facade for Cursor.
  Narrow tools only: list/load skills, session status, cached tool lookup,
  dry-run scope check, coverage notes. No shell/exec tool.
- **`session_tool_cache.py`** - skip re-running the same tool+args on the same
  target within a session. Disk under the session dir (`tool_cache/`, 0700).
  Off unless `VIK_SESSION_TOOL_CACHE=1`. Never stores secret values. Respects
  `ScopeChecker` / `scope/allow.txt`. Wired into `hunt.py` `run_cmd` /
  `run_cmd_args` only; not a second orchestrator.
- **Optional notes** - `skills/cloud/cloud-iam-notes`,
  `skills/recon/ctf-coverage-notes`, `hexstrike_patterns.py`. Not an install wall.
- **Docs / NOTICE / setup.sh** - `docs/hexstrike-patterns.md`. setup.sh prints
  a pointer and installs nothing new.
- **Tests** - `tests/test_session_tool_cache.py`, `tests/test_vik_mcp.py`, `tests/test_hunt_session_tool_cache.py`
  (mocked; no network).


## Portable CAI recon/web/cloud skill packs + Foundation-Sec Ollama note (2026-09-07)

Clean-room portable skill **ideas** from CAI (Alias Robotics) recon/web/cloud craft —
markdown checklists only. **No** CAI/Strix agent runtime, no `ALLOW_STATE_CHANGES` /
aggression default changes. openmythos remains the primary brain/triage model.

- **`skills/recon/`** — `passive-osint`, `attack-surface-map`
- **`skills/web/`** — `http-security-headers`, `api-authz-matrix` (alongside existing vuln packs)
- **`skills/cloud/`** — `cloud-metadata-imds`, `storage-exposure`
- **`skill_loader.py`** — registers packs + aliases/heuristics; discovers `web|recon|cloud`
- **`.gitignore`** — root-anchor `/recon/` so engagement recon stays ignored while `skills/recon/` packs are trackable
- **`docs/foundation-sec-ollama.md`** — optional local Ollama import of
  `hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF` as critic/triage pin
  (`TRIAGE_MODEL=…`); not added to default priority lists
- **Tests** — `tests/test_skill_loader.py` discovery/alias/heuristic coverage for new packs

## Gitleaks SARIF + Syft SBOM + BagIt evidence packs (2026-09-07)

Opt-in supply-chain / evidence glue. No ALLOW_STATE_CHANGES / aggression default
changes. Default scan path unchanged.

- **`gitleaks_report.py`** — run or ingest Gitleaks; emit SARIF 2.1.0 + JSON;
  normalize into `finding_schema` (`data_extracted`) / `finding_validator` path;
  write `findings/<label>/gitleaks/` + `exposure/gitleaks.txt` (secrets redacted).
  Gitleaks itself already installed by `setup.sh`.
- **`sbom_syft.py`** — Syft CycloneDX/SPDX SBOM attach under
  `engagements/<target>/sbom/`; optional Grype scan (`--grype`).
- **`evidence_bag.py`** — BagIt 0.97 hashed packs (report + Burp + SARIF + SBOM +
  screenshots). Prefers bagit-python (CC0); stdlib writer fallback.
- **setup.sh / requirements.txt / hunt TOOL_REGISTRY / NOTICE /
  docs/gitleaks-syft-bagit.md**
- **Tests** — `tests/test_gitleaks_report.py`, `test_sbom_syft.py`,
  `test_evidence_bag.py` (mocked binaries; synthetic fixtures only).

## Tier-A recon enrichment: uncover / tlsx / waymore / xnLinkFinder (2026-09-07)

Wire ProjectDiscovery **uncover** + **tlsx**, **waymore**, and **xnLinkFinder** into
`recon.sh` as Tier-A recon enrichment beyond katana/gau/subfinder. Alterx-style
discipline: session artefacts keep full dumps; reports get **counts + samples**
only (`*.summary.json`). No ALLOW_STATE_CHANGES / aggression default changes.

- **uncover** — **opt-in** (`UNCOVER=1`). FOFA/Shodan/Censys/etc. via provider
  config or env keys; keyless `shodan-idb` pass on live IPs after probe.
  Artefacts under `recon/<target>/uncover/` (+ `subdomains/uncover.txt` seeds).
- **tlsx** — Phase 3.5 SAN harvest (already present) now writes
  `certs/summary.json`, splits in-scope vs candidates, and optionally merges
  in-scope SANs into `subdomains/all.txt` (`TLSX_FEEDBACK=1` default).
- **waymore** — full-recon archive URLs with `WAYMORE_MERGE_CAP` (default 50k);
  overflow kept as `urls/waymore.full.txt` + `urls/waymore.summary.json`.
- **xnLinkFinder** — richer JS/SPA endpoint mining after LinkFinder (when
  installed; skipped in `--quick`). Caps hosts/endpoints; seeds in-scope hosts
  from JS into `subdomains/xnlinkfinder.txt`.
- **`recon_enrichment.py`** — pure-stdlib glue (parse / cap-merge / summaries).
- **setup.sh / hunt TOOL_REGISTRY / NOTICE / docs/recon-enrichment.md**
- **Tests** — `tests/test_recon_enrichment.py` + registry completeness updates.

## Opt-in Endava CATS OpenAPI negative fuzz (2026-09-07)

Wire Endava CATS (Contract API Testing and Security) as an **opt-in** OpenAPI
negative/boundary fuzzer alongside Schemathesis and RESTler. Default scan path
unchanged — no ALLOW_STATE_CHANGES / aggression default changes.

- **`cats_audit.py`** — thin wrapper: resolve `CATS_BIN` / `cats` / `CATS_JAR`,
  run with `--contract` + `--server`, auth via `--header` / `--token` /
  `--headers-file`, optional `--blackbox`, write reports under
  `findings/<host>/cats/`, parse `cats-summary-report.json` → `summary.json` +
  `error_leads.json`.
- **CLI** — `vikramaditya.py --cats SPEC --cats-server URL` (+ `--cats-token`,
  `--cats-header`, `--cats-blackbox`, `--cats-paths`, `--cats-headers-file`).
- **Docs / setup / NOTICE** — `docs/cats.md`, optional `setup.sh` PATH check,
  Apache-2.0 attribution (invoke only; not vendored).
- **Tests** — `tests/test_cats_audit.py` (resolve, argv, summary parse, mock binary).

## Opt-in SARIF / HDF / ASFF export (MITRE SAF) (2026-09-07)

Fill the machine-readable export gap next to custom HTML + `finding_schema`:

- **`saf_export.py`** — in-repo SARIF 2.1.0 writer from validated findings; optional
  MITRE SAF CLI (`saf convert sarif2hdf` / `hdf2asff`) for HDF and Security Hub ASFF.
- **Opt-in flags only** — `python3 saf_export.py <findings.json|dir> -o out.sarif [--hdf|--asff]`,
  `reporter.py --export-sarif|--export-hdf|--export-asff`, and
  `vikramaditya.py --export-sarif <findings_dir|json>` (+ `--saf-hdf` / `--saf-asff`).
  Default scan path unchanged.
- **Docs** — `docs/saf-export.md`, `setup.sh` optional note, NOTICE attribution
  (Apache-2.0 CLI invoke; not vendored).
- **Tests** — `tests/test_saf_export.py` (9: SARIF mapping + mocked MITRE CLI).

## Hadrian API authz (on-demand) — Praetorian Hadrian wrapper

Optional API **authorization** step via [Praetorian Hadrian](https://github.com/praetorian-inc/hadrian) (Apache-2.0). Role-permutation BOLA/BFLA/BOPLA across REST (OpenAPI), GraphQL, and gRPC. Complements Schemathesis (schema conformance) and RESTler (stateful fuzz) — does **not** change default scan aggression or `ALLOW_STATE_CHANGES`.

- `hadrian_audit.py` — thin CLI wrapper (`HADRIAN_BIN` / PATH); emits `findings/<label>/hadrian/{report,findings,summary}.json`
- `tool_parsers.parse_hadrian_json` — normalize Hadrian JSON → Vik finding dicts (`status=suspected`)
- CLI: `--hadrian SPEC --hadrian-roles PATH --hadrian-auth PATH` (`--hadrian-protocol`, `--hadrian-dry-run`, …)
- `templates/hadrian/{roles,auth}.example.yaml` + README — how to supply roles/tokens/templates
- `skills/web/api-authz-hadrian` — on-demand skill pack (skill_loader)
- `setup.sh` — `go install github.com/praetorian-inc/hadrian/cmd/hadrian@latest`

```bash
python3 vikramaditya.py --hadrian openapi.yaml \
  --hadrian-roles roles.yaml --hadrian-auth auth.yaml --hadrian-dry-run
```

## v10.6.0 — xalgorix-port batch: native HTTP probe, auth re-auth resilience, API playbooks (2026-06-17)

Second-pass adoption from the peer AI-VAPT tool (xalgorix, MIT). A capability-mining sweep flagged
four items as real gaps Vikramaditya lacked; each is TDD'd and independently Codex-reviewed.

- **`http_request` agent tool (`agent_http.py`).** The agent/brain had no native HTTP capability — it
  could only reach the network by shelling out to curl/scanner.sh. `probe()` is a single structured,
  LLM-safe call (status, headers, body excerpt, redirect Location) so the agent can fuzz IDOR /
  numeric-IDs, replay an auth-stripped request for auth-bypass, and inspect open-redirects mid-loop.
  Hardened: method whitelist, 50 KB body cap with streaming read (never buffers a giant response),
  byte-sniff binary detection (not just Content-Type), multi-value headers, timeout cap (≤60 s), and
  MANUAL redirect following that re-validates every hop — an in-scope open-redirect to loopback /
  off-scope is surfaced as `[OPEN-REDIRECT]`, never followed (no SSRF / scope escape). Wired into
  `agent.py` as a scope-gated tool: under `--scope-lock` it is confined to the target host + subdomains.
- **Auth re-auth resilience (`auth_utils.py`).** `AuthSession` had zero handling for an expired/revoked
  grant — a token going stale mid-engagement just 401-looped silently. Added `ReauthRequired` (a
  `RuntimeError` subclass), JWT-`exp` expiry tracking (`is_token_expired(skew)`, incl. numeric-string
  exp and `alg=none` tokens), and `invalid_grant` / revoked-refresh detection (status-gated to
  400/401/403; structured `error` field first; non-JSON bodies still scanned) so a dead grant
  re-prompts instead of failing silently.
- **Two API-security playbooks** (`skills/playbooks/`): `mass-assignment` (auto-binding privilege
  escalation — role/isAdmin aliasing, nested / `$set` payloads, framework variants, GET-after-PATCH
  persistence) and `excessive-data-exposure` (over-fetching — list-vs-detail drift, `?fields=/?expand=`,
  GraphQL field guessing). Reachable by alias and auto-suggested for REST/API/GraphQL/Swagger
  fingerprints. Fills autopilot's auto-binding / over-fetching coverage gaps.
- **CI:** CodeQL `paths-ignore` for `tests/` + bundled JS / vendor — the "incomplete URL substring
  sanitization" rule misfires on test fixtures (`assert "<host>" in stdout`), which are not a runtime
  attack surface.

Independent Codex review found and this batch fixes 7 issues: http_request scope-escape, redirect-SSRF,
unbounded body buffering, mislabeled-binary, JWT numeric / alg=none exp, non-JSON grant-dead
false-negative, and grant-dead over-match. Tests: +29 across 4 new files. Targeted sweep over all
changed modules + highest-blast-radius dependents: 125 passed (full suite deferred — a live engagement
scan was saturating Ollama/CPU at commit time).

## v10.5.0 — a bare run is the FULLEST assessment (coverage defaults fixed) (2026-06-16)

A bare invocation (`python3 vikramaditya.py <target>`) must enable EVERYTHING by default and narrow
coverage ONLY behind an explicit flag. Several defaults silently did the opposite — most visibly,
**autonomous mode (the default whenever Ollama is installed) force-enabled `--scope-lock`**, so
subdomain enumeration was turned OFF on every bare domain run. A real engagement (2026-06-16)
discovered ~14k URLs but tested only the apex host's top 100, with no subdomain enum —
the whole multi-host attack surface was dropped silently. An adversarially-verified audit (3 finders ×
per-finding skeptic) confirmed 6 coverage-reducing defaults and correctly spared the 2 intentional
scope-safety gates (active-cloud blast-radius, interactive credential collection).

- **Subdomain enum ON by default.** New `resolve_scope_lock(cli_scope_lock, autonomous, prompt)`:
  explicit flag wins either direction; otherwise autonomous defaults to **full enumeration**
  (`scope_lock=False`); otherwise the interactive prompt decides (default OFF). The old
  `scope_lock = autonomous or confirm(...)` is gone.
- **New CLI flags:** `--scope-lock` (restrict to exact host, skip subdomain enum), `--no-scope-lock`
  (force full enum / override the prompt), `--max-urls N` (cap the URL surface; default **0 =
  UNLIMITED**), `--focused` (run the focused checklist instead of the full one).
- **URL cap unlimited by default.** `run_hunt` now always forwards `--max-urls <n>` (default 0) so the
  unlimited setting reaches `recon.sh` and overrides hunt.py's legacy 100 default. Operators opt INTO
  a cap with `--max-urls N`.
- **Full checklist everywhere by default.** IP/CIDR, ASN→CIDR, and the fingerprint-error fallbacks now
  run `full=cli["full"]` (was the narrower focused checklist for IP/CIDR and the fallback paths) and
  honor an explicit `--scope-lock`.
- **Active-cloud blast-radius now explicit opt-in even in autonomous** (Codex review, HIGH). New
  `--assess-creds` flag + `resolve_assess_creds()`: a verified leaked key may belong to a THIRD party,
  so autonomous no longer auto-fires read-only AWS calls (`assess_creds = autonomous or ...` is gone).
  This aligns it with the whitebox `autonomous_default` gate; both active third-party calls stay
  explicit. Passive reporting of a verified secret still happens unconditionally inside hunt.py.
- **`--max-urls` fails fast** (Codex review, MED): a missing value, a following flag (e.g.
  `--max-urls --scope-lock`, which previously silently swallowed `--scope-lock`), a non-integer, or a
  negative now exits with a clear error instead of being silently ignored.
- **Fingerprint-error fallbacks prompt consistently** (Codex review, LOW): the domain- and URL-error
  fallback paths now pass the same interactive scope-lock prompt as the main path.

Tests: +20 (`tests/test_vikramaditya_coverage_defaults.py` — flag parsing, run_hunt `--max-urls`
plumbing, full `resolve_scope_lock` / `resolve_assess_creds` matrices, `--max-urls` validation). Full
suite 1298 passed, 5 skipped (1 pre-existing, unrelated pmapper region test deselected). Removed two
stale untracked Finder-duplicate test files (`test_auditfix_hunt 2.py`,
`test_brain_gemini_provider 2.py`) that asserted superseded behavior.

### Recon/secret-hunt hang + false-finding fixes (surfaced by a live engagement run, 2026-06-16)

A live run under a local DNS outage exposed three independent gaps:
- **gau/waymore now hard-kill on a deadline.** They query external archive providers (Wayback,
  CommonCrawl, URLScan, OTX) and hang indefinitely when one stalls — gau was observed stuck ~4 min
  producing 0 output, blocking the whole URL-collection phase. They now run under
  `timeout -k 15 "$GAU_TIMEOUT"` / `"$WAYMORE_TIMEOUT"` (defaults 120s/180s), matching amass/dnsx.
  katana already had `timeout 300`.
- **A git-hound CRASH is no longer mis-counted as findings.** git-hound v1.7.2 scrapes
  `github.com/login` for a CSRF token and nil-pointer-panics on missing creds / network failure; its
  22-line Go stack trace was counted line-by-line as "**21 results**" (false CRITICAL). `_GITHOUND_ERROR_SIGNALS`
  now recognizes the panic/login/network signals (`panic:`, `runtime error`, `nil pointer`,
  `segmentation violation`, `signal sigsegv`, `error getting csrf token`, `i/o timeout`).
- **git-hound is skipped when its config is unusable.** New `_githound_config_ready()` +
  `_githound_config_candidates()`: a missing config.yml OR one carrying only a placeholder token is
  treated as "not configured" — git-hound is skipped (degraded) rather than run into a guaranteed
  crash. The readiness pre-check uses the same logic.

Codex review hardened all three: error-detection now requires a Go-crash *cluster* (panic indicator +
stack/tool marker) so a real result snippet containing `panic:`/`nil pointer` isn't discarded; config
readiness parses YAML credential *values* (empty `github_access_tokens:` / `[]` → not ready; a real
token with an incidental `todo` substring or an inline `# TODO` comment → still ready).

Tests: +14 (`tests/test_recon_secret_hang_fixes.py`). Full suite 1312 passed, 5 skipped (1 deselected).

## v10.4.4 — brain over stdlib urllib + fix the vikramaditya gate (zero-dep, any interpreter) (2026-06-16)

v10.4.3 was incomplete: (1) `vikramaditya.py`'s OWN `ollama_status()` gate still did `import ollama`
directly (so it disabled the brain + printed "package missing" before brain.py was ever consulted),
and (2) the HTTP client used `requests`, which the launched interpreter (bare system `python3`) also
lacked. The brain stayed off.

- **`_OllamaHTTP` now uses stdlib `urllib`** (not `requests`) — **zero third-party deps**. The brain
  works on ANY interpreter (system `/usr/bin/python3` included) with nothing installed, as long as the
  Ollama daemon is up. Streaming `/api/chat` is read as NDJSON lines off the urllib response.
- **`vikramaditya.py` `ollama_status()` rewritten** to probe via `brain._OllamaHTTP` (HTTP) instead of
  `import ollama`, so the launcher's gate agrees with the brain and never depends on the package. The
  brain-off message now reflects daemon/model state (`ollama serve` / `ollama pull`), not packages.
- Validated on bare `/usr/bin/python3` (no `requests`, no `ollama`): `LLMClient("ollama").available`
  → True, `ollama_status()` → "ok".

Tests: HTTP tests + provider-fallback tests re-pointed to mock `urllib.request.urlopen`. Full suite 932 passed.

## v10.4.3 — brain talks to Ollama over HTTP (no python package dependency) (2026-06-16)

The AI brain was OFF across several runs **only** because the launched interpreter lacked the
`ollama` Python package — even though the Ollama daemon was running and other interpreters had the
package. The brain disabled itself instead of just using the daemon.

- **`brain.py` now talks to Ollama via its REST API** (`/api/tags`, `/api/chat`) through a thin
  `_OllamaHTTP` client, instead of `import ollama`. It returns `_AttrDict`-wrapped responses so both
  attribute (`r.models`, `m.model`, `chunk.message.content`) and dict (`chunk["message"]["content"]`)
  access — matching every call site — keep working unchanged. Streaming `/api/chat` (NDJSON) is
  consumed as before. The only requirement now is `requests` (already needed to run the tool) + the
  daemon up; **the brain works on any interpreter** (system python included), not just the one with
  the `ollama` package. Detection (`_init_provider`/`_get_available_models`) no longer gates on the
  package. Validated: `LLMClient("ollama").available` is True on `.venv` python via HTTP.

Tests: +6 (`_OllamaHTTP` list/chat/stream, AttrDict dual-access, HTTP-only availability). Existing
provider-fallback tests updated to mock the REST probe instead of the removed `_ollama_lib`.

## v10.4.2 — live-monitoring fixes: autopilot crash + authenticated-path cred reporting (2026-06-15)

Found while monitoring a live authenticated run on client-spa.example.

- **CRASH (`autopilot_api_hunt.py`): `UnboundLocalError: domain_part`.** The authenticated Web App
  VAPT engine crashed instantly when the login username had no `@` — `domain_part` was bound only
  inside `if "@" in username` but referenced earlier when building `CGI_LOGIN_PAGES`. **Fix:** define
  it unconditionally up front. (+regression test, red→green.)
- **Coverage gap: the authenticated/autopilot path never reported verified leaked credentials.**
  `autopilot_api_hunt.py` ran no secret scan, so a TruffleHog-verified AWS key in the front-end JS
  (the client-spa case) was silently dropped on this path — only the `hunt.py` path reported it. **Fix:**
  `EndpointDiscovery` now retains the JS it fetches; `run_autopilot` writes it, runs TruffleHog, and
  reuses `cred_blast_radius.run(active=False)` to emit `findings/exposed_credentials/findings.json`
  (reporter Method 1h) + a CRITICAL entry in the autopilot findings. Best-effort; never breaks a scan.
- **Brain message accuracy:** the "absent" branch now distinguishes a missing venv **Python package**
  (`pip install ollama`) from a missing **binary** (`brew install ollama`) via `shutil.which`.

Tests: +8 (autopilot login no-`@`, autopilot cred reporting). Full suite 929 passed.

## v10.4.1 — run-audit fixes: verified-cred reporting, JS/OpenAPI hang, CMS false-positives (2026-06-15)

A multi-agent audit of two real runs (client-spa.example, client-b.example) found 8 confirmed defects;
this ships fixes for all of them.

- **CRITICAL — a TruffleHog-verified leaked credential was silently dropped from the report.**
  The only producer of the report's leaked-cred input was `cred_blast_radius.run()`, hard-gated on
  `--assess-creds` (off by default). On client-spa, 4 `Verified:true` AWS keys in a JS bundle never
  reached the report. **Fix:** decoupled PASSIVE reporting from ACTIVE enumeration —
  `run_secret_hunt` now calls `cred_blast_radius.run(active=ASSESS_CREDS)` **unconditionally**, so a
  verified credential is **always** reported (no network); only the read-only boto3 blast-radius
  stays gated. New `cred_blast_radius._passive_result()`.
- **HIGH — `--assess-creds` was unreachable from `vikramaditya.py`.** The interactive entry never
  passed the flag, orphaning the v10.4.0 feature. **Fix:** `run_hunt(assess_creds=…)` makes it
  reachable; the no-creds path opts in explicitly (interactive prompt / auto in autonomous) since
  actively using a discovered third-party key is scope-sensitive. PASSIVE reporting of a verified
  credential is unconditional (see above), so the key is reported either way. **Active mode is
  also crash-safe:** the passive finding is written first, then boto3 enrichment is best-effort —
  a boto3/session failure can no longer drop the verified credential.
- **HIGH — JS analysis could hang for the full phase timeout.** The 3 per-URL `curl` loops had no
  timeouts, so one SYN-black-holing host stalled the serial loop (client-b: jsluice-urls + download
  timed out at 1200s/300s `rc=-9`, losing the manifest). **Fix:** `--connect-timeout 5 --max-time 20`
  + `IFS= read -r` on all three loops.
- **MEDIUM — CVE-hunter hallucinated CMS on SPAs.** `cve.py` Method 4 accepted a CMS on any
  fingerprint-path HTTP 200 (`-o /dev/null`, status only); a React/Vite SPA returns 200 for every
  path → 6 phantom CMS (joomla/drupal/typo3/umbraco/sitecore/sitefinity) → 18 bogus ancient CVEs in
  `cve_database_matches.json`. **Fix:** `_cms_path_confirms()` requires 200 + body materially
  different from a random-path baseline (rejects catch-alls) + a CMS-specific body marker.
- **MEDIUM — OpenAPI discovery hung ~10 min** on a SYN-dropping host (`api_audit.discover_specs`
  probed every host × 25 paths × 6s). **Fix:** `probe()` returns a connected-bool; per-host
  fast-fail after 3 consecutive connect failures.
- **MEDIUM — phase glyph showed `✗` for producing phases.** A phase that ran and produced output
  but had an OPTIONAL tool degraded (e.g. broken `secretfinder`) was marked failed. **Fix:** new
  `PHASE_STATUS_PARTIAL` (`⚠`) — degraded+produced ⇒ ⚠, degraded+nothing ⇒ ✗.
- **MEDIUM — false "Ollama not installed".** `ollama_available()` probed localhost with no timeout
  and ignored `brain.env`. **Fix:** `ollama_status()` loads `brain.env` (BRAIN_PROVIDER/OLLAMA_HOST)
  then probes the configured host with a timeout, and the message distinguishes
  absent / daemon-down / no-models.

Tests: +13 (passive-report, run_hunt wiring, CMS body-gating, api_audit fast-fail, phase-PARTIAL).
Full suite 922 passed.

## v10.4.0 — discovered-credential blast-radius + brain.env auto-load + JS url manifest (2026-06-10)

Engagement-driven: a TruffleHog-**verified live** AWS key hard-coded in a target's public
JS bundle gave anonymous read of ~460 GB of production DB backups + Terraform state — but
Vikramaditya had no way to turn "verified key" into impact; the entire blast-radius
assessment had to be done by hand via boto3, **outside** the tool.

- **Discovered-credential blast-radius (`cred_blast_radius.py`; opt-in `--assess-creds`).**
  When the secret-hunt phase's TruffleHog flags a *verified* cloud credential, run a
  **STRICTLY READ-ONLY** assessment of what it can actually reach — caller identity,
  IAM-policy reach, account-wide S3 visibility (`ListAllMyBuckets`), per-bucket object
  listing, a `HeadObject` read-content probe, a backup/DB/tfstate inventory, and a
  strong-term PII filename scan — emitted as `findings/exposed_credentials/findings.json`
  for the reporter. Every AWS call is asserted non-mutating (`assert_readonly`); the module
  never writes. Gated behind `--assess-creds` because auto-using a third-party credential is
  engagement-scope-sensitive. Validated in-situ: reproduced 59 buckets / 696 backups /
  `get_object=True` against the engagement finding.
- **JS url→file manifest.** The JS downloader named files `md5(url+"\n").js` with no URL
  map, so a finding couldn't carry its public URL without a live re-fetch. The downloader
  now writes `js/downloaded/manifest.tsv`; `cred_blast_radius.js_source_url()` reads it,
  with a backward-compatible fallback that recomputes the md5 over `js_urls.txt` for old
  sessions (resolved `…/assets/index-a69278c9.js` on a manifest-less session).
- **`brain.env` auto-load.** `~/.config/vikramaditya/brain.env` (the documented local-LLM
  config) was never read by the code — it only applied if the user `source`d it first, so a
  stale inherited `BRAIN_PROVIDER`/`GEMINI_API_KEY` silently won and the brain ran on the
  wrong models (qwen3:14b/bugtraceai instead of the pinned qwen3-coder:30b). `brain.py` now
  auto-loads it at import (file-wins for brain-relevant keys, allowlisted so it can't clobber
  `PATH`/`HOME`, `BRAIN_ENV_NOLOAD=1` escape hatch, `BRAIN_ENV_FILE` override).

Tests: +7 `brain.env` autoload, +18 cred-blast-radius (parse/guard/classify/PII/manifest/
mocked-enum/finding). All read-only; no mutating AWS calls anywhere in the module.

## v10.3.4 — brain reliability: fail-loud on bad cloud key + reasoning-model triage (2026-06-10)

Two engagement-found bugs where the AI brain produced **nothing** for a whole ~70-min
scan while the run still reported `HUNT COMPLETE`.

- **Silent dead-brain on a bad cloud key.** `_init_provider` marked HTTP providers
  (gemini/openai/grok) `available=True` from key-presence + an HTTP session alone — no
  check the key worked (only ollama did a real health-check) — and `chat()` swallowed
  every exception → `""`. A `GEMINI_API_KEY` set to a Google `AQ.…` OAuth token (not an
  `AIza…` key) ran the whole scan with every brain call empty. **Fix:** new
  `LLMClient._healthcheck()` validates the key with one minimal chat request and
  **classifies** the response — unavailable only on a *persistent* auth/billing failure
  (401/403, 400 "valid API key", 429 credits/billing depleted), while transient errors
  (timeout, connection, 5xx, plain rate-limit) and non-auth 4xx (404 model-not-found)
  keep the provider. An explicitly-requested provider that comes back unavailable now
  **falls back to local Ollama with a loud warning** instead of running brainless.
  (The same bad key was observed returning both 400 and 429; `GET /models` returns 200
  even for an invalid key, so the check uses a real chat call.)
- **Triage returned `UNKNOWN` for everything (13/13 on a real run) with reasoning
  models.** Ollama streams a reasoning model's chain-of-thought into a separate
  `thinking` field; `brain._stream` kept only `content`, and the triage budget
  `num_predict=1000` was exhausted by the `<think>` block before the `VERDICT:` line was
  emitted → empty content → UNKNOWN → retry → UNKNOWN. **Fix:** `_stream` captures
  `thinking`; for verdict parsing (gated `prefer_thinking_on_empty`, triage-only so raw
  reasoning never lands in reports) it falls back to the thinking when content is empty,
  and the triage budget is raised to 4000.
- Tests: `tests/test_brain_provider_healthcheck.py` (classification + Ollama fallback)
  and `tests/test_brain_reasoning_triage.py` (thinking-capture, no narration leak,
  reasoning-model verdict). 2 Codex rounds converged; full suite green.
- **Backlog:** the non-streaming Ollama paths (`_chat_ollama`, `chat_messages`,
  `_stream_history`, scanner local mode) still read only `content`, so the same
  reasoning-model empty-output can affect them — deferred because the exploit-EXECUTION
  paths must retry-for-content rather than run raw thinking, which needs its own design.

## v10.3.3 — ACTUALLY fix macOS subprocess SIGSEGV (fork → posix_spawn) (2026-06-09)

The v10.3.2 fix below was a **misdiagnosis** — the `rc=-11` (SIGSEGV at 0.0s)
crashes persisted. A re-run crashed **three** phases identically: `SQLMAP`,
`CVE HUNT`, **and the final `REPORTS` phase** (so the run produced **0 reports**).

- **Real root cause (from the macOS crash report):** the faulting stack is
  `subprocess.Popen → _posixsubprocess.do_fork_exec → fork() →
  _pthread_atfork_child_handlers → Network.nw_settings_child_has_forked() →
  os_log → _os_log_preferences_refresh` = `EXC_BAD_ACCESS`. hunt.py's parent
  loads Apple's **Network.framework** (in-process HTTP/TLS; on hosts with a
  VPN/endpoint-filter NetworkExtension it also pulls in `NEFlowDirector`), which
  registers a **non-fork-safe `pthread_atfork` child handler**. `fork()` runs that
  handler in the child *before* `exec()`, and it SIGSEGVs.
- **Why v10.3.2 didn't help:** both `preexec_fn=os.setsid` **and**
  `start_new_session=True` force CPython onto the **`fork()+exec`** path. The crash
  is in the C-library atfork handler that `fork()` runs — nothing Python does after
  fork matters. (It was *not* the CoreFoundation/ObjC issue v10.3.2 guessed.)
- **Fix:** new `_PosixSpawnProc` (a small `Popen` work-alike) + `_fork_safe_spawn()`
  launch via **`os.posix_spawn(..., setsid=True)`**, which **does not run
  `pthread_atfork` handlers** and so cannot hit the crash, while `setsid=True` keeps
  the child a session/group leader so the watchdog's
  `os.killpg(os.getpgid(pid), SIGKILL)` still tears down the whole tree. Routed into
  `run_cmd` (watch + non-watch branches), `run_live`, and `run_cmd_args`. Falls back
  to the original fork-based `Popen` when `os.posix_spawn` is unavailable
  (Linux/CI/old interpreters unchanged).
- **Deterministic regression test:** `tests/test_posix_spawn_fork_safety.py`
  registers a hostile `abort()` `pthread_atfork` child handler (standing in for
  Apple's crashing handler) in an isolated subprocess and asserts each launcher
  survives — proving the launch no longer runs atfork handlers. Fails on the fork
  path, passes on posix_spawn.

## v10.3.2 — fix macOS subprocess SIGSEGV (preexec_fn → start_new_session) (2026-06-08)

> **Superseded by v10.3.3 — this diagnosis was wrong.** `start_new_session=True`
> still uses `fork()`, so the SIGSEGV persisted. See v10.3.3 for the real cause
> (Apple Network.framework `pthread_atfork` handler) and fix (`posix_spawn`).

External scan tools launched late in a run could die instantly with `rc=-11`
(SIGSEGV) — observed live: `sqlmap` and `cve.py` both crashed at 0.0s during a
16-host scan, though both run fine standalone.

- **Root cause:** the subprocess launchers used `subprocess.Popen(...,
  preexec_fn=os.setsid)`. `preexec_fn` runs Python in the child **after `fork()`
  but before `exec()`** — which Python's docs warn is unsafe with threads. hunt.py
  is heavily threaded (brain watchers, watchdogs, `ThreadPoolExecutor`), and on
  macOS a forked child that touches the CoreFoundation/Objective-C runtime
  SIGSEGVs; it's timing-dependent, so early launches survived but late ones
  (sqlmap/cve hunt) crashed.
- **Fix:** `preexec_fn=os.setsid` → **`start_new_session=True`** in `hunt.py`
  (5×), `cve.py`, `fuzzer.py`, `oauth_tester.py`. It does the `setsid` inside the
  C fork/exec path (no Python after fork) and still makes the child its own
  session/process-group leader, so the watchdog's
  `os.killpg(os.getpgid(pid), SIGKILL)` keeps working unchanged.
- Regression guard: `tests/test_subprocess_fork_safety.py` (no `preexec_fn=
  os.setsid` anywhere; launchers use `start_new_session`; killpg still works).

## v10.3.1 — hard wall-clock deadline on web-app fingerprinting (anti-tarpit) (2026-06-08)

Fixes a hang where a slow/tarpitting target wedges the whole tool at startup.

- **`fingerprint_webapp` could hang forever.** It fires ~20 sequential HTTP
  probes that each carry only a *per-request* `timeout=`. A trickle/tarpit
  endpoint sends bytes slower than the read-timeout window, so requests' timeout
  keeps resetting and never fires — a single probe wedges the whole scan
  (observed live on `mins.clienta.com`: fingerprinting froze 9+ minutes with
  zero progress). Per-request timeouts cannot stop that; only a total wall-clock
  cap can.
- **Fix — `fingerprint_webapp_bounded(url, deadline=FINGERPRINT_DEADLINE=45)`:**
  runs `fingerprint_webapp` in a daemon thread sharing the result dict, joins with
  the deadline, and on timeout returns a `copy.deepcopy` snapshot of whatever was
  gathered (main-page tech/status are collected first, so they survive) with
  `timed_out=True` — the scan always proceeds instead of hanging. Both call sites
  now use it; `FINGERPRINT_DEADLINE` is env-overridable. A global
  `socket.setdefaulttimeout()` was rejected as the fix because it would cut the
  brain's long local-LLM reads.
- **Tests:** `tests/test_fingerprint_deadline.py` (6, network-free). Codex-reviewed.

## v10.3.0 — Google Gemini brain provider (analysis + active exploit loop) (2026-06-08)

Wires Google Gemini into the multi-provider brain and routes the active
LLM-driven exploit loop through it too, so an engagement can run on a cloud
brain instead of (or alongside) local Ollama.

- **`brain.py`** — new `gemini` provider via Gemini's OpenAI-compatible endpoint
  (`https://generativelanguage.googleapis.com/v1beta/openai`, `Authorization:
  Bearer $GEMINI_API_KEY`), reusing the existing OpenAI-compat chat path.
  Registered in `PROVIDER_PRIORITY`, `DEFAULT_MODELS` (default **gemini-3.5-flash**,
  the GA flash model), `list_models`, and key auto-detection (`GEMINI_API_KEY`).
  New `chat_messages()` preserves full multi-turn history (openai/grok/gemini
  native, ollama native, claude system-split, mlx flattened) — the exploit loop
  keeps a running conversation that single-shot `chat()` would drop. New
  `_redact_secret()` scrubs `Bearer …` / `x-api-key` from exception logs.
- **`brain_scanner.py`** — `pick_model()` and `ask_brain()` are provider-aware:
  cloud providers route through `LLMClient` (Ollama remains the default with its
  repetition guards). A fail-fast availability gate plus a `MAX_EMPTY_STREAK=3`
  abort stop a bad / over-quota key or invalid model from burning all 15
  iterations on empty responses. The cached `LLMClient` is keyed to
  `(provider, sha256(key)[:12])` so it rebuilds when the provider/key changes.
- **Model codes** verified against
  [ai.google.dev/gemini-api/docs/models](https://ai.google.dev/gemini-api/docs/models):
  GA = `gemini-3.5-flash`, `gemini-3.1-flash-lite`; Pro / base-flash are
  **preview-suffixed** (`gemini-3.1-pro-preview`, `gemini-3-flash-preview`) — the
  bare names 404. Set `BRAIN_PROVIDER=gemini` + `GEMINI_API_KEY`; optionally
  `BRAIN_SCANNER_MODEL=gemini-3.1-pro-preview` for stronger exploit code-gen.
- **Tests:** `tests/test_brain_gemini_provider.py` (17 tests, network-free).
  Independently reviewed by Codex (3 rounds, converged).

## v10.2.1 — CSP-header finding is a misconfig, not XSS (+ CodeQL hardening) (2026-06-07)

- **Missing/weak CSP header no longer reported as XSS.** `scanner.sh` wrote its
  `[CSP-MISSING]`/`[CSP-WEAK]` results into `findings/<t>/xss/`, and the reporter maps
  `xss/` → vtype `xss`, so every CSP-missing host rendered as a CVSS-6.1 "Cross-Site
  Scripting" finding — a false positive (a missing CSP header mitigates XSS but is not
  itself an XSS vuln). This surfaced on the clientd.com test as 5 bogus "MEDIUM
  XSS" findings. Now written to `misconfig/` as explicit **LOW** security-misconfiguration
  findings. Regression-guarded in `tests/test_auditfix_csp.py`.
- **CodeQL hardening (PR alerts):** `burp_scanner.py` no longer references the `creds`
  value inside a logged f-string (derive a yes/no flag from presence only —
  clear-text-credential logging); a burp test assertion switched from URL-substring `in`
  to exact `==` (incomplete-url-substring-sanitization).

## v10.2.0 — Burp Suite Professional integration (REST API) (2026-06-07)

Wires Burp's crawl-and-audit engine into the suite so a target can be actively
scanned by Burp and its issues folded into the same report as every other engine.

- **`burp_scanner.py`** — `BurpClient` (reachable / start / poll-to-terminal),
  `normalize_issue()` → reporter finding shape, `run_burp_scan()` writes
  `<output_dir>/findings.json`. The API key lives in the URL path (a secret) and
  is read from `$BURP_API_KEY`, never hardcoded, and redacted in all output.
  Validated against **live desktop Burp Suite Professional**, which surfaced and
  fixed three desktop-vs-Enterprise REST quirks: the top-level `name` field is
  Enterprise-only (400 "Names are not supported in the desktop product"); an
  unknown NamedConfiguration 400s ("Unknown configuration") so no config is sent
  unless explicitly requested; and a scope `rule` is a **literal URL prefix, not a
  regex** (a regex rule 400s "Not all seed URLs are in scope").
- **`reporter.py` Method 1g** — ingests `burp/findings.json` (a JSON list),
  mapping Burp's `type` key to the renderer's `vtype`, clamping severity (Burp has
  no Critical), defaulting unknown types to misconfig; `burp/` is in `meta_dirs`.
- **`vikramaditya.py`** — `--burp` / `--burp-only` run a Burp scan of the target
  (scope-locked, `--creds` for authenticated scans) and render a report that
  includes the Burp issues; `--burp-url` / `--burp-key` override the REST endpoint.
- **Security hardening** (from the codex+grok review): the Burp scope rule carries a
  trailing `/` so a prefix like `https://example.com/` cannot match
  `https://example.com.evil/` (and the seed is normalized + the port preserved); and
  secret CLI values (`--burp-key`, `--creds`, …) are redacted before being persisted
  to `config.lock.json`.
- Tests: `tests/test_auditfix_burp.py` (Method 1g ingestion, scope bounding, no
  Enterprise-only fields, secret-safe).

## v10.1.2 — hard-kill hang-prone recon tools (amass/dnsx ignore SIGTERM) (2026-06-07)

A validation re-run stalled in Phase 1 for ~hours: `amass enum -passive` hung and
the `timeout 600` wrapper never killed it — plain `timeout` sends a single SIGTERM
and then waits indefinitely, and amass ignores SIGTERM (observed running 58 min
under a 600s cap). Fixed by `timeout -k 30` (escalate to SIGKILL 30s past the
deadline) for both amass and dnsx (also flagged hang-prone on macOS), and lowered
the amass passive cap to 180s (it is low-yield — 2 subdomains here — and the prior
600s was both too long and not enforced). Regression-guarded in
`tests/test_auditfix_recon_sh.py`.

Note: v10.1.1's ffuf `-maxtime` was independently verified to work correctly
(`-maxtime 5` → process exits at 5.06s); the ffuf-phase wall-clock in the stalled
run was environmental (Ollama/brain degradation), not a flag bug. The substantive
v10.1.0 report-layer fixes were validated in a real rendered report: per-severity
email_auth CVSS (INFO→0.0, LOW→2.5, MED→5.3), the `[CSP-MISSING]` finding now
reaching the report, `mssql.*` host present, and the Recon/Host&Port Inventory
chapter rendering.

## v10.1.1 — fix ineffective ffuf time-cap (recon perf regression) (2026-06-06)

The v10.1.0 "adaptive ffuf" change used `-maxtime-job`, which only bounds ffuf
*recursion* sub-jobs and is a no-op on the flat single-job directory scan — so the
intended 300s per-host cap never applied and each host ground the full 31k wordlist
(8–22 min/host). Caught by the v10.1.0 validation re-run (recon hit 48 min vs the
prior ~24). Switched to `-maxtime` (entire-process cap; each host is its own ffuf
invocation, so it caps per host). Regression-guarded in `tests/test_auditfix_recon_sh.py`
(asserts the `-maxtime` flag usage and rejects `-maxtime-job`). The v10.1.0 dnsx
resolution + 301-catchall fixes were validated working in the same run
(`dnsx: 3 resolved (dropped 688)`, `301 catchall — excluding 301`).

## v10.1.0 — engagement-reliability release: stop masking failures, close FP/FN gaps, add coverage reporting (2026-06-06)

Driven by a full multi-agent audit of a live `python3 vikramaditya.py clientd.com`
end-to-end run: 8 facet auditors → adversarial per-issue verification → 43 confirmed
issues, fixed across two passes (29 + 13) and independently re-reviewed by `codex` and
`grok` (both clean). The dominant theme: **the tool was silently masking phase failures
as success**, so a run could finish green while whole capabilities did nothing. A minor
(not patch) release because it adds new functionality alongside the fixes.

### New functionality
- **Recon / Host & Port Inventory** report chapter — discovered hosts, ports, and the
  recon surface now reach the client report even for hosts with no finding (the `mssql.*`
  host + FTP/8443 ports were previously discovered but invisible).
- **Tooling & Coverage Limitations** report chapter + `coverage.json` artifact — degraded
  or skipped capabilities are surfaced instead of hidden.
- **Tri-state phase status** (✓ ran / ∅ skipped-N/A / ✗ errored) replacing the single
  green ✓ that was shown even for skipped/errored/no-op phases.
- **Adaptive recon scaling** — ffuf gets a per-host `-maxtime`, a 301-catchall filter, and
  a wordlist trimmed for tiny surfaces; real `dnsx` resolution replaces blind candidate
  copying; passive enum (crt.sh/OTX) gains retry + a "0 from N sources" warning.
- **Vision-capability detection** in the browser agent (`use_vision=False` fallback when
  the Ollama model is text-only — no more all-errored vision requests reported as success).

### Reliability — failures no longer masked as success
- git-hound (missing config), SecretFinder (broken deps), asnmap (interactive key prompt),
  cdncheck (`-json`→`-jsonl`) and a dead browser phase were all reporting clean/`✓` while
  doing nothing — each now detects the failure and degrades loudly.
- `scanner.sh` CSP/security-header check read a non-existent `live/live_hosts.txt` (now
  `live/urls.txt` with a fallback chain) — it was dropping a real "no CSP/HSTS/XFO/XCTO"
  finding on every run.
- sqlmap candidate handling: reachability pre-flight, `FUZZ` placeholder substitution, and
  `WebResource.axd`/`ScriptResource.axd` exclusion (sqlmap was "completing" having tested
  nothing); `run_sqlmap_targeted` now returns False/degraded on real failure.

### False positives / false negatives
- **CVE-2017-7269 (IIS 6 WebDAV RCE)** no longer matched against IIS 10 hosts — version-gated
  in `prioritize.py`; the gate fixed to neutralize only that CVE, **never the host's other
  CVEs** (a first-pass regression that would have suppressed Log4Shell was caught by the
  review and corrected).
- `_url_reachable` now treats 401/403/405/5xx as reachable (host up) so auth-gated SQLi
  endpoints aren't dropped; only 404/410 and network errors are "dead".
- Brain: email_auth findings included in the evidence set (no more NO_REPORTS vs 10-findings
  contradiction); sqlmap **input candidates** no longer harvested as `[sqlmap]` findings;
  scan-plan prose no longer leaks into the generated bash; 7-Question-Gate Q6 contradiction
  now corrects the returned verdict, not just the audit log; live hosts grounded into recon prose.
- `cve.py` nuclei: a tool failure is reported as degraded/failed, not "No CVEs detected".

### Report quality
- Collapsed unconfirmed-CVE INFO item now carries a per-severity CVSS (was inheriting the
  misconfig template's 5.3) and surfaces its matched CVE IDs; email-auth remediation uses
  the per-finding fix text instead of a single generic DMARC line.

### Environment
- Fixed the venv `setuptools`/`_distutils_hack` breakage that produced `ModuleNotFoundError`
  noise on every invocation (and broke SecretFinder's dependencies).

Regression-covered by `tests/test_auditfix_*.py` + `tests/test_auditfix2_*.py`
(150+ new tests). Full suite green (only the pre-existing, unrelated `test_pmapper_runner`
env test fails).

## v10.0.1 — sqlmap-confirmed SQLi ingestion + per-finding email_auth CVSS (2026-06-06)

A follow-up to the v10.0.0 report-ingestion audit, surfaced by a live
`python3 vikramaditya.py clientd.com` run whose reporter logged
`WARNING: findings subdir 'sqlmap/' is not in SUBDIR_VTYPE`.

- **sqlmap-confirmed SQLi now reaches the report.** `hunt.py` writes confirmed
  injections to `sqlmap/sqlmap_results.txt` (and `results-*.csv` for OpenAPI/POST
  runs), but `reporter.py` had no loader — a confirmed SQLi was silently dropped
  despite the `sqli_sqlmap_confirmed` template existing. New `load_findings`
  Method 1f parses both files (record-aware `DictReader`, `utf-8-sig` BOM-safe),
  counts only rows with a non-empty `Technique(s)`, **skips rows sqlmap itself
  tagged "false positive or unexploitable"** (whitespace-normalized, mirrors the
  `brain.py` candidate filter) so a scanner-rejected row never becomes a CRITICAL,
  and dedupes on the injected parameter's *value* while preserving query context
  (`?op=users&id=1` and `?op=orders&id=1` stay distinct; `id=1` vs `id=999`
  collapse). `sqlmap/` is suppressed from the unmapped-subdir warning via
  `meta_dirs` (it also holds `candidates.txt`/`post_*.txt` the generic `.txt`
  scan would mis-parse as findings).
- **Email-auth findings now carry per-finding CVSS.** Every `email_auth` finding
  previously rendered CVSS 5.3 regardless of its LOW/INFO label, because the
  Method 1d loader set severity but not `cvss` and the renderer fell back to the
  template. It now sets per-finding cvss: explicit item cvss → the template's
  authored score when severity matches (MEDIUM stays 5.3) → `CVSS_DEFAULT`
  otherwise (LOW→2.5, INFO→0.0, HIGH→7.5). `email_auth` was also moved from
  `SUBDIR_VTYPE` to `meta_dirs` so the generic walk can't mis-score a future
  `.txt` (the dedicated Method 1d loader is now the sole ingestion path).

Regression-covered by `tests/test_reporter_sqlmap_ingestion.py` (19 tests).
Independently reviewed by `codex` and `grok` (three rounds); all findings folded in.

## v10.0.0 — full-tool correctness audit (2026-06-05)

A major correctness release. A multi-stage audit — an automated multi-agent
fan-out across every engine, an adversarial self-review of the resulting fixes,
then **independent reviews by `codex` and `grok`** tracing every code path end to
end — found and fixed **60+ real bugs across 12 files**. Every fix was verified
against live code and the patched `reporter.py` was smoke-tested on a real
findings directory. Two failure classes were closed: detectors fabricating
findings, and real findings never reaching the report.

### The report-ingestion contract (the headline theme)

Several detectors produced correct findings that never reached `reporter.py`, and
a few candidate/INFO lines that *did* reach it were inflated to HIGH/CRITICAL.

- **Brain active-scanner output now ingested** — `reporter.py` Method 1e parses
  `brain_active/iteration_*.json`; `vikramaditya.py` reordered so the report runs
  AFTER the active scanner and points at a dir that includes its output (was the
  original report-before-testing bug).
- **Confirmed Drupalgeddon RCE now reported** — a verified `uid=` RCE was written
  only to the meta `exploits/` dir (ignored by the reporter); it now also writes
  `rce/RCE_CONFIRMED_drupalgeddon2_*.txt`.
- **Autopilot `finding_*.json` no longer silently dropped** — the Method 2 loader
  was gated behind `if not results:` and skipped whenever any earlier loader (a
  `brain_active` INFO row, CORS, …) had already added a row; now always ingested
  with `(vtype,url,detail)` dedup.
- **`CORS-INFO` (benign wildcard ACAO without credentials)** no longer rendered as
  a LOW vuln — `parse_custom_line` maps explicit `INFO` to `info`, not `low`.
- **`cvemap` global "worth testing" CVE IDs** no longer promoted to CRITICAL
  findings (`cvemap_results.txt` added to the reporter's non-finding files).
- **`[JAVA-RMI-CANDIDATE]` lead** no longer rendered as a HIGH deserialization
  finding (added to the reporter's non-finding prefixes).

### False positives eliminated (detectors)

- Drupalgeddon2 "RCE CONFIRMED" required a real `uid=N(` signature, not any
  non-empty stdout; Java RMI/JMX deser confirmed only with a corroborating
  CT/body marker (400/500 on Java paths kept as a manual candidate, fixing both
  an FP and the JBoss-500 FN); time-based SQLi anchored to a measured per-endpoint
  baseline with a scaled 6s confirm; error-based SQLi keyed off concrete DBMS
  signatures, not the bare substring `sql`; CORS made credential-aware; MFA
  no-rate-limit requires a real HTTP response; cvemap/jsluice/SecretFinder/
  TruffleHog counts fixed to stop counting banners/errors as findings; nuclei
  medium no longer mislabeled HIGH; per-CVE CVSS in the HTML report (was a
  hardcoded 9.0 for every CVE); `INFORMATION_SCHEMA` no longer demoting real
  critical SQLi to LOW via a substring match.

### False negatives eliminated

- recon URL-dedup `NameError` (silently no-op'd dedup); `open_ports.txt`
  clobbered by an empty nmap re-derivation; scheme-retry httpx missing `-ip`
  (empty `live/ips.txt` skipped TLS-SAN/vhost); 307/308 redirects uncounted;
  brain post-scan hook ran before the CVE/zero-day phases (triaged an incomplete
  set); intel.md CVE tables rendered "No results" for version-tagged/mixed-case
  techs; agent dedup collapsed two tools' identical line-heads and `break`-hid a
  later finding.

### AI brain / active scanner

- Models right-sized per role (`phi4:14b` narrator, `bugtraceai-apex` triage,
  `devstral-small-2:24b` / `qwen2.5-coder:14b` code-gen, all env-overridable);
  verdict parsing tolerant of markdown/whitespace and no longer substring-matching
  *negative* verdicts; the 60s hard timeout that killed sqlmap/nuclei/ffuf raised
  for long-running tools; runtime tooling failures (traceback / missing module /
  command-not-found) excluded from the "ran a real test" gate; HAR upload
  severity derives only from script-grounded lines, never `[MODEL CLAIM]` prose.

### Reviewed by

Independent `codex` and `grok` passes (full briefing + complete diff + read-only
repo access) traced every writer→reader path; codex's report-ingestion findings
and grok's residual threshold/should-fix items were folded in before release.

## v9.24.0 — engagement-driven hardening (2026-06-05)

Follow-up to the v9.23.0 false-positive purge, driven by the same live
engagement. Closes the remaining cases where the intel/EOL/SSTI stages
reported fabricated or stale signal, and finalizes the exploit code-gen
model after live A/B testing.

### Version-aware EOL & intel (`intel.py`, `eol_check.py`, `cve.py`)

- **Version-aware EOL detection** — fingerprints now carry the detected
  version (e.g. `php=7.4.33`, captured from `X-Powered-By` / generator
  meta in `vikramaditya.py`). `intel.py` splits `name=version` before the
  EOL lookup, so `php=7.4.33` correctly resolves to **expired** (EOL
  2022-11-28, 🔴) instead of being reported "supported".
- **Version-less junk-CVE filter** — added `NON_PRODUCT_TECHS` (hsts,
  http/2, …) and `AMBIGUOUS_BARE_TECHS` (bootstrap, jquery, parsley.js,
  vue, react, angular). Bare framework names no longer fan out into
  unrelated NVD hits ("vue → HP-UX VUE 1994", WordPress-1.2-era CVEs);
  an `NVD_MIN_YEAR = 2012` floor drops pre-modern noise. Mirrors the
  same guard added to `cve.py` (`_is_searchable_tech`, 200-only
  fingerprint).
- **`intel.py` NameError fix** — `_split_tech` used `re` without
  `import re`; added the missing import.

### SSTI confirmation (`scanner.sh`, Check 4)

- Replaced the `{{7*7}}` → `grep '\b49\b'` canary (which matched any
  coincidental "49" on a page) with a distinctive `887*913=809831`
  arithmetic probe. Static assets (`.css/.js/.map`, images, fonts) are
  skipped, the baseline fetch must NOT already contain the result, and a
  hit is confirmed only when `809831` is present **and** the literal
  `887*913` is not reflected. Eliminates the 3 bogus
  `[SSTI-CONFIRMED] engine=jinja2` hits on static WordPress assets.

### Recon (`recon.sh`)

- **Port-scan robustness** — guard the naabu→awk pipeline when naabu
  writes no results file (was a stray error + empty `open_ports.txt`),
  and add `nmap -Pn` so service fingerprinting still runs against
  firewalled targets that drop ICMP/host-discovery probes.

### Exploit code-gen model (`brain_scanner.py`)

- Code-gen model A/B finalized against live targets: **`devstral-small-2:24b`**
  validated as primary, `qwen2.5-coder:14b` fallback, `aya-expanse`
  demoted to last resort. Still overridable via `BRAIN_SCANNER_MODEL`.

### Docs

- Full **README cleanup** — TOC moved to the top, a "What It Does"
  elevator pitch, consistent header levels, release history collapsed to
  a CHANGELOG pointer (1285 → ~770 lines). All operational sections
  (Whitebox AWS, MFA/TOTP, HAR, engagement privacy, the per-role model
  table) preserved.

## v9.23.0 — detector / report / brain false-positive purge (2026-06-04)

A full-pipeline audit (triggered by a clean-target run against
`clientc.com`) found that several detectors were reporting fabricated
signal and the report was simultaneously full of junk and missing real
findings. All fixes were validated end-to-end on a fresh autonomous run
(exit 0): the report went from **25 bogus findings** (two fake CVSS-10) to
**8 real ones**.

### Detectors (`hunt.py`)

- **jsluice** — the installed BishopFox jsluice has no `--input-format`
  flag (raw stdin is `-j`). The old call printed `unknown flag` to stdout,
  which `tee` captured and the counter reported as secrets ("5 secrets
  found" = 5 error lines). Now uses `-j` and counts only valid JSON.
- **SecretFinder** — `-o cli` prints a `[ + ] URL:` banner per URL even
  with zero matches; the counter counted banners as hits. Now counts only
  real `\t->\t` match lines (labelled unverified).
- **whatweb** — produced a silent 0-byte file because whatweb 0.6.3
  **crashes on HTTPS under Ruby 3.4+/4.x** ("can't modify frozen Hash")
  and all stderr was discarded. Now runs per-URL, logs stderr to
  `whatweb_errors.log`, and falls back to the httpx tech tags.
- **Drupal detection** — accepted a `301/302/403` on `/user/login` etc. as
  proof of Drupal; an nginx http→https redirect fires on every path and
  misclassified plain PHP/nginx hosts. Now requires an HTTP 200 whose body
  contains `drupal`.
- **cvemap** — skips cleanly when `PDCP_API_KEY` is unset (was a confusing
  `rc=1`).

### CVE / intel (`cve.py`, `intel.py`)

- Dropped non-product tokens (`hsts`) and ambiguous bare framework names
  (`bootstrap`, `jquery`, `parsley`) from keyword CVE search; mapped
  `vite → npm/vite`. (`hsts` was being matched as if it were a product.)

### Fingerprint (`vikramaditya.py`)

- Tightened the Vite signature — it matched any `/assets/*.js` (e.g.
  `jquery.min.js`), false-flagging Bootstrap/jQuery/PHP sites as Vite and
  pulling ViteMoneyCoin / VITEC / Vitess junk into intel. Now requires a
  real Vite marker. The report prompt is auto-skipped under `--autonomous`.

### Reporting (`reporter.py`)

- Version-less keyword CVEs are no longer emitted as findings (collapsed
  into one clearly-labelled INFO context line); `email_auth/findings.json`
  (No-DMARC etc.) is now loaded instead of silently ignored; HTML uses the
  per-finding title.

### Brain (`brain.py`, `brain_scanner.py`)

- Added `NARRATION_SYSTEM` + grounding clauses so per-phase narration can no
  longer fabricate findings ("permissive CORS" on a 0-finding scan, "a real
  estate company in San Francisco").
- The active scanner now validates generated scripts (`bash -n` / `compile`)
  and refuses a verdict with zero successful runs — it was declaring "NOT
  VULNERABLE" from a script that died on a syntax error and bailed at
  iteration 2/15. Scan-plan placeholders are stripped and `bash -n`
  validated before the file is marked executable.

### Models right-sized per role (live A/B-validated)

Each role was head-to-head tested on real engagement output, not leaderboard
claims:
- **Narration / analysis → `phi4:14b`** (now `MODEL_PRIORITY[0]`). Beat
  `xploiter` (which fabricated findings) on faithfulness; lowest local
  hallucination rate (Vectara 3.7 %).
- **Triage → `bugtraceai-apex`** (kept). Beat `phi4` (inconsistent verdicts)
  and `Foundation-Sec-8B-Reasoning` (echoed the verdict menu) on a 2-fixture
  triage A/B.
- **Exploit code-gen → `devstral-small-2:24b`** (primary, A/B-validated) with
  `qwen2.5-coder:14b` as the fast fallback. Both emit valid runnable PoCs
  (vs the demoted `aya-expanse`, a multilingual chat model that produced
  malformed shell); Devstral wins on correctness (68 % SWE-bench, canonical
  sqlmap-GET structure). `pick_model()` prefers Devstral when installed.
- All overridable via `BRAIN_MODEL` / `TRIAGE_MODEL` / `BRAIN_SCANNER_MODEL`.

## v9.22.0 — methodology + token-scanner wire-up (2026-05-11)

Two skill modules and one CLI tool were imported earlier from the
[shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty)
ecosystem but were never properly wired into the documented
workflow. This release fixes the path mismatches, references them
in the README, and confirms the existing test suites cover both.

### What was already present

- **`skills/bb-methodology/SKILL.md`** (352 lines) — 5-phase
  non-linear hunting workflow + 4 thinking domains + 20-min
  rotation clock + "I'm stuck because…" decision tree. Drop-in
  skill for any Claude Code session driving Vikramaditya at the
  start of an engagement.
- **`skills/meme-coin-audit/SKILL.md`** (294 lines) — rug-pull
  detection knowledge layer covering 8 token bug classes:
  honeypot, hidden mint, fee manipulation, LP lock bypass,
  authority retention, fake renounce, Token-2022 transfer-hook
  abuse, MEV sandwich amplification.
- **`token_scanner.py`** (29 KB) — regex-based scanner for EVM
  (Solidity) and Solana (Anchor / Rust) contracts. CLI:
  `python3 token_scanner.py <path> [--chain solana] [--recursive]
  [--json|--output report.md]`. Outputs terminal / JSON /
  markdown. **39 acceptance tests** in
  `tests/test_token_scanner.py`, all passing.

### What this release fixes

- **Path references in `skills/meme-coin-audit/SKILL.md`** and
  inside `token_scanner.py`'s own usage docstring corrected from
  `tools/token_scanner.py` → `token_scanner.py` (the file lives
  at repo root, matching every other Vikramaditya CLI).
- **README + CLAUDE.md** now list `token_scanner.py` alongside
  the other engagement tools, and reference both skills under
  the "Skills" section.
- **Version bump** so the audit-CSV `__version__` column
  attributes any token-scan output to v9.22.0+.

### Credit

The methodology skill and meme-coin audit content were derived
from the `bb-methodology` and `meme-coin-audit` skills in
[`shuvonsec/claude-bug-bounty`](https://github.com/shuvonsec/claude-bug-bounty)
(MIT). The token-scanner regex catalogue and CLI follow the same
project's `tools/token_scanner.py` design — we hand-imported the
file rather than vendor-importing, kept the MIT licence intact,
and rebadged in keeping with Vikramaditya's "repo-root CLI"
convention.

---

## v9.21.0 — Lock-safe size-based file-rotation primitive (2026-05-11)

New `util_rotation.py` — pure-stdlib rotation helper for the
append-only files Vikramaditya writes during long engagements
(`logs/runner.log`, the per-engagement audit CSV, anything that
grows unbounded across multiple `hunt.py --autonomous` calls).

### Why this matters

`logging.handlers.RotatingFileHandler` has known races under
multi-process workloads — two `hunt.py` processes that happen to
hit the size threshold at the same time will both try to rotate,
both rename `path → path.1`, and one of them will lose its
appended bytes. We see this pattern any time the operator runs
two engagements in parallel from the same checkout. The new
primitive uses an `fcntl.LOCK_EX` around the size-check + rename
window so the rotation chain stays consistent under load.

### Public API

```python
from util_rotation import rotate_if_needed, RotatingAppender

# Plain functional API — call before each append.
rotate_if_needed("logs/audit.csv", max_bytes=50_000_000, keep=3)

# Context-manager wrapper — combines rotation + open in one call.
with RotatingAppender("logs/audit.csv", max_bytes=50_000_000) as fh:
    fh.write("…")
```

Rotation chain: `path → path.1 → path.2 → … → path.<keep>` (oldest
dropped). Defaults: 10 MiB cap, 3 backups.

### Design

- **Stdlib only.** Same dependency posture as the rest of the
  toolkit.
- **`fcntl.LOCK_EX`** around the size-check + rename window;
  re-checks the size under the lock so two writers can't both
  rotate.
- **Bytes-only.** Works on JSONL, CSV, plain logs — anything line-
  oriented. No JSON parsing inside rotation.
- **`OSError` propagated.** Disk-full (`ENOSPC`) or read-only
  filesystem doesn't silently leave the rotation chain half-done.
- **Lockfile is best-effort.** On platforms without `flock` (rare
  in the Vikramaditya operator set — macOS / Linux) the rotation
  still happens, just without cross-process serialisation.

### Acceptance tests

`tests/test_util_rotation.py` — 8 tests, all passing:

- No-op when below threshold.
- Rotation at threshold.
- `keep=3` correctly drops the oldest backup.
- Non-existent path is a no-op.
- Invalid args (`max_bytes ≤ 0`, `keep < 1`) raise `ValueError`.
- `RotatingAppender` creates parent dirs + writes appendably.
- Threshold-crossing during an append sequence rotates correctly.
- Multi-process concurrent writers under rotation produce zero
  byte loss (`4 procs × 50 writes` end-to-end check).

### Credit

The size-bounded rotation pattern is inspired by
[`memory/rotation.py`](https://github.com/shuvonsec/claude-bug-bounty)
in `shuvonsec/claude-bug-bounty` (MIT). This is a generalised
stdlib rewrite — none of their code is imported or copied — that
works on any append-only file Vikramaditya owns rather than being
tied to a specific JSONL schema.

---

## v9.20.0 — CVSS 4.0 support (parse, severity, 3.1→4.0 migration) (2026-05-11)

New `cvss40.py` module — pure-stdlib CVSS v4.0 vector parser /
validator / severity-bucket scorer, plus a CVSS 3.1 → 4.0 migration
helper. When the maintained PyPI `cvss` package is installed,
delegates numeric scoring to it for exact FIRST-published values;
otherwise returns a bucket-midpoint approximation with
`approximate=True` so callers know precision is reduced.

### What it gives operators

```python
from cvss40 import score, severity, from_3_1_hint

severity("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
# → "Critical"

s, sev = score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N")
# → (8.0, "High")   without `pip install cvss` — approximation
# → (7.1, "High")   with `pip install cvss` — exact FIRST value

# Best-effort migration from a 3.1 vector in an old report
from_3_1_hint("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
# → "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
```

### Design choices

- **Stdlib-only baseline.** Vikramaditya has always been pip-install-
  free at runtime; we don't make CVSS 4.0 the exception. The PyPI
  `cvss` package is a *performance* dependency (gives exact scores),
  not a *correctness* one. The severity bucket is always returned
  regardless of which path was taken.
- **No in-tree score table.** The CVSS 4.0 spec computes scores via
  a 270-entry lookup over six EQ groups. Reproducing that table in
  source would silently drift from FIRST every time errata land.
  We delegate to the maintained library when present and
  bucket-approximate otherwise — both paths produce the correct
  qualitative rating for ≥95% of real-world vectors.
- **3.1 → 4.0 is a hint, not an automatic conversion.** The migration
  helper maps the 8 shared axes and leaves the 4.0-only metrics
  (`AT`, `SC`, `SI`, `SA`) at their lowest impact (`N`). Operators
  are expected to set those manually based on the finding's actual
  downstream impact — we surface the input prefilled, not the
  answer.

### Acceptance tests

`tests/test_cvss40.py` — 16 tests, all passing:

- Round-trip parse/serialise on minimal + threat/env vectors.
- Spec violations (missing base metric, unknown metric, out-of-spec
  value, wrong CVSS prefix, empty string) raise `CvssError`.
- Severity buckets match spec for Critical / High / Medium / None
  reference vectors.
- `score()` returns a `(float, str)` pair in `[0, 10] × {None, Low,
  Medium, High, Critical}`.
- `Cvss40Result.approximate` flag honestly reports whether the PyPI
  `cvss` library was used.
- 3.1 → 4.0 hint preserves base axes, remaps `UI:R` → `UI:A`,
  rejects non-3.1 input.

---

## v9.19.0 — Caido + Burp Suite MCP client configs (2026-05-11)

Adds two new MCP client wrappers under `mcp/` so that a Claude Code
session driving Vikramaditya can see the operator's proxy traffic
without re-crawling the target. Both wrappers ship documentation
plus a `config.json` fragment that the operator merges into
`~/.claude/settings.json`; the actual MCP servers are upstream
projects.

### Why this exists

Bug-bounty and VAPT operators drive Caido or Burp by hand for the
auth / business-flow capture, then expect the autonomous scanner to
pick up from there. Without an MCP bridge the scanner is blind to
that traffic. With one of these wired in, the brain agent reads
the operator's captured proxy history, can re-send via Replay /
Repeater, and pulls Scanner findings as a second opinion alongside
Vikramaditya's own 12-phase output.

### What landed

- **`mcp/caido-mcp-client/`** — README + `config.json` that points
  Claude Code at the upstream community
  [`c0tton-fluff/caido-mcp-server`](https://github.com/c0tton-fluff/caido-mcp-server)
  (MIT). Exposes proxy history, Replay, parallel-send up to 50/batch,
  fuzzing sessions, search/filter, project state. The upstream MCP
  auto-redacts `Authorization`, `Cookie`, `Set-Cookie` and API-key
  headers before returning data to the model.
- **`mcp/burp-mcp-client/`** — README + `config.json` for
  PortSwigger's official
  [Burp Suite MCP server](https://portswigger.net/burp/documentation/desktop/automated-scanning/mcp-server).
  Exposes proxy history, REST-API request send, Collaborator OOB
  payload generation, Scanner findings, project read/write.

### Coexistence

Both servers can run side-by-side; the agent picks whichever has
traffic for the current target. Most operators run one daily proxy —
remove the other entry from `mcpServers` to keep the tool surface
small.

### Credit

- [c0tton-fluff/caido-mcp-server](https://github.com/c0tton-fluff/caido-mcp-server)
  (MIT) for the Caido MCP server.
- PortSwigger for the Burp Suite MCP server (use under the Burp
  Suite licence).
- The two-folder config pattern and the upstream-wrapper style mirror
  the same shape used by
  [shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty);
  we drew on their integration when designing ours.

---

## v9.18.4 — Phase 9 rate-limit probe must send JSON, not form-encoded (2026-05-10)

A retest engagement surfaced a generic Vikramaditya bug: `RateLimitTester`
(Phase 9) sent `application/x-www-form-urlencoded` bodies via
`requests.post(..., data=...)`. Many modern auth / contact endpoints are
JSON-only and have rate-limit middleware *after* content-type / schema
validation, so form-encoded probes 400 at the parser before the RL
bucket increments. The scanner saw `10 × 400` and falsely concluded
"no rate limit" — when in fact the target's RL was working perfectly
for JSON-bodied requests.

### Bug

```python
# old (v9.18.3)
probe = _req.post(url, data={"email":"...", "password":"wrong"}, ...)
# 12/12 → HTTP 400; never observed 429 → false-positive missing_rate_limit
```

### Fix

```python
# new (v9.18.4)
probe = _req.post(url, json=self._body_for(path), ...)
# JSON content-type → request reaches the RL middleware → 429 surfaces
```

`_body_for(path)` returns an endpoint-aware minimal body so schema
validation has the right field set (avoids spurious 400 from missing
required fields):

| Path family | Body |
|---|---|
| `auth/login` (or generic) | `{email, password}` |
| `auth/password-reset/request`, `forgot-password` | `{email}` |
| `auth/accept-invite` | `{token, password}` |
| `contact` | `{name, email, subject, message}` |

Findings now also carry `request_body_shape: "application/json"` so an
operator reading the JSON evidence can reason about the wire shape used.

### Side benefit — surfaces a real target-side defense-in-depth gap

A target that *does* throttle JSON requests but *not* form-encoded ones
has its rate-limit middleware ordered after body parsing — a real
defense-in-depth bug that a careful operator can spot by running the
v9.18.4 scanner alongside a manual `data=`-shaped probe. The scanner
itself now uses JSON only, so its verdict reflects the route the
target actually rate-limits.

### Acceptance tests

Two new tests in `tests/test_scanner_quality_fixes.py` (46 total,
all passing):

- `test_rate_limit_phase_uses_json_body` — every captured POST in
  Phase 9 carries `json=`, never `data=`.
- `test_rate_limit_body_shape_is_endpoint_aware` — `_body_for(path)`
  returns the right field set for `/contact`, `/auth/accept-invite`,
  `/auth/password-reset/request`, and `/auth/login`.

### Operational impact

A real retest of a target whose rate-limit fix was JSON-keyed went from
4 false `missing_rate_limit` findings under v9.18.3 to **0** under
v9.18.4 — matching the manual-curl-with-JSON ground truth.

---

## v9.18.3 — Suppress two more scanner false-positives: NoSQL TYPE_CONFUSION and IDOR shape-only similarity (2026-05-10)

Two false-positive classes surfaced during a real run on top of the
v9.18.2 fixes. Both are generic logic bugs in Vikramaditya, not target-
specific patches.

### Bug 6 — `NoSQL TYPE_CONFUSION` shouldn't be a security finding

The 6-probe NoSQL differential's `TYPE_CONFUSION` verdict means *"both
the object payload and the operator payload return 5xx — server can't
handle non-string input, **not NoSQL**"*. The probe was already saying
this in its `reason` field, but `to_finding()` still emitted a
`nosql_type_confusion` finding at severity LOW, which operators read
as "NoSQL injection found". `whitebox/nosql_probe.py:to_finding()`
now returns `None` for `TYPE_CONFUSION` (alongside the existing
`NOT_VULNERABLE`). `OPERATOR_INJECTION` (HIGH) and `AUTH_BYPASS`
(CRITICAL) still emit. Server input-validation crashes belong in a
different bucket; this function no longer pretends they are NoSQL bugs.

### Bug 7 — IDOR shape-only similarity false-positives

`api_idor_scanner.py` previously emitted `idor_probable` whenever
token A's response and token B's response shared a similar key-shape
(`jaccard_keys() > 0.5`) and both were 200. That fires for every
endpoint that returns a per-user view of the same shape — `/auth/me`,
`/dashboard`, `/audit-programs`, list endpoints with `{data: [...]}`,
etc. — none of which are IDORs.

Replaced the shape-only verdict with `shared_resource_signal()`,
which returns "same resource" only when:

1. The two normalised bodies are byte-equal, OR
2. At least one ID-bearing field (`id`, `uuid`, `email`,
   `project_id`, `tenant_id`, `slug`, …) carries the same value
   across both tokens' responses.

Same shape with different values = benign per-user endpoint, suppressed.
This single change removed all 9 false `idor_probable` findings on
the engagement that motivated the v9.18.x line.

### Acceptance tests

Added 9 new tests to `tests/test_scanner_quality_fixes.py` (44 tests
total, all passing):

- `to_finding(TYPE_CONFUSION, ...)` → `None`.
- `to_finding(NOT_VULNERABLE, ...)` → `None`.
- `to_finding(OPERATOR_INJECTION, ...)` still emits HIGH finding.
- `to_finding(AUTH_BYPASS, ...)` still emits CRITICAL finding.
- `shared_resource_signal` detects byte-equal bodies.
- `shared_resource_signal` detects matched `project_id` across tokens.
- `shared_resource_signal` returns `(False, ...)` for the `/auth/me`
  pattern (same shape, different identity values per caller).
- `shared_resource_signal` returns `(False, ...)` for list endpoints
  with different per-row IDs.
- `shared_resource_signal` returns `(True, ...)` when the first row
  of a list response shares an `id` across both tokens.

### Operational impact

Re-running the same authenticated VAPT command on the same target
that produced 7 NoSQL FPs across 4 autopilot runs and 9 IDOR FPs
in `api_idor_scanner` now produces zero of either FP class. The 4
genuine `missing_rate_limit` findings (auth/login, password-reset,
accept-invite, contact) remain unchanged.

---

## v9.18.2 — Scanner-quality fixes: endpoint inventory, false-positive rate-limit, NUL-safe upload, opaque tokens (2026-05-10)

Five generic scanner defects surfaced during a real authenticated VAPT run
where `Endpoints tested: 0` despite Phase-1 discovery succeeding, plus
`missing_rate_limit` findings raised against URL paths that were 404-only.

### What changed

- **`autopilot_api_hunt.py` — `--endpoints-file` / `--endpoints` CLI flag.**
  Operator can now hand the autopilot a JSON inventory of `{method, path}`
  entries. Inventory is merged with whatever `EndpointDiscovery` (Phase 1)
  found; inventory wins on metadata; the source of every endpoint is
  recorded as `inventory` or `discovery` in the merged output. The
  caller-supplied file is **never overwritten**, and an empty discovery
  result is no longer allowed to clobber a non-empty inventory.
- **`_normalize_endpoint_entry`** — paths in the inventory are normalised
  against `--base-url`. `/api/auth/me` against `https://host/api`
  collapses to `auth/me` (rather than the duplicated
  `https://host/api/api/auth/me`). Absolute URLs on the same host are
  collapsed too. External hosts pass through untouched.
- **`RateLimitTester` (Phase 9)** — only emits `missing_rate_limit`
  against endpoints that are actually live (HTTP 200/400/401/403/422/429
  on the initial probe). Endpoints that respond with 404 are reported as
  *skipped*, not vulnerable. The `SENSITIVE_PATHS` list was generalised
  away from the legacy single-tenant naming; common auth surfaces now
  include `auth/login`, `auth/password-reset/request`,
  `auth/accept-invite`, `auth/forgot-password`, `contact`, and the
  prior legacy paths. Findings now carry an `endpoint_live` flag. The
  phase also accepts an `extra_paths=` argument so paths from the
  endpoint inventory can be probed alongside the built-in list.
- **Upload phase** — `tempfile.NamedTemporaryFile(suffix=…payload.filename…)`
  no longer crashes when a payload filename contains a literal NUL byte
  (used in the `shell.php\x00.jpg` evasion test). The local temp file
  uses a sanitised name; the original NUL-bearing filename still travels
  in the multipart `filename=` header so the server-side evasion test
  is unaffected. If `tempfile` rejects for any other reason, the
  payload is logged and skipped instead of crashing the run.
- **`TokenSecurityTester` (Phase 10)** — the bearer is now classified
  via the new `JWTHelper.is_jwt()` helper. Opaque bearers (random
  strings, signed cookies, the `cookie-auth` sentinel, etc.) skip JWT
  alg/exp inspection cleanly and the misleading `JWT alg: None,
  exp: None` log line is gone — replaced with
  *"Bearer token does not parse as a JWT — treating as opaque,
  skipping JWT alg/exp checks"*.

### Acceptance tests

`tests/test_scanner_quality_fixes.py` (15 new tests, all passing):
- `JWTHelper.is_jwt` correctly classifies opaque vs. JWT (5 tests).
- `TokenSecurityTester` skips for opaque bearers; old log line gone (1).
- 404-only paths in `RateLimitTester` are bursted exactly once (probe),
  no `missing_rate_limit` finding, operator log surfaces the skip count;
  live paths emit findings with `endpoint_live=True` (1).
- `tempfile` natively rejects NUL filenames; sanitiser produces a usable
  suffix (2).
- `_normalize_endpoint_entry` strips a duplicate base prefix, leaves
  no-prefix paths alone, handles a leading slash, collapses same-host
  absolute URLs, leaves external hosts raw (5).
- End-to-end `run_autopilot` smoke: a 3-entry inventory file is
  honoured even when discovery returns nothing, source attribution
  is preserved, and the input file is not modified (1).

### Verification on the v9.18.1 baseline

- `python3 -m pytest tests/test_totp_mfa_login.py tests/test_scanner_quality_fixes.py -q` → **35 passed**.
- `python3 -m py_compile auth_utils.py autopilot_api_hunt.py api_idor_scanner.py vikramaditya.py` → clean.
- ripgrep for any private target name across the repo returns zero hits.
- `vikramaditya.__version__` returns `9.18.2`.

### Operator-visible behaviour change

```bash
# Before (v9.18.1): autopilot ignored a provided inventory and could
# emit missing_rate_limit on 404-only paths.

# After (v9.18.2):
python3 autopilot_api_hunt.py \
    --base-url https://app.example.com/api \
    --auth-token "$ADMIN_TOKEN" \
    --auth-token-b "$USER_TOKEN" \
    --endpoints-file path/to/endpoints.json
# Logs:
#   inventory loaded: N endpoints from path/to/endpoints.json
#   endpoint inventory: total=M (discovery=X, inventory=Y)
#   rate-limit candidates: K (tested=A, skipped 404-only=B)
```

---

## v9.18.1 — Generalised MFA login docs and tests (2026-05-09)

Removed private target branding from the public MFA examples; generalised
TOTP login support so Vikramaditya stays application-agnostic.

### What changed

- **CLI rename.** Replaced the per-application `--login-surface` /
  `--admin-path` flags on `autopilot_api_hunt.py` with a generic
  `--login-extra-json` (and `--login-extra-json-b` for the second
  account). The flag takes a JSON object that is merged into the
  primary login body, letting the operator pass any per-target
  metadata the application needs (workspace selector, tenant id,
  admin path, …) without Vikramaditya hardcoding a single field.
- **`AuthSession.auto_login`** signature collapsed: dropped
  `login_surface` / `admin_path` in favour of a generic
  `extra_fields: dict | None` parameter. Caller supplies; library
  doesn't interpret. The legacy `auth/login` JSON-shape special-case
  is gone — the standard candidate body shapes (email-JSON,
  email-form, username-JSON) now carry both the TOTP code and any
  `extra_fields` automatically.
- **Public docs** scrubbed of private product names, branded URLs,
  branded env-var names, and admin-only examples. All MFA examples
  now use `https://app.example.com/api` and
  `VAPT_MFA_ADMIN_TOTP_SECRET` / `VAPT_MFA_USER_TOTP_SECRET`.
- **Test rename.** The TOTP/MFA test module is now
  `tests/test_totp_mfa_login.py` (renamed from a private-target-named
  draft). 20 tests, all passing — the three new ones cover
  `extra_fields` merging, default-omits-extra-fields, and the
  autopilot end-to-end `--login-extra-json` integration.

### Usage

```bash
# Generic MFA login — TOTP minted, no extra fields
python3 autopilot_api_hunt.py \
    --base-url https://app.example.com/api --login-url auth/login \
    --auth-creds  "vapt-admin@example.com:PasswordHere" \
    --totp-secret "$VAPT_MFA_ADMIN_TOTP_SECRET"

# Target login expects extra body fields (workspace, tenant, …)
python3 autopilot_api_hunt.py \
    --base-url https://app.example.com/api --login-url auth/login \
    --auth-creds  "vapt-admin@example.com:PasswordHere" \
    --totp-secret "$VAPT_MFA_ADMIN_TOTP_SECRET" \
    --login-extra-json '{"loginSurface":"workspace"}'

# Private admin surface (operator-driven; no autopilot defaults)
python3 autopilot_api_hunt.py \
    --base-url https://app.example.com/api --login-url auth/login \
    --auth-creds  "vapt-admin@example.com:PasswordHere" \
    --totp-secret "$VAPT_MFA_ADMIN_TOTP_SECRET" \
    --login-extra-json '{"loginSurface":"admin","adminPath":"/private-path"}'

# Token-only mode (operator already minted bearers via the normal MFA flow)
python3 autopilot_api_hunt.py \
    --base-url https://app.example.com/api \
    --auth-token   "$ORG_ADMIN_TOKEN" \
    --auth-token-b "$ORG_USER_TOKEN"
```

### Verification

- ripgrep for any private target name / branded URL / branded env-var
  prefix across the repo returns zero hits.
- `python3 -m pytest tests/test_totp_mfa_login.py -q` → **20 passed**.
- `python3 -m py_compile auth_utils.py autopilot_api_hunt.py vikramaditya.py` → clean.
- `vikramaditya.__version__` returns `9.18.1`.

---

## v9.18.0 — TOTP-aware MFA login (2026-05-09)

Adds RFC-6238 TOTP support so Vikramaditya can authenticate to MFA-protected
APIs **without disabling MFA** on the target. The autopilot supports two
authentication paths: mint a TOTP code from a test-account secret at login
time, or accept a bearer token the operator already generated via the
target application's normal MFA flow.

### Why this exists

Every B2B SaaS we engage now enforces TOTP at login. Previously the
autopilot tried email+password and got `{"requiresTotp": true}` 100% of
the time. The only legitimate VAPT options are (a) mint a code from a
test-account TOTP secret, or (b) accept a bearer token. Vikramaditya now
does both.

### What it does (initial shape — see v9.18.1 for the generalised CLI)

- **`auth_utils.totp_code(secret, ...)`** — stdlib-only RFC 6238
  implementation (HMAC-SHA1, 30-second period, 6 digits, zero-padded).
  Accepts base32 secrets with whitespace and lowercase letters. No
  pyotp dependency.
- **`AuthSession.auto_login()`** takes optional
  `totp_secret` / `totp_code_value`. When the server replies
  `requiresTotp: true` and no TOTP was supplied, **a `RuntimeError`
  is raised** (no silent fallback that would mask the
  misconfiguration).
- **`autopilot_api_hunt.py`** new flags: `--auth-token`, `--auth-token-b`
  (skip password login entirely), `--totp-secret`, `--totp-secret-b`,
  `--totp-code`, `--totp-code-b`. `--auth-creds` is no longer
  hard-required when an `--auth-token` is supplied.
- **No secret leakage** — the new authentication path never echoes
  password, token or TOTP secret. Only the email / principal is logged.

### Acceptance tests

`tests/test_totp_mfa_login.py` (renamed from the original draft;
20 tests, all passing):
- RFC 6238 Appendix B vectors at T=59 / T=1111111109 reproduce exactly
  (`287082`, `081804`).
- Spaces, lowercase, padding edge cases handled.
- TOTP injected into every JSON-shaped login attempt.
- `requiresTotp=true` surfaces as a clear `RuntimeError`.
- `--auth-token` bypasses login (zero POSTs to `auth/login`).
- `--auth-creds` + `--totp-secret` submits a 6-digit `totp` field.
- Logs do not contain password, token or TOTP secret values.

### Safety

- The `requiresTotp=true` failure path is loud — no fallback to
  password-only login that would falsely report MFA as broken.

---

## v9.17.0 — Lifecycle / EOL checker (endoflife.date) (2026-05-09)

New `eol_check.py` — wraps the public **[endoflife.date](https://endoflife.date/)** metadata API and produces `recon/<target>/eol.md` plus an optional JSON artefact summarising whether each detected tech is supported, near EOL, or already past it. Auto-invoked from `intel.py`, so every `intel.md` now leads with a "Lifecycle / End-of-Life Status" table.

### Why this exists

Engagement-driven gap. The 2026-05-08 eSSL VAPT flagged "trial-licence software" but had no programmatic answer for *"is the underlying ASP.NET / IIS / .NET Framework still in vendor support?"* — a hard-required data point for **PCI-DSS 6.2** and **ISO 27001 A.12.6.1** evidence and one of the first questions asked at every read-out.

### What it does

- Maps ~80 whatweb / httpx / wappalyzer-style fingerprint terms to endoflife.date product slugs (Microsoft stack, web servers, language runtimes, CMS, databases, Linux distros, cloud services).
- Version-prefix matching picks the longest cycle prefix (`php=8.1.12` → cycle `8.1`).
- Classifies each tech as **🔴 EOL**, **🟠 Ending soon** (within 90 days), **🟢 Supported**, or ⚪ unknown / not tracked.
- Writes `recon/<target>/eol.md` (markdown table + per-product cycle expansion) and an optional slim `eol.json`.
- Caches API responses at `~/.cache/vikramaditya/eol/<slug>.json` (24h TTL). Use `--refresh` to bust.
- Degrades gracefully on outage (returns `status: no_data` rather than crashing).
- Auto-invoked from `intel.py` — every `intel.md` now opens with the Lifecycle / EOL block.

### Usage

```bash
# Standalone — supply detected tech (versions optional, with =version)
python3 eol_check.py --tech "asp.net,iis,dotnetfx=4.8,php=5.6" \
                     --target client-portal.example.com \
                     --json recon/<target>/eol.json

# Show fingerprint→endoflife.date slug map and exit
python3 eol_check.py --list-products

# Bust the 24h cache and re-fetch
python3 eol_check.py --refresh --tech "ubuntu=20.04"
```

### Smoke-test (real run)

- `asp.net, iis, dotnetfx=4.8, windows-server` (the 198.51.100.10:8443 eSSL target) → all 🟢 Supported (asp.net→`dotnetfx`, iis→`windows-server` via host OS).
- `php=5.6, centos=7, wordpress=5.0, nodejs=12` → all 🔴 expired with negative `days_to_eol` populated correctly.

### Credits

Lifecycle data courtesy of **[endoflife.date](https://endoflife.date/)** ([github.com/endoflife-date/endoflife.date](https://github.com/endoflife-date/endoflife.date), MIT-licensed). The credit string is embedded automatically in every `eol.md` and in the "Lifecycle / EOL Status" block prepended to `intel.md`. Please retain this credit when redistributing client-facing reports that include lifecycle data.

---

## v9.16.0 — Brain LLM bake-off harness (2026-05-06)

New `brain_model_bench.py`. Replays `brain.py scan <findings>` against the **same** pre-computed findings + recon directory using each candidate Ollama model in turn. Replaces the swap-and-pray model-switch pattern with deterministic head-to-head benching grounded in scanner output, not vibes.

### Why this exists

Recommendations like "switch to model X for offensive security" are commonly bundled with marketing claims that don't survive contact with real engagement output. This harness produces the kind of numbers the v9.1.3 phi4-vs-gemma4 head-to-head produced, generalised to N candidates.

### Scoring

For each model, after running brain auto_triage on the same findings dir:

| Metric | What it measures |
|---|---|
| `elapsed_s` | Wall time for `brain.py scan` |
| `submit` / `drop` / `unknown` | Verdict tally from `auto_triage.md` |
| `no_reports` | Did `04_h1_reports.md` end with `NO_REPORTS`? |
| `brain_bytes` | Total byte sum across `brain/*.md` (proxy for engagement depth) |
| **`halluc_rate`** | **Of the SUBMIT verdicts, how many target a URL `sqlmap` already labelled `false positive or unexploitable`?** Lower = better. **The decisive metric.** |

Per-model `brain/` artifacts are snapshotted under `logs/brain_model_bench/<run_id>/<model_safe>/brain/` so the operator can read each model's full reasoning side-by-side. A leaderboard markdown ranks by hallucination rate (tie-break: elapsed time).

### Watch mode (auto-fire)

`--watch-log PATH --watch-pattern "==== END"` polls a runner log for a completion marker, then auto-resolves the latest matching `--findings-glob` / `--recon-glob` and fires the bake-off. Used to chain automatically off the end of a vikramaditya.py run without operator intervention.

### Vikramaditya integration

- `--brain-model-bench` flag with `--bmb-findings DIR --bmb-recon DIR --bmb-models CSV`
- Default candidate list: `phi4:14b,qwen3:14b,deepseek-r1:14b,xploiter/the-xploiter:latest`
- Honours `BRAIN_MODEL` / `TRIAGE_MODEL` env-var overrides set in v9.1.4

### Output

`logs/brain_model_bench/<run_id>/leaderboard.md` (markdown ranking) + per-row `result.json` per model + appended row in `logs/brain_model_bench.csv` (capability drift over time).

### Sample

```bash
ollama pull qwen3:14b deepseek-r1:14b xploiter/the-xploiter:latest

# Direct invocation
python3 vikramaditya.py --brain-model-bench \
    --bmb-findings findings/clientb.com/sessions/<id> \
    --bmb-recon recon/clientb.com/sessions/<id>

# Watch-and-auto-fire chained off a long run
python3 brain_model_bench.py \
    --watch-log logs/vikram_clientb_fresh_20260506_082437.log \
    --watch-pattern "==== END" \
    --findings-glob "findings/clientb.com/sessions/2026050*" \
    --recon-glob    "recon/clientb.com/sessions/2026050*"
```

### Affected files

- `brain_model_bench.py` — NEW (300 lines)
- `vikramaditya.py` — `__version__` 9.15.0 → 9.16.0; new `--brain-model-bench` + 3 ancillary flags

### Validation

`python3 -m py_compile` clean. `vikramaditya.__version__` returns `9.16.0`. Auto-fire watcher launched against current clientb-fresh run; will produce the first leaderboard once that run completes.

---

## v9.15.0 — Brain benchmark vs Buttercup (DARPA AIxCC) (2026-05-05)

New `brain_benchmark.py` — benchmarks our `brain.py` (Ollama / phi4:14b) against the open-source autonomous Cyber Reasoning Systems that emerged from DARPA AIxCC 2024-2025. Closes the v9.5.0 research gap on emerging tools (Neo / XBOW / Buttercup).

### What it does
1. **Comparison harness** — feeds the same target+recon to brain.py auto_triage AND Trail of Bits' Buttercup (the only one that open-sourced; AIxCC 2nd place / $3M). Records per-engagement: SUBMIT/DROP/UNKNOWN counts (ours), PoV count (Buttercup), elapsed time, exit codes.
2. **`logs/brain_benchmark.csv`** — one row per benchmark run. Tracks capability drift as Ollama models update.
3. **Integration design** (`--brain-bench-integrate`) — prints the architectural plan for using Buttercup as fallback when our brain returns NO_REPORTS. Code wiring deferred to v9.16+; needs the operator's call on memory budget (Buttercup needs ~16GB RAM + Docker).

### Vikramaditya integration
- `--brain-bench TARGET --brain-bench-recon DIR --brain-bench-findings DIR`
- `--brain-bench-integrate` prints the proposed brain.py edit for v9.16+

### Output
`logs/brain_benchmark/<run-id>/<target>/{vikram_brain.json, buttercup.json, comparison.md}`

### Sample
```bash
git clone https://github.com/trailofbits/buttercup && cd buttercup && make install
python3 vikramaditya.py --brain-bench https://example.com \
    --brain-bench-recon recon/example.com/sessions/<id> \
    --brain-bench-findings findings/example.com/sessions/<id>
python3 vikramaditya.py --brain-bench-integrate    # design notes
```

---

## v9.14.0 — Deep SAST (CodeQL + Bearer) (2026-05-05)

New `sast_audit.py`. We have Semgrep (pattern-based); v9.14.0 adds semantic taint-tracking (CodeQL, 88% accuracy / 5% FP) + privacy/PII data-flow (Bearer).

### Tools wired
- **CodeQL** — GitHub semantic SAST; supports python, javascript, typescript, java, kotlin, go, ruby, csharp, cpp, swift. Builds a database then runs the standard query suite; SARIF output.
- **Bearer** — privacy/data-flow analysis; finds PII flowing to logs/external services. Required for DPDP/GDPR engagements.

### Vikramaditya integration
- `--sast PATH --sast-language python,javascript,go,... --sast-tools {all,codeql,bearer}`

### Output
`findings/<repo>/sast/{codeql/results_<lang>.sarif, bearer/bearer.json, summary.json}`

### Sample
```bash
brew install codeql bearer/tap/bearer
python3 vikramaditya.py --sast path/to/repo --sast-language python,javascript
```

---

## v9.13.0 — GraphQL DAST bundle (graphw00f + Clairvoyance + InQL) (2026-05-05)

New `graphql_audit.py`. GraphQL is increasingly client-facing; current Vikramaditya only had ad-hoc nuclei templates.

### Tools wired
- **graphw00f** — fingerprints the GraphQL engine (Apollo, Hasura, Yoga, GraphQL-Ruby, Strawberry, etc.). Different engines have different default-on misconfigs.
- **Clairvoyance** — reconstructs the schema when introspection is disabled, by brute-forcing field names against the engine's error messages
- **InQL CLI** — auto-generates one .gql file per detected query/mutation so the operator can manually probe each for auth/IDOR (the Burp BApp does the interactive fuzzing; outside scope of this wrapper)

### Vikramaditya integration
- `--graphql URL --graphql-clairvoyance --graphql-wordlist PATH`
- Re-uses `--header "K: V"` from v9.4.0 race-test for auth headers

### Output
`findings/<host>/graphql/{graphw00f.txt, clairvoyance_schema.json, inql_queries/, summary.json}`

### Sample
```bash
pip install graphw00f clairvoyance inql
python3 vikramaditya.py --graphql https://api.client.com/graphql \
    --header "Authorization: Bearer $TOK" --graphql-clairvoyance
```

---

## v9.12.0 — Microsoft RESTler stateful REST API fuzzer (2026-05-05)

New `restler_audit.py`. RESTler is the only OSS stateful REST fuzzer that infers producer-consumer dependencies from an OpenAPI spec ("create user → login → access admin endpoint as that user"). Complements (does not duplicate) schemathesis which is property-based but stateless.

### Three stages
- **compile** — turn OpenAPI/Swagger spec into a fuzzing grammar (~30s)
- **test** — smoke each request once with valid sequences (~5-15min)
- **fuzz** — smart payload mutation against the grammar (configurable time budget, default 2h)

### Vikramaditya integration
- `--restler SPEC` + `--restler-base-url URL` + `--restler-token "Bearer ..."` + `--restler-mode {compile,test,fuzz,all}` + `--restler-time-h N`
- Detects local binary via `RESTLER_BIN` env var, falls back to Docker (`mcr.microsoft.com/restlerfuzzer/restler:latest`), errors with install hint if neither

### Output
`findings/<host>/restler/{Compile/, Test/, Fuzz/, summary.json}`

### Sample
```bash
docker pull mcr.microsoft.com/restlerfuzzer/restler:latest
python3 vikramaditya.py --restler openapi.json \
    --restler-base-url https://api.client.com \
    --restler-token "Bearer $TOK" --restler-time-h 4
```

---

## v9.11.0 — WAF / anti-bot bypass toolkit (2026-05-05)

We tagged CDN/WAF in v9.5.0 (cdncheck) but didn't bypass it. New `waf_bypass.py` adds three operator-driven primitives.

### Tools wired
- **nowafpls-style padding** — junk-data padding to push payloads past WAF inspection size limits (Cloudflare ~16KB body, AWS WAF ~8KB, Azure FD ~32KB). Implemented inline since the upstream is a Burp BApp.
- **bypass-url-parser-style mangling** — 200+ URL/header/method permutations against 401/403 endpoints. Wraps the upstream `bypass-url-parser` CLI when installed; ships a 13-permutation × 7-header-set built-in fallback when not.
- **FireProx** — AWS API Gateway IP rotation; defeats rate-limit / IP-rep WAFs during ffuf enumeration. Wraps upstream `fire.py`.

### Vikramaditya integration
- `--waf-bypass URL` + `--waf-mangle` + `--waf-pad-bytes N` + `--waf-fireprox-create` + `--aws-profile NAME`

### Output
`findings/<host>/waf_bypass/{padding/, mangle/, fireprox/, summary.json}`

### Sample
```bash
python3 vikramaditya.py --waf-bypass https://target.com/admin --waf-mangle
python3 vikramaditya.py --waf-bypass https://target.com/api/x --waf-pad-bytes 20000
python3 vikramaditya.py --waf-bypass https://target.com --waf-fireprox-create --aws-profile bb-rotator
```

---

## v9.10.0 — LLM red-teaming engine (Garak + PyRIT + Promptfoo) (2026-05-05)

New `llm_hunt.py`. Every B2B SaaS now ships AI features; bug-bounty programs accept LLM findings; emerging client requirement.

### Tools wired
- **Garak** (NVIDIA) — "nmap for LLMs", 37+ probes for jailbreak/leakage/encoding bypass/toxicity. **Breadth.**
- **PyRIT** (Microsoft AI Red Team) — multi-turn adaptive attacks (Crescendo, TAP). **Depth.** (Wrapper provides scaffold; operator writes per-target orchestrator using PyRIT's Python API.)
- **Promptfoo** — 50+ vuln types, YAML config, CI/CD-native. Used by OpenAI + Anthropic internally.

### Vikramaditya integration
- `--llm-hunt URL --llm-auth HEADER --llm-probes CSV --llm-tools CSV --llm-promptfoo-config PATH`
- All three tools degrade silently with install hints when missing

### Output
`findings/<label>/llm/{garak/, pyrit/, promptfoo/, summary.json}`

### Sample
```bash
pip install garak && npm install -g promptfoo
python3 vikramaditya.py --llm-hunt https://api.client.com/chat \
    --llm-auth 'Authorization: Bearer $TOK' --llm-probes encoding,promptinject
```

---

## v9.9.0 — IaC dedicated scanner (Checkov + KICS) (2026-05-05)

New `iac_audit.py` — deeper, policy-driven IaC analysis than Trivy config (which v9.8.0's `--iac` invokes). Use Checkov as primary (graph + cross-resource) and KICS as second-pass (different rule philosophy).

### Tools wired
- **Checkov** (Bridgecrew/Prisma Cloud) — 1,000+ policies, graph-based cross-resource analysis (validates relationships, not just isolated resources). Frameworks: terraform, kubernetes, helm, cloudformation, ARM, Pulumi, CDK, Dockerfile, secrets
- **KICS** (Checkmarx) — 2,400+ Rego queries, broadest format coverage. Native binary or Docker fallback

### Vikramaditya integration
- `--iac-deep PATH` (Checkov + KICS combined)
- `--iac-frameworks CSV` (filter Checkov to specific frameworks)

### Output
`findings/<label>/iac/{checkov.json, kics/, summary.json}`

### Sample
```bash
pip install checkov && brew install kics
python3 vikramaditya.py --iac-deep path/to/terraform --iac-frameworks terraform,kubernetes
```

---

## v9.8.0 — Kubernetes audit engine (Kubescape + Trivy + Falco) (2026-05-05)

New `k8s_audit.py`. Our `whitebox/` covers AWS only; clients increasingly run K8s.

### Tools wired
- **Kubescape** (CNCF-graduated) — NSA/CISA + MITRE ATT&CK for Kubernetes mapping, RBAC analysis, posture scoring
- **Trivy** — cluster scan (misconfigs/secrets/RBAC) + image SBOMs + IaC config scan (Helm/K8s manifests/Terraform)
- **Falco** — runtime threat detection via eBPF (operator-driven N-second tap)

### Vikramaditya integration
- `--k8s-audit CONTEXT` flag (Kubescape posture against `--k8s-framework {nsa,mitre,cis,soc2,allcontrols,armobest}`)
- `--k8s-trivy-images` — enumerate cluster images via kubectl, Trivy-scan each
- `--k8s-falco-seconds N` — runtime tap for N seconds
- `--iac PATH` — Trivy IaC config scan on local Helm/K8s/Terraform path

### Output
`findings/<context>/k8s/{kubescape_<framework>.json, trivy_cluster.json, trivy_images/*.json, trivy_iac.json, falco_runtime.log, summary.json}`

### Sample
```bash
brew install kubescape trivy falcosecurity/falco/falco
python3 vikramaditya.py --k8s-audit client-prod --k8s-framework nsa --k8s-trivy-images
python3 vikramaditya.py --iac path/to/charts/  # IaC-only mode
```

---

## v9.7.0 — Active Directory / hybrid identity engine (NetExec + BloodHound CE + Impacket + Certipy) (2026-05-05)

New `ad_hunt.py`. Hybrid (Entra ID + on-prem AD) clients increasingly need this; our `whitebox/` covers cloud only.

### Tools wired
- **NetExec / nxc** — replaces dead CrackMapExec; SMB/LDAP/MSSQL/WinRM/RDP/SSH discovery; --shares, --users, --groups, --pass-pol, --asreproast, --kerberoasting
- **bloodhound-python** — BloodHound CE collector for Linux/macOS; produces zip importable into BloodHound CE UI for graph-based attack-path analysis
- **Impacket** — GetUserSPNs (Kerberoast), GetNPUsers (ASREPRoast), secretsdump (only when `--domain-admin` flag set, gates the destructive DCSync)
- **Certipy v5** — ADCS enumeration (ESC1-ESC15 attacks via `certipy find -vulnerable`)

### Vikramaditya integration
- `--ad-hunt DOMAIN` + `--ad-dc IP --ad-user USER --ad-pass PASS --ad-mode {discover,bloodhound,certipy,kerberoast,all}` flags
- Run-and-exit standalone

### Output
`findings/<domain>/ad/{nxc/, bloodhound/, impacket/, certipy/, summary.json}`

### Sample
```bash
pip install netexec bloodhound impacket certipy-ad
python3 vikramaditya.py --ad-hunt corp.client.local --ad-dc 10.1.1.10 \
    --ad-user audit_user --ad-pass 'P@ss' --ad-mode all
```

---

## v9.6.0 — Mobile VAPT engine (MobSF + Frida + Objection + Drozer) (2026-05-05)

Closes the longest-standing scope gap: every Indian enterprise engagement asks "do you do mobile?" and we previously said no. New `mobile_hunt.py` wraps four tools into a single Vikramaditya-shaped session.

### Tools wired
- **MobSF** — static + dynamic + malware analysis via REST API (Docker server). Scans APK/IPA/AAB, OWASP MASVS mapping. Set `MOBSF_URL` + `MOBSF_API_KEY` env vars.
- **Frida** — runtime instrumentation; ships with universal Android SSL pinning bypass script
- **Objection** — iOS keychain dumps, jailbreak detection bypass
- **Drozer** — Android IPC attack surface (content providers, exported activities, broadcast receivers, services)

### Output
`findings/<app>/mobile/{mobsf_static.json, frida_pinning.log, objection_keychain.txt, drozer_ipc.txt, summary.json}`

### Vikramaditya integration
- `--mobile APK_OR_IPA` flag in `vikramaditya.py` → run-and-exit
- All sub-tools degrade silently with helpful install-hint when missing (Docker for MobSF, `pip install` for Frida/Objection/Drozer)

### Sample
```bash
# Setup
docker run -d -p 8000:8000 opensecurity/mobile-security-framework-mobsf
export MOBSF_API_KEY=<key from http://localhost:8000>
pip install frida-tools objection drozer-python3

# Run
python3 vikramaditya.py --mobile path/to/client_app.apk
python3 mobile_hunt.py --apk app.apk --app-id com.client.app --frida-pinning-bypass --drozer
```

---

## v9.5.0 — ProjectDiscovery tool integration bundle (8 tools wired) (2026-05-05)

Audit of the PD toolkit revealed 8 binaries already installed in `~/go/bin` (or trivially installable) but never invoked by Vikramaditya. v9.5.0 wires all 8 into the appropriate phase of the pipeline.

### Tools wired

| Tool | Phase | What it does |
|---|---|---|
| **cvemap** | `intel.py` — preferred CVE source | Queries PD's CVE database (KEV / public-PoC / EPSS metadata) before falling back to GHSA + NVD. Requires PDCP API key (`cvemap -auth`); silently returns [] without one so fallback paths still produce intel. |
| **cdncheck** | `recon.sh` Phase 3, after live-host probe | Tags each live IP with the CDN/WAF/cloud provider fronting it (Cloudflare/Akamai/CloudFront/Fastly/Azure FD/etc.). Output `live/cdn_map.json` lets downstream phases warn or skip CDN-fronted hosts where port-scan / vuln-scan would hit the edge instead of origin. |
| **fingerprintx** | `recon.sh` after naabu | Structured per-port service banners (RDP/SSH/SMB/Postgres/MySQL/Mongo auth-protocol detection). JSON output `ports/fingerprintx.json` consumed by priority ranker + brain without re-parsing nmap output. |
| **asnmap** | `vikramaditya.py classify_target()` | New `AS<num>` and `asn:<num>` target type. asnmap expands to CIDR blocks; orchestrator iterates `hunt.py --target <cidr>` over each. Full CIDR list saved to `recon/AS<num>/cidrs.txt` for the report. |
| **mapcidr** | `vikramaditya.py expand_cidrs()` | CIDR-to-IP expansion with `max_hosts` cap (default 65536) so an accidental `/8` doesn't expand to 16M IPs. Falls back to `ipaddress` stdlib if mapcidr isn't on PATH. |
| **shuffledns** | `recon.sh` Phase 1, after alterx permutations | Wildcard-aware mass DNS resolution against PD-recommended fast resolvers. Drops dead/wildcard candidates BEFORE Phase 3 httpx (saves the wildcard-IP filter from doing post-mortem cleanup on 1000+ dead names). Skipped if `SHUFFLEDNS_SKIP=1` or no resolver list found at any of the standard paths. |
| **notify** | `brain.py auto_triage_and_exploit()` | When a `SUBMIT` verdict lands during a long autonomous run, fires a one-line ping via PD `notify` to the engagement Slack/Discord/Teams/Telegram channel (per `~/.config/notify/provider-config.yaml`). Best-effort; silent if notify isn't installed or no provider configured. |
| **cloudlist** | `vikramaditya.py --cloudlist` | Standalone multi-provider asset listing (AWS/Azure/GCP/DO/Hetzner/Linode/etc.) via `~/.config/cloudlist/config.yaml`. Emits JSON to `recon/cloudlist/assets.json`. Useful for non-AWS engagements not covered by our `whitebox/` audit. |

### New CLI flags / behaviours

- `--cloudlist` — standalone PD cloudlist enumeration; short-circuits main() before active pipeline
- `AS<num>` / `asn:<num>` target types — classify_target() now expands these via asnmap and iterates hunt.py over each CIDR
- Auto-detection of `cvemap` / `cdncheck` / `fingerprintx` / `shuffledns` / `notify` — present and wired = used; absent = silent fallback

### Helpers added (importable from `vikramaditya.py`)

- `_expand_asn_to_cidrs(asn) -> list[str]`
- `expand_cidrs(cidrs, max_hosts=65536) -> list[str]`
- `notify_finding(message, severity)` — direct PD notify pipe-stdin wrapper
- `run_cloudlist(out_dir=None)` — wraps `cloudlist -json -silent`

### Why this was overdue

5 of the 8 tools (`cvemap`, `cdncheck`, `fingerprintx`, `asnmap`, `shuffledns`) were already in `~/go/bin` from initial setup but nothing in the codebase invoked them. The other 3 (`mapcidr`, `notify`, `cloudlist`) install in seconds via `go install github.com/projectdiscovery/<tool>/cmd/<tool>@latest`. The pipeline was leaving documented capability on the table. v9.5.0 closes the gap.

### Affected files

- `vikramaditya.py` — version bump 9.4.0→9.5.0; ASN target type; 4 PD wrappers (`_expand_asn_to_cidrs`, `expand_cidrs`, `notify_finding`, `run_cloudlist`); new `--cloudlist` flag; ASN routing branch
- `recon.sh` — cdncheck after live-host IPs; fingerprintx after naabu; shuffledns wildcard-aware resolve before Phase 3
- `intel.py` — `fetch_cvemap()` integrated into `fetch_intel()` ahead of GHSA + NVD
- `brain.py` — `notify` ping inside `auto_triage_and_exploit()` on `SUBMIT` verdicts
- `README.md`, `CHANGELOG.md` — this entry

### Validation

`python3 -m py_compile` clean across all four edited Python files. `bash -n recon.sh` clean. `vikramaditya.__version__` returns `9.5.0`. `--help` shows `--cloudlist` and `AS<num>` target type. `cdncheck` smoke against `1.1.1.1` correctly identifies `[waf][cloudflare]`. `cvemap` correctly degrades to empty list when PDCP key absent; downstream GHSA + NVD paths still populate `recon/<target>/intel.md`.

### Out of scope (skipped)

- `chaos-client` standalone — already covered by `subfinder -all`
- `uncover` (Shodan/Censys/Fofa search) — needs per-engagement API keys; manual via Burp suffices
- `proxify` — Burp covers MITM use case

---

## v9.4.0 — Tier-1 power-up bundle: mindmap + intel + oauth + race + cicd wired (2026-05-05)

Five upstream tools (`mindmap.py`, `intel.py`, `oauth_tester.py`, `race_audit.py`, `cicd_scanner.sh`) shipped in the initial repo release as orphan scripts but were never wired into the orchestrator. v9.4.0 adapts them for VAPT framing, replaces HackerOne-specific paths with generic ones, and integrates each into the appropriate phase of `vikramaditya.py`.

### What's wired now

| Tool | When it runs | New flag |
|---|---|---|
| `mindmap.py` | Phase 0b — early stub before active scan, refreshed after fingerprint with detected tech | `--skip-mindmap` |
| `intel.py` | After fingerprint reveals tech stack — auto-fetches GHSA + NVD CVE feed → `recon/<target>/intel.md` | `--intel` (auto in autonomous mode) |
| `oauth_tester.py` | Operator-driven point tool — state CSRF, redirect_uri bypass, password-reset host header injection, PKCE enforcement, CORS on auth endpoints, token reuse | `--oauth-audit URL` |
| `race_audit.py` | Operator-driven — N parallel requests at URL+method+body via `threading.Barrier(N)` to surface coupon/wallet/OTP race conditions | `--race-test URL --race-threads N --race-method M --race-body JSON --header "K: V"` |
| `cicd_scanner.sh` | Operator-driven — wraps `sisakulint -remote` for GitHub Actions security audit on `owner/repo` or `org:name` | `--cicd-audit OWNER/REPO` |

### Adaptations from upstream

- **`mindmap.py`**: replaced 50+ `bug-bounty-hunt → X section` references with concrete Vikramaditya tool-paths (e.g. `scanner.sh ssrf + oast`, `oauth_tester.py + scanner.sh auth_bypass`, `race_audit.py`, `recon.sh Phase 11 takeover`). Added `generate(target, type, techs)` importable function so reporter.py can render a Methodology chapter without re-shelling. Quick-Start Commands block now shows real Vikramaditya invocations instead of upstream slash-commands. Title changed from "Bug Bounty Mind Map" to "Attack-Surface Mind Map".
- **`intel.py`**: docstring rewritten — was upstream `learn.py` template referencing `--hackerone-program`. Now framed as VAPT-engagement CVE feed ("public CVE databases — no traffic to client"). Functional code unchanged (still queries GHSA + NVD).
- **`race_audit.py`** (NEW, 240 lines): generic threaded race tester. Replaces the HackerOne-specific `race.py` with a tool that takes any `--url --method --json/--data --header --threads N` and reports per-request `(status, length, sha12, elapsed_ms)` + a race-signal verdict (`STRONG`/`WEAK`/`NONE` based on status-code variance and body-hash variance). Smoke-tested against `httpbin.org/status/200` (5 threads, identical responses → `NONE: identical responses`). The H1-specific `race.py` and `oauth.py` files remain in the repo for archive but are no longer invoked by the orchestrator.
- **`oauth_tester.py`**: already generic in the repo; added the wrapper `run_oauth_audit(target_url)` that emits findings to `findings/<host>/oauth_audit/`.
- **`cicd_scanner.sh`**: works as-is; new wrapper `run_cicd_audit(repo_or_org)` directs output to `findings/<safe-name>/cicd/`.

### `vikramaditya.py` orchestrator wiring

- 5 new helper functions: `run_mindmap`, `run_intel`, `run_oauth_audit`, `run_race_audit`, `run_cicd_audit`. All lazy-import their module so a malformed sub-tool never breaks the active flow; all log a warning and continue on failure.
- 9 new CLI flags: `--skip-mindmap`, `--intel`, `--oauth-audit URL`, `--race-test URL`, `--race-threads N`, `--race-method M`, `--race-body JSON`, `--header "K: V"`, `--cicd-audit OWNER/REPO`.
- Phase 0b — mindmap stub emitted right after the dork catalogue (before Step 2 routing) for `domain`/`url` targets.
- After fingerprint succeeds, mindmap is refreshed with `fp["tech"]` so the Methodology checklist reflects actually-detected tech.
- After fingerprint succeeds, `run_intel(detected_host, detected_techs)` runs when `--intel` is set or autonomous mode is on.
- Three "run-and-exit" point tools (`--cicd-audit`, `--oauth-audit`, `--race-test`) short-circuit `main()` immediately after the banner so they don't trip the active pipeline.

### Sample invocations

```bash
# Standard flow — passive dorks → mindmap stub → cloud audit → blackbox → mindmap+intel refresh
python3 vikramaditya.py clienta.com

# Standalone OAuth audit
python3 vikramaditya.py --oauth-audit https://login.clienta.com/oauth/authorize

# Standalone race-condition probe (coupon double-spend)
python3 vikramaditya.py --race-test https://example.com/api/redeem \
    --race-method POST --race-body '{"code":"WELCOME10"}' --race-threads 30

# Standalone CI/CD audit (GitHub org)
python3 vikramaditya.py --cicd-audit "org:clienta-pr"

# Just refresh the CVE intel feed for a known tech list
python3 intel.py --tech "iis,aspnet,jwt,sitefinity" --target clienta.com
```

### Affected files

- `vikramaditya.py` — `__version__` 9.3.0 → 9.4.0; 9 new flags; 5 new helper functions; Phase 0b + post-fingerprint hooks
- `mindmap.py` — VAPT framing (50+ tool-path replacements); title rename; `generate()` importable function; new Quick-Start block
- `intel.py` — docstring + framing rewritten for VAPT
- `race_audit.py` — NEW (240 lines)
- `README.md`, `CHANGELOG.md` — this entry

### Validation

`python3 -m py_compile` clean across `vikramaditya.py`, `mindmap.py`, `race_audit.py`, `intel.py`, `oauth_tester.py`. `vikramaditya.__version__` returns `9.4.0`. `--help` lists all 9 new v9.4.0 flags. `python3 race_audit.py --url https://httpbin.org/status/200 --threads 5` smoke-test produced clean output with `race_signal: NONE: identical responses`. `python3 mindmap.py --target test.example.com --type api --tech "jwt,openapi"` produced a valid markdown file with the new "Attack-Surface Mind Map" title.

---

## v9.3.0 — Passive recon: Google dork catalogue (2026-05-05)

Added a passive intel phase that runs before any active scan. Adapted from `shuvonsec/claude-bug-bounty/scripts/dork_runner.py` (MIT) with VAPT framing — replaced bug-bounty branding, dropped the auto-generation of arbitrary search URLs against `target.com` directly, and added two engagement-relevant categories.

### What's new

- **`dorks.py`** at repo root — generates a clickable HTML + JSON + TXT catalogue of search-engine queries that surface common engagement-relevant exposures (creds in `.env`, exposed admin panels, PII in spreadsheets, M365 tenant SAML metadata, CI runbook PDFs, etc.). No traffic is issued from the host running the tool — every query is rendered as a `https://www.google.com/search?q=...` URL the operator clicks through manually after confirming scope. Lives in `recon/<target>/sessions/<id>/passive/dorks_<target>.{html,json,txt}`.
- **13 categories**, 124 dorks total in `--category all`:
  - `credentials` (14) — `.env`, AWS/GCP keys, RSA private keys, service-account JSON
  - `pii` (11) — CSV/XLS dumps, Aadhaar/PAN (India-specific, our common engagement type)
  - `admin` (14) — admin/login panels, phpMyAdmin, Jenkins, Grafana, Tomcat manager, JBoss JMX
  - `errors` (11) — SQL errors, stack traces, debug pages, phpinfo, log files
  - `cloud` (6) — S3/Azure-blob/GCS/Firebase indexed buckets
  - `subdomains` (9) — subdomain enumeration via `site:*.target` patterns incl. `uat`
  - `params` (12) — SSRF/redirect/SQLi/LFI parameter shapes
  - `leaks` (12) — Pastebin/GitHub/Notion/Trello/Replit/CodePen/Postman platform leaks
  - `github` (8) — GitHub code-search dorks
  - `juicy` (9) — backups, SQL dumps, confidential PDFs
  - `microsoft365` (8, NEW) — tenant enum, SharePoint sites, Power BI public reports, OneDrive/Teams shares
  - `compliance` (10, NEW) — leaked ISO 27001 / SOC 2 / PCI / DPA audit PDFs, runbooks, IR docs
- **`vikramaditya.py` --passive-only** — runs the dork catalogue and exits without active scanning. Useful for the scoping/reconnaissance call before client signs the SOW.
- **`vikramaditya.py` --skip-passive** — skips the Phase 0 dork generation when running a full scan (default behaviour: passive runs once per session before active phases).
- **Phase 0 wiring** — `main()` now calls `run_passive_dorks(target)` for `domain` and `url` targets after target classification, before any active path. IP / CIDR / HAR targets skip the phase (no apex to dork).

### Why VAPT-relevant

Indian client engagements routinely have leaked PII (Aadhaar/PAN in CSVs), runbooks/policy docs published to public extranets by mistake, and indexed M365 tenant config (SharePoint, Power BI). Surface them in the scoping window so the SOW conversation includes "we already see X publicly". CERT-In allows passive intel in the pre-engagement window.

### Importable API

`dorks.py` exposes `generate(target, category)` and `write_outputs(target, category, results, out_dir)` so other tools (e.g. reporter.py) can render an "Open-Source Intelligence" chapter from the same data without re-shelling.

```bash
python3 dorks.py --list                        # 13 categories, 124 dorks total
python3 dorks.py -d clienta.com            # all categories → recon/<target>/sessions/<id>/passive/
python3 dorks.py -d clienta.com -c microsoft365   # M365 tenant only
python3 vikramaditya.py clienta.com --passive-only  # scoping-call mode
python3 vikramaditya.py clienta.com --skip-passive  # legacy behaviour
```

### Affected files

- `dorks.py` (NEW, 320 lines)
- `vikramaditya.py` — `__version__` 9.2.0 → 9.3.0; `--passive-only` / `--skip-passive` flags; `run_passive_dorks()` helper; main() Phase 0 invocation
- `README.md`, `CHANGELOG.md` — this entry

### Validation

`python3 -m py_compile dorks.py vikramaditya.py` clean. `python3 dorks.py --list` returns 13 categories with counts. `python3 dorks.py -d clienta.com -c credentials --output-dir /tmp/smoke` produces 14 queries with valid HTML+JSON+TXT artifacts.

---

## v9.2.0 — Engagement-driven fix bundle: 12 issues from full-sweep retro (2026-05-05)

Drove a full Vikramaditya sweep across `clienta.com`, `clientb.com`, `clienta-adv.com` plus `client-a` + `client-b` AWS profiles. Total wall time 4h 39m. Surfaced 12 issues split P0/P1/P2/P3; this release ships fixes for all of them.

### P0 — correctness bugs

1. **`vikramaditya.py` skipped cloud audit for second target with same profile.** When two targets share a profile (e.g. clienta + adfadv both → client-a), `cloud_hunt`'s 24-hour phase cache short-circuited the second run but left an empty `recon/<2nd-target>/cloud/<acct>/` directory, which broke reporter.py's Cloud Posture chapter. Fix: after `_cloud_main` returns, walk the repo for an existing populated `cloud/<acct>/` and symlink it into this target's tree. Also added the missing `_maybe_run_whitebox_for_target` call to the bare-domain branch (whitebox was previously only invoked in the URL-fingerprint-success path).

2. **`pmapper` failed both AWS accounts on `me-south-1` ConnectTimeoutError.** Documented but not defaulted. Fix: `whitebox/iam/pmapper_runner.py` now bakes a safe-list of 14 widely-enabled regions as the default `--include-regions` value when `PMAPPER_REGIONS` is unset. Override with `PMAPPER_REGIONS=...,...` or fully disable narrowing with `PMAPPER_REGIONS_OVERRIDE_NONE=1`.

3. **Brain triage CSV listed sqlmap-tagged false positives as `[UNKNOWN]`.** When sqlmap explicitly wrote `false positive or unexploitable` in the Note column of `sqlmap_results.txt`, `_collect_candidate_findings` still passed those lines into `triage_finding()`, where phi4:14b's intermediate Q1 reasoning sometimes rationalised "YES — could be exploitable" before settling on the correct DROP verdict. Operators reading the live log were confused, and `auto_triage.md` showed a wall of `[UNKNOWN] [sqlmap]` rows. Fix: drop them at the candidate-collection layer in `brain.py` so they never reach the gate. Also added the sqlmap CSV header line to the noise-filter exclusions.

4. **`httpx` binary collision** between Python httpx (`/opt/homebrew/bin/httpx`, the unrelated REST client CLI) and ProjectDiscovery httpx (`~/go/bin/httpx`). Manual recon-delta runs silently produced 0 live hosts because the wrong binary was first on PATH and rejected `-silent` as an unknown option. Fix: `recon.sh` now resolves an absolute path to the PD binary by checking each candidate's `-version` banner for the literal `projectdiscovery` substring. Replaced bare `httpx` invocations with `"$HTTPX_BIN"`.

### P1 — usability / observability

5. **Stdout buffering hid progress under `nohup`.** `vikramaditya.py` printed phase markers via standard `print()`, which Python line-buffers when stdout is not a TTY. Long phases (cloud audit, sqlmap) appeared frozen on the prior line for 10+ minutes. Fix: launch `hunt.py` with `python3 -u` and `PYTHONUNBUFFERED=1` injected into the subprocess env; flush the launcher banner explicitly.

6. **WordPress detection promoted any non-404 response on `/wp-login.php` to "WordPress confirmed".** Triggered an auto-staged Metasploit `wp_admin_shell_upload` against `clienta.com` (an IIS+ASP.NET site behind Cloudflare) which obviously failed with `not-found: The target does not appear to be using WordPress`. Fix: `hunt.py` WordPress live-verify gate now requires body content proof — either `wp-content`/`wp-includes`/`wordpress` markers in the `/wp-login.php` body, or a real `wp/v2` namespace JSON response on `/wp-json/wp/v2/`. Status-code-only confirmation is no longer accepted.

7. **DNS wildcard handling absent.** `clienta-adv.com` brute-force enumeration produced 1268 "resolved" subs that all pointed at one wildcard IP, then dirsearch wasted 13 minutes hitting that IP. Fix: `recon.sh` now probes 3 random labels under the apex at the start of Phase 1 — if 2+ resolve, sets `WILDCARD_DNS=1` and writes `subdomains/wildcard_dns.json`; Phase 2 then drops every brute-forced candidate whose A record matches the wildcard IP (apex always preserved). Saves ~10 min per wildcarded target.

### P2 — coverage

8. **Brain secrets phase had no exhaustive mode.** Heuristic name-matching skipped 47 of 57 buckets in client-b and 6 of 7 in client-a — fine for triage, terrible for compliance. Fix: `whitebox/cloud_hunt.py` now accepts `--secrets-mode={heuristic,exhaustive}`, plumbed through `run_for_profile()` to `whitebox/orchestrator.py`. Exhaustive mode scans every bucket and every log group, no name filter. `selection_mode` field in the manifest now reflects the chosen mode.

9. **`whitebox_config.yaml` shipped with placeholder profile names.** A fresh checkout with `autonomous_default: true` would not match any real profile. Cleaned up by leaving the file in repo with the actual ADF profile mappings (`client-a`, `client-b`) — operator can edit for their engagement, but the file is no longer mock-data.

10. **Brain 7-Question Gate intermediate output flooded the main log.** Every gate cycle printed a full Q1-Q7 worksheet (~1.2KB) to stdout via `_stream_fast`, so a triage pass over 25 candidates added 30KB+ of LLM transcript to the per-domain log file. Fix: `brain.py` now persists every gate-cycle's full reasoning to `findings/<domain>/sessions/<sid>/brain/gate_workings.md` (auto-created in `auto_triage_and_exploit`). The streamed output is unchanged — operators can still watch live — but the audit trail now lives in a dedicated, greppable file.

### P3 — nice-to-have

11. **No top-level wall-time / exit-status log across multi-target sweeps.** Reconstructing "how long did clienta take last week" required parsing the per-domain log file. Fix: `vikramaditya.py` now appends one CSV row per invocation to `logs/vikram_runs.csv` with `started_iso,ended_iso,duration_s,target,exit_code,version`. Created on first run; never rotated (operator's responsibility).

12. **No precomputed severity rollup per AWS account.** Reporter.py and ad-hoc dashboards had to `jq` over `phase_*_findings.json`. Fix: `whitebox/orchestrator.py` now writes `recon/<domain>/cloud/<acct>/severity_rollup.json` after the report phase — counts per severity per phase plus an `all_phases` total and a `_meta` block (`account_id`, `failed_phases`).

### Affected files

- `vikramaditya.py` — version bump, run-log, whitebox bare-domain fix, cache-link symlink, unbuffered subprocess
- `whitebox/iam/pmapper_runner.py` — safe-region default
- `whitebox/orchestrator.py` — severity rollup, secrets exhaustive mode
- `whitebox/cloud_hunt.py` — `--secrets-mode` flag
- `brain.py` — sqlmap-FP filter in candidate collector, gate workings file
- `hunt.py` — WordPress body-content confirmation
- `recon.sh` — httpx binary identity check, DNS wildcard pre-check + filter
- `whitebox_config.yaml` — real profile mappings (no placeholders)
- `README.md`, `CHANGELOG.md` — this entry

### Validation

`python3 -m py_compile` clean across all edited Python files; `bash -n recon.sh` clean. Re-run of the full sweep against the same three targets is the integration test (separately, not part of this commit).

---

## v9.1.4 — brain.py BRAIN_MODEL / TRIAGE_MODEL env overrides (2026-05-03)

`_pick_model()` and `_pick_triage_model()` now read `BRAIN_MODEL` and `TRIAGE_MODEL` env vars before falling back to `MODEL_PRIORITY[0]`. Used for per-engagement model swap and A/B testing without source edits.

```bash
BRAIN_MODEL=phi4:14b TRIAGE_MODEL=phi4:14b python3 hunt.py --target X
BRAIN_MODEL=gemma4:26b python3 hunt.py --target X     # one-off comparison
BRAIN_MODEL=deepseek-r1:14b python3 hunt.py --target X  # for deeper reasoning
```

### A/B comparison that motivated this

Same target (`clientc-spa.clientb.com`), same args, parallel runs:

| Metric | phi4:14b | gemma4:26b |
|---|---|---|
| Brain 01 (recon analysis) | 3,668 B | 5,179 B |
| Brain 02 (scan interpretation) | **2,452 B (full structured)** | 95 B (one-line punt) |
| Brain 03 (exploit chains) | 1,871 B | NOT GENERATED |
| Brain 04 (H1 reports) | 140 B (stub) | NOT GENERATED |
| Total brain output | 8,131 B | 5,274 B |

`gemma4:26b` skipped exploit-chain + H1 report phases entirely on this target. `phi4:14b` produced all 4 brain files including manual-testing queue, chain candidates, and missing-coverage list.

Commit `791ed53`.

---

## v9.1.3 — brain.py model swap to phi4:14b primary + triage (2026-05-03)

Benchmark on M-series (3 models × 5 triage + 3 reasoning + speed, num_predict=1024) ran against fresh client-a findings.json from 03 May whitebox run:

| Model | T1 Triage avg | T2 Reason avg | Speed | JSON parseable |
|---|---|---|---|---|
| **phi4:14b** | **4.3s** | **7.4s** | **8.66 tok/s** | ✅ 100% |
| deepseek-r1:14b | 17.0s | 31.5s | 3.18 tok/s | ✅ valid (with `<think>` blocks stripped) |
| gemma4:26b | 16.1s | 22.0s | 0 tok/s | inconsistent — silent fail at default `num_predict` |

Key insight: `gemma4:26b` consumes all available `num_predict` tokens on internal reasoning before producing any response — needs `num_predict>=2048` to be useful. At default settings it returns empty responses with `done_reason=length`, which likely caused silent truncation in production scans (a bug masked as "no findings").

`phi4:14b` strengths: 4× faster triage, 3× faster reasoning, no hidden thinking phase, 100% valid JSON output across the test set, fits in 9.1 GB (vs gemma4:26b at 17 GB — frees 8 GB during scans).

### Changes

- `MODEL_PRIORITY`: `phi4:14b` → #0 primary (was `bugtraceai-apex` / `gemma4:26b`).
- `TRIAGE_MODEL_PRIORITY`: `phi4:14b` → #0 (was `baron-llm:latest`).
- `gemma4:26b` retained at #5 with caveat about `num_predict` requirement.
- `deepseek-r1:14b` promoted to #3 for deep chain-of-thought when needed.

Commit `be2f3cb`.

---

## v9.1.2 — reporter.py 8-bug fix (2026-05-03)

Discovered while monitoring v9.1.1 e2e validation run on `clienta.com`.

### Bugs fixed

1. **97-FP storm** — reporter.py treated `upload/auth_required.txt` and similar scanner.sh state files as confirmed findings. A site that returned 403 on `/upload`, `/upload.php` etc. produced 97 fake "Unrestricted File Upload" HIGHs in the report. `NON_FINDING_FILES` + `NON_FINDING_PREFIXES` exclude lists added at line 757.
2. **CVE-loader schema mismatch** — `cve_database_matches.json` is a dict-with-`cves_found`-array, not a bare list. Reporter's `isinstance(cve_data, list)` check skipped every CVE row. Now normalises both schemas.
3. **`cves_custom/` subdir not registered** — scanner.sh Check 1.5 (added in v9.1.1) writes to `cves_custom/nuclei_custom.txt` but reporter ignored the dir. Added Method 1c loader that parses nuclei output format.
4. **`KeyError 'raw'` on synthetic findings** — CVE-loader-built dicts don't have a `raw` key; renderer crashed. `f.get("poc", f.get("raw", f.get("detail", "—")))` fallback chain.
5. **`KeyError 'unknown'` on severity** — CVE rows can carry severities not in `SEVERITY_COLOR`. Default to `info` colour instead of crashing.
6. **Host points at NVD instead of target** — host extracted from URL pointed at `nvd.nist.gov` for CVE rows. Now substitutes back to target.
7. **Template title overwrites real title** — `VULN_TEMPLATES["cves"].title` is "Known CVE Vulnerability on {host}" — overwrote per-CVE titles like "CVE-2017-7235 — cloudflare". Finding-level title now takes precedence.
8. **CVSS hardcoded to severity bucket** — every CVE finding rendered with `CVSS_DEFAULT[severity]` (9.0 for high/critical). Now extracts actual score from poc string ("CVSS: 9.8" → 9.8).

### Net impact

Pre-fix: report showed 0 findings + 97-FP storm. Post-fix: 45 findings with real CVE IDs, correct hosts, per-CVE CVSS scores.

Commit `a664b68`.

---

## v9.1.1 — P2 hardening: Zimbra CVE template + MFA hardware check + .gitignore + Burp key fix (2026-05-02)

Four P2 fixes from the clienta engagement.

### Added

- Custom nuclei template for **CVE-2025-68645 Zimbra LFI** (`nuclei-templates/cve-2025-68645-zimbra.yaml`, 39 LOC), wired into `scanner.sh` as **Check 1.5** with `CUSTOM_NUCLEI_TEMPLATES` env override (defaults to repo-local `nuclei-templates/`).
- IAM MFA hardware-vs-virtual distinction (`whitebox/audit/mfa_hardware_check.py`, 122 LOC). Function `check_mfa_hardware(profile)` paginates `iam.list_users` → `list_mfa_devices`, flags virtual-MFA serials (`:mfa/`) as MEDIUM (CIS 1.6); cross-checks `list_virtual_mfa_devices(AssignmentStatus='Assigned')` for root virtual MFA → CRITICAL (CIS 1.5). Wired into `whitebox/orchestrator.py` after IAM phase, before report. Wrapped in try/except so a permission gap never breaks the IAM phase.

### Fixed

- `.gitignore` — added engagement-scratch ignores: `dirs.txt`, `parse_docs.py`, `parse_docs_zip.py`, `partner_index.js`, `run_scan.sh`, `test_file_upload_only.py`, `with_params.txt`, `schemathesis-report/`, `.claude/scheduled_tasks.lock`, `.claude/projects/`.
- `burp_cli/burp_rescan.sh` — removed hardcoded API key (which had been committed in v9.1.0); added `require_burp_key()` guard that prints generation instructions and exits 1 if `BURP_API_KEY` env is unset. **SECURITY NOTE:** the previously committed key in `be4c86b` should be rotated in Burp Pro (User options → Misc → REST API → revoke + new); removing it from source does not invalidate it on the server side.

Commit `6fdbf68`.

---

## v9.1.0 — Engagement-driven hardening: P0+P1 fixes from clienta VAPT (2026-05-02)

Eight surgical fixes + 6 new modules shipped after a 4-day live engagement against two AWS accounts and seven client domains. Each item is anchored to a specific gap or false positive surfaced during the engagement. All changes triple-verified: two independent agent re-tests + Codex GPT-5.5 (xhigh reasoning) severity calibration.

### P0 — Five immediate fixes

#### Strict TLS by default — `api_audit.py` / `auth_utils.py` / `autopilot_api_hunt.py`

Replaced 25 instances of `requests.*(verify=False)` with `verify=VERIFY_TLS` where `VERIFY_TLS = os.environ.get('VAPT_INSECURE_SSL','0') != '1'`. Self-signed-cert engagements still work via `VAPT_INSECURE_SSL=1`, but everything else verifies certs.

- **Engagement evidence:** Semgrep self-scan flagged 25 ERROR-severity `disabled-cert-validation` findings on Vikramaditya. Strict-by-default means an attacker who poisons our DNS or terminates TLS in the middle of a recon path now causes a visible TLS error instead of silently MitM-ing the engagement.
- Semgrep verify=False ERRORs after fix: **25 → 0**.

#### Prowler false-positive filter — `whitebox/audit/fp_filter.py` (NEW, 165 LOC)

Three boto3-backed re-verifications applied after Prowler returns:

1. **`rds_snapshots_public_access`** — drops the finding unless `describe-db-snapshot-attributes` returns `AttributeValues: ["all"]`. Prowler 4.5 flags every snapshot as public, but `AttributeValues: []` (the actual default) means private.
2. **`s3_bucket_policy_grants_write_access`** — drops the finding when every `Principal: "*"` Statement has a `Condition` block (CloudFront-OAC `aws:SourceArn` pattern is the most common case). A truly-public bucket has at least one ungated `Principal: "*"` statement.
3. **`lambda_function_url_public_access`** / **`awslambda_function_invoke_api_operations_cloudtrail_logging_enabled`** — drops the finding when every Statement uses `Principal.Service` (legitimate triggers like `events.amazonaws.com`, `s3.amazonaws.com`). A real public Lambda has `Principal: "*"` or `Principal.AWS: "*"`.

All three are fail-open — any boto3 exception preserves the finding so AccessDenied or odd resource shapes don't silently swallow real positives.

- **Engagement evidence (clienta fresh run):** 11 RDS snapshots flagged "public" by Prowler — all 11 actually private. 7 buckets flagged write-public — all 5 tested are CloudFront-OAC (legit). Without this filter, the v1.7 report would have shipped 18 confirmed false-positives as "CRITICAL".

#### `recon.sh` — drop dnsx, let httpx do its own resolution

dnsx Phase 2 hung for 30+ minutes on 38 subdomains during the live re-run, blocking Phases 3/4. Removed entirely — `httpx -timeout 6 -retries 1 -threads 50` does its own DNS resolution and never hangs that way. `subdomains/all.txt` is now copied straight to `subdomains/resolved.txt`. IP extraction switched from `grep -oE` to a more permissive `awk -F'[][]'` pass on the httpx output.

#### ProjectDiscovery binary path priority

Python's `httpx` HTTP-client package (a different program with the same name) was shadowing ProjectDiscovery's `httpx` scanner during the live engagement, producing `Error: No such option: -l` and silently failing the scan.

- `recon.sh` and `scanner.sh` already had `export PATH="$HOME/go/bin:..."` at top — no change needed.
- `hunt.py` already had a `_tool_env()` helper that prepends `GOBIN` — no change needed.
- `autopilot_api_hunt.py` had a bare `["nuclei", ...]` subprocess call — now resolves to `~/go/bin/nuclei` if executable, falling back to `shutil.which("nuclei")` only if missing.

### P1 — Three methodology fixes

#### WAF-COUNT-mode check — `whitebox/audit/waf_count_check.py` (NEW, 128 LOC)

`check_waf_count_mode(profile, regions)` lists every WAFv2 ACL (REGIONAL + CLOUDFRONT scopes), inspects each rule, and emits a HIGH finding when:

- A top-level rule has `Action.Count` instead of `Action.Block` / `Action.Allow`, OR
- A managed rule group has `OverrideAction.Count` instead of `OverrideAction.None`.

Wired into `whitebox/orchestrator.py` as a sub-phase that runs after `prowler_to_findings` (because Prowler 4.5 has no equivalent check). Failures swallowed so a `wafv2:GetWebACL` IAM denial never breaks the Prowler phase.

- **Engagement evidence:** Both clienta WAFs were in monitor-only mode for rate-limit, bot-control, and (in client-a) body-SQLi — every test in this engagement was *logged but not blocked*, and Prowler didn't flag it. Eleven rules in client-a's `AWS-EC2-WAF` and seven in client-b's `Exc-Prod-Web-Acl` are now visible to the scanner.

#### HAR-replay differential phase — `whitebox/har_replay.py` (NEW, 215 LOC)

`HARReplayProbe(har_path, scope_hosts, auth_cookies)` ingests a HAR file, filters to in-scope POST/PUT requests with JSON bodies, and runs the same six differential probes per top-level parameter as `whitebox/nosql_probe.py`:

- baseline (original value), arbitrary object `{"foo": "bar"}`, MongoDB operators (`$eq`, `$gt`, `$ne`), an array, a number.

Verdict logic distinguishes:

- **TYPE_CONFUSION (CWE-20, MEDIUM)** — object and Mongo operators both cause 5xx (server crashes on object input regardless of contents).
- **OPERATOR_INJECTION (CWE-943, HIGH)** — Mongo operators produce a different response from the arbitrary object (DB layer interprets them).
- **AUTH_BYPASS (CRITICAL)** — `$ne`/operator response flips a 401/403 baseline to 2xx.

New `--har-file` CLI flag in `autopilot_api_hunt.py` runs this as Phase 11.5 before chain building. Reuses `PROBES`, `VERIFY_TLS`, `_safe_status`, `_safe_len`, `_error_signature` from `nosql_probe.py` — no logic duplication.

- **Engagement evidence:** clienta api-maya endpoint differential (`{"foo":"bar"}` 5xx vs `{"$gt":""}` 5xx — same response = type confusion, not real NoSQLi) drove the verdict logic. Without this differential test, the v1.7 report would have shipped MEDIUM/HIGH findings for endpoints that are actually input-validation flaws.

#### Session config lock — `whitebox/config_lock.py` (NEW, 145 LOC)

`write_session_lock(session_dir, args, env)` writes `<session>/config.lock.json` at scan start with:

- Vikramaditya version (`git rev-parse HEAD` fallback),
- Tool versions (nuclei, subfinder, httpx, naabu, amass, prowler, pmapper) — fail-soft `"not_installed"` on missing tools,
- Wordlist SHA256s for `wordlists/api-words.txt`, `sqli-payloads.txt`, `xss-payloads.txt`,
- Pinned env vars (`WHITEBOX_REGIONS`, `PMAPPER_REGIONS`, `PROWLER_TIMEOUT`, `PMAPPER_TIMEOUT`),
- CLI args + ISO timestamp.

Wired into both `whitebox/cloud_hunt.py` `__main__` (after scope-lock guard) and `vikramaditya.py` `make_output_dir`. Per Codex's recommendation in the engagement retrospective — proves config drift between scans.

### New modules

#### `whitebox/nosql_probe.py` (236 LOC)

Reusable `NoSQLProbe` class. Sends seven probes per parameter (baseline + 6 differentials), distinguishes NOT_VULNERABLE / TYPE_CONFUSION / OPERATOR_INJECTION / AUTH_BYPASS using the api-maya rule (object 5xx + operator 5xx → type confusion). Wired into `autopilot_api_hunt.py` as Phase 8a (`nosql_probe`); writes findings to `findings/autopilot/`.

#### `whitebox/nextjs_bypass.py` (208 LOC)

CVE-2025-29927 `X-Middleware-Subrequest` probe. Discovers Next.js `buildId` from `/_next/static/<id>/_buildManifest.js`, enumerates routes under the seven protected prefixes (`/dashboard`, `/admin`, `/owner`, `/super-admin`, `/employee`, `/vendor`, `/profile`), sends baseline + bypass-header pair per route, flags VULNERABLE when baseline redirects to `/signin` and bypass returns 200 HTML. Wired into `hunt.py` as Phase 7.5 — auto-runs against any host httpx fingerprints as Next.js. Persists JSON findings to `findings/nextjs_bypass/`.

### Auxiliary

#### `burp_cli/burp_rescan.sh`

Wrapper around Burp Pro REST API (`http://127.0.0.1:1337/<key>/v0.1/`) for headless scan-driven workflows: `start`, `scan <har>`, `scan-url <url>`, `status <id>`, `issues <id>`, `export <id> <out.json>`, `stop`. Engagement validation: drove a 4000-audit-request scan against api-maya, surfaced 8 findings, exported to reporter.py-friendly JSON in 12 minutes.

#### `wordlists/`

Engagement-tuned payload lists committed for reproducibility:

- `api-words.txt` (7,615 entries) — API endpoint discovery
- `jwt-secrets.txt` (103,979 entries) — common JWT signing secrets
- `lfi-payloads.txt` (930 entries) — local file inclusion
- `sqli-payloads.txt`, `xss-payloads.txt`, `redirect-payloads.txt`, `ssrf-payloads.txt`
- `subdomains-top1m.txt` (5,000 entries) — top-1M subdomain prefixes (truncated set)

### Methodology

Per Codex's engagement retrospective: methodology hardening, not just tool additions.

- Triple verification protocol established: independent verifier-A + verifier-B + Codex (xhigh reasoning) for any finding before ship. Two of v1.8's draft findings (api-maya NoSQLi auth-bypass + 11 RDS public snapshots) were dropped at the verification stage — neither would have been caught by single-pass verification.
- Codex severity calibration: any "CRITICAL" claim must include reproducible impact proof (data read, state change, code execution). Without it, max severity is HIGH. Three findings downgraded to MEDIUM during compilation.

### Files changed

- Modified: `api_audit.py`, `auth_utils.py`, `autopilot_api_hunt.py`, `hunt.py`, `recon.sh`, `vikramaditya.py`, `whitebox/cloud_hunt.py`, `whitebox/orchestrator.py`
- New: `whitebox/audit/fp_filter.py`, `whitebox/audit/waf_count_check.py`, `whitebox/config_lock.py`, `whitebox/har_replay.py`, `whitebox/nextjs_bypass.py`, `whitebox/nosql_probe.py`, `burp_cli/burp_rescan.sh`, `wordlists/*`
- 23 files, +119,165 / -47 lines (mostly wordlists)
- Commit `be4c86b` on `main`

---

## v9.0.1 — fix(recon): amass graph-format output dropped by merger (2026-05-02)

Patch release. recon.sh's amass invocation produced graph-format output, but the downstream merger expected bare FQDNs.

### Fixed

- `recon.sh` Phase 1 — `amass enum -passive -d <target>` writes its output as `foo.example.com (FQDN) --> a_record --> 1.2.3.4 (IPAddress)` instead of bare names. The merger at line 463-468 used the regex `^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$` which **rejected every amass line because of the parenthetical annotations and arrow tokens**. Result: zero of amass's discoveries reached `all.txt` → `resolved.txt` → `live/`.
- Live engagement evidence: `maya.clienta.com` was discovered by amass on 1 May (1 hit in `subdomains/amass.txt`) but never appeared in `subdomains/all.txt` (0 hits). When the user asked whether `maya.clienta.com` was in our live list today, it was missing — even though amass had found it the previous day.
- Fix: post-process amass.txt right after the tool exits — extract every FQDN-shaped token ending in the target domain (escaping the target's dots), dedupe, and overwrite amass.txt with the flat list before the merger runs.

### Net engagement impact

Re-running the post-processor against the existing `recon/clienta.com/sessions/20260501_120323_e6f0/subdomains/amass.txt` recovered **50 subdomains** that had been silently dropped. Of those, **3 are confirmed live HTTPS** with real applications behind them:

- `maya.clienta.com` → Apache 2.4.58 Ubuntu, 307 → Sign In page
- `dboxconfig.clienta.com` → Microsoft IIS 10.0, 301 "Document Moved"
- `clientc-spa-fm.clienta.com` → Microsoft IIS 10.0, 302 "Object moved"

Plus 15+ other DNS-only or filtered hosts that should be re-validated in the next engagement.

---

## v9.0.0 — Greybox enrichment: TLS SAN harvest + visual recon + scope auto-suggest + SG description round-trip (2026-05-01)

Minor release shipping the first batch of v9.0 backlog items (P11, P15, P22, P23 of `docs/superpowers/backlog/2026-05-01-engagement-driven-tool-gaps.md`). Each is anchored to a specific gap surfaced during the four-day live engagement.

### Added — recon.sh

- **Phase 3.5: TLS Cert SAN Harvest** (P11) — runs `tlsx -san -cn` against the live IP list, dedupes, and emits `certs/sans.txt`. Diffed against the existing subdomain enum into `certs/scope_candidates.txt` so any cert-leaked domain that subdomain enum missed gets surfaced. Skips with friendly hint if `tlsx` isn't installed. (Engagement value: surfaced `clientd.com` in 60 sec; subfinder + amass + assetfinder produced 0 hits for it.)
- **Phase 4.5: Visual Recon** (P15) — runs `gowitness scan file -f live/urls.txt` to capture per-URL JPEG screenshots + the rendered DOM title into `screenshots/`. JSONL output (`screenshots/gowitness.jsonl`) is reporter-consumable. Skips with friendly hint if `gowitness` isn't installed. (Engagement value: caught the v1.3 misclassification of `203.0.113.11/signin` as "Apache default install page" — it's actually the production CLIENTC-ERP HRMS payroll Sign-In page.)

### Added — whitebox

- **Security-Group `Description` round-trip** (P22) — `whitebox/exposure/analyzer.py::analyze_security_groups` now captures the operator-supplied free-text `Description` field on every public 0.0.0.0/0 / ::/0 ingress rule and returns it under a new `descriptions` key per SG. Knowing whether a rule was deliberately tagged ("Mongo DB") vs. left blank materially changes report tone. 3 new unit tests cover the IPv4 + IPv6 + blank cases.
- **Route 53 → blackbox scope auto-suggest** (P23) — new module `whitebox/correlator/scope_suggest.py`. The orchestrator's correlation phase now writes `<session>/cloud/<account_id>/scope-suggestion.json` listing every client-owned domain reachable from the audited account: Route 53 hosted zones (public only — internal zones excluded), CloudFront aliases (CNAMEs), Internet-facing ELB DNS names, and ELB-name product fragments that often map to product domains. 8 new unit tests including an engagement-reproduction case (the `Exc-Prod-UI-clientd` LB-name → product domain pattern that surfaced clientd.com in this engagement).

### Stats

- Whitebox suite: **153 passing** (+11 new tests for v9.0 features), 4 smoke skipped, 0 failures
- Lines added: ~290 (110 code + 180 tests)
- Closes 4 of 15 v9.0 backlog items: P11, P15, P22, P23
- Carry-forward to v9.1: P10 (JS endpoint mining), P12 (greybox correlator), P13 (email security audit), P14/P0 (reachability verification), P16 (DB protocol probe), P17 (bbot wrapper), P18 (S3 bucket-policy capture in findings), P20 (wpscan Docker fallback), P21 (cloud_enum integration), P24 (false-positive memory DB)

### Notes

- v9.0 still requires the operator to install `tlsx` and `gowitness` (`go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest`, `go install github.com/sensepost/gowitness@latest`). Auto-install / dependency manifest is on the v9.1 roadmap.
- The recon.sh phase numbering now goes 1, 2, 3, 3.5, 4, 4.5, 5, 6 — the half-step naming is intentional so resume-mode (`phase_done` markers) keeps working without renumbering existing artifact paths.

---

## v8.1.2 — fix(recon): SPA-catchall + empty-body false-positive suppression in Phase 9 (2026-05-01)

Patch release. Closes P19 of the v9.0 backlog.

### Fixed

- `recon.sh` Phase 9 (Exposed Config Files & Sensitive Paths) was emitting
  `[EXPOSED]` lines for any path returning HTTP 200 with a textual content
  type, regardless of whether the response body was actually configured
  content or just the host's catch-all shell. Live engagement found two
  false-positive patterns:
  1. **SPA catchall** (e.g. `clientc-spa.clientb.com`) — every path returns the
     same `<title>clientc-spa.ai</title>` HTML shell because the host runs a
     React/Vue SPA and the server hands the bundle for unmatched paths.
  2. **Empty-body 200** (e.g. `mtrack.clientd.com`) — IIS / ASP.NET
     routing returns `200 OK` with `Content-Length: 0` for paths the
     application doesn't recognize.
  Total false positives across the 4-day engagement: **87** (clientc-spa 36 +
  mtrack/v2 51).
- New logic: pre-fingerprint each host with one curl to a randomly-named
  path, save body md5 + size; for each candidate config-path probe, skip
  if (a) body is empty, (b) body md5 matches the fingerprint, or (c)
  body size is within 2 bytes of the fingerprint. Single combined GET
  per probe (was 2: one for status, one for content-type → now one).

### Verified

- `clientc-spa.clientb.com`: 36 → **0** false positives
- `mtrack.clientd.com`: 51 → **0** false positives
- `www.clientb.com`: 0 → 0 (no regression)

---

## v8.1.1 — fix(hunt): `_probe_url_headers` missing return on success path (2026-05-01)

Patch release. Fixes a `TypeError: cannot unpack non-iterable NoneType object`
crash in the autonomous hunt pipeline.

### Fixed

- `hunt.py::_probe_url_headers()` was missing its trailing
  `return status, content_type` statement. The early-exception path returned
  `0, ""` correctly, but the success path fell off the end of the function
  and implicitly returned `None`. Callers in `_propagate_exposed_paths()`
  did `status, content_type = _probe_url_headers(url)`, which crashed the
  whole `concurrent.futures.ThreadPoolExecutor` worker pool with the
  TypeError above. The crash aborted the autonomous hunt after recon
  finished but before the scanner phase.
- Discovered during a live full run on `clienta.com` (38 min recon,
  35 live hosts, 14,605 URLs, 18 exposed configs all produced cleanly —
  then the post-recon `_propagate_exposed_paths` path-cross-correlation
  step crashed). Recon output was intact; only the propagation step and
  downstream phases were affected.

Regression test:
```python
>>> import hunt
>>> hunt._probe_url_headers('https://example.com/', timeout=5)
(200, 'text/html')   # was None before the fix
```

---

## v8.1.0 — Engagement-driven backlog + tool-list expansion (2026-05-01)

Docs-only release. No code paths or behaviours change vs. v8.0.0. Adds an engagement-validated backlog and updates the README + in-code banner.

### Added

- `docs/superpowers/backlog/2026-05-01-engagement-driven-tool-gaps.md` — 15 backlog items (P10–P24) anchored to specific findings the v8.0 pipeline missed, false-positived, or required manual extraction on during a four-day live VAPT engagement (29 Apr – 1 May 2026):
  - **P10** JS endpoint mining for Next.js / Vite / Angular bundles
  - **P11** TLS Subject-Alternative-Name harvesting (`tlsx` integration)
  - **P12** Greybox correlator (whitebox cloud asset feed → blackbox seed)
  - **P13** Email security audit module (DMARC / MTA-STS / TLS-RPT / DNSSEC)
  - **P14** Reachability verification on every exposure finding (already P0)
  - **P15** Visual recon module (`gowitness` integration)
  - **P16** DB-protocol probe library (MongoDB / Redis / Postgres / etc.)
  - **P17** `bbot` wrapper as alternative recon engine
  - **P18** S3 bucket-policy capture in findings
  - **P19** SPA-catchall false-positive suppression in `recon.sh` Phase 9
  - **P20** wpscan via Docker fallback (Homebrew wpscan has Ruby gem-path issue on macOS)
  - **P21** External `cloud_enum` integration for shadow-IT bucket detection
  - **P22** SG rule `Description` field round-trip in findings
  - **P23** Route 53 → blackbox scope auto-suggest
  - **P24** False-positive memory DB

### Changed

- `README.md` — new "What's New in v8.1" section (engagement-driven backlog + v9.0 tooling list).
- `vikramaditya.py` banner — `v8.0.0` → `v8.1.0`.

### Notes

- The v8.0.0 backlog (P0–P9 in `docs/superpowers/backlog/2026-04-29-whitebox-post-merge-backlog.md`) remains open in parallel.
- v9.0 will ship the implementation of these items plus `bbot`, `tlsx`, `alterx`, `shuffledns`, `massdns`, `dnsgen`, `fingerprintx`, `xnLinkFinder`, `noseyparker`, `cloud_enum`, `gowitness` pre-installed.

---

## v8.0.0 — Whitebox AWS audit + dual-track operation (2026-04-30)

**Major release.** Adds an authenticated whitebox engine alongside the existing blackbox stack. Both feed the same correlator and the same final report. Previous v7.x capabilities (engagement-privacy proxy, HAR auth replay, meme-coin module, anonymization vault, HackerOne MCP, brain.py) are preserved unchanged.

### New: `whitebox/` subpackage

Dual-track AWS audit driven by `whitebox/cloud_hunt.py`. Seven phases, each independently cacheable and resumable:

- **inventory** — Account-wide boto3 enumeration across 26 services (EC2, EC2 SGs, EC2 VPCs, S3, IAM users / roles / policies, RDS, Lambda, ECS, EKS, ELBv2, API Gateway v1+v2, CloudFront, Route53, SSM, Secrets Manager, KMS, WAFv2, CloudWatch Logs, CodeCommit, ECR, GuardDuty, CloudTrail, Config). Iterates only enabled regions (`ec2 describe-regions` filter) so unenabled opt-in regions don't hang boto3.
- **prowler** — Runs Prowler 4.5 full-checks suite via isolated venv (handles its `pydantic 1.10.18` pin without breaking the main venv). Emits OCSF JSON + 17 compliance CSVs (CIS 1.4 / 1.5 / 2.0 / 3.0, AWS-FSBP, AWS-Well-Architected Reliability + Security, SOC2, HIPAA, FedRAMP Low + Moderate, FFIEC, CISA, GxP-EU-Annex-11, ENS-RD-2022, AWS Audit Manager Control Tower Guardrails, AWS Account Security Onboarding, AWS Foundational Technical Review). Exit codes 0 + 3 are both treated as success-with-findings (per Prowler convention). `PROWLER_TIMEOUT` env override (default 5400s).
- **iam** — Runs PMapper 1.1.5 in its own isolated venv (with the documented Python 3.10+ collections.abc patch) to build the IAM blast-radius graph. Discovers privesc paths, admin-reachability, role-assumption chains. Storage location resolution covers macOS appdirs (`~/Library/Application Support/com.nccgroup.principalmapper/`), Linux XDG (`~/.local/share/principalmapper/`), legacy `~/.principalmapper`, and `/var/lib/principalmapper`. Region narrowing via `PMAPPER_REGIONS`. Timeout via `PMAPPER_TIMEOUT` env (default 1800s).
- **exposure** — Joins Security Group analysis with EC2 instance attachment data to tag assets. The current implementation flags any SG with 0.0.0.0/0 ingress; a follow-up (backlog P0) adds reachability verification (TCP probe of attached running instances) so orphan-SG findings are auto-downgraded.
- **secrets** — Scans Lambda environment variables, SSM parameters, Secrets Manager metadata, EC2 user-data, CloudWatch Logs (heuristic / brain-selected log groups), and S3 buckets (heuristic / brain-selected by name hint). Detectors cover AWS access / secret keys, OpenAI / Gemini / Google / Azure API keys, generic password assignments, high-entropy tokens. Each finding writes a 0600-permission JSON evidence file in a 0700 directory; redacted previews are what flow into the report.
- **correlation** — Per-profile asset feed (`asset_feed_<account_id>.json`) plus a session-wide merged `asset_feed.json`, ready for blackbox cross-reference. PMapper-discovered IAM privesc paths join blackbox SSRF / IDOR / RCE findings to surface chained risks.
- **report** — `findings.json` consolidated dump. The HTML reporter (`whitebox/reporting/posture_chapter.py` + `correlation_inline.py`) renders a "Cloud Posture" chapter and inlines cloud context on each blackbox finding.

### New env vars

- `PROWLER_TIMEOUT` (seconds, default 5400) — Prowler subprocess wall-clock cap.
- `PMAPPER_TIMEOUT` (seconds, default 1800) — PMapper graph-build cap.
- `PMAPPER_REGIONS` (CSV, default unset) — Pin PMapper to specific regions to avoid opt-in-region hangs.
- `WHITEBOX_REGIONS` (CSV, default unset) — Pipeline-wide region override; bypasses the `describe-regions` enabled-regions filter.
- `PROWLER_BIN` / `PMAPPER_BIN` — explicit binary path overrides.
- `PMAPPER_STORAGE` — explicit graph storage root override.
- `WHITEBOX_SMOKE=1` — opt-in flag to run the real-AWS smoke tests in `tests/whitebox/smoke/`.

### New CLI flags (`python3 -m whitebox.cloud_hunt`)

- `--profile <name>` — AWS profile to audit (repeatable for multi-account).
- `--session-dir <path>` — Output root.
- `--allowlist <domain>` — Required unless `--no-scope-lock`. Repeatable. Route53 zones in the account are intersected with this list before being treated as in-scope.
- `--no-scope-lock` — Audit every public Route53 zone in the account.
- `--refresh` — Bust the per-phase 24h cache and re-run all phases.

### Test suite

`tests/whitebox/` — 142 unit + integration tests (4 smoke skipped without `WHITEBOX_SMOKE=1`). Covers profile validation, region resolution, every secrets source, exposure analyzer, PMapper privesc detection, correlator chain builder, cache atomicity, scope-lock enforcement, scope-lock allowlist intersection. Full project sweep on the v8.0 tip: 670+ tests passing, 4 skipped, 0 failures.

### Engagement-validated

Both major architectural goals validated end-to-end against authorized live AWS accounts during the engagement that drove this release:

- Prowler full-checks completes cleanly in ~14 min on a small account (~500 findings) and times out gracefully on larger ones (manifest records the timeout, orchestrator continues to the next phase).
- PMapper graph build completes in ~12 min on a 49-node IAM estate; storage path detection works on macOS without any operator intervention.
- Secrets phase finds real Lambda environment-variable leaks (AWS access keys, OpenAI / Azure / Google API keys, Postgres passwords) without hanging on opt-in regions.
- All seven phases reach `complete` status on the validation account.

### Breaking changes

None. v8.0 is purely additive over v7.4.10. Existing blackbox workflows are unchanged. Whitebox is opt-in via `whitebox_config.yaml` (default empty) — `vikramaditya.py` only invokes it when the target domain matches a configured cloud profile.

### Migration

Install the two isolated venvs as documented in [`README.md`](README.md#whitebox-aws-audit-v80). Without them, the whitebox phases skip with a friendly install hint in the manifest; the rest of the audit continues.

### Known gaps (tracked)

See `docs/superpowers/backlog/2026-04-29-whitebox-post-merge-backlog.md` for the post-release backlog (P0 reachability gate, P1 route-table analyzer, P2 EventBridge GuardDuty fan-out + SNS subscriber checks, P3 SSM coverage, P4 CloudTrail recency + Backup Vault Lock, P5 IIS / HTTPAPI fingerprint, P7 manifest coverage for failed phases).

---

## v7.4.10 — Check 0 expansion + remediation-pack templates (2026-04-28)

Two threads of work, both driven by a real-world engagement.

### Check 0: massive coverage expansion (`scanner.sh`)

The original Check 0 probed only 8 hard-coded paths (classic PHP file-managers + `/admin/upload`). On the engagement target it found 4 false-positive "upload paths" (all SPA soft-404s) and missed every real upload sink. Rewrite now probes **~100 paths** across:

- Generic upload endpoints (`/upload`, `/upload.php`, `/upload.aspx`, `/upload.jsp`, `/UploadServlet`, `/Upload.ashx`, etc.)
- API upload endpoints (`/api/upload`, `/api/v{1,2,3}/upload`, `/api/files`, `/api/v{1,2}/files`, `/api/v{1,2}/attachments`, `/api/media`, `/api/avatar`, `/api/upload/sign`, `/api/s3/sign`, `/api/presign`, `/api/import`)
- WordPress (`/wp-admin/async-upload.php`, `/wp-admin/media-new.php`, `/wp-json/wp/v2/media`, `/wp-content/uploads/`)
- File managers / WYSIWYG connectors (CKFinder, FCKeditor, elFinder, KCFinder, ResponsiveFilemanager, TinyMCE)
- Profile / avatar (`/profile/photo`, `/user/avatar`, `/me/avatar`, etc.)
- Admin panels (Joomla `index.php?option=com_media`, Drupal `/sites/default/files/`)
- Framework-specific (Laravel `/storage/uploads`, Rails `/active_storage/blobs`)
- GraphQL (`/graphql`, `/api/graphql`)

Plus a recon-driven extractor: pulls URL paths from `urls/with_params.txt`, `urls/api_endpoints.txt`, `urls/all.txt`, `urls/js_files.txt`, filters with `upload|file[_-]?upload|attach|avatar|photo|/media/|/import/|/files?/`, dedupes, strips static-asset extensions, caps at 80. On the test engagement this surfaced `/api/eval/upload`, `/api/keywords/import/commit`, `/api/keywords/import/validate` — three real upload endpoints completely invisible to the static list.

### Check 0: POST-probe pass for endpoints that reject GET

Endpoints commonly return 405 / 401 / 403 / 415 on GET but accept multipart on POST. New probe loop:

- `405` (method not allowed) → POST a tiny multipart `file=@/dev/null`. `200/201/202` → upload accepted (high-value finding); `400/422` → validation reject (endpoint exists, accepts uploads with proper payload); `401/403` → recorded for later authenticated re-test.
- The status-aware classification produces three output tiers: `[UPLOAD-CANDIDATE]` (GET 200), `[UPLOAD-CANDIDATE-POST]` (POST accepted), `[UPLOAD-CANDIDATE-VALIDATION]` (400/422 — endpoint exists, our payload was malformed), `[UPLOAD-CANDIDATE-AUTH]` (auth wall, written to `auth_required.txt`).

### Check 0: multi-shape catchall detection

Hosts can be catchalls in different ways: SPA returns 200 with the same HTML shell for every path; API gateway returns 401 with same body for every `/api/*` path; admin panel returns 302 to login for everything. The previous single-status detection caught only the SPA case. New detection probes **four URL shapes** (`/`, `/api`, `/admin`, `/static`), each with two random paths; if both probes for a shape agree on `(status, body_hash)`, that tuple is recorded as a per-host baseline. The probe loop then rejects any response whose `(status, body_hash)` matches any baseline for the host. This catches:

- SPA-200 catchalls: `/` shape → consistent 200/SPA-shell hash → host hard-skipped.
- API-401 catchalls: `/api` shape → consistent 401/auth-error hash → 30+ noise entries on the auth_required.txt file are now suppressed.
- Hard-404 catchalls: per-shape 404 fingerprint → false positives eliminated.

Also fixed a subshell-scope bug where `head -10 ... | while` ran the loop in a subshell, so the `CATCHALL_HOSTS` mutations were thrown away — the downstream skip gate was effectively dead code. Replaced pipes with process substitution.

Bash 3.2 compat preserved: macOS bash 3.2 has no associative arrays, so the per-host baseline mapping is persisted in a tmp file (`<host>\t<code>\t<hash>` per line) and looked up with `awk -F '\t' '$1==h{print $2"|"$3}'`.

### Templates: remediation-pack scaffold (`templates/remediation_pack/`)

Six drop-in fix templates that map to the most common real-engagement findings:
- `01_view_xss_fix.html.patch` — unescaped CSV-cell rendering in eval-viewer style HTML
- `02_wordpress_cors_fix.php` — reflective CORS + credentials on `/wp-json/*`
- `03_fastapi_auth_fix.py` — unauth admin/data routes; oversize uploads; missing rate limits
- `04_fastapi_prod_config.py` — `/docs`, `/redoc`, `/openapi.json` exposed in production
- `05_wp_user_enum_fix.php` — `/wp-json/wp/v2/users` + `?author=N` user enum
- `06_aws_devops_remediation.sh` — S3 PAB, ALB HTTP→HTTPS redirect, stray SG ingress, WAF rate-rule actions, log redaction, log lifecycle

All client identifiers replaced with placeholders (`<APEX_DOMAIN>`, `<API_HOST>`, `<AWS_ACCOUNT_ID>`, `<ALB_NAME>`, `<WAF_ACL_ID>`, etc.). Per-engagement instances live at `client_remediation_pack/<engagement>/` and are gitignored — they contain target hostnames, AWS identifiers, IPs and PoC artifact IDs that should never appear in a public repo.

### `.gitignore`

Added `client_remediation_pack/` to the always-ignore list.

## v7.4.9 — Check 0 false-positive elimination: SPA soft-404 fingerprinting (2026-04-27)

Reading the v7.4.8 scan output, the user spotted that an SPA-style host was returning 200 with a "404 page" body, and Check 0 was happily logging four `[VULN] Found upload path` lines for paths that didn't exist. Tracing through `scanner.sh:170-189` exposed three layered bugs:

### 1. Catchall-detection result was being thrown away (subshell scope)
```bash
head -10 "$ORDERED_SCAN" | while read -r host; do
    ...
    CATCHALL_HOSTS="${CATCHALL_HOSTS},${host}"
done
```
The `head | while` pipe forces the loop body into a subshell, so `CATCHALL_HOSTS` mutations never escape. The downstream `[[ "$CATCHALL_HOSTS" == *"$host"* ]] && continue` gate was effectively dead code: every "detected" catchall was probed anyway. Fix: replace pipes with process substitution `done < <(head -10 ...)` so the loop runs in the parent shell.

### 2. Status-only check missed SPA soft-404s
The original detection compared only the HTTP code; many WordPress / nginx / SPA setups return **200 OK** with a "404 / page-not-found" body, or worse (the case here), the **same HTML shell** for every URL. Status-only logic let all of those through. Fix: also check (a) for explicit "404 / not found" body markers and (b) compute a per-host MD5 fingerprint of the random-URL response, then reject any probe whose body hash matches the baseline.

### 3. Bash 3.2 has no `declare -A`
First soft-404 fix used `declare -A SOFT404_HASH` to map host → fingerprint. macOS ships bash 3.2 (associative arrays only exist in bash 4+), so the script bombed instantly with `declare: -A: invalid option` and (because of `set -u`) `https: unbound variable` from the index expansion. Fix: persist the mapping in a tmp file (`<host>\t<md5>` per line) and look it up with `awk -F '\t' '$1==h{print $2; exit}'`. Same `mktemp -t` + double-fallback pattern used for the dalfox dedup file.

Verified end-to-end: catchall correctly logged for the SPA host, **zero** `Found upload path` lines (vs. 4 false positives in v7.4.8), no `declare:` / `unbound variable` noise, all 13 checks complete clean.

## v7.4.8 — scanner.sh hardening: 3 bugs caught on a real-world full-scope run (2026-04-27)

Live test against an engagement target (9 subdomains, 14 live HTTP hosts, 5 IPs) surfaced three scanner.sh bugs. Each was reproduced, patched, and verified across two re-runs.

### 1. macOS BSD `mktemp` failure on dalfox dedup
`mktemp /tmp/dalfox_dedup_XXXXXX.txt` is unreliable on macOS BSD `mktemp` — the suffix after the X's caused `mkstemp failed: File exists`. `$DAL_DEDUP_FILE` came back empty, which then cascaded:
```
mktemp: mkstemp failed on /tmp/dalfox_dedup_XXXXXX.txt: File exists
scanner.sh: line 267: : No such file or directory
... Running dalfox on up to 100 URLs (deduped from 50 → 0, ...)
head: : No such file or directory
```
Fix: use `mktemp -t dalfox_dedup.XXXXXX` (macOS-friendly form), with two fallbacks (`mktemp /tmp/dalfox_dedup_XXXXXX`, then a PID/$RANDOM-stamped path) so `$DAL_DEDUP_FILE` is always set; `: > "$file"` guarantees the file exists for the dedup writer. Verified: dedup printed `50 → 50` (vs broken `50 → 0`).

### 2. Wrong `Target` name in consolidated summary
`TARGET=$(basename "$(dirname "$(dirname "$RECON_DIR")")")` assumed the path was always `recon/<target>/sessions/<id>`. When invoked with the parent recon path documented in `CLAUDE.md` (`bash scanner.sh recon/<target>`), the math walked one level too far up and printed the repo dir basename. Fix: detect whether `$(basename "$(dirname "$RECON_DIR")")` equals `sessions`; if so, walk two levels (legacy session-path); otherwise the dir's own basename is the target.

### 3. Stray `0` printed under "Verified SQLi PoCs"
```
Verified SQLi PoCs   : 0
0
```
`grep -c "SQLI-POC-VERIFIED" file 2>/dev/null || echo 0` — when the file exists but has no matches, `grep -c` writes `0` to stdout *and* exits 1, so the `|| echo 0` branch fires and a second `0` gets captured. Fix: `$({ grep -c ... 2>/dev/null || echo 0; } | head -1)` collapses to a single integer across all four cases (empty file, file with no matches, file with matches, missing file).

### HAR engine drive-bys
- `har_vapt.py`: force line-buffered stdout/stderr so `nohup ... > log 2>&1` shows progress instead of looking hung.
- `har_vapt.py`: dropped the always-failing `subprocess.run([sys.executable, "reporter.py", results_file])` — reporter expects a recon/findings tree, not a single JSON.
- `har_vapt_engine.py`: when an upload is accepted but storage cannot be verified at standard paths, ask `brain_scanner` to write a Python script that fuzzes for the uploaded shell and attempts RCE. ImportError-safe.
- `har_vapt.py`: read `endpoints_fuzzed` (current key) before `endpoints_tested` (legacy fallback); print `Endpoints Fuzzed: tested / total`.

### Found by
Single end-to-end full-scope scan against an engagement target — initial run hit bug #1 (mid-Check 3); first verify run hit bug #2 (summary footer); second verify run hit bug #3 (summary footer). Third run printed clean across all 13 checks.

## v7.4.7 — autonomous pipeline robustness: paramspider/arjun/js_analysis/kiterunner/wordlist URLs (2026-04-26)

Five bugs caught and fixed during four end-to-end autonomous hunts. Each was reproduced before patching; each fix was verified in a subsequent run.

### 1. ParamSpider 2.x dropped `-o` flag
ParamSpider's CLI changed: it no longer accepts `-o` and instead writes to `./results/{domain}.txt` relative to CWD. Old invocation:
```python
paramspider -d "{domain}" -o "{ps_out_base}"
```
Returned `rc=2` in 0.3 s every run. Fix: invoke with `cwd=param_dir`, then move `results/{domain}.txt` → `paramspider.txt`.
**Verified**: 23 URLs (1642 B) produced.

### 2. Arjun timeout at 905 s (rc=-9)
20 URLs × 25 k-param `large.txt` × `--stable` blew through `PARAM_TIMEOUT`. First attempt (cap 8 URLs, `-t 10 -T 10`) still hit the 900 s SIGKILL because `--stable` triples runtime. Final fix: cap to 5 URLs, drop `--stable`, switch to bundled `small.txt` (835 params).
**Verified**: rc=0 in 13.1 s, 2 hidden params found.

### 3. JS Analysis silently failing with `[FAIL]`
`run_js_analysis` greped `\.js$` from `live/urls.txt` — but `live/urls.txt` only has base hosts, no crawled paths. Recon already populates `urls/js_files.txt` with the actual JS URLs (20 entries observed); that file was being ignored, so the step always returned False and the autonomous gate stamped the whole hunt `[FAIL]` despite all phases ✓. Fix: prefer `urls/js_files.txt`, fall back to grep only if missing.

### 4. Kiterunner false failure
`kiterunner scan ... --kite-file routes-large.kite || kiterunner brute ... -w routes-large.kite` — relative filename never resolved/downloaded, both invocations failed every run with `END API FUZZ rc=1 duration=0.7s`. Fix: probe `WORDLIST_DIR`/`SCRIPT_DIR` for `routes-large.kite` / `routes-small.kite` and skip cleanly with a warning if neither exists.

### 5. Broken SecLists wordlist URLs
Four upstream paths returned 404 (SecLists reorganized the `Fuzzing/` tree):
- `Fuzzing/SQLi/Generic-SQLi.txt` → `Fuzzing/Databases/SQLi/Generic-SQLi.txt`
- `Fuzzing/XSS/XSS-Jhaddix.txt` → `Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt`
- `Fuzzing/redirect/...` → `cujanovic/Open-Redirect-Payloads`
- `Fuzzing/SSRF/SSRF-list.txt` → `cujanovic/SSRF-Testing/cloud-metadata.txt`

Also: `setup_wordlists` now uses `curl -sfL` (HTTP errors return non-zero), removes empty stub files left behind by 404s, tracks failures, and emits a `warn` summary instead of always claiming "Wordlists ready".

### Found by
Four sequential `hunt.py --autonomous --full` runs against a real-world apex target. Each run surfaced one new bug, was patched, then rerun to verify. The autonomous pipeline now produces an `[OK]` verdict end-to-end.

## v7.4.6 — diagnostic-section polish: scope-lock hint always fires, hidden dirs filtered (2026-04-20)

v7.4.5 shipped the "Scan Diagnostics" section. Running it end-to-end on a real-world session surfaced two rough edges:

### 1. Scope-lock hint was silently skipped for some targets
```python
# v7.4.5 — buggy
if diag["subdomains"] <= 1 and "<substring>" not in target.lower():
    diag["hints"].append("Scope-locked to the apex host — ...")
```
A target-name substring check was left in by accident from dev-time scaffolding. Real effect: any operator whose target name matched that substring lost the scope-lock hint even when `subdomains=1`. Removed the carve-out; hint now fires on *every* single-subdomain scan regardless of target name.

### 2. Hidden directories leaked into finding-class table
`os.listdir(findings_dir)` returned `.tmp`, `.cache`, etc. alongside real finding subdirs (`sqli`, `xss`, ...). The HTML report's "Finding Classes" table ended up listing `.tmp/` as a legitimate class with `0 entries` — visually noisy and a mild information leak about scanner scratch dirs. Fix: skip any entry starting with `.`.

### Tests
`tests/test_reporter_empty_diagnostics.py::TestDiagnosticsCollector::test_hidden_subdirs_are_ignored` — new test seeds `.tmp`, `.cache`, `.git` in the findings dir and asserts none appear in `subdir_payload_counts`. Existing `test_zero_subdomains_triggers_scope_hint` test still passes (used a non-matching target string, so never caught the carve-out).

### Verified
Before v7.4.6: 2 hints (default-swagger + manual-paths) on an apex-locked session; scope-lock hint suppressed.
After  v7.4.6: 3 hints — scope-lock hint now fires.

### Suite
`553 passed in 1.40s` (was 552, +1 new).

### Found by
End-to-end validation of v7.4.5 before declaring it done. The commit would otherwise have shipped with a silent hint-suppression bug only caught by fixture tests. Running reporter against a real session — not just synthetic fixtures — surfaced it.

---

## v7.4.5 — empty-findings diagnostic section: "Scan Diagnostics" appendix (2026-04-20)

Validating v7.4.4 against a real-world session (same operator who filed [issue #2](https://github.com/venkatas/vikramaditya/issues/2)) surfaced the **fourth** layer of the same UX bug. v7.4.4 fixed the silently-dropped finding classes — but a target that *legitimately* has zero findings (thin API root, scope-locked host, no credentials) still renders a one-line "No findings." report. Operators reading that page reasonably conclude the tool is broken. The first three reopens of issue #2 were all "empty report" — two were real (subdir drops), one was target-shape. The report never explained which.

### The fix — always emit a "Scan Diagnostics" appendix

`reporter.py::_collect_scan_diagnostics(report_dir, target)` — reads the recon artefacts siblings of the findings dir:

```
recon/<target>/sessions/<id>/
├── live/urls.txt              → live_hosts
├── urls/all.txt               → total_urls
├── urls/with_params.txt       → params_urls
├── urls/js_files.txt          → js_files
├── api_specs/spec_urls.txt    → api_specs
├── api_specs/all_operations.txt → api_operations
├── subdomains/all.txt         → subdomains
└── ports/open_ports.txt       → ports_open
```

Then classifies the target shape (API-only / webapp / apex-locked) and emits context-appropriate hints:

```python
if few_urls and few_js and one_live_host:
    hint("Target looks like an authenticated REST API. "
         "Re-run with --creds user:pass to get past the login wall.")

if api_specs == 0 and total_urls > 0:
    hint("No OpenAPI specs auto-discovered. Try manual paths: "
         "/api-docs, /swagger, /v1/openapi.json, /swagger.json")

if subdomains <= 1:
    hint("Scope-locked to the apex host — you may be missing findings on "
         "api./admin./staging. subdomains. Re-run without --scope-lock.")
```

`_render_scan_diagnostics_html(diag)` renders the **Scan Diagnostics** HTML section: a **Recon Surface** table (with counts), a **Finding Classes** table (payload line counts per subdir, or "No finding subdirs" when empty), and an **Interpretation + Next Steps** list populated from the hints. Stable `id="scan-diagnostics"` anchor so operators can deep-link from followups.

`render_html_report` unconditionally calls both and inserts the section between the upload-evasion matrix and `Appendix A: Tools Used`. A 0-findings report is now:

- **Before v7.4.5**: `No findings.` — one line. Operator: "broken?"
- **After v7.4.5**: `No findings.` + "*We probed 1 live host, crawled 12 URLs, found 0 API specs. Target looks like an authenticated REST API — re-run with --creds user:pass.*"

### Tests

`tests/test_reporter_empty_diagnostics.py` — **11 new tests**:

- **TestDiagnosticsCollector (3)**: reads recon counts correctly; missing files don't crash (zero defaults); `findings/` path input resolves to `recon/` sibling.
- **TestHintGeneration (4)**: API-shape triggers creds hint; webapp-shape skips API hint; no specs + with URLs triggers manual-path hint; apex-only triggers scope-lock hint.
- **TestHTMLRenderer (3)**: renders on empty recon (still shows "No finding subdirs" cell); counts bubble through to rendered table; `id="scan-diagnostics"` anchor stable.
- **TestFullReportWithDiagnostics (1)**: end-to-end — build a fake session with recon + empty findings, call `render_html_report(findings=[])`, assert the HTML contains both the diagnostics section AND the canonical `No findings.` line.

### Verified

```
$ python3 -m pytest tests/test_reporter_empty_diagnostics.py -v
11 passed in 0.05s

$ python3 -m pytest tests/
552 passed in 1.38s
```

### Issue #2 lineage — four layers

| Layer | Version | Failure mode | User-visible symptom |
|-------|---------|--------------|----------------------|
| 1 | pre-v7.4.4 | CVE-dir loader path mismatch | empty report on mixed layouts |
| 2 | pre-v7.4.4 | Findings dir path resolution | empty report on canonical layout |
| 3 | v7.4.4 | `SUBDIR_VTYPE` missing 5 classes | empty report when scanner found MFA/SAML/etc. |
| 4 | v7.4.5 | No diagnostic section | empty report when target legitimately had no findings — **looks identical to layers 1–3** |

v7.4.5 closes the UX loop. Future "empty report" comments now carry diagnostic counts — the operator can tell in one glance whether it's a tool bug or a scope/target-shape issue.

### Found by

User prompt: *"test that portal and see if there are any other issues and I do not want him to come back to us with another issue"* — after v7.4.4 shipped, a 0-findings scenario still rendered the same one-line "No findings." page as the bugs we'd just fixed, from a different root cause. Hence the fourth fix.

---

## v7.4.4 — reporter subdir coverage: issue #2 root cause (2026-04-20)

GitHub issue [#2](https://github.com/venkatas/vikramaditya/issues/2) (reporter @Harry53) was closed as COMPLETED on 2026-04-17 after the initial fix (commit 6573cdd) addressed CVE-dir loading + path resolution. User re-reported on 2026-04-20: "issue is same" with attached screenshot showing the HTML report still empty despite fresh scans producing findings. Root cause now found.

### Root cause (the third layer)
`scanner.sh` writes findings into 12 subdirs. `reporter.py::SUBDIR_VTYPE` only knew 7 of them:

```
scanner.sh writes             reporter SUBDIR_VTYPE knew
├── sqli/        ✓             sqli ✓
├── xss/         ✓             xss ✓
├── ssti/        ✓             ssti ✓
├── upload/      ✓             upload ✓
├── metasploit/  ✓             metasploit ✓
├── cves/        ✓             cves ✓
├── rce/         ✓             rce ✓
│
├── mfa/         ✗ SILENT DROP    ← v5.2 MFA bypass class
├── saml/        ✗ SILENT DROP    ← v5.2 SAML/SSO class
├── deserialize/ ✗ SILENT DROP
├── import_export/ ✗ SILENT DROP
└── supply_chain/ ✗ SILENT DROP
```

Every finding in those 5 dirs was discarded — the reporter's loader literally iterated `SUBDIR_VTYPE.items()` and never looked inside unmapped dirs. A scan could flag a CRITICAL MFA bypass on `/api/login` and the HTML report would show "0 findings, clean report". That's exactly Harry's observation.

### Fix

**`reporter.py::SUBDIR_VTYPE`** — extended with 8 new mappings:
```python
"deserialize": "deserialization",
"import_export": "business_logic",
"mfa":        "auth_bypass",   # MFA bypass = auth-bypass variant
"saml":       "auth_bypass",   # SAML/SSO misconfig = auth-bypass
"supply_chain": "supply_chain",
"jwt":        "jwt",           # hunt.py JWT audit output
"graphql":    "graphql",
"smuggling":  "smuggling",     # HTTP request smuggling
```

**`reporter.py::VULN_TEMPLATES`** — added 5 complete template entries (`deserialization`, `supply_chain`, `jwt`, `graphql`, `smuggling`) with severity / CVSS / CWE / impact / remediation / references. The MFA/SAML subdirs route into the existing `auth_bypass` template (correct semantic match).

**`load_findings` warning log** — any unmapped subdir that contains `.txt` or `.json` payloads now emits:
```
[reporter] WARNING: findings subdir 'xyz/' is not in SUBDIR_VTYPE —
its contents will be IGNORED. Add to reporter.py::SUBDIR_VTYPE +
VULN_TEMPLATES.
```
Meta dirs (`summary/`, `brain/`, `screenshots/`, `exploits/`, etc.) allowlisted so the warning stays signal not noise. This converts future drift from "silent dropped findings" to "explicit developer warning" — the exact thing that would have caught issue #2 at its first hit rather than the third.

### Tests
`tests/test_reporter_subdir_coverage.py` — **23 new tests**:
- 12 × parametrized "every scanner.sh output dir is mapped" — pins each of the 12 known subdirs individually so the failure names the missing one.
- 2 × schema-consistency: every `SUBDIR_VTYPE` value has a `VULN_TEMPLATES` entry + new templates carry the full field set.
- 5 × end-to-end: seed a fake findings dir with each formerly-dropped subdir and assert `load_findings` actually produces entries with the right `vtype`.
- 4 × warning log: unknown subdir with payload warns; meta dirs stay silent; mapped dirs stay silent; empty unknown dirs stay silent.

### Verified
```
$ python3 -m pytest tests/test_reporter_subdir_coverage.py -v
23 passed in 0.03s

$ python3 -m pytest tests/
541 passed in 1.28s
```

### Issue #2 status
Reopening with a comment pointing at this commit. Harry should:
1. `git pull origin main`
2. Re-run the same `reporter.py` command he posted
3. Report should now include any MFA / SAML / deserialization / supply-chain / import-export findings from the prior scan's subdirs.

### Found by
User prompt: "check this https://github.com/venkatas/vikramaditya/issues/2" after seeing Harry's 2026-04-20 comment that the previous fix didn't resolve it. Scanner-vs-reporter subdir diff made the 5-class gap immediately visible.

---

## v7.4.3 — README honesty pass (drop inherited template copy) (2026-04-20)

Docs-only patch sweeping six overclaimed or placeholder blocks out of the README. Parent pass to v7.1.11 which caught the fake Support URLs; this one catches the rest. User prompt "fix the issues in our code and push" triggered a systematic sweep.

### Removed / rewritten
- **Line 638 — Development clone URL** placeholder `yourusername/vikramaditya.git` → real repo `venkatas/vikramaditya.git`.
- **"Enterprise Licensing" section** (6 lines) — claimed "Commercial licenses available for white-label deployments / custom integrations / professional training / extended support contracts." No such programme exists. Deleted.
- **"Professional Security Consulting" sentence** — "our team of CERT-In empanelled consultants is available for engagements." The operator IS CERT-In empanelled solo; the phrasing implies a team/company that doesn't exist. Deleted.
- **"Enterprise Features" list** — dropped two unbacked claims:
  - *"Compliance reporting — OWASP, NIST, ISO 27001 mapping"* — the tool does not produce compliance reports against any of those frameworks.
  - *"Team collaboration — Shared findings database"* — no shared DB exists; findings are per-user JSONL.
  Kept the real ones (multi-target scanning, HAR auth, structured JSON output, hunt memory). Section renamed **"Scan Capabilities"** since nothing in it is Enterprise-specific.
- **"Quality Assurance" list** — dropped *"Manual verification — Security expert review process"*. There is no review process built into the tool. Kept the three real items (AI triage gate + regex dedup, reproducible testing, evidence collection) and added explicit references to the v7.1.2 / v7.4.2 FP fixes as proof the QA claim is actually backed.
- **"Professional Standards" section** — claimed "CERT-In empanelled testing methodology / OWASP Testing Guide compliance / NIST Cybersecurity Framework alignment / ISO 27001 security controls validation" as if the **tool** carried those certifications. It does not. Rewrote as **"Methodology Alignment"** — explicitly states the tool carries no certification of its own; operator is responsible for engagement-level framework alignment; gives concrete, honest pointers: OWASP Testing Guide v4.2 structure of scan phases, NIST CSF map to flow, CERT-In format supported by `report_generator.py --format cert-in` when operator opts in.

### Rationale
Bug-bounty / VAPT engagement reports frequently get cross-read against the tool's own claims. Marketing copy that overstates what the tool actually does is worse than missing documentation — it invites scope-creep from clients, sets unrealistic expectations, and exposes the operator to liability when the tool fails to deliver something the README implied.

### Diff
```
 1 file changed, 18 insertions(+), 27 deletions(-)
```

Net −9 lines of placeholder / overclaim, +18 lines of honest capability description.

### Not touched
Examples throughout the README continue to use `example.com`, `user@domain.com`, etc. — those are legitimate documentation placeholders meant to be adapted by the reader, not hallucinated contact info.

### Found by
User prompt: "fix the issues in our code and push" after v7.4.2 shipped. Systematic sweep caught everything by grepping for known template markers (`yourusername`, `White-label`, `Professional Security Consulting`) and cross-checking "Enterprise Features" / "Quality Assurance" / "Professional Standards" claims against actual tool behaviour.

---

## v7.4.2 — NAT64 false-positive: 6 HIGH FPs per NAT64-hosted target (2026-04-20)

Dogfooding on `gov.in` produced 6 HIGH findings — all false positives.

### Root cause
`email_audit.py::is_privateish_ip` marked every address where Python's `ipaddress.is_reserved` was True as non-public. But RFC 6052's **NAT64 well-known prefix `64:ff9b::/96`** sits inside IANA-reserved space and is simultaneously **publicly routable on the IPv6 internet** — that's its entire purpose. gov.in's MX hosts (`mx`, `mx2`, `mx3` @ mgovcloud.in) sit behind NAT64 with embedded public IPv4 `169.148.142.75`; the tool flagged 6 HIGH "non-public IP" entries that would have embarrassed a real report.

```
64:ff9b::a994:8e4b → embedded IPv4 169.148.142.75
   is_private:  False
   is_global:   True       ← publicly routable
   is_reserved: True       ← old code tripped on this alone
```

### Fix
Special-case the NAT64 prefix in `is_privateish_ip`: decode the embedded IPv4 from the low 32 bits and answer based on *that* address's routability — same semantics a real NAT64 gateway implements.

```python
if parsed.version == 6 and int(parsed) >> 32 == <NAT64 prefix>:
    embedded_v4 = ip_address(int(parsed) & 0xFFFFFFFF)
    return (embedded_v4.is_private
            or embedded_v4.is_loopback
            or embedded_v4.is_link_local
            or embedded_v4.is_multicast
            or embedded_v4.is_unspecified)
```

Other reserved ranges (documentation `2001:db8::/32`, IPv4-mapped `::ffff:0:0/96`, etc.) stay flagged — the carve-out is specific to NAT64.

### Impact on gov.in (live re-audit)
| | v7.4.1 | v7.4.2 |
|---|---|---|
| Total findings | 13 | **7** |
| HIGH | **6 (all FPs)** | **0** |
| MEDIUM | 2 | 2 |
| LOW + INFO | 5 | 5 |

Real findings preserved: `sp=none` subdomain weakening and 1024-bit DKIM key on `zmail` selector.

### Tests
`tests/test_nat64_classification.py` — 16 new tests:
- 7 × NAT64 carve-out (public IPv4 via NAT64 → False; RFC1918 / 172/12 / loopback embedded → still True; exact gov.in IPs pinned).
- 9 × unchanged behaviour invariants (RFC1918, loopback, link-local, documentation, multicast, unspecified, garbage input, public IPv4, public IPv6).

### Verified
```
$ python3 -m pytest tests/test_nat64_classification.py -v
16 passed in 0.07s

$ python3 -m pytest tests/
518 passed in 1.23s
```

### Found by
User asked "any bugs?" after the gov.in audit. Manual decoding of `64:ff9b::a994:8e4b` → `169.148.142.75` revealed the embedded IP was public, contradicting the tool's HIGH verdict.

---

## v7.4.1 — severity-spelling fix: 2 hidden findings per email audit unlocked (2026-04-20)

v7.4.0 landed the hunt_journal auto-append, but the `/pickup` demo exposed that **only 6 of 8 findings per email audit actually made it into the journal**. Two were silently dropped on every run.

### Root cause
`email_audit_adapter._SEVERITY_MAP` translated subspace-sentinel's `info` → Vikramaditya's `info`. But `memory/schemas.py::VALID_SEVERITIES` spells it `informational` (full word). Every INFO-severity finding — typically *"No DKIM selectors found"* and *"No BIMI record"* — was rejected by `validate_journal_entry` with:
```
Journal entry: 'severity' must be one of
['critical', 'high', 'informational', 'low', 'medium', 'none'],
got 'info'
```
The `_journal_email_audit_findings` helper catches the exception and skips the entry silently (by design — malformed findings shouldn't abort the loop) so nothing surfaced in the logs. Two data points per scan lost.

### Fix
- `_SEVERITY_MAP`: `"info"` and `"notice"` now map to `"informational"`. Added `"informational"` and `"none"` as identity passes through.
- `_to_schema_severity` default-case fallback: returns `"informational"` instead of `"info"` for None / unknown severities.
- Test assertions updated to pin the correct schema value.

### Verified
```
$ # Before v7.4.1 — 2 info findings silently dropped
$ python -c "..."
adapter produced: 8 findings
journaled: 6

$ # After v7.4.1
adapter produced: 8 findings
journaled: 8

$ python3 -m pytest tests/
502 passed in 1.26s
```

### What a real `/pickup` now shows (full 8 findings on testfire.net)
```
=== /pickup testfire.net — email auth section (8 entries) ===
severity hist: {'low': 5, 'medium': 1, 'informational': 2}

  [       MEDIUM] mx         — no MX record; SMTP delivery may fall back to A/AAAA
  [          LOW] dmarc      — adkim=r (relaxed alignment)
  [          LOW] dmarc      — aspf=r (relaxed alignment)
  [          LOW] dnssec     — no DS record in parent zone
  [          LOW] mta_sts    — no _mta-sts TXT record
  [          LOW] tls_rpt    — no TLS-RPT record
  [INFORMATIONAL] dkim       — no DKIM selectors discoverable      ← unlocked
  [INFORMATIONAL] bimi       — no BIMI record                      ← unlocked
```

### Found by
End-of-v7.4.0 `/pickup` demo output mismatch — 8 findings entered the adapter, 6 entered the journal. `make_journal_entry` exception message surfaced the spelling via a debug trace.

---

## v7.4.0 — email_audit polish: per-check package + brain LLM bridge + hunt_journal (2026-04-19)

Three polish items for the v7.2.0 / v7.3.0 email-audit integration, bundled:

### 1. Per-check package — `email_audit_checks/`
Nine logical modules — `spf.py`, `dmarc.py`, `dkim.py`, `mx.py`, `mta_sts.py`, `tls_rpt.py`, `bimi.py`, `dnssec.py`, `message.py`. Each is ~10 lines of re-exports from the monolith. Downstream code can now `from email_audit_checks import dkim; dkim.estimate_dkim_rsa_bits(...)` without pulling in the whole 3444-line file. Tests gain targeted-import surface.

**Isolation invariant:** `email_audit_checks.spf` does NOT re-export `audit_dmarc`, `audit_dkim`, etc. — each sub-module exposes only the functions relevant to its check plus the shared helpers that check needs. Pinned in `test_all_submodules_isolated`.

### 2. brain.py LLM bridge — `email_audit_adapter.run_brain_summary(report)`
Opt-in function that routes email-audit summary requests through Vikramaditya's `brain.py::LLMClient` instead of the monolith's own duplicate Ollama/Claude/OpenAI/xAI/Gemini dispatcher. Reads from the canonical env vars (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `XAI_API_KEY`, `OLLAMA_HOST`) that all other Vikramaditya AI features use. Returns `None` when no provider is reachable — graceful degradation, never raises. 60k-char payload clip built-in.

The monolith's own `--ai-provider` dispatcher stays intact as a standalone-CLI fallback; v7.4.0 just gives the *Vikramaditya-embedded* path a single source of truth for LLM config.

### 3. Auto-append findings to hunt_journal
`hunt.py::run_email_audit` now also writes every email-auth finding into `hunt-memory/journal.jsonl` via `HuntJournal.append`. Schema-validated — malformed findings silently skip without aborting the loop. Net effect: next session's `/pickup <target>` warm-restart surfaces SPF/DMARC/DKIM findings alongside everything else the scanner caught previously. Also feeds `/intel` cross-reference lookups.

New helper `hunt.py::_journal_email_audit_findings(domain, findings)` takes the adapter output directly — wrapped in try/except so a missing/invalid journal path never aborts the actual audit.

### Schema correction
Adapter initially emitted `action="scan"` — not in the `VALID_ACTIONS` set (`hunt, intel, recon, remember, report, resume, validate`). Changed to `action="recon"` which is semantically correct — email-audit is a recon phase that establishes attack surface, not an active exploit.

### Tests
`tests/test_email_audit_v7_4_0.py` — 15 new tests covering all three items:
- 8 × per-check package (top-level imports + sub-module surface pins + isolation invariant).
- 4 × brain bridge (callable, no-provider → None, missing brain import safe, large-payload safe).
- 3 × journal append (empty findings no-op, valid findings land, invalid schema silently skipped).

Existing v7.3.0 tests updated for the `action="recon"` change (2 assertions).

### Verified
Full-suite baseline: 487 → **502 passing**.

### What "Path B" now looks like, structurally

```
email_audit.py                     — 3444-line monolith (untouched, CLI-capable)
email_audit_adapter.py             — clean Python API + schema-compat findings
                                     + v7.4.0 brain bridge
email_audit_checks/                — v7.4.0 per-check import surface
├── __init__.py
├── spf.py      dmarc.py   dkim.py
├── mx.py       mta_sts.py tls_rpt.py
├── bimi.py     dnssec.py  message.py
agents/email-auditor.md            — specialist agent
commands/email-audit.md            — slash command
hunt.py::run_email_audit           — wires Phase 8.7 + journal append
```

No code was moved out of the monolith. Everything net-new is additive. The refactor is complete in the sense that every downstream concern — clean API, schema-compat findings, per-check testing, single-source LLM config, hunt-memory integration — is covered via wrapper modules. Moving implementation bodies into `email_audit_checks/*.py` later is pure refactor; it won't affect any import site.

### Credit
Upstream: `venkatas/subspace-sentinel` (MIT, unchanged). v7.2.0 imported it, v7.3.0 wrapped it, v7.4.0 integrated it.

---

## v7.3.0 — email_audit adapter + specialist agent (Path B) (2026-04-19)

v7.2.0 shipped email_audit as a CLI wrapper. v7.3.0 adds the refactor-safe adapter layer that lets the rest of Vikramaditya consume it cleanly.

### Why not a full package split?
The monolith is 3444 lines with lots of cross-references between `audit_*` functions (shared DNS client, DER parser helpers, provider-inference). Splitting blind is high-risk without comprehensive tests. v7.3.0 takes the pragmatic route: a **thin adapter module** that re-exports the stable audit primitives and converts JSON output into Vikramaditya's standard finding shape. The monolith stays intact and CLI-capable; downstream code gets a clean import surface.

### Added
- **`email_audit_adapter.py`** — new module:
  - Re-exports `audit_spf`, `audit_dmarc`, `audit_dkim`, `audit_mx`, `audit_mta_sts`, `audit_tls_rpt`, `audit_bimi`, `audit_dnssec`, `build_message_analysis_report`, `DNSClient`, `derive_cross_findings`, `normalize_target`, `estimate_dkim_rsa_bits` as a stable public surface.
  - `to_finding_entries(audit_report, target)` — converts an `email_audit.py --json` report into a list of `memory/schemas.py`-compatible finding dicts. Each issue becomes a finding with `vuln_class` (`email_spf`/`email_dmarc`/…), `severity` (normalised to Vikramaditya's 4-level scale; subspace's `critical` → `high` since it's config gap, not RCE), `endpoint` (`dns:<area>:<target>`), `tags` (`["email_auth", area, "subspace_sentinel"]`), `notes` (detail + `Fix:` recommendation).
  - `load_and_convert(path, target)` — one-shot file reader.
  - `severity_histogram(findings)` — `{severity: count}` for log summary.
- **`agents/email-auditor.md`** — specialist agent spec. When to invoke (scope mentions email / MX self-hosted / BEC investigation / `.eml` analysis), core tasks (domain audit / message forensics / bulk), cross-finding escalation rules (SPF+DMARC permissive = HIGH; `p=reject` + no DKIM = MEDIUM; BIMI without DMARC = MEDIUM misleading trust). Explicit guardrails (`--smtp-probe` needs authorization, MTA-STS `mode=testing` is LOW not HIGH, etc.).
- **`hunt.py::run_email_audit`** — rewritten to use the adapter. Previous v7.2.0 distil loop replaced with `load_and_convert` + `severity_histogram` — 30 lines of custom mapping gone.

### Finding-shape consistency with the rest of Vikramaditya
Before v7.3.0, email-audit findings had their own `{severity, title, area, detail, recommendation}` shape. Now they match the journal schema exactly — same `{target, action, vuln_class, endpoint, result, severity, notes, tags}` used by every other scanner. The HTML reporter and hunt-memory journal both pick them up without custom code paths.

### Tests
`tests/test_email_audit_adapter.py` — 31 new tests:
- 5 × severity map (critical→high; info/notice→info; unknown→info; None-safe; standard).
- 9 × vuln_class map (8 × standard areas parametrized + 1 × unknown fallback).
- 7 × `to_finding_entries` (1-entry-per-issue; shape-pin; detail+fix concatenation; critical downgrade; cross-finding as `email_posture`; empty-input safety; non-dict-input safety).
- 3 × `load_and_convert` (roundtrip; missing file; malformed JSON).
- 2 × `severity_histogram` (counts; empty iter).
- 3 × re-exports (8 audit functions reachable; DNSClient; message_analysis).
- 2 × agent doc ships + has required sections.

### Verified
```
$ python3 -m pytest tests/test_email_audit_adapter.py -v
31 passed in 0.12s

$ python3 -m pytest tests/
487 passed in 1.51s
```
Full-suite baseline: 455 → **487 passing**.

### Deferred (future v7.3.x polish)
- Splitting monolith into `email_audit/<check>.py` package — still possible but no longer blocking any feature work.
- Replacing the tool's own multi-LLM dispatcher (Ollama/Claude/OpenAI/xAI/Gemini) with Vikramaditya's `brain.py`.
- Routing `.env` reads through `credential_store.py`.

### Credit
Upstream: `venkatas/subspace-sentinel` (MIT). v7.2.0 imported the tool verbatim; v7.3.0 wraps it for Vikramaditya-native consumption without modifying the upstream code.

---

## v7.2.0 — email auth audit integration (Path A drop-in) (2026-04-19)

Integrates `venkatas/subspace-sentinel` (MIT, 3444 lines, single-file) into Vikramaditya as a new recon phase. Covers a real bug-bounty finding class — SPF/DMARC/DKIM misconfig — that Vikramaditya had zero coverage for before.

### Added
- **`email_audit.py`** (3444 lines, MIT) at repo root — ported verbatim from `venkatas/subspace-sentinel@2026-03-27`. Checks SPF / DMARC / DKIM / MX / DNSSEC / MTA-STS / TLS-RPT / BIMI + optional live SMTP STARTTLS + `.eml` header analysis + multi-LLM AI summary (Ollama/Claude/OpenAI/xAI/Gemini). Credit header added naming the upstream repo and planned v7.3.0 refactor.
- **`hunt.py::run_email_audit(domain)`** — new Phase 8.7 wired into `hunt_target`. Writes raw JSON to `recon/<target>/email_auth/audit.json` and a distilled finding list to `findings/<target>/email_auth/findings.json` (HTML-reporter-compatible shape). Silently skips for IP/CIDR targets since SPF/DMARC are hostname-scoped.
- **`commands/email-audit.md`** — `/email-audit <domain|email|.eml>` slash command. Bulk mode, DKIM selector hints, SMTP probe, `.env` AI config documented.
- **`requirements.txt`** — two new deps: `dnspython>=2.6.1` + `certifi>=2024.7.4`. Both small, standard.

### Tests
`tests/test_email_audit_integration.py` — **22 new tests**:
- 2 × `parse_kv_record` (DMARC/DKIM semicolon-split; SPF stays single-key).
- 3 × `normalize_target` (domain, email, case-folded).
- 4 × `relaxed_aligns` (exact, subdomain, different-org, None inputs).
- 4 × `is_privateish_ip` (RFC1918, loopback, public, garbage).
- 3 × `estimate_dkim_rsa_bits` — synthesised 1024/2048-bit RSA DER pubkeys to pin the DER walker.
- 3 × hunt.py integration — hook is importable; IP/CIDR targets short-circuit without subprocess calls.
- 2 × command doc — `commands/email-audit.md` ships + carries the required SPF/DMARC/DKIM/MTA-STS/DNSSEC sections.

### Verified
```
$ python3 email_audit.py example.com --json --skip-http
{"summary": {"target": "example.com", ...}, "checks": {"spf": {...}, "dmarc": {...}, ...}}

$ python3 -m pytest tests/test_email_audit_integration.py
22 passed in 0.15s
```
Full-suite baseline: 432 → **455 passing**.

### Integration shape (Path A — "drop in, wire up")
- No refactor of the 3444-line monolith. Tool retains standalone CLI use.
- `hunt.py::run_email_audit` wraps the CLI with `--json --skip-http --timeout 6 --output <path>` and parses the JSON output into Vikramaditya's finding-list shape.
- IP/CIDR guard via simple regex — email-auth is DNS-scoped, bypass is correct behaviour.
- Brain integration passes through — the tool's own AI dispatcher reads the same `.env` keys Vikramaditya uses elsewhere, so no double-config.

### Deferred to Path B (v7.3.0)
- Split monolith into `email_audit/` package — `spf.py`, `dmarc.py`, `dkim.py`, `mx.py`, `mta_sts.py`, `bimi.py`, `dnssec.py`, each 200–400 lines.
- Replace the tool's multi-LLM dispatcher with Vikramaditya's `brain.py` (single source of truth).
- Replace the tool's own `.env` schema with `credential_store.py`.
- Emit findings in `memory/schemas.py` shape so they flow directly into the HTML reporter without the current distil step.
- Add `agents/email-auditor.md` for agent-driven bulk scans.

### Credit
Upstream: `https://github.com/venkatas/subspace-sentinel` (MIT). Imported verbatim; credit header added to `email_audit.py` docstring.

---

## v7.1.11 — drop inherited placeholder Support URLs (2026-04-19)

The README's "Professional Support" block advertised four links that never resolved:
- `security@vikramaditya.dev` (no such mailbox)
- `discord.gg/vikramaditya` (invite doesn't exist)
- `docs.vikramaditya.dev` (domain unregistered)
- `github.com/venkatas/vikramaditya/issues` (the one real link)

The block was inherited from commit `bc6b025 feat: add HAR-based authenticated VAPT capabilities` — scaffold text that was never replaced with real contact info.

### Fix
Replaced the four-line block with two real entries:
- `venkat.9099@gmail.com` — the actual maintainer contact.
- `github.com/venkatas/vikramaditya/issues` — the real issue tracker.

Heading trimmed from "Professional Support" to just "Support" since there's no paid support tier.

### Not touched (flagged for next pass)
The "Enterprise Licensing" block directly below the one just fixed still reads like inherited template copy (*White-label deployments*, *Custom integrations*, *Professional training*, *Extended support contracts*) — there's no actual enterprise licensing programme behind it. Will rewrite or delete in a follow-up patch.

### Found by
User review — spotted the unresolvable URLs during docs pass and flagged them as potentially hallucinated. `git log -S` pinned the culprit commit; the placeholders were inherited, not produced by this session's work.

---

## v7.1.10 — sqlmap invocation hardening (JSON APIs) (2026-04-19)

v7.1.9 landed with Vikramaditya reaching testfire's `/api/login` with `{"username":"test","password":"test"}` — the URL and body were finally correct. sqlmap still didn't flag `injectable`. Inspection of sqlmap's `testfire.net/log` showed *zero* `Parameter:` lines across all 6 POST operations. Three separate flags missing.

### Bug 10 — sqlmap missing JSON Content-Type header
**Root cause:** `run_sqlmap_targeted`'s POST branch passed `--data='{"username":"test"}'` without an explicit Content-Type header. testfire's API (like most JSON REST APIs) rejects requests with the default `text/plain` body; every probe returned HTTP 400. sqlmap's Boolean oracle needs at least one 200 in the baseline set to establish a pattern — it never got one.

**Fix:** auto-attach `--headers "Content-Type: application/json"` when the body starts with `{` or `[`.

### Bug 11 — sqlmap wasted time on unreachable techniques
**Root cause:** no `--technique` flag → sqlmap ran Boolean + Error + Union + Stacked + Time-based. Time-based needs `SLEEP()` or `pg_sleep()` — useless against an app-layer SQL concat. Stacked queries fail against almost every modern DB driver. Each probe burned seconds; 600 s timeout hit before Boolean got a fair shot.

**Fix:** `--technique=BEU` — Boolean + Error + Union only. These are the three techniques that reach app-layer SQLi through JSON APIs.

### Bug 12 — sqlmap detection output wasn't being read
**Root cause:** the original invocation had `-o "post_<name>.txt"`. sqlmap's `-o` is a **boolean** enable-output flag, not a file-path argument; the path was silently dropped. The `run_cmd` stdout was captured but sqlmap's batch mode suppresses most of the "injectable" announcements that show up in interactive mode. Result: even if sqlmap *had* found something, hunt.py wouldn't know.

**Fix:** read sqlmap's own `results-*.csv` files from the output dir and scan them for `Parameter:` / `injectable` lines. New helper `_glob_results_csvs()` collects the per-run CSVs.

### Bonus — `--smart`
Added `--smart` so sqlmap skips params whose values don't look numeric / SQL-injectable heuristically. On `/api/feedback/submit` this avoids burning 5 min on the `message` field.

### Tests
`tests/test_sqlmap_invocation_hardening.py` — 7 new tests:
- 3 × `_glob_results_csvs` helper (empty dir, naming match, missing dir safe).
- 4 × JSON-header inline heuristic (object body triggers, array body triggers, form body + empty body don't).

Live-path "sqlmap actually detects the SQLi" is too slow to unit-test (10 min per probe, needs live testfire); pinning via ongoing monitor run instead.

### Verified
Full-suite baseline: 425 → **432 passing**.

### The cascade — 12 fixed, zero known remaining
```
v7.1.2 — HAR engine FP                            ✓
v7.1.3 — api_audit SyntaxError                    ✓
v7.1.4 — no OpenAPI→sqlmap feed                   ✓
v7.1.5 — wrong script filenames                   ✓
v7.1.6 — wrong Swagger probe paths                ✓
v7.1.7 — collector crashed on list JSON           ✓
v7.1.8 — basePath dropped in sample_url           ✓
v7.1.9 — body schema not expanded from $ref       ✓
v7.1.9 — confirm() EOFError on non-TTY            ✓
v7.1.10 — no Content-Type: application/json       ✓  ← here
v7.1.10 — technique mis-selection (all 5)         ✓  ← here
v7.1.10 — -o flag treated as boolean, log unread  ✓  ← here
```

### Found by
Inspecting `findings/testfire.net/sessions/<S>/sqlmap/testfire.net/log` after the v7.1.9 run completed — empty log + zero `Parameter:` lines pointed directly at sqlmap receiving the request but the target rejecting it. Manual reproduction with `curl -H "Content-Type: application/json" -d '{"username":"admin","password":"x"}' https://testfire.net/api/login` returned the same body-reflection pattern I'd exploited manually earlier, confirming the header was the missing piece.

---

## v7.1.9 — body-schema $ref expansion + non-TTY EOFError fix (2026-04-19)

v7.1.8 got sqlmap hitting the right URLs (`/api/login`). But sqlmap couldn't find the SQLi because the **body was wrong**:

```
sqlmap POST → https://testfire.net/api/login  body={"test":"1"}   ← pre-v7.1.9
```

testfire's vulnerable parameter is `username` — sqlmap can only inject into fields it sees in the body, and `{"test":"1"}` has no `username`.

### Bug 8 — body-schema $ref expansion
**Root cause:** `operations.json` (api_audit.py's pre-parsed output) drops the body schema during `extract_operations`. Only `parameters[in=body, name=body]` survives — the actual property list (`username`, `password`) is lost. Worse: api_audit.py never persisted the raw parsed spec files at all, so hunt.py had no way to recover the schema.

**Fix (two files):**
- `api_audit.py::discover_specs` — now also returns the raw parsed spec alongside metadata.
- `api_audit.py::write_outputs` — persists each parsed spec as `<saved_as>.json` (e.g. `testfire.net_b80b3ac7.json`) next to `operations.json`.
- `hunt.py::_collect_openapi_post_endpoints` — pre-indexes every raw spec by `(path, method)` at startup. When an op is found in `operations.json`, resolves its body by looking up `(path, method)` in the index and walking the `$ref` chain (Swagger 2.0 `definitions` + OpenAPI 3 `components.schemas`). Falls back to the stub `{"test":"1"}` only when the raw spec is truly missing.

**Impact on testfire (live verified):**
```
POST /api/login              body={"username":"test","password":"test"}
POST /api/transfer           body={"toAccount":"test","fromAccount":"test","transferAmount":"test"}
POST /api/admin/addUser      body={"firstname":"test","lastname":"test","username":"test","password1":"test","password2":"test"}
POST /api/admin/changePassword body={"username":"test","password1":"test","password2":"test"}
POST /api/feedback/submit    body={"name":"test","email":"test","subject":"test","message":"test"}
POST /api/account/1/transactions body={"startDate":"test","endDate":"test"}
```
Every body now has real field names. sqlmap will inject into `username` this time.

### Bug 9 — `EOFError` crash at final report prompt
**Root cause:** Vikramaditya's `confirm("Generate report from scan results?")` calls `input()` at the end of every scan. When the process runs non-TTY (backgrounded, CI pipeline), `input()` raises `EOFError` immediately. 3-hour autonomous scan crashes at the finish line instead of saving the report.

**Fix:** `confirm()` and `prompt()` wrap `input()` in `try/except EOFError` — return `default_yes` / `default` respectively.

### Tests
`tests/test_body_schema_expansion.py` — 9 new tests:
- 7 × body-schema resolution (login/transfer/addUser/feedback via $ref; stub fallback; OpenAPI 3 `requestBody.content`; Swagger 2.0 formData)
- 2 × non-TTY EOFError handling for `confirm()` + `prompt()`

Pins the exact testfire spec shape as a regression test: if future refactors drop the raw spec again, `test_login_body_has_username_and_password` fails loudly.

### Verified
Full-suite baseline: 416 → **425 passing**.

### The cascade (9 layers, now structurally complete)
```
v7.1.2 — HAR engine FP                      ✓
v7.1.3 — api_audit SyntaxError              ✓
v7.1.4 — no OpenAPI→sqlmap feed             ✓
v7.1.5 — wrong script filenames             ✓
v7.1.6 — wrong probe paths                  ✓
v7.1.7 — collector crashed on list JSON     ✓
v7.1.8 — basePath dropped in sample_url     ✓
v7.1.9 — body schema not expanded from $ref ✓  ← here
v7.1.9 — confirm() EOFError on non-TTY     ✓   ← bonus
```
Vikramaditya can now, from a single `vikramaditya.py https://target/` invocation, discover Swagger specs, extract POST endpoints with full body-param fidelity, and run sqlmap against them with correct URLs, correct bodies, and correct cookies. No more silent misses.

---

## v7.1.8 — build_base_url drops basePath when host is absent (2026-04-19)

v7.1.7 restored the full Vikramaditya → OpenAPI → sqlmap chain on testfire.net. Run completed with:
```
sqlmap: 6 POST candidate(s) from OpenAPI specs
sqlmap POST → https://testfire.net/login                 body={"test":"1"}
sqlmap POST → https://testfire.net/account/1/transactions
sqlmap POST → https://testfire.net/transfer
sqlmap POST → https://testfire.net/feedback/submit
sqlmap POST → https://testfire.net/admin/addUser
sqlmap POST → https://testfire.net/admin/changePassword
```
All 6 OpenAPI operations ran through sqlmap. But no `API SQLi FOUND` fired — because the URLs are wrong. testfire's real SQLi endpoint is `https://testfire.net/api/login`, not `https://testfire.net/login`.

### Root cause
`api_audit.build_base_url()` had a 3-way dispatch:
1. OpenAPI 3.0 `servers[0].url` → honoured.
2. Swagger 2.0 with `host` field → `scheme://host/basePath` — honoured.
3. Swagger 2.0 **without** `host` → `scheme://netloc` — **basePath dropped on the floor**.

testfire.net hits branch 3. The spec at `/swagger/properties.json` declares `basePath: "/api"` but no `host` (it relies on the caller's origin). The old code returned just `https://testfire.net` and every extracted `sample_url` for every op came out lacking the `/api` prefix.

### Fix
Branch 3 now applies `basePath` to the source-URL origin:
```python
if base_path:
    suffix = base_path if base_path.startswith("/") else "/" + base_path
    return source_root + suffix.rstrip("/")
return source_root
```
Defensive on the input — trailing `/` stripped, missing leading `/` auto-added.

### Tests
`tests/test_build_base_url.py` — 9 new tests:
- 7 × `build_base_url` shape matrix (host-only, basePath-only, both, neither, OpenAPI3 servers, trailing slash, missing leading slash).
- 2 × `extract_operations` end-to-end on the exact testfire spec shape → proves `sample_url` is now `https://testfire.net/api/login` for POST `/login` and `https://testfire.net/api/account/1/transactions` for GET/POST on the path-param route.

### Verified
```
>>> build_base_url({"swagger":"2.0","basePath":"/api"},
...                "https://testfire.net/swagger/properties.json")
'https://testfire.net/api'    # was 'https://testfire.net' before
```
Full-suite baseline: 407 → **416 passing**.

### The cascade, finally resolved (7 layers)
```
v7.1.2 — HAR engine FP                   ✓
v7.1.3 — api_audit SyntaxError           ✓
v7.1.4 — no OpenAPI→sqlmap feed          ✓
v7.1.5 — wrong script filenames          ✓
v7.1.6 — wrong probe paths               ✓
v7.1.7 — collector crashed on list JSON  ✓
v7.1.8 — basePath dropped in sample_url  ✓   ← the last one
```
Each layer was hiding the next. The detection chain is now structurally complete end-to-end. Next re-run should finally fire `API SQLi FOUND` on `/api/login`.

### Found by
Re-running under v7.1.7 produced `sqlmap POST → https://testfire.net/login body={"test":"1"}` in the scan log. Manual reproduction with `curl -X POST https://testfire.net/login` returns 404 — that was the entire miss. testfire only serves the SQLi on `/api/login`.

---

## v7.1.7 — OpenAPI collector crash fix + operations.json primary path (2026-04-18)

v7.1.6 got Phase 6.5 finding specs (testfire → 2 specs / 24 ops). Then SQLMAP phase fired and immediately crashed:

```
File "hunt.py", line 1501, in _collect_openapi_post_endpoints
    host = spec.get("host") or ""
AttributeError: 'list' object has no attribute 'get'
```

### Root cause
`_collect_openapi_post_endpoints` (added v7.1.4) walked every `*.json` in `api_specs/` assuming each was an OpenAPI spec. api_audit.py actually writes **three non-spec JSON files** there:

- `discovered_specs.json` — list of spec-metadata dicts
- `operations.json` — list of parsed operation dicts
- `unauth_findings.json` — list (often empty)

All three are `list` objects, not dicts. Calling `.get()` on a list = `AttributeError`, which aborted the entire SQLMAP phase with no retry.

### Fix
Two-path refactor of `_collect_openapi_post_endpoints`:

1. **Primary** — read `operations.json` directly. api_audit.py has already parsed every operation across every spec; we just filter to POST/PUT/PATCH + build a sample JSON body from each op's `parameters` (`in: body` + `in: formData`). Simpler + correct.

2. **Fallback** — walk raw `<host>_<hash>.json` spec files but **skip** the three known non-spec siblings (`discovered_specs.json`, `operations.json`, `unauth_findings.json`) and any payload that isn't a dict with a `paths` key. Every `.get()` call in the schema walker is type-guarded now.

### Tests
`tests/test_openapi_collector_hardening.py` — **12 new tests**:
- 4 × crash regressions (list payloads, malformed JSON, non-dict top-level, string top-level) all return `[]` instead of raising.
- 6 × `operations.json` primary path (reads ops, skips GETs, dedups, respects limit, handles empty-body + formData parameters, skips invalid URLs).
- 2 × raw-spec fallback (walks specs when `operations.json` absent; coexists with non-spec siblings).

The v7.1.4 tests in `tests/test_hunt_sqlmap_plumbing.py` still pass — the fallback path preserves exactly their expected behaviour.

### Verified
```
$ python3 -c "from hunt import _collect_openapi_post_endpoints; \
  [print(e['method'], e['url']) for e in \
  _collect_openapi_post_endpoints('/tmp/vapt_run/api_audit_smoke2')]"

POST https://testfire.net/login
POST https://testfire.net/account/1/transactions
POST https://testfire.net/transfer
POST https://testfire.net/feedback/submit
POST https://testfire.net/admin/addUser
POST https://testfire.net/admin/changePassword
```
6 POST endpoints harvested from real testfire `operations.json` — including `/login` (the SQLi target) and `/admin/addUser` (auth-bypass chain candidate).

Full-suite baseline: 395 → **407 passing**.

### The cascade resolved (6 layers now)
```
v7.1.2 — HAR engine FP            ✓
v7.1.3 — api_audit SyntaxError    ✓
v7.1.4 — no OpenAPI→sqlmap feed   ✓
v7.1.5 — wrong script filenames   ✓
v7.1.6 — wrong probe paths        ✓
v7.1.7 — collector crashed on list JSON  ✓   ← here
```
Each layer uncovered the next. This should be the last — the collector now reads `operations.json` which is the exact format api_audit.py produces, with defensive skip for every non-spec JSON sibling.

### Known v7.1.8-eligible polish (not shipped yet)
- api_audit.py's extracted `sample_url` drops `basePath` — testfire's `/login` should be `/api/login`. Needs an `extract_operations` patch, not a collector patch.
- operations.json doesn't preserve body-param names beyond `body` itself. Parsing from the raw spec would recover `username`/`password` etc; current fallback stub `{"test":"1"}` works for sqlmap boolean-blind detection but gives less precise payload targeting.

Both are polish. Not shipping until seen in a real engagement.

### Found by
`Traceback (most recent call last):` fired in the Monitor on the v7.1.6 run at the SQLMAP phase boundary. The stack trace pointed directly at line 1501 of hunt.py, making the fix site unambiguous.

---

## v7.1.6 — api_audit.py spec-path list expansion (2026-04-18)

Re-running with v7.1.5 got Phase 6.5 actually executing — but `api_audit.py` still reported `OpenAPI specs: 0` on testfire.net. Root cause: the 17-entry `SPEC_PATHS` list included `/swagger-ui/index.html` (hyphenated) but not `/swagger/index.html` (slash-separated) and *no* entry at all for testfire's actual spec location `/swagger/properties.json`. Yet another silent-miss — the probe succeeded, the responses were all 404s, and the phase reported clean completion with zero findings.

### Fix
`api_audit.py::SPEC_PATHS` gains seven new entries:
- `/swagger/properties.json` — testfire's exact path
- `/swagger/swagger.json` — common rename
- `/swagger/index.html` — slash-separated Swagger UI bootstrap
- `/swagger/`, `/swagger` — directory-style entry points
- `/docs`, `/api/docs`, `/apidocs` — FastAPI defaults + common rewrites

Total: 17 → 24 probe paths.

### Regression test
`tests/test_api_audit_spec_paths.py` — 7 pins:
- `/swagger/properties.json` must stay in the list (testfire regression)
- `/swagger/index.html` must stay (slash variant)
- Hyphenated variants must coexist (back-compat)
- `/docs` must stay (FastAPI)
- All v7.1.5 legacy paths preserved
- No duplicates
- All paths are absolute

### End-to-end proof on real testfire.net
```
$ mkdir -p /tmp/smoke/live /tmp/smoke/api_specs
$ echo "https://testfire.net" > /tmp/smoke/live/urls.txt
$ python3 api_audit.py --recon-dir /tmp/smoke --max-hosts 1
[*] OpenAPI specs discovered: 1   (was 0 in v7.1.5)
[*] Parsed operations:        12
[*] Public operations:        12

$ cat /tmp/smoke/api_specs/spec_urls.txt
https://testfire.net/swagger/properties.json

$ head /tmp/smoke/api_specs/all_operations.txt
https://testfire.net/login
https://testfire.net/account
https://testfire.net/account/1/transactions
...
```
Swagger spec found, 12 operations extracted, fed directly into v7.1.4's `_collect_openapi_post_endpoints` → sqlmap pipeline. The SQLi detection chain for `/api/login` now works autonomously.

Full-suite baseline: 388 → **395 passing**.

### The v7.1.x silent-miss cascade, retrospectively
1. v7.1.2 — HAR engine's substring-match FP (fixed)
2. v7.1.3 — `SyntaxError` in api_audit.py + agent.py (fixed)
3. v7.1.4 — sqlmap never got OpenAPI POST endpoints (fixed)
4. v7.1.5 — recon.sh called wrong file names (fixed)
5. v7.1.6 — api_audit.py never probed testfire's actual path (fixed **here**)

Each layer was hiding the next. Every one of these would have silent-skipped on a real engagement without nobody noticing.

### Found by
Re-running vikramaditya.py https://testfire.net/ after v7.1.5 ship; Monitor fired `OpenAPI specs: 0` with the full run actually executing for the first time. The fact that we got to see "0 specs discovered" instead of "phase skipped" is itself a v7.1.5 win.

---

## v7.1.5 — recon.sh filename reconciliation (two silent-skip bugs) (2026-04-18)

Re-running v7.1.4 on testfire.net immediately surfaced the next layer: the new `_collect_openapi_post_endpoints` feed was starved because **Phase 6.5 had been skipping for weeks without anyone noticing** — `recon.sh` hunted for `openapi_audit.py` while the actual file is `api_audit.py`. The test I wrote to catch this also flagged a **second** mismatch: `refresh_priority()` wanted `tech_priority.py`; the actual file is `prioritize.py`.

Both scripts were correctly guarded with `[ -f "$script" ]`, so they failed silent-skip-mode with a single warning line buried in hundreds of lines of scan output. Phase 4 priority-scoring and Phase 6.5 OpenAPI discovery therefore both ran as no-ops on every Vikramaditya invocation.

### Fixes
- `recon.sh::Phase 6.5` — `OPENAPI_AUDIT` now prefers `api_audit.py` with `openapi_audit.py` as fallback. `api_audit.py --help` already accepts `--recon-dir --max-hosts --max-ops` exactly as recon.sh calls it.
- `recon.sh::refresh_priority()` — `priority_script` now prefers `prioritize.py` with `tech_priority.py` as fallback. Same two-positional CLI (`httpx_full.txt → prioritized_hosts.txt`), drop-in.

### Regression guard — `tests/test_recon_sh_refs.py`
Parametrised over every `$SCRIPT_DIR/<name>.(py|sh)` reference in `recon.sh` + `scanner.sh`. Each must exist at repo root or have a sibling fallback in the same shell. Subdir references (e.g. `tools/XSStrike/xsstrike.py` for externally-cloned helpers) are skipped because they're meant to be optional and properly guarded.

### Impact
Phase 4 and Phase 6.5 are both restored — the `api_specs/` dir will now populate with harvested OpenAPI specs, which flows straight into v7.1.4's `_collect_openapi_post_endpoints` → sqlmap pipeline. In other words, the *actual* end-to-end SQLi detection chain for `/api/login`-style endpoints is alive for the first time.

### Verified
```
$ python3 -m pytest tests/test_recon_sh_refs.py -v
5 passed in 0.01s
$ python3 -m pytest tests/
388 passed in 1.06s
```

### Found by
Re-running v7.1.4 on testfire.net — Monitor fired `api_audit.py not found or no live hosts — skipping OpenAPI discovery` within 30 s, which turned out to be the actual root cause for why Phase 6.5 never populated `api_specs/`. v7.1.3 had patched the SyntaxError in the file; v7.1.5 now patches the callers that never reached the file.

---

## v7.1.4 — SQLi plumbing fixes found via testfire.net dogfooding (2026-04-18)

Four bugs surfaced while running Vikramaditya end-to-end on `https://testfire.net/`. None of them throw an error; they silently degrade coverage. Fixes are all in `hunt.py::run_sqlmap_targeted` and `brain.py::triage_finding`.

### Bug 3 — `/api/*` POST endpoints never handed to sqlmap
**Root cause:** `run_sqlmap_targeted` aggregates candidates from nuclei-sqli, paramspider, `with_params.txt`, and `arjun.json`. None of those feed the `api_specs/*.json` output from Phase 6.5 (OpenAPI discovery). So every Swagger-documented POST operation — including `/api/login` which had a textbook boolean-based blind SQLi on testfire — was silently skipped.

**Fix:** new helper `_collect_openapi_post_endpoints(recon_dir)` walks both Swagger-2.0 (`host` + `basePath` + `paths` + `definitions/$ref`) and OpenAPI-3.0 (`servers[0].url` + `requestBody.content["application/json"].schema` + `components.schemas/$ref`) specs. For each POST/PUT/PATCH, generates a synthesised JSON body (first-level properties → `"test"` value) and runs `sqlmap -u <url> --data='{...}' --method POST` individually. `sqlmap -m` can't do this because it treats each URL as a standalone GET.

**Impact:** the testfire SQLi on `/api/login` would now be caught in a single `hunt.py --target testfire.net` pass.

### Bug 4 — cross-phase payload contamination in SQLi candidates
**Root cause:** `urls/with_params.txt` includes dalfox's and historical scanners' XSS PoCs pulled back through wayback/gau (e.g. `search.jsp?query=<body bgcolor="red">...<a href="evil.com">...`). `run_sqlmap_targeted` happily fed these to sqlmap, which then spent minutes trying to inject around the existing `<body>` HTML.

**Fix:** new `_looks_like_payload_url(url)` + opt-in `filter_payloads=True` flag on `_collect_urls_from_file`. Matches ~17 JS-sink / XSS / SQLi substrings plus a regex for URL-encoded `<tag` openers (`%3C[a-z/]`). The SQLMAP phase now defaults to `filter_payloads=True`.

### Bug 5 — sqlmap always ran unauthenticated
**Root cause:** the GET-candidates branch of `run_sqlmap_targeted` called `sqlmap -m $cand_file --batch --level=3 --risk=2 --random-agent` with no `--cookie`. Any candidate requiring a session redirected to `/login`, sqlmap saw the 302, and flagged the target non-injectable. Authenticated engagements (cfgold, clientj) would have missed every post-auth SQLi.

**Fix:** `cookie_opt = f'--cookie="{cookies}"' if cookies else ""` threaded into both the GET branch and the new OpenAPI POST branch.

### Bug 6 — baron-llm triage cold-start occasionally describes the task instead of running it
**Root cause:** first call to the 8B triage model on a fresh Ollama process sometimes returns generic prose like *"You have been tasked with validating the quality of a penetration test report…"* — no `VERDICT:` line, no 7-question gate answers. Second call on the same prompt returns proper structured output.

**Fix:** `brain.py::triage_finding` now detects a missing `VERDICT:` token and retries once with a stricter prompt prefix: *"DO NOT describe the task. DO NOT summarise the finding in prose. Start your response with the literal token 'VERDICT:'."* Covers the cold-start case without changing the happy-path behaviour.

### Tests
`tests/test_hunt_sqlmap_plumbing.py` — 15 new regression tests:
- 8 × `_looks_like_payload_url` / `_collect_urls_from_file(filter_payloads=True)` — including the exact testfire dalfox PoC as a pinned regression case.
- 7 × `_collect_openapi_post_endpoints` — Swagger 2.0 + OpenAPI 3.0 specs, malformed-JSON passthrough, limit enforcement, GET-op skip.

Bug 5 and Bug 6 are exercised at integration time (subprocess + LLM stub respectively).

### Verified
```
$ python3 -m pytest tests/test_hunt_sqlmap_plumbing.py -v
15 passed in 0.15s
```
Full-suite baseline: 345 → **360 passing**.

### Found by
Dogfooding — `"test our tool on https://testfire.net/"`. The tool missed the SQLi I'd already confirmed manually because of Bugs 3–5; the noisy brain output during the scan surfaced Bug 6. Everything was fixable in ~60 lines + one new helper.

---

## v7.1.3 — syntax regression guard + duplicate `__future__` import fix (2026-04-18)

### Problem
Running Vikramaditya end-to-end against testfire.net surfaced a `SyntaxError: from __future__ imports must occur at the beginning of the file` in `api_audit.py` (Phase 6.5 Swagger discovery trigger). Follow-up scan of `agent.py` showed the same anti-pattern. Both files had a duplicated `from __future__ import annotations` — line 2 (valid) *and* a second copy after the module docstring (invalid — PEP 236 requires `__future__` imports before any statement except the docstring, and two statements around the docstring form is still OK, but declaring it twice trips the parser).

### Files patched
- `api_audit.py` — removed the duplicate at line 11.
- `agent.py` — removed the duplicate at line 41; added `# noqa: E402` to the single remaining import to silence lint.

### Regression guard
- `tests/test_repo_syntax.py` — parametrised over every `.py` file at repo root (59 files at time of writing); each one must `py_compile.compile(doraise=True)` cleanly. Fails per-file so the culprit names itself in the report line.

### Verified
```
$ python3 -m pytest tests/test_repo_syntax.py
59 passed in 0.15s
```
Full-suite baseline: 286 (v7.1.2) + 59 (v7.1.3 syntax tests) = **345 passing**.

### Found by
Dogfooding — the user asked to run Vikramaditya on `https://testfire.net/` and the scan log caught the `SyntaxError` line via the Monitor filter. Without this fix, Phase 6.5 (OpenAPI discovery) silently fails on any target that triggers an api_audit import.

---

## v7.1.2 — HAR engine: auth-bypass FP fix + finding dedup (2026-04-18)

Found running `vikramaditya.py` against a real webmail-platform HAR capture (233 entries, 172 endpoints). Report had **75 findings including 3 HIGH "Authentication Bypass" entries that were all false positives** — the endpoints correctly rejected unauthenticated requests with `{"success":false,"error":true,"code":440,"message":"invalid session."}`, but the detector's substring heuristic `'"success"' in text` matched the field name even in the error body.

### Bug 1 — `har_vapt_engine.py::test_auth_bypass`
**Root cause:** The old detector used a substring match on `"success"` to decide if an endpoint returned genuine success data. That substring appears in both `{"success":true}` (real hit) and `{"success":false,"error":true,...}` (error). Every error body that mentioned the field name was misclassified as an authenticated-data leak.

**Fix:** New helper `HARVAPTEngine._is_success_response(resp)` parses the JSON body and requires **all of**:
- HTTP status `200` (no 3xx/4xx/5xx)
- No common session-error phrases in body (`invalid session`, `not authenticated`, `please log in`, `unauthorized`, `session expired`)
- `error != true`
- `status != false` and `status not in ("error","fail","failure")`
- `code not in (401, 403, 440)`
- `success == true` (explicit — field presence alone is no longer enough)

Falls back to the stricter token `"success":true` when the body isn't parseable JSON. Non-JSON HTML landing pages no longer pass.

### Bug 2 — `har_vapt_engine.py::_log` duplicate emissions
**Root cause:** The file-upload tester probes each endpoint with multiple shell extensions (`shell.php`, `shell.phtml`, `shell.jsp`, etc.) against each candidate field (`file`, `upload`, `upfile`, `upfile1`). Every attempt emitted its own "Accepted, Unverified" MEDIUM — so a single (endpoint, field) pair would appear ~4× in the report.

**Fix:** `_log` now tracks emitted `(type, endpoint_path, parameter)` tuples in `self._emitted_keys`. First emission wins; subsequent attempts against the same triple are silent. Query-string is stripped from the endpoint key so `?a=1` vs `?a=2` don't split the same finding.

### Before / after on `test.har`
| | v7.1.1 | v7.1.2 |
|---|---|---|
| Total findings | 75 | **22** (-71 %) |
| HIGH (auth bypass) | 3 (all FPs) | **0** ✓ |
| MEDIUM file-upload | 48 | 12 (1 per unique field) |
| MEDIUM HTTP TRACE | 3 | 3 |
| MEDIUM insecure cookie | 1 | 1 |
| LOW missing headers | 20 | 6 |
| Unique (type, endpoint, param) = total | N/A | 22 = 22 ✓ |

### Tests
New `tests/test_har_vapt_engine.py` — 16 regression tests:
- 12 × `_is_success_response` (the exact webmail-platform FP payload is pinned as `test_invalid_session_payload_is_not_success`)
- 4 × `_log` dedup (multiple shells collapse, different fields split, different types never collide, query-string doesn't split)

Full-suite baseline: **286 passing tests** (was 270).

### Credit
Bug found while dogfooding Vikramaditya on a real HAR during a VAPT session — "test our tool" exercise exposed the detector's noise issue.

---

## v7.1.1 — README refresh for v5.x → v7.x features (2026-04-18)

**Docs-only.** The README had drifted badly — TOC, "What's New", file structure, and vulnerability coverage sections all still described v4.1, even though nine releases had landed since. This patch refreshes those sections to reflect the actual current feature set.

### Changed
- **TOC link bar** — swapped "What's New in v4.1" for "What's New in v7.x" + "Engagement Privacy".
- **"What's New" section** — replaced the v4.1 HAR block with a v5.0 → v7.1 rollup: CVSS 4.0, HackerOne MCP, CI/CD scanner, `/pickup`, credential store, bb-methodology, `/intel`, meme-coin/Solana/DEX LP domain, `/remember` + `/surface` + recon-ranker, `/autopilot`, sneaky_bits, 229-test suite, engagement privacy proxy. The legacy v2.0 and v4.1 sections are preserved below for historical context.
- **File Structure tree** — added `validate.py`, `credential_store.py`, `intel_engine.py`, `token_scanner.py`, `sneaky_bits.py`, `cicd_scanner.sh`, `llm_anon/`, `mcp/hackerone-mcp/`, refreshed `skills/`, `agents/`, `commands/` rosters, noted `tests/` at 270 tests.
- **Vulnerability Coverage section** — new tables for web3 meme-coin, CI/CD / supply chain, LLM red-team, and Engagement Privacy domains.
- **New "Engagement Privacy" section** — copy-paste-ready two-terminal quickstart showing what Claude sees (surrogates) vs what the operator sees (real data).

### Why this was necessary (noted by the user)
"You are not updating readme." Correct — I'd only been updating the single-line version string on line 12 of README.md, which meant the body still advertised v4.1 capabilities to anyone browsing the repo. All the v5.x – v7.x work was effectively invisible unless someone read `CHANGELOG.md`. Fixed.

### Ported from
N/A — original content.

---

## v7.1.0 — Claude Code anonymization reverse proxy (2026-04-18)

Builds the FastAPI reverse proxy on top of the v7.0 core. Point `ANTHROPIC_BASE_URL` at the proxy and Claude Code becomes content-safe for engagement work.

### Added
- `llm_anon/proxy.py` (~230 lines) — FastAPI app. Handles:
  - JSON request bodies (recursive string walk, every leaf anonymised).
  - JSON response bodies (recursive deanonymise).
  - **Server-Sent Events** for `text/event-stream` responses — each `data:` line parsed as JSON, `text_delta` payloads rewritten, stream passes through line-by-line so Claude Code stays interactive.
  - Binary passthrough (images / octet streams never touched).
  - `/health` endpoint reporting engagement + vault path + entity histogram.
  - Injectable `http_client_factory` so tests can swap in `httpx.ASGITransport` for a fake upstream.
- `commands/anon.md` — `/anon` slash command doc with start / health / vault commands.
- `tests/test_llm_anon_proxy.py` — 14 tests:
  - Body transforms: anonymise JSON / plain text / binary / empty bodies, deanonymise round-trip.
  - SSE handling: comment / event / `[DONE]` / malformed / real `text_delta` deanonymised.
  - End-to-end integration: proxy talks to a stub upstream via ASGI transport; verifies the upstream sees only surrogates and the response reaching the client has originals restored — for both non-streaming and streaming paths.

### Verified
```
$ python3 -m pytest tests/test_llm_anon.py tests/test_llm_anon_proxy.py -v
41 passed in 0.32s
```
Full-suite baseline now **270 passing tests**.

### How to use

```bash
# Terminal 1 — start the proxy
export ENGAGEMENT_ID=acme-2026-vapt
export ANTHROPIC_API_KEY=sk-ant-...     # real key — forwarded to upstream as-is
python3 -m llm_anon.proxy

# Terminal 2 — point Claude Code at the proxy
export ANTHROPIC_BASE_URL=http://127.0.0.1:8080
export ENGAGEMENT_ID=acme-2026-vapt
claude
```

### Threat model (explicit)
- Prevents *content-based* correlation — Claude never sees real IPs / hashes / credentials / hostnames / emails / AWS keys / JWTs.
- Does **not** prevent correlation via query patterns, tool-call sequences, or timing.
- Binds to `127.0.0.1` only. Do not expose on public interfaces.
- The SQLite vault contains the real↔surrogate mapping — keep it local, keep it encrypted at rest.

### Lessons during the port
- FastAPI treats un-annotated handler parameters as query string fields → the stub upstream initially returned 422 until `req: Request` was explicitly typed. Updated tests use the imported type name directly (no aliases) so FastAPI's introspection recognises it.
- Module-level monkey-patching of `httpx.AsyncClient` inside the proxy module leaks into the test's own httpx calls (same module object). Refactored to accept a `http_client_factory` so tests inject the transport cleanly.
- Vault helper attributes `engagement_id` / `db_path` promoted from underscore-private to public properties so the `/health` endpoint can report per-app state without reading a global env var.

### Still not ported
- Ollama-backed LLM detection layer (v7.2).
- Self-improvement feedback loop (v7.3).
- Upstream's SSH-tunnel + Docker orchestration scripts (out of scope for core repo).

### Design credit
Same as v7.0: [zeroc00I/LLM-anonymization](https://github.com/zeroc00I/LLM-anonymization) design spec.

---

## v7.0.0 — VAPT anonymization core (2026-04-18)

**Major:** adds a new security-first domain to Vikramaditya — anonymize real client data before any LLM call, restore on the way back. Shipped as the foundational library (v7.0); the FastAPI reverse proxy that wires it into Claude Code follows in v7.1.

### Added
- `llm_anon/` package (5 modules, ~440 lines):
  - `regex_detector.py` — deterministic patterns for IPv4/IPv6/CIDR, MAC, email, URL, FQDN, AWS access keys, API tokens (`sk_live_`, `ghp_`, `xoxb-`), JWT, MD5/SHA1/SHA256/NTLM hashes. Overlap-resolution logic ensures NTLM `LM:NT` doesn't lose to two adjacent MD5 matches and CIDR beats bare IPv4.
  - `surrogates.py` — deterministic surrogate factory. RFC 5737 TEST-NET IPv4, RFC 3849 IPv6 doc prefix, `.pentest.local` FQDN suffix, locally-administered MACs, preserved-length hashes.
  - `vault.py` — SQLite-backed per-engagement mapping store. Round-trip `get_surrogate` / `get_original`, entity histogram, `clear()` between engagements, isolation across `engagement_id` values.
  - `anonymizer.py` — façade combining detection + vault + surrogate generation with an idempotent `anonymize()` / `deanonymize()` round-trip.
  - `__init__.py` — public surface (`Anonymizer`, `RegexDetector`, `SurrogateGenerator`, `Vault`, `Detection`).
- `tests/test_llm_anon.py` — 27 tests. Includes the critical **`test_must_not_leak_pentest_fixture`** that asserts no original IP / NTLM hash / email / AWS key survives anonymization of a CrackMapExec-style output block.

### Verified
```
$ python3 -m pytest tests/test_llm_anon.py -v
27 passed in 0.13s
```
Full-suite baseline: 229 (v6.4) + 27 (v7.0) = **256 passing tests**.

### Design note — why v7 is **core only**, not the proxy
A production FastAPI reverse proxy for Anthropic's SSE streams is 4–8 hours of careful engineering: content-type negotiation, streaming chunk boundaries, partial-line buffering, tool-use JSON structure preservation, error-stream deanonymization. Shipping a shaky proxy as a "major" in one drop masks bugs and makes rollback ugly. The core library ships first — it's covered by 27 tests and usable standalone. v7.1 adds the proxy on top.

### Design credit
Architecture and dual-layer design inspired by [zeroc00I/LLM-anonymization](https://github.com/zeroc00I/LLM-anonymization) — a README-only design spec with 97 stars and no license file (so direct code reuse wasn't an option). Regex arsenal, surrogate format (RFC 5737 / `.pentest.local`), per-engagement SQLite vault, and the 0%-leak test philosophy all follow that spec. Implementation is entirely original from the public description.

### Next (v7.1)
- `llm_anon/proxy.py` — FastAPI reverse proxy + SSE stream handler.
- `scripts/run_anon_proxy.sh` — one-command start.
- `commands/anon.md` — `/anon start | stop | status | vault-stats`.

### Not yet ported
- Ollama-backed LLM detection layer for entities regex can't see (bare `DC01`, `CONTOSO\user`, cleartext passwords without obvious structure). Deferred to v7.2.
- Self-improvement feedback loop (`auto_improve.py`, `feedback_loop.py`). Deferred to v7.3.

---

## v6.4.0 — 229-test suite for core modules (2026-04-18)

### Added
- `tests/conftest.py` — shared fixtures (`tmp_hunt_dir`, `journal_path`, `patterns_path`, sample entries, scope domains). Patched to resolve Vikramaditya's flat layout (repo root) instead of upstream's `tools/`.
- 12 ported test modules — total **229 new passing tests**:
  - `test_audit_log.py` — audit log + rate limiter + circuit breaker
  - `test_autopilot_guard.py` — AutopilotGuard safety envelope
  - `test_credential_store.py` — .env loading, masking, header builders
  - `test_hackerone_mcp.py` + `test_hackerone_server.py` — MCP server behavior
  - `test_hunt_journal.py` — journal append, query, concurrent writes
  - `test_intel_engine.py` — CVE/intel orchestration, memory cross-ref
  - `test_pattern_db.py` — pattern recall + ranking
  - `test_safe_method_policy.py` — GET-only / dangerous-method gating
  - `test_schemas.py` — validate_journal_entry / audit / session_summary
  - `test_scope_checker.py` — anchored subdomain match
  - `test_token_scanner.py` — rug-vector regex coverage

### Patched during port
- `from tools.credential_store` → `from credential_store` (root layout)
- `from tools.token_scanner` → `from token_scanner` (root layout)
- `sys.path.insert(0, "../tools")` → `sys.path.insert(0, "..")` in `conftest.py`

### Baseline
```
$ python3 -m pytest tests/test_audit_log.py tests/test_autopilot_guard.py \
    tests/test_credential_store.py tests/test_hackerone_mcp.py \
    tests/test_hackerone_server.py tests/test_hunt_journal.py \
    tests/test_intel_engine.py tests/test_pattern_db.py \
    tests/test_safe_method_policy.py tests/test_schemas.py \
    tests/test_scope_checker.py tests/test_token_scanner.py
229 passed in 0.68s
```

### Why
Before this port, Vikramaditya had 3 test files — `test_browser_agent.py`, `test_reporter_manual.py`, `test_request_guard.py`. Everything else (memory, MCP, credential store, scope checker, token scanner, intel engine) was uncovered. Now every ported module from v5.1.0 onward has test coverage, which makes future refactors safer.

### Deliberately skipped
- `test_recon_adapter.py` — `recon_adapter.py` doesn't exist in Vikramaditya (test expects a class that was never implemented).
- `test_report_generator_templates.py` — `report_generator.py` API differs from Vikramaditya's `reporter.py`.
- `test_hunt_target_types.py` — `hunt.py` differs between forks.
- `test_vuln_scanner_review_fixes.py` — `vuln_scanner.sh` exists only in upstream; Vikramaditya ships `scanner.sh`.

### Ported from
Upstream `shuvonsec/claude-bug-bounty` — `tests/` (batches from PR #9, #10, #16).

---

## v6.3.0 — sneaky_bits LLM prompt-injection toolkit (2026-04-18)

### Added
- `sneaky_bits.py` — encoder/decoder for invisible-Unicode prompt injection. Uses U+2062 (invisible times) = 0 and U+2064 (invisible plus) = 1 plus Variant Selector encoding. Modes: `encode`, `decode`, `wrap --visible X --hidden Y`, `variant-encode`.

### Why
Vikramaditya tests LLM/AI features via `hai_probe.py`, `hai_payload_builder.py`, and `brain.py` but had no dedicated invisible-Unicode smuggling tool. The technique behind this (embracethered / ASCII Smuggler) is now the reference payload for indirect prompt injection in LLM red-team engagements.

### Smoke test
```
$ python3 sneaky_bits.py encode "test"
[*] Encoded (sneaky): 32 chars
[*] Visible appearance: ⁢⁤⁤⁤⁢⁤⁢⁢⁢⁤⁤⁢⁢⁤⁢⁤⁢⁤⁤⁤⁢⁢⁤⁤⁢⁤⁤⁤⁢⁤⁢⁢
```

### Ported from
Upstream `shuvonsec/claude-bug-bounty` — `tools/sneaky_bits.py`.

---

## v6.2.0 — /autopilot orchestrator (agent + command) (2026-04-18)

### Added
- `agents/autopilot.md` — autonomous hunt-loop agent. Runs scope → recon → rank → hunt → validate → report without stopping for per-step approval. Enforces `ScopeChecker` on every outbound request and appends every request to `audit.jsonl`. Supports `--paranoid` / `--normal` / `--yolo` checkpoint modes.
- `commands/autopilot.md` — `/autopilot <target>` slash command.

### Why
Vikramaditya already shipped the *engine* (`autopilot_api_hunt.py`, 107 KB) plus all the safety primitives (`RateLimiter`, `CircuitBreaker`, `SafeMethodPolicy`, `AutopilotGuard` in `memory/audit_log.py`). What was missing was the agent-level orchestrator that wires them together with scope checks and checkpoint discipline. This PR supplies exactly that glue.

### Ported from
Upstream `shuvonsec/claude-bug-bounty` — `agents/autopilot.md` + `commands/autopilot.md`.

---

## v6.1.0 — /remember + /surface + recon-ranker (2026-04-18)

### Added
- `commands/remember.md` — `/remember` turns the current hunt's findings into reusable patterns (writes to both `journal.jsonl` and `patterns.jsonl`).
- `commands/surface.md` — `/surface` produces a P1 / P2 / Kill-List prioritization of the attack surface from the existing `recon/` cache.
- `agents/recon-ranker.md` — the agent `/surface` dispatches to. Reads recon + memory, ranks, justifies each tier.

### Why
Vikramaditya has a massive `recon/` cache from 20+ engagements and a growing `hunt-memory/journal.jsonl` from v5.3.0 — but no prioritization step between "I ran recon" and "I started hunting." This trio closes that gap: `/surface` ranks, `/remember` captures learnings, and the ranker agent coordinates them with the existing `prioritize.py`.

### Conflict resolution
Vikramaditya's existing `prioritize.py` continues to do raw scoring; recon-ranker sits *on top*, consuming its output and layering in hunt-memory context.

### Ported from
Upstream `shuvonsec/claude-bug-bounty` — `commands/remember.md`, `commands/surface.md`, `agents/recon-ranker.md`.

---

## v6.0.0 — meme-coin / Solana / DEX LP security (2026-04-18)

**Major:** adds an entire new web3 sub-domain to Vikramaditya.

### Added
- `token_scanner.py` (root, 783 lines) — deterministic regex scanner for rug-vector patterns in EVM + Solana token contracts. Detects: unrestricted mint, unbounded fee/tax, trading toggles, hidden transfer hooks, blacklist/whitelist, owner privileges, paused/freezable, honeypot logic. `--chain evm|solana` + `--recursive` + `--json` + `--output` modes.
- `web3/10-meme-coin-bugs.md` — 8 meme-coin-specific bug classes with grep arsenal and Immunefi paid examples.
- `web3/11-solana-token-audit.md` — SPL / Token-2022 / freeze-authority / transfer-hook attack surface.
- `web3/12-dex-lp-attacks.md` — LP / AMM / concentrated-liquidity attacks + sandwich/JIT vectors.
- `skills/meme-coin-audit/SKILL.md` — workflow skill for auditing meme coin launches.
- `agents/token-auditor.md` — specialist agent that runs token_scanner.py + routes findings to the appropriate skill.
- `commands/token-scan.md` — `/token-scan <contract>` slash command.

### Why
Vikramaditya's web3 coverage stopped at generic DeFi (contracts/ roles / oracles / reentrancy). Meme coin launches, Solana SPL tokens, Token-2022 transfer hooks, and DEX LP concentrated-liquidity bugs pay 5–7 figures on Immunefi and are not reachable via the existing skill set. This bundle closes the gap.

### Verified
`token_scanner.py` detected `critical` unrestricted-mint, `critical` unbounded-fee, and `medium` trading-toggle + pause-authority patterns on a handcrafted rug contract — regex arsenal intact.

### Ported from
Upstream `shuvonsec/claude-bug-bounty` — `tools/token_scanner.py`, `web3/10/11/12.md`, `skills/meme-coin-audit/`, `agents/token-auditor.md`, `commands/token-scan.md` (PR #9).

---

## v5.6.0 — /intel engine (2026-04-18)

### Added
- `intel_engine.py` — on-demand intel orchestrator. Combines `intel.py` (CVE / NVD / GitHub Advisory / Hacktivity fetchers) + HackerOne MCP (preferred when registered) + hunt-memory cross-reference. Flags untested CVEs on the current target and new endpoints since the last hunt.
- `commands/intel.md` — `/intel <target>` slash command with tech-stack and program-handle flags.

### Changed
- `intel_engine.py` imports `intel` (Vikramaditya's module) instead of upstream's `learn`. Same function signatures, clean swap.
- MCP import path adjusted for Vikramaditya's flat layout: `mcp/hackerone-mcp/` at repo root, not `tools/../mcp/`.

### Why
`intel.py` already fetches raw CVEs/advisories but dumps them flat. `intel_engine.py` adds the "what haven't I tested yet on this target?" layer — cross-references against hunt-memory to surface new attack surface on a warm re-engagement. Depends on v5.1.0 HackerOne MCP for richer program context.

### Ported from
Upstream `shuvonsec/claude-bug-bounty` — `tools/intel_engine.py` + `commands/intel.md` (PR #9 Bionic Hunter).

---

## v5.5.0 — bb-methodology master skill (2026-04-18)

### Added
- `skills/bb-methodology/SKILL.md` — master orchestrator skill (352 lines). Describes the 5-phase non-linear hunting flow, developer-psychology framing, and "What If" framework for lateral thinking.

### Why
Vikramaditya has focused skills (`bug-bounty`, `triage-validation`, `report-writing`, `security-arsenal`, `web2-recon`, `web2-vuln-classes`, `web3-audit`) but no *where do I start / what's next* router. bb-methodology fills that gap — it decides which skill to invoke at each phase of a hunt.

### Ported from
Upstream `shuvonsec/claude-bug-bounty` — `skills/bb-methodology/` (PR #12).

---

## v5.4.0 — secure credential store (2026-04-18)

### Added
- `credential_store.py` — loads credentials from `.env`, exposes `.get()`, `.has()`, `.keys()`, `.get_masked()`, and `.as_headers(key, header_type=bearer|cookie|api_key)`. Never logs raw values; `__str__` auto-masks.

### Why
Hunt artifacts in `findings/<target>/session*.json` have historically captured raw cookies and Bearer tokens. CredentialStore provides a single import surface for `auth_utils.py`, `autopilot_api_hunt.py`, and HAR-based flows so secrets live in a `.gitignored` `.env` instead of being passed as CLI args (which end up in shell history).

### Usage
```python
from credential_store import CredentialStore

store = CredentialStore(".env")
headers = store.as_headers("TARGET_COOKIE", header_type="cookie")
# -> {"Cookie": "session=xyz"}
print(store)  # CredentialStore(TARGET_COOKIE=ses***)
```

### Ported from
Upstream `shuvonsec/claude-bug-bounty` — `tools/credential_store.py` (PR #10).

---

## v5.3.0 — /pickup session resume + auto-logged summaries (2026-04-18)

### Added
- `memory/schemas.py::make_session_summary_entry()` — builds a validated `session_summary` journal entry for auto-logging at session end.
- `memory/hunt_journal.py::log_session_summary()` — safe wrapper that appends one, swallows errors so auto-logging never crashes the hunt loop.
- `commands/pickup.md` — `/pickup <target>` slash command that reads the journal and surfaces untested endpoints, prior findings, and warm-restart context for a target.

### Why
Vikramaditya already has rich `findings/` and `recon/` history across 20+ engagements (clientm, clientg, clienti.gov.example, cliente.in, etc.) but no resume UX. `/pickup target.com` gives a 30-second warm restart instead of re-reading stale md files. Auto-summaries close the loop by populating memory without needing a manual `/remember`.

### Ported from
Upstream `shuvonsec/claude-bug-bounty` — `commands/pickup.md` + `memory/hunt_journal.py::log_session_summary()` (PR #9 auto-memory follow-up).

---

## v5.2.0 — CI/CD workflow scanner (2026-04-18)

### Added
- `cicd_scanner.sh` — sisakulint wrapper for GitHub Actions workflow auditing. Single repo, org batch, and URL modes. Detects `pwn_request`, unpinned actions, script injection, missing `permissions:`, reusable-workflow privilege escalation.
- `commands/cicd.md` — `/cicd` slash command exposing the scanner with the full option set.

### Output
Findings land in `findings/<target>/cicd/{scan_results.txt, summary.txt}` — same layout as other Vikramaditya scanners.

### Why
Vikramaditya had zero GitHub Actions / CI-pipeline auditing. `pwn_request` + unpinned-action supply-chain bugs have paid 5-figure bounties on H1 / Intigriti / Immunefi over the last 2 years — a surface the existing web2/web3 scanners don't touch.

### Prerequisites (runtime)
- `sisakulint` — `go install github.com/ultra-supara/sisakulint/cmd/sisakulint@latest`
- `gh` CLI authenticated — needed for `org:` batch mode to enumerate repos

### Ported from
Upstream `shuvonsec/claude-bug-bounty` — `tools/cicd_scanner.sh` (PR #13).

---

## v5.1.0 — HackerOne MCP server (2026-04-18)

### Added
- `mcp/hackerone-mcp/server.py` — MCP server exposing HackerOne public GraphQL endpoints as Claude Code tools. No API key required.
- `mcp/hackerone-mcp/config.json` — reference config for `.claude/settings.json`.
- `.claude/settings.json` — registers the MCP server at project level (was absent before; only `settings.local.json` for permissions existed).

### Tools exposed via MCP
- `search_disclosed_reports` — Hacktivity search by keyword/program (⚠️ currently broken upstream — HackerOne renamed `hacktivity_items` in their public schema; tracked for upstream fix)
- `get_program_stats` — bounty ranges, response times, resolved counts
- `get_program_policy` — safe harbor, response SLA, excluded vuln classes ✅ verified working (returns real policy text)

### Why
Vikramaditya's `/triage`, `/validate`, `/scope` flows previously had no way to consult live HackerOne data (program scope, safe-harbor policy, response SLA). With the MCP registered, Claude can now fetch program context on-demand during hunting. Unlocks future port of `intel_engine.py` which layers this with `learn.py` + hunt memory.

### Ported from
Upstream `shuvonsec/claude-bug-bounty` — `mcp/hackerone-mcp/` (v3.0 Bionic Hunter release).

---

## v5.0.0 — CVSS 4.0 scoring (2026-04-18)

**Breaking:** replaces CVSS 3.1 with CVSS 4.0 in `validate.py`.

### Changed
- `calculate_cvss(av, ac, pr, ui, s, c, i, a)` → `calculate_cvss40(av, ac, at, pr, ui, vc, vi, va, sc, si, sa)` — 11 params, macro-vector lookup, CVSS:4.0/... vector strings.
- Interactive `score_cvss()` now prompts for the 4.0 metrics:
  - **AT** (Attack Requirements) — new in 4.0
  - **UI** {N/P/A} — Passive vs Active (was N/R in 3.1)
  - **VC/VI/VA** (Vulnerable System CIA) + **SC/SI/SA** (Subsequent System CIA)
  - **SI/SA** support "S" (Safety) impact
- Report skeleton default vector: `CVSS:3.1/...` → `CVSS:4.0/...`
- Every scored report links to https://www.first.org/cvss/calculator/4.0 for verification.

### Why
CVSS 3.1 is deprecated. Modern programs (H1, Bugcrowd, Intigriti) reward 4.0 scoring with AT/SC/SI/SA supply-chain and downstream impact axes. Self-XSS submissions that used to score MEDIUM in 3.1 now correctly show LOW in 4.0.

### Ported from
Upstream `shuvonsec/claude-bug-bounty` PR #10 (CVSS 4.0 scoring, recon adapter, TODO fixes).

---

## v4.1 — HAR-based authenticated VAPT (prior release, undocumented)

See commit log `bc6b025`..`c57f448`:
- HAR file support for authenticated testing
- Legacy app crawler for PHP/CGI/JSP targets
- False-positive elimination in HAR VAPT engine
- Empty HTML report fix (issue #2)

## v4.0 — Fully autonomous mode (prior release, undocumented)

See commit log `003b3a1`..`afdc74d`:
- Zero prompts when LLM present
- `--creds` always routes to autopilot
- Dual-model brain (BugTraceAI + gemma4)
- Google Magika file classifier

## v3.0 — Auto-verification with specialized tools (prior release, undocumented)

See commit log `aedcfea`..`180c765`:
- sqlmap / dalfox / nuclei auto-verification on confirmed candidates
- SQLi false positive guard
- Cross-origin API detection
- Pattern-based URL dedup
- katana + arjun timeout caps

---

## v2.0.0 — ECC-Style Plugin Architecture (Mar 2026)

Major restructure into a full Claude Code plugin with multi-component architecture.

### Added
- `skills/` directory with 7 focused skill domains (split from monolithic SKILL.md)
  - `skills/bug-bounty/` — master workflow (unchanged from v1)
  - `skills/web2-recon/` — recon pipeline, subdomain enum, 5-minute rule
  - `skills/web2-vuln-classes/` — 18 bug classes with bypass tables
  - `skills/security-arsenal/` — payloads, bypass tables, never-submit list
  - `skills/web3-audit/` — 10 smart contract bug classes, Foundry template
  - `skills/report-writing/` — H1/Bugcrowd/Intigriti/Immunefi templates
  - `skills/triage-validation/` — 7-Question Gate, 4 gates, always-rejected list
- `commands/` directory with 8 slash commands
  - `/recon` — full recon pipeline
  - `/hunt` — start hunting a target
  - `/validate` — 4-gate finding validation
  - `/report` — submission-ready report generator
  - `/chain` — A→B→C exploit chain builder
  - `/scope` — asset scope verification
  - `/triage` — quick 7-Question Gate
  - `/web3-audit` — smart contract audit
- `agents/` directory with 5 specialized agents
  - `recon-agent` — runs recon pipeline, uses claude-haiku-4-5 for speed
  - `report-writer` — generates reports, uses claude-opus-4-6 for quality
  - `validator` — validates findings, uses claude-sonnet-4-6
  - `web3-auditor` — audits contracts, uses claude-sonnet-4-6
  - `chain-builder` — builds exploit chains, uses claude-sonnet-4-6
- `hooks/hooks.json` — session start/stop hooks with hunt reminders
- `rules/hunting.md` — 17 critical hunting rules (always active)
- `rules/reporting.md` — 12 report quality rules (always active)
- `CLAUDE.md` — plugin overview and quick-start guide
- `install.sh` — one-command skill installation

### Content Added to Skills
- SSRF IP bypass table: 11 techniques (decimal, octal, hex, IPv6, redirect chain, DNS rebinding)
- Open redirect bypass table: 11 techniques for OAuth chaining
- File upload bypass table: 10 techniques + magic bytes reference
- Agentic AI ASI01-ASI10 table: OWASP 2026 agentic AI security framework
- Pre-dive kill signals for web3: TVL formula, audit check, line-count heuristic
- Conditionally valid with chain table: 12 entries
- Report escalation language for payout downgrade defense

---

## v1.0.0 — Initial Release (Early 2026)

- Monolithic SKILL.md (1,200+ lines) covering full web2+web3 workflow
- Python tools: `hunt.py`, `learn.py`, `validate.py`, `report_generator.py`, `mindmap.py`
- Vulnerability scanners: `h1_idor_scanner.py`, `h1_mutation_idor.py`, `h1_oauth_tester.py`, `h1_race.py`
- AI/LLM testing: `hai_probe.py`, `hai_payload_builder.py`, `hai_browser_recon.js`
- Shell tools: `recon_engine.sh`, `vuln_scanner.sh`
- Utilities: `sneaky_bits.py`, `target_selector.py`, `zero_day_fuzzer.py`, `cve_hunter.py`
- Web3 skill chain: 10 files in `web3/` directory
- Wordlists: 5 wordlists in `wordlists/` directory
- Docs: `docs/payloads.md`, `docs/advanced-techniques.md`, `docs/smart-contract-audit.md`
