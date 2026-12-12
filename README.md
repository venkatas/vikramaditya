# Vikramaditya

Evidence-first vulnerability assessment for authorized infrastructure, web, and API engagements.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](requirements.txt)
[![Tests](https://img.shields.io/badge/tests-pytest-blue.svg)](#testing)
[![Changelog](https://img.shields.io/badge/releases-changelog-green.svg)](CHANGELOG.md)

Run recon and vulnerability checks, optionally add AI analysis, and produce Burp-style HTML/Markdown reports. Every session keeps raw evidence, classified findings, and recorded coverage limits.

> **Test only with written authorization.** An exact hostname does not authorize its subdomains, redirects, third-party services, or cloud accounts. A completed scan is not proof a target is secure.

[Quick start](#quick-start) · [Workflows](#choose-your-workflow) · [Scope](#scope-and-coverage) · [OPSEC](#opsec-and-rate-limits) · [Results](#reports-and-results) · [Troubleshooting](#troubleshooting) · [Development](#development)

## Quick start

### 1. Install (macOS)

`setup.sh` targets macOS (Xcode CLT, Homebrew, Go, pip). It creates `.venv`, installs Python requirements, and provisions isolated Prowler/PrincipalMapper environments.

```bash
git clone https://github.com/venkatas/vikramaditya.git
cd vikramaditya
bash setup.sh
source .venv/bin/activate
```

<details>
<summary>Linux: manual setup</summary>

`setup.sh` is not a Linux bootstrap. Create a Python environment and install the external tools your selected phases need — Python dependencies alone do not provide full coverage. See [requirements.txt](requirements.txt) and the tool lists in [setup.sh](setup.sh).

```bash
python3 -m venv .venv && source .venv/bin/activate
python3 -m pip install -r requirements.txt
```
</details>

### 2. Check readiness

```bash
python3 -m pip check
python3 hunt.py --status
python3 hunt.py --help
```

An installed binary does not mean its phase can run; review missing/unusable capabilities first ([troubleshooting](#troubleshooting)).

### 3. Run an exact-host, tools-only assessment

```bash
python3 hunt.py --target example.com --full --scope-lock --no-brain
```

Active assessment. Excludes `www.example.com` and other subdomains. `--full` selects the phase checklist, not exhaustive coverage; `--no-brain` skips model inference. To add AI, [configure a backend](docs/ai-configuration.md) and omit `--no-brain`.

## Choose your workflow

| Task | Entry point | Details |
|:--|:--|:--|
| Infrastructure assessment (FQDN, IP, CIDR) | `hunt.py` | [Common commands](#common-commands) |
| Fingerprint a target, select an engine | `vikramaditya.py` | [Launcher](#launcher) |
| Authenticated API assessment (tokens, creds, MFA) | `autopilot_api_hunt.py` | [API/MFA guide](docs/specialist-workflows.md#api-and-mfa-authentication) |
| Analyze/replay a captured browser session | `har_vapt.py` / `har_vapt_engine.py` | [HAR guide](docs/specialist-workflows.md#har-based-testing) |
| Separately authorized AWS account assessment | `python3 -m whitebox.cloud_hunt` | [AWS guide](docs/specialist-workflows.md#aws-whitebox-assessments) |

Scope/safety controls differ per entry point — the exact-host controls below are not a general sandbox for API, HAR, cloud, or AI actions.

### Common commands

```bash
# Resume a session (recon completion markers can be reused)
python3 hunt.py --target example.com --resume SESSION_ID --full --scope-lock --no-brain

# Reuse recon without rerunning it
python3 hunt.py --target example.com --resume SESSION_ID --scan-only --full --scope-lock --no-brain

# Explicitly authorized host list (implies scope lock)
python3 hunt.py --target example.com --targets-file authorized-hosts.txt --full --no-brain

# Explicitly authorized subnet
python3 hunt.py --target 192.168.1.0/24 --full --no-brain
```

- `--resume` reuses session data but does not skip every completed non-recon phase; failed phases re-run. Use `--skip` only for work actually performed.
- Failed archive/crawler/port-scan attempts keep diagnostics and partial evidence but write no completion marker; resume retries them rather than trusting partial files.

### Launcher

```bash
python3 vikramaditya.py example.com --scope-lock
python3 vikramaditya.py https://app.example.com --scope-lock --creds "user:password"
```

The launcher picks autonomous routing only when the configured Ollama daemon is reachable with an installed model; otherwise it uses interactive routing and disables launcher AI. In autonomous mode, missing `--creds` means unauthenticated, not a prompt. It accepts `--scope-lock`/`--no-scope-lock` and forwards the choice — **do not assume a bare run is locked.** Treat command-line credentials as sensitive (shell history, process listings).

## Scope and coverage

### Authorized surface

- With `--scope-lock`, `example.com` does **not** include `www.example.com`, other subdomains, or hosts reached via redirect. Non-default active web ports need explicit authorization.
- Multi-host engagements use a host list (`example.com`, `www.example.com`, `api.example.com:8443` — one per line). `--target` then supplies only the session label; hosts missing from the list are not authorized.
- Certificate SANs and archive discoveries are passive evidence, never execution scope. Missing/empty scope authority fails closed on guarded scan-only/resume paths.

### Coverage limits

| Path | Behavior under lock |
|:--|:--|
| Crawling / HTTP probes | Destinations and redirects checked before requests; discovered links cannot authorize another host. |
| Nuclei | Locked runs append `-dr` — **all** redirects disabled, including same-authority. Redirect-dependent templates have partial coverage; conflicting config fails closed. |
| Browser work | Guarded Playwright only (no unrestricted Gowitness/LLM navigation); off-scope resources blocked; fails closed if interception is unavailable. |
| Form / parameter discovery | POST form fetching is static scoped HTTP (no JS rendering). Arjun GET/POST probes use the bundled small wordlist; POST uses one worker, 6s delay, 5-URL cap (`ARJUN_POST_MAX_URLS=0` removes the cap). Caps/failures stay visible coverage gaps. |

`--full` never enables destructive, discovered-credential, or unsafe-browser opt-ins. Ctrl-C/timeouts tear down owned subprocess groups; interrupted artifacts are not completion.

- SQLmap does not repeat a POST discovery attempt within one invocation; a later invocation may retry. Failure never writes a success marker.
- `brain/scan_plan.sh` is saved for manual review, never auto-run. Inspect scope and actions before executing.
- Guarded browser backend needs context-level HTTP + WebSocket interception:

```bash
python3 -m pip install playwright && python3 -m playwright install chromium
```

## OPSEC and rate limits

Scans are throttled by default. Every nuclei invocation is capped at **10 requests/sec, 5 concurrent** (`-rate-limit 10 -c 5`). After a watchdog-detected WAF block (TARGET BLOCKED), the tool polls the target every 30s for up to 600s to confirm the block lifted before continuing dependent phases — post-block phases no longer report false "unreachable / 0 findings". Port scans sanity-check control ports (64999/64998/64997): if a handshake-completing middlebox answers, `open_ports.txt` is marked UNVERIFIED (`ports/artifact_warning.txt` + recorded recon gap). `.git` exposure is detected by body signature even when the server sends no Content-Type.

Knobs for authorized louder/quieter phases:

| Variable | Default | Effect |
|:--|:--|:--|
| `THREADS_OVERRIDE` | 50 | ffuf worker threads |
| `RATE_LIMIT_OVERRIDE` | 150 | ffuf requests/sec |
| `FFUF_MAXTIME` | 300 | ffuf wall-clock cap (seconds) |
| `VIK_NUCLEI_RATE` | 10 | nuclei requests/sec |
| `VIK_NUCLEI_CONC` | 5 | nuclei template concurrency |
| `VIK_SCAN_TIMEOUT` / `VIK_CMS_NUCLEI_TIMEOUT` / `VIK_CMS_HOST_TIMEOUT` / `VIK_RCE_NUCLEI_TIMEOUT` / `VIK_RCE_CVE_TIMEOUT` | per phase | Phase wall-clock caps |
| `ARJUN_POST_MAX_URLS` | 5 | POST discovery URL cap (0 = unlimited) |

**Sensitive production targets:** the ffuf defaults (50 threads / 150 r/s) are the loudest phase. Launch with a quiet profile, e.g.:

```bash
THREADS_OVERRIDE=8 RATE_LIMIT_OVERRIDE=6 FFUF_MAXTIME=900 \
  python3 hunt.py --target example.com --full --scope-lock --no-brain
```

## Reports and results

Review evidence and coverage before delivering. HTML/Markdown may contain classified findings, config observations, and unconfirmed context — not interchangeable. Counts use supported parsers and classification/proof gates (never raw lines, file counts, or model prose); exact duplicates are removed; `classified_findings` includes config observations and is **not** an exploitation-confirmed count. Unavailable scores display `N/A`.

### Session artifacts

```text
recon/<target>/sessions/<id>/
├── scope/allow.txt          # Exact-host authority, when applicable
├── live/ urls/ params/      # Probes, URL corpus, forms/Arjun discovery
├── screenshots/             # Guarded pages, blocked-request records
├── exposure/                # Config-path probes (incl. .git signature hits)
├── ports/                   # open_ports.txt + artifact_warning.txt on middlebox
└── brain/                   # Optional analysis, review-only scan plan

findings/<target>/sessions/<id>/
├── phase_manifest.json  coverage.json  coverage_degraded.json
└── manual_review/coverage_gaps.txt

reports/<target>/sessions/<id>/
└── vapt_report.html  vapt_report.md
```

Artifact presence depends on phases/backend used. Regenerating a report does not refresh evidence.

### Assessment status

Failed, aborted, or degraded coverage produces **INCONCLUSIVE** (gaps retained on resume or found in sibling recon artifacts). Report rendering uses coverage available at render time; a later report-generation failure also makes the final CLI result inconclusive.

| Exit code | Meaning (synchronous / bounded autonomous pipeline) |
|:--|:--|
| `0` | No recorded failure or coverage gap — not proof of a vulnerability-free target |
| `2` | Inconclusive; inspect coverage artifacts |
| `130` | SIGINT; partial artifacts are not completion |

Other point-tool modes and usage errors can differ. Existing malformed/unreadable coverage is an integrity failure, not an empty result; atomic repairs retain corrupt bytes in `.corrupt.<sha256>` backups.

### Regenerate or export

```bash
python3 reporter.py findings/example.com/sessions/SESSION_ID/ \
    --client "Acme Corp" --consultant "Your Name"

python3 saf_export.py findings/example.com/sessions/SESSION_ID/ -o report.sarif   # SARIF default
```

PDF conversion is attempted when `wkhtmltopdf` is available; check its outcome separately. HDF/ASFF need MITRE SAF ([export formats](docs/saf-export.md)).

## AI configuration

Optional. Backends: Ollama, MLX, MLX-VLM server, Anthropic, OpenAI, xAI, Gemini. Provider availability, model selection, and launcher routing are separate concerns.

- Per-machine `~/.config/vikramaditya/brain.env` **overrides inherited environment** for allowlisted keys. `BRAIN_ENV_FILE` selects another file; `BRAIN_ENV_NOLOAD=1` bypasses it. Inspect startup messages instead of assuming an assignment took effect.
- [AI configuration guide](docs/ai-configuration.md): backend connections, MLX-VLM example, Ollama role pins, strict-pin failures, fallback behavior, benchmark limitations. No repository-wide best-model guarantee.

Model output is not vulnerability evidence. Review generated actions/findings; send engagement data only to approved providers. The optional privacy proxy is best-effort redaction, **not** a confidentiality boundary ([limitations](docs/specialist-workflows.md#engagement-privacy-proxy)).

## Troubleshooting

| Symptom | What to check |
|:--|:--|
| Report says `INCONCLUSIVE` / exit `2` | `phase_manifest.json`, `coverage.json`, `coverage_degraded.json`, `manual_review/coverage_gaps.txt`; fix the recorded limitation before trusting a negative result. |
| Apex redirects to `www`, coverage partial | Separate scope entries. Add `www` only if explicitly authorized. |
| HTTPX / DNSX / Nuclei / Katana installed but unusable | `python3 tool_resolution.py <tool>` — a shadowing/crashing binary is not operational coverage. |
| GF output has errors instead of URLs | Require tomnomnom's matcher, not the GoFrame CLI; inspect `urls/gf/diagnostics/`. |
| Browser phase unavailable | Install Playwright/Chromium; confirm interception support. |
| AI slow / unexpected backend | `brain.env` precedence + startup messages; use `--no-brain` for tools-only work. |
| AWS checks fail despite domain allowlist | Domain filtering is not account authorization; check audit-role permissions and regions ([AWS guide](docs/specialist-workflows.md#aws-whitebox-assessments)). |
| Port data looks wrong (every port "open") | Middlebox suspected — check `ports/artifact_warning.txt`; the tool already flags it and records a recon gap. |
| `.git` exposure and report mismatch | Detection lives in `recon/.../exposure/config_files.txt` (`git-head-sig` / `git-config-sig`) and is auto-promoted to `findings/.../exposure/git_exposure.txt` (report finding "Exposed Git Repository"); check both when a report shows zero. |
| Scan blocked mid-run by WAF | Tool polls for block lift (≤600s). If it reports the block did not lift, later phases may be false negatives — resume after the window. |

## Architecture

| Component | Responsibility |
|:--|:--|
| [hunt.py](hunt.py) | Infrastructure phase orchestration, session lifecycle, block-lift retry |
| [vikramaditya.py](vikramaditya.py) | Fingerprinting, engine routing, point-tool CLI |
| [recon.sh](recon.sh) / [scanner.sh](scanner.sh) | Recon and vuln-scanning pipelines |
| [brain.py](brain.py) / [brain_scanner.py](brain_scanner.py) | Optional AI analysis and active code generation |
| [scoped_http.py](scoped_http.py) / [scoped_browser.py](scoped_browser.py) / [nuclei_scope.py](nuclei_scope.py) | Guarded network paths, scope coverage recording |
| [tool_resolution.py](tool_resolution.py) / [tool_runtime.sh](tool_runtime.sh) | Executable identity, health checks, runtime pins |
| [phase_manifest.py](phase_manifest.py) / [reporter.py](reporter.py) | Phase/coverage aggregation, report generation |
| [scripts/leak_guard.py](scripts/leak_guard.py) | Client-identifier scrubbing gate (pre-commit + CI) |

Infrastructure checks: injection probes, CVE/template checks, exposure/config checks, selected framework checks — subject to installed tools and phase selection. Supported detector outputs still require operator validation.

## Documentation and integrations

| Guide | Contents |
|:--|:--|
| [AI configuration](docs/ai-configuration.md) | Providers, model pins, precedence, benchmarking |
| [Specialist workflows](docs/specialist-workflows.md) | API/MFA, HAR, AWS, privacy proxy |
| [Recon enrichment](docs/recon-enrichment.md) | uncover, tlsx, waymore, xnLinkFinder opt-ins |
| [CATS](docs/cats.md) / [Hadrian](templates/hadrian/README.md) | OpenAPI fuzzing, role-based API authz checks |
| [Supply-chain & evidence](docs/gitleaks-syft-bagit.md) | Gitleaks SARIF, Syft SBOM, BagIt packs |
| [SARIF / HDF / ASFF](docs/saf-export.md) | Machine-readable exports |
| [MCP facade & session cache](docs/hexstrike-patterns.md) | Narrow opt-in integrations |
| [Web3 references](web3/README.md) | Manual audit material; `token_scanner.py` is source-regex heuristics, not bytecode/on-chain analysis |
| [Changelog](CHANGELOG.md) | Release history |

Other helpers: [CI/CD checks](cicd_scanner.sh), [email posture](email_audit.py), [lifecycle metadata](eol_check.py). Lifecycle `unknown`/`no_data` or a versionless inference does not establish support for a deployed version; retain the embedded endoflife.date attribution when redistributing. Optional integrations have separate prerequisites — `--full` does not enable every module.

## Development

- **Leak guard:** never commit client identifiers (domains, hostnames, IPs, secrets) — code comments, test fixtures, and commit messages included. `python3 scripts/leak_guard.py --range <git-range>` checks a change set against the local-only blocklist `~/.config/vikramaditya/leak_blocklist.txt` (CI supplies it via the `LEAK_BLOCKLIST_CONTENT` secret). Fresh clones have no blocklist and fail closed; `LEAK_GUARD_ALLOW_NO_BLOCKLIST=1` overrides (logged).
- Keep docs aligned with CLI/default changes; add focused regressions for changed behavior; preserve user-local config; never include engagement secrets or live client results in examples.

### Testing

```bash
source .venv/bin/activate && python3 -m pip install -r requirements.txt pytest

# Focused scope/runtime/reporting regressions (fixtures/local servers)
PYTHONDONTWRITEBYTECODE=1 BRAIN_ENV_NOLOAD=1 python3 -m pytest -q -rs -p no:cacheprovider \
    tests/test_scoped_http_redirects.py tests/test_recon_active_scope.py \
    tests/test_scoped_browser.py tests/test_nuclei_scope_guard.py \
    tests/test_tool_resolution.py tests/test_gf_resolution.py \
    tests/test_scoped_form_discovery.py tests/test_arjun_runtime_contract.py \
    tests/test_artifact_finding_count.py tests/test_reporter_exact_duplicates.py \
    tests/test_assessment_status_consistency.py tests/test_phase_manifest_coverage.py \
    tests/test_assessment_finalization.py tests/test_autonomous_assessment_status.py \
    tests/test_watched_command_accounting.py tests/test_no_brain_browser_policy.py \
    tests/test_discovery_feedback.py tests/test_hunt_discovery_feedback.py \
    tests/test_recon_failure_completion.py tests/test_cve_fallback_and_nested_coverage.py \
    tests/test_post_and_discovery_regressions.py tests/test_pipeline_and_phase_status.py \
    tests/test_report_accuracy_regressions.py tests/test_coverage_integrity_regressions.py \
    tests/test_secret_phase_activity.py tests/test_fixes_20261208.py \
    tests/test_interrupt_cleanup.py
```

Native controls require usable Nuclei and Playwright/Chromium; review skips with `-rs`. An installed but unusable backend may fail instead of skipping.

Full suite, in a configured development environment:

```bash
env -u BRAIN_ENV_NOLOAD PYTHONDONTWRITEBYTECODE=1 BRAIN_ENV_FILE=/dev/null WHITEBOX_SMOKE=0 \
    python3 -m pytest -q -rs -p no:cacheprovider tests/
```

Use your current checkout/environment output as the test result; this README does not publish a fixed passing-test count.

## Responsible use and support

Obtain written authorization, use dedicated test accounts where possible, follow the agreed scope and disclosure process, and protect HAR files, tokens, findings, and raw evidence per the engagement's encryption/retention requirements.

This tool is not a certification of OWASP, NIST, or CERT-In coverage. The operator owns methodology selection, evidence validation, untested-control reporting, client sign-off, and remediation retesting.

MIT license: [LICENSE](LICENSE). Bugs/contributions: [GitHub issues and pull requests](https://github.com/venkatas/vikramaditya/issues). Contact: [venkat.9099@gmail.com](mailto:venkat.9099@gmail.com). Authorized testing only; developers assume no liability for misuse.

Inspired by [claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty).