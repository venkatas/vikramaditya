#!/bin/bash
# =============================================================================
# Enhanced Recon Engine v2 — Batch-Aware with Tech CVE Prioritization
#
# Usage: ./recon_engine.sh <target-domain> [--quick]
#
# What's new vs v1:
#   • Subdomains processed in batches of 10 — never overwhelms tools
#   • httpx tech-detect runs per batch; results fed to tech_priority.py
#   • Outputs a CVE-prioritized host list for the scanner
#   • amass timeout raised to 10 minutes (600s)
#   • Added: katana crawl, dnsx resolution, assetfinder, waybackurls
#   • Added: whatweb fingerprinting on high-priority hosts
#   • Added: subzy subdomain takeover pre-check
#   • Added: trufflehog / gitleaks pass on JS files
# =============================================================================

set -uo pipefail

# ── Colours ──────────────────────────────────────────────────────────────────
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
NC='\033[0m'

log_ok()    { echo -e "${GREEN}[$(ts)] [+]${NC} $1"; }
log_err()   { echo -e "${RED}[$(ts)] [-]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[$(ts)] [!]${NC} $1"; }
log_info()  { echo -e "${CYAN}[$(ts)] [*]${NC} $1"; }
log_step()  { echo -e "    ${CYAN}[$(ts)] [>]${NC} $1"; }
log_done()  { echo -e "    ${GREEN}[$(ts)] [✓]${NC} $1"; }
log_crit()  { echo -e "    ${MAGENTA}${BOLD}[$(ts)] [CRITICAL]${NC} $1"; }
ts()        { date '+%Y-%m-%d %H:%M:%S'; }

# ── Config ────────────────────────────────────────────────────────────────────
usage() {
    echo "Usage: $0 <target-domain> [--quick] [--resume]" >&2
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

TARGET="${1:-}"
if [ -z "$TARGET" ]; then
    usage
    exit 1
fi

QUICK_MODE=""
RESUME_MODE=""
for arg in "${@:2}"; do
    case "$arg" in
        --quick)  QUICK_MODE="--quick" ;;
        --resume) RESUME_MODE="1" ;;
    esac
done
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$SCRIPT_DIR"
RECON_DIR="${RECON_OUT_DIR:-$BASE_DIR/recon/$TARGET}"
SESSION_ID="${RECON_SESSION_ID:-}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

# Prefer ProjectDiscovery httpx (~/go/bin) over Python httpx (/opt/homebrew/bin).
# v9.2.0 (P0-4) — explicit absolute-path resolution so we never accidentally
# invoke `python -m httpx` (the unrelated HTTP client CLI which silently
# returns 0 live hosts because its arg surface is different from
# projectdiscovery/httpx). Brew's /opt/homebrew/bin/httpx is the Python one
# on most macs, while ~/go/bin/httpx is the ProjectDiscovery one.
export PATH="$PATH:$HOME/go/bin:/opt/homebrew/bin:/usr/local/bin"
. "$SCRIPT_DIR/tool_runtime.sh"

# Resolve an absolute path to the *ProjectDiscovery* httpx (its banner
# contains "projectdiscovery" — Python httpx --help does not). Falls back
# to the bare `httpx` token if no PD binary is found anywhere, so existing
# CI without PD installed still produces a clear error from PATH.
# httpx_healthy <bin> — bounded, exit-code-aware SEMANTIC health check.
# Returns 0 ONLY for a genuinely working ProjectDiscovery httpx: `-version`
# must exit 0 within the timeout, print the "projectdiscovery" banner, and NOT
# be the unrelated Python `httpx` CLI. Rejects nonzero exit, timeout (rc=124),
# segfault (rc=139), empty output, and python-httpx. This is the single gate
# both binary selection and the Phase-3 probe key on — presence is not health.
httpx_healthy() {
    local bin="$1" out rc
    [ -n "$bin" ] || return 1
    out=$(timeout 20 "$bin" -version 2>&1); rc=$?
    [ "$rc" -eq 0 ] || return 1                                  # nonzero / 124 timeout / 139 segfault
    printf '%s' "$out" | grep -qi "python-httpx" && return 1     # the wrong (Python) httpx
    printf '%s' "$out" | grep -qi "projectdiscovery" || return 1 # PD banner required
    return 0
}

_resolve_pd_httpx() {
    local cand
    for cand in \
        "${VIK_HTTPX_BIN:-}" \
        "$HOME/go/bin/httpx" \
        "/opt/homebrew/opt/httpx/bin/httpx" \
        "/usr/local/opt/httpx/bin/httpx" \
        "/opt/homebrew/bin/httpx" \
        "/usr/local/bin/httpx" \
        "$(command -v httpx 2>/dev/null)"; do
        [ -z "$cand" ] && continue
        [ -x "$cand" ] || continue
        if httpx_healthy "$cand"; then
            echo "$cand"; return 0
        fi
    done
    # Worst case: emit the raw token; the actual httpx invocation will fail
    # loudly enough that the operator can install PD httpx from the message.
    echo "httpx"
    return 1
}
HTTPX_BIN="$(_resolve_pd_httpx || true)"
# HTTPX_HEALTHY is the fail-closed signal the Phase-3 gate and the .probe.done
# marker guard both consult. 1 only when the resolved binary passes the bounded
# semantic health check; 0 otherwise (missing / crashing / hanging / python httpx).
if httpx_healthy "$HTTPX_BIN"; then
    HTTPX_HEALTHY=1
else
    HTTPX_HEALTHY=0
    echo -e "[!] WARNING: ProjectDiscovery httpx not found or UNHEALTHY (failed bounded -version/banner check)." >&2
    echo -e "    Live-host probing FAILS CLOSED — the run will not mark probing complete on a broken binary." >&2
    echo -e "    Install with:  GOBIN=\"\$HOME/go/bin\" go install github.com/projectdiscovery/httpx/cmd/httpx@latest" >&2
fi
export HTTPX_BIN HTTPX_HEALTHY

# v9.2.0 (P1-7) — DNS wildcard early-detect. Probe 3 random labels under
# the apex; if all 3 resolve, the zone has a wildcard A record and any
# brute-force list will produce 1000s of "resolved" subdomains that are
# all the same dead host. Sets WILDCARD_DNS=1 so downstream phases can
# short-circuit live-probe + dirsearch when no real subs exist beyond the
# apex. Cheap (3 dig calls) and saves ~10 min on wildcarded targets.
_detect_dns_wildcard() {
    local apex="$1" hits=0 a1 a2 a3 all_ips
    [ -z "$apex" ] && return
    [[ "$apex" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ]] && return  # skip for IP/CIDR
    # v10.6.0 — capture the FULL A-record set per random label (no `head -1`).
    # A wildcard/LB zone round-robins several IPs; recording only the first
    # (old WILDCARD_DNS_IP=r1) let dead hosts that resolved to a DIFFERENT
    # wildcard IP slip past the dig-filter (fail-open, wasted probes). Build a
    # deduped WILDCARD_DNS_IPS set across all three probes.
    a1=$(dig +short +time=2 +tries=1 "vk-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null)
    a2=$(dig +short +time=2 +tries=1 "vk-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null)
    a3=$(dig +short +time=2 +tries=1 "vk-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null)
    [ -n "$a1" ] && hits=$((hits+1))
    [ -n "$a2" ] && hits=$((hits+1))
    [ -n "$a3" ] && hits=$((hits+1))
    if [ "$hits" -ge 2 ]; then
        # Union all A records seen, keep only IPv4 literals, dedup.
        all_ips=$(printf '%s\n%s\n%s\n' "$a1" "$a2" "$a3" \
            | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u)
        export WILDCARD_DNS=1
        export WILDCARD_DNS_IPS="$all_ips"
        # Keep WILDCARD_DNS_IP (first IP) for back-compat log/diagnostics.
        export WILDCARD_DNS_IP=$(printf '%s\n' "$all_ips" | head -1)
        echo -e "[!] DNS wildcard detected on $apex (random labels resolved to: $(printf '%s' "$all_ips" | tr '\n' ' ')) — brute-forced subs will be filtered post-resolution"
    fi
}

# macOS compatibility: 'timeout' is a Linux coreutils command.
# On macOS use gtimeout (brew install coreutils) or fall back to a no-op wrapper.
if ! command -v timeout &>/dev/null; then
    if command -v gtimeout &>/dev/null; then
        timeout() { gtimeout "$@"; }
        export -f timeout
    else
        # No timeout available — define a passthrough so commands still run
        timeout() { shift; "$@"; }
        export -f timeout
    fi
fi

BATCH_SIZE="${BATCH_SIZE:-5}"
THREADS="${THREADS_OVERRIDE:-50}"
RATE_LIMIT="${RATE_LIMIT_OVERRIDE:-150}"
SCOPE_LOCK="${SCOPE_LOCK:-0}"
MAX_URLS="${MAX_URLS:-100}"

# ── Detect target type (passed from hunt.py or auto-detected) ─────────────────
_detect_target_type() {
    local t="$1"
    if [[ "$t" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; then echo "cidr"
    elif [[ "$t" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]];        then echo "ip"
    else echo "domain"; fi
}
TARGET_TYPE="${TARGET_TYPE:-$(_detect_target_type "$TARGET")}"

# For IP/CIDR: always scope-lock (no subdomain enum needed)
if [ "$TARGET_TYPE" = "ip" ] || [ "$TARGET_TYPE" = "cidr" ]; then
    SCOPE_LOCK=1
fi
AMASS_TIMEOUT="${AMASS_TIMEOUT:-180}"  # v10.1.2: 3 min (passive amass is low-yield + hang-prone; was 600)
# v10.5.0: gau/waymore query external archive providers (Wayback, CommonCrawl,
# URLScan, OTX) and hang indefinitely when a provider stalls — observed gau stuck
# ~4 min producing 0 output on a live engagement run. Hard-kill like amass/dnsx.
GAU_TIMEOUT="${GAU_TIMEOUT:-120}"      # 2 min — historical-URL pull
WAYMORE_TIMEOUT="${WAYMORE_TIMEOUT:-180}"  # 3 min — multi-source archive pull
# waybackurls also queries the (slow/rate-limiting) Wayback Machine and can hang
# indefinitely with NO timeout — same failure mode as gau/waymore. Bound it.
WAYBACK_TIMEOUT="${WAYBACK_TIMEOUT:-120}"  # 2 min — wayback historical-URL pull
# Visual recon (gowitness) screenshots EVERY live URL at 12s/URL — disproportionate
# on large estates (1700+ hosts ≈ 40 min, zero finding-value). Cap to the top-N
# priority-ordered URLs; SCREENSHOT_MAX=0 = unlimited; SKIP_SCREENSHOTS=1 = skip phase.
SCREENSHOT_MAX="${SCREENSHOT_MAX:-200}"
SKIP_SCREENSHOTS="${SKIP_SCREENSHOTS:-}"
CURL_TIMEOUT=10        # per request
HTTP_PROBE_TIMEOUT=5   # reduced: 5s per-host timeout (was 10) — avoids macOS TCP hang

mkdir -p "$RECON_DIR"/{subdomains,live,ports,urls,js,dirs,params,priority,exposure,screenshots,api_specs,cors,secrets,vhosts,certs,uncover}

# ── Safety net: merge partial subdomain results on early exit ────────────────
# If the watchdog or timeout kills this script mid-Phase-1, the merge step at
# the end of Phase 1 never runs and all.txt is empty → 0 live hosts.
# This trap ensures any partial results are merged before exit.
_emergency_merge_subs() {
    if [ ! -s "$RECON_DIR/subdomains/all.txt" ] && \
       ls "$RECON_DIR/subdomains/"*.txt &>/dev/null; then
        # v10.6.0 — passive-source files ONLY (mirror the authoritative merge); a
        # blind *.txt glob re-ingested derived artefacts on a partial-exit re-run.
        local _emf
        local -a _em_files=()
        for _emf in subfinder assetfinder amass crtsh wayback_subs otx hackertarget uncover; do
            [ -f "$RECON_DIR/subdomains/$_emf.txt" ] && _em_files+=("$RECON_DIR/subdomains/$_emf.txt")
        done
        [ "${#_em_files[@]}" -eq 0 ] && return 0
        cat "${_em_files[@]}" 2>/dev/null \
            | tr '[:upper:]' '[:lower:]' \
            | sed 's/^\*\.//' \
            | grep -E "^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$" \
            | sort -u > "$RECON_DIR/subdomains/all.txt" 2>/dev/null || true
        _count=$(wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null || echo 0)
        if [ "${_count:-0}" -gt 0 ]; then
            echo -e "${YELLOW}[$(ts)] [!]${NC} Emergency merge: ${_count} subdomains saved to all.txt"
        fi
        # NOTE: this safety-net path deliberately does NOT write the Phase-1
        # completion marker — it is a partial/early-exit merge, not authoritative.
    fi
}
trap _emergency_merge_subs EXIT

echo ""
echo -e "${BOLD}============================================================${NC}"
echo -e "${BOLD}  Recon Engine v2 — $TARGET${NC}"
echo -e "  Output  : $RECON_DIR/"
[ -n "$SESSION_ID" ] && echo -e "  Session : $SESSION_ID"
echo -e "  Mode    : $([ "$QUICK_MODE" = "--quick" ] && echo "Quick" || echo "Full")$([ -n "$RESUME_MODE" ] && echo " + RESUME (skip completed phases)" || true)"
echo -e "  Batch   : $BATCH_SIZE subdomains per httpx probe"
echo -e "  Threads : $THREADS | Rate: $RATE_LIMIT rps"
echo -e "  Started : $(date)"
echo -e "${BOLD}============================================================${NC}"
echo ""

# ── Helpers ───────────────────────────────────────────────────────────────────
file_lines() {
    local path="${1:-}"
    [ -n "$path" ] && [ -f "$path" ] || { echo 0; return; }
    wc -l < "$path" 2>/dev/null | tr -d ' ' || echo 0
}
tool_ok()    { _vik_tool_ok "$1"; }

# ── scope-lock EXACT-HOST allowlist shim (P0, fail-closed) ──────────────────────────────────────
# SCOPE_ALLOW_FILE (set by hunt.py for domain / --targets-file scope-lock) holds the exact allowlist.
# _host_in_scope: exit 0 iff $1 is EXACTLY an allowed host. Not scope-locked, or no allowlist set
# (an IP/CIDR run — scope is the range itself, host-header/archive leaks don't apply) → allow.
# _scope_filter_file: in-place filter a URL/host file. When an allowlist IS set under scope-lock,
# BOTH FAIL CLOSED (treat as out-of-scope / drop) on empty allowlist, timeout, or any shim failure.
SCOPE_ALLOW_FILE="${SCOPE_ALLOW_FILE:-}"
if [ "$SCOPE_LOCK" = "1" ] && { [ "$TARGET_TYPE" = "domain" ] || [ -n "${TARGETS_FILE:-}" ]; } \
    && [ ! -s "$SCOPE_ALLOW_FILE" ]; then
    log_err "Scope-lock hostname allowlist missing/empty — recon not started"
    exit 2
fi
_host_in_scope() {
    [ "$SCOPE_LOCK" = "1" ] || return 0
    [ -n "$SCOPE_ALLOW_FILE" ] || return 0          # no hostname allowlist (IP/CIDR) → not host-gated
    [ -s "$SCOPE_ALLOW_FILE" ] || return 1          # present-but-empty allowlist → fail closed
    timeout 15 python3 "$SCRIPT_DIR/scope_checker.py" --scope-lock-check \
        --allow-file "$SCOPE_ALLOW_FILE" "$1" 2>/dev/null
}
_scope_filter_file() {
    [ "$SCOPE_LOCK" = "1" ] || return 0
    [ -n "$SCOPE_ALLOW_FILE" ] || return 0
    local f="$1"; [ -s "$f" ] || return 0
    if [ ! -s "$SCOPE_ALLOW_FILE" ]; then
        : > "$f"; log_warn "SCOPE_LOCK: empty allowlist — dropped all of $(basename "$f") (fail-closed)"; return 0
    fi
    local _before; _before=$(file_lines "$f")
    if timeout 30 python3 "$SCRIPT_DIR/scope_checker.py" --scope-lock-filter \
            --allow-file "$SCOPE_ALLOW_FILE" --in "$f" --out "$f" 2>/dev/null; then
        local _after; _after=$(file_lines "$f")
        [ "$_before" != "$_after" ] && log_warn "SCOPE_LOCK: filtered $(basename "$f") ${_before}→${_after} (off-scope dropped)"
    else
        : > "$f"; log_warn "SCOPE_LOCK: scope filter FAILED on $(basename "$f") — dropped (fail-closed)"
    fi
}
# In resume mode: returns 0 (true) if the given file exists and is non-empty → skip phase
phase_done() {
    local f="$1"
    [ -n "$RESUME_MODE" ] && [ -s "$f" ] && \
        log_warn "RESUME: skipping — $(basename "$f") already has $(file_lines "$f") lines" && \
        return 0
    return 1
}

# Port discovery runs in a background shell while URL discovery runs in the
# foreground. Serialize their updates so one producer cannot erase another's
# coverage gap. Diagnostics stay outside URL corpora.
_record_recon_gap() {
    local tool="$1" reason="$2"
    log_warn "Coverage gap: $tool — $reason"
    python3 - "$SCRIPT_DIR" "$RECON_DIR" "$tool" "$reason" <<'PY'
import fcntl
import json
from pathlib import Path
import sys

sys.path.insert(0, sys.argv[1])
from storage import atomic_write_json

directory, tool, reason = Path(sys.argv[2]), sys.argv[3], sys.argv[4]
directory.mkdir(parents=True, exist_ok=True)
path = directory / "coverage_degraded.json"
with (directory / "coverage_degraded.json.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    # Legacy GF/browser producers do not take this lock. Keep an append-only
    # fallback so their concurrent JSON replacement cannot erase this gap.
    fallback = directory / "manual_review" / "coverage_gaps.txt"
    fallback.parent.mkdir(parents=True, exist_ok=True)
    with fallback.open("a", encoding="utf-8") as output:
        output.write(f"\n[COVERAGE-GAP] {tool}: {reason}\n")
    try:
        rows = json.loads(path.read_text())
    except FileNotFoundError:
        rows = []
    except (OSError, ValueError):
        # Preserve unreadable/malformed evidence; the fallback is sufficient.
        sys.exit(0)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        sys.exit(0)
    row = {"source": "recon.sh", "tool": tool, "reason": reason}
    if row not in rows:
        rows.append(row)
        atomic_write_json(str(path), rows)
PY
}

_url_collection_gap() {
    RECON_URLS_FAILED=1
    _record_recon_gap "$1" "$2"
}

_finish_url_collection() {
    if [ "${RECON_URLS_FAILED:-0}" -eq 0 ]; then
        local completion_tmp="$RECON_DIR/urls/.urls.done.tmp.$$.$RANDOM"
        if { printf 'url_collection_v2\n'; date '+%Y-%m-%d %H:%M:%S'; } > "$completion_tmp" \
                && mv "$completion_tmp" "$RECON_DIR/urls/.urls.done"; then
            rm -f "$RECON_DIR/urls/.urls.failed"
            return 0
        fi
        rm -f "$completion_tmp"
        _url_collection_gap urls "could not persist URL collection completion marker"
    fi
    rm -f "$RECON_DIR/urls/.urls.done"
    printf 'URL collection incomplete; see diagnostics/ and coverage_degraded.json\n' \
        > "$RECON_DIR/urls/.urls.failed"
    log_warn "URL collection incomplete — partial corpus retained; resume will retry"
    return 1
}

refresh_priority() {
    local context="${1:-latest recon artifacts}"
    # v7.1.5 — the script is named prioritize.py in this fork; older naming
    # tech_priority.py is kept as a fallback so external automations that
    # still reference the old name continue to work.
    local priority_script="$SCRIPT_DIR/prioritize.py"
    [ -f "$priority_script" ] || priority_script="$SCRIPT_DIR/tech_priority.py"

    if [ ! -f "$priority_script" ] || [ ! -s "$RECON_DIR/live/httpx_full.txt" ]; then
        return 1
    fi

    log_step "Scoring technologies against CVE database ($context)..."
    python3 "$priority_script" \
        "$RECON_DIR/live/httpx_full.txt" \
        "$RECON_DIR/priority/prioritized_hosts.txt" 2>/dev/null || true


    log_done "Priority files: $RECON_DIR/priority/"
    [ -s "$RECON_DIR/priority/critical_hosts.txt" ] && \
        log_crit "$(file_lines "$RECON_DIR/priority/critical_hosts.txt") CRITICAL CVE-risk hosts"
    [ -s "$RECON_DIR/priority/high_hosts.txt" ] && \
        log_warn "$(file_lines "$RECON_DIR/priority/high_hosts.txt") HIGH CVE-risk hosts"
    [ -f "$RECON_DIR/priority/attack_surface.md" ] && \
        log_done "Attack surface report: $RECON_DIR/priority/attack_surface.md"
    return 0
}

ASYNC_PIDS=()
ASYNC_NAMES=()
ASYNC_LOGS=()

start_async_phase() {
    local name="$1"
    local log_file="$2"
    shift 2
    mkdir -p "$(dirname "$log_file")"
    : > "$log_file"
    log_step "Backgrounding $name"
    (
        "$@"
    ) >"$log_file" 2>&1 &
    ASYNC_PIDS+=("$!")
    ASYNC_NAMES+=("$name")
    ASYNC_LOGS+=("$log_file")
}

wait_async_phases() {
    local idx pid name log_file rc
    for idx in "${!ASYNC_PIDS[@]}"; do
        pid="${ASYNC_PIDS[$idx]}"
        name="${ASYNC_NAMES[$idx]}"
        log_file="${ASYNC_LOGS[$idx]}"
        wait "$pid"
        rc=$?
        [ -s "$log_file" ] && cat "$log_file"
        if [ "$rc" -eq 0 ]; then
            log_done "$name finished"
        else
            log_warn "$name exited with rc=$rc"
        fi
    done
    ASYNC_PIDS=()
    ASYNC_NAMES=()
    ASYNC_LOGS=()
}

run_phase5_port_scanning() {
    local port_failed=0 naabu_ok=1 rc=0
    local done_file="$RECON_DIR/ports/.nmap.done"
    local failed_file="$RECON_DIR/ports/.nmap.failed"
    local diagnostics="$RECON_DIR/ports/diagnostics"
    local port_attempt="$(date +%Y%m%d_%H%M%S).$$.$RANDOM"
    echo ""
    log_info "Phase 5: Port Scanning"
    if [ ! -e "$failed_file" ] && phase_done "$done_file"; then
        return 0
    fi
    mkdir -p "$diagnostics"
    rm -f "$done_file"
    # Keep partial/previous attempt evidence before tools truncate their output.
    local previous
    for previous in nmap_results.txt nmap_greppable.txt naabu_results.txt open_ports.txt open_host_ports.txt; do
        if [ -f "$RECON_DIR/ports/$previous" ]; then
            mv "$RECON_DIR/ports/$previous" "$diagnostics/$previous.previous.$port_attempt"
        fi
    done
    printf '# port attempt %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" >> "$diagnostics/exit_codes.tsv"
    : > "$RECON_DIR/ports/open_ports.txt"

    if tool_ok nmap; then
        PORT_TARGET_FILE="$RECON_DIR/ports/targets.txt"
        if [ -s "$RECON_DIR/subdomains/resolved.txt" ]; then
            sed -E 's#^[a-zA-Z]+://##; s#/.*$##; s/:([0-9]{1,5})$//' \
                "$RECON_DIR/subdomains/resolved.txt" \
                | sed '/^$/d' | sort -u > "$PORT_TARGET_FILE"
        else
            printf '%s\n' "$TARGET" > "$PORT_TARGET_FILE"
        fi
        PORT_TARGET_COUNT=$(file_lines "$PORT_TARGET_FILE")

        if tool_ok naabu; then
            log_step "naabu top-1000 on $PORT_TARGET_COUNT scoped target(s)..."
            naabu -list "$PORT_TARGET_FILE" -top-ports 1000 -silent \
                -o "$RECON_DIR/ports/naabu_results.txt" 2>>"$diagnostics/naabu.stderr.log"
            rc=$?
            printf 'naabu\t%s\n' "$rc" >> "$diagnostics/exit_codes.tsv"
            if [ "$rc" -ne 0 ]; then
                naabu_ok=0; port_failed=1
                _record_recon_gap naabu "port discovery exited rc=$rc; partial output retained; Nmap fallback used"
            fi
            cp "$RECON_DIR/ports/naabu_results.txt" \
                "$RECON_DIR/ports/open_host_ports.txt" 2>/dev/null || true
            if [ -f "$RECON_DIR/ports/naabu_results.txt" ]; then
                awk -F: 'NF>1 {print $2"/open"}' "$RECON_DIR/ports/naabu_results.txt" \
                    | sort -u > "$RECON_DIR/ports/open_ports.txt" 2>/dev/null || true
            else
                : > "$RECON_DIR/ports/open_ports.txt"
            fi

            # v9.5.0 — fingerprintx adds structured per-port service banners
            # (auth-protocol detection: RDP/SSH/SMB/Postgres/MySQL/Mongo/etc).
            # Complements nmap -sV with a JSON output that downstream tools
            # (priority ranker, brain) can consume without re-parsing.
            if tool_ok fingerprintx && [ -s "$RECON_DIR/ports/naabu_results.txt" ]; then
                log_step "fingerprintx service banners..."
                fingerprintx -l "$RECON_DIR/ports/naabu_results.txt" \
                    -json -o "$RECON_DIR/ports/fingerprintx.json" 2>>"$diagnostics/fingerprintx.stderr.log"
                rc=$?
                printf 'fingerprintx\t%s\n' "$rc" >> "$diagnostics/exit_codes.tsv"
                if [ "$rc" -ne 0 ]; then
                    port_failed=1
                    _record_recon_gap fingerprintx "service fingerprinting exited rc=$rc; partial output retained"
                fi
            fi

            if [ "$naabu_ok" -eq 1 ] && [ -s "$RECON_DIR/ports/open_ports.txt" ]; then
                PORT_CSV="$(cut -d/ -f1 "$RECON_DIR/ports/open_ports.txt" | paste -sd, -)"
                log_step "nmap service fingerprinting across $PORT_TARGET_COUNT target(s) on naabu-discovered ports: ${PORT_CSV:-none}"
                nmap -Pn -sV -p "$PORT_CSV" -T4 --open -iL "$PORT_TARGET_FILE" \
                    -oN "$RECON_DIR/ports/nmap_results.txt" \
                    -oG "$RECON_DIR/ports/nmap_greppable.txt" 2>>"$diagnostics/nmap.stderr.log"
                rc=$?
            else
                log_warn "naabu empty/incomplete — falling back to nmap top-1000"
                nmap -Pn -sV --top-ports 1000 -T4 --open -iL "$PORT_TARGET_FILE" \
                    -oN "$RECON_DIR/ports/nmap_results.txt" \
                    -oG "$RECON_DIR/ports/nmap_greppable.txt" 2>>"$diagnostics/nmap.stderr.log"
                rc=$?
            fi
        else
            log_step "nmap top-1000 on $PORT_TARGET_COUNT scoped target(s)..."
            nmap -Pn -sV --top-ports 1000 -T4 --open -iL "$PORT_TARGET_FILE" \
                -oN "$RECON_DIR/ports/nmap_results.txt" \
                -oG "$RECON_DIR/ports/nmap_greppable.txt" 2>>"$diagnostics/nmap.stderr.log"
            rc=$?
        fi
        printf 'nmap\t%s\n' "$rc" >> "$diagnostics/exit_codes.tsv"
        if [ "$rc" -ne 0 ]; then
            port_failed=1
            _record_recon_gap nmap "service scan exited rc=$rc; partial output retained and resume will retry"
        fi

        # Re-derive open_ports.txt from the nmap greppable output. nmap -oG puts
        # ALL ports for a host on ONE comma-separated "Ports:" line, so grep -oE
        # is needed to capture every port (a leading-greedy sed would keep only
        # the last). Only overwrite when nmap actually yielded ports — otherwise
        # the naabu-derived list (lines 294-295) must survive an empty/failed
        # nmap run. Merge to be safe, and stage via a temp file to avoid the
        # truncate-before-pipeline race.
        if [ -s "$RECON_DIR/ports/nmap_greppable.txt" ]; then
            nmap_ports="$(grep -oE '[0-9]+/open' "$RECON_DIR/ports/nmap_greppable.txt" 2>/dev/null | sort -u)"
            if [ -n "$nmap_ports" ]; then
                { printf '%s\n' "$nmap_ports"; cat "$RECON_DIR/ports/open_ports.txt" 2>/dev/null; } \
                    | grep -E '^[0-9]+/open$' | sort -u > "$RECON_DIR/ports/open_ports.txt.new" 2>/dev/null \
                    && mv "$RECON_DIR/ports/open_ports.txt.new" "$RECON_DIR/ports/open_ports.txt"
            fi
        fi
        # v-next fix (2026-12-08 tool-eval): control-port probe against
        # handshake-completing middleboxes. Some upstream devices (cloud LBs /
        # stateful firewalls) complete the TCP 3-way handshake for EVERY port
        # and drop the payload afterwards, so naabu/nmap report every scanned
        # port as open. Observed on 13.232.8.21 (the engagement target):
        # 9 bogus "open" ports while control probes on 1/12345/44444/55555/
        # 31337/9999 ALSO handshook. Probe high control ports that are NOT in
        # the discovered list; if one "opens", flag open_ports.txt as an
        # artifact (gap record + warning file) so downstream consumers don't
        # trust it. open_ports.txt itself is left intact — only its trust is
        # downgraded.
        if [ -s "$RECON_DIR/ports/open_ports.txt" ] && [ -s "$PORT_TARGET_FILE" ]; then
            _ctl_host=$(head -1 "$PORT_TARGET_FILE" | sed -E 's#^[a-zA-Z]+://##; s#[/:].*$##')
            _ctl_hit=""
            for _cp in 64999 64998 64997; do
                grep -q "^${_cp}/open$" "$RECON_DIR/ports/open_ports.txt" 2>/dev/null && continue
                if tool_ok nc; then
                    nc -z -w 3 "$_ctl_host" "$_cp" >/dev/null 2>&1 && { _ctl_hit="$_cp"; break; }
                else
                    (exec 3<>"/dev/tcp/${_ctl_host}/${_cp}") >/dev/null 2>&1 && { _ctl_hit="$_cp"; break; }
                fi
            done
            if [ -n "$_ctl_hit" ]; then
                printf '%s\n' \
                    "Control-port probe on $_ctl_host answered on port $_ctl_hit (outside the scanned set)." \
                    "A handshake-completing middlebox / LB is suspected: open_ports.txt may list" \
                    "ports that accept TCP but serve nothing. Verify every port manually" \
                    "(e.g. curl / nc banner grab) before reporting it as open." \
                    > "$RECON_DIR/ports/artifact_warning.txt"
                _record_recon_gap portscan "control-port probe answered on port $_ctl_hit of $_ctl_host — handshake-completing middlebox suspected; open_ports.txt is UNVERIFIED (see ports/artifact_warning.txt)"
                log_warn "Port-scan artifact suspected — see ports/artifact_warning.txt"
            fi
        fi
        if [ "$port_failed" -eq 0 ]; then
            log_done "Open ports: $(file_lines "$RECON_DIR/ports/open_ports.txt")"
        else
            log_warn "Port discovery incomplete: $(file_lines "$RECON_DIR/ports/open_ports.txt") candidate port(s); see ports/diagnostics/"
        fi

        if [ -s "$RECON_DIR/priority/critical_hosts.txt" ]; then
            log_step "nmap non-standard ports on CRITICAL hosts..."
            while IFS= read -r host; do
                # v9.23 (macOS/BSD fix) — BSD sed lacks '\?'; 'https\?://'
                # never matches so 's|[/:].*||' would collapse every host to
                # bare 'https'/'http', breaking the nmap target and colliding
                # the per-host output file. Use -E (portable extended regex).
                HOSTNAME=$(echo "$host" | sed -E 's#https?://##; s#[/:].*##')
                nmap -Pn -sV -p 8080,8443,8888,9090,9200,5601,6379,27017,3306,5432,2375,2376 \
                    --open -T4 "$HOSTNAME" \
                    -oN "$RECON_DIR/ports/nmap_critical_${HOSTNAME}.txt" 2>>"$diagnostics/nmap.stderr.log"
                rc=$?
                printf 'nmap-critical:%s\t%s\n' "$HOSTNAME" "$rc" >> "$diagnostics/exit_codes.tsv"
                if [ "$rc" -ne 0 ]; then
                    port_failed=1
                    _record_recon_gap nmap "critical-host service scan exited rc=$rc; partial output retained"
                fi
            done < <(head -5 "$RECON_DIR/priority/critical_hosts.txt")
        fi
    else
        log_warn "nmap not installed — skipping"
        port_failed=1
        _record_recon_gap nmap "port scanning unavailable: Nmap not installed"
    fi
    if [ "$port_failed" -eq 0 ]; then
        if date '+%Y-%m-%d %H:%M:%S' > "$done_file"; then
            rm -f "$failed_file"
            return 0
        fi
        _record_recon_gap nmap "could not persist port-scan completion marker"
    fi
    printf 'port discovery incomplete; see diagnostics/exit_codes.tsv\n' > "$failed_file"
    return 1
}

run_phase11_takeover_check() {
    local takeover_done_file="$RECON_DIR/live/takeover_check.done"
    local ran_check=0

    echo ""
    log_info "Phase 11: Subdomain Takeover Pre-Check"
    if phase_done "$takeover_done_file"; then
        return 0
    fi

    if tool_ok subzy && [ -s "$RECON_DIR/subdomains/all.txt" ]; then
        ran_check=1
        log_step "subzy takeover check..."
        subzy run --hosts "$RECON_DIR/subdomains/all.txt" \
            --output "$RECON_DIR/live/subzy_takeovers.txt" \
            --concurrency "$THREADS" \
            --timeout 10 2>/dev/null || true
        [ -s "$RECON_DIR/live/subzy_takeovers.txt" ] && \
            log_warn "Potential takeovers: $(file_lines "$RECON_DIR/live/subzy_takeovers.txt")"
    elif tool_ok nuclei && [ -s "$RECON_DIR/live/urls.txt" ]; then
        ran_check=1
        log_step "nuclei takeover templates..."
        nuclei -l "$RECON_DIR/live/urls.txt" \
            -tags takeover -silent \
            -rate-limit "$RATE_LIMIT" \
            -o "$RECON_DIR/live/nuclei_takeovers.txt" 2>/dev/null || true
        [ -s "$RECON_DIR/live/nuclei_takeovers.txt" ] && \
            log_warn "Takeover candidates: $(file_lines "$RECON_DIR/live/nuclei_takeovers.txt")"
    else
        log_warn "subzy / nuclei not installed — skipping takeover check"
    fi

    [ "$ran_check" -eq 1 ] && date '+%Y-%m-%d %H:%M:%S' > "$takeover_done_file"
}

# ============================================================
# Phase 1: Subdomain Enumeration
# ============================================================
log_info "Phase 1: Subdomain Enumeration"

# v9.2.0 (P1-7) — DNS wildcard pre-check. Three random labels are tried
# under the apex; if 2+ resolve we set WILDCARD_DNS=1 and persist a
# wildcard_dns.json artifact so post-resolution dedup / dirsearch can
# short-circuit when the entire brute-force list collapses to a single
# wildcard IP.
if [ "$TARGET_TYPE" = "domain" ] && [ "$SCOPE_LOCK" != "1" ]; then
    _detect_dns_wildcard "$TARGET" || true
    if [ "${WILDCARD_DNS:-0}" = "1" ]; then
        cat > "$RECON_DIR/subdomains/wildcard_dns.json" <<EOF
{"target":"$TARGET","wildcard":true,"wildcard_ip":"${WILDCARD_DNS_IP:-}","detected_at":"$(date -u +%Y-%m-%dT%H:%M:%SZ)","note":"random labels resolved — brute-forced subs that resolve to wildcard_ip should be filtered before httpx live-probe to avoid wasted dirsearch on dead hosts."}
EOF
    fi
fi

# v10.6.0 — resume gates on a COMPLETION MARKER, not the all.txt data artefact.
# A partial/early-exit all.txt (emergency-merge or a kill mid-enum) previously
# looked "done" to phase_done and the resume skipped re-enumeration, locking in
# an incomplete subdomain set. .enum.done is written ONLY after the authoritative
# merge below (never in _emergency_merge_subs), so its presence means real done.
if phase_done "$RECON_DIR/subdomains/.enum.done"; then true; else

# ── Scope-lock: skip all enum tools, test only the exact given target ─────────
if [ "$SCOPE_LOCK" = "1" ]; then
    if [ -n "${TARGETS_FILE:-}" ] && [ -s "${TARGETS_FILE:-}" ]; then
        # Multi-host scope-lock (--targets-file): hunt.py already normalized this
        # list — use it verbatim as the host set, no subdomain enumeration.
        sort -u "$TARGETS_FILE" > "$RECON_DIR/subdomains/all.txt"
        log_warn "SCOPE_LOCK active — explicit host list, subdomain enumeration skipped"
        log_ok "Scope-locked: $(file_lines "$RECON_DIR/subdomains/all.txt") target(s) from host list"
    elif [ "$TARGET_TYPE" = "cidr" ]; then
        log_info "CIDR target — running ping sweep to discover live hosts"
        if tool_ok nmap; then
            nmap -sn "$TARGET" -oG - 2>/dev/null \
                | awk '/Up$/{print $2}' \
                > "$RECON_DIR/subdomains/all.txt" || true
            LIVE_CIDR=$(file_lines "$RECON_DIR/subdomains/all.txt")
            [ "$LIVE_CIDR" -eq 0 ] && echo "$TARGET" > "$RECON_DIR/subdomains/all.txt"
            log_ok "CIDR sweep: $(file_lines "$RECON_DIR/subdomains/all.txt") live host(s)"
        else
            log_warn "nmap not found — writing CIDR as single target"
            echo "$TARGET" > "$RECON_DIR/subdomains/all.txt"
        fi
    else
        log_warn "SCOPE_LOCK active — skipping subdomain enumeration"
        log_step "Scope restricted to: $TARGET only"
        echo "$TARGET" > "$RECON_DIR/subdomains/all.txt"
        log_ok "Scope-locked: 1 target ($TARGET)"
    fi

else  # normal subdomain enum

# subfinder — passive, fast
# Uses CHAOS_API_KEY env var if set (ProjectDiscovery chaos dataset — massive coverage boost)
# Optional: set VirusTotal/SecurityTrails/Censys/Shodan keys in ~/.config/subfinder/provider-config.yaml
if tool_ok subfinder; then
    log_step "subfinder..."
    SUBFINDER_CHAOS_FLAG=""
    if [ -n "${CHAOS_API_KEY:-}" ]; then
        # chaos provider uses the key via provider-config.yaml, but we can also
        # inject it inline so no config file is needed
        SUBFINDER_CHAOS_FLAG="-provider chaos"
        # Write a temp provider config with the chaos key if config doesn't have it
        _chaos_config="$HOME/.config/subfinder/provider-config.yaml"
        if ! grep -q "^chaos:" "$_chaos_config" 2>/dev/null; then
            mkdir -p "$(dirname "$_chaos_config")"
            printf "chaos:\n  - %s\n" "$CHAOS_API_KEY" >> "$_chaos_config"
            log_step "CHAOS_API_KEY injected into subfinder config"
        fi
    fi
    subfinder -d "$TARGET" -silent -all $SUBFINDER_CHAOS_FLAG \
        -o "$RECON_DIR/subdomains/subfinder.txt" 2>/dev/null || true
    log_done "subfinder: $(file_lines "$RECON_DIR/subdomains/subfinder.txt") subdomains"
else
    log_warn "subfinder not installed"
fi

# assetfinder — fast passive (90s timeout — hangs indefinitely on slow DNS without it)
if tool_ok assetfinder; then
    log_step "assetfinder..."
    timeout 90 assetfinder --subs-only "$TARGET" \
        > "$RECON_DIR/subdomains/assetfinder.txt" 2>/dev/null || true
    log_done "assetfinder: $(file_lines "$RECON_DIR/subdomains/assetfinder.txt") subdomains"
else
    log_warn "assetfinder not installed"
fi

# amass — deeper passive. v10.1.2: MUST use 'timeout -k' — amass ignores SIGTERM
# (observed running 58 min under a plain `timeout 600`, which only TERMs once and
# then waits forever), so escalate to SIGKILL 30s after the deadline.
if tool_ok amass && [ "$QUICK_MODE" != "--quick" ]; then
    log_step "amass passive (timeout: ${AMASS_TIMEOUT}s, hard-kill +30s)..."
    timeout -k 30 "$AMASS_TIMEOUT" amass enum -passive -d "$TARGET" \
        -o "$RECON_DIR/subdomains/amass.txt" 2>/dev/null || true
    [ ! -f "$RECON_DIR/subdomains/amass.txt" ] && touch "$RECON_DIR/subdomains/amass.txt"
    # v9.0.1 fix — amass writes graph format
    # ("foo.example.com (FQDN) --> a_record --> 1.2.3.4 (IPAddress)") which the
    # downstream merger drops because its regex expects bare FQDNs only. Live
    # engagement evidence: maya.clienta.com appeared in amass.txt but never
    # made it through to all.txt → resolved.txt → live/. Fix: extract every
    # FQDN-shaped token ending in the target domain and overwrite amass.txt
    # with the flat list before the merger runs.
    if [ -s "$RECON_DIR/subdomains/amass.txt" ]; then
        TARGET_ESC=$(printf '%s' "$TARGET" | sed 's/\./\\./g')
        grep -oiE "[a-z0-9_-]+(\\.[a-z0-9_-]+)*\\.${TARGET_ESC}" "$RECON_DIR/subdomains/amass.txt" 2>/dev/null \
            | sort -u > "$RECON_DIR/subdomains/amass.flat" || true
        # Also keep the apex if amass mentioned it
        grep -oiE "(^|[[:space:]])${TARGET_ESC}([[:space:]]|$)" "$RECON_DIR/subdomains/amass.txt" 2>/dev/null \
            | tr -d ' ' >> "$RECON_DIR/subdomains/amass.flat" || true
        if [ -s "$RECON_DIR/subdomains/amass.flat" ]; then
            sort -u "$RECON_DIR/subdomains/amass.flat" -o "$RECON_DIR/subdomains/amass.txt"
        fi
        rm -f "$RECON_DIR/subdomains/amass.flat"
    fi
    log_done "amass: $(file_lines "$RECON_DIR/subdomains/amass.txt") subdomains"
else
    [ "$QUICK_MODE" = "--quick" ] && log_warn "amass skipped (quick mode)"
fi

# crt.sh — certificate transparency
# v9.23 — a single no-retry curl made transient outages (crt.sh/OTX are flaky)
# invisible: the phase logged "0 subdomains" indistinguishably from a genuine
# empty result. Add a bounded retry + connect-timeout and tally passive sources
# so a "0 from N/M sources" warning surfaces when several silently fail.
PASSIVE_SOURCES_TOTAL=0
PASSIVE_SOURCES_EMPTY=0
log_step "crt.sh..."
# v10.6.0 — distinguish a transport failure (timeout / non-JSON body) from a
# genuinely-empty CT result. Capture the raw body, verify it parses as a JSON
# array (starts with '[') before feeding the parser; a curl/transport failure
# is logged as such instead of masquerading as "0 subdomains".
_CRTSH_RAW=$(curl -s --max-time 45 --connect-timeout 10 --retry 2 --retry-delay 2 \
    "https://crt.sh/?q=%25.$TARGET&output=json" 2>/dev/null) || true
if [ -n "$_CRTSH_RAW" ] && printf '%s' "$_CRTSH_RAW" | head -c 64 | grep -q '^[[:space:]]*\['; then
    printf '%s' "$_CRTSH_RAW" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    names = set()
    for e in data:
        for n in e.get('name_value','').split('\n'):
            n = n.strip().lower().lstrip('*.')
            if n and '.' in n:
                names.add(n)
    [print(n) for n in sorted(names)]
except: pass
" > "$RECON_DIR/subdomains/crtsh.txt" 2>/dev/null || true
else
    : > "$RECON_DIR/subdomains/crtsh.txt"
    log_warn "crt.sh: transport failure / non-JSON response — result is UNKNOWN, not empty"
fi
unset _CRTSH_RAW
log_done "crt.sh: $(file_lines "$RECON_DIR/subdomains/crtsh.txt") subdomains"
PASSIVE_SOURCES_TOTAL=$((PASSIVE_SOURCES_TOTAL + 1))
[ "$(file_lines "$RECON_DIR/subdomains/crtsh.txt")" -eq 0 ] && PASSIVE_SOURCES_EMPTY=$((PASSIVE_SOURCES_EMPTY + 1))

# Wayback Machine subdomains
# v10.6.0 — capture the raw response so a transport failure (timeout / HTTP error)
# is distinguished from a genuine empty result and folded into the passive-source
# tally (was previously uncounted, so its silent failures escaped the coverage
# warning). curl exit 0 = transport OK (possibly-empty body); non-zero = UNKNOWN.
log_step "Wayback Machine subdomains..."
if _WB_RAW=$(curl -s --max-time 30 \
    "https://web.archive.org/cdx/search/cdx?url=*.$TARGET/*&output=text&fl=original&collapse=urlkey" \
    2>/dev/null); then
    printf '%s' "$_WB_RAW" \
        | sed -nE "s|.*://([a-zA-Z0-9._-]+\.$TARGET).*|\1|p" \
        | sort -u > "$RECON_DIR/subdomains/wayback_subs.txt" 2>/dev/null || true
    PASSIVE_SOURCES_TOTAL=$((PASSIVE_SOURCES_TOTAL + 1))
    [ "$(file_lines "$RECON_DIR/subdomains/wayback_subs.txt")" -eq 0 ] && PASSIVE_SOURCES_EMPTY=$((PASSIVE_SOURCES_EMPTY + 1))
else
    : > "$RECON_DIR/subdomains/wayback_subs.txt"
    log_warn "Wayback: transport failure / timeout — result is UNKNOWN, not empty"
fi
unset _WB_RAW
log_done "wayback subs: $(file_lines "$RECON_DIR/subdomains/wayback_subs.txt") subdomains"

# AlienVault OTX
log_step "AlienVault OTX..."
# v10.6.0 — same transport-vs-empty distinction as crt.sh. OTX returns a JSON
# OBJECT ({...}) so we accept a leading '{'; a timeout / HTML error page is
# logged as a transport failure rather than reported as "0 subdomains".
_OTX_RAW=$(curl -s --max-time 45 --connect-timeout 10 --retry 2 --retry-delay 2 \
    "https://otx.alienvault.com/api/v1/indicators/domain/$TARGET/passive_dns" \
    2>/dev/null) || true
if [ -n "$_OTX_RAW" ] && printf '%s' "$_OTX_RAW" | head -c 64 | grep -q '^[[:space:]]*{'; then
    printf '%s' "$_OTX_RAW" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    for r in data.get('passive_dns', []):
        h = r.get('hostname','').lower()
        if h and '.' in h:
            print(h)
except: pass
" | sort -u > "$RECON_DIR/subdomains/otx.txt" 2>/dev/null || true
else
    : > "$RECON_DIR/subdomains/otx.txt"
    log_warn "OTX: transport failure / non-JSON response — result is UNKNOWN, not empty"
fi
unset _OTX_RAW
log_done "OTX: $(file_lines "$RECON_DIR/subdomains/otx.txt") subdomains"
PASSIVE_SOURCES_TOTAL=$((PASSIVE_SOURCES_TOTAL + 1))
[ "$(file_lines "$RECON_DIR/subdomains/otx.txt")" -eq 0 ] && PASSIVE_SOURCES_EMPTY=$((PASSIVE_SOURCES_EMPTY + 1))

# HackerTarget
# v10.6.0 — capture the raw body and detect the rate-limit sentinel
# ("API count exceeded" / "error") BEFORE parsing. HackerTarget rate-limits
# aggressively and returns that sentinel as the body, which the `grep -v` strips
# to empty — previously indistinguishable from a genuine empty result and never
# counted. A sentinel hit is a transport failure (UNKNOWN, not counted as empty);
# a clean curl is folded into the tally like crt.sh/OTX.
log_step "HackerTarget API..."
if _HT_RAW=$(curl -s --max-time 20 \
    "https://api.hackertarget.com/hostsearch/?q=$TARGET" 2>/dev/null) \
    && ! printf '%s' "$_HT_RAW" | head -c 256 | grep -qi 'API count exceeded\|^error'; then
    printf '%s' "$_HT_RAW" | cut -d',' -f1 | grep -v "^error\|^API" \
        > "$RECON_DIR/subdomains/hackertarget.txt" 2>/dev/null || true
    PASSIVE_SOURCES_TOTAL=$((PASSIVE_SOURCES_TOTAL + 1))
    [ "$(file_lines "$RECON_DIR/subdomains/hackertarget.txt")" -eq 0 ] && PASSIVE_SOURCES_EMPTY=$((PASSIVE_SOURCES_EMPTY + 1))
else
    : > "$RECON_DIR/subdomains/hackertarget.txt"
    log_warn "HackerTarget: transport failure / rate-limited (API count exceeded) — result is UNKNOWN, not empty"
fi
unset _HT_RAW
log_done "hackertarget: $(file_lines "$RECON_DIR/subdomains/hackertarget.txt") subdomains"

# v9.23 — surface widespread passive-source failures so 0-result runs aren't
# silently treated as "the target genuinely has no subdomains".
# v10.6.0 — moved here so all four counted sources (crt.sh/OTX/Wayback/HackerTarget)
# are tallied before the warning fires.
if [ "${PASSIVE_SOURCES_TOTAL:-0}" -gt 0 ] && [ "$PASSIVE_SOURCES_EMPTY" -eq "$PASSIVE_SOURCES_TOTAL" ]; then
    log_warn "passive returned 0 from $PASSIVE_SOURCES_EMPTY/$PASSIVE_SOURCES_TOTAL sources (crt.sh/OTX/Wayback/HackerTarget) — possible rate-limit/outage, results may be incomplete"
fi

# asnmap — enumerate IP ranges for the target org (ASN → CIDR → IPs)
# v9.23 — asnmap (like cvemap) now requires a ProjectDiscovery Cloud (PDCP)
# API key. Without one it drops to an INTERACTIVE prompt
# ("[*] Enter PDCP API Key (exit to abort):") that BLOCKS the whole recon and,
# when fed from a pipe, writes the prompt text into asnmap.json — which then
# masquerades as valid output. Detect a missing key and skip cleanly (mirror
# cvemap in hunt.py); always feed </dev/null so the prompt can never block.
ASNMAP_HAS_KEY=0
if [ -n "${PDCP_API_KEY:-}" ] || [ -n "${ASNMAP_API_KEY:-}" ] \
   || [ -f "$HOME/.config/nuclei/.pdcp_auth.yaml" ] || [ -f "$HOME/.pdcp/credentials" ]; then
    ASNMAP_HAS_KEY=1
fi
if tool_ok asnmap && [ "$QUICK_MODE" != "--quick" ] && [ "$ASNMAP_HAS_KEY" != "1" ]; then
    log_warn "asnmap: skipped — no PDCP_API_KEY set (get a free key at https://cloud.projectdiscovery.io, then \`export PDCP_API_KEY=...\`)"
elif tool_ok asnmap && [ "$QUICK_MODE" != "--quick" ]; then
    log_step "asnmap (ASN → IP range enumeration)..."
    mkdir -p "$RECON_DIR/asn"
    asnmap -d "$TARGET" -silent -json </dev/null \
        > "$RECON_DIR/asn/asnmap.json" 2>/dev/null || true
    # Guard: if the binary still emitted a prompt / non-JSON line (e.g. it
    # prompts despite our key check), drop it so it never poses as real data.
    if [ -s "$RECON_DIR/asn/asnmap.json" ] \
       && ! head -1 "$RECON_DIR/asn/asnmap.json" | grep -q '^[[:space:]]*[{[]'; then
        log_warn "asnmap: discarded non-JSON output (likely a PDCP key prompt)"
        : > "$RECON_DIR/asn/asnmap.json"
    fi
    # Extract CIDRs and expand to IPs if mapcidr is available
    if tool_ok mapcidr && [ -s "$RECON_DIR/asn/asnmap.json" ]; then
        python3 -c "
import json, sys
try:
    for line in open('$RECON_DIR/asn/asnmap.json'):
        obj = json.loads(line.strip())
        for cidr in obj.get('cidr', []):
            print(cidr)
except: pass
" 2>/dev/null | mapcidr -silent > "$RECON_DIR/asn/ip_ranges.txt" 2>/dev/null || true
        log_done "asnmap: $(file_lines "$RECON_DIR/asn/ip_ranges.txt") IPs in org range"
    else
        log_done "asnmap: $RECON_DIR/asn/asnmap.json (mapcidr not available for expansion)"
    fi
fi


# ── uncover (OPT-IN) — FOFA/Shodan/Censys/shodan-idb host discovery ───────────
# Tier-A recon enrichment. Default OFF: most engines need per-engagement API
# keys (~/.config/uncover/provider-config.yaml or SHODAN_API_KEY / FOFA_* /
# CENSYS_*). shodan-idb needs no key and is used when live IPs already exist.
# Enable with UNCOVER=1. Alterx-style discipline: UNCOVER_LIMIT (default 100),
# summary JSON (count+sample) only — never dump full uncover noise into reports.
if [ "${UNCOVER:-0}" = "1" ] && tool_ok uncover && [ "$QUICK_MODE" != "--quick" ]; then
    log_step "uncover (OPT-IN internet-db / search-engine host discovery)..."
    mkdir -p "$RECON_DIR/uncover"
    UNCOVER_LIMIT="${UNCOVER_LIMIT:-100}"
    UNCOVER_ENGINES="${UNCOVER_ENGINES:-shodan,shodan-idb}"
    : > "$RECON_DIR/uncover/raw.txt"
    # Domain-oriented query (engines that support hostname/ssl filters)
    timeout -k 15 "${UNCOVER_TIMEOUT:-120}" uncover \
        -q "ssl.cert.subject.cn:$TARGET" \
        -e "$UNCOVER_ENGINES" \
        -silent -l "$UNCOVER_LIMIT" \
        >> "$RECON_DIR/uncover/raw.txt" 2>/dev/null || true
    timeout -k 15 "${UNCOVER_TIMEOUT:-120}" uncover \
        -q "hostname:$TARGET" \
        -e "$UNCOVER_ENGINES" \
        -silent -l "$UNCOVER_LIMIT" \
        >> "$RECON_DIR/uncover/raw.txt" 2>/dev/null || true
    # Keyless IP enrichment when we already have live IPs
    if [ -s "$RECON_DIR/live/ips.txt" ]; then
        timeout -k 15 "${UNCOVER_TIMEOUT:-120}" uncover \
            -e shodan-idb -silent -l "$UNCOVER_LIMIT" \
            < "$RECON_DIR/live/ips.txt" \
            >> "$RECON_DIR/uncover/raw.txt" 2>/dev/null || true
    fi
    python3 "$SCRIPT_DIR/recon_enrichment.py" parse-uncover \
        --path "$RECON_DIR/uncover/raw.txt" \
        --out-hosts "$RECON_DIR/uncover/hosts.txt" \
        --summary-out "$RECON_DIR/uncover/summary.json" \
        --sample 20 \
        --scope "$TARGET" \
        >/dev/null 2>&1 || true
    # Hostname-shaped rows that look like in-scope subdomains → seed file
    if [ -s "$RECON_DIR/uncover/hosts.txt" ]; then
        grep -E '^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$' "$RECON_DIR/uncover/hosts.txt" \
            | tr '[:upper:]' '[:lower:]' | sort -u \
            > "$RECON_DIR/subdomains/uncover.txt" 2>/dev/null || true
        log_done "uncover: $(file_lines "$RECON_DIR/uncover/hosts.txt") hosts (see uncover/summary.json)"
    else
        : > "$RECON_DIR/subdomains/uncover.txt"
        log_done "uncover: 0 hosts (check API keys / UNCOVER_ENGINES)"
    fi
elif [ "${UNCOVER:-0}" = "1" ]; then
    log_warn "UNCOVER=1 but uncover not installed — go install github.com/projectdiscovery/uncover/cmd/uncover@latest"
fi

# ── Merge & deduplicate ───────────────────────────────────────────────────────
# v10.6.0 — merge ONLY the passive-source files. A blind `*.txt` glob re-ingested
# derived artefacts on a re-run (all.txt, all_with_permutations.txt, alterx.txt,
# resolved.txt, shuffledns_resolved.txt …), which on a large estate re-fed the
# 24M permutation set back into the passive merge. Enumerate the real sources.
_PASSIVE_SUB_FILES=()
for _f in subfinder assetfinder amass crtsh wayback_subs otx hackertarget uncover; do
    [ -f "$RECON_DIR/subdomains/$_f.txt" ] && _PASSIVE_SUB_FILES+=("$RECON_DIR/subdomains/$_f.txt")
done
# v10.6.0 — guard the empty-array case (mirrors the emergency-merge path above).
# Under `set -u` (line 18), expanding "${arr[@]}" on a ZERO-length array raises
# "unbound variable" on macOS bash 3.2 — and `2>/dev/null` does NOT suppress it
# (it is a shell evaluation error, not cat's stderr), aborting Phase 1. Degrade
# to an empty all.txt (0 subdomains) instead of a hard abort.
if [ "${#_PASSIVE_SUB_FILES[@]}" -eq 0 ]; then
    : > "$RECON_DIR/subdomains/all.txt"
else
    cat "${_PASSIVE_SUB_FILES[@]}" 2>/dev/null \
        | tr '[:upper:]' '[:lower:]' \
        | sed 's/^\*\.//' \
        | grep -E "^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$" \
        | sort -u > "$RECON_DIR/subdomains/all.txt"
fi

TOTAL_SUBS=$(file_lines "$RECON_DIR/subdomains/all.txt")
log_ok "Total unique subdomains (pre-permutation): $TOTAL_SUBS"

# alterx — permutation-based subdomain generation (BugBounty-Recon-Methodology)
# Generates variations like: dev-api, api-dev, api2, api-internal etc.
# Often finds assets that passive sources miss entirely.
if tool_ok alterx && [ "$QUICK_MODE" != "--quick" ] && [ "$TOTAL_SUBS" -gt 0 ]; then
    log_step "alterx (subdomain permutation generation)..."
    # BOUND the permutation explosion: a few-thousand passive set otherwise multiplies into tens
    # of millions (observed 24M on a large estate), ballooning all.txt so Phase-2 resolution takes
    # hours even chunked. -limit caps the output; operators wanting unlimited set ALTERX_LIMIT=0.
    # v10.6.0 — default cap lowered 1,000,000 → 100,000. Even bounded, a 1M-row
    # permutation set dominates Phase-2 resolution (chunked dnsx still walks every
    # row) for marginal extra coverage. Operators wanting more raise ALTERX_LIMIT;
    # ALTERX_LIMIT=0 = unlimited.
    ALTERX_LIMIT="${ALTERX_LIMIT:-100000}"
    if [ "${ALTERX_LIMIT:-0}" -gt 0 ] 2>/dev/null; then
        alterx -l "$RECON_DIR/subdomains/all.txt" -limit "$ALTERX_LIMIT" -silent \
            > "$RECON_DIR/subdomains/alterx.txt" 2>/dev/null || true
    else
        alterx -l "$RECON_DIR/subdomains/all.txt" -silent \
            > "$RECON_DIR/subdomains/alterx.txt" 2>/dev/null || true
    fi
    ALTERX_COUNT=$(file_lines "$RECON_DIR/subdomains/alterx.txt")
    log_done "alterx: $ALTERX_COUNT permutations generated"
    # v10.6.0 — if the generator over-ran the cap (e.g. ALTERX_LIMIT=0 unlimited,
    # or a future bump), SKIP the merge rather than ballooning all.txt into a
    # multi-hour Phase-2. ALTERX_MERGE_CAP gates the merge independently of -limit.
    ALTERX_MERGE_CAP="${ALTERX_MERGE_CAP:-100000}"
    if [ "${ALTERX_MERGE_CAP:-0}" -gt 0 ] 2>/dev/null && [ "$ALTERX_COUNT" -gt "$ALTERX_MERGE_CAP" ]; then
        log_warn "alterx: $ALTERX_COUNT permutations exceed merge cap $ALTERX_MERGE_CAP — NOT merging into all.txt (raise ALTERX_MERGE_CAP to override)"
        ALTERX_COUNT=0
    fi
    # Merge permutations back into all.txt and re-resolve in Phase 2
    if [ "$ALTERX_COUNT" -gt 0 ]; then
        cat "$RECON_DIR/subdomains/all.txt" "$RECON_DIR/subdomains/alterx.txt" \
            | sort -u > "$RECON_DIR/subdomains/all_with_permutations.txt"
        cp "$RECON_DIR/subdomains/all_with_permutations.txt" "$RECON_DIR/subdomains/all.txt"
        TOTAL_SUBS=$(file_lines "$RECON_DIR/subdomains/all.txt")
        log_ok "Total unique subdomains (with permutations): $TOTAL_SUBS"
    fi
fi

# v9.5.0 — shuffledns (massdns wrapper with wildcard handling).
# Resolves the alterx-permuted list against fast public resolvers BEFORE
# Phase 3 httpx so dead candidates don't pollute the live-host probe.
# This complements the wildcard-IP filter we added in v9.2.0 (which only
# filters AFTER httpx returns 0 lives) — shuffledns drops dead names
# pre-flight, much faster. Optional: skipped if SHUFFLEDNS_SKIP=1 or the
# resolver list isn't found.
SHUFFLEDNS_RESOLVERS="${SHUFFLEDNS_RESOLVERS:-}"
if [ -z "$SHUFFLEDNS_RESOLVERS" ]; then
    for cand in "$HOME/.config/shuffledns/resolvers.txt" \
                "$HOME/wordlists/resolvers.txt" \
                "/opt/wordlists/resolvers.txt"; do
        [ -f "$cand" ] && { SHUFFLEDNS_RESOLVERS="$cand"; break; }
    done
fi
if tool_ok shuffledns && [ "${SHUFFLEDNS_SKIP:-0}" != "1" ] \
   && [ -n "$SHUFFLEDNS_RESOLVERS" ] && [ -s "$RECON_DIR/subdomains/all.txt" ] \
   && [ "$TOTAL_SUBS" -gt 100 ] && ! tool_ok massdns; then
    # shuffledns is a massdns wrapper — without massdns it errors on stderr
    # (suppressed below) and silently no-ops. Make that visible instead.
    log_warn "shuffledns present but massdns not found — wildcard-aware resolve SKIPPED (install: brew install massdns)"
elif tool_ok shuffledns && [ "${SHUFFLEDNS_SKIP:-0}" != "1" ] \
   && [ -n "$SHUFFLEDNS_RESOLVERS" ] && [ -s "$RECON_DIR/subdomains/all.txt" ] \
   && [ "$TOTAL_SUBS" -gt 100 ]; then
    log_step "shuffledns (wildcard-aware resolve, $TOTAL_SUBS candidates)..."
    shuffledns -d "$TARGET" -list "$RECON_DIR/subdomains/all.txt" \
        -r "$SHUFFLEDNS_RESOLVERS" -m "$(command -v massdns)" -mode resolve -silent \
        -o "$RECON_DIR/subdomains/shuffledns_resolved.txt" 2>/dev/null || true
    if [ -s "$RECON_DIR/subdomains/shuffledns_resolved.txt" ]; then
        RESOLVED_COUNT=$(file_lines "$RECON_DIR/subdomains/shuffledns_resolved.txt")
        log_done "shuffledns: $RESOLVED_COUNT real-resolving subs (filtered $((TOTAL_SUBS - RESOLVED_COUNT)) dead/wildcard)"
        cp "$RECON_DIR/subdomains/shuffledns_resolved.txt" "$RECON_DIR/subdomains/all.txt"
        TOTAL_SUBS="$RESOLVED_COUNT"
    fi
fi

fi  # end SCOPE_LOCK else block
# v10.6.0 — authoritative Phase-1 completion marker. Written here (after enum +
# permutation + shuffledns merges) so resume can trust it; the emergency-merge
# trap deliberately never writes it.
date '+%Y-%m-%d %H:%M:%S' > "$RECON_DIR/subdomains/.enum.done" 2>/dev/null || true
fi  # end Phase 1 resume skip

# ============================================================
# Phase 2: DNS Resolution
# ============================================================
# v9.23 fix: previously this phase did a blind `cp all.txt resolved.txt` with
# NO resolution at all, then logged "Resolved candidates: N" — but all.txt is
# mostly brute-force/permutation candidates, so the count was wildly inflated
# (e.g. 691 "resolved" when only ~3 hosts actually exist). We now resolve for
# real with dnsx when available (`</dev/null` so it can't block, a timeout +
# list cap to dodge the documented macOS large-list hang). If dnsx is missing
# we keep candidates UNRESOLVED but label them honestly so the number is never
# mistaken for live hosts.
echo ""
log_info "Phase 2: DNS Resolution"
# v10.6.0 — resume gates on the .dns.done marker, not the resolved.txt data
# artefact. A partial resolved.txt (kill mid-chunk-loop) previously looked done.
if phase_done "$RECON_DIR/subdomains/.dns.done"; then true; else
    DNSX_CAP="${DNSX_MAX:-20000}"          # cap to avoid macOS large-list hang
    ALL_COUNT=$(file_lines "$RECON_DIR/subdomains/all.txt")
    DNS_VALIDATED=0                         # 1 only if dnsx actually resolved >0
    DNSX_FAILED_CHUNKS=0                    # >0 if any dnsx pass timed out/segfaulted
    # An explicit multi-host scope may contain literal public IP addresses.
    # dnsx is a DNS-name resolver and emits nothing for those inputs, which used
    # to silently remove every IP before HTTP and port scanning.  Resolve names
    # only, then union the already-addressed IP targets back into the probe set.
    DNSX_IP_LITERALS="$RECON_DIR/subdomains/.explicit_ip_literals.txt"
    DNSX_INPUT="$RECON_DIR/subdomains/.dns_name_candidates.txt"
    grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]{1,5})?$' \
        "$RECON_DIR/subdomains/all.txt" > "$DNSX_IP_LITERALS" 2>/dev/null || true
    grep -Ev '^([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]{1,5})?$' \
        "$RECON_DIR/subdomains/all.txt" > "$DNSX_INPUT" 2>/dev/null || true
    DNSX_IP_COUNT=$(file_lines "$DNSX_IP_LITERALS")
    DNSX_NAME_COUNT=$(file_lines "$DNSX_INPUT")
    # v10.6.0 — treat a non-positive cap as UNCAPPED (route to the single-pass
    # branch) instead of chunking with a bogus `split -l 0/-N` that errors out.
    if [ "${DNSX_CAP:-0}" -le 0 ] 2>/dev/null; then
        DNSX_CAP="$ALL_COUNT"
        [ "$DNSX_CAP" -le 0 ] && DNSX_CAP=1
    fi
    if [ "$DNSX_NAME_COUNT" -eq 0 ] && [ "$DNSX_IP_COUNT" -gt 0 ]; then
        cp "$DNSX_IP_LITERALS" "$RECON_DIR/subdomains/resolved.txt"
        DNS_VALIDATED=1
        log_done "DNS resolution not applicable: preserved $DNSX_IP_COUNT explicit IP target(s)"
    elif tool_ok dnsx && [ "${DNSX_SKIP:-0}" != "1" ] && [ -s "$DNSX_INPUT" ]; then
        if [ "$DNSX_NAME_COUNT" -le "$DNSX_CAP" ]; then
            log_step "dnsx resolving $DNSX_NAME_COUNT DNS name(s); preserving $DNSX_IP_COUNT explicit IP target(s)..."
            # v10.6.0 (FIX) — capture the exit status instead of swallowing it with
            # `|| true`. On timeout/segfault/rc!=0, resolved.txt holds only the partial
            # set dnsx flushed before dying; mirror the chunked branch: mark the pass
            # FAILED (so DNS_VALIDATED is NOT set and the wildcard dig-filter still
            # runs) and UNION the full candidate set back (fail-OPEN — httpx probes them).
            if timeout -k 30 300 "$VIK_DNSX_BIN" -silent -a -l "$DNSX_INPUT" </dev/null \
                > "$RECON_DIR/subdomains/resolved.txt" 2>/dev/null; then
                :
            else
                DNSX_FAILED_CHUNKS=1
                cat "$DNSX_INPUT" >> "$RECON_DIR/subdomains/resolved.txt" 2>/dev/null || true
                sort -u -o "$RECON_DIR/subdomains/resolved.txt" "$RECON_DIR/subdomains/resolved.txt"
                log_warn "dnsx single-pass FAILED (timeout/segfault) — $DNSX_NAME_COUNT DNS names kept UNVALIDATED (httpx will filter); resolution is NOT marked DNS-validated"
            fi
        else
            # CRITICAL FIX: a candidate list LARGER than the cap must STILL be resolved. The old
            # code skipped resolution entirely (`cp all.txt resolved.txt`), so httpx drowned in
            # 100k+ UNRESOLVED candidates and surfaced only a few apex hosts — a government-scale
            # wildcard estate (860k unique / 24M raw) collapsed to 9 "live", silently missing every
            # real application/admin subdomain. DEDUP first (alterx can emit 20M+ duplicate
            # permutations), then resolve in DNSX_CAP-sized CHUNKS. split -a 4 gives a 456,976-chunk
            # ceiling; the DEFAULT 2-char suffix caps at 676 and SILENTLY truncates everything past
            # 13.52M lines (split exits 65 but set -e is off, so the loop just runs on the partial set).
            DEDUP="$RECON_DIR/subdomains/.all_dedup.txt"
            sort -u "$DNSX_INPUT" > "$DEDUP"
            UNIQ_COUNT=$(file_lines "$DEDUP")
            CHUNK_DIR="$RECON_DIR/subdomains/.dnsx_chunks"
            rm -rf "$CHUNK_DIR"; mkdir -p "$CHUNK_DIR"
            split -a 4 -l "$DNSX_CAP" "$DEDUP" "$CHUNK_DIR/c_"
            NCHUNK=$(ls "$CHUNK_DIR"/c_* 2>/dev/null | wc -l | tr -d ' ')
            log_step "dnsx resolving $UNIQ_COUNT unique candidates (of $ALL_COUNT) in $NCHUNK chunk(s) of $DNSX_CAP..."
            : > "$RECON_DIR/subdomains/resolved.txt"
            # v10.6.0 (FIX) — a per-chunk dnsx failure (timeout / segfault / rc!=0)
            # was swallowed by `|| true`, so a truncated set was mislabelled as a
            # fully validated resolution. Track failed chunks: accumulate their
            # candidates into .dnsx_failed and, after the loop, UNION them back into
            # resolved.txt (fail-OPEN — httpx still probes them) and refuse to set
            # DNS_VALIDATED when any chunk failed.
            DNSX_FAILED_CHUNKS=0
            DNSX_FAILED_LIST="$RECON_DIR/subdomains/.dnsx_failed.txt"
            : > "$DNSX_FAILED_LIST"
            for _chunk in "$CHUNK_DIR"/c_*; do
                [ -f "$_chunk" ] || continue          # guard: empty glob if split produced nothing
                if timeout -k 30 300 "$VIK_DNSX_BIN" -silent -a -l "$_chunk" </dev/null \
                    >> "$RECON_DIR/subdomains/resolved.txt" 2>/dev/null; then
                    :
                else
                    DNSX_FAILED_CHUNKS=$((DNSX_FAILED_CHUNKS + 1))
                    cat "$_chunk" >> "$DNSX_FAILED_LIST" 2>/dev/null || true
                fi
            done
            if [ "$DNSX_FAILED_CHUNKS" -gt 0 ] && [ -s "$DNSX_FAILED_LIST" ]; then
                # Fail-open: keep the un-validated candidates so httpx still probes them.
                cat "$DNSX_FAILED_LIST" >> "$RECON_DIR/subdomains/resolved.txt"
                log_warn "dnsx: $DNSX_FAILED_CHUNKS/$NCHUNK chunk(s) FAILED (timeout/segfault) — $(file_lines "$DNSX_FAILED_LIST") candidates kept UNVALIDATED (httpx will filter); resolution is NOT marked DNS-validated"
            fi
            rm -rf "$CHUNK_DIR" "$DEDUP"
            rm -f "$DNSX_FAILED_LIST"
            sort -u -o "$RECON_DIR/subdomains/resolved.txt" "$RECON_DIR/subdomains/resolved.txt"
        fi
        if [ "$DNSX_IP_COUNT" -gt 0 ]; then
            cat "$DNSX_IP_LITERALS" >> "$RECON_DIR/subdomains/resolved.txt"
            sort -u -o "$RECON_DIR/subdomains/resolved.txt" "$RECON_DIR/subdomains/resolved.txt"
        fi
        RES_N=$(file_lines "$RECON_DIR/subdomains/resolved.txt")
        # dnsx now ACTUALLY runs (single-pass or chunked), so non-empty output is real resolution.
        # (The old "resolved.txt == all.txt unfiltered" failure was a `cp` no-op that can no longer
        # occur on the dnsx path; the `-lt ALL_COUNT` guard wrongly failed tiny all-resolving lists.)
        # A chunked run with ANY failed chunk is NOT trustworthy as "validated".
        if [ -s "$RECON_DIR/subdomains/resolved.txt" ] && [ "${DNSX_FAILED_CHUNKS:-0}" -eq 0 ]; then
            DNS_VALIDATED=1
            log_done "dnsx: $RES_N resolved (dropped $(( ALL_COUNT - RES_N )) non-resolving candidates)"
        elif [ -s "$RECON_DIR/subdomains/resolved.txt" ]; then
            # output exists but some chunks failed → keep results, do NOT claim validation
            DNS_VALIDATED=0
            log_done "dnsx: $RES_N candidates (partial — $DNSX_FAILED_CHUNKS chunk(s) failed; httpx will filter live)"
        else
            cp "$RECON_DIR/subdomains/all.txt" "$RECON_DIR/subdomains/resolved.txt"
            log_warn "dnsx resolved 0/unfiltered — falling back to $ALL_COUNT unresolved candidates (httpx will filter live)"
        fi
    else
        # No resolver available (or explicitly skipped): do NOT claim resolution.
        cp "$RECON_DIR/subdomains/all.txt" "$RECON_DIR/subdomains/resolved.txt"
        if ! tool_ok dnsx; then
            log_warn "dnsx not installed — $ALL_COUNT brute-force candidates UNRESOLVED (httpx will filter live)"
        else
            log_warn "dnsx skipped (DNSX_SKIP=1) — $ALL_COUNT candidates UNRESOLVED (httpx will filter live)"
        fi
    fi
    rm -f "$DNSX_IP_LITERALS" "$DNSX_INPUT" 2>/dev/null || true
    # v9.2.0 (P1-7) — when DNS wildcard was detected, every brute-forced
    # candidate "resolves" to the same dead IP. Filter the resolved list
    # using the wildcard IP we captured during _detect_dns_wildcard so
    # downstream Phase 3 (httpx) and Phase 4 (dirsearch) don't waste hours
    # probing a single virtual host 1000+ times. Apex is always preserved.
    # v9.23: runs unconditionally whenever a wildcard IP was captured (the old
    # WILDCARD_DNS=1 extra gate is gone — WILDCARD_DNS_IP is set only when a
    # wildcard was actually detected, which is the correct trigger).
    # v10.6.0 (FIX 2/3) — this dig-based wildcard filter:
    #   (a) MUST NOT run on a dnsx-VALIDATED set. dnsx already resolved every host;
    #       re-pruning here dropped REAL hosts that legitimately share a wildcard /
    #       load-balancer front-end IP. Gate the whole block on DNS_VALIDATED!=1.
    #   (b) is a SECOND unbounded full-DNS pass (xargs -P16 dig over ALL of
    #       resolved.txt). Cap its input at DIG_FILTER_CAP (default 20000) so a
    #       large estate can't trigger a multi-hour re-resolution.
    #   (c) per-host check is now fail-OPEN: keep the host on an empty/timeout dig,
    #       and keep it if ANY A record is not the wildcard IP (multi-A LB hosts).
    DIG_FILTER_CAP="${DIG_FILTER_CAP:-20000}"
    if [ -n "${WILDCARD_DNS_IP:-}" ] && command -v dig &>/dev/null \
       && [ "${DNS_VALIDATED:-0}" != "1" ]; then
        TOTAL_BEFORE=$(file_lines "$RECON_DIR/subdomains/resolved.txt")
        DIG_INPUT="$RECON_DIR/subdomains/resolved.txt"
        if [ "${DIG_FILTER_CAP:-0}" -gt 0 ] 2>/dev/null && [ "$TOTAL_BEFORE" -gt "$DIG_FILTER_CAP" ]; then
            DIG_INPUT="$RECON_DIR/subdomains/.dig_filter_input.txt"
            head -n "$DIG_FILTER_CAP" "$RECON_DIR/subdomains/resolved.txt" > "$DIG_INPUT"
            log_warn "Wildcard dig-filter input capped at $DIG_FILTER_CAP/$TOTAL_BEFORE (raise DIG_FILTER_CAP to widen); remaining hosts pass through unfiltered"
        fi
        FILTERED="$RECON_DIR/subdomains/.resolved.filtered.txt"
        : > "$FILTERED"
        # Always keep the apex
        echo "$TARGET" >> "$FILTERED"
        # If we capped, the un-examined tail is kept verbatim (fail-open).
        if [ "$DIG_INPUT" != "$RECON_DIR/subdomains/resolved.txt" ]; then
            tail -n +"$(( DIG_FILTER_CAP + 1 ))" "$RECON_DIR/subdomains/resolved.txt" >> "$FILTERED" 2>/dev/null || true
        fi
        # v10.6.0 — match against the FULL wildcard IP SET (all round-robin IPs
        # seen during detection), not just the first. Write the set to a temp file
        # and drop a host only when EVERY one of its A records is in that set.
        WC_IP_FILE="$RECON_DIR/subdomains/.wildcard_ips.txt"
        printf '%s\n' "${WILDCARD_DNS_IPS:-$WILDCARD_DNS_IP}" \
            | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u > "$WC_IP_FILE" 2>/dev/null || true
        # Parallel dig with xargs. Fail-OPEN: drop a host ONLY when it resolves AND
        # EVERY A record is in the wildcard IP set. Empty/timeout dig → keep the host.
        xargs -P 16 -I{} sh -c '
            host="$1"; wc_file="$2"
            [ "$host" = "$3" ] && exit 0   # apex already added
            real=$(dig +short +time=2 +tries=1 "$host" A 2>/dev/null \
                | grep -E "^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$")
            if [ -z "$real" ]; then
                echo "$host"; exit 0       # fail-open: empty/timeout/non-A → keep
            fi
            # keep if ANY A record is NOT in the wildcard IP set (multi-IP LB hosts).
            # grep -Fxv -f drops the wildcard IPs; a surviving line = a real IP.
            if printf "%s\n" "$real" | grep -Fxv -f "$wc_file" >/dev/null 2>&1; then
                echo "$host"
            fi
        ' _ {} "$WC_IP_FILE" "$TARGET" < "$DIG_INPUT" >> "$FILTERED" 2>/dev/null || true
        rm -f "$WC_IP_FILE"
        sort -u "$FILTERED" > "$RECON_DIR/subdomains/resolved.txt" 2>/dev/null
        rm -f "$FILTERED"
        [ "$DIG_INPUT" != "$RECON_DIR/subdomains/resolved.txt" ] && rm -f "$DIG_INPUT"
        TOTAL_AFTER=$(file_lines "$RECON_DIR/subdomains/resolved.txt")
        log_step "Wildcard DNS filter: $TOTAL_BEFORE → $TOTAL_AFTER hosts (dropped $(( TOTAL_BEFORE - TOTAL_AFTER )) wildcard-only candidates)"
    elif [ -n "${WILDCARD_DNS_IP:-}" ] && [ "${DNS_VALIDATED:-0}" = "1" ]; then
        log_step "Wildcard DNS filter: SKIPPED — set is dnsx-validated (dig re-prune would drop real LB/wildcard-shared hosts)"
    fi
    if [ "${DNS_VALIDATED:-0}" = "1" ]; then
        log_done "Resolved hosts: $(file_lines "$RECON_DIR/subdomains/resolved.txt") (DNS-validated; httpx will probe live)"
    else
        log_done "Brute-force candidates: $(file_lines "$RECON_DIR/subdomains/resolved.txt") (UNRESOLVED; httpx will filter live)"
    fi
    # v10.6.0 — authoritative Phase-2 completion marker (resume gates on this).
    date '+%Y-%m-%d %H:%M:%S' > "$RECON_DIR/subdomains/.dns.done" 2>/dev/null || true
fi  # end Phase 2 resume skip

RESOLVED_FILE="$RECON_DIR/subdomains/resolved.txt"
RESOLVED_COUNT=$(file_lines "$RESOLVED_FILE")
# v10.6.0 — PROBED_COUNT is the size of the set actually fed to httpx (used for
# batch math). It defaults to the honest RESOLVED_COUNT and is narrowed only when
# PROBE_CAP trims the probe set; RESOLVED_COUNT itself stays the honest total.
PROBED_COUNT="$RESOLVED_COUNT"

# ── Large-target adaptive tuning ─────────────────────────────────────────────
# For targets with many resolved subdomains, probing all of them serially with
# BATCH_SIZE=5 causes thousands of httpx invocations and always hits the recon
# timeout before httpx_full.txt is populated.  Scale up automatically.
LARGE_TARGET=0
HTTPX_TARGET_FILE="$RESOLVED_FILE"   # default: probe everything
# v10.6.0 — httpx liveness-probe cap on large targets is now env-controllable
# (was hardcoded 1500). PROBE_CAP=0 means NO cap → probe every resolved host
# (full subdomain coverage on big estates, at the cost of a longer probe).
PROBE_CAP="${PROBE_CAP:-1500}"

# v10.6.0 — random-sample helper: macOS lacks `shuf`. Prefer shuf → gshuf →
# `sort -R` so the PROBE_CAP fill is a RANDOM sample, not an alphabetical
# head (the old `head` truncation deterministically dropped the back half of
# the alphabet — z* hosts were never probed on a capped large estate).
_rand_head() {  # _rand_head <n> < input
    local _n="$1"
    if command -v shuf &>/dev/null; then shuf | head -n "$_n"
    elif command -v gshuf &>/dev/null; then gshuf | head -n "$_n"
    else sort -R | head -n "$_n"; fi
}

if [ "$RESOLVED_COUNT" -gt 5000 ] && [ "$PROBE_CAP" -gt 0 ]; then
    LARGE_TARGET=1
    BATCH_SIZE=100
    _KW_CAP=$(( PROBE_CAP * 2 / 3 )); _FILL_CAP=$(( PROBE_CAP - _KW_CAP ))
    log_warn "Large target: $RESOLVED_COUNT resolved hosts — switching to BATCH_SIZE=100"
    log_step "Building priority-filtered probe list (keyword + cap $PROBE_CAP)..."
    PRIORITY_PROBE="$RECON_DIR/subdomains/priority_probe.txt"
    # Step 1: keyword-priority hosts first (random sample within the keyword set)
    grep -iE "(admin|api|portal|login|vpn|mail|dev|staging|test|beta|upload|backup|legacy|ftp|app|dashboard|internal|intranet|monitor|jenkins|grafana|kibana|jira|proxy|gateway|auth|oauth|token|swagger|openapi|console|manage|corp|secure|access|secret|config|db|database|git|ci|cd|build|deploy|infra|cloud|prod|uat|qa|preprod)" \
        "$RESOLVED_FILE" 2>/dev/null | _rand_head "$_KW_CAP" > "$PRIORITY_PROBE" || true
    # Step 2: fill up to PROBE_CAP with a RANDOM sample of remaining hosts (was an
    # alphabetical `head`, which silently never probed the tail of the alphabet)
    grep -vxFf "$PRIORITY_PROBE" "$RESOLVED_FILE" 2>/dev/null | _rand_head "$_FILL_CAP" >> "$PRIORITY_PROBE" || true
    awk '!seen[$0]++' "$PRIORITY_PROBE" > "${PRIORITY_PROBE}.dedup" && mv "${PRIORITY_PROBE}.dedup" "$PRIORITY_PROBE"
    PRIORITY_COUNT=$(file_lines "$PRIORITY_PROBE")
    # v10.6.0 — keep RESOLVED_COUNT as the HONEST total resolved; use a separate
    # PROBED_COUNT for batch math. The old code overwrote RESOLVED_COUNT with the
    # capped subset, so every downstream "resolved hosts" figure under-reported.
    PROBED_COUNT="$PRIORITY_COUNT"
    if [ "$RESOLVED_COUNT" -gt "$PROBED_COUNT" ]; then
        log_warn "PROBE_CAP=$PROBE_CAP — $(( RESOLVED_COUNT - PROBED_COUNT )) live host(s) of $RESOLVED_COUNT will NOT be httpx-probed (raise PROBE_CAP or set 0 to probe all)"
    fi
    log_step "Priority probe list: $PRIORITY_COUNT hosts (from $RESOLVED_COUNT resolved)"
    HTTPX_TARGET_FILE="$PRIORITY_PROBE"

elif [ "$RESOLVED_COUNT" -gt 5000 ]; then
    # PROBE_CAP=0 → uncapped: probe ALL resolved hosts (full coverage, slower)
    LARGE_TARGET=1
    BATCH_SIZE=100
    log_warn "Large target: $RESOLVED_COUNT resolved hosts, PROBE_CAP=0 — probing ALL (uncapped)"

elif [ "$RESOLVED_COUNT" -gt 1000 ]; then
    LARGE_TARGET=1
    BATCH_SIZE=50
    log_warn "Medium-large target: $RESOLVED_COUNT resolved hosts — switching to BATCH_SIZE=50"
fi

# ── gap #4 (v10.6.0): the apex must ALWAYS be probed ─────────────────────────
# Under wildcard DNS, every permutation candidate "resolves", and the capped
# priority-probe list (keyword-first, 1500) crowded the bare apex out — a live
# target (HTTP 200) was reported "0 live hosts" and never assessed. Force the
# apex (+ www) to the TOP of the probe set for domain targets, regardless of
# wildcard / cap / keywords, so the real site is always tested.
if [[ ! "$TARGET" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ]]; then
    _PROBE_WITH_APEX="$RECON_DIR/subdomains/.probe_with_apex.txt"
    # P0: www is force-added ONLY when in scope — under scope-lock (apex-only allowlist) it is
    # dropped. In a normal (non-scope-lock) run _host_in_scope always allows, preserving behavior.
    { echo "$TARGET"; _host_in_scope "www.$TARGET" && echo "www.$TARGET"; cat "$HTTPX_TARGET_FILE" 2>/dev/null; } \
        | awk 'NF && !seen[$0]++' > "$_PROBE_WITH_APEX" 2>/dev/null || true
    _scope_filter_file "$_PROBE_WITH_APEX"
    if [ -s "$_PROBE_WITH_APEX" ]; then
        HTTPX_TARGET_FILE="$_PROBE_WITH_APEX"
        # PROBED_COUNT tracks the actual probe-set size; RESOLVED_COUNT stays honest.
        PROBED_COUNT=$(file_lines "$HTTPX_TARGET_FILE")
        log_step "Primary targets included after scope filtering — $PROBED_COUNT hosts to probe"
    fi
fi

# ============================================================
# Phase 3: HTTP Probing in Batches of BATCH_SIZE
# ============================================================
echo ""
log_info "Phase 3: HTTP Probing in batches of $BATCH_SIZE (probing: $PROBED_COUNT of $RESOLVED_COUNT resolved)"
# v10.6.0 — resume gates on the .probe.done COMPLETION marker, not the
# httpx_full.txt data artefact. httpx_full.txt is truncated then appended one
# batch at a time, so a kill mid-batch-loop previously left a non-empty PARTIAL
# file that phase_done treated as "done", silently locking in an incomplete
# live-host set on --resume (same fix already applied to Phases 1 and 2).
if [ ! -e "$RECON_DIR/live/.probe.failed" ] && phase_done "$RECON_DIR/live/.probe.done"; then true; else

# A new attempt invalidates the old completion marker before any child starts.
# Keep a failure/in-progress marker until EVERY required invocation exits zero,
# so interrupted or partially failed attempts cannot be trusted by --resume.
mkdir -p "$RECON_DIR/live"
rm -f "$RECON_DIR/live/.probe.done"
RECON_PROBE_FAILED=1; export RECON_PROBE_FAILED
echo "httpx probing incomplete (attempt in progress) — re-run/--resume required" \
    > "$RECON_DIR/live/.probe.failed"
printf '\n=== probe attempt %s ===\n' "$(date '+%Y-%m-%d %H:%M:%S')" \
    >> "$RECON_DIR/live/httpx_stderr.log"
printf '\n# probe attempt %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" \
    >> "$RECON_DIR/live/httpx_exit_codes.tsv"
PROBE_CRASHES=0
_record_probe_exit() {
    local label="$1" rc="$2"
    printf '%s\t%s\n' "$label" "$rc" >> "$RECON_DIR/live/httpx_exit_codes.tsv"
    if [ "$rc" -ne 0 ]; then
        PROBE_CRASHES=$(( PROBE_CRASHES + 1 ))
        log_warn "httpx $label exited abnormally (rc=$rc) — probe coverage incomplete, even if output was produced"
    fi
}

if [ "${HTTPX_HEALTHY:-0}" != 1 ]; then
    # P1 fail-closed: a missing / segfaulting / hanging / Python httpx must NOT
    # be treated as "0 live hosts". Abort the probe phase WITHOUT writing
    # .probe.done, so --resume re-runs it once httpx is fixed, and signal the
    # orchestrator via RECON_PROBE_FAILED instead of proceeding on an empty set.
    RECON_PROBE_FAILED=1; export RECON_PROBE_FAILED
    mkdir -p "$RECON_DIR/live"
    echo "httpx unhealthy (failed bounded -version/banner check) — probe phase not run" \
        > "$RECON_DIR/live/.probe.failed" 2>/dev/null || true
    log_err "httpx failed semantic health check — Phase-3 HTTP probing ABORTED (NOT marked complete)."
    log_err "  Fix ProjectDiscovery httpx and re-run (or --resume). Downstream phases would otherwise assess an empty live set as authoritative."
else
    # Clear previous output
    : > "$RECON_DIR/live/httpx_full.txt"
    : > "$RECON_DIR/live/httpx_all_tech.txt"

    # ── P1: guaranteed core-hosts probe (apex/www/target), BEFORE the mass loop ──
    # The mass batch loop can be collateral-killed by CDN/WAF rate-limiting when a
    # large brute-force/wildcard candidate set floods the edge (real run: a 1502-host
    # probe of a wildcard-inflated domain → CDN throttled → the live www [200] reported
    # DEAD → "0 live hosts"), and when enumeration returns 0 only the apex/www are in
    # scope (WAF-fronted apex). Probe the core hosts in ISOLATION first — browser UA,
    # low concurrency, retries — so the primary site is captured cleanly, before any
    # flood-induced throttling, regardless of the mass probe's fate.
    if [[ ! "$TARGET" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ]]; then
        _CORE_HOSTS="$RECON_DIR/subdomains/.core_hosts.txt"
        { echo "$TARGET"; _host_in_scope "www.$TARGET" && echo "www.$TARGET"; } \
            | awk 'NF && !seen[$0]++' > "$_CORE_HOSTS" 2>/dev/null || true
        _scope_filter_file "$_CORE_HOSTS"
        if [ -s "$_CORE_HOSTS" ]; then
            log_step "Core-hosts probe (in-scope primary hosts, isolated + browser UA)"
            timeout 45 "$HTTPX_BIN" -l "$_CORE_HOSTS" \
                -silent -status-code -title -tech-detect -content-length -ip -no-fallback -no-color \
                -threads 2 -rate-limit 5 -timeout 12 -retries 1 \
                -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36" \
                2>> "$RECON_DIR/live/httpx_stderr.log" >> "$RECON_DIR/live/httpx_full.txt"
            _CORE_RC=$?
            _record_probe_exit "core-hosts" "$_CORE_RC"
            _CORE_N=$(file_lines "$RECON_DIR/live/httpx_full.txt")
            if [ "$_CORE_N" -eq 0 ]; then
                # httpx intermittently trips Akamai/CDN bot-mitigation (TLS/JA3 or the
                # -tech-detect probe fingerprint) even when the host is 200 to a browser.
                # curl is far more forgiving here — fall back to it and synthesize a
                # minimal live line ("scheme://host [code]") so the primary site is still
                # captured. Downstream phases re-fetch, so title/tech/ip filled later.
                log_step "Core-hosts httpx empty — curl fallback (browser UA, retries)"
                while IFS= read -r _ch; do
                    [ -z "$_ch" ] && continue
                    for _sch in https http; do
                        _cc=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 20 --retry 2 --retry-delay 2 \
                              -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36" \
                              "$_sch://$_ch" 2>/dev/null | tail -c 3)
                        # accept ONLY a real HTTP status (1xx–5xx). 000 / empty = connection
                        # failed/throttled — do NOT synthesize a fake-live host.
                        if printf '%s' "$_cc" | grep -qE '^[1-5][0-9][0-9]$'; then
                            echo "$_sch://$_ch [$_cc]" >> "$RECON_DIR/live/httpx_full.txt"
                            break
                        fi
                    done
                done < "$_CORE_HOSTS"
                _CORE_N=$(file_lines "$RECON_DIR/live/httpx_full.txt")
            fi
            if [ "$_CORE_N" -gt 0 ]; then
                log_ok "Core-hosts probe: $_CORE_N live (primary site reachable)"
            else
                log_warn "Core-hosts probe: apex/www unreachable via httpx AND curl — host may be blocking this source"
            fi
        fi
    fi

    # Every nonzero exit makes coverage incomplete, regardless of partial output
    # or successful core/neighboring batches. PROBE_CRASHES includes core + retry.
    BATCH_NUM=0
    TOTAL_BATCHES=$(( (PROBED_COUNT + BATCH_SIZE - 1) / BATCH_SIZE ))

    # Split resolved file into batches and process each
    BATCH_NUM=0
    split -l "$BATCH_SIZE" "$HTTPX_TARGET_FILE" "$RECON_DIR/subdomains/batch_"

    # Max seconds a single batch is allowed to run before we skip it
    # × 2 multiplier + 60s buffer accommodates slow gov.in-class servers
    BATCH_WATCHDOG=$(( HTTP_PROBE_TIMEOUT * BATCH_SIZE * 2 + 60 ))

    for BATCH_FILE in "$RECON_DIR/subdomains/batch_"*; do
        [ -f "$BATCH_FILE" ] || continue
        # A resumed directory can contain leftover batches from a wider scan.
        _scope_filter_file "$BATCH_FILE"
        [ -s "$BATCH_FILE" ] || continue
        BATCH_NUM=$((BATCH_NUM + 1))
        BATCH_NAME=$(basename "$BATCH_FILE")

        BATCH_HOSTS=$(file_lines "$BATCH_FILE")
        LIVE_SO_FAR=$(file_lines "$RECON_DIR/live/httpx_full.txt")
        BATCH_START=$(date +%s)
        log_step "Batch $BATCH_NUM/$TOTAL_BATCHES — probing $BATCH_HOSTS hosts... (live so far: $LIVE_SO_FAR | $(date '+%H:%M:%S'))"

        # httpx: tech-detect skipped on first fast pass; added via separate run below
        # -no-fallback prevents HTTPS→HTTP retry loops that cause hangs
        # timeout(1) is a hard OS-level watchdog — kills httpx if it exceeds BATCH_WATCHDOG
        # v9.x: httpx-only resolution (dnsx removed). Explicit -timeout/-retries/-threads
        # so each batch fails fast on dead hosts instead of stalling.
        timeout "$BATCH_WATCHDOG" \
        "$HTTPX_BIN" -l "$BATCH_FILE" \
            -silent \
            -status-code \
            -title \
            -tech-detect \
            -content-length \
            -ip \
            -no-fallback \
            -no-color \
            -threads 50 \
            -rate-limit "$RATE_LIMIT" \
            -timeout 6 \
            -retries 1 \
            2>> "$RECON_DIR/live/httpx_stderr.log" >> "$RECON_DIR/live/httpx_full.txt"
        BATCH_RC=$?

        BATCH_END=$(date +%s)
        BATCH_ELAPSED=$(( BATCH_END - BATCH_START ))
        NEW_LIVE=$(file_lines "$RECON_DIR/live/httpx_full.txt")
        BATCH_FOUND=$(( NEW_LIVE - LIVE_SO_FAR ))
        # Exit-zero with no lines is a valid empty result; nonzero with any
        # number of lines is a failed invocation whose remaining hosts are unknown.
        _record_probe_exit "batch-$BATCH_NUM" "$BATCH_RC"
        log_step "  → Batch $BATCH_NUM done in ${BATCH_ELAPSED}s | found $BATCH_FOUND live hosts this batch | total live: $NEW_LIVE"

        rm -f "$BATCH_FILE"
    done

    # P1: dedup by URL (first field) keeping FIRST occurrence — the isolated core-hosts
    # probe wrote first, so its clean result wins over any rate-limited duplicate the
    # mass loop appended for the same apex/www host.
    if [ -s "$RECON_DIR/live/httpx_full.txt" ]; then
        awk '!seen[$1]++' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/.httpx_dedup.txt" 2>/dev/null \
            && mv "$RECON_DIR/live/.httpx_dedup.txt" "$RECON_DIR/live/httpx_full.txt"
    fi

    LIVE_COUNT=$(file_lines "$RECON_DIR/live/httpx_full.txt")

    if [ "$LIVE_COUNT" -eq 0 ] && [ "$PROBED_COUNT" -gt 0 ] && { [ "${SCOPE_LOCK:-0}" = "1" ] || [ "$PROBED_COUNT" -le 50 ]; }; then
        SCHEME_RETRY_FILE="$RECON_DIR/live/.scheme_retry.txt"
        awk '{print "https://" $0 ORS "http://" $0}' "$HTTPX_TARGET_FILE" \
            | awk '!seen[$0]++' > "$SCHEME_RETRY_FILE" 2>/dev/null || true
        if [ -s "$SCHEME_RETRY_FILE" ]; then
            RETRY_COUNT=$(file_lines "$SCHEME_RETRY_FILE")
            log_step "No live hosts on bare-host probe — retrying explicit http:// and https:// URLs ($RETRY_COUNT targets)..."
            timeout "$BATCH_WATCHDOG" \
            "$HTTPX_BIN" -l "$SCHEME_RETRY_FILE" \
                -silent \
                -status-code \
                -title \
                -tech-detect \
                -content-length \
                -ip \
                -no-fallback \
                -no-color \
                -threads "$THREADS" \
                -rate-limit "$RATE_LIMIT" \
                -timeout "$HTTP_PROBE_TIMEOUT" \
                2>> "$RECON_DIR/live/httpx_stderr.log" >> "$RECON_DIR/live/httpx_full.txt"
            _RETRY_RC=$?
            _record_probe_exit "scheme-retry" "$_RETRY_RC"
            sort -u "$RECON_DIR/live/httpx_full.txt" -o "$RECON_DIR/live/httpx_full.txt" 2>/dev/null || true
            LIVE_COUNT=$(file_lines "$RECON_DIR/live/httpx_full.txt")
        fi
        rm -f "$SCHEME_RETRY_FILE"
    fi

    if [ "$PROBE_CRASHES" -eq 0 ]; then
        log_ok "HTTP probing complete — $LIVE_COUNT live hosts found"
    else
        log_warn "HTTP probing incomplete — $LIVE_COUNT live hosts found in partial output"
    fi

    # Extract clean URL list
    awk '{print $1}' "$RECON_DIR/live/httpx_full.txt" \
        | sort -u > "$RECON_DIR/live/urls.txt" 2>/dev/null || true

    # Separate by status
    grep '\[200\]'   "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_200.txt"  2>/dev/null || true
    grep -E '\[30[12378]\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_3xx.txt" 2>/dev/null || true
    grep '\[403\]'   "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_403.txt"  2>/dev/null || true
    grep '\[401\]'   "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_401.txt"  2>/dev/null || true
    grep '\[429\]'   "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_429.txt"  2>/dev/null || true

    # Extract unique IPs from httpx output (needed for vhost discovery Phase 7.5).
    # v9.x change: dnsx is gone, so this awk pass is the ONLY source of IPs.
    # httpx -ip outputs IP as a bracketed field: https://host [200] [...] [1.2.3.4]
    awk -F'[][]' '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\./) print $i}' \
        "$RECON_DIR/live/httpx_full.txt" \
        | sort -u > "$RECON_DIR/live/ips.txt" 2>/dev/null || true

    # v9.5.0 — cdncheck tags each live IP with the CDN/WAF/cloud-provider
    # fronting it (Cloudflare/Akamai/CloudFront/Fastly/Azure FD/GCP LB/etc.).
    # Downstream phases (port scan, vuln scan) can skip CDN-fronted hosts to
    # avoid wasting requests against the edge instead of the origin. Output
    # is `live/cdn_map.json`: {ip: {cdn: name, type: cdn|waf|cloud, source: ...}}.
    if tool_ok cdncheck && [ -s "$RECON_DIR/live/ips.txt" ]; then
        log_step "cdncheck (CDN/WAF/cloud-provider tagging)..."
        # v9.23 — current cdncheck dropped the `-json` flag in favour of `-jsonl`.
        # Passing `-json` made the binary print "flag provided but not defined:
        # -json" which (with `|| true` swallowing the failure) got written INTO
        # cdn_map.json and still logged "cdncheck: 0" as if it succeeded.
        # Feature-detect the right flag, then validate the output is real JSON.
        CDN_JSON_FLAG="-jsonl"
        cdncheck -h 2>&1 | grep -qE '(^|[^-])-json([^l]|$)' && CDN_JSON_FLAG="-json"
        cdncheck -i "$RECON_DIR/live/ips.txt" -resp "$CDN_JSON_FLAG" -silent \
            > "$RECON_DIR/live/cdn_map.json" 2>/dev/null || true
        # Validate: first non-empty line must look like JSON ({ or [), otherwise
        # cdncheck emitted an error string — discard it and warn instead of
        # silently logging a bogus "0".
        if [ -s "$RECON_DIR/live/cdn_map.json" ] \
           && head -1 "$RECON_DIR/live/cdn_map.json" | grep -q '^[[:space:]]*[{[]'; then
            CDN_HITS=$(grep -c '"cdn"\|"waf"' "$RECON_DIR/live/cdn_map.json" 2>/dev/null || echo 0)
            log_done "cdncheck: $CDN_HITS CDN/WAF-fronted hosts identified"
        else
            CDN_ERR=$(head -1 "$RECON_DIR/live/cdn_map.json" 2>/dev/null)
            : > "$RECON_DIR/live/cdn_map.json"
            log_warn "cdncheck: failed / produced no valid JSON${CDN_ERR:+ ($CDN_ERR)} — CDN tagging skipped"
        fi
    fi

    # v10.6 — DETECTING a CDN/WAF isn't enough: the edge then stonewalls the scan
    # (the public host 403s/challenges). HUNT THE ORIGIN so downstream phases can
    # test it DIRECTLY. Mine the enumerated estate for a non-proxied sibling that
    # leaks the origin IP, then verify each candidate with a Host-header probe.
    # Output: live/cf_origin.json {target:{verified:[{ip,status,title}], bypass}}.
    _CFH="$(dirname "$0")/cf_origin_hunt.py"
    # P0: cf_origin_hunt actively probes OFF-SCOPE sibling hosts / candidate origin IPs (WAF bypass) —
    # that is host-discovery expansion, so it is disabled entirely under scope-lock.
    if [ "$SCOPE_LOCK" = "1" ]; then
        log_warn "Origin-IP discovery (cf_origin_hunt) SKIPPED under scope-lock (off-scope host expansion)"
    elif [ -s "$RECON_DIR/live/cdn_map.json" ] \
       && grep -q '"cdn"\|"waf"' "$RECON_DIR/live/cdn_map.json" 2>/dev/null \
       && [ -f "$_CFH" ] && command -v python3 >/dev/null 2>&1; then
        # Feed the DNS-RESOLVED hosts (dozens), NOT all.txt — which carries thousands of
        # alterx permutations that mostly NXDOMAIN. Resolving those sequentially in
        # classify() was the real budget-killer (thousands of lookups on a real estate). Prefer
        # resolved.txt; fall back to all.txt only if it is absent.
        _SUBS="$RECON_DIR/subdomains/resolved.txt"; [ -s "$_SUBS" ] || _SUBS="$RECON_DIR/subdomains/all.txt"
        log_step "cf_origin_hunt (Cloudflare/CDN origin discovery — WAF bypass)..."
        # --deadline 180 < the 220s wrapper: the module self-bounds its concurrent
        # probe phase and ALWAYS writes cf_origin.json before the hard kill (sequential
        # probes previously overran the wrapper and the module died with no output).
        if timeout 220 python3 "$_CFH" --target "$TARGET" --deadline 180 \
               --subdomains-file "$_SUBS" --out "$RECON_DIR/live/cf_origin.json" 2>/dev/null \
           && grep -q '"bypass": true' "$RECON_DIR/live/cf_origin.json" 2>/dev/null; then
            _ORIG=$(grep -oE '"ip": "[^"]+"' "$RECON_DIR/live/cf_origin.json" 2>/dev/null | head -1 | cut -d'"' -f4)
            log_done "CF BYPASS — origin reachable: ${_ORIG:-found} (Host-header) → live/cf_origin.json"
        else
            log_warn "cf_origin_hunt: no verified origin (target not CDN-fronted, or origin not exposed)"
        fi
    fi

    log_done "200 OK:         $(file_lines "$RECON_DIR/live/status_200.txt")"
    log_done "3xx Redirect:   $(file_lines "$RECON_DIR/live/status_3xx.txt")"
    log_done "403 Forbidden:  $(file_lines "$RECON_DIR/live/status_403.txt")"
    log_done "401 Auth Req:   $(file_lines "$RECON_DIR/live/status_401.txt")"
    log_done "429 Rate Limit: $(file_lines "$RECON_DIR/live/status_429.txt")"

    RATE_429_COUNT=$(file_lines "$RECON_DIR/live/status_429.txt")
    if [ "$LIVE_COUNT" -gt 0 ] && [ "$RATE_429_COUNT" -gt 0 ]; then
        RATE_429_PCT=$(( RATE_429_COUNT * 100 / LIVE_COUNT ))
        if [ "$RATE_429_PCT" -ge 40 ]; then
            RATE_LIMIT=40
            THREADS=12
            log_warn "Adaptive throttling: 429 rate ${RATE_429_PCT}% — reducing to $RATE_LIMIT rps / $THREADS threads for later phases"
        elif [ "$RATE_429_PCT" -ge 20 ]; then
            RATE_LIMIT=75
            THREADS=20
            log_warn "Adaptive throttling: 429 rate ${RATE_429_PCT}% — reducing to $RATE_LIMIT rps / $THREADS threads for later phases"
        fi
    fi
    # v10.6.0 — authoritative Phase-3 completion marker. Written ONLY after the
    # full batch loop AND downstream URL/IP/status extraction complete; a kill
    # mid-loop leaves no marker, so --resume re-runs the probe instead of locking
    # in a partial live set. MUST stay outside the batch loop.
    # A failed core, batch, or retry invocation makes the entire inventory
    # incomplete. Successful neighbors and partial stdout cannot certify it.
    if [ "${PROBE_CRASHES:-0}" -gt 0 ]; then
        RECON_PROBE_FAILED=1; export RECON_PROBE_FAILED
        rm -f "$RECON_DIR/live/.probe.done"
        echo "httpx failed on $PROBE_CRASHES invocation(s) — live inventory is incomplete; see httpx_exit_codes.tsv and httpx_stderr.log" \
            > "$RECON_DIR/live/.probe.failed" 2>/dev/null || true
        log_err "Phase-3 ABORTED — $PROBE_CRASHES httpx invocation(s) failed; preserving partial output for diagnostics only."
        log_err "  .probe.done NOT written — re-run/--resume will re-probe. Do not trust this run's live set."
    else
        date '+%Y-%m-%d %H:%M:%S' > "$RECON_DIR/live/.probe.done" 2>/dev/null || true
        rm -f "$RECON_DIR/live/.probe.failed" 2>/dev/null || true   # all required invocations succeeded
        RECON_PROBE_FAILED=0; export RECON_PROBE_FAILED
    fi
fi
fi  # end Phase 3 resume skip

# ============================================================
# Phase 3.5: TLS Cert SAN Harvest (v9.0 — P11)
# Pulls Subject-Alternative-Names from each live host's TLS cert.
# Often surfaces adjacent client domains that subdomain-enum sources miss
# (during the live engagement this surfaced clientd.com from the IIS
# host's cert in 60 seconds; subfinder + amass + assetfinder produced 0 hits).
# ============================================================
echo ""
log_info "Phase 3.5: TLS Cert SAN Harvest"
mkdir -p "$RECON_DIR/certs"
if phase_done "$RECON_DIR/certs/sans.txt"; then true; else
if tool_ok tlsx && [ -s "$RECON_DIR/live/ips.txt" ]; then
    log_step "tlsx (Subject-Alternative-Name extraction)..."
    cat "$RECON_DIR/live/ips.txt" \
        | tlsx -san -cn -resp-only -silent -c 30 2>/dev/null \
        | sort -u > "$RECON_DIR/certs/sans.txt" || true
    SAN_COUNT=$(file_lines "$RECON_DIR/certs/sans.txt")
    log_done "tlsx: $SAN_COUNT cert SAN/CN values"

    # Diff SANs vs known subs → in-scope new hosts + out-of-scope candidates.
    # Summary JSON keeps count+sample for reports (alterx-style; no SAN dump).
    TLSX_SCOPE_FLAGS=()
    [ "$SCOPE_LOCK" = "1" ] && TLSX_SCOPE_FLAGS=(--allow-file "$SCOPE_ALLOW_FILE")
    python3 "$SCRIPT_DIR/recon_enrichment.py" tlsx-feedback \
        --sans "$RECON_DIR/certs/sans.txt" \
        --known "$RECON_DIR/subdomains/all.txt" \
        --target "$TARGET" \
        --out-in-scope "$RECON_DIR/certs/in_scope_new.txt" \
        --out-candidates "$RECON_DIR/certs/scope_candidates.txt" \
        --summary-out "$RECON_DIR/certs/summary.json" \
        --sample 20 \
        ${TLSX_SCOPE_FLAGS[@]+"${TLSX_SCOPE_FLAGS[@]}"} \
        >/dev/null 2>&1 || true
    # SANs are passive evidence, not authority to widen an exact-host scan.
    # Keep the original candidate corpus while filtering the execution delta.
    if [ "$SCOPE_LOCK" = "1" ]; then
        cp "$RECON_DIR/certs/scope_candidates.txt" "$RECON_DIR/certs/san_candidates.txt" 2>/dev/null || true
        _scope_filter_file "$RECON_DIR/certs/in_scope_new.txt"
    fi
    NEW=$(file_lines "$RECON_DIR/certs/scope_candidates.txt")
    IN_NEW=$(file_lines "$RECON_DIR/certs/in_scope_new.txt")
    if [ "${NEW:-0}" -gt 0 ]; then
        log_warn "tlsx surfaced $NEW domain(s) not in subdomain enum ($IN_NEW in-scope) — see certs/scope_candidates.txt + certs/summary.json"
    fi
    # Feed in-scope SAN hostnames back into subdomain corpus for later phases /
    # resume runs (bounded; does not re-run Phase 3 httpx in this pass).
    if [ "${TLSX_FEEDBACK:-1}" = "1" ] && [ "${IN_NEW:-0}" -gt 0 ]; then
        cat "$RECON_DIR/subdomains/all.txt" "$RECON_DIR/certs/in_scope_new.txt" 2>/dev/null \
            | tr '[:upper:]' '[:lower:]' | sed 's/^\*\.//' | sort -u \
            > "$RECON_DIR/subdomains/all.txt.tlsx" 2>/dev/null \
            && mv "$RECON_DIR/subdomains/all.txt.tlsx" "$RECON_DIR/subdomains/all.txt"
        cp "$RECON_DIR/certs/in_scope_new.txt" "$RECON_DIR/subdomains/tlsx_sans.txt" 2>/dev/null || true
        log_ok "tlsx feedback: $IN_NEW in-scope SAN host(s) merged into subdomains/all.txt"
    fi
    _scope_filter_file "$RECON_DIR/subdomains/all.txt"
else
    [ -s "$RECON_DIR/live/ips.txt" ] || log_warn "Phase 3.5 skipped — no live hosts"
    tool_ok tlsx || log_warn "Phase 3.5 skipped — tlsx not installed (go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest)"
fi
fi  # end Phase 3.5

# ── uncover shodan-idb (OPT-IN, keyless) on live IPs ──────────────────────────
# Phase-1 uncover runs before live/ips.txt exists; this pass enriches after probe.
if [ "${UNCOVER:-0}" = "1" ] && tool_ok uncover && [ -s "$RECON_DIR/live/ips.txt" ] \
   && [ "$QUICK_MODE" != "--quick" ]; then
    log_step "uncover shodan-idb on live IPs (keyless)..."
    mkdir -p "$RECON_DIR/uncover"
    UNCOVER_LIMIT="${UNCOVER_LIMIT:-100}"
    timeout -k 15 "${UNCOVER_TIMEOUT:-120}" uncover \
        -e shodan-idb -silent -l "$UNCOVER_LIMIT" \
        < "$RECON_DIR/live/ips.txt" \
        > "$RECON_DIR/uncover/idb_raw.txt" 2>/dev/null || true
    if [ -s "$RECON_DIR/uncover/idb_raw.txt" ]; then
        cat "$RECON_DIR/uncover/idb_raw.txt" >> "$RECON_DIR/uncover/raw.txt" 2>/dev/null || true
        python3 "$SCRIPT_DIR/recon_enrichment.py" parse-uncover \
            --path "$RECON_DIR/uncover/raw.txt" \
            --out-hosts "$RECON_DIR/uncover/hosts.txt" \
            --summary-out "$RECON_DIR/uncover/summary.json" \
            --sample 20 \
            --scope "$TARGET" \
            >/dev/null 2>&1 || true
        log_done "uncover idb: $(file_lines "$RECON_DIR/uncover/hosts.txt") total hosts (summary.json)"
    fi
fi

# ============================================================
# Phase 4: Tech CVE Prioritization
# ============================================================
echo ""
log_info "Phase 4: Technology CVE Prioritization"
if phase_done "$RECON_DIR/priority/prioritized_hosts.txt"; then true; else

if refresh_priority "initial httpx fingerprint pass"; then
    :
else
    log_warn "tech_priority.py not found or no live hosts — skipping CVE scoring"
    # Fall back: treat all live hosts with equal priority
    if [ -s "$RECON_DIR/live/urls.txt" ]; then
        cp "$RECON_DIR/live/urls.txt" "$RECON_DIR/priority/prioritized_hosts.txt" || true
    else
        : > "$RECON_DIR/priority/prioritized_hosts.txt"
    fi
    : > "$RECON_DIR/priority/critical_hosts.txt"
    : > "$RECON_DIR/priority/high_hosts.txt"
fi

fi  # end Phase 4 resume skip

# ── Visual recon on priority web assets (XPFarm-style quick visibility) ─────
if [ "$SCOPE_LOCK" = "1" ]; then
    log_info "Priority screenshots use the guarded Phase 4.5 renderer under scope-lock"
elif [ -z "$SKIP_SCREENSHOTS" ] && [ "$QUICK_MODE" != "--quick" ] && tool_ok gowitness && [ -s "$RECON_DIR/live/urls.txt" ]; then
    if phase_done "$RECON_DIR/screenshots/.done"; then true; else
        SCREEN_TARGETS="$RECON_DIR/screenshots/targets.txt"
        {
            [ -s "$RECON_DIR/priority/critical_hosts.txt" ] && head -5 "$RECON_DIR/priority/critical_hosts.txt"
            [ -s "$RECON_DIR/priority/high_hosts.txt" ] && head -5 "$RECON_DIR/priority/high_hosts.txt"
            head -5 "$RECON_DIR/live/urls.txt"
        } | sed '/^$/d' | sort -u > "$SCREEN_TARGETS"

        if [ -s "$SCREEN_TARGETS" ]; then
            log_step "gowitness screenshots on $(file_lines "$SCREEN_TARGETS") priority hosts..."
            (
                cd "$RECON_DIR/screenshots" || exit 1
                while IFS= read -r url; do
                    gowitness scan single -u "$url" --screenshot-fullpage >/dev/null 2>&1 || true
                done < "$SCREEN_TARGETS"
            )
            find "$RECON_DIR/screenshots" -type f \( -name '*.png' -o -name '*.jpg' -o -name '*.jpeg' \) \
                | sort > "$RECON_DIR/screenshots/index.txt" 2>/dev/null || true
            date '+%Y-%m-%d %H:%M:%S' > "$RECON_DIR/screenshots/.done"
            log_done "Screenshots captured: $(file_lines "$RECON_DIR/screenshots/index.txt")"
        fi
    fi
elif [ "$QUICK_MODE" != "--quick" ]; then
    log_warn "gowitness not installed — skipping screenshot recon"
fi

# ── Deep fingerprint on CRITICAL/HIGH hosts ───────────────────────────────────
if tool_ok whatweb && [ -s "$RECON_DIR/priority/critical_hosts.txt" ]; then
    log_step "whatweb deep fingerprint on CRITICAL hosts..."
    WHATWEB_REDIRECT_FLAGS=()
    [ "$SCOPE_LOCK" = "1" ] && WHATWEB_REDIRECT_FLAGS=(--follow-redirect=never)
    while IFS= read -r host; do
        _host_in_scope "$host" || continue
        whatweb --log-brief="$RECON_DIR/priority/whatweb_${host//[:\/]/_}.txt" \
            --no-errors -a 3 ${WHATWEB_REDIRECT_FLAGS[@]+"${WHATWEB_REDIRECT_FLAGS[@]}"} "$host" 2>/dev/null || true
    done < <(head -20 "$RECON_DIR/priority/critical_hosts.txt")
    log_done "whatweb fingerprinting done"
fi

ASYNC_LOG_DIR="$RECON_DIR/.async"
start_async_phase "Phase 5: Port Scanning" "$ASYNC_LOG_DIR/phase5_port_scanning.log" run_phase5_port_scanning
start_async_phase "Phase 11: Subdomain Takeover Pre-Check" "$ASYNC_LOG_DIR/phase11_takeover_check.log" run_phase11_takeover_check

# ============================================================
# Phase 4.5: Visual Recon (v9.0 — P15)
# Renders each live URL with a headless browser and saves a screenshot +
# the rendered DOM title. During the engagement this caught the CLIENTC-ERP
# HRMS production host that initially looked like an Apache default
# install page on HTTP — the JS-driven /signin page was only visible
# after a real browser followed the 307 redirect.
# ============================================================
echo ""
log_info "Phase 4.5: Visual Recon"
mkdir -p "$RECON_DIR/screenshots"
if [ -n "$SKIP_SCREENSHOTS" ]; then
    log_warn "Phase 4.5 skipped — SKIP_SCREENSHOTS set (visual recon disabled)"
    touch "$RECON_DIR/screenshots/.gowitness.done"
elif [ "$SCOPE_LOCK" = "1" ]; then
    # Gowitness has no per-request allowlist hook. Use one guarded context for
    # redirects, subresources, popups and sockets; retain failures as coverage gaps.
    if phase_done "$RECON_DIR/screenshots/.scoped.done"; then true; else
        _scope_filter_file "$RECON_DIR/live/urls.txt"
        _SCREENSHOT_ALLOW="${SCOPE_ALLOW_FILE:-}"
        if [ -z "$_SCREENSHOT_ALLOW" ] && { [ "$TARGET_TYPE" = "ip" ] || [ "$TARGET_TYPE" = "cidr" ]; }; then
            _SCREENSHOT_ALLOW="$RECON_DIR/subdomains/all.txt"
        fi
        if python3 "$SCRIPT_DIR/scoped_browser.py" --allow-file "$_SCREENSHOT_ALLOW" \
            --urls-file "$RECON_DIR/live/urls.txt" --output-dir "$RECON_DIR/screenshots" \
            --max-urls "$SCREENSHOT_MAX" --coverage-file "$RECON_DIR/coverage_degraded.json"; then
            date '+%Y-%m-%d %H:%M:%S' > "$RECON_DIR/screenshots/.scoped.done"
        else
            rm -f "$RECON_DIR/screenshots/.scoped.done"
            log_warn "Guarded visual recon unavailable/incomplete — see coverage_degraded.json"
        fi
    fi
elif phase_done "$RECON_DIR/screenshots/.gowitness.done"; then true; else
if tool_ok gowitness && [ -s "$RECON_DIR/live/urls.txt" ]; then
    URL_COUNT=$(file_lines "$RECON_DIR/live/urls.txt")
    # Cap the full pass on large estates: screenshot only the top-N priority-ordered
    # URLs (live/urls.txt is written priority-ordered). At 12s/URL the uncapped pass
    # is ~40min on 1700+ hosts for zero finding-value; SCREENSHOT_MAX=0 = all.
    SHOT_SRC="$RECON_DIR/live/urls.txt"
    if [ "${SCREENSHOT_MAX:-0}" -gt 0 ] 2>/dev/null && [ "$URL_COUNT" -gt "$SCREENSHOT_MAX" ]; then
        head -n "$SCREENSHOT_MAX" "$RECON_DIR/live/urls.txt" > "$RECON_DIR/screenshots/.shot_targets.txt"
        SHOT_SRC="$RECON_DIR/screenshots/.shot_targets.txt"
        log_warn "gowitness: capped to $SCREENSHOT_MAX/$URL_COUNT priority URLs (set SCREENSHOT_MAX=0 for all, SKIP_SCREENSHOTS=1 to skip)"
    fi
    log_step "gowitness ($(file_lines "$SHOT_SRC") URLs, 6 threads, 12s/URL timeout)..."
    gowitness scan file -f "$SHOT_SRC" -t 6 -T 12 \
        -s "$RECON_DIR/screenshots" \
        --write-jsonl --write-jsonl-file "$RECON_DIR/screenshots/gowitness.jsonl" \
        -q 2>/dev/null || true
    SCREENS=$(find "$RECON_DIR/screenshots" -maxdepth 1 -type f \( -name '*.jpeg' -o -name '*.png' \) 2>/dev/null | wc -l | tr -d ' ')
    touch "$RECON_DIR/screenshots/.gowitness.done"
    log_done "gowitness: $SCREENS screenshots → screenshots/"
else
    [ -s "$RECON_DIR/live/urls.txt" ] || log_warn "Phase 4.5 skipped — no live URLs"
    tool_ok gowitness || log_warn "Phase 4.5 skipped — gowitness not installed (go install github.com/sensepost/gowitness@latest)"
fi
fi  # end Phase 4.5

# ============================================================
# Phase 6: URL Collection
# ============================================================
echo ""
log_info "Phase 6: URL Collection"
# v10.6.0 — resume gates on the .urls.done COMPLETION marker, not gau.txt. gau.txt
# is written early in the phase while katana crawl, waymore, the all.txt merge and
# the with_params/js/api subset extraction still follow; a kill after gau but
# before the merge previously looked "done" to phase_done and skipped the rest.
# A legacy date-only marker could have been written after swallowed tool
# failures. Re-run it once; only the new, atomically published success contract
# is eligible for resume skipping.
if [ ! -e "$RECON_DIR/urls/.urls.failed" ] && grep -qx 'url_collection_v2' "$RECON_DIR/urls/.urls.done" 2>/dev/null && phase_done "$RECON_DIR/urls/.urls.done"; then true; else
RECON_URLS_FAILED=0
rm -f "$RECON_DIR/urls/.urls.done"
URL_DIAGNOSTICS="$RECON_DIR/urls/diagnostics/$(date +%Y%m%d_%H%M%S).$$.$RANDOM"
mkdir -p "$URL_DIAGNOSTICS"
for _previous_url_output in gau.txt wayback.txt waybackurls.txt waymore.txt waymore.raw.txt katana.txt; do
    if [ -f "$RECON_DIR/urls/$_previous_url_output" ]; then
        cp "$RECON_DIR/urls/$_previous_url_output" "$URL_DIAGNOSTICS/$_previous_url_output.previous"
    fi
done
printf '# URL collection attempt %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" >> "$URL_DIAGNOSTICS/exit_codes.tsv"

# Archive tools accept hostnames, not IP literals. Build the input from the
# resolved scope so a --targets-file run does not silently query only $TARGET.
ARCHIVE_TARGETS="$RECON_DIR/urls/archive_targets.txt"
python3 - "$RECON_DIR/subdomains/resolved.txt" "$ARCHIVE_TARGETS" "$TARGET" <<'PY' 2>/dev/null || true
import ipaddress
import sys
from pathlib import Path
from urllib.parse import urlsplit

source, destination, fallback = sys.argv[1:]
seen = set()
targets = []

def add(raw):
    value = raw.strip()
    if not value or value.startswith("#"):
        return
    try:
        if "://" in value:
            host = urlsplit(value).hostname or ""
        else:
            candidate = value.strip("[]")
            if candidate.count(":") == 1:
                left, right = candidate.rsplit(":", 1)
                candidate = left if right.isdigit() else candidate
            host = candidate
        host = host.rstrip(".").lower()
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if host and host not in seen:
        seen.add(host)
        targets.append(host)

path = Path(source)
if path.is_file():
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        add(line)
add(fallback)
Path(destination).write_text("".join(f"{host}\n" for host in targets), encoding="utf-8")
PY
log_step "archive target list: $(file_lines "$ARCHIVE_TARGETS") hostname(s)"

# gau — historical URLs from multiple sources
if tool_ok gau; then
    log_step "gau (historical URLs)..."
    : > "$URL_DIAGNOSTICS/gau_primary_urls.txt"
    : > "$URL_DIAGNOSTICS/gau_fallback_urls.txt"
    timeout -k 15 "$GAU_TIMEOUT" gau --threads 5 \
        < "$ARCHIVE_TARGETS" \
        --o "$URL_DIAGNOSTICS/gau_primary_urls.txt" 2>>"$URL_DIAGNOSTICS/gau.stderr.log"
    _gau_primary_rc=$?
    printf 'gau-primary\t%s\n' "$_gau_primary_rc" >> "$URL_DIAGNOSTICS/exit_codes.tsv"
    _gau_rc="$_gau_primary_rc"
    if [ "$_gau_rc" -ne 0 ]; then
        timeout -k 15 "$GAU_TIMEOUT" gau \
            < "$ARCHIVE_TARGETS" > "$URL_DIAGNOSTICS/gau_fallback_urls.txt" 2>>"$URL_DIAGNOSTICS/gau.stderr.log"
        _gau_rc=$?
        printf 'gau-fallback\t%s\n' "$_gau_rc" >> "$URL_DIAGNOSTICS/exit_codes.tsv"
    fi
    cat "$URL_DIAGNOSTICS/gau_primary_urls.txt" "$URL_DIAGNOSTICS/gau_fallback_urls.txt" \
        | sort -u > "$RECON_DIR/urls/gau.txt"
    if [ "$_gau_rc" -eq 0 ]; then
        log_done "gau: $(file_lines "$RECON_DIR/urls/gau.txt") URLs"
    else
        _url_collection_gap gau "archive requests failed (primary rc=$_gau_primary_rc, fallback rc=$_gau_rc); partial URLs retained"
    fi
else
    log_warn "gau not installed — using Wayback fallback"
    : > "$RECON_DIR/urls/wayback.txt"
    while IFS= read -r _archive_host; do
        [ -n "$_archive_host" ] || continue
        curl -fsS --max-time 30 \
            "https://web.archive.org/cdx/search/cdx?url=*.$_archive_host/*&output=text&fl=original&collapse=urlkey&limit=10000" \
            >> "$RECON_DIR/urls/wayback.txt" 2>>"$URL_DIAGNOSTICS/wayback.stderr.log"
        _wayback_rc=$?
        printf 'wayback:%s\t%s\n' "$_archive_host" "$_wayback_rc" >> "$URL_DIAGNOSTICS/exit_codes.tsv"
        if [ "$_wayback_rc" -ne 0 ]; then
            _url_collection_gap wayback "archive request failed for $_archive_host (rc=$_wayback_rc); partial URLs retained"
        fi
    done < "$ARCHIVE_TARGETS"
    [ "${RECON_URLS_FAILED:-0}" -eq 0 ] && log_done "wayback: $(file_lines "$RECON_DIR/urls/wayback.txt") URLs"
fi

# waybackurls — extra coverage (timeout-bounded; the Wayback API can hang forever)
if tool_ok waybackurls; then
    log_step "waybackurls..."
    timeout -k 15 "$WAYBACK_TIMEOUT" waybackurls < "$ARCHIVE_TARGETS" \
        > "$RECON_DIR/urls/waybackurls.txt" 2>>"$URL_DIAGNOSTICS/waybackurls.stderr.log"
    _wayback_rc=$?
    printf 'waybackurls\t%s\n' "$_wayback_rc" >> "$URL_DIAGNOSTICS/exit_codes.tsv"
    if [ "$_wayback_rc" -eq 0 ]; then
        log_done "waybackurls: $(file_lines "$RECON_DIR/urls/waybackurls.txt") URLs"
    else
        _url_collection_gap waybackurls "archive requests failed (rc=$_wayback_rc); partial URLs retained"
    fi
fi

# waymore — richer archive coverage than gau+waybackurls combined
# Pulls from Wayback, URLScan, CommonCrawl, VirusTotal, AlienVault
# Alterx-style: WAYMORE_MERGE_CAP (default 50000) — full dump kept as
# urls/waymore.full.txt when capped; only the capped set merges into all.txt.
# Reports should read urls/waymore.summary.json (count+sample), not the dump.
if tool_ok waymore && [ "$QUICK_MODE" != "--quick" ]; then
    log_step "waymore (multi-source archive URLs)..."
    timeout -k 15 "$WAYMORE_TIMEOUT" waymore -i "$TARGET" -mode U -oU "$RECON_DIR/urls/waymore.raw.txt" \
        2>>"$URL_DIAGNOSTICS/waymore.stderr.log"
    _waymore_rc=$?
    printf 'waymore\t%s\n' "$_waymore_rc" >> "$URL_DIAGNOSTICS/exit_codes.tsv"
    if [ "$_waymore_rc" -ne 0 ]; then
        _url_collection_gap waymore "archive requests failed (rc=$_waymore_rc); partial URLs retained"
    fi
    WAYMORE_MERGE_CAP="${WAYMORE_MERGE_CAP:-50000}"
    if [ -s "$RECON_DIR/urls/waymore.raw.txt" ]; then
        python3 "$SCRIPT_DIR/recon_enrichment.py" cap-merge \
            --src "$RECON_DIR/urls/waymore.raw.txt" \
            --merge-out "$RECON_DIR/urls/waymore.txt" \
            --full-out "$RECON_DIR/urls/waymore.full.txt" \
            --summary-out "$RECON_DIR/urls/waymore.summary.json" \
            --cap "$WAYMORE_MERGE_CAP" \
            --tool waymore \
            --sample 20 \
            >/dev/null 2>&1 || cp "$RECON_DIR/urls/waymore.raw.txt" "$RECON_DIR/urls/waymore.txt"
        rm -f "$RECON_DIR/urls/waymore.raw.txt"
        _wm_n=$(file_lines "$RECON_DIR/urls/waymore.txt")
        _wm_full=$(file_lines "$RECON_DIR/urls/waymore.full.txt")
        if [ "${_wm_full:-0}" -gt "${_wm_n:-0}" ]; then
            log_warn "waymore: $_wm_full URLs exceed merge cap $WAYMORE_MERGE_CAP — merging $_wm_n (full: urls/waymore.full.txt)"
        else
            rm -f "$RECON_DIR/urls/waymore.full.txt"
            [ "$_waymore_rc" -eq 0 ] && log_done "waymore: $_wm_n URLs"
        fi
    else
        : > "$RECON_DIR/urls/waymore.txt"
        [ "$_waymore_rc" -eq 0 ] && log_done "waymore: 0 URLs"
    fi
fi

# katana — active crawl on live hosts (prioritised first)
if tool_ok katana && [ -s "$RECON_DIR/live/urls.txt" ]; then
    log_step "katana crawl on high-priority + sample live hosts..."

    # v10.6.0 — build the crawl list from ALL priority tiers (critical → high →
    # medium → low) then backfill from live URLs, dedup with awk to PRESERVE the
    # priority ORDER (the old `sort -u | head -50` alphabetised first, so the
    # cap kept a-z-sorted hosts and dropped lower-alphabet criticals). The cap is
    # now env-controllable: KATANA_HOST_CAP (default 50, 0 = uncapped).
    # A hunt.py --full run sends FULL_RECON=1 and must not silently retain the
    # bounded 50-host default. An explicitly supplied KATANA_HOST_CAP still wins.
    if [ -z "${KATANA_HOST_CAP+x}" ]; then
        if [ "${FULL_RECON:-0}" = "1" ]; then
            KATANA_HOST_CAP=0
        else
            KATANA_HOST_CAP=50
        fi
    fi
    {
        [ -s "$RECON_DIR/priority/critical_hosts.txt" ] && cat "$RECON_DIR/priority/critical_hosts.txt"
        [ -s "$RECON_DIR/priority/high_hosts.txt" ]     && cat "$RECON_DIR/priority/high_hosts.txt"
        [ -s "$RECON_DIR/priority/medium_hosts.txt" ]   && cat "$RECON_DIR/priority/medium_hosts.txt"
        [ -s "$RECON_DIR/priority/low_hosts.txt" ]      && cat "$RECON_DIR/priority/low_hosts.txt"
        cat "$RECON_DIR/live/urls.txt"   # backfill
    } | awk 'NF && !seen[$0]++' > "$RECON_DIR/urls/.katana_targets.all" 2>/dev/null || true
    if [ "${KATANA_HOST_CAP:-0}" -gt 0 ] 2>/dev/null; then
        head -n "$KATANA_HOST_CAP" "$RECON_DIR/urls/.katana_targets.all" > "$RECON_DIR/urls/katana_targets.txt"
    else
        cp "$RECON_DIR/urls/.katana_targets.all" "$RECON_DIR/urls/katana_targets.txt"
    fi
    rm -f "$RECON_DIR/urls/.katana_targets.all"
    _scope_filter_file "$RECON_DIR/urls/katana_targets.txt"
    _KATANA_TGT_N=$(file_lines "$RECON_DIR/urls/katana_targets.txt")
    log_step "katana target list: $_KATANA_TGT_N hosts (cap=${KATANA_HOST_CAP}; 0=uncapped, priority-ordered)"

    # Constrain requests BEFORE crawling: post-filtering cannot undo off-scope
    # requests made by Katana's default registered-domain/redirect behavior.
    KATANA_SCOPE_FLAGS=()
    KATANA_SCOPE_READY=1
    if [ "$SCOPE_LOCK" = "1" ]; then
        _KATANA_ALLOW="${SCOPE_ALLOW_FILE:-}"
        if [ -z "$_KATANA_ALLOW" ] && { [ "$TARGET_TYPE" = "ip" ] || [ "$TARGET_TYPE" = "cidr" ]; }; then
            _KATANA_ALLOW="$RECON_DIR/subdomains/all.txt"
        fi
        if _KATANA_SCOPE=$(python3 "$SCRIPT_DIR/scope_checker.py" --scope-lock-crawl-regex \
                            --allow-file "$_KATANA_ALLOW" 2>/dev/null) && [ -n "$_KATANA_SCOPE" ]; then
            KATANA_SCOPE_FLAGS=(-fs fqdn -cs "$_KATANA_SCOPE" -dr)
        else
            KATANA_SCOPE_READY=0
            log_err "Katana not started — exact-host crawl allowlist is missing/invalid"
            : > "$RECON_DIR/urls/katana.txt"
            _url_collection_gap katana "exact-host crawl allowlist missing/invalid; no requests issued"
        fi
    fi
    if [ "$KATANA_SCOPE_READY" = 1 ]; then
        timeout -k 15 300 "$VIK_KATANA_BIN" -list "$RECON_DIR/urls/katana_targets.txt" \
            -d 3 -silent -jc ${KATANA_SCOPE_FLAGS[@]+"${KATANA_SCOPE_FLAGS[@]}"} \
            -crawl-duration 300 \
            -o "$RECON_DIR/urls/katana.txt" >"$URL_DIAGNOSTICS/katana.stdout.log" 2>>"$URL_DIAGNOSTICS/katana.stderr.log"
        _katana_rc=$?
        printf 'katana\t%s\n' "$_katana_rc" >> "$URL_DIAGNOSTICS/exit_codes.tsv"
        if [ "$_katana_rc" -eq 0 ]; then
            log_done "katana: $(file_lines "$RECON_DIR/urls/katana.txt") URLs (5 min cap)"
        else
            _url_collection_gap katana "crawler exited rc=$_katana_rc; partial URLs retained"
        fi
    fi
fi

# Merge all URLs
cat "$RECON_DIR/urls/"*.txt 2>/dev/null | sort -u > "$RECON_DIR/urls/all.txt" || true
_scope_filter_file "$RECON_DIR/urls/all.txt"   # P0: drop off-scope archive/crawl URLs (gau/wayback/waymore/katana) under scope-lock
TOTAL_URLS_RAW=$(file_lines "$RECON_DIR/urls/all.txt")
log_ok "Total unique URLs (raw): $TOTAL_URLS_RAW"

# ── Content URL deduplication: collapse repetitive patterns ───────────────────
# News sites, blogs, video platforms, etc. produce thousands of URLs that share
# the same code path (e.g., /news/report/*/DATE.htm). Keep ONE representative
# per pattern and discard the rest — they have identical attack surface.
if [ -s "$RECON_DIR/urls/all.txt" ]; then
    BEFORE_PATTERN_DEDUP=$(file_lines "$RECON_DIR/urls/all.txt")
    # Build a pattern-collapsed version: replace numeric IDs, dates, slugs,
    # and path segments with placeholders, then keep only the first URL per
    # unique pattern. This collapses news articles, video categories, tags, etc.
    python3 -c "
import re, sys
from urllib.parse import urlparse
seen_patterns = set()
kept = []
for line in sys.stdin:
    url = line.strip()
    if not url: continue
    parsed = urlparse(url)
    path = parsed.path
    query = parsed.query
    # Collapse query params: q=12345 → q=N, id=abc → id=N, r=999 → r=N
    # (defined here so 'q' is available to the listing-collapse check below)
    q = re.sub(r'=[^&]+', '=N', query)
    # Collapse dates: /20260404.htm → /DATE.htm
    p = re.sub(r'/\d{8}\.\w+', '/DATE.ext', path)
    # Collapse numeric path segments: /12345 or /62094 → /NUM
    p = re.sub(r'/\d{4,}', '/NUM', p)
    # Collapse long slugs (article titles, video titles): /some-long-slug-here/ → /SLUG/
    p = re.sub(r'/[a-z0-9](?:[a-z0-9-]{15,})[a-z0-9](?=/|$)', '/SLUG', p)
    # Collapse path categories: /video/recipes?q=N → /video/CAT?q=N
    # Also: /tags/keyword → /tags/CAT (same template, different tag)
    parts = p.rstrip('/').rsplit('/', 1)
    if len(parts) == 2 and len(parts[1]) < 25:
        parent = parts[0]
        segment = parts[1]
        # Collapse if: has query params, or parent is a known listing path
        is_listing = any(kw in parent for kw in ('/tags', '/video', '/category', '/topic',
            '/author', '/search', '/page', '/section', '/channel'))
        if (q and segment.isalpha()) or is_listing:
            p = parent + '/CAT'
    # Collapse UUIDs
    p = re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', 'UUID', p)
    # Build pattern key: host + collapsed path + collapsed query
    pattern = f'{parsed.netloc}{p}?{q}' if q else f'{parsed.netloc}{p}'
    if pattern not in seen_patterns:
        seen_patterns.add(pattern)
        kept.append(url)
for u in kept:
    print(u)
" < "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/all_dedup.txt" 2>/dev/null || true
    AFTER_PATTERN_DEDUP=$(file_lines "$RECON_DIR/urls/all_dedup.txt")
    if [ "$AFTER_PATTERN_DEDUP" -gt 0 ] && [ "$AFTER_PATTERN_DEDUP" -lt "$BEFORE_PATTERN_DEDUP" ]; then
        cp "$RECON_DIR/urls/all_dedup.txt" "$RECON_DIR/urls/all.txt"
        log_ok "Pattern dedup: $BEFORE_PATTERN_DEDUP → $AFTER_PATTERN_DEDUP URLs (collapsed $(( BEFORE_PATTERN_DEDUP - AFTER_PATTERN_DEDUP )) repetitive content URLs)"
    fi
    rm -f "$RECON_DIR/urls/all_dedup.txt"
fi

# ── MAX_URLS cap: keep the most valuable URLs first ───────────────────────────
# Priority order: parameterised > JS > API > sensitive > remaining.
# This ensures the 100-URL default retains the highest-signal URLs for vuln
# scanning rather than randomly discarding based on sort order.
if [ "${MAX_URLS:-0}" -gt 0 ] && [ "$TOTAL_URLS_RAW" -gt "$MAX_URLS" ]; then
    log_warn "MAX_URLS=$MAX_URLS: selecting top $MAX_URLS priority URLs from $TOTAL_URLS_RAW total"
    ALL_URL_FILE="$RECON_DIR/urls/all.txt"
    TMP_CAPPED="$RECON_DIR/urls/.all_capped.txt"
    : > "$TMP_CAPPED"
    # Tier 1: parameterised URLs (highest signal for SQLi/XSS/SSRF/LFI)
    grep '?' "$ALL_URL_FILE" | head -$(( MAX_URLS / 2 )) >> "$TMP_CAPPED" 2>/dev/null || true
    # Tier 2: JS files
    grep -iE '\.js(\?|$)' "$ALL_URL_FILE" | head -$(( MAX_URLS / 5 )) >> "$TMP_CAPPED" 2>/dev/null || true
    # Tier 3: API endpoints
    grep -iE '(/api/|/v[0-9]+/|/graphql|/rest/)' "$ALL_URL_FILE" | head -$(( MAX_URLS / 5 )) >> "$TMP_CAPPED" 2>/dev/null || true
    # Tier 4: sensitive extensions
    grep -iE '\.(env|config|bak|backup|sql|git|pem|key)(\?|$)' "$ALL_URL_FILE" | head -20 >> "$TMP_CAPPED" 2>/dev/null || true
    # Tier 5: fill remaining quota with everything else
    ALREADY=$(awk '!seen[$0]++' "$TMP_CAPPED" | wc -l | tr -d ' ')
    REMAINING=$(( MAX_URLS - ALREADY ))
    if [ "$REMAINING" -gt 0 ]; then
        grep -vxFf "$TMP_CAPPED" "$ALL_URL_FILE" 2>/dev/null | head -"$REMAINING" >> "$TMP_CAPPED" || true
    fi
    awk '!seen[$0]++' "$TMP_CAPPED" | head -"$MAX_URLS" > "$ALL_URL_FILE"
    rm -f "$TMP_CAPPED"
    log_ok "URL cap applied: $(file_lines "$ALL_URL_FILE") URLs kept (priority-ordered)"
fi

# uro — URL normalization: deduplicate semantically identical URLs before scanning
# Removes pattern noise (e.g. ?id=1, ?id=2 → ?id=GFP) so dalfox/sqlmap
# don't waste time on duplicate attack surfaces.
if tool_ok uro && [ -s "$RECON_DIR/urls/all.txt" ]; then
    log_step "uro (URL deduplication + normalization)..."
    uro < "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/all_uro.txt" 2>/dev/null || true
    URO_BEFORE=$(file_lines "$RECON_DIR/urls/all.txt")
    URO_AFTER=$(file_lines "$RECON_DIR/urls/all_uro.txt")
    if [ "$URO_AFTER" -gt 0 ]; then
        cp "$RECON_DIR/urls/all_uro.txt" "$RECON_DIR/urls/all.txt"
        log_done "uro: $URO_BEFORE → $URO_AFTER URLs (removed $((URO_BEFORE - URO_AFTER)) duplicates)"
    fi
fi

# Filter subsets
if [ -s "$RECON_DIR/urls/all.txt" ]; then
    grep '?' "$RECON_DIR/urls/all.txt" \
        > "$RECON_DIR/urls/with_params.txt" 2>/dev/null || true
    log_done "With parameters: $(file_lines "$RECON_DIR/urls/with_params.txt")"

    grep -iE '\.js(\?|$)' "$RECON_DIR/urls/all.txt" \
        > "$RECON_DIR/urls/js_files.txt" 2>/dev/null || true
    log_done "JS files: $(file_lines "$RECON_DIR/urls/js_files.txt")"

    grep -iE '(/api/|/v[0-9]+/|/graphql|/rest/|/gql)' "$RECON_DIR/urls/all.txt" \
        > "$RECON_DIR/urls/api_endpoints.txt" 2>/dev/null || true
    log_done "API endpoints: $(file_lines "$RECON_DIR/urls/api_endpoints.txt")"

    grep -iE '\.(env|config|xml|json|yaml|yml|bak|backup|old|orig|sql|db|log|txt|conf|ini|htaccess|htpasswd|git|pem|key|pfx|p12|ovpn)(\?|$)' \
        "$RECON_DIR/urls/all.txt" \
        > "$RECON_DIR/urls/sensitive_paths.txt" 2>/dev/null || true
    log_done "Sensitive paths: $(file_lines "$RECON_DIR/urls/sensitive_paths.txt")"

    # GraphQL endpoints specifically
    grep -iE '/graphql' "$RECON_DIR/urls/all.txt" \
        > "$RECON_DIR/urls/graphql.txt" 2>/dev/null || true
fi
# v10.6.0 — authoritative Phase-6 completion marker (resume gates on this). Written
# only after the full collect+merge+filter pipeline finishes; a kill mid-phase
# leaves no marker so --resume re-runs URL collection instead of skipping it.
_finish_url_collection || true
fi  # end Phase 6 resume skip

# Refresh prioritization once URL and JS artifacts exist.
if [ -s "$RECON_DIR/urls/with_params.txt" ] || [ -s "$RECON_DIR/urls/js_files.txt" ]; then
    echo ""
    log_info "Phase 6.2: Refresh Technology CVE Prioritization"
    refresh_priority "URL and JavaScript fingerprint pass" || true
fi

# ── OpenAPI / Swagger discovery (autoswagger-style) ──────────────────────────
echo ""
log_info "Phase 6.5: OpenAPI / Swagger Discovery"
if phase_done "$RECON_DIR/api_specs/summary.md"; then true; else

# v7.1.5 — script file is api_audit.py; older naming openapi_audit.py kept as
# a fallback so freshly-renamed forks still find it.
OPENAPI_AUDIT="$SCRIPT_DIR/api_audit.py"
[ -f "$OPENAPI_AUDIT" ] || OPENAPI_AUDIT="$SCRIPT_DIR/openapi_audit.py"
if [ -f "$OPENAPI_AUDIT" ] && [ -s "$RECON_DIR/live/urls.txt" ]; then
    log_step "Discovering Swagger / OpenAPI specs and probing public GET operations... ($(basename "$OPENAPI_AUDIT"))"
    python3 "$OPENAPI_AUDIT" --recon-dir "$RECON_DIR" --max-hosts 20 --max-ops 40 2>/dev/null || true

    if [ -s "$RECON_DIR/api_specs/all_operations.txt" ]; then
        cat "$RECON_DIR/urls/api_endpoints.txt" "$RECON_DIR/api_specs/all_operations.txt" 2>/dev/null \
            | sed '/^$/d' | sort -u > "$RECON_DIR/urls/api_endpoints.txt.tmp" || true
        [ -f "$RECON_DIR/urls/api_endpoints.txt.tmp" ] && mv "$RECON_DIR/urls/api_endpoints.txt.tmp" "$RECON_DIR/urls/api_endpoints.txt"
    fi

    [ -s "$RECON_DIR/api_specs/spec_urls.txt" ] && \
        log_done "OpenAPI specs: $(file_lines "$RECON_DIR/api_specs/spec_urls.txt")"
    [ -s "$RECON_DIR/api_specs/public_operations.txt" ] && \
        log_done "Public OpenAPI ops: $(file_lines "$RECON_DIR/api_specs/public_operations.txt")"
    [ -s "$RECON_DIR/api_specs/unauth_api_findings.txt" ] && \
        log_warn "Unauth API findings from specs: $(file_lines "$RECON_DIR/api_specs/unauth_api_findings.txt")"
else
    log_warn "api_audit.py (or openapi_audit.py) not found or no live hosts — skipping OpenAPI discovery"
fi

fi

# ============================================================
# Phase 7: JavaScript Analysis
# ============================================================
echo ""
log_info "Phase 7: JavaScript Analysis"
if phase_done "$RECON_DIR/js/endpoints.txt"; then true; else

mkdir -p "$RECON_DIR/js"

if [ -s "$RECON_DIR/urls/js_files.txt" ]; then
    JS_COUNT=$(file_lines "$RECON_DIR/urls/js_files.txt")
    log_step "Analysing $JS_COUNT JS files (capped at 100)..."

    # Extract endpoints and potential secrets
    head -100 "$RECON_DIR/urls/js_files.txt" | while IFS= read -r js_url; do
        CONTENT=$(curl -s --max-time "$CURL_TIMEOUT" "$js_url" 2>/dev/null)

        # API endpoints in JS
        echo "$CONTENT" \
            | sed -nE 's/.*["'"'"']([a-zA-Z0-9_/.-]*(\/[a-zA-Z0-9_/.-]+){2,})["'"'"'].*/\1/p' \
            >> "$RECON_DIR/js/endpoints_raw.txt" 2>/dev/null || true

        # Potential secrets (expanded patterns)
        echo "$CONTENT" \
            | grep -oiE '(api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret|client[_-]?id|password|secret[_-]?key|private[_-]?key|aws[_-]?key|aws[_-]?secret|stripe[_-]?key|sendgrid[_-]?key|twilio|firebase|authorization)["\s]*[:=]["\s]*[a-zA-Z0-9_/+\-]{10,}' \
            >> "$RECON_DIR/js/potential_secrets.txt" 2>/dev/null || true

        # Source map detection
        echo "$CONTENT" | grep -oE '//# sourceMappingURL=.*\.map' \
            >> "$RECON_DIR/js/sourcemaps.txt" 2>/dev/null || true
    done

    [ -f "$RECON_DIR/js/endpoints_raw.txt" ] && \
        sort -u "$RECON_DIR/js/endpoints_raw.txt" > "$RECON_DIR/js/endpoints.txt" && \
        log_done "JS endpoints: $(file_lines "$RECON_DIR/js/endpoints.txt")"

    [ -s "$RECON_DIR/js/potential_secrets.txt" ] && \
        sort -u "$RECON_DIR/js/potential_secrets.txt" -o "$RECON_DIR/js/potential_secrets.txt" && \
        log_warn "Potential secrets in JS: $(file_lines "$RECON_DIR/js/potential_secrets.txt")"

    [ -s "$RECON_DIR/js/sourcemaps.txt" ] && \
        log_warn "Source maps found: $(file_lines "$RECON_DIR/js/sourcemaps.txt") (may expose unminified source)"
fi

# trufflehog on JS bundle dir (if available)
if tool_ok trufflehog && [ -s "$RECON_DIR/urls/js_files.txt" ]; then
    log_step "trufflehog secret scan on JS URLs..."
    head -20 "$RECON_DIR/urls/js_files.txt" | while IFS= read -r js_url; do
        trufflehog --json --no-update filesystem \
            <(curl -s --max-time "$CURL_TIMEOUT" "$js_url" 2>/dev/null) \
            2>/dev/null >> "$RECON_DIR/js/trufflehog.json" || true
    done
    [ -s "$RECON_DIR/js/trufflehog.json" ] && \
        log_warn "trufflehog findings: $RECON_DIR/js/trufflehog.json"
fi

# SecretFinder — dedicated JS secret/credential extractor
_SECRETFINDER="${SCRIPT_DIR}/tools/SecretFinder/SecretFinder.py"
if [ -f "$_SECRETFINDER" ] && [ -s "$RECON_DIR/urls/js_files.txt" ]; then
    log_step "SecretFinder on JS files (top 50)..."
    mkdir -p "$RECON_DIR/js/secretfinder"
    head -50 "$RECON_DIR/urls/js_files.txt" | while IFS= read -r js_url; do
        _safe_name=$(echo "$js_url" | sed 's|[^a-zA-Z0-9]|_|g' | cut -c1-80)
        python3 "$_SECRETFINDER" -i "$js_url" -o cli \
            2>/dev/null >> "$RECON_DIR/js/secretfinder/findings.txt" || true
    done
    _sf_count=$(grep -c "." "$RECON_DIR/js/secretfinder/findings.txt" 2>/dev/null || echo 0)
    [ "$_sf_count" -gt 0 ] && \
        log_warn "SecretFinder: $_sf_count potential secrets — $RECON_DIR/js/secretfinder/findings.txt"
fi

# LinkFinder — extract endpoints from JavaScript files (complements katana)
_LINKFINDER="${SCRIPT_DIR}/tools/LinkFinder/linkfinder.py"
if [ -f "$_LINKFINDER" ] && [ -s "$RECON_DIR/urls/js_files.txt" ]; then
    log_step "LinkFinder endpoint extraction on JS files (top 50)..."
    mkdir -p "$RECON_DIR/js/linkfinder"
    head -50 "$RECON_DIR/urls/js_files.txt" | while IFS= read -r js_url; do
        python3 "$_LINKFINDER" -i "$js_url" -o cli \
            2>/dev/null >> "$RECON_DIR/js/linkfinder/endpoints_raw.txt" || true
    done
    if [ -s "$RECON_DIR/js/linkfinder/endpoints_raw.txt" ]; then
        sort -u "$RECON_DIR/js/linkfinder/endpoints_raw.txt" \
            > "$RECON_DIR/js/linkfinder/endpoints.txt"
        # Merge into main JS endpoints file
        cat "$RECON_DIR/js/linkfinder/endpoints.txt" >> "$RECON_DIR/js/endpoints.txt" 2>/dev/null || true
        sort -u "$RECON_DIR/js/endpoints.txt" -o "$RECON_DIR/js/endpoints.txt" 2>/dev/null || true
        log_done "LinkFinder: $(file_lines "$RECON_DIR/js/linkfinder/endpoints.txt") additional endpoints"
    fi
fi

# xnLinkFinder — richer JS/SPA endpoint mining (Next.js chunks, Vite, etc.)
# Complements LinkFinder. Default ON when installed (skip in --quick).
# XNLINKFINDER_HOST_CAP (default 15 live hosts) + XNLINKFINDER_MERGE_CAP
# (default 5000 endpoints) keep artefacts bounded; summary is count+sample.
_XNLF_BIN=""
if tool_ok xnLinkFinder; then
    _XNLF_BIN="xnLinkFinder"
elif tool_ok xnlinkfinder; then
    _XNLF_BIN="xnlinkfinder"
fi
if [ -n "$_XNLF_BIN" ] && [ "$QUICK_MODE" != "--quick" ] && [ -s "$RECON_DIR/live/urls.txt" ]; then
    log_step "xnLinkFinder endpoint mining (SPA/JS richer than LinkFinder)..."
    mkdir -p "$RECON_DIR/js/xnlinkfinder"
    XNLINKFINDER_HOST_CAP="${XNLINKFINDER_HOST_CAP:-15}"
    XNLINKFINDER_MERGE_CAP="${XNLINKFINDER_MERGE_CAP:-5000}"
    XNLINKFINDER_DEPTH="${XNLINKFINDER_DEPTH:-1}"
    head -n "$XNLINKFINDER_HOST_CAP" "$RECON_DIR/live/urls.txt" \
        > "$RECON_DIR/js/xnlinkfinder/targets.txt" 2>/dev/null || true
    timeout -k 15 "${XNLINKFINDER_TIMEOUT:-300}" "$_XNLF_BIN" \
        -i "$RECON_DIR/js/xnlinkfinder/targets.txt" \
        -sf "$TARGET" \
        -d "$XNLINKFINDER_DEPTH" \
        -o "$RECON_DIR/js/xnlinkfinder/endpoints_raw.txt" \
        -op "$RECON_DIR/js/xnlinkfinder/params.txt" \
        -ow \
        >/dev/null 2>&1 || true
    if [ -s "$RECON_DIR/js/xnlinkfinder/endpoints_raw.txt" ]; then
        python3 "$SCRIPT_DIR/recon_enrichment.py" parse-xnlinkfinder \
            --path "$RECON_DIR/js/xnlinkfinder/endpoints_raw.txt" \
            --out "$RECON_DIR/js/xnlinkfinder/endpoints.txt" \
            --full-out "$RECON_DIR/js/xnlinkfinder/endpoints.full.txt" \
            --summary-out "$RECON_DIR/js/xnlinkfinder/summary.json" \
            --cap "$XNLINKFINDER_MERGE_CAP" \
            --sample 20 \
            >/dev/null 2>&1 || sort -u "$RECON_DIR/js/xnlinkfinder/endpoints_raw.txt" \
                > "$RECON_DIR/js/xnlinkfinder/endpoints.txt"
        # Merge capped endpoints into main JS endpoints file
        cat "$RECON_DIR/js/xnlinkfinder/endpoints.txt" >> "$RECON_DIR/js/endpoints.txt" 2>/dev/null || true
        sort -u "$RECON_DIR/js/endpoints.txt" -o "$RECON_DIR/js/endpoints.txt" 2>/dev/null || true
        # Cross-feed absolute in-scope hosts discovered in JS back as subdomain seeds
        grep -oiE 'https?://[a-z0-9._-]+\.'"$TARGET" "$RECON_DIR/js/xnlinkfinder/endpoints.txt" 2>/dev/null \
            | sed -E 's|https?://||; s|/.*||' | tr '[:upper:]' '[:lower:]' | sort -u \
            > "$RECON_DIR/subdomains/xnlinkfinder.txt" 2>/dev/null || true
        if [ -s "$RECON_DIR/subdomains/xnlinkfinder.txt" ]; then
            cat "$RECON_DIR/subdomains/all.txt" "$RECON_DIR/subdomains/xnlinkfinder.txt" 2>/dev/null \
                | sort -u > "$RECON_DIR/subdomains/all.txt.xnl" \
                && mv "$RECON_DIR/subdomains/all.txt.xnl" "$RECON_DIR/subdomains/all.txt"
            log_ok "xnLinkFinder: $(file_lines "$RECON_DIR/subdomains/xnlinkfinder.txt") in-scope host(s) seeded from JS"
        fi
        log_done "xnLinkFinder: $(file_lines "$RECON_DIR/js/xnlinkfinder/endpoints.txt") endpoints (see js/xnlinkfinder/summary.json)"
    else
        log_done "xnLinkFinder: 0 endpoints"
    fi
fi

# gf — pattern-match collected URLs for interesting params (xss, sqli, ssrf, lfi, redirect, rce)
if [ -s "$RECON_DIR/urls/all.txt" ]; then
    log_step "gf pattern matching on collected URLs..."
    # Homebrew gf may be GoFrame, not tomnomnom's pattern matcher. Resolve
    # semantically, retain command diagnostics separately, and accept only exact
    # validated input URLs. Missing tools/patterns/errors are coverage gaps.
    _GF_SCOPE_ARGS=()
    if [ "$SCOPE_LOCK" = "1" ] && [ -n "$SCOPE_ALLOW_FILE" ]; then
        _GF_SCOPE_ARGS=(--allow-file "$SCOPE_ALLOW_FILE")
    fi
    if ! python3 "$SCRIPT_DIR/tool_resolution.py" --gf-match \
            --urls-file "$RECON_DIR/urls/all.txt" --output-dir "$RECON_DIR/urls/gf" \
            --coverage-file "$RECON_DIR/coverage_degraded.json" ${_GF_SCOPE_ARGS[@]+"${_GF_SCOPE_ARGS[@]}"}; then
        log_warn "gf coverage unavailable/incomplete — see coverage_degraded.json and urls/gf/diagnostics/"
    fi
fi
# Gxss — JS sink detection: find reflected parameters that land in JS contexts
# Better signal than raw dalfox — narrows XSS surface to real sinks first.
if tool_ok Gxss && [ -s "$RECON_DIR/urls/with_params.txt" ]; then
    log_step "Gxss JS sink detection..."
    mkdir -p "$RECON_DIR/urls/gf"
    GXSS_LIMIT=$([ "$QUICK_MODE" = "--quick" ] && echo 50 || echo 200)
    head -"$GXSS_LIMIT" "$RECON_DIR/urls/with_params.txt" \
        | Gxss -c 100 -p Rxss \
        > "$RECON_DIR/urls/gf/gxss_sinks.txt" 2>/dev/null || true
    GXSS_COUNT=$(file_lines "$RECON_DIR/urls/gf/gxss_sinks.txt")
    [ "$GXSS_COUNT" -gt 0 ] && \
        log_warn "Gxss: $GXSS_COUNT JS sink candidates — $RECON_DIR/urls/gf/gxss_sinks.txt"
fi

fi  # end Phase 7 resume skip

# ============================================================
# Phase 7.5: Virtual Host Discovery
# ============================================================
echo ""
log_info "Phase 7.5: Virtual Host Discovery (Host header fuzzing)"
if phase_done "$RECON_DIR/vhosts/found.txt"; then true; elif [ "$SCOPE_LOCK" = "1" ]; then
    log_warn "Phase 7.5: virtual-host fuzzing SKIPPED under scope-lock (no Host: FUZZ.\$TARGET expansion)"
    mkdir -p "$RECON_DIR/vhosts"; : > "$RECON_DIR/vhosts/found.txt"
else

mkdir -p "$RECON_DIR/vhosts"
# Use resolved subdomains as Host header wordlist, fuzz against live IPs
# This finds assets not in DNS — same IP, different virtual host
if tool_ok ffuf && [ -s "$RECON_DIR/subdomains/resolved.txt" ] && [ -s "$RECON_DIR/live/ips.txt" ]; then
    log_step "Fuzzing Host headers against live IPs..."
    VHOST_LIMIT=$([ "$QUICK_MODE" = "--quick" ] && echo 5 || echo 20)
    head -"$VHOST_LIMIT" "$RECON_DIR/live/ips.txt" | while IFS= read -r ip; do
        [ -z "$ip" ] && continue
        # Get baseline response size to filter false positives
        BASELINE=$(curl -sk --max-time 5 -o /dev/null -w "%{size_download}" \
            "https://$ip" 2>/dev/null || echo 0)
        ffuf -u "https://$ip/" \
            -H "Host: FUZZ.$TARGET" \
            -w "$RECON_DIR/subdomains/resolved.txt" \
            -mc 200,201,301,302,401,403 \
            -fs "$BASELINE" \
            -t 30 -timeout 5 -s \
            -o "$RECON_DIR/vhosts/ffuf_${ip//./_}.json" \
            -of json 2>/dev/null || true
        # Extract found vhosts
        python3 -c "
import json, sys
try:
    d = json.load(open('$RECON_DIR/vhosts/ffuf_${ip//./_}.json'))
    for r in d.get('results', []):
        print(r.get('input', {}).get('FUZZ','') + '.$TARGET | IP: $ip | HTTP ' + str(r.get('status',0)))
except: pass
" 2>/dev/null >> "$RECON_DIR/vhosts/found.txt" || true
    done
    VHOST_COUNT=$(file_lines "$RECON_DIR/vhosts/found.txt")
    [ "$VHOST_COUNT" -gt 0 ] && \
        log_warn "Virtual hosts found: $VHOST_COUNT — $RECON_DIR/vhosts/found.txt"
    log_done "Virtual host discovery done"
else
    log_warn "vhost discovery skipped (needs ffuf + resolved.txt + live IPs)"
    touch "$RECON_DIR/vhosts/found.txt"
fi

fi  # end Phase 7.5 resume skip

# ============================================================
# Phase 8: Directory Fuzzing (on prioritised hosts)
# ============================================================
echo ""
log_info "Phase 8: Directory Fuzzing"
if phase_done "$RECON_DIR/dirs/ffuf_https.json"; then true; else

WORDLIST_DIR="$BASE_DIR/wordlists"
WORDLIST=""
RAFT_WORDLIST=""
SUPPLEMENT_WORDLIST="$WORDLIST_DIR/high_value_paths.txt"
SENSITIVE_WORDLIST="$WORDLIST_DIR/sensitive-files.txt"
if [ -f "$WORDLIST_DIR/common.txt" ]; then
    WORDLIST="$WORDLIST_DIR/common.txt"
elif [ -f /usr/share/wordlists/dirb/common.txt ]; then
    WORDLIST="/usr/share/wordlists/dirb/common.txt"
fi
if [ -f "$WORDLIST_DIR/raft-medium-dirs.txt" ]; then
    RAFT_WORDLIST="$WORDLIST_DIR/raft-medium-dirs.txt"
fi

if tool_ok ffuf && { [ -n "$WORDLIST" ] || [ -n "$RAFT_WORDLIST" ] || [ -f "$SUPPLEMENT_WORDLIST" ] || [ -f "$SENSITIVE_WORDLIST" ]; }; then
    COMBINED_WORDLIST="$RECON_DIR/dirs/.ffuf_wordlist.txt"
    : > "$COMBINED_WORDLIST"
    [ -n "$WORDLIST" ] && cat "$WORDLIST" >> "$COMBINED_WORDLIST"
    [ -n "$RAFT_WORDLIST" ] && cat "$RAFT_WORDLIST" >> "$COMBINED_WORDLIST"
    [ -f "$SUPPLEMENT_WORDLIST" ] && cat "$SUPPLEMENT_WORDLIST" >> "$COMBINED_WORDLIST"
    [ -f "$SENSITIVE_WORDLIST" ] && cat "$SENSITIVE_WORDLIST" >> "$COMBINED_WORDLIST"
    awk '!seen[$0]++' "$COMBINED_WORDLIST" > "${COMBINED_WORDLIST}.dedup" && mv "${COMBINED_WORDLIST}.dedup" "$COMBINED_WORDLIST"
    log_step "ffuf wordlist: $(file_lines "$COMBINED_WORDLIST") entries (common + raft-medium + high-value + sensitive supplement)"

    # Fuzz priority targets first (CRITICAL > HIGH > sample live)
    # Use a temp file instead of mapfile — mapfile is bash 4+ only (macOS ships bash 3.2)
    FUZZ_LIST_TMP="$RECON_DIR/dirs/.fuzz_targets_tmp.txt"
    : > "$FUZZ_LIST_TMP"
    [ -s "$RECON_DIR/priority/critical_hosts.txt" ] && head -3 "$RECON_DIR/priority/critical_hosts.txt" >> "$FUZZ_LIST_TMP"
    [ -s "$RECON_DIR/priority/high_hosts.txt" ]     && head -3 "$RECON_DIR/priority/high_hosts.txt"     >> "$FUZZ_LIST_TMP"
    [ -s "$RECON_DIR/live/urls.txt" ]               && head -4 "$RECON_DIR/live/urls.txt"               >> "$FUZZ_LIST_TMP"
    # Dedup preserving order
    awk '!seen[$0]++' "$FUZZ_LIST_TMP" > "${FUZZ_LIST_TMP}.dedup" && mv "${FUZZ_LIST_TMP}.dedup" "$FUZZ_LIST_TMP"

    MAX_FUZZ=$([ "$QUICK_MODE" = "--quick" ] && echo 3 || echo 10)
    FUZZ_COUNT=0

    # v9.23 (perf) — scale the wordlist down for tiny attack surfaces. A full
    # ~31k wordlist serially per host is wasteful when there are only 1-2 live
    # targets; cap to FFUF_SMALL_WL (default 4000) for <=2 fuzz targets so the
    # phase finishes in minutes instead of stalling against the recon timeout.
    FUZZ_TARGET_COUNT=$(file_lines "$FUZZ_LIST_TMP")
    FFUF_SMALL_WL="${FFUF_SMALL_WL:-4000}"
    WL_FULL=$(file_lines "$COMBINED_WORDLIST")
    if [ "$FUZZ_TARGET_COUNT" -le 2 ] && [ "$WL_FULL" -gt "$FFUF_SMALL_WL" ]; then
        head -n "$FFUF_SMALL_WL" "$COMBINED_WORDLIST" > "${COMBINED_WORDLIST}.small" \
            && mv "${COMBINED_WORDLIST}.small" "$COMBINED_WORDLIST"
        log_step "ffuf: tiny surface ($FUZZ_TARGET_COUNT host) — wordlist trimmed $WL_FULL → $(file_lines "$COMBINED_WORDLIST")"
    fi

    # v10.1.1 (perf fix) — per-host wall-clock cap so no single host can stall
    # the whole phase. MUST be -maxtime (entire-process cap): -maxtime-job only
    # bounds ffuf *recursion* sub-jobs and does NOTHING on a flat single-job run,
    # so the v10.1.0 attempt let each host grind the full wordlist (8-22 min).
    # Each host is its own ffuf invocation, so -maxtime caps it per host. Default
    # 300s, override with FFUF_MAXTIME.
    FFUF_MAXTIME="${FFUF_MAXTIME:-300}"

    while IFS= read -r url && [ "$FUZZ_COUNT" -lt "$MAX_FUZZ" ]; do
        [ -z "$url" ] && continue
        # v9.23 (macOS/BSD fix) — BSD sed has no '\?' optional quantifier, so
        # 'https\?://' never matches and 's|[/:].*||' would truncate every host
        # to bare 'https'/'http', colliding all per-host ffuf output files.
        # Use -E (extended regex) where 'https?://' is portable across GNU/BSD.
        domain=$(echo "$url" | sed -E 's#https?://##; s#[/:].*##')
        log_step "ffuf: $url"
        # v9.23 (FP) — pre-flight a random path. If the host answers a
        # guaranteed-nonexistent path with 301 (a redirect catchall), exclude
        # 301 for THIS host so the result file isn't flooded with redirect
        # noise (mirrors the feroxbuster API phase, which already filters 301).
        # Otherwise keep 301 as a match so real moved-permanently dirs surface.
        FFUF_MC="200,201,301,302,401,403,405"
        RAND_PATH="zz$(date +%s)$RANDOM-notfound"
        CATCHALL_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
            --max-time 8 --connect-timeout 5 "${url}/${RAND_PATH}" 2>/dev/null || echo "")
        if [ "$CATCHALL_CODE" = "301" ]; then
            FFUF_MC="200,201,302,401,403,405"
            log_step "ffuf: $domain has a 301 catchall — excluding 301 from matches"
        fi
        ffuf -u "${url}/FUZZ" \
            -w "$COMBINED_WORDLIST" \
            -mc "$FFUF_MC" \
            -ac -t "$THREADS" \
            -rate "$RATE_LIMIT" \
            -sf \
            -timeout "$CURL_TIMEOUT" \
            -maxtime "$FFUF_MAXTIME" \
            -o "$RECON_DIR/dirs/ffuf_${domain}.json" \
            -of json 2>/dev/null || true
        FUZZ_COUNT=$((FUZZ_COUNT + 1))
    done < "$FUZZ_LIST_TMP"
    rm -f "$FUZZ_LIST_TMP" "$COMBINED_WORDLIST"
    log_done "ffuf: fuzzed $FUZZ_COUNT hosts"
else
    [ -z "$WORDLIST" ] && [ -z "$RAFT_WORDLIST" ] && [ ! -f "$SUPPLEMENT_WORDLIST" ] && [ ! -f "$SENSITIVE_WORDLIST" ] && log_warn "No wordlist found — run: python3 hunt.py --setup-wordlists"
    ! tool_ok ffuf && log_warn "ffuf not installed"
fi
fi  # end Phase 8 resume skip

# ============================================================
# Phase 9: Exposed Config File Check
# ============================================================
echo ""
log_info "Phase 9: Exposed Config Files & Sensitive Paths"
if phase_done "$RECON_DIR/exposure/config_files.txt"; then true; else

CONFIG_PATHS=(
    "/.env" "/.env.local" "/.env.production" "/.env.development" "/.env.backup"
    "/env.js" "/app_env.js" "/config.js" "/settings.js"
    "/config/env.js" "/static/env.js" "/assets/env.js"
    "/.git/config" "/.git/HEAD"
    "/wp-config.php.bak" "/configuration.php.bak"
    "/uploads/" "/CHANGELOG.txt" "/install.php" "/update.php"
    "/phpinfo.php" "/info.php" "/adminer.php" "/phpmyadmin/"
    "/backup/" "/backups/" "/db/"
    "/console" "/h2-console/" "/manager/html"
    "/administrator/" "/xmlrpc.php" "/cgi-bin/"
    "/server-status" "/server-info"
    "/actuator/env" "/actuator/heapdump" "/actuator/mappings"
    "/api/swagger.json" "/swagger.json" "/openapi.json" "/api-docs"
    "/.DS_Store" "/Thumbs.db" "/web.config.bak"
)

: > "$RECON_DIR/exposure/config_files.txt"
CONFIG_TARGETS="$RECON_DIR/exposure/.config_targets.txt"
CONFIG_PATHS_FILE="$RECON_DIR/exposure/.config_paths.txt"
CONFIG_PROBE_JOBS=$([ "$QUICK_MODE" = "--quick" ] && echo 4 || echo 12)
printf '%s\n' "${CONFIG_PATHS[@]}" > "$CONFIG_PATHS_FILE"

# Check config paths on priority hosts first, then broader live sample
if [ "$QUICK_MODE" = "--quick" ]; then
    CONFIG_MAX_HOSTS=30
    {
        [ -s "$RECON_DIR/priority/critical_hosts.txt" ] && cat "$RECON_DIR/priority/critical_hosts.txt"
        [ -s "$RECON_DIR/priority/high_hosts.txt" ] && head -20 "$RECON_DIR/priority/high_hosts.txt"
        [ -s "$RECON_DIR/live/urls.txt" ] && head -40 "$RECON_DIR/live/urls.txt"
    } | sort -u | head -"$CONFIG_MAX_HOSTS" > "$CONFIG_TARGETS"
else
    {
        [ -s "$RECON_DIR/priority/critical_hosts.txt" ] && cat "$RECON_DIR/priority/critical_hosts.txt"
        [ -s "$RECON_DIR/priority/high_hosts.txt" ] && cat "$RECON_DIR/priority/high_hosts.txt"
        [ -s "$RECON_DIR/live/urls.txt" ] && cat "$RECON_DIR/live/urls.txt"
    } | awk '!seen[$0]++' > "$CONFIG_TARGETS"
    CONFIG_MAX_HOSTS=$(file_lines "$CONFIG_TARGETS")
fi
log_step "Config-path coverage: $CONFIG_MAX_HOSTS hosts, ${#CONFIG_PATHS[@]} paths, $CONFIG_PROBE_JOBS parallel jobs"

JOB_COUNT=0
CONFIG_PIDS=()
# v8.1.2 — closes P19 of v9.0 backlog: clientc-spa + clientd both produced
# 87 false positives because SPA catchall responses (and empty-body 200s)
# matched the old "status==200 + content-type=text" heuristic. We now
# pre-fingerprint each host with a random non-existent path; any candidate
# path whose body md5 matches the fingerprint OR whose body is empty is
# treated as a non-finding.
RAND_PROBE_PATH=$(printf "/zzz-no-such-%08x-%08x/" "$RANDOM" "$RANDOM")
while IFS= read -r base_url; do
    [ -z "$base_url" ] && continue
    (
        # Per-host SPA-catchall fingerprint pre-flight (one curl).
        # Any path that returns the same body as this random missing path is
        # considered a catchall artifact, not a real exposure.
        FP_BODY=$(curl -s --max-time "$CURL_TIMEOUT" "${base_url}${RAND_PROBE_PATH}" 2>/dev/null || true)
        FP_MD5=$(printf '%s' "$FP_BODY" | md5 -q 2>/dev/null || printf '%s' "$FP_BODY" | md5sum 2>/dev/null | awk '{print $1}')
        FP_SIZE=${#FP_BODY}

        while IFS= read -r path; do
            # Single combined GET — capture status + content-type + body together.
            HEADER_FILE=$(mktemp -t recon_h.XXXXXXXX 2>/dev/null) || HEADER_FILE="/tmp/recon_h.$$.$RANDOM"
            BODY=$(curl -s --max-time "$CURL_TIMEOUT" -D "$HEADER_FILE" "${base_url}${path}" 2>/dev/null || true)
            STATUS=$(awk 'toupper($1) ~ /^HTTP/ {print $2; exit}' "$HEADER_FILE" 2>/dev/null)
            CT=$(grep -i '^content-type:' "$HEADER_FILE" 2>/dev/null | head -1)
            rm -f "$HEADER_FILE"
            [ "$STATUS" = "200" ] || continue

            # v-next fix (2026-12-08 tool-eval): signature-based .git exposure
            # detection. Some origins (Apache on the engagement target) serve
            # /.git/* with NO Content-Type header at all, so the CT allowlist
            # below silently dropped a REAL .git exposure (ffuf recorded
            # "content-type":"" for .git/HEAD/.git/config/.git/index while
            # STATUS=200). Detect by body signature instead — the signatures are
            # specific enough that the SPA-catchall/soft-404 suppressors cannot
            # false-positive on them (a catchall shell never starts with 'ref:'
            # and never carries git's [core]/[remote ...] section headers).
            case "$path" in
                */.git/HEAD)
                    _GIT_SIG=$(printf '%s' "$BODY" | tr -d '[:space:]')
                    case "$_GIT_SIG" in
                        ref:*)
                            _SNIP=$(printf '%s' "$BODY" | head -c 180 | tr '\r\n\t' '   ' | tr -cd '[:print:]')
                            echo "[EXPOSED] ${base_url}${path} :: status=${STATUS} type=git-head-sig bytes=${#BODY} snippet=${_SNIP}"
                            continue ;;
                    esac ;;
                */.git/config)
                    _GIT_SIG=$(printf '%s' "$BODY" | tr -d '[:space:]')
                    case "$_GIT_SIG" in
                        *'[core]'*|*'[remote'*|*'[branch'*|*'[user'*|*'[url'*|*'[http'*|*'[alias'*|*'[submodule'*)
                            _SNIP=$(printf '%s' "$BODY" | head -c 180 | tr '\r\n\t' '   ' | tr -cd '[:print:]')
                            echo "[EXPOSED] ${base_url}${path} :: status=${STATUS} type=git-config-sig bytes=${#BODY} snippet=${_SNIP}"
                            continue ;;
                    esac ;;
            esac
            echo "$CT" | grep -qiE '(javascript|json|text/plain|text/html|text/xml)' || continue

            # Body checks — suppress the two known false-positive classes
            BODY_SIZE=${#BODY}
            [ "$BODY_SIZE" -eq 0 ] && continue   # empty 200 (mtrack pattern)
            BODY_MD5=$(printf '%s' "$BODY" | md5 -q 2>/dev/null || printf '%s' "$BODY" | md5sum 2>/dev/null | awk '{print $1}')
            if [ -n "$FP_MD5" ] && [ "$BODY_MD5" = "$FP_MD5" ]; then
                continue   # SPA catchall (clientc-spa pattern)
            fi
            # Heuristic: same length within 2 bytes is also catchall (some SPAs
            # vary by 1 byte from CSP nonce / routing string).
            if [ -n "$FP_SIZE" ] && [ "$FP_SIZE" -gt 0 ]; then
                DIFF=$((BODY_SIZE - FP_SIZE)); [ "$DIFF" -lt 0 ] && DIFF=$((-DIFF))
                if [ "$DIFF" -le 2 ]; then continue; fi
            fi

            # Soft-404 false-positive suppression (the dominant FP class). A framework
            # custom-404 served as HTTP 200 (e.g. ASP.NET) ECHOES the requested path
            # back into the body — <form action="./.env?404;http://host/..."> — so each
            # path's body differs from the fingerprint baseline and slips past the
            # md5/size checks above, producing a bogus [EXPOSED] /.env, /.git/config,
            # /actuator/heapdump, … all of identical size. Two grounded suppressors:
            LOWER_BODY=$(printf '%s' "$BODY" | tr 'A-Z' 'a-z')
            # (a) the path-echo / framework-404 redirect signature (covers .php/.aspx too)
            case "$LOWER_BODY" in
                *'?404;'*|*'action="./'*|*"action='./"*|*'?404%3b'*) continue ;;
            esac
            # (b) a TEXT config path that returns an HTML document is a soft-404/SPA, not
            #     the real file (.env/.git/.json/.yml/.ini/.conf/.properties/actuator are
            #     never HTML when genuinely exposed). .php/.aspx render HTML legitimately,
            #     so they are left to (a).
            case "$path" in
                *.env*|*.git/*|*.json|*.yml|*.yaml|*.ini|*.conf|*.config|*.properties|*.bak|*.sql|*actuator*)
                    case "$LOWER_BODY" in
                        *'<!doctype html'*|*'<html'*|*'<head>'*|*'<head '*|*'<form'*) continue ;;
                    esac ;;
            esac

            # Persist GROUNDED proof (status + content-type + size + a content
            # snippet) so a confirmed exposure is reportable evidence, not a bare
            # URL the reporter/operator can't verify. Snippet capped at 180 chars,
            # control chars stripped; full body NOT stored (size-bounded + may hold
            # secrets — config_files.txt lives under gitignored recon/).
            _SNIP=$(printf '%s' "$BODY" | head -c 180 | tr '\r\n\t' '   ' | tr -cd '[:print:]')
            _CTV=$(printf '%s' "$CT" | sed -E 's/^[Cc]ontent-[Tt]ype:[[:space:]]*//; s/[\r\n]//g' | cut -d';' -f1)
            echo "[EXPOSED] ${base_url}${path} :: status=${STATUS} type=${_CTV:-?} bytes=${BODY_SIZE} snippet=${_SNIP}"
        done < "$CONFIG_PATHS_FILE"
    ) >> "$RECON_DIR/exposure/config_files.txt" &
    CONFIG_PIDS+=("$!")
    JOB_COUNT=$((JOB_COUNT + 1))
    if [ $((JOB_COUNT % CONFIG_PROBE_JOBS)) -eq 0 ]; then
        if [ "${#CONFIG_PIDS[@]}" -gt 0 ]; then
            for pid in "${CONFIG_PIDS[@]}"; do
                wait "$pid"
            done
        fi
        CONFIG_PIDS=()
    fi
done < "$CONFIG_TARGETS"
if [ "${#CONFIG_PIDS[@]}" -gt 0 ]; then
    for pid in "${CONFIG_PIDS[@]}"; do
        wait "$pid"
    done
fi
sort -u "$RECON_DIR/exposure/config_files.txt" -o "$RECON_DIR/exposure/config_files.txt" 2>/dev/null || true
rm -f "$CONFIG_TARGETS" "$CONFIG_PATHS_FILE"

CFG=$(file_lines "$RECON_DIR/exposure/config_files.txt")
[ "$CFG" -gt 0 ] && log_warn "Exposed config files: $CFG" || log_done "Config files: clean"
fi  # end Phase 9 resume skip

# ============================================================
# Phase 10: Parameter Discovery
# ============================================================
echo ""
log_info "Phase 10: Parameter Discovery"
if phase_done "$RECON_DIR/params/unique_params.txt"; then true; else

if [ -s "$RECON_DIR/urls/with_params.txt" ]; then
    sed -nE 's/.*[?&]([^=&]+)=.*/\1/p' "$RECON_DIR/urls/with_params.txt" 2>/dev/null \
        | sort | uniq -c | sort -rn > "$RECON_DIR/params/param_frequency.txt" || true

    awk '{print $2}' "$RECON_DIR/params/param_frequency.txt" \
        > "$RECON_DIR/params/unique_params.txt" || true
    log_done "Unique params: $(file_lines "$RECON_DIR/params/unique_params.txt")"

    # Interesting params for SSRF / redirect / injection
    grep -iE '^(url|redirect|next|return|callback|dest|file|path|page|template|include|src|ref|uri|link|target|goto|out|view|dir|show|site|domain|rurl|return_to|continue|window|data|reference|to|img|load|doc|download|source|feed)$' \
        "$RECON_DIR/params/unique_params.txt" \
        > "$RECON_DIR/params/interesting_params.txt" 2>/dev/null || true

    if [ -s "$RECON_DIR/params/interesting_params.txt" ]; then
        log_warn "Interesting params (SSRF/redirect/LFI): $(file_lines "$RECON_DIR/params/interesting_params.txt")"
    fi

    # arjun — hidden parameter discovery on API endpoints
    if tool_ok arjun && [ -s "$RECON_DIR/urls/api_endpoints.txt" ]; then
        log_step "arjun hidden parameter discovery (sample endpoints)..."
        head -5 "$RECON_DIR/urls/api_endpoints.txt" | while IFS= read -r ep; do
            timeout 60 arjun -u "$ep" --stable -q \
                -oJ "$RECON_DIR/params/arjun_$(echo "$ep" | md5sum | cut -c1-8).json" \
                2>/dev/null || true
        done
        log_done "arjun done"
    fi
fi
fi  # end Phase 10 resume skip

wait_async_phases

# ============================================================
# Summary
# ============================================================
echo ""
echo -e "${BOLD}============================================================${NC}"
echo -e "${BOLD}  Recon Summary — $TARGET${NC}"
echo -e "  Completed: $(date)"
echo -e "${BOLD}============================================================${NC}"
printf "  %-24s %s\n" "Subdomains found:"       "$(file_lines "$RECON_DIR/subdomains/all.txt")"
printf "  %-24s %s\n" "Resolved hosts:"         "$(file_lines "$RECON_DIR/subdomains/resolved.txt")"
printf "  %-24s %s\n" "Live HTTP hosts:"         "$(file_lines "$RECON_DIR/live/urls.txt")"
printf "  %-24s %s\n" "CRITICAL CVE hosts:"      "$(file_lines "$RECON_DIR/priority/critical_hosts.txt")"
printf "  %-24s %s\n" "HIGH CVE hosts:"          "$(file_lines "$RECON_DIR/priority/high_hosts.txt")"
printf "  %-24s %s\n" "Open ports (apex):"       "$(file_lines "$RECON_DIR/ports/open_ports.txt")"
printf "  %-24s %s\n" "Total URLs:"              "$(file_lines "$RECON_DIR/urls/all.txt")"
printf "  %-24s %s\n" "Parameterized URLs:"      "$(file_lines "$RECON_DIR/urls/with_params.txt")"
printf "  %-24s %s\n" "API endpoints:"           "$(file_lines "$RECON_DIR/urls/api_endpoints.txt")"
printf "  %-24s %s\n" "JS files:"                "$(file_lines "$RECON_DIR/urls/js_files.txt")"
printf "  %-24s %s\n" "Exposed configs:"         "$(file_lines "$RECON_DIR/exposure/config_files.txt")"
printf "  %-24s %s\n" "Unique params:"           "$(file_lines "$RECON_DIR/params/unique_params.txt")"
printf "  %-24s %s\n" "tlsx SAN new (in-scope):" "$(file_lines "$RECON_DIR/certs/in_scope_new.txt")"
printf "  %-24s %s\n" "uncover hosts:"           "$(file_lines "$RECON_DIR/uncover/hosts.txt")"
printf "  %-24s %s\n" "xnLinkFinder endpoints:"  "$(file_lines "$RECON_DIR/js/xnlinkfinder/endpoints.txt")"
echo ""
echo -e "  Results : $RECON_DIR/"
echo -e "  Priority: $RECON_DIR/priority/prioritized_hosts.txt"
echo ""
echo -e "  Next: Run vulnerability scanner"
echo -e "    bash $SCRIPT_DIR/scanner.sh $RECON_DIR"
echo -e "${BOLD}============================================================${NC}"
echo ""
