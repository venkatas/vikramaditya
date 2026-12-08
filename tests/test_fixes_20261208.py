"""Regression tests for the 2026-12-08 tool-evaluation fixes (4 gaps).

Found during a from-scratch hunt.py run against the engagement target
(TOOL_EVAL_vikramaditya.md):

  1. recon.sh .git classifier miss — Apache serves /.git/* with NO
     Content-Type header, so the config-path CT allowlist dropped a REAL
     .git exposure (STATUS=200, "content-type":""). Now detected by body
     signature (git-head-sig / git-config-sig) BEFORE the CT filter.
  2. recon.sh port-scan control probe — a handshake-completing middlebox
     made every port look open (9 bogus ports on 13.232.8.21). A
     control-port probe on 64999/64998/64997 now flags open_ports.txt as an
     artifact via _record_recon_gap + ports/artifact_warning.txt.
  3. nuclei rate caps — nuclei's default rate-limit (150 r/s) / concurrency
     (25) tripped a transient WAF null-route (first TARGET BLOCKED of the
     engagement). Every nuclei invocation now carries -rate-limit/-c caps
     (v3.x flag names; '-rate' is ffuf naming and exits rc=2), overridable
     via VIK_NUCLEI_RATE / VIK_NUCLEI_CONC — in hunt.py (CMS + RCE guard
     sites) AND in scanner.sh (custom-template + SQLi template sites).
  4. hunt.py retry after block lift — post-block phases (post_params,
     sqlmap preflight) ran inside the block window and gave up with false
     negatives. run_cmd / run_cmd_args now wait for the null-route to lift
     (_wait_for_block_lift) before the next phase fires.

recon.sh cannot be executed wholesale in CI, so (as in
test_auditfix_recon_sh.py) the tests assert bash -n plus source-level
invariants, and execute the self-contained signature predicate directly.
"""

import os
import subprocess

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECON_SH = os.path.join(HERE, "recon.sh")
HUNT_PY = os.path.join(HERE, "hunt.py")


def _src(path=RECON_SH):
    with open(path, encoding="utf-8") as f:
        return f.read()


# ── Fix 1: .git signature detection in the config-path probe ────────────────
def test_recon_sh_bash_syntax_ok():
    r = subprocess.run(["bash", "-n", RECON_SH], capture_output=True, text=True)
    assert r.returncode == 0, f"bash -n failed:\n{r.stderr}"


def test_git_signature_block_present_and_ordered():
    s = _src()
    assert "type=git-head-sig" in s
    assert "type=git-config-sig" in s
    # The signature case must run AFTER the STATUS=200 gate and BEFORE the
    # CT allowlist (the old bug: an empty Content-Type killed the candidate
    # before any body check could see it).
    i_status = s.index('[ "$STATUS" = "200" ] || continue')
    i_sig = s.index("type=git-head-sig")
    i_ct = s.index("echo \"$CT\" | grep -qiE '(javascript|json|text/plain|text/html|text/xml)'")
    assert i_status < i_sig < i_ct


def test_git_signature_predicate_executes():
    """Execute the signature case verbatim: real .git bodies emit, HTML/SPA
    catchall bodies do not."""
    script = r"""
while IFS= read -r line; do
    path="${line%%<TAB>*}"
    BODY="${line#*<TAB>}"
    base_url="https://t.example"; STATUS="200"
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
    echo "FALLTHROUGH ${path}"
done
"""
    script = script.replace("<TAB>", "\t")
    cases = [
        # (input line, expected substrings)
        ("/.git/HEAD\tref: refs/heads/main\n", ["[EXPOSED]", "git-head-sig", "ref: refs/heads/main"]),
        ("/.git/HEAD\t  ref: refs/heads/develop\n", ["[EXPOSED]", "git-head-sig"]),
        ("/.git/config\t[core] repositoryformatversion = 0\n", ["[EXPOSED]", "git-config-sig", "[core]"]),
        ("/.git/config\t[remote \"origin\"]\n\turl = https://github.com/x/y.git\n",
         ["[EXPOSED]", "git-config-sig"]),
        # Negative controls: soft-404 HTML, SPA shell, empty body must NOT emit.
        ("/.git/HEAD\t<!doctype html><html><head><title>404</title></head></html>\n",
         ["FALLTHROUGH /.git/HEAD"]),
        ("/.git/config\t<!DOCTYPE html>\n<html>random spa shell</html>\n",
         ["FALLTHROUGH /.git/config"]),
        ("/.git/HEAD\t\n", ["FALLTHROUGH /.git/HEAD"]),
        # A non-.git path never reaches the signature case at all.
        ("/.env\tSECRET=1\n", ["FALLTHROUGH /.env"]),
    ]
    for line, expects in cases:
        r = subprocess.run(["bash", "-c", script], input=line, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        for exp in expects:
            assert exp in r.stdout, f"input={line!r} expected {exp!r}, got:\n{r.stdout}"
        if not any(e.startswith("[EXPOSED]") for e in expects):
            assert "[EXPOSED]" not in r.stdout, f"input={line!r} must not emit, got:\n{r.stdout}"


# ── Fix 2: port-scan control-port probe ──────────────────────────────────────
def test_control_port_probe_present():
    s = _src()
    assert "64999 64998 64997" in s                      # control ports
    assert "artifact_warning.txt" in s                    # warning artifact
    assert '_record_recon_gap portscan "control-port probe answered' in s
    assert "handshake-completing middlebox" in s
    # The probe must run only when ports were actually discovered, and must
    # NOT truncate open_ports.txt (trust downgraded, data kept).
    assert 'if [ -s "$RECON_DIR/ports/open_ports.txt" ] && [ -s "$PORT_TARGET_FILE" ]; then' in s
    # Control ports already in the discovered list are skipped, not re-probed.
    assert 'grep -q "^${_cp}/open$" "$RECON_DIR/ports/open_ports.txt" 2>/dev/null && continue' in s


# ── Fix 3: nuclei rate caps ──────────────────────────────────────────────────
def test_nuclei_rate_flags_default_and_override(monkeypatch):
    import hunt
    monkeypatch.delenv("VIK_NUCLEI_RATE", raising=False)
    monkeypatch.delenv("VIK_NUCLEI_CONC", raising=False)
    # nuclei v3.x flag names: -rate-limit (NOT ffuf's -rate, which exits rc=2)
    assert hunt._nuclei_rate_flags() == " -rate-limit 10 -c 5"
    monkeypatch.setenv("VIK_NUCLEI_RATE", "2")
    monkeypatch.setenv("VIK_NUCLEI_CONC", "1")
    assert hunt._nuclei_rate_flags() == " -rate-limit 2 -c 1"


def test_nuclei_flags_parse_with_installed_nuclei():
    """Live parse check: the exact flag string must be accepted by the
    installed nuclei (regression: '-rate' made nuclei exit rc=2 on v3.8.0)."""
    import shutil
    import subprocess as sp
    import hunt
    bin_ = shutil.which("nuclei") or "/opt/homebrew/opt/nuclei/bin/nuclei"
    if not os.path.exists(bin_):
        pytest.skip("nuclei not installed")
    flags = hunt._nuclei_rate_flags()
    r = sp.run([bin_] + flags.split() + ["-version"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, f"nuclei rejected flags {flags!r}: {r.stdout}{r.stderr}"


def test_every_nuclei_guard_site_carries_rate_caps():
    s = _src(HUNT_PY)
    # Both nuclei_guard assignments (CMS EXPLOIT + RCE SCAN) append the caps.
    assert s.count('nuclei_guard = "".join(" " + flag for flag in nuclei_scope_flags(recon_dir)) '
                   "+ _nuclei_rate_flags()") == 2
    # No un-capped assignment remains.
    assert 'nuclei_guard = "".join(" " + flag for flag in nuclei_scope_flags(recon_dir))\n' not in s


# ── Fix 3b: scanner.sh nuclei rate caps (two more invocation sites) ──────────
def test_scanner_sh_bash_syntax_ok():
    r = subprocess.run(["bash", "-n", os.path.join(HERE, "scanner.sh")],
                       capture_output=True, text=True)
    assert r.returncode == 0, f"bash -n failed:\n{r.stderr}"


def test_scanner_sh_every_nuclei_invocation_capped():
    s = _src(os.path.join(HERE, "scanner.sh"))
    assert 'NUCLEI_RATE_FLAGS="-rate-limit ${VIK_NUCLEI_RATE:-10} -c ${VIK_NUCLEI_CONC:-5}"' in s
    # Both invocation sites (custom-template Check 1 + SQLi Check 2) carry the
    # caps; no un-capped invocation remains.
    assert s.count('nuclei -l "$ORDERED_SCAN" $NUCLEI_RATE_FLAGS') == 2
    assert 'nuclei -l "$ORDERED_SCAN" -tags sqli' not in s
    assert 'nuclei -l "$ORDERED_SCAN" -t "$CUSTOM_NUCLEI_TEMPLATES"' not in s


# ── Fix 4: wait for block lift before the next phase ─────────────────────────
def test_wait_for_block_lift_no_target_returns_false(monkeypatch):
    import hunt
    monkeypatch.setattr(hunt, "_PRIMARY_TARGET", "")
    assert hunt._wait_for_block_lift(max_wait=0, interval=1) is False


def test_wait_for_block_lift_zero_wait_no_network(monkeypatch):
    import hunt
    # max_wait=0 => the poll loop must not run at all (no network, no sleep).
    monkeypatch.setattr(hunt, "_PRIMARY_TARGET", "example.invalid")
    def _boom(*a, **k):
        raise AssertionError("poll loop ran with max_wait=0")
    monkeypatch.setattr(hunt.time, "sleep", _boom)
    assert hunt._wait_for_block_lift(max_wait=0, interval=1) is False


def test_block_lift_wired_into_both_run_cmd_finallys():
    s = _src(HUNT_PY)
    # Both run_cmd and run_cmd_args finally-blocks call the wait under the
    # watchdog blocked flag, and skip it on user interrupt.
    guard = ('if (getattr(watchdog, "blocked", False)\n'
             '                        and sys.exc_info()[0] not in (KeyboardInterrupt, SystemExit)):\n'
             '                    _wait_for_block_lift()')
    assert s.count(guard) == 2
    # main() pins the primary target right after parse_args.
    assert "global _PRIMARY_TARGET" in s
    assert '_PRIMARY_TARGET = (getattr(args, "target", "") or "").strip()' in s