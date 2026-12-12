"""Regression tests — findings-promotion gap for recon-layer .git exposures.

2026-12-08 tool evaluation (TOOL_EVAL_vikramaditya.md): recon.sh Phase 9
correctly detected a real .git exposure via body signature
(git-head-sig / git-config-sig) and persisted it to
exposure/config_files.txt, but the findings pipeline never promoted it —
the final VAPT report shipped 10 email-posture findings and missed the
exposure entirely.

Fix: hunt.py::_promote_git_exposure_findings reads the recon artifact and
writes one deduplicated [HIGH] line per host to
findings/exposure/git_exposure.txt (reporter.py ingests it via the
exposure/ SUBDIR_VTYPE → T1552 mapping, with a dedicated title override).
"""

import os
import re

import pytest

import hunt
import reporter


@pytest.fixture()
def session_dirs(tmp_path, monkeypatch):
    """Point hunt's session-dir resolvers at a temp tree and seed a recon
    exposure/config_files.txt in the exact recon.sh Phase-9 format."""
    recon_dir = tmp_path / "recon"
    findings_dir = tmp_path / "findings"
    recon_dir.mkdir()
    findings_dir.mkdir()
    monkeypatch.setattr(hunt, "_resolve_recon_dir", lambda domain, session_id=None: str(recon_dir))
    monkeypatch.setattr(hunt, "_resolve_findings_dir",
                        lambda domain, session_id=None, create=False: str(findings_dir))
    exp = recon_dir / "exposure"
    exp.mkdir()
    cfg = exp / "config_files.txt"

    def write(text):
        cfg.write_text(text)
        return findings_dir

    return write


_REAL_SHAPED_LINES = """\
[EXPOSED] http://target.example/.git/HEAD :: status=200 type=git-head-sig bytes=20 snippet=ref: refs/heads/prod
[EXPOSED] http://target.example/.git/config :: status=200 type=git-config-sig bytes=604 snippet=[core]  repositoryformatversion = 0  filemode = false  bare = false  logallrefupdates = true  symlinks = false  ignorecase = true [remote "origin"]  url = https://github.com/acme/widget  fetch = +refs/heads/*:refs/remotes/origin/*
[EXPOSED] https://target.example/.git/HEAD :: status=200 type=git-head-sig bytes=20 snippet=ref: refs/heads/prod
[EXPOSED] https://target.example/.git/config :: status=200 type=git-config-sig bytes=604 snippet=[core]  repositoryformatversion = 0  filemode = false  bare = false  logallrefupdates = true  symlinks = false  ignorecase = true [remote "origin"]  url = https://github.com/acme/widget  fetch = +refs/heads/*:refs/remotes/origin/*
[EXPOSED] http://other.example/.env :: status=200 type=text/plain bytes=312 snippet=APP_KEY=base64:abc
"""


def test_git_sig_lines_promoted_one_per_host(session_dirs):
    findings_dir = session_dirs(_REAL_SHAPED_LINES)
    n = hunt._promote_git_exposure_findings("target.example", session_id="s1")
    assert n == 1  # http/https variants of the same host collapse to one line
    out = findings_dir / "exposure" / "git_exposure.txt"
    assert out.is_file()
    lines = [ln for ln in out.read_text().splitlines() if ln.strip()]
    assert len(lines) == 1
    line = lines[0]
    assert line.startswith("[HIGH] https://target.example/")  # https evidence URL preferred
    assert "branch: refs/heads/prod" in line
    assert "remote: https://github.com/acme/widget" in line
    # Non-git [EXPOSED] lines in the same file are not promoted here.
    assert ".env" not in line


def test_promotion_idempotent_on_resume(session_dirs):
    findings_dir = session_dirs(_REAL_SHAPED_LINES)
    out = findings_dir / "exposure" / "git_exposure.txt"
    assert hunt._promote_git_exposure_findings("target.example", session_id="s1") == 1
    first = out.read_text()
    assert hunt._promote_git_exposure_findings("target.example", session_id="s1") == 1
    assert out.read_text() == first  # rebuilt, not appended


def test_promotion_noop_without_artifact(session_dirs):
    findings_dir = session_dirs("")
    os.remove(findings_dir.parent / "recon" / "exposure" / "config_files.txt")
    assert hunt._promote_git_exposure_findings("target.example", session_id="s1") == 0
    assert not (findings_dir / "exposure" / "git_exposure.txt").exists()


def test_promotion_multi_host(session_dirs):
    findings_dir = session_dirs(
        _REAL_SHAPED_LINES
        + "[EXPOSED] https://other.example/.git/HEAD :: status=200 type=git-head-sig bytes=20 snippet=ref: refs/heads/main\n")
    n = hunt._promote_git_exposure_findings("target.example", session_id="s1")
    assert n == 2
    out = (findings_dir / "exposure" / "git_exposure.txt").read_text()
    assert "target.example" in out and "other.example" in out


def test_reporter_ingests_promoted_line_with_dedicated_title(tmp_path):
    findings_dir = tmp_path / "findings"
    (findings_dir / "exposure").mkdir(parents=True)
    (findings_dir / "exposure" / "git_exposure.txt").write_text(
        "[HIGH] https://target.example/.git/HEAD — exposed git repository: "
        ".git/HEAD readable (branch: refs/heads/prod); .git/config readable "
        "(remote: https://github.com/acme/widget) — full source history "
        "downloadable (git-dumper), remote URL and credentials may leak\n")
    results = reporter.load_findings(str(findings_dir))
    git = [f for f in results if "git" in (f.get("title") or "").lower()]
    assert len(git) == 1
    f = git[0]
    assert f["vtype"] == "exposure"
    assert f["severity"] == "high"
    assert "Exposed Git Repository on target.example" in f["title"]
    assert f["url"] == "https://target.example/.git/HEAD"


def test_pipeline_wiring_present():
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "hunt.py"), encoding="utf-8").read()
    # Both post-recon call sites (RECON phase + VULN SCAN phase) must invoke it.
    assert src.count("_promote_git_exposure_findings(") >= 3  # def + 2 call sites
    i_def = src.index("def _promote_git_exposure_findings")
    assert src.index("_promote_git_exposure_findings(", i_def + 10) > i_def