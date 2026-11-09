import pytest

from vantage import __version__
from vantage.cli import main


def _write_profile(path, body=None):
    path.write_text(
        body
        or (
            "name: acme\n"
            "authorization: https://h1/acme\n"
            "scope:\n"
            "  in_scope:\n"
            "    - '*.acme.com'\n"
            "  out_of_scope:\n"
            "    - 'blog.acme.com'\n"
            "accepted_impacts:\n"
            "  - 'idor'\n"
        ),
        encoding="utf-8",
    )
    return str(path)


def test_runnable_as_module_and_script():
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    # python -m vantage
    r1 = subprocess.run(
        [sys.executable, "-m", "vantage", "--version"],
        cwd=root, capture_output=True, text=True,
    )
    assert r1.returncode == 0 and "vantage" in r1.stdout
    # python vantage/cli.py  (direct file execution — the previously broken case)
    r2 = subprocess.run(
        [sys.executable, str(root / "vantage" / "cli.py"), "--version"],
        capture_output=True, text=True,
    )
    assert r2.returncode == 0 and "vantage" in r2.stdout


def test_no_command_prints_help(capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "usage" in out.lower()


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_validate_profile_ok(tmp_path, capsys):
    p = _write_profile(tmp_path / "acme.yml")
    assert main(["validate-profile", p]) == 0
    assert "OK: acme" in capsys.readouterr().out


def test_validate_profile_bad(tmp_path, capsys):
    bad = tmp_path / "bad.yml"
    bad.write_text("name: x\n", encoding="utf-8")  # no authorization/scope
    assert main(["validate-profile", str(bad)]) == 1
    assert "invalid profile" in capsys.readouterr().err


def test_validate_profile_missing_file(capsys):
    assert main(["validate-profile", "does-not-exist.yml"]) == 1
    assert "not found" in capsys.readouterr().err


def test_scope_in(tmp_path, capsys):
    p = _write_profile(tmp_path / "acme.yml")
    assert main(["scope", p, "https://api.acme.com/x"]) == 0
    assert "IN SCOPE" in capsys.readouterr().out


def test_scope_out_denylisted(tmp_path, capsys):
    p = _write_profile(tmp_path / "acme.yml")
    assert main(["scope", p, "blog.acme.com"]) == 2
    assert "OUT OF SCOPE" in capsys.readouterr().out


def test_doctor_runs(capsys):
    assert main(["doctor"]) == 0
    assert "External tool check" in capsys.readouterr().out


def test_recon_runs_with_tools_absent(tmp_path, capsys):
    # loopback scope: no crt.sh enumeration (IPs aren't enumerated) and the
    # native prober fails fast against a closed local port — stays offline.
    p = _write_localhost_profile(tmp_path / "local.yml")
    db = str(tmp_path / "db.sqlite")
    assert main(["recon", p, "--db", db]) == 0
    out = capsys.readouterr().out
    assert "Recon summary" in out


def test_rank_no_assets(tmp_path, capsys):
    p = _write_profile(tmp_path / "acme.yml")
    db = str(tmp_path / "db.sqlite")
    assert main(["rank", p, "--db", db]) == 0
    assert "No assets to rank" in capsys.readouterr().out


def test_rank_with_assets(tmp_path, capsys):
    from vantage.core.models import Asset
    from vantage.core.store import Store

    p = _write_profile(tmp_path / "acme.yml")
    db = str(tmp_path / "db.sqlite")
    with Store(db) as store:
        store.upsert_asset(
            Asset(program="acme", host="admin.acme.com", port=8080, scheme="http")
        )
    assert main(["rank", p, "--db", db, "--top", "5"]) == 0
    out = capsys.readouterr().out
    assert "ranked assets" in out
    assert "admin.acme.com" in out


def test_validate_runs(tmp_path, capsys):
    from vantage.core.models import Finding, Severity
    from vantage.core.store import Store

    p = _write_profile(tmp_path / "acme.yml")  # accepted_impacts includes "idor"
    db = str(tmp_path / "db.sqlite")
    with Store(db) as store:
        store.upsert_finding(
            Finding(program="acme", title="IDOR on /users", vuln_class="idor",
                    host="api.acme.com", severity=Severity.HIGH, impact="idor",
                    evidence="GET /users/2 returns another user", repro_steps=["x"])
        )
    assert main(["validate", p, "--db", db]) == 0
    out = capsys.readouterr().out
    assert "Validation summary" in out
    assert "validated:   1" in out


def _write_localhost_profile(path):
    # scope is a single loopback IP: no subdomain enumeration (crt.sh is skipped
    # for IPs) and the native prober fails fast against a closed local port, so
    # the full pipeline runs end to end with no external network.
    path.write_text(
        "name: local\nauthorization: self-test\n"
        "scope:\n  in_scope:\n    - '127.0.0.1'\n",
        encoding="utf-8",
    )
    return str(path)


def test_run_full_pipeline_cli(tmp_path, capsys):
    p = _write_localhost_profile(tmp_path / "local.yml")
    db = str(tmp_path / "db.sqlite")
    assert main(["run", p, "--db", db]) == 0
    captured = capsys.readouterr()
    assert "[1/5]" in captured.err and "[5/5]" in captured.err
    assert "Vantage Report" in captured.out  # report printed to stdout


def test_run_no_report_cli(tmp_path, capsys):
    p = _write_localhost_profile(tmp_path / "local.yml")
    db = str(tmp_path / "db.sqlite")
    assert main(["run", p, "--db", db, "--no-report"]) == 0
    captured = capsys.readouterr()
    assert "skipped" in captured.err
    assert "Vantage Report" not in captured.out


def test_report_stdout_and_file(tmp_path, capsys):
    from vantage.core.models import Finding, Severity
    from vantage.core.store import Store

    p = _write_profile(tmp_path / "acme.yml")
    db = str(tmp_path / "db.sqlite")
    with Store(db) as store:
        store.upsert_finding(
            Finding(program="acme", title="IDOR on /users", vuln_class="idor",
                    host="api.acme.com", severity=Severity.HIGH, impact="idor",
                    evidence="GET /users/2", repro_steps=["x"], validated=True)
        )
    # stdout markdown
    assert main(["report", p, "--db", db]) == 0
    assert "Vantage Report" in capsys.readouterr().out
    # json to file
    out = str(tmp_path / "r.json")
    assert main(["report", p, "--db", db, "--format", "json", "--out", out]) == 0
    assert "Wrote 1 validated" in capsys.readouterr().err
    import json
    with open(out, encoding="utf-8") as fh:
        doc = json.load(fh)
    assert doc["total"] == 1


def test_recon_bad_profile(tmp_path, capsys):
    bad = tmp_path / "bad.yml"
    bad.write_text("name: x\n", encoding="utf-8")
    assert main(["recon", str(bad)]) == 1
    assert "invalid profile" in capsys.readouterr().err
