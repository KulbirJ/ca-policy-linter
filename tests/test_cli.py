"""CLI wiring: lint and diff run against snapshot files, no network."""

import json
import shutil
from pathlib import Path

import pytest

from ca_linter import snapshot as snap_mod
from ca_linter.cli import _build_parser

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_tenant.json"


def _run(argv):
    args = _build_parser().parse_args(argv)
    return args.func(args)


def test_lint_writes_report(tmp_path):
    out = tmp_path / "report.html"
    rc = _run(["lint", str(FIXTURE), "--output", str(out), "--client", "Contoso"])
    assert rc == 0
    assert "Executive summary" in out.read_text(encoding="utf-8")


def test_diff_writes_drift_report(tmp_path):
    # Build a modified 'new' snapshot; 'old' is the fixture on disk.
    new = snap_mod.load(FIXTURE)
    new.policies = [p for p in new.policies if p["displayName"] != "Contractor access"]
    old_path = tmp_path / "old.json"
    new_path = tmp_path / "new.json"
    old_path.write_text(FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")
    new_path.write_text(json.dumps(new.to_dict(), indent=2), encoding="utf-8")
    out = tmp_path / "drift.html"
    rc = _run(["diff", str(old_path), str(new_path), "--output", str(out)])
    assert rc == 0
    assert "Drift since last review" in out.read_text(encoding="utf-8")


def test_snapshot_command_is_stubbed_until_collector(tmp_path):
    with pytest.raises(SystemExit):
        _run(["snapshot"])


def test_lint_resolves_latest_from_store(tmp_path):
    store = tmp_path / "snapshots" / "default"
    store.mkdir(parents=True)
    shutil.copy(FIXTURE, store / "20260724T000000Z.json")
    out = tmp_path / "r.html"
    rc = _run(["--root", str(tmp_path / "snapshots"), "lint", "latest", "--output", str(out)])
    assert rc == 0
    assert out.exists()
