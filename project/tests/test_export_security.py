"""Экспорт (CSV-формулы, числа, JSON), безопасность кода, автономность, CLI."""

from __future__ import annotations

import ast
import csv
import hashlib
import io
import json
from pathlib import Path

import pytest

from conftest import DEMO, NETWORK_ATTEMPTS, ROOT, SCEN, D, bundle, plan_for
from whatfix.cli import main as cli_main
from whatfix.export import CSV_COLUMNS, neutralize, plan_csv, plan_json
from whatfix.storage import Project

CALC = D(2026, 11, 20)
SRC = ROOT / "src"


@pytest.mark.parametrize("value,expected", [
    ("=1+1", "'=1+1"), ("+cmd", "'+cmd"), ("-2+3", "'-2+3"), ("@SUM(1)", "'@SUM(1)"),
    ("\tx", "'\tx"), ("\rx", "'\rx"), ("\nx", "'\nx"), ("safe", "safe"), ("", ""), ("a=b", "a=b"),
])
def test_neutralize(value, expected):
    assert neutralize(value) == expected


def _csv_rows(data: bytes):
    assert data.startswith(b"\xef\xbb\xbf")
    return list(csv.reader(io.StringIO(data.decode("utf-8-sig"), newline="")))


def test_csv_export_neutralizes_formulas_and_keeps_numbers():
    plan = plan_for("s10_malicious_strings", CALC)
    data = plan_csv(plan)
    rows = _csv_rows(data)
    assert tuple(rows[0]) == CSV_COLUMNS
    cells = [c for r in rows[1:] for c in r]
    for c in cells:
        assert not c.startswith(("=", "+", "-", "@", "\t", "\r", "\n")), c
    assert "'=HYPERLINK(\"http://example.invalid\",\"click\")" in cells
    assert "'@SUM(1+1)" in cells and "'-2+3" in cells and "'=1+1" in cells
    assert "<script>alert(1)</script>" in cells  # HTML остаётся текстом
    # числовые поля — числа без апострофа и без кавычек в байтах
    text = data.decode("utf-8-sig")
    assert ",3.0,3.1," in text
    idx = CSV_COLUMNS.index("Место")
    assert [r[idx] for r in rows[1:]] == ["1", "2", "3"]


def test_json_export_keeps_exact_values_and_trace():
    res = bundle("s10_malicious_strings", CALC)
    plan = plan_for("s10_malicious_strings", CALC)
    doc = json.loads(plan_json(plan, input_hashes=res.summary()["hashes"], import_summary=res.summary(),
                               journal=[{"seq": 1}], exported_at="2026-11-20T00:00:00Z"))
    owners = {i["input"]["asset"]["owner"] for i in doc["items"]}
    assert '=HYPERLINK("http://example.invalid","click")' in owners
    assert doc["filter"] is None
    assert doc["input_hashes_sha256"]["findings_sha256"] == \
        hashlib.sha256((SCEN / "s10_malicious_strings/findings.csv").read_bytes()).hexdigest()
    item = doc["items"][0]
    for k in ("input", "reference", "signals_for_policy", "effective", "decision", "deadline", "work", "warnings"):
        assert k in item
    assert item["decision"]["rule_id"] and item["decision"]["reasons"]
    assert doc["journal"] == [{"seq": 1}]
    assert doc["reference"]["dataset_kind"] == "synthetic"


def test_export_is_full_plan_regardless_of_state(project):
    project.commit_import(bundle("s09_resolve_reopen", CALC), role="Админ")
    from whatfix import schemas as S
    plan = project.plan(CALC)
    project.set_state(plan.items[0].key, S.State.RESOLVED_REPORTED, role="Админ")
    plan = project.plan(CALC)
    rows = _csv_rows(plan_csv(plan))
    assert len(rows) - 1 == len(plan.items) == 2


def test_export_and_reset_do_not_modify_inputs(project):
    files = [SCEN / "s10_malicious_strings" / n for n in ("assets.csv", "findings.csv", "reference.json")]
    before = [hashlib.sha256(f.read_bytes()).hexdigest() for f in files]
    project.commit_import(bundle("s10_malicious_strings", CALC), role="Админ")
    plan_csv(project.plan(CALC)); plan_json(project.plan(CALC))  # noqa: E702
    project.reset("test")
    assert [hashlib.sha256(f.read_bytes()).hexdigest() for f in files] == before


def test_traversal_filename_is_only_a_label(project, tmp_path, monkeypatch):
    """Имя загружаемого файла не становится путём сохранения."""
    monkeypatch.chdir(tmp_path)
    from whatfix.importer import validate_bundle
    res = validate_bundle((DEMO / "assets.csv").read_bytes(), (DEMO / "findings.csv").read_bytes(),
                          (DEMO / "reference.json").read_bytes(), CALC,
                          assets_name="../../../../tmp/evil.csv", findings_name="/etc/passwd")
    project.commit_import(res, role="Админ")
    assert not (tmp_path / "evil.csv").exists() and not Path("/tmp/evil.csv").exists()
    created = {p.relative_to(project.data_dir) for p in project.data_dir.rglob("*")}
    assert created == {Path("projects"), Path("projects/test.sqlite3")}


# --- статический обзор кода --------------------------------------------------

FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_MODULES = {"pickle", "marshal", "shelve", "requests", "urllib", "http", "socket", "httpx", "aiohttp"}


@pytest.mark.parametrize("path", sorted(SRC.glob("*.py")), ids=lambda p: p.name)
def test_no_dangerous_constructs(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, f"{path.name}: {node.func.id}"
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            for n in names:
                assert n.split(".")[0] not in FORBIDDEN_MODULES, f"{path.name}: import {n}"
        if isinstance(node, ast.keyword) and node.arg == "unsafe_allow_html":
            pytest.fail(f"{path.name}: unsafe_allow_html")
        if isinstance(node, ast.keyword) and node.arg == "shell":
            pytest.fail(f"{path.name}: shell=")
    if path.name != "cli.py":
        assert "subprocess" not in path.read_text(encoding="utf-8"), path.name


def test_sql_is_never_built_from_data():
    """Все execute() получают литеральный SQL; данные — только параметрами."""
    tree = ast.parse((SRC / "storage.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in ("execute", "executescript"):
            arg = node.args[0]
            ok = isinstance(arg, ast.Constant) or (isinstance(arg, ast.Name) and arg.id in ("SCHEMA", "q")) \
                or (isinstance(arg, ast.BinOp) and isinstance(arg.right, ast.Constant))
            assert ok, ast.unparse(arg)


def test_whole_pipeline_runs_offline(project):
    NETWORK_ATTEMPTS.clear()
    project.commit_import(bundle("s01_kev_vs_cvss", CALC), role="Админ")
    plan = project.plan(CALC)
    plan_csv(plan); plan_json(plan)  # noqa: E702
    assert NETWORK_ATTEMPTS == []


# --- CLI ---------------------------------------------------------------------

def test_cli_plan_demo(tmp_path, capsys):
    out_csv, out_json = tmp_path / "p.csv", tmp_path / "p.json"
    rc = cli_main(["plan", "--assets", str(DEMO / "assets.csv"), "--findings", str(DEMO / "findings.csv"),
                   "--reference", str(DEMO / "reference.json"), "--date", "2026-11-20",
                   "--out-csv", str(out_csv), "--out-json", str(out_json)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "VPN-шлюз" in out and "баланс OK" in out
    assert json.loads(out_json.read_text(encoding="utf-8"))["counts"]["total"] == 12
    # повторный запуск даёт тот же CSV (детерминизм)
    out2 = tmp_path / "p2.csv"
    cli_main(["plan", "--assets", str(DEMO / "assets.csv"), "--findings", str(DEMO / "findings.csv"),
              "--reference", str(DEMO / "reference.json"), "--date", "2026-11-20", "--out-csv", str(out2)])
    assert out_csv.read_bytes() == out2.read_bytes()


def test_cli_plan_errors_exit_code(capsys):
    d = SCEN / "s06_import_errors"
    rc = cli_main(["plan", "--assets", str(d / "assets.csv"), "--findings", str(d / "findings_conflict.csv"),
                   "--reference", str(d / "reference.json"), "--date", "2026-11-20"])
    assert rc == 2
    assert "Конфликт" in capsys.readouterr().out
    rc = cli_main(["plan", "--assets", str(d / "assets.csv"), "--findings", str(d / "findings_conflict.csv"),
                   "--reference", str(d / "reference.json"), "--date", "2026-11-20", "--allow-partial"])
    assert rc == 0


def test_cli_refuses_to_overwrite_input(tmp_path):
    src = tmp_path / "assets.csv"
    src.write_bytes((DEMO / "assets.csv").read_bytes())
    with pytest.raises(SystemExit):
        cli_main(["plan", "--assets", str(src), "--findings", str(DEMO / "findings.csv"),
                  "--reference", str(DEMO / "reference.json"), "--date", "2026-11-20", "--out-csv", str(src)])
    assert src.read_bytes() == (DEMO / "assets.csv").read_bytes()


def test_project_default_dir_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATFIX_DATA_DIR", str(tmp_path / "envdir"))
    p = Project(name="x")
    assert p.db_path.is_relative_to(tmp_path / "envdir")
