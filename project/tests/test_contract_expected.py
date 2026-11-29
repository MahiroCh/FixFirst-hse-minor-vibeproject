"""Контрактные тесты: решения сверяются с таблицей data/expected/expected_decisions.csv.

Таблица составлена вручную по правилам политики срочности; сверка выполняется независимой реализацией правил.
"""

from __future__ import annotations

import csv
import datetime as dt

import pytest

from conftest import ROOT, plan_for
from whatfix.schemas import finding_key

EXPECTED = ROOT / "data" / "expected" / "expected_decisions.csv"


def rows():
    with EXPECTED.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


ROWS = rows()


def test_table_is_not_trivial():
    assert len(ROWS) >= 40
    assert {r["rule"] for r in ROWS} == {"R0", "R1", "R2", "R3", "R4", "R5", "R6", "R6U"}
    assert len({r["scenario"] for r in ROWS}) >= 6


@pytest.mark.parametrize("row", ROWS, ids=lambda r: f'{r["scenario"]}:{r["reference"]}:{r["calc_date"]}:{r["cve_id"]}:{r["asset_id"]}:{r["component"]}')
def test_expected_decision(row):
    calc = dt.date.fromisoformat(row["calc_date"])
    plan = plan_for(row["scenario"], calc, reference=row["reference"])
    key = finding_key(row["asset_id"], row["cve_id"], row["component"])
    ranked = {i.key: (n, i) for n, i in enumerate(plan.items, 1)}
    assert key in ranked, "находка отсутствует в плане"
    rank, item = ranked[key]
    assert item.decision.rule_id == row["rule"]
    assert item.priority.value == row["priority"]
    assert item.assigned_due.isoformat() == row["due"]
    assert item.recommended_due.isoformat() == row["due"]
    assert item.overdue is (row["overdue"] == "true")
    assert item.signals.kev.value == row["kev_for_policy"]
    assert item.decision.needs_clarification is (row["needs_clarification"] == "true")
    if row["rank"]:
        assert rank == int(row["rank"])
    if row["warning_contains"]:
        text = " ".join(item.warnings) + " " + " ".join(item.decision.reasons)
        assert row["warning_contains"] in text
    # трассируемость: у каждого решения есть правило и три части объяснения
    reasons = " ".join(item.decision.reasons)
    assert "Эксплуатация:" in reasons and "Контекст системы:" in reasons and "Правило:" in reasons
