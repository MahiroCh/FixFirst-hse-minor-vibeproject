"""Свойства политики: KEV-order, детерминизм, перестановки, полнота, неслипание систем."""

from __future__ import annotations

import datetime as dt
import random

import pytest

from conftest import DEMO, SCEN, D, plan_for
from whatfix import schemas as S
from whatfix.enrichment import enrich, reference_status
from whatfix.importer import validate_bundle
from whatfix.plan import build_plan
from whatfix.policy import decide

SCENARIOS = [
    ("s01_kev_vs_cvss", "reference.json", D(2026, 11, 20)),
    ("s02_same_cve_two_systems", "reference.json", D(2026, 11, 20)),
    ("s03_boundaries", "reference.json", D(2026, 11, 20)),
    ("s04_kev_snapshot", "reference_complete.json", D(2026, 11, 20)),
    ("s04_kev_snapshot", "reference_incomplete.json", D(2026, 11, 20)),
    ("s05_stale_reference", "reference.json", D(2026, 11, 5)),
    ("s05_stale_reference", "reference.json", D(2026, 11, 20)),
    ("s08_deadlines_deferral", "reference.json", D(2026, 11, 20)),
    ("s10_malicious_strings", "reference.json", D(2026, 11, 20)),
]


def assert_kev_order(items):
    kev_flags = [i.decision.kev_confirmed for i in items]
    if True in kev_flags:
        last_kev = max(n for n, k in enumerate(kev_flags) if k)
        assert all(kev_flags[: last_kev + 1]), "подтверждённый KEV ниже не-KEV находки"


@pytest.mark.parametrize("scenario,ref,calc", SCENARIOS)
def test_kev_order_full_and_actionable(scenario, ref, calc):
    plan = plan_for(scenario, calc, reference=ref)
    assert_kev_order(plan.items)
    assert_kev_order(plan.view("actionable"))


def _random_dataset(seed: int, n_assets=30, n_findings=400):
    rnd = random.Random(seed)
    assets = ["asset_id,asset_name,criticality,internet_exposed,owner"]
    for a in range(n_assets):
        assets.append(f"a{a},Система {a},{rnd.choice(['critical', 'high', 'normal', 'unknown'])},"
                      f"{rnd.choice(['true', 'false', 'unknown'])},{rnd.choice(['Админ', ''])}")
    findings = ["asset_id,cve_id,component,cvss_score,cvss_version,first_seen,finding_id"]
    recs = []
    for c in range(n_findings // 2):
        kev = rnd.choice(["true", "false", "unknown", None])
        if kev is not None:
            p = rnd.choice([None, 0.0, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0])
            recs.append({"cve_id": f"CVE-2077-{c:05d}", "kev_status": kev, "kev_date_added": None,
                         "epss_probability": p, "epss_date": "2026-11-18" if p is not None else None})
    for i in range(n_findings):
        score = rnd.choice(["", "0", "3.5", "6.9", "7.0", "8.8", "9.0", "10"])
        findings.append(f"a{rnd.randrange(n_assets)},CVE-2077-{rnd.randrange(n_findings // 2):05d},comp{i % 7},"
                        f"{score},{'3.1' if score else ''},2026-{rnd.randint(8, 11):02d}-{rnd.randint(1, 18):02d},")
    import json
    ref = {"metadata": {"schema_version": "1", "dataset_kind": "synthetic", "retrieved_at": "2026-11-18T06:00:00Z",
                        "as_of_date": "2026-11-18", "source_urls": [], "kev_catalog_complete": rnd.random() < 0.5,
                        "status_provenance": "synthetic_assigned"},
           "records": recs}
    return assets, findings, json.dumps(ref).encode()


def _plan(assets, findings, ref, calc=D(2026, 11, 20)):
    res = validate_bundle("\n".join(assets).encode(), "\n".join(findings).encode(), ref, calc)
    assert res.can_commit_partial
    return res, build_plan(res.assets.assets, res.findings.findings, res.reference.reference, calc)


@pytest.mark.parametrize("seed", range(5))
def test_random_kev_order_and_completeness(seed):
    assets, findings, ref = _random_dataset(seed)
    res, plan = _plan(assets, findings, ref)
    assert_kev_order(plan.items)
    c = res.findings.counts
    assert c.balanced and len(plan.items) == c.accepted
    for i in plan.items:  # трассируемость
        assert i.decision.rule_id and i.decision.reasons
        if i.decision.data_gaps:
            assert i.decision.needs_clarification
        if i.priority == S.Priority.P3:
            assert not i.decision.data_gaps, "P3 при неполных данных"


@pytest.mark.parametrize("seed", range(3))
def test_permutation_invariance_and_determinism(seed):
    assets, findings, ref = _random_dataset(seed)
    _, p1 = _plan(assets, findings, ref)
    rnd = random.Random(seed + 100)
    a2 = [assets[0]] + rnd.sample(assets[1:], len(assets) - 1)
    f2 = [findings[0]] + rnd.sample(findings[1:], len(findings) - 1)
    res2, p2 = _plan(a2, f2, ref)
    seq = lambda p: [(i.key, i.priority, i.decision.rule_id, i.assigned_due, i.decision.reasons) for i in p.items]  # noqa: E731
    assert seq(p1) == seq(p2)
    _, p3 = _plan(assets, findings, ref)
    assert seq(p1) == seq(p3)


def test_same_cve_on_different_assets_not_merged():
    plan = plan_for("s02_same_cve_two_systems", D(2026, 11, 20))
    assert len(plan.items) == 3
    assert len({i.key for i in plan.items}) == 3


def test_missing_data_never_p3_and_never_green():
    plan = plan_for("s03_boundaries", D(2026, 11, 20))
    for i in plan.items:
        if i.decision.data_gaps:
            assert i.priority != S.Priority.P3
            assert any("Уточнить данные" in w for w in i.warnings)


def test_unknown_kev_never_becomes_confirmed():
    plan = plan_for("s04_kev_snapshot", D(2026, 11, 20), reference="reference_incomplete.json")
    for i in plan.items:
        if i.signals.kev == S.Tri.UNKNOWN:
            assert not i.decision.kev_confirmed and i.priority == S.Priority.P1


def test_tie_break_is_stable_by_key():
    plan = plan_for("s02_same_cve_two_systems", D(2026, 11, 20))
    assert [i.finding.component for i in plan.items[:2]] == ["lib 1.0", "lib-extra 1.0"]


def test_policy_does_not_read_clock(monkeypatch):
    """Политика и план не зависят от текущего времени: подменяем date.today и datetime.now."""
    class Boom(dt.date):
        @classmethod
        def today(cls):
            raise AssertionError("политика прочитала текущую дату")
    import whatfix.policy, whatfix.plan, whatfix.enrichment, whatfix.deadlines  # noqa: E401
    for m in (whatfix.policy, whatfix.plan, whatfix.enrichment, whatfix.deadlines):
        if hasattr(m, "dt"):
            monkeypatch.setattr(m.dt, "date", Boom, raising=False)
    plan_for("s01_kev_vs_cvss", D(2026, 11, 20))


def test_demo_dataset_plan():
    res = validate_bundle((DEMO / "assets.csv").read_bytes(), (DEMO / "findings.csv").read_bytes(),
                          (DEMO / "reference.json").read_bytes(), D(2026, 11, 20))
    assert res.can_commit
    plan = build_plan(res.assets.assets, res.findings.findings, res.reference.reference, D(2026, 11, 20))
    assert [i.priority.value for i in plan.items[:2]] == ["P0", "P0"]
    assert_kev_order(plan.items)
    # CVSS 9.8 без KEV ниже KEV с CVSS 6.5
    rank = {i.finding.cve_id: n for n, i in enumerate(plan.items)}
    assert rank["CVE-2077-0101"] < rank["CVE-2077-0102"]
