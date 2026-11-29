"""Хранилище: повторный импорт, назначения, состояния, отсрочки, журнал, транзакции, сброс."""

from __future__ import annotations

import sqlite3

import pytest

from conftest import D, bundle
from whatfix import schemas as S
from whatfix.schemas import finding_key
from whatfix.storage import Project, StorageError

R = "Администратор"
S07 = "s07_owner_reimport"


def k(asset, cve, comp):
    return finding_key(asset, cve, comp)


def by_key(plan):
    return {i.key: i for i in plan.items}


def test_import_persists_across_restart(project, tmp_path):
    project.commit_import(bundle("s01_kev_vs_cvss", D(2026, 11, 20)), role=R)
    reopened = Project(tmp_path / "data", "test")
    plan = reopened.plan(D(2026, 11, 20))
    assert len(plan.items) == 3
    assert reopened.last_import()["hashes"]["findings_sha256"]


def test_reimport_is_idempotent(project):
    res = bundle("s01_kev_vs_cvss", D(2026, 11, 20))
    project.commit_import(res, role=R)
    before = project.plan(D(2026, 11, 20))
    project.commit_import(bundle("s01_kev_vs_cvss", D(2026, 11, 20)), role=R)
    after = project.plan(D(2026, 11, 20))
    assert len(after.items) == len(before.items) == 3
    assert [(i.key, i.assigned_due, i.state) for i in after.items] == \
        [(i.key, i.assigned_due, i.state) for i in before.items]


def test_owner_missing_override_and_reimport(project):
    calc = D(2026, 11, 20)
    project.commit_import(bundle(S07, calc, assets="assets_v1.csv", findings="findings_v1.csv"), role=R)
    p = by_key(project.plan(calc))
    k1, k2, k3 = k("o-1", "CVE-2077-7001", "hr-app"), k("o-1", "CVE-2077-7002", "hr-db"), k("o-2", "CVE-2077-7003", "print-svc")
    assert p[k3].tracking.assignee == S.UNASSIGNED
    assert any("не назначен" in w for w in p[k3].warnings)
    assert not project.plan(calc).fully_assigned
    assert p[k1].tracking.assignee == "Администратор А"

    project.assign(k1, "Подрядчик", role=R, reason="временно")
    project.set_state(k1, S.State.IN_PROGRESS, role=R)

    # Повторный импорт: владелец сменился, первое обнаружение одной находки в отчёте «позже», другой — раньше
    project.commit_import(bundle(S07, calc, assets="assets_v2.csv", findings="findings_v2.csv"), role=R)
    p = by_key(project.plan(calc))
    assert len(p) == 3
    # ручное назначение и состояние сохранены
    assert p[k1].tracking.assignee == "Подрядчик" and p[k1].state == S.State.IN_PROGRESS
    # назначение от владельца не перезаписано молча, расхождение видно
    assert p[k2].tracking.assignee == "Администратор А"
    assert any("Расхождение" in w and "Администратор Б" in w for w in p[k2].warnings)
    # first_seen не сдвигается вперёд, но может стать раньше
    assert p[k1].finding.first_seen == D(2026, 11, 10)
    assert p[k2].finding.first_seen == D(2026, 11, 5)
    # пересчёт: o-1 стала critical, CVSS 9.5 → R4 P1
    assert p[k2].decision.rule_id == "R4" and p[k2].assigned_due == D(2026, 11, 12)
    actions = [j.action for j in project.journal()]
    for a in ("asset_updated", "owner_mismatch", "first_seen_kept", "finding_updated", "due_tightened"):
        assert a in actions, a


def test_assigned_due_never_moves_later_automatically(project):
    calc = D(2026, 11, 20)
    project.commit_import(bundle(S07, calc, assets="assets_v2.csv", findings="findings_v2.csv"), role=R)
    key = k("o-1", "CVE-2077-7002", "hr-db")
    assert by_key(project.plan(calc))[key].assigned_due == D(2026, 11, 12)  # P1 от 11-05
    # снова импорт v1: та же находка теперь CVSS 6.0, система high → R6 P3 (рекомендуемый срок позже)
    project.commit_import(bundle(S07, calc, assets="assets_v1.csv", findings="findings_v1.csv"), role=R)
    item = by_key(project.plan(calc))[key]
    assert item.priority == S.Priority.P3
    assert item.recommended_due == D(2027, 2, 3)  # от сохранённого first_seen 2026-11-05
    assert item.assigned_due == D(2026, 11, 12)
    assert any("не переносится позже" in w for w in item.warnings)


def test_deferral_requires_fields_and_expires(project):
    calc = D(2026, 11, 20)
    project.commit_import(bundle("s08_deadlines_deferral", calc), role=R)
    key = k("d-ext", "CVE-2077-8003", "c3")
    with pytest.raises(StorageError, match="причины"):
        project.defer(key, reason="  ", approver_role="Руководитель", review_date=D(2026, 11, 25), calc_date=calc, role=R)
    with pytest.raises(StorageError, match="согласовавшую"):
        project.defer(key, reason="ждём окно", approver_role="", review_date=D(2026, 11, 25), calc_date=calc, role=R)
    with pytest.raises(StorageError, match="позже даты расчёта"):
        project.defer(key, reason="ждём окно", approver_role="Руководитель", review_date=calc, calc_date=calc, role=R)
    project.defer(key, reason="ждём окно обслуживания", approver_role="Руководитель",
                  review_date=D(2026, 11, 25), calc_date=calc, role=R)

    item = by_key(project.plan(D(2026, 11, 24)))[key]
    assert item.state == S.State.DEFERRED and not item.actionable
    assert item.priority == S.Priority.P1  # исходная срочность не отменена
    assert item.assigned_due == D(2026, 11, 20)  # исходная целевая дата не стёрта
    assert item.tracking.defer_original_priority == "P1"
    plan24 = project.plan(D(2026, 11, 24))
    assert key not in {i.key for i in plan24.view("actionable")}
    assert key in {i.key for i in plan24.view("deferred")}

    item = by_key(project.plan(D(2026, 11, 25)))[key]
    assert item.deferral_expired and item.actionable
    assert any("пересмотра" in w for w in item.warnings)


def test_resolve_reappear_reopen_history(project):
    calc = D(2026, 11, 20)
    project.commit_import(bundle("s09_resolve_reopen", calc), role=R)
    key = k("r-1", "CVE-2077-9001", "app")
    project.set_state(key, S.State.RESOLVED_REPORTED, role=R, reason="обновили пакет")
    item = by_key(project.plan(calc))[key]
    assert not item.actionable
    assert any("не подтверждает" in w for w in item.warnings)
    # повторная проверка снова находит уязвимость
    project.commit_import(bundle("s09_resolve_reopen", calc, findings="findings_rescan.csv"), role=R)
    item = by_key(project.plan(calc))[key]
    assert item.state == S.State.RESOLVED_REPORTED
    assert any("снова присутствует" in w for w in item.warnings)
    # возврат в работу
    project.set_state(key, S.State.OPEN, role=R, reason="повторно найдено сканером")
    item = by_key(project.plan(calc))[key]
    assert item.actionable and not item.tracking.reappeared_after_resolved
    hist = [(j.action, j.old_value, j.new_value) for j in project.journal(key)]
    actions = [h[0] for h in hist]
    assert actions.index("state_changed") < actions.index("reappeared_after_resolved")
    assert ("state_changed", '{"state": "resolved_reported"}', '{"state": "open"}') in hist
    seqs = [j.seq for j in project.journal()]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    assert all(j.at_utc.endswith("Z") and j.actor_role == R for j in project.journal())


def test_invalid_transition_and_empty_role(project):
    calc = D(2026, 11, 20)
    project.commit_import(bundle("s09_resolve_reopen", calc), role=R)
    key = k("r-1", "CVE-2077-9001", "app")
    with pytest.raises(StorageError):
        project.set_state(key, S.State.DEFERRED, role=R)
    with pytest.raises(StorageError, match="роль"):
        project.set_state(key, S.State.IN_PROGRESS, role="  ")
    with pytest.raises(StorageError, match="не найдена"):
        project.set_state("nope", S.State.IN_PROGRESS, role=R)


def test_commit_with_errors_blocked_by_default_partial_on_consent(project):
    calc = D(2026, 11, 20)
    res = bundle("s06_import_errors", calc, findings="findings_conflict.csv")
    with pytest.raises(StorageError, match="частичный"):
        project.commit_import(res, role=R)
    assert not project.has_data()
    project.commit_import(res, role=R, allow_partial=True)
    assert len(project.plan(calc).items) == 1
    assert project.last_import()["partial"] is True


def test_structural_error_never_committed(project):
    res = bundle("s06_import_errors", D(2026, 11, 20), findings="findings_cp1251.csv")
    with pytest.raises(StorageError):
        project.commit_import(res, role=R, allow_partial=True)
    assert not project.has_data()


def test_import_is_transactional(project, monkeypatch):
    calc = D(2026, 11, 20)
    project.commit_import(bundle("s01_kev_vs_cvss", calc), role=R)
    journal_before = len(project.journal())
    import whatfix.storage as st

    def boom(*a, **kw):
        raise RuntimeError("сбой посреди импорта")
    monkeypatch.setattr(st.Project, "_recompute_in_tx", boom)
    with pytest.raises(RuntimeError):
        project.commit_import(bundle("s02_same_cve_two_systems", calc), role=R)
    assert project.asset_ids() == {"a-int", "a-ext"}
    assert len(project.journal()) == journal_before
    assert len(project.imports()) == 1


def test_sql_like_strings_stored_as_data(project):
    calc = D(2026, 11, 20)
    project.commit_import(bundle("s10_malicious_strings", calc), role=R)
    names = {a.asset_name for a in project.load_assets().values()}
    assert "'; DROP TABLE findings; --" in names
    comps = {i.finding.component for i in project.plan(calc).items}
    assert 'Robert"); DELETE FROM assets;--' in comps
    key = next(iter(by_key(project.plan(calc))))
    project.assign(key, "x'); DROP TABLE journal;--", role="r'--", reason="'; DELETE FROM findings;")
    with sqlite3.connect(project.db_path) as c:
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"assets", "findings", "journal", "imports", "meta"} <= tables
    assert len(project.plan(calc).items) == 3


def test_reset_only_touches_project_db(project, tmp_path):
    calc = D(2026, 11, 20)
    control = tmp_path / "control.txt"
    control.write_text("не трогать")
    sibling = Project(tmp_path / "data", "other")
    sibling.commit_import(bundle("s01_kev_vs_cvss", calc), role=R)
    project.commit_import(bundle("s01_kev_vs_cvss", calc), role=R)
    with pytest.raises(StorageError):
        project.reset("wrong")
    assert project.has_data()
    project.reset("test")
    assert not project.has_data() and project.journal() == []
    assert control.read_text() == "не трогать"
    assert sibling.has_data()


@pytest.mark.parametrize("bad", ["../evil", "a/b", "", "UPPER", "x" * 41, "..", "a b"])
def test_project_name_cannot_escape(tmp_path, bad):
    with pytest.raises(StorageError):
        Project(tmp_path / "data", bad)


def test_permissions_restricted(project):
    import os
    import stat
    assert stat.S_IMODE(os.stat(project.db_path.parent).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(project.db_path).st_mode) == 0o600
