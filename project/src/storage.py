"""Локальное хранилище учебного проекта (SQLite).

* Все запросы параметризованы; строки из данных никогда не попадают в текст SQL.
* Импорт сохраняется одной транзакцией: при ошибке не остаётся половины пакета.
* Каталог данных создаётся с правами 0700, файл базы — 0600 (где ОС это позволяет).
* Сброс удаляет только файлы базы текущего проекта внутри каталога данных.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

from . import schemas as S
from .importer import ImportResult, parse_reference
from .plan import Plan, Tracking, build_plan

PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
DEFAULT_DATA_DIR = Path.home() / ".whatfix"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value BLOB
);
CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    asset_name TEXT NOT NULL,
    criticality TEXT NOT NULL,
    internet_exposed TEXT NOT NULL,
    owner TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    fkey TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(asset_id),
    cve_id TEXT NOT NULL,
    component TEXT NOT NULL,
    cvss_score REAL,
    cvss_version TEXT,
    first_seen TEXT NOT NULL,
    finding_id TEXT,
    state TEXT NOT NULL,
    assignee TEXT NOT NULL,
    assignee_source TEXT NOT NULL,
    assigned_due TEXT,
    defer_reason TEXT,
    defer_approver TEXT,
    defer_review_date TEXT,
    defer_original_priority TEXT,
    defer_original_due TEXT,
    reappeared_after_resolved INTEGER NOT NULL DEFAULT 0,
    resolved_import_seq INTEGER
);
CREATE TABLE IF NOT EXISTS imports (
    import_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at_utc TEXT NOT NULL,
    calc_date TEXT NOT NULL,
    partial INTEGER NOT NULL,
    assets_sha256 TEXT NOT NULL,
    findings_sha256 TEXT NOT NULL,
    reference_sha256 TEXT NOT NULL,
    summary_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS journal (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at_utc TEXT NOT NULL,
    finding_key TEXT,
    action TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT,
    reason TEXT,
    actor_role TEXT NOT NULL
);
"""

ALLOWED_TRANSITIONS = {
    S.State.OPEN: {S.State.IN_PROGRESS, S.State.RESOLVED_REPORTED, S.State.DEFERRED},
    S.State.IN_PROGRESS: {S.State.OPEN, S.State.RESOLVED_REPORTED, S.State.DEFERRED},
    S.State.RESOLVED_REPORTED: {S.State.OPEN, S.State.IN_PROGRESS},
    S.State.DEFERRED: {S.State.OPEN, S.State.IN_PROGRESS, S.State.RESOLVED_REPORTED, S.State.DEFERRED},
}


class StorageError(Exception):
    """Ошибка, сообщение которой можно показать пользователю (без путей и traceback)."""


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _d(s: str | None) -> dt.date | None:
    return dt.date.fromisoformat(s) if s else None


@dataclass
class JournalEntry:
    seq: int
    at_utc: str
    finding_key: str | None
    action: str
    old_value: str | None
    new_value: str | None
    reason: str | None
    actor_role: str

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def _clean_role(role: str) -> str:
    role = (role or "").strip()
    if not role:
        raise StorageError("Укажите вашу роль (например, «Администратор»): она записывается в журнал")
    if len(role) > 100:
        raise StorageError("Роль длиннее 100 символов")
    return role


class Project:
    def __init__(self, data_dir: Path | str | None = None, name: str = "default",
                 clock: Callable[[], str] = utc_now) -> None:
        if not PROJECT_RE.match(name):
            raise StorageError("Имя проекта: строчные латинские буквы, цифры, «-» и «_», до 40 символов")
        self.name = name
        self.data_dir = Path(data_dir or os.environ.get("WHATFIX_DATA_DIR") or DEFAULT_DATA_DIR).resolve()
        self.db_path = self.data_dir / "projects" / f"{name}.sqlite3"
        self.clock = clock
        self._ensure()

    # -- инфраструктура --------------------------------------------------

    def _ensure(self) -> None:
        proj_dir = self.db_path.parent
        proj_dir.mkdir(parents=True, exist_ok=True)
        for p in (self.data_dir, proj_dir):
            try:
                os.chmod(p, 0o700)
            except OSError:
                pass
        new = not self.db_path.exists()
        with self._conn() as c:
            c.executescript(SCHEMA)
        if new:
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, isolation_level=None)
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
            except BaseException:
                c.execute("ROLLBACK")
                raise
            else:
                c.execute("COMMIT")

    def _log(self, c: sqlite3.Connection, key: str | None, action: str, old, new, reason: str | None,
             role: str) -> None:
        def enc(v):
            if v is None or isinstance(v, str):
                return v
            return json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
        c.execute(
            "INSERT INTO journal (at_utc, finding_key, action, old_value, new_value, reason, actor_role) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (self.clock(), key, action, enc(old), enc(new), reason, role),
        )

    # -- чтение ------------------------------------------------------------

    def has_data(self) -> bool:
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) FROM findings").fetchone()[0] > 0 or \
                c.execute("SELECT COUNT(*) FROM assets").fetchone()[0] > 0

    def asset_ids(self) -> set[str]:
        with self._conn() as c:
            return {r[0] for r in c.execute("SELECT asset_id FROM assets")}

    def load_assets(self) -> dict[str, S.Asset]:
        with self._conn() as c:
            rows = c.execute("SELECT asset_id, asset_name, criticality, internet_exposed, owner FROM assets").fetchall()
        return {r[0]: S.Asset(r[0], r[1], S.Criticality(r[2]), S.Tri(r[3]), r[4]) for r in rows}

    def _finding_rows(self, c: sqlite3.Connection) -> list[sqlite3.Row]:
        c.row_factory = sqlite3.Row
        return c.execute("SELECT * FROM findings").fetchall()

    def load_findings_and_tracking(self) -> tuple[dict[str, S.Finding], dict[str, Tracking]]:
        with self._conn() as c:
            rows = self._finding_rows(c)
        findings: dict[str, S.Finding] = {}
        tracking: dict[str, Tracking] = {}
        for r in rows:
            f = S.Finding(r["asset_id"], r["cve_id"], r["component"], r["cvss_score"], r["cvss_version"],
                          dt.date.fromisoformat(r["first_seen"]), r["finding_id"])
            findings[r["fkey"]] = f
            prev_due = _d(r["assigned_due"])
            tracking[r["fkey"]] = Tracking(
                state=S.State(r["state"]),
                assignee=r["assignee"],
                assignee_source=r["assignee_source"],
                assigned_due=prev_due,
                defer_reason=r["defer_reason"],
                defer_approver=r["defer_approver"],
                defer_review_date=_d(r["defer_review_date"]),
                defer_original_priority=r["defer_original_priority"],
                defer_original_due=_d(r["defer_original_due"]),
                reappeared_after_resolved=bool(r["reappeared_after_resolved"]),
            )
        return findings, tracking

    def _meta_get(self, key: str) -> bytes | None:
        with self._conn() as c:
            row = c.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def reference_bytes(self) -> bytes | None:
        return self._meta_get("reference_raw")

    def last_import(self) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT import_seq, at_utc, calc_date, partial, assets_sha256, findings_sha256, "
                            "reference_sha256, summary_json FROM imports ORDER BY import_seq DESC LIMIT 1"
                            ).fetchone()
        if not row:
            return None
        return {"import_seq": row[0], "at_utc": row[1], "calc_date": row[2], "partial": bool(row[3]),
                "hashes": {"assets_sha256": row[4], "findings_sha256": row[5], "reference_sha256": row[6]},
                "summary": json.loads(row[7])}

    def imports(self) -> list[dict]:
        with self._conn() as c:
            rows = c.execute("SELECT import_seq, at_utc, calc_date, partial, summary_json FROM imports "
                             "ORDER BY import_seq").fetchall()
        return [{"import_seq": r[0], "at_utc": r[1], "calc_date": r[2], "partial": bool(r[3]),
                 "summary": json.loads(r[4])} for r in rows]

    def journal(self, key: str | None = None) -> list[JournalEntry]:
        q = "SELECT seq, at_utc, finding_key, action, old_value, new_value, reason, actor_role FROM journal"
        args: tuple = ()
        if key is not None:
            q += " WHERE finding_key = ?"
            args = (key,)
        with self._conn() as c:
            return [JournalEntry(*r) for r in c.execute(q + " ORDER BY seq", args)]

    def plan(self, calc_date: dt.date) -> Plan:
        """План на дату расчёта по сохранённому состоянию. Ничего не записывает."""
        raw = self.reference_bytes()
        if raw is None:
            raise StorageError("Данные ещё не импортированы")
        ref = parse_reference(raw, "сохранённый справочник", calc_date=calc_date)
        if ref.reference is None:
            raise StorageError("Сохранённый справочник нельзя использовать для этой даты расчёта: "
                               + "; ".join(i.message for i in ref.issues))
        findings, tracking = self.load_findings_and_tracking()
        return build_plan(self.load_assets(), findings, ref.reference, calc_date, tracking)

    # -- импорт ------------------------------------------------------------

    def commit_import(self, result: ImportResult, *, role: str, allow_partial: bool = False) -> int:
        """Сохраняет проверенный пакет одной транзакцией и пересчитывает сроки."""
        role = _clean_role(role)
        if result.reference.reference is None:
            raise StorageError("Справочник не прошёл проверку — сохранение невозможно")
        if not result.can_commit:
            if not allow_partial:
                raise StorageError(
                    f"Есть ошибки ({len(result.errors)}). По умолчанию пакет не сохраняется; "
                    "частичный импорт возможен только после явного согласия")
            if not result.can_commit_partial:
                raise StorageError("Структурные ошибки не допускают даже частичного импорта")

        with self._tx() as c:
            # --- системы
            c.row_factory = None
            existing = {r[0]: r for r in c.execute(
                "SELECT asset_id, asset_name, criticality, internet_exposed, owner FROM assets")}
            for a in sorted(result.assets.assets.values(), key=lambda a: a.asset_id):
                new = (a.asset_id, a.asset_name, a.criticality.value, a.internet_exposed.value, a.owner)
                old = existing.get(a.asset_id)
                if old is None:
                    c.execute("INSERT INTO assets VALUES (?, ?, ?, ?, ?)", new)
                    self._log(c, None, "asset_added", None, {"asset_id": a.asset_id}, None, role)
                elif tuple(old) != new:
                    c.execute("UPDATE assets SET asset_name=?, criticality=?, internet_exposed=?, owner=? "
                              "WHERE asset_id=?", (*new[1:], a.asset_id))
                    names = ("asset_id", "asset_name", "criticality", "internet_exposed", "owner")
                    diff_old = {n: o for n, o, v in zip(names, old, new) if o != v}
                    diff_new = {n: v for n, o, v in zip(names, old, new) if o != v}
                    self._log(c, None, "asset_updated", {"asset_id": a.asset_id, **diff_old},
                              {"asset_id": a.asset_id, **diff_new},
                              "Повторный импорт: атрибуты системы изменены; приоритеты пересчитаны", role)
                    if old[4] != a.owner:
                        # назначения не перезаписываются молча; расхождение видно в карточке
                        for (fkey, assignee) in c.execute(
                                "SELECT fkey, assignee FROM findings WHERE asset_id = ?", (a.asset_id,)).fetchall():
                            self._log(c, fkey, "owner_mismatch", {"assignee": assignee},
                                      {"asset_owner": a.owner or S.UNASSIGNED},
                                      "Владелец системы изменился; назначение не изменено автоматически", role)

            # --- находки
            seq_row = c.execute("SELECT COALESCE(MAX(import_seq), 0) + 1 FROM imports").fetchone()
            import_seq = seq_row[0]
            assets_now = {r[0]: r[1] for r in c.execute("SELECT asset_id, owner FROM assets")}
            for f in sorted(result.findings.findings.values(), key=lambda f: f.key):
                row = c.execute("SELECT first_seen, cvss_score, cvss_version, finding_id, state FROM findings "
                                "WHERE fkey = ?", (f.key,)).fetchone()
                if row is None:
                    owner = assets_now[f.asset_id] or S.UNASSIGNED
                    c.execute(
                        "INSERT INTO findings (fkey, asset_id, cve_id, component, cvss_score, cvss_version, "
                        "first_seen, finding_id, state, assignee, assignee_source) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'asset')",
                        (f.key, f.asset_id, f.cve_id, f.component, f.cvss_score, f.cvss_version,
                         f.first_seen.isoformat(), f.finding_id, S.State.OPEN.value, owner))
                    self._log(c, f.key, "finding_added", None,
                              {"first_seen": f.first_seen.isoformat(), "assignee": owner}, None, role)
                    continue
                old_first, old_score, old_ver, old_fid, state = row
                new_first = min(dt.date.fromisoformat(old_first), f.first_seen).isoformat()
                changes_old, changes_new = {}, {}
                if new_first != old_first:
                    changes_old["first_seen"], changes_new["first_seen"] = old_first, new_first
                if f.first_seen.isoformat() > old_first:
                    self._log(c, f.key, "first_seen_kept", {"first_seen": old_first},
                              {"reported_first_seen": f.first_seen.isoformat()},
                              "Дата первого обнаружения не сдвигается вперёд: хранится минимум", role)
                if (old_score, old_ver) != (f.cvss_score, f.cvss_version):
                    changes_old.update(cvss_score=old_score, cvss_version=old_ver)
                    changes_new.update(cvss_score=f.cvss_score, cvss_version=f.cvss_version)
                if old_fid != f.finding_id:
                    changes_old["finding_id"], changes_new["finding_id"] = old_fid, f.finding_id
                if changes_new:
                    c.execute("UPDATE findings SET first_seen=?, cvss_score=?, cvss_version=?, finding_id=? "
                              "WHERE fkey=?", (new_first, f.cvss_score, f.cvss_version, f.finding_id, f.key))
                    self._log(c, f.key, "finding_updated", changes_old, changes_new,
                              "Повторный импорт: значения обновлены, состояние и назначение сохранены", role)
                if state == S.State.RESOLVED_REPORTED.value:
                    c.execute("UPDATE findings SET reappeared_after_resolved = 1 WHERE fkey = ? "
                              "AND (resolved_import_seq IS NULL OR resolved_import_seq < ?)", (f.key, import_seq))
                    self._log(c, f.key, "reappeared_after_resolved", None, None,
                              "Находка снова есть в отчёте после отметки об исправлении", role)

            # --- справочник и запись импорта
            c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('reference_raw', ?)",
                      (result.reference.raw,))
            summary = result.summary()
            c.execute(
                "INSERT INTO imports (at_utc, calc_date, partial, assets_sha256, findings_sha256, "
                "reference_sha256, summary_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (self.clock(), result.calc_date.isoformat(), int(not result.can_commit),
                 result.assets.sha256, result.findings.sha256, result.reference.sha256,
                 json.dumps(summary, ensure_ascii=False, sort_keys=True)))
            self._log(c, None, "import", None, summary["findings"],
                      "Частичный импорт по согласию пользователя" if not result.can_commit else None, role)
            self._recompute_in_tx(c, result.calc_date, role)
        return import_seq

    def _recompute_in_tx(self, c: sqlite3.Connection, calc_date: dt.date, role: str) -> None:
        """Фиксирует назначенные сроки: assigned_due = min(прежний, рассчитанный)."""
        raw = c.execute("SELECT value FROM meta WHERE key='reference_raw'").fetchone()
        if raw is None:
            return
        ref = parse_reference(raw[0], "сохранённый справочник", calc_date=calc_date)
        if ref.reference is None:
            raise StorageError("Справочник нельзя использовать для этой даты расчёта: "
                               + "; ".join(i.message for i in ref.issues))
        # читаем в той же транзакции
        c.row_factory = sqlite3.Row
        rows = c.execute("SELECT * FROM findings").fetchall()
        assets = {r[0]: S.Asset(r[0], r[1], S.Criticality(r[2]), S.Tri(r[3]), r[4]) for r in c.execute(
            "SELECT asset_id, asset_name, criticality, internet_exposed, owner FROM assets")}
        c.row_factory = None
        findings, tracking = {}, {}
        for r in rows:
            findings[r["fkey"]] = S.Finding(r["asset_id"], r["cve_id"], r["component"], r["cvss_score"],
                                            r["cvss_version"], dt.date.fromisoformat(r["first_seen"]), r["finding_id"])
            prev = _d(r["assigned_due"])
            tracking[r["fkey"]] = Tracking(state=S.State(r["state"]), assignee=r["assignee"], assigned_due=prev)
        plan = build_plan(assets, findings, ref.reference, calc_date, tracking)
        for item in plan.items:
            prev = tracking[item.key].assigned_due
            if prev != item.assigned_due:
                c.execute("UPDATE findings SET assigned_due = ? WHERE fkey = ?",
                          (item.assigned_due.isoformat(), item.key))
                self._log(c, item.key, "due_set" if prev is None else "due_tightened",
                          prev.isoformat() if prev else None, item.assigned_due.isoformat(),
                          f"{item.decision.rule_id} → {item.priority.value}, дата расчёта {calc_date}", role)

    def recompute(self, calc_date: dt.date, role: str) -> None:
        role = _clean_role(role)
        with self._tx() as c:
            self._recompute_in_tx(c, calc_date, role)

    # -- решения пользователя ---------------------------------------------

    def _get(self, c: sqlite3.Connection, key: str) -> sqlite3.Row:
        c.row_factory = sqlite3.Row
        row = c.execute("SELECT * FROM findings WHERE fkey = ?", (key,)).fetchone()
        c.row_factory = None
        if row is None:
            raise StorageError("Находка не найдена")
        return row

    def assign(self, key: str, assignee: str, *, role: str, reason: str = "") -> None:
        role = _clean_role(role)
        assignee = (assignee or "").strip()
        if not assignee:
            raise StorageError("Укажите ответственного")
        if len(assignee) > S.MAX_OWNER_LEN:
            raise StorageError(f"Имя ответственного длиннее {S.MAX_OWNER_LEN} символов")
        with self._tx() as c:
            row = self._get(c, key)
            if row["assignee"] == assignee:
                return
            c.execute("UPDATE findings SET assignee = ?, assignee_source = 'manual' WHERE fkey = ?", (assignee, key))
            self._log(c, key, "assignee_changed", row["assignee"], assignee, reason.strip() or None, role)

    def set_state(self, key: str, new_state: S.State, *, role: str, reason: str = "") -> None:
        role = _clean_role(role)
        if new_state == S.State.DEFERRED:
            raise StorageError("Для отсрочки используйте отдельное действие с причиной и датой пересмотра")
        with self._tx() as c:
            row = self._get(c, key)
            old = S.State(row["state"])
            if old == new_state:
                return
            if new_state not in ALLOWED_TRANSITIONS[old]:
                raise StorageError(f"Переход {old.value} → {new_state.value} не допускается")
            seq = c.execute("SELECT COALESCE(MAX(import_seq), 0) FROM imports").fetchone()[0]
            c.execute(
                "UPDATE findings SET state = ?, reappeared_after_resolved = 0, resolved_import_seq = ?, "
                "defer_reason = CASE WHEN ? = 'deferred' THEN defer_reason ELSE NULL END, "
                "defer_approver = CASE WHEN ? = 'deferred' THEN defer_approver ELSE NULL END, "
                "defer_review_date = CASE WHEN ? = 'deferred' THEN defer_review_date ELSE NULL END "
                "WHERE fkey = ?",
                (new_state.value, seq if new_state == S.State.RESOLVED_REPORTED else None,
                 new_state.value, new_state.value, new_state.value, key))
            old_v: dict = {"state": old.value}
            if old == S.State.DEFERRED:
                old_v.update(defer_reason=row["defer_reason"], defer_review_date=row["defer_review_date"])
            self._log(c, key, "state_changed", old_v, {"state": new_state.value}, reason.strip() or None, role)

    def defer(self, key: str, *, reason: str, approver_role: str, review_date: dt.date,
              calc_date: dt.date, role: str) -> None:
        role = _clean_role(role)
        reason = (reason or "").strip()
        approver_role = (approver_role or "").strip()
        if not reason:
            raise StorageError("Отсрочка требует непустой причины")
        if len(reason) > 1000:
            raise StorageError("Причина длиннее 1000 символов")
        if not approver_role:
            raise StorageError("Укажите роль, согласовавшую отсрочку")
        if len(approver_role) > 100:
            raise StorageError("Роль согласующего длиннее 100 символов")
        if review_date <= calc_date:
            raise StorageError("Дата пересмотра должна быть позже даты расчёта")
        item = next((i for i in self.plan(calc_date).items if i.key == key), None)
        if item is None:
            raise StorageError("Находка не найдена")
        with self._tx() as c:
            row = self._get(c, key)
            old = S.State(row["state"])
            if S.State.DEFERRED not in ALLOWED_TRANSITIONS[old]:
                raise StorageError(f"Переход {old.value} → deferred не допускается")
            c.execute(
                "UPDATE findings SET state = 'deferred', defer_reason = ?, defer_approver = ?, "
                "defer_review_date = ?, defer_original_priority = ?, defer_original_due = ? WHERE fkey = ?",
                (reason, approver_role, review_date.isoformat(), item.priority.value,
                 item.assigned_due.isoformat(), key))
            self._log(c, key, "deferred", {"state": old.value},
                      {"state": "deferred", "review_date": review_date.isoformat(),
                       "approver_role": approver_role, "original_priority": item.priority.value,
                       "original_due": item.assigned_due.isoformat()}, reason, role)

    # -- сброс -------------------------------------------------------------

    def reset(self, confirm: str) -> None:
        """Удаляет состояние только этого учебного проекта. confirm должен совпасть с именем проекта."""
        if confirm != self.name:
            raise StorageError("Для сброса введите точное имя проекта")
        base = (self.data_dir / "projects").resolve()
        for suffix in ("", "-journal", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix).resolve()
            if p.parent != base:
                raise StorageError("Отказ: путь вне каталога данных")
            if p.exists():
                p.unlink()
        self._ensure()
