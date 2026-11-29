"""Экспорт плана в CSV (для руководителя) и JSON (полная трассировка).

Защита от формул: строковые ячейки CSV, начинающиеся с =, +, -, @, табуляции,
CR или LF, получают префикс-апостроф. Числа выводятся как числа. JSON хранит
точные исходные значения без изменений.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json

from . import schemas as S
from .plan import Plan, PlanItem

_DANGEROUS_PREFIX = ("=", "+", "-", "@", "\t", "\r", "\n")

CSV_COLUMNS = (
    "Место", "Срочность", "Правило", "Система", "ID системы", "CVE", "Компонент", "Почему",
    "Ответственный", "Целевая дата", "Рекомендуемая дата", "Просрочено", "Состояние",
    "Предупреждения", "KEV (для расчёта)", "EPSS (для расчёта)", "CVSS", "Версия CVSS",
    "Первое обнаружение", "Внешний ID находки",
)


def neutralize(value: str) -> str:
    """Нейтрализует строку для табличных редакторов (CSV/formula injection)."""
    if value and value.startswith(_DANGEROUS_PREFIX):
        return "'" + value
    return value


def _cell(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "да" if v else "нет"
    if isinstance(v, (int, float)):
        return v
    return neutralize(str(v))


def short_reason(item: PlanItem) -> str:
    d = item.decision
    parts = [d.rule_text]
    if d.data_gaps:
        parts.append("не хватает данных: " + ", ".join(d.data_gaps))
    return "; ".join(parts)


def plan_csv(plan: Plan) -> bytes:
    """CSV со всем планом (без фильтров), UTF-8 с BOM для корректного открытия в Excel."""
    buf = io.StringIO(newline="")
    w = csv.writer(buf, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for n, i in enumerate(plan.items, 1):
        f, a, d = i.finding, i.asset, i.decision
        row = [
            n, d.priority.value, d.rule_id, a.asset_name, a.asset_id, f.cve_id, f.component,
            short_reason(i), i.tracking.assignee, i.assigned_due.isoformat(), i.recommended_due.isoformat(),
            i.overdue, S.STATE_LABELS[i.state], " | ".join(i.warnings), i.signals.kev.value,
            None if d.effective.epss_assumed else d.effective.epss,
            f.cvss_score, f.cvss_version, f.first_seen.isoformat(), f.finding_id,
        ]
        w.writerow([_cell(v) for v in row])
    return ("﻿" + buf.getvalue()).encode("utf-8")


def _item_json(n: int, i: PlanItem) -> dict:
    f, a, s, d, t = i.finding, i.asset, i.signals, i.decision, i.tracking
    return {
        "rank": n,
        "key": i.key.split("\x1f"),
        "input": {
            "finding": {
                "asset_id": f.asset_id, "cve_id": f.cve_id, "component": f.component,
                "cvss_score": f.cvss_score, "cvss_version": f.cvss_version,
                "first_seen": f.first_seen.isoformat(), "finding_id": f.finding_id,
            },
            "asset": {
                "asset_id": a.asset_id, "asset_name": a.asset_name, "criticality": a.criticality.value,
                "internet_exposed": a.internet_exposed.value, "owner": a.owner,
            },
        },
        "reference": {
            "record_present": s.record_present,
            "kev_status": s.kev_raw.value if s.kev_raw else None,
            "kev_date_added": s.kev_date_added.isoformat() if s.kev_date_added else None,
            "epss_probability": s.epss_raw,
            "epss_date": s.epss_date.isoformat() if s.epss_date else None,
            "reference_url": s.reference_url,
            "provenance": s.provenance,
        },
        "signals_for_policy": {"kev": s.kev.value, "kev_note": s.kev_note, "epss": s.epss, "epss_note": s.epss_note},
        "effective": d.effective.as_dict(),
        "decision": {
            "rule_id": d.rule_id,
            "rule": d.rule_text,
            "priority": d.priority.value,
            "kev_confirmed": d.kev_confirmed,
            "needs_clarification": d.needs_clarification,
            "data_gaps": list(d.data_gaps),
            "assumptions": list(d.assumptions),
            "reasons": list(d.reasons),
        },
        "deadline": {
            "recommended_due": i.recommended_due.isoformat(),
            "assigned_due": i.assigned_due.isoformat(),
            "overdue": i.overdue,
            "days_left": i.days_left,
        },
        "work": {
            "state": t.state.value,
            "assignee": t.assignee,
            "assignee_source": t.assignee_source,
            "deferral": None if t.state != S.State.DEFERRED else {
                "reason": t.defer_reason, "approver_role": t.defer_approver,
                "review_date": t.defer_review_date.isoformat() if t.defer_review_date else None,
                "original_priority": t.defer_original_priority,
                "original_due": t.defer_original_due.isoformat() if t.defer_original_due else None,
                "expired": i.deferral_expired,
            },
            "actionable": i.actionable,
        },
        "warnings": list(i.warnings),
    }


def plan_dict(plan: Plan, *, input_hashes: dict | None = None, import_summary: dict | None = None,
              journal: list[dict] | None = None, exported_at: str | None = None) -> dict:
    m = plan.reference_meta
    return {
        "format": "whatfix-plan",
        "format_version": "1",
        "exported_at_utc": exported_at,
        "calc_date": plan.calc_date.isoformat(),
        "filter": None,
        "note": "Полный план без фильтров. Приложение не проверяет системы и не устанавливает обновления.",
        "input_hashes_sha256": input_hashes or {},
        "import_summary": import_summary,
        "reference": {
            "schema_version": m.schema_version,
            "dataset_kind": m.dataset_kind,
            "retrieved_at": m.retrieved_at.isoformat().replace("+00:00", "Z"),
            "as_of_date": m.as_of_date.isoformat(),
            "source_urls": list(m.source_urls),
            "kev_catalog_complete": m.kev_catalog_complete,
            "status_provenance": m.status_provenance,
            "age_days": plan.reference_status.age_days,
            "stale": plan.reference_status.stale,
            "note": m.note,
        },
        "global_warnings": list(plan.global_warnings),
        "counts": plan.counts(),
        "fully_assigned": plan.fully_assigned,
        "items": [_item_json(n, i) for n, i in enumerate(plan.items, 1)],
        "journal": journal or [],
    }


def plan_json(plan: Plan, **kw) -> bytes:
    return json.dumps(plan_dict(plan, **kw), ensure_ascii=False, indent=2, sort_keys=False).encode("utf-8")


def utc_now_str() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
