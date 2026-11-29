"""Сборка плана: находка + система + справочник + решение + сроки + состояние.

Функция build_plan детерминирована: результат зависит только от входных данных,
даты расчёта, версии политики и (необязательно) сохранённого состояния задач.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from . import deadlines
from . import schemas as S
from .enrichment import ReferenceStatus, Signals, enrich, reference_status
from .policy import Decision, decide, sort_key


@dataclass(frozen=True)
class Tracking:
    """Сохранённое состояние работы по находке (из SQLite)."""

    state: S.State = S.State.OPEN
    assignee: str = S.UNASSIGNED
    assignee_source: str = "asset"  # asset | manual
    assigned_due: dt.date | None = None
    defer_reason: str | None = None
    defer_approver: str | None = None
    defer_review_date: dt.date | None = None
    defer_original_priority: str | None = None
    defer_original_due: dt.date | None = None
    reappeared_after_resolved: bool = False


@dataclass(frozen=True)
class PlanItem:
    key: str
    finding: S.Finding
    asset: S.Asset
    signals: Signals
    decision: Decision
    recommended_due: dt.date
    assigned_due: dt.date
    overdue: bool
    days_left: int
    tracking: Tracking
    deferral_expired: bool
    warnings: tuple[str, ...]

    @property
    def priority(self) -> S.Priority:
        return self.decision.priority

    @property
    def state(self) -> S.State:
        return self.tracking.state

    @property
    def actionable(self) -> bool:
        """Требует действий: открыто, в работе или отсрочка истекла."""
        if self.state in (S.State.OPEN, S.State.IN_PROGRESS):
            return True
        return self.state == S.State.DEFERRED and self.deferral_expired

    @property
    def urgent(self) -> bool:
        return self.priority in (S.Priority.P0, S.Priority.P1)

    @property
    def unassigned(self) -> bool:
        return self.tracking.assignee == S.UNASSIGNED


@dataclass(frozen=True)
class Plan:
    calc_date: dt.date
    reference_meta: S.ReferenceMeta
    reference_status: ReferenceStatus
    items: tuple[PlanItem, ...]
    global_warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def fully_assigned(self) -> bool:
        return not any(i.unassigned for i in self.items if i.actionable)

    def view(self, name: str) -> list[PlanItem]:
        if name == "actionable":
            return [i for i in self.items if i.actionable]
        if name == "deferred":
            return [i for i in self.items if i.state == S.State.DEFERRED]
        if name == "resolved":
            return [i for i in self.items if i.state == S.State.RESOLVED_REPORTED]
        if name == "all":
            return list(self.items)
        raise ValueError(name)

    def counts(self) -> dict:
        by_p = {p.value: 0 for p in S.Priority}
        for i in self.items:
            by_p[i.priority.value] += 1
        return {
            "total": len(self.items),
            "by_priority": by_p,
            "actionable": len(self.view("actionable")),
            "deferred": len(self.view("deferred")),
            "resolved_reported": len(self.view("resolved")),
            "overdue_actionable": sum(1 for i in self.items if i.actionable and i.overdue),
            "needs_clarification": sum(1 for i in self.items if i.decision.needs_clarification),
            "unassigned_actionable": sum(1 for i in self.items if i.actionable and i.unassigned),
            "kev_confirmed": sum(1 for i in self.items if i.decision.kev_confirmed),
        }


def default_tracking(asset: S.Asset) -> Tracking:
    return Tracking(assignee=asset.owner or S.UNASSIGNED, assignee_source="asset")


def build_item(asset: S.Asset, finding: S.Finding, ref: S.Reference, status: ReferenceStatus,
               calc_date: dt.date, tracking: Tracking | None) -> PlanItem:
    signals = enrich(finding.cve_id, ref, status, calc_date)
    decision = decide(asset, finding, signals)
    tr = tracking or default_tracking(asset)
    recommended = deadlines.due_date(finding.first_seen, decision.priority)
    assigned = deadlines.assigned_due(tr.assigned_due, recommended)

    warnings: list[str] = list(signals.warnings)
    if decision.needs_clarification:
        warnings.append("Уточнить данные: " + ", ".join(decision.data_gaps))
    if tr.assignee == S.UNASSIGNED:
        warnings.append("Ответственный не назначен")
    if asset.owner and tr.assignee != asset.owner:
        warnings.append(f"Расхождение: владелец системы — «{asset.owner}», назначено — «{tr.assignee}»")
    if assigned < recommended:
        warnings.append(f"Назначенный срок {assigned} раньше рекомендуемого {recommended} "
                        "(ранее назначенный срок не переносится позже автоматически)")

    deferral_expired = False
    if tr.state == S.State.DEFERRED:
        if tr.defer_review_date is not None and calc_date >= tr.defer_review_date:
            deferral_expired = True
            warnings.append(f"Дата пересмотра отсрочки {tr.defer_review_date} наступила: находка снова требует действий")
        else:
            warnings.append(f"Отсрочено до пересмотра {tr.defer_review_date}; исходная срочность "
                            f"{tr.defer_original_priority}, исходный срок {tr.defer_original_due}")
    if tr.state == S.State.RESOLVED_REPORTED:
        warnings.append("Исправление заявлено пользователем; приложение его не подтверждает")
        if tr.reappeared_after_resolved:
            warnings.append("Находка снова присутствует в отчёте после отметки об исправлении")

    return PlanItem(
        key=finding.key,
        finding=finding,
        asset=asset,
        signals=signals,
        decision=decision,
        recommended_due=recommended,
        assigned_due=assigned,
        overdue=deadlines.is_overdue(assigned, calc_date),
        days_left=deadlines.days_left(assigned, calc_date),
        tracking=tr,
        deferral_expired=deferral_expired,
        warnings=tuple(warnings),
    )


def build_plan(
    assets: dict[str, S.Asset],
    findings: dict[str, S.Finding],
    reference: S.Reference,
    calc_date: dt.date,
    tracking: dict[str, Tracking] | None = None,
) -> Plan:
    status = reference_status(reference, calc_date)
    tracking = tracking or {}
    items = [
        build_item(assets[f.asset_id], f, reference, status, calc_date, tracking.get(k))
        for k, f in findings.items()
    ]
    items.sort(key=lambda i: sort_key(i.decision, i.finding))
    return Plan(
        calc_date=calc_date,
        reference_meta=reference.meta,
        reference_status=status,
        items=tuple(items),
        global_warnings=status.warnings,
    )


def cvss_only_ranking(plan: Plan) -> dict[str, int]:
    """Места при сортировке только по CVSS (неизвестный CVSS — в конце). Для сравнения, не для решений."""
    ordered = sorted(plan.items, key=lambda i: (
        i.finding.cvss_score is None, -(i.finding.cvss_score or 0.0), i.key))
    return {i.key: n + 1 for n, i in enumerate(ordered)}
