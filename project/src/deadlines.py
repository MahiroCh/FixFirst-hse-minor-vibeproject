"""Сроки исправления — учебная политика, не требование закона или производителя."""

from __future__ import annotations

import datetime as dt

from . import schemas as S


def due_date(first_seen: dt.date, priority: S.Priority) -> dt.date:
    """Целевая дата = first_seen + N календарных дней (P0=1, P1=7, P2=30, P3=90), даты UTC."""
    return first_seen + dt.timedelta(days=S.PRIORITY_DAYS[priority])


def assigned_due(previous: dt.date | None, newly_calculated: dt.date) -> dt.date:
    """Ранее назначенный срок не переносится позже автоматически: min(previous, new)."""
    return newly_calculated if previous is None else min(previous, newly_calculated)


def is_overdue(due: dt.date, calc_date: dt.date) -> bool:
    """Просрочка начинается, когда дата расчёта строго позже целевой даты (не в сам день)."""
    return calc_date > due


def days_left(due: dt.date, calc_date: dt.date) -> int:
    return (due - calc_date).days
