"""Сопоставление находки со справочником с учётом даты расчёта.

Определяет эффективные статусы KEV и EPSS для политики, не изменяя исходные
значения справочника: устаревшие и «будущие» сведения переводятся в unknown
с предупреждением, но сохраняются для показа пользователю.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from . import schemas as S


@dataclass(frozen=True)
class ReferenceStatus:
    """Состояние справочника на дату расчёта."""

    as_of_date: dt.date
    age_days: int
    stale: bool
    kev_complete_and_fresh: bool
    warnings: tuple[str, ...]


def reference_status(ref: S.Reference, calc_date: dt.date) -> ReferenceStatus:
    age = (calc_date - ref.meta.as_of_date).days
    stale = age > S.STALE_AFTER_DAYS
    warnings: list[str] = []
    if stale:
        warnings.append(
            f"Справочник устарел: сведения на {ref.meta.as_of_date}, возраст {age} дн. "
            f"(порог учебной политики — {S.STALE_AFTER_DAYS} дн.). Отрицательные статусы KEV и EPSS "
            "не используются как актуальные"
        )
    if ref.meta.dataset_kind == "synthetic":
        warnings.append("Справочник синтетический: статусы KEV/EPSS учебные, не сведения CISA/FIRST")
    if ref.meta.status_provenance == "unverified":
        warnings.append("Статусы справочника не проверены по официальному источнику")
    if not ref.meta.kev_catalog_complete:
        warnings.append("Снимок KEV неполный: отсутствие CVE в нём означает «неизвестно»")
    return ReferenceStatus(
        as_of_date=ref.meta.as_of_date,
        age_days=age,
        stale=stale,
        kev_complete_and_fresh=ref.meta.kev_catalog_complete and not stale,
        warnings=tuple(warnings),
    )


@dataclass(frozen=True)
class Signals:
    """Сведения об эксплуатации для одной CVE на дату расчёта."""

    # Что пришло из справочника (для показа; None — записи нет)
    record_present: bool
    kev_raw: S.Tri | None
    kev_date_added: dt.date | None
    epss_raw: float | None
    epss_date: dt.date | None
    reference_url: str | None
    provenance: str
    # Что используется политикой
    kev: S.Tri
    kev_note: str
    epss: float | None  # None — неизвестно для политики
    epss_note: str
    warnings: tuple[str, ...] = field(default_factory=tuple)


def enrich(cve_id: str, ref: S.Reference, status: ReferenceStatus, calc_date: dt.date) -> Signals:
    rec = ref.records.get(cve_id)
    warnings: list[str] = []
    provenance = ref.meta.status_provenance

    if rec is None:
        if status.kev_complete_and_fresh:
            kev, kev_note = S.Tri.FALSE, "Не включена в этот полный снимок KEV (это не означает «не эксплуатируется»)"
        else:
            kev, kev_note = S.Tri.UNKNOWN, "Нет записи в справочнике, а снимок KEV неполный или устарел"
        return Signals(False, None, None, None, None, None, provenance, kev, kev_note, None,
                       "Нет сведений EPSS в справочнике", tuple(warnings))

    if rec.provenance:
        provenance = rec.provenance

    # --- KEV
    if rec.kev_status == S.Tri.TRUE:
        if rec.kev_date_added is not None and rec.kev_date_added > calc_date:
            kev, kev_note = S.Tri.UNKNOWN, (f"Запись KEV датирована {rec.kev_date_added}, позже даты расчёта; "
                                            "для этого среза не используется")
            warnings.append("Сведения KEV из будущего относительно даты расчёта не использованы")
        else:
            kev, kev_note = S.Tri.TRUE, "Подтверждённый KEV: есть свидетельства реальной эксплуатации"
            if status.stale:
                warnings.append(f"Статус KEV взят из справочника возрастом {status.age_days} дн.; "
                                "положительный статус сохраняется")
    elif rec.kev_status == S.Tri.FALSE:
        if status.stale:
            kev, kev_note = S.Tri.UNKNOWN, "Отрицательный статус KEV устарел и не доказывает отсутствие в каталоге"
            warnings.append("Устаревший отрицательный статус KEV переведён в «неизвестно»")
        else:
            kev, kev_note = S.Tri.FALSE, "Не включена в KEV по данным справочника (это не означает «не эксплуатируется»)"
    else:
        kev, kev_note = S.Tri.UNKNOWN, "Статус KEV в справочнике неизвестен"

    # --- EPSS
    epss: float | None = None
    if rec.epss_probability is None:
        epss_note = "EPSS в справочнике не указан"
    elif rec.epss_date is None:
        epss_note = "EPSS указан без даты оценки; свежесть проверить нельзя"
        warnings.append("EPSS без даты не используется политикой")
    elif rec.epss_date > calc_date:
        epss_note = f"Оценка EPSS датирована {rec.epss_date}, позже даты расчёта"
        warnings.append("EPSS из будущего относительно даты расчёта не использован")
    elif (calc_date - rec.epss_date).days > S.STALE_AFTER_DAYS:
        epss_note = (f"Оценка EPSS от {rec.epss_date} устарела "
                     f"({(calc_date - rec.epss_date).days} дн.)")
        warnings.append("Устаревший EPSS показан, но для политики считается неизвестным")
    else:
        epss = rec.epss_probability
        epss_note = f"EPSS {rec.epss_probability:.4f} на {rec.epss_date}: оценка вероятности эксплуатации CVE в мире за 30 дней"

    return Signals(True, rec.kev_status, rec.kev_date_added, rec.epss_probability, rec.epss_date,
                   rec.reference_url, provenance, kev, kev_note, epss, epss_note, tuple(warnings))
