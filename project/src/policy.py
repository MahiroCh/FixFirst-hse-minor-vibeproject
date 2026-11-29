"""Политика приоритизации — чистые функции без часов, сети и интерфейса.

Правила применяются сверху вниз; срабатывает первое подходящее.

| ID  | Условие                                                         | Уровень |
|-----|-----------------------------------------------------------------|---------|
| R0  | Подтверждённый KEV и (экспозиция внешняя или важность critical)  | P0      |
| R1  | Любой другой подтверждённый KEV                                 | P1      |
| R2  | KEV неизвестен                                                  | P1 + «уточнить данные» |
| R3  | Эффективный EPSS ≥ 0,10 и экспозиция внешняя                    | P1      |
| R4  | Эффективный CVSS ≥ 9,0 и важность critical                      | P1      |
| R5  | Эффективный CVSS ≥ 7,0 или эффективный EPSS ≥ 0,01              | P2      |
| R6  | Все обязательные сигналы известны, условия выше не выполнены    | P3      |
| R6U | Сигналы неполные, условия R0–R5 не выполнены                     | P2 + «уточнить данные» |

Эффективные (консервативные) допущения для неизвестных значений:
экспозиция → внешняя; важность → critical; CVSS → 10; EPSS → 0,10.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import schemas as S
from .enrichment import Signals

P = S.Priority

ASSUMED_CVSS = 10.0
ASSUMED_EPSS = 0.10
EPSS_HIGH = 0.10
EPSS_ELEVATED = 0.01
CVSS_CRITICAL = 9.0
CVSS_HIGH = 7.0

RULE_TEXT = {
    "R0": "R0: подтверждённый KEV на системе, доступной извне или критически важной → P0",
    "R1": "R1: подтверждённый KEV на внутренней некритичной системе → P1",
    "R2": "R2: статус KEV неизвестен → P1 и уточнить сведения",
    "R3": "R3: EPSS ≥ 0,10 и система доступна извне → P1",
    "R4": "R4: CVSS ≥ 9,0 на критически важной системе → P1",
    "R5": "R5: CVSS ≥ 7,0 или EPSS ≥ 0,01 → P2",
    "R6": "R6: все сигналы известны, повышенных условий нет → P3",
    "R6U": "R6U: повышенных условий нет, но сигналы неполные → P2 и уточнить сведения",
}

_CRIT_RANK = {S.Criticality.CRITICAL: 0, S.Criticality.HIGH: 1, S.Criticality.NORMAL: 2}


@dataclass(frozen=True)
class Effective:
    exposed: bool
    exposed_assumed: bool
    criticality: S.Criticality
    criticality_assumed: bool
    cvss: float
    cvss_assumed: bool
    epss: float
    epss_assumed: bool

    def as_dict(self) -> dict:
        return {
            "internet_exposed": self.exposed,
            "internet_exposed_assumed": self.exposed_assumed,
            "criticality": self.criticality.value,
            "criticality_assumed": self.criticality_assumed,
            "cvss": self.cvss,
            "cvss_assumed": self.cvss_assumed,
            "epss": self.epss,
            "epss_assumed": self.epss_assumed,
        }


@dataclass(frozen=True)
class Decision:
    rule_id: str
    priority: S.Priority
    kev_confirmed: bool
    needs_clarification: bool
    data_gaps: tuple[str, ...]
    assumptions: tuple[str, ...]
    reasons: tuple[str, ...]
    effective: Effective

    @property
    def rule_text(self) -> str:
        return RULE_TEXT[self.rule_id]


def effective_values(asset: S.Asset, finding: S.Finding, signals: Signals) -> Effective:
    exp_assumed = asset.internet_exposed == S.Tri.UNKNOWN
    crit_assumed = asset.criticality == S.Criticality.UNKNOWN
    cvss_assumed = finding.cvss_score is None
    epss_assumed = signals.epss is None
    return Effective(
        exposed=True if exp_assumed else asset.internet_exposed == S.Tri.TRUE,
        exposed_assumed=exp_assumed,
        criticality=S.Criticality.CRITICAL if crit_assumed else asset.criticality,
        criticality_assumed=crit_assumed,
        cvss=ASSUMED_CVSS if cvss_assumed else float(finding.cvss_score),  # type: ignore[arg-type]
        cvss_assumed=cvss_assumed,
        epss=ASSUMED_EPSS if epss_assumed else float(signals.epss),  # type: ignore[arg-type]
        epss_assumed=epss_assumed,
    )


def _fmt(x: float) -> str:
    s = f"{x:.4f}".rstrip("0").rstrip(".")
    return s.replace(".", ",")


def decide(asset: S.Asset, finding: S.Finding, signals: Signals) -> Decision:
    e = effective_values(asset, finding, signals)
    kev = signals.kev

    gaps: list[str] = []
    assumptions: list[str] = []
    if kev == S.Tri.UNKNOWN:
        gaps.append("KEV")
    if e.exposed_assumed:
        gaps.append("доступность из интернета")
        assumptions.append("Доступность из интернета: нет данных; временно считается доступной извне")
    if e.criticality_assumed:
        gaps.append("важность системы")
        assumptions.append("Важность системы: нет данных; временно считается критической")
    if e.cvss_assumed:
        gaps.append("CVSS")
        assumptions.append("CVSS: нет данных; временно принят 10 (повышает срочность)")
    if e.epss_assumed:
        gaps.append("EPSS")
        assumptions.append("EPSS: нет актуальных данных; временно принят 0,10 (повышает срочность)")

    external = e.exposed
    critical = e.criticality == S.Criticality.CRITICAL

    if kev == S.Tri.TRUE and (external or critical):
        rule, prio = "R0", P.P0
    elif kev == S.Tri.TRUE:
        rule, prio = "R1", P.P1
    elif kev == S.Tri.UNKNOWN:
        rule, prio = "R2", P.P1
    elif e.epss >= EPSS_HIGH and external:
        rule, prio = "R3", P.P1
    elif e.cvss >= CVSS_CRITICAL and critical:
        rule, prio = "R4", P.P1
    elif e.cvss >= CVSS_HIGH or e.epss >= EPSS_ELEVATED:
        rule, prio = "R5", P.P2
    elif not gaps:
        rule, prio = "R6", P.P3
    else:
        rule, prio = "R6U", P.P2

    needs_clar = rule in ("R2", "R6U") or bool(gaps)

    # --- Объяснение: эксплуатация, контекст системы, правило.
    reasons: list[str] = []
    reasons.append("Эксплуатация: " + signals.kev_note + ". " + signals.epss_note + ".")
    ctx = []
    if e.exposed_assumed:
        ctx.append("доступность из интернета неизвестна (считается доступной извне)")
    else:
        ctx.append("доступна из интернета (по данным пользователя)" if external
                   else "не доступна из интернета (по данным пользователя)")
    crit_names = {"critical": "критическая", "high": "высокая", "normal": "обычная"}
    if e.criticality_assumed:
        ctx.append("важность неизвестна (считается критической)")
    else:
        ctx.append(f"важность для бизнеса — {crit_names[e.criticality.value]}")
    if finding.cvss_score is None:
        ctx.append("CVSS не указан")
    else:
        ctx.append(f"техническая тяжесть CVSS {_fmt(finding.cvss_score)} (v{finding.cvss_version})")
    reasons.append("Контекст системы: " + "; ".join(ctx) + ".")

    rule_detail = {
        "R0": "подтверждённый KEV и система " + ("доступна извне" if external else "критически важна"),
        "R1": "подтверждённый KEV; система внутренняя и не критическая, поэтому P1, а не P0",
        "R2": "нельзя исключить известную эксплуатацию — нужно уточнить статус KEV",
        "R3": f"EPSS {_fmt(e.epss)}{' (допущение)' if e.epss_assumed else ''} ≥ 0,10 при доступности извне"
              f"{' (допущение)' if e.exposed_assumed else ''}",
        "R4": f"CVSS {_fmt(e.cvss)}{' (допущение)' if e.cvss_assumed else ''} ≥ 9,0 на критической системе"
              f"{' (допущение)' if e.criticality_assumed else ''}",
        "R5": ("CVSS " + _fmt(e.cvss) + (" (допущение)" if e.cvss_assumed else "") + " ≥ 7,0"
               if e.cvss >= CVSS_HIGH else
               "EPSS " + _fmt(e.epss) + (" (допущение)" if e.epss_assumed else "") + " ≥ 0,01"),
        "R6": "сигналы известны и ниже порогов: плановое обслуживание",
        "R6U": "повышенных сигналов нет, но не хватает данных: " + ", ".join(gaps),
    }[rule]
    reasons.append(f"Правило: {RULE_TEXT[rule]} — {rule_detail}.")
    if gaps:
        reasons.append("Не хватает данных: " + ", ".join(gaps) + ". Уточните сведения; отсутствие данных "
                       "не считается доказательством безопасности.")

    return Decision(
        rule_id=rule,
        priority=prio,
        kev_confirmed=kev == S.Tri.TRUE,
        needs_clarification=needs_clar,
        data_gaps=tuple(gaps),
        assumptions=tuple(assumptions),
        reasons=tuple(reasons),
        effective=e,
    )


def sort_key(decision: Decision, finding: S.Finding) -> tuple:
    """Порядок очереди: P0→P3; KEV раньше; важность; экспозиция; EPSS↓; CVSS↓; first_seen↑; ключ."""
    e = decision.effective
    return (
        decision.priority.rank,
        0 if decision.kev_confirmed else 1,
        _CRIT_RANK[e.criticality],
        0 if e.exposed else 1,
        -e.epss,
        -e.cvss,
        finding.first_seen.toordinal(),
        finding.key,
    )
