"""Доменные типы, перечисления и ограничения входных данных.

Модуль не содержит логики ввода-вывода: только описания данных,
которые используют importer, enrichment, policy, storage и export.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from enum import Enum

# ---------------------------------------------------------------------------
# Версия схемы и лимиты
# ---------------------------------------------------------------------------

#: Версия схемы локального справочника, которую понимает приложение.
REFERENCE_SCHEMA_VERSION = "1"

MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB на каждый файл
MAX_FINDING_ROWS = 10_000
MAX_ASSET_ROWS = 2_000
MAX_REFERENCE_RECORDS = 50_000

MAX_ASSET_ID_LEN = 100
MAX_ASSET_NAME_LEN = 200
MAX_OWNER_LEN = 200
MAX_COMPONENT_LEN = 200
MAX_FINDING_ID_LEN = 200
MAX_CVE_LEN = 30
MAX_GENERIC_CELL_LEN = 1_000  # для неизвестных столбцов и прочих ячеек

#: Порог устаревания справочника (учебная политика, не стандарт FIRST/CISA).
STALE_AFTER_DAYS = 7

UNASSIGNED = "Не назначен"

ASSET_COLUMNS = ("asset_id", "asset_name", "criticality", "internet_exposed", "owner")
FINDING_REQUIRED_COLUMNS = ("asset_id", "cve_id", "component", "cvss_score", "cvss_version", "first_seen")
FINDING_OPTIONAL_COLUMNS = ("finding_id",)
FINDING_COLUMNS = FINDING_REQUIRED_COLUMNS + FINDING_OPTIONAL_COLUMNS


class Criticality(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    NORMAL = "normal"
    UNKNOWN = "unknown"


class Tri(str, Enum):
    """Трёхзначное значение: да / нет / неизвестно."""

    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


class State(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED_REPORTED = "resolved_reported"
    DEFERRED = "deferred"


STATE_LABELS = {
    State.OPEN: "Открыто",
    State.IN_PROGRESS: "В работе",
    State.RESOLVED_REPORTED: "Отмечено пользователем как исправленное",
    State.DEFERRED: "Отсрочено",
}


class Priority(str, Enum):
    P0 = "P0"
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"

    @property
    def rank(self) -> int:
        return int(self.value[1])


PRIORITY_LABELS = {
    Priority.P0: "P0: немедленно",
    Priority.P1: "P1: в ближайшую очередь",
    Priority.P2: "P2: планово",
    Priority.P3: "P3: очередное обслуживание",
}

#: Целевой срок в календарных днях от first_seen.
PRIORITY_DAYS = {Priority.P0: 1, Priority.P1: 7, Priority.P2: 30, Priority.P3: 90}


# ---------------------------------------------------------------------------
# Сообщения о проблемах импорта
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True)
class Issue:
    """Проблема входных данных: файл, строка, поле и причина."""

    file: str
    row: int | None  # номер записи в файле; заголовок = 1; None — файл целиком
    field: str | None
    message: str
    severity: Severity = Severity.ERROR
    structural: bool = False  # структурная ошибка не допускает частичного импорта

    def as_dict(self) -> dict:
        return {
            "file": self.file,
            "row": self.row,
            "field": self.field,
            "message": self.message,
            "severity": self.severity.value,
            "structural": self.structural,
        }


# ---------------------------------------------------------------------------
# Входные сущности
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Asset:
    asset_id: str
    asset_name: str
    criticality: Criticality
    internet_exposed: Tri
    owner: str  # пустая строка, если ответственный не указан


@dataclass(frozen=True)
class Finding:
    asset_id: str
    cve_id: str
    component: str
    cvss_score: float | None
    cvss_version: str | None
    first_seen: dt.date
    finding_id: str | None = None

    @property
    def key(self) -> str:
        return finding_key(self.asset_id, self.cve_id, self.component)

    def raw_values(self) -> tuple:
        return (
            self.asset_id,
            self.cve_id,
            self.component,
            self.cvss_score,
            self.cvss_version,
            self.first_seen,
            self.finding_id,
        )


def normalize_component(component: str) -> str:
    return " ".join(component.split()).casefold()


def finding_key(asset_id: str, cve_id: str, component: str) -> str:
    """Устойчивый ключ находки: asset_id + cve_id + component (нормализованные).

    Разделитель \x1f (unit separator) не может встретиться во входных полях,
    так как управляющие символы в них отклоняются.
    """
    return "\x1f".join((asset_id.strip(), cve_id.strip().upper(), normalize_component(component)))


def display_key(key: str) -> str:
    return " | ".join(key.split("\x1f"))


# ---------------------------------------------------------------------------
# Справочник
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReferenceMeta:
    schema_version: str
    dataset_kind: str  # synthetic | public_snapshot
    retrieved_at: dt.datetime
    as_of_date: dt.date
    source_urls: tuple[str, ...]
    kev_catalog_complete: bool
    status_provenance: str  # synthetic_assigned | imported_full_catalog | unverified
    note: str = ""


@dataclass(frozen=True)
class ReferenceRecord:
    cve_id: str
    kev_status: Tri
    kev_date_added: dt.date | None
    epss_probability: float | None
    epss_date: dt.date | None
    reference_url: str | None
    provenance: str | None = None  # переопределение status_provenance для записи


@dataclass(frozen=True)
class Reference:
    meta: ReferenceMeta
    records: dict[str, ReferenceRecord] = field(default_factory=dict)
