"""Импорт и валидация входных файлов: assets.csv, findings.csv и справочника JSON.

Принципы:
* Содержимое файлов приходит байтами; имя файла используется только в сообщениях.
* Ни одно значение не исполняется и не интерпретируется как путь, команда или настройка.
* Каждая входная запись учитывается: принята, свёрнута как полный дубль или отклонена.
* Структурные ошибки (кодировка, заголовок, лимиты) всегда блокируют импорт;
  ошибки отдельных строк блокируют его по умолчанию, частичный импорт — только
  по явному согласию пользователя (решение принимает вызывающий код).
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import math
import re
from dataclasses import dataclass, field

from . import schemas as S
from .schemas import Issue, Severity

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
CVSS_RE = re.compile(r"^\d{1,2}(\.\d{1,3})?$")
CVSS_VERSIONS = ("3.0", "3.1", "4.0")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sha256_hex(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


# ---------------------------------------------------------------------------
# Результаты
# ---------------------------------------------------------------------------


@dataclass
class RowCounts:
    total_rows: int = 0
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0

    @property
    def balanced(self) -> bool:
        return self.total_rows == self.accepted + self.duplicates + self.rejected

    def as_dict(self) -> dict:
        return {
            "total_rows": self.total_rows,
            "accepted": self.accepted,
            "duplicates_collapsed": self.duplicates,
            "rejected": self.rejected,
            "balanced": self.balanced,
        }


@dataclass
class AssetsResult:
    assets: dict[str, S.Asset] = field(default_factory=dict)
    counts: RowCounts = field(default_factory=RowCounts)
    issues: list[Issue] = field(default_factory=list)
    unknown_columns: list[str] = field(default_factory=list)
    sha256: str = ""


@dataclass
class FindingsResult:
    findings: dict[str, S.Finding] = field(default_factory=dict)
    counts: RowCounts = field(default_factory=RowCounts)
    issues: list[Issue] = field(default_factory=list)
    unknown_columns: list[str] = field(default_factory=list)
    sha256: str = ""


@dataclass
class ReferenceResult:
    reference: S.Reference | None = None
    issues: list[Issue] = field(default_factory=list)
    sha256: str = ""
    raw: bytes = b""


@dataclass
class ImportResult:
    """Итог проверки пакета из трёх файлов до сохранения."""

    assets: AssetsResult
    findings: FindingsResult
    reference: ReferenceResult
    calc_date: dt.date

    @property
    def issues(self) -> list[Issue]:
        return self.assets.issues + self.findings.issues + self.reference.issues

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == Severity.ERROR]

    @property
    def warnings(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == Severity.WARNING]

    @property
    def has_structural_errors(self) -> bool:
        return any(i.structural for i in self.errors)

    @property
    def can_commit(self) -> bool:
        """Полный импорт без ошибок."""
        return not self.errors and self.reference.reference is not None

    @property
    def can_commit_partial(self) -> bool:
        """Частичный импорт возможен: есть только ошибки отдельных строк."""
        return (
            not self.has_structural_errors
            and self.reference.reference is not None
            and (self.assets.counts.accepted > 0 or self.findings.counts.accepted > 0)
        )

    def summary(self) -> dict:
        return {
            "calc_date": self.calc_date.isoformat(),
            "assets": self.assets.counts.as_dict(),
            "findings": self.findings.counts.as_dict(),
            "errors": len(self.errors),
            "warnings": len(self.warnings),
            "unknown_columns": {
                "assets": self.assets.unknown_columns,
                "findings": self.findings.unknown_columns,
            },
            "hashes": {
                "assets_sha256": self.assets.sha256,
                "findings_sha256": self.findings.sha256,
                "reference_sha256": self.reference.sha256,
            },
        }


# ---------------------------------------------------------------------------
# Общий разбор CSV
# ---------------------------------------------------------------------------


def _decode(content: bytes, filename: str, issues: list[Issue]) -> str | None:
    if len(content) > S.MAX_FILE_BYTES:
        issues.append(Issue(filename, None, None,
                            f"Файл больше допустимых {S.MAX_FILE_BYTES // (1024 * 1024)} МиБ "
                            f"({len(content)} байт)", structural=True))
        return None
    if not content.strip():
        issues.append(Issue(filename, None, None, "Файл пуст", structural=True))
        return None
    if b"\x00" in content:
        issues.append(Issue(filename, None, None,
                            "Файл содержит нулевые байты; ожидается текстовый CSV в UTF-8",
                            structural=True))
        return None
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        issues.append(Issue(filename, None, None,
                            f"Неправильная кодировка: ожидается UTF-8 (с BOM или без). "
                            f"Ошибочный байт на позиции {exc.start}. "
                            f"Пересохраните файл как «CSV UTF-8»",
                            structural=True))
        return None


def _read_csv(
    content: bytes,
    filename: str,
    required: tuple[str, ...],
    optional: tuple[str, ...],
    allow_unknown_columns: bool,
    max_rows: int,
    issues: list[Issue],
) -> tuple[list[tuple[int, dict[str, str]]] | None, list[str], int]:
    """Возвращает (строки, неизвестные столбцы, число записей).

    Строки — пары (номер записи, словарь «столбец → значение»). Номер записи
    считается с учётом заголовка: первая запись данных имеет номер 2.
    """
    text = _decode(content, filename, issues)
    if text is None:
        return None, [], 0
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=",", quotechar='"', strict=True)
    try:
        header = next(reader)
    except StopIteration:
        issues.append(Issue(filename, None, None, "Файл пуст", structural=True))
        return None, [], 0
    except csv.Error as exc:
        issues.append(Issue(filename, 1, None, f"Некорректный заголовок CSV: {exc}", structural=True))
        return None, [], 0

    names = [h.strip().lower() for h in header]
    seen: set[str] = set()
    for n in names:
        if n in seen:
            issues.append(Issue(filename, 1, n, "Столбец повторяется в заголовке", structural=True))
        seen.add(n)
    missing = [c for c in required if c not in names]
    for c in missing:
        issues.append(Issue(filename, 1, c, "Отсутствует обязательный столбец", structural=True))
    unknown = [n for n in names if n not in required and n not in optional]
    if unknown:
        if allow_unknown_columns:
            issues.append(Issue(filename, 1, ", ".join(unknown),
                                "Неизвестные столбцы проигнорированы (режим подтверждён)",
                                Severity.WARNING))
        else:
            issues.append(Issue(filename, 1, ", ".join(unknown),
                                "Неизвестные столбцы. Они не будут использованы как настройки или команды; "
                                "чтобы игнорировать их, явно включите режим «игнорировать лишние столбцы»",
                                structural=True))
    if any(i.structural for i in issues):
        return None, unknown, 0

    rows: list[tuple[int, dict[str, str]]] = []
    record_no = 1
    try:
        for raw in reader:
            if not raw or all(c == "" for c in raw) and len(raw) <= 1:
                continue  # пустая строка файла — не запись
            record_no += 1
            if record_no - 1 > max_rows:
                issues.append(Issue(filename, None, None,
                                    f"Слишком много строк: допускается не более {max_rows}",
                                    structural=True))
                return None, unknown, record_no - 1
            if len(raw) != len(names):
                rows.append((record_no, {"__shape_error__": f"ожидается {len(names)} значений, получено {len(raw)}"}))
                continue
            rows.append((record_no, dict(zip(names, raw))))
    except csv.Error as exc:
        issues.append(Issue(filename, record_no + 1, None,
                            f"Ошибка разбора CSV (кавычки/переносы): {exc}", structural=True))
        return None, unknown, record_no - 1
    return rows, unknown, len(rows)


def _check_text(value: str, filename: str, row: int, fieldname: str, max_len: int,
                issues: list[Issue], required: bool = True) -> str | None:
    v = value.strip()
    if required and not v:
        issues.append(Issue(filename, row, fieldname, "Обязательное поле пусто"))
        return None
    if len(v) > max_len:
        issues.append(Issue(filename, row, fieldname, f"Значение длиннее {max_len} символов ({len(v)})"))
        return None
    if _CONTROL_RE.search(v):
        issues.append(Issue(filename, row, fieldname, "Значение содержит управляющие символы"))
        return None
    return v


def _parse_date(value: str) -> dt.date | None:
    v = value.strip()
    if not DATE_RE.match(v):
        return None
    try:
        return dt.date.fromisoformat(v)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# assets.csv
# ---------------------------------------------------------------------------


def parse_assets(content: bytes, filename: str = "assets.csv", *,
                 allow_unknown_columns: bool = False) -> AssetsResult:
    res = AssetsResult(sha256=sha256_hex(content))
    rows, unknown, n = _read_csv(content, filename, S.ASSET_COLUMNS, (), allow_unknown_columns,
                                 S.MAX_ASSET_ROWS, res.issues)
    res.unknown_columns = unknown
    res.counts.total_rows = n
    if rows is None:
        res.counts.rejected = n
        return res

    parsed: list[tuple[int, S.Asset]] = []
    for row_no, r in rows:
        if "__shape_error__" in r:
            res.issues.append(Issue(filename, row_no, None, "Неверное число значений: " + r["__shape_error__"]))
            res.counts.rejected += 1
            continue
        before = len(res.issues)
        aid = _check_text(r["asset_id"], filename, row_no, "asset_id", S.MAX_ASSET_ID_LEN, res.issues)
        name = _check_text(r["asset_name"], filename, row_no, "asset_name", S.MAX_ASSET_NAME_LEN, res.issues)
        crit_raw = r["criticality"].strip().lower()
        try:
            crit = S.Criticality(crit_raw)
        except ValueError:
            res.issues.append(Issue(filename, row_no, "criticality",
                                    f"Недопустимое значение «{crit_raw[:40]}»; ожидается critical, high, normal или unknown"))
            crit = None
        exp_raw = r["internet_exposed"].strip().lower()
        try:
            exp = S.Tri(exp_raw)
        except ValueError:
            res.issues.append(Issue(filename, row_no, "internet_exposed",
                                    f"Недопустимое значение «{exp_raw[:40]}»; ожидается true, false или unknown"))
            exp = None
        owner = _check_text(r["owner"], filename, row_no, "owner", S.MAX_OWNER_LEN, res.issues, required=False)
        if len(res.issues) > before:
            res.counts.rejected += 1
            continue
        if owner == "":
            res.issues.append(Issue(filename, row_no, "owner",
                                    f"Ответственный не указан: будет «{S.UNASSIGNED}»", Severity.WARNING))
        parsed.append((row_no, S.Asset(aid, name, crit, exp, owner)))  # type: ignore[arg-type]

    # Дубли asset_id — неоднозначность: отклоняются все строки с этим ID.
    by_id: dict[str, list[tuple[int, S.Asset]]] = {}
    for row_no, a in parsed:
        by_id.setdefault(a.asset_id, []).append((row_no, a))
    for aid, group in by_id.items():
        if len(group) > 1:
            lines = ", ".join(str(g[0]) for g in group)
            for row_no, _ in group:
                res.issues.append(Issue(filename, row_no, "asset_id",
                                        f"asset_id «{aid}» повторяется (записи {lines}); "
                                        "дубли систем не перезаписываются автоматически"))
            res.counts.rejected += len(group)
        else:
            res.assets[aid] = group[0][1]
            res.counts.accepted += 1
    return res


# ---------------------------------------------------------------------------
# findings.csv
# ---------------------------------------------------------------------------


def parse_findings(content: bytes, filename: str = "findings.csv", *,
                   known_asset_ids: set[str] | frozenset[str],
                   calc_date: dt.date,
                   allow_unknown_columns: bool = False) -> FindingsResult:
    res = FindingsResult(sha256=sha256_hex(content))
    rows, unknown, n = _read_csv(content, filename, S.FINDING_REQUIRED_COLUMNS, S.FINDING_OPTIONAL_COLUMNS,
                                 allow_unknown_columns, S.MAX_FINDING_ROWS, res.issues)
    res.unknown_columns = unknown
    res.counts.total_rows = n
    if rows is None:
        res.counts.rejected = n
        return res

    parsed: list[tuple[int, S.Finding]] = []
    for row_no, r in rows:
        if "__shape_error__" in r:
            res.issues.append(Issue(filename, row_no, None, "Неверное число значений: " + r["__shape_error__"]))
            res.counts.rejected += 1
            continue
        before = len(res.issues)
        aid = _check_text(r["asset_id"], filename, row_no, "asset_id", S.MAX_ASSET_ID_LEN, res.issues)
        if aid is not None and aid not in known_asset_ids:
            res.issues.append(Issue(filename, row_no, "asset_id",
                                    f"Система «{aid}» отсутствует в списке систем"))
        cve = _check_text(r["cve_id"], filename, row_no, "cve_id", S.MAX_CVE_LEN, res.issues)
        if cve is not None:
            cve = cve.upper()
            if not CVE_RE.match(cve):
                res.issues.append(Issue(filename, row_no, "cve_id",
                                        "Неверный формат: ожидается CVE-ГГГГ-NNNN (минимум четыре цифры)"))
        comp = _check_text(r["component"], filename, row_no, "component", S.MAX_COMPONENT_LEN, res.issues)

        score_raw = r["cvss_score"].strip()
        score: float | None = None
        if score_raw:
            if not CVSS_RE.match(score_raw):
                res.issues.append(Issue(filename, row_no, "cvss_score",
                                        f"«{score_raw[:20]}» не является числом от 0 до 10 (NaN/Infinity не допускаются)"))
            else:
                score = float(score_raw)
                if not (math.isfinite(score) and 0.0 <= score <= 10.0):
                    res.issues.append(Issue(filename, row_no, "cvss_score", "Балл CVSS вне диапазона 0–10"))
                    score = None
        ver_raw = r["cvss_version"].strip()
        version: str | None = ver_raw or None
        if version is not None and version not in CVSS_VERSIONS:
            res.issues.append(Issue(filename, row_no, "cvss_version",
                                    f"Недопустимая версия «{version[:20]}»; ожидается 3.0, 3.1 или 4.0"))
        if score_raw and version is None:
            res.issues.append(Issue(filename, row_no, "cvss_version", "Балл CVSS указан, но версия CVSS пуста"))

        first_seen = _parse_date(r["first_seen"])
        if first_seen is None:
            res.issues.append(Issue(filename, row_no, "first_seen", "Ожидается дата в формате ГГГГ-ММ-ДД"))
        elif first_seen > calc_date:
            res.issues.append(Issue(filename, row_no, "first_seen",
                                    f"Дата первого обнаружения {first_seen} позже даты расчёта {calc_date}"))
        fid = None
        if "finding_id" in r:
            fid = _check_text(r["finding_id"], filename, row_no, "finding_id", S.MAX_FINDING_ID_LEN,
                              res.issues, required=False) or None

        if len(res.issues) > before:
            res.counts.rejected += 1
            continue
        parsed.append((row_no, S.Finding(aid, cve, comp, score, version, first_seen, fid)))  # type: ignore[arg-type]

    # Полные дубли сворачиваются; конфликтующие значения по одному ключу — ошибка для всей группы.
    groups: dict[str, list[tuple[int, S.Finding]]] = {}
    for row_no, f in parsed:
        groups.setdefault(f.key, []).append((row_no, f))
    for key, group in groups.items():
        distinct = {f.raw_values() for _, f in group}
        if len(distinct) > 1:
            lines = ", ".join(str(g[0]) for g in group)
            for row_no, _ in group:
                res.issues.append(Issue(filename, row_no, None,
                                        f"Конфликт: находка {S.display_key(key)} встречается в записях {lines} "
                                        "с разными значениями; правило «последняя строка победила» не применяется"))
            res.counts.rejected += len(group)
            continue
        res.findings[key] = group[0][1]
        res.counts.accepted += 1
        if len(group) > 1:
            res.counts.duplicates += len(group) - 1
            res.issues.append(Issue(filename, group[1][0], None,
                                    f"Полный дубль записи {group[0][0]} свёрнут ({len(group) - 1} шт.)",
                                    Severity.WARNING))
    return res


# ---------------------------------------------------------------------------
# Справочник KEV/EPSS (JSON)
# ---------------------------------------------------------------------------

_DATASET_KINDS = ("synthetic", "public_snapshot")
_PROVENANCE = ("synthetic_assigned", "imported_full_catalog", "unverified")


def _reject_constant(name: str):
    raise ValueError(f"недопустимое числовое значение {name}")


def parse_reference(content: bytes, filename: str = "reference.json", *,
                    calc_date: dt.date) -> ReferenceResult:
    res = ReferenceResult(sha256=sha256_hex(content), raw=content)
    issues = res.issues

    def err(msg: str, fieldname: str | None = None, row: int | None = None) -> None:
        issues.append(Issue(filename, row, fieldname, msg, structural=True))

    if len(content) > S.MAX_FILE_BYTES:
        err(f"Файл больше допустимых {S.MAX_FILE_BYTES // (1024 * 1024)} МиБ")
        return res
    try:
        data = json.loads(content.decode("utf-8-sig"), parse_constant=_reject_constant)
    except UnicodeDecodeError:
        err("Неправильная кодировка: ожидается UTF-8")
        return res
    except ValueError as exc:
        err(f"Некорректный JSON: {exc}")
        return res
    if not isinstance(data, dict) or not isinstance(data.get("metadata"), dict) \
            or not isinstance(data.get("records"), list):
        err("Ожидается объект с полями «metadata» (объект) и «records» (список)")
        return res

    m = data["metadata"]
    required = ("schema_version", "dataset_kind", "retrieved_at", "as_of_date", "source_urls",
                "kev_catalog_complete", "status_provenance")
    for k in required:
        if k not in m:
            err("Отсутствует обязательное поле метаданных", f"metadata.{k}")
    if issues:
        return res

    if str(m["schema_version"]) != S.REFERENCE_SCHEMA_VERSION:
        err(f"Неподдерживаемая версия схемы «{m['schema_version']}»; ожидается {S.REFERENCE_SCHEMA_VERSION}",
            "metadata.schema_version")
    if m["dataset_kind"] not in _DATASET_KINDS:
        err("dataset_kind должен быть synthetic или public_snapshot", "metadata.dataset_kind")
    if m["status_provenance"] not in _PROVENANCE:
        err("status_provenance должен быть synthetic_assigned, imported_full_catalog или unverified",
            "metadata.status_provenance")
    if m["dataset_kind"] == "synthetic" and m["status_provenance"] == "imported_full_catalog":
        err("Синтетический набор не может быть помечен как импортированный из официального каталога",
            "metadata.status_provenance")
    retrieved_at = None
    if isinstance(m["retrieved_at"], str) and m["retrieved_at"].endswith("Z"):
        try:
            retrieved_at = dt.datetime.fromisoformat(m["retrieved_at"][:-1]).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            pass
    if retrieved_at is None:
        err("retrieved_at должен быть временем UTC вида 2026-11-20T08:00:00Z", "metadata.retrieved_at")
    as_of = _parse_date(m["as_of_date"]) if isinstance(m["as_of_date"], str) else None
    if as_of is None:
        err("as_of_date должен быть датой ГГГГ-ММ-ДД", "metadata.as_of_date")
    urls = m["source_urls"]
    if not isinstance(urls, list) or not all(isinstance(u, str) and len(u) <= 500 for u in urls):
        err("source_urls должен быть списком строк", "metadata.source_urls")
    if not isinstance(m["kev_catalog_complete"], bool):
        err("kev_catalog_complete должен быть true или false", "metadata.kev_catalog_complete")
    if issues:
        return res
    # Справочные даты позже даты расчёта — некорректный срез (подглядывание в будущее).
    if as_of > calc_date:
        err(f"Дата сведений справочника {as_of} позже даты расчёта {calc_date}: "
            "такой справочник нельзя использовать для этого среза", "metadata.as_of_date")
    if retrieved_at.date() > calc_date:
        err(f"Дата получения справочника {retrieved_at.date()} позже даты расчёта {calc_date}",
            "metadata.retrieved_at")
    if retrieved_at.date() < as_of:
        err("Дата получения справочника раньше даты сведений", "metadata.retrieved_at")
    if len(data["records"]) > S.MAX_REFERENCE_RECORDS:
        err(f"Слишком много записей: не более {S.MAX_REFERENCE_RECORDS}")
    if issues:
        return res

    meta = S.ReferenceMeta(
        schema_version=str(m["schema_version"]),
        dataset_kind=m["dataset_kind"],
        retrieved_at=retrieved_at,
        as_of_date=as_of,
        source_urls=tuple(urls),
        kev_catalog_complete=m["kev_catalog_complete"],
        status_provenance=m["status_provenance"],
        note=str(m.get("note", ""))[:1000],
    )

    records: dict[str, S.ReferenceRecord] = {}
    for idx, rec in enumerate(data["records"]):
        pos = idx + 1
        if not isinstance(rec, dict):
            err("Запись должна быть объектом", None, pos)
            continue
        cve = rec.get("cve_id")
        if not isinstance(cve, str) or not CVE_RE.match(cve.strip().upper()):
            err("Неверный cve_id", "cve_id", pos)
            continue
        cve = cve.strip().upper()
        if cve in records:
            err(f"{cve} встречается в справочнике повторно", "cve_id", pos)
            continue
        try:
            kev = S.Tri(str(rec.get("kev_status")).lower()) if isinstance(rec.get("kev_status"), (str, bool)) \
                else None
            if isinstance(rec.get("kev_status"), bool):
                kev = S.Tri.TRUE if rec["kev_status"] else S.Tri.FALSE
        except ValueError:
            kev = None
        if kev is None:
            err("kev_status должен быть true, false или unknown", "kev_status", pos)
            continue
        kda = rec.get("kev_date_added")
        kev_date = None
        if kda is not None:
            kev_date = _parse_date(kda) if isinstance(kda, str) else None
            if kev_date is None:
                err("kev_date_added должен быть датой ГГГГ-ММ-ДД или null", "kev_date_added", pos)
                continue
        p = rec.get("epss_probability")
        if p is not None and (isinstance(p, bool) or not isinstance(p, (int, float))
                              or not math.isfinite(p) or not 0.0 <= p <= 1.0):
            err("epss_probability должен быть числом от 0 до 1 или null", "epss_probability", pos)
            continue
        ed = rec.get("epss_date")
        epss_date = None
        if ed is not None:
            epss_date = _parse_date(ed) if isinstance(ed, str) else None
            if epss_date is None:
                err("epss_date должен быть датой ГГГГ-ММ-ДД или null", "epss_date", pos)
                continue
        url = rec.get("reference_url")
        if url is not None and (not isinstance(url, str) or len(url) > 500):
            err("reference_url должен быть строкой до 500 символов или null", "reference_url", pos)
            continue
        prov = rec.get("provenance")
        if prov is not None and prov not in _PROVENANCE:
            err("provenance записи имеет недопустимое значение", "provenance", pos)
            continue
        if meta.dataset_kind == "synthetic" and prov == "imported_full_catalog":
            err("Запись синтетического набора не может быть помечена как официальная", "provenance", pos)
            continue
        records[cve] = S.ReferenceRecord(cve, kev, kev_date, float(p) if p is not None else None,
                                         epss_date, url, prov)
    if not issues:
        res.reference = S.Reference(meta, records)
    return res


# ---------------------------------------------------------------------------
# Пакет целиком
# ---------------------------------------------------------------------------


def validate_bundle(
    assets_bytes: bytes,
    findings_bytes: bytes,
    reference_bytes: bytes,
    calc_date: dt.date,
    *,
    existing_asset_ids: set[str] | frozenset[str] = frozenset(),
    allow_unknown_columns: bool = False,
    assets_name: str = "assets.csv",
    findings_name: str = "findings.csv",
    reference_name: str = "reference.json",
) -> ImportResult:
    """Проверяет три входа. Ничего не сохраняет.

    Ссылка находки на систему допустима, если система есть в текущем assets.csv
    или уже сохранена в проекте (existing_asset_ids).
    """
    assets = parse_assets(assets_bytes, assets_name, allow_unknown_columns=allow_unknown_columns)
    known = set(existing_asset_ids) | set(assets.assets)
    findings = parse_findings(findings_bytes, findings_name, known_asset_ids=known, calc_date=calc_date,
                              allow_unknown_columns=allow_unknown_columns)
    reference = parse_reference(reference_bytes, reference_name, calc_date=calc_date)
    return ImportResult(assets, findings, reference, calc_date)
