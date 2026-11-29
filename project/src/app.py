"""Локальный интерфейс Streamlit. Запуск: `whatfix ui` (слушает только 127.0.0.1).

Интерфейс — тонкая оболочка: вся логика в importer / plan / storage / export.
Пользовательские строки выводятся только как текст (таблицы, st.text или
экранированный markdown); небезопасный HTML не используется.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import re
from pathlib import Path

import pandas as pd
import streamlit as st

from whatfix import schemas as S
from whatfix.export import plan_csv, plan_json, utc_now_str
from whatfix.importer import validate_bundle
from whatfix.plan import Plan, PlanItem, cvss_only_ranking
from whatfix.storage import Project, StorageError

def _demo_dir():
    """Учебный набор: data/demo/ рядом с исходниками, иначе — данные установленного пакета whatfix.demo."""
    repo = Path(__file__).resolve().parent.parent / "data" / "demo"
    if repo.is_dir():
        return repo
    from importlib.resources import files
    return files("whatfix.demo")


DEMO_DIR = _demo_dir()
DEMO_DATE = dt.date(2026, 11, 20)
VIEW_LABELS = {
    "actionable": "Требуют действий",
    "all": "Все находки",
    "deferred": "Отсроченные",
    "resolved": "Заявлены исправленными",
}
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~$:])")


def esc(text: str) -> str:
    """Экранирует markdown-разметку в пользовательской строке."""
    return _MD_SPECIAL.sub(r"\\\1", str(text))


def show_error(exc: Exception) -> None:
    if isinstance(exc, StorageError):
        st.error(str(exc))
    else:  # не показываем traceback, пути и окружение
        st.error("Внутренняя ошибка при выполнении действия. Данные не изменены сверх уже подтверждённых шагов.")


# ---------------------------------------------------------------------------
# Каркас страницы
# ---------------------------------------------------------------------------

st.set_page_config(page_title="FixFirst", page_icon="🛠️", layout="wide")
st.title("FixFirst")
st.markdown("**Загрузите список проблем и получите понятный план: что исправить сначала, кому поручить и к какому сроку.**")
st.caption("Не проверяет системы и не устанавливает обновления.")

with st.sidebar:
    st.header("Параметры")
    project_name = st.text_input("Учебный проект", value=st.session_state.get("project_name", "default"),
                                 help="Строчные латинские буквы, цифры, «-», «_»")
    try:
        project = Project(name=project_name.strip())
        st.session_state["project_name"] = project_name.strip()
    except StorageError as exc:
        st.error(str(exc))
        st.stop()
    last = project.last_import()
    default_date = dt.date.fromisoformat(last["calc_date"]) if last else DEMO_DATE
    calc_date = st.date_input("Дата расчёта", value=st.session_state.get("calc_date", default_date),
                              format="YYYY-MM-DD",
                              help="Фиксированная дата: от неё считаются возраст справочника, сроки и просрочка")
    st.session_state["calc_date"] = calc_date
    role = st.text_input("Ваша роль (для журнала)", value=st.session_state.get("role", "Администратор"),
                         max_chars=100)
    st.session_state["role"] = role

tab_import, tab_queue, tab_cmp, tab_export, tab_journal, tab_reset = st.tabs(
    ["1. Импорт", "2. Очередь", "3. Сравнение с CVSS", "4. Экспорт", "5. Журнал", "Сброс"])


# ---------------------------------------------------------------------------
# Импорт
# ---------------------------------------------------------------------------

def issues_frame(issues) -> pd.DataFrame:
    return pd.DataFrame([{
        "Тип": "Ошибка" if i.severity == S.Severity.ERROR else "Предупреждение",
        "Файл": i.file, "Запись": i.row if i.row is not None else "—", "Поле": i.field or "—",
        "Причина": i.message,
    } for i in issues])


PREVIEW_ROWS = 200


def preview_csv(data: bytes) -> None:
    try:
        df = pd.read_csv(io.BytesIO(data), dtype=str, keep_default_na=False,
                         encoding="utf-8-sig", nrows=PREVIEW_ROWS + 1)
    except Exception:  # noqa: BLE001
        st.caption("Не удалось показать предпросмотр: ожидается CSV UTF-8 с заголовком.")
        return
    st.dataframe(df.head(PREVIEW_ROWS), hide_index=True, width="stretch")
    if len(df) > PREVIEW_ROWS:
        st.caption(f"Показаны первые {PREVIEW_ROWS} строк.")


def preview_reference(data: bytes) -> None:
    try:
        doc = json.loads(data.decode("utf-8-sig"))
        meta, records = doc["metadata"], doc["records"]
        if not isinstance(meta, dict) or not isinstance(records, list):
            raise ValueError("metadata/records")
    except Exception:  # noqa: BLE001
        st.caption("Не удалось показать предпросмотр: ожидается JSON с полями metadata и records.")
        return
    st.dataframe(pd.DataFrame([
        {"Поле": k, "Значение": ", ".join(v) if isinstance(v, list) else str(v)}
        for k, v in meta.items()]), hide_index=True, width="stretch")
    if records:
        st.dataframe(pd.DataFrame(records[:PREVIEW_ROWS]), hide_index=True, width="stretch")
        if len(records) > PREVIEW_ROWS:
            st.caption(f"Показаны первые {PREVIEW_ROWS} записей.")


def preview_bundle(files) -> None:
    st.caption(f"Системы — {esc(files[0][1])}")
    preview_csv(files[0][0])
    st.caption(f"Находки — {esc(files[1][1])}")
    preview_csv(files[1][0])
    st.caption(f"Справочник KEV/EPSS — {esc(files[2][1])}")
    preview_reference(files[2][0])


with tab_import:
    st.subheader("Загрузка данных")
    source = st.radio("Источник", ["Свои файлы", "Учебный набор (синтетический)"], horizontal=True)
    allow_unknown = st.checkbox("Игнорировать лишние столбцы CSV (они будут перечислены в отчёте)", value=False)
    files: tuple[tuple[bytes, str], ...] | None = None
    if source == "Свои файлы":
        c1, c2, c3 = st.columns(3)
        up_a = c1.file_uploader("assets.csv — список систем", type=["csv"], key="up_assets")
        up_f = c2.file_uploader("findings.csv — находки", type=["csv"], key="up_findings")
        up_r = c3.file_uploader("Справочник KEV/EPSS (JSON)", type=["json"], key="up_ref")
        if up_a and up_f and up_r:
            files = ((up_a.getvalue(), up_a.name), (up_f.getvalue(), up_f.name), (up_r.getvalue(), up_r.name))
        if up_a is not None or up_f is not None or up_r is not None:
            st.markdown("**Загруженные данные (предпросмотр)**")
        if up_a is not None:
            st.caption(f"Системы — {esc(up_a.name)}")
            preview_csv(up_a.getvalue())
        if up_f is not None:
            st.caption(f"Находки — {esc(up_f.name)}")
            preview_csv(up_f.getvalue())
        if up_r is not None:
            st.caption(f"Справочник KEV/EPSS — {esc(up_r.name)}")
            preview_reference(up_r.getvalue())
        st.caption("Формат: CSV UTF-8 (BOM допускается), разделитель — запятая; до 5 МиБ на файл. "
                   "Описание столбцов и примеры — в docs/README.md, раздел «Входные данные».")
    else:
        st.info("Вымышленная компания, вымышленные системы и CVE-подобные обозначения CVE-2077-*. "
                f"Рекомендуемая дата расчёта для набора — {DEMO_DATE}.")
        files = tuple(((DEMO_DIR / n).read_bytes(), n) for n in ("assets.csv", "findings.csv", "reference.json"))
        st.markdown("**Загруженные данные (предпросмотр)**")
        preview_bundle(files)

    if st.button("Проверить данные", type="primary", disabled=files is None):
        try:
            res = validate_bundle(files[0][0], files[1][0], files[2][0], calc_date,
                                  existing_asset_ids=project.asset_ids(), allow_unknown_columns=allow_unknown,
                                  assets_name=files[0][1][:100], findings_name=files[1][1][:100],
                                  reference_name=files[2][1][:100])
            st.session_state["import_result"] = res
        except Exception as exc:  # noqa: BLE001
            show_error(exc)

    res = st.session_state.get("import_result")
    if res is not None:
        if res.calc_date != calc_date:
            st.warning("Дата расчёта изменилась после проверки — проверьте данные заново.")
        st.markdown("**Отчёт о проверке**")
        summ = res.summary()
        st.dataframe(pd.DataFrame([
            {"Файл": "Системы", "Строк": summ["assets"]["total_rows"], "Принято": summ["assets"]["accepted"],
             "Дублей свёрнуто": summ["assets"]["duplicates_collapsed"], "Отклонено": summ["assets"]["rejected"]},
            {"Файл": "Находки", "Строк": summ["findings"]["total_rows"], "Принято": summ["findings"]["accepted"],
             "Дублей свёрнуто": summ["findings"]["duplicates_collapsed"], "Отклонено": summ["findings"]["rejected"]},
        ]), hide_index=True)
        if res.reference.reference is not None:
            m = res.reference.reference.meta
            st.caption(f"Справочник: {m.dataset_kind}, сведения на {m.as_of_date}, получен "
                       f"{m.retrieved_at:%Y-%m-%d %H:%M} UTC, записей {len(res.reference.reference.records)}, "
                       f"полный снимок KEV: {'да' if m.kev_catalog_complete else 'нет'}")
        if res.issues:
            st.dataframe(issues_frame(res.issues), hide_index=True, width="stretch")
        if res.can_commit:
            st.success("Ошибок нет. Можно сохранить импорт.")
            if st.button("Сохранить импорт", disabled=res.calc_date != calc_date):
                try:
                    project.commit_import(res, role=role)
                    st.session_state.pop("import_result", None)
                    st.success("Импорт сохранён. Откройте вкладку «Очередь».")
                except Exception as exc:  # noqa: BLE001
                    show_error(exc)
        elif res.can_commit_partial:
            st.error(f"Найдено ошибок: {len(res.errors)}. По умолчанию пакет не сохраняется.")
            fc = res.findings.counts
            consent = st.checkbox(
                f"Согласен на частичный импорт: находок будет принято {fc.accepted}, отклонено {fc.rejected}; "
                f"систем принято {res.assets.counts.accepted}, отклонено {res.assets.counts.rejected}")
            if st.button("Сохранить частично", disabled=not consent or res.calc_date != calc_date):
                try:
                    project.commit_import(res, role=role, allow_partial=True)
                    st.session_state.pop("import_result", None)
                    st.success("Частичный импорт сохранён.")
                except Exception as exc:  # noqa: BLE001
                    show_error(exc)
        else:
            st.error("Импорт невозможен: структурные ошибки или некорректный справочник. Исправьте файлы.")


# ---------------------------------------------------------------------------
# Загрузка плана
# ---------------------------------------------------------------------------

plan: Plan | None = None
plan_error: str | None = None
if project.has_data():
    try:
        plan = project.plan(calc_date)
    except StorageError as exc:
        plan_error = str(exc)


def no_plan() -> None:
    if plan_error:
        st.error(plan_error)
    else:
        st.info("Данных пока нет. Загрузите файлы на вкладке «Импорт».")


def item_label(i: PlanItem) -> str:
    return f"{i.priority.value} · {i.asset.asset_name[:40]} · {i.finding.cve_id} · {i.finding.component[:40]}"


def queue_frame(items: list[PlanItem], rank: dict[str, int]) -> pd.DataFrame:
    return pd.DataFrame([{
        "Место": rank[i.key],
        "Срочность": i.priority.value,
        "Система": i.asset.asset_name,
        "CVE": i.finding.cve_id,
        "Компонент": i.finding.component,
        "KEV": {"true": "да", "false": "нет", "unknown": "неизвестно"}[i.signals.kev.value],
        "Ответственный": i.tracking.assignee,
        "Срок": i.assigned_due.isoformat(),
        "Просрочено": "да" if i.overdue else "",
        "Состояние": S.STATE_LABELS[i.state],
        "Правило": i.decision.rule_id,
        "Нет данных": ", ".join(i.decision.data_gaps),
    } for i in items])


# ---------------------------------------------------------------------------
# Очередь и карточка
# ---------------------------------------------------------------------------

with tab_queue:
    if plan is None:
        no_plan()
    else:
        for w in plan.global_warnings:
            st.warning(esc(w))
        cnt = plan.counts()
        m1, m2, m3, m4, m5, m6 = st.columns(6)
        m1.metric("Всего находок", cnt["total"])
        m2.metric("P0 / P1", f'{cnt["by_priority"]["P0"]} / {cnt["by_priority"]["P1"]}')
        m3.metric("Требуют действий", cnt["actionable"])
        m4.metric("Просрочено", cnt["overdue_actionable"])
        m5.metric("Уточнить данные", cnt["needs_clarification"])
        m6.metric("Без ответственного", cnt["unassigned_actionable"])
        if not plan.fully_assigned:
            st.warning("План не полностью распределён: есть задачи без ответственного.")
        st.caption(f"Дата расчёта {plan.calc_date} · справочник на "
                   f"{plan.reference_status.as_of_date} (возраст {plan.reference_status.age_days} дн.)")

        view = st.radio("Представление", list(VIEW_LABELS), format_func=VIEW_LABELS.get, horizontal=True)
        with st.expander("Фильтры", expanded=False):
            fc1, fc2, fc3, fc4 = st.columns(4)
            f_prio = fc1.multiselect("Срочность", [p.value for p in S.Priority])
            f_owner = fc2.multiselect("Ответственный", sorted({i.tracking.assignee for i in plan.items}))
            f_asset = fc3.multiselect("Система", sorted({i.asset.asset_name for i in plan.items}))
            f_state = fc4.multiselect("Состояние", [s.value for s in S.State], format_func=lambda v: S.STATE_LABELS[S.State(v)])
            fc5, fc6 = st.columns(2)
            f_gaps = fc5.checkbox("Только с нехваткой данных")
            f_overdue = fc6.checkbox("Только просроченные")

        rank = {i.key: n for n, i in enumerate(plan.items, 1)}
        shown = [i for i in plan.view(view)
                 if (not f_prio or i.priority.value in f_prio)
                 and (not f_owner or i.tracking.assignee in f_owner)
                 and (not f_asset or i.asset.asset_name in f_asset)
                 and (not f_state or i.state.value in f_state)
                 and (not f_gaps or i.decision.needs_clarification)
                 and (not f_overdue or i.overdue)]
        shown_keys = {i.key for i in shown}
        hidden_urgent = sum(1 for i in plan.items if i.urgent and i.key not in shown_keys)
        hidden_urgent_act = sum(1 for i in plan.items if i.urgent and i.actionable and i.key not in shown_keys)
        msg = (f"Показано {len(shown)} из {len(plan.items)}. Скрыто срочных (P0/P1): {hidden_urgent}, "
               f"из них требующих действий: {hidden_urgent_act}.")
        (st.warning if hidden_urgent_act else st.caption)(msg)
        if shown:
            st.dataframe(queue_frame(shown, rank), hide_index=True, width="stretch")
        elif view == "actionable":
            st.info("В этом представлении нет записей. Это не означает, что рисков нет: проверьте другие "
                    "представления и счётчик скрытых срочных записей.")

        if shown:
            st.subheader("Карточка находки")
            key = st.selectbox("Находка", [i.key for i in shown],
                               format_func=lambda k: f"#{rank[k]} · " + item_label(next(i for i in shown if i.key == k)))
            item = next(i for i in shown if i.key == key)
            d = item.decision
            st.markdown(f"### {esc(S.PRIORITY_LABELS[d.priority])} · правило {d.rule_id}")
            if d.kev_confirmed:
                st.error("Подтверждённый KEV: известна реальная эксплуатация.")
            if d.needs_clarification:
                st.warning("Нужно уточнить данные: " + ", ".join(d.data_gaps) +
                           ". Срочность временно повышена.")
            st.markdown("**Почему такая срочность**")
            for r in d.reasons:
                st.markdown("- " + esc(r))
            for w in item.warnings:
                st.warning(esc(w))
            ca, cb = st.columns(2)
            with ca:
                st.markdown("**Исходные данные**")
                f, a, s = item.finding, item.asset, item.signals
                st.dataframe(pd.DataFrame([
                    ("Система", f"{a.asset_name} ({a.asset_id})"),
                    ("Важность (вход)", a.criticality.value),
                    ("Доступна из интернета (вход)", a.internet_exposed.value),
                    ("Владелец системы", a.owner or "—"),
                    ("CVE", f.cve_id), ("Компонент", f.component),
                    ("CVSS", "—" if f.cvss_score is None else f"{f.cvss_score} (v{f.cvss_version})"),
                    ("Первое обнаружение", f.first_seen.isoformat()),
                    ("Внешний ID", f.finding_id or "—"),
                    ("KEV в справочнике", s.kev_raw.value if s.kev_raw else "нет записи"),
                    ("EPSS в справочнике", "—" if s.epss_raw is None else f"{s.epss_raw} на {s.epss_date}"),
                    ("Происхождение статусов", s.provenance),
                ], columns=["Поле", "Значение"]), hide_index=True, width="stretch")
            with cb:
                st.markdown("**Для расчёта и сроки**")
                e = d.effective
                st.dataframe(pd.DataFrame([
                    ("KEV для расчёта", s.kev.value),
                    ("EPSS для расчёта", f"{e.epss}" + (" — нет данных, допущение" if e.epss_assumed else "")),
                    ("CVSS для расчёта", f"{e.cvss}" + (" — нет данных, допущение" if e.cvss_assumed else "")),
                    ("Важность для расчёта", e.criticality.value + (" — допущение" if e.criticality_assumed else "")),
                    ("Доступ извне для расчёта", ("да" if e.exposed else "нет") + (" — допущение" if e.exposed_assumed else "")),
                    ("Рекомендуемый срок", item.recommended_due.isoformat()),
                    ("Назначенный срок", item.assigned_due.isoformat()),
                    ("Осталось дней", str(item.days_left)),
                    ("Просрочено", "да" if item.overdue else "нет"),
                    ("Состояние", S.STATE_LABELS[item.state]),
                    ("Ответственный", item.tracking.assignee),
                ], columns=["Поле", "Значение"]), hide_index=True, width="stretch")

            st.markdown("**Действия**")
            act1, act2, act3 = st.columns(3)
            with act1.form(f"state_{key}"):
                st.markdown("Состояние")
                options = [S.State.OPEN, S.State.IN_PROGRESS, S.State.RESOLVED_REPORTED]
                new_state = st.selectbox("Новое состояние", options, format_func=lambda x: S.STATE_LABELS[x])
                reason = st.text_input("Комментарий (необязательно)", max_chars=1000)
                if st.form_submit_button("Изменить состояние"):
                    try:
                        project.set_state(key, new_state, role=role, reason=reason)
                        st.rerun()
                    except Exception as exc:  # noqa: BLE001
                        show_error(exc)
            with act2.form(f"assign_{key}"):
                st.markdown("Назначение")
                assignee = st.text_input("Ответственный (роль)", value=item.tracking.assignee, max_chars=200)
                reason_a = st.text_input("Причина (необязательно)", max_chars=1000)
                if st.form_submit_button("Назначить"):
                    try:
                        project.assign(key, assignee, role=role, reason=reason_a)
                        st.rerun()
                    except Exception as exc:  # noqa: BLE001
                        show_error(exc)
            with act3.form(f"defer_{key}"):
                st.markdown("Отсрочка (исходная срочность сохранится)")
                d_reason = st.text_area("Причина", max_chars=1000)
                d_appr = st.text_input("Кто согласовал (роль)", max_chars=100)
                d_date = st.date_input("Дата пересмотра", value=calc_date + dt.timedelta(days=14), format="YYYY-MM-DD")
                if st.form_submit_button("Отсрочить"):
                    try:
                        project.defer(key, reason=d_reason, approver_role=d_appr, review_date=d_date,
                                      calc_date=calc_date, role=role)
                        st.rerun()
                    except Exception as exc:  # noqa: BLE001
                        show_error(exc)

            hist = project.journal(key)
            if hist:
                st.markdown("**История находки**")
                st.dataframe(pd.DataFrame([{
                    "№": j.seq, "Время UTC": j.at_utc, "Действие": j.action, "Было": j.old_value or "",
                    "Стало": j.new_value or "", "Причина": j.reason or "", "Роль": j.actor_role,
                } for j in hist]), hide_index=True, width="stretch")

        st.divider()
        if st.button("Зафиксировать сроки на дату расчёта",
                     help="Назначенные сроки сокращаются до рекомендованных, если те раньше; позже не переносятся"):
            try:
                project.recompute(calc_date, role)
                st.rerun()
            except Exception as exc:  # noqa: BLE001
                show_error(exc)


# ---------------------------------------------------------------------------
# Сравнение с сортировкой по CVSS
# ---------------------------------------------------------------------------

with tab_cmp:
    if plan is None:
        no_plan()
    else:
        cv = cvss_only_ranking(plan)
        rows = []
        for n, i in enumerate(plan.items, 1):
            rows.append({"Место (политика)": n, "Место (только CVSS)": cv[i.key], "Сдвиг": cv[i.key] - n,
                         "Срочность": i.priority.value, "Правило": i.decision.rule_id,
                         "Система": i.asset.asset_name, "CVE": i.finding.cve_id,
                         "CVSS": i.finding.cvss_score, "KEV": i.signals.kev.value})
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")


# ---------------------------------------------------------------------------
# Экспорт
# ---------------------------------------------------------------------------

with tab_export:
    if plan is None:
        no_plan()
    else:
        st.markdown("Выгрузка всегда содержит **полный план без фильтров** на выбранную дату расчёта.")
        li = project.last_import()
        journal = [j.as_dict() for j in project.journal()]
        exported_at = utc_now_str()
        stamp = plan.calc_date.isoformat()
        st.download_button("Скачать план (CSV)", plan_csv(plan), file_name=f"plan_{stamp}.csv", mime="text/csv")
        st.download_button(
            "Скачать план и журнал (JSON)",
            plan_json(plan, input_hashes=li["hashes"] if li else {}, import_summary=li["summary"] if li else None,
                      journal=journal, exported_at=exported_at),
            file_name=f"plan_{stamp}.json", mime="application/json")
        st.caption("CSV: UTF-8 с BOM, ячейки, начинающиеся с = + - @, защищены апострофом. "
                   "JSON содержит исходные значения, объяснения, версию правил, хеши входов и журнал.")


# ---------------------------------------------------------------------------
# Журнал
# ---------------------------------------------------------------------------

with tab_journal:
    entries = project.journal()
    if not entries:
        st.info("Журнал пуст.")
    else:
        st.dataframe(pd.DataFrame([{
            "№": j.seq, "Время UTC": j.at_utc, "Находка": S.display_key(j.finding_key) if j.finding_key else "—",
            "Действие": j.action, "Было": j.old_value or "", "Стало": j.new_value or "",
            "Причина": j.reason or "", "Роль": j.actor_role,
        } for j in entries]), hide_index=True, width="stretch")
    imps = project.imports()
    if imps:
        st.markdown("**Импорты**")
        st.dataframe(pd.DataFrame([{
            "№": x["import_seq"], "Время UTC": x["at_utc"], "Дата расчёта": x["calc_date"],
            "Частичный": "да" if x["partial"] else "нет",
            "Находок принято": x["summary"]["findings"]["accepted"],
            "Отклонено": x["summary"]["findings"]["rejected"],
            "SHA-256 находок": x["summary"]["hashes"]["findings_sha256"][:16] + "…",
        } for x in imps]), hide_index=True, width="stretch")


# ---------------------------------------------------------------------------
# Сброс
# ---------------------------------------------------------------------------

with tab_reset:
    st.markdown("Сброс удаляет **только** сохранённое состояние текущего учебного проекта "
                "(системы, находки, решения, журнал). Загруженные исходные файлы не затрагиваются.")
    confirm = st.text_input(f"Для подтверждения введите имя проекта: {project.name}")
    sure = st.checkbox("Я понимаю, что действие необратимо")
    if st.button("Удалить состояние проекта", disabled=not sure):
        try:
            project.reset(confirm)
            for k in ("import_result",):
                st.session_state.pop(k, None)
            st.success("Состояние проекта удалено.")
            st.rerun()
        except Exception as exc:  # noqa: BLE001
            show_error(exc)
