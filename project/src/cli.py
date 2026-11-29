"""Командная строка.

    whatfix plan --assets A --findings F --reference R --date ГГГГ-ММ-ДД [--out-csv X] [--out-json Y]
    whatfix ui [--port 8501] [--data-dir DIR]

Команда plan не хранит состояние и не обращается к сети: она читает три файла,
печатает отчёт о проверке и очередь, при необходимости записывает экспорт.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import subprocess
import sys
from pathlib import Path

from . import schemas as S
from .export import plan_csv, plan_json
from .importer import validate_bundle
from .plan import build_plan

PKG_DIR = Path(__file__).resolve().parent


def _date(s: str) -> dt.date:
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        raise argparse.ArgumentTypeError("ожидается дата ГГГГ-ММ-ДД")


def _read(path: str) -> bytes:
    p = Path(path)
    if p.stat().st_size > S.MAX_FILE_BYTES:
        # Не читаем в память больше лимита: отдаём заведомо слишком большой буфер-маркер.
        with p.open("rb") as fh:
            return fh.read(S.MAX_FILE_BYTES + 1)
    return p.read_bytes()


def _write_new(path: str, data: bytes, inputs: list[str]) -> None:
    out = Path(path).resolve()
    if any(out == Path(i).resolve() for i in inputs):
        raise SystemExit("Отказ: файл экспорта совпадает с входным файлом")
    out.write_bytes(data)


def cmd_plan(args: argparse.Namespace) -> int:
    res = validate_bundle(_read(args.assets), _read(args.findings), _read(args.reference), args.date,
                          allow_unknown_columns=args.allow_unknown_columns,
                          assets_name=Path(args.assets).name, findings_name=Path(args.findings).name,
                          reference_name=Path(args.reference).name)
    summ = res.summary()
    print(f"Дата расчёта: {args.date}")
    for kind in ("assets", "findings"):
        c = summ[kind]
        print(f"{kind}: строк {c['total_rows']}, принято {c['accepted']}, дублей свёрнуто "
              f"{c['duplicates_collapsed']}, отклонено {c['rejected']}, баланс {'OK' if c['balanced'] else 'НАРУШЕН'}")
    for i in res.issues:
        where = f"{i.file}" + (f", запись {i.row}" if i.row else "") + (f", поле {i.field}" if i.field else "")
        print(f"  [{'ОШИБКА' if i.severity == S.Severity.ERROR else 'предупреждение'}] {where}: {i.message}")
    if not res.can_commit:
        if not (args.allow_partial and res.can_commit_partial):
            print("План не построен: исправьте ошибки (или используйте --allow-partial для ошибок строк).")
            return 2
        print(f"ЧАСТИЧНЫЙ план по согласию: принято находок {res.findings.counts.accepted}, "
              f"отклонено {res.findings.counts.rejected}.")
    plan = build_plan(res.assets.assets, res.findings.findings, res.reference.reference, args.date)
    for w in plan.global_warnings:
        print("! " + w)
    print()
    print(f"{'#':>3} {'Сроч.':5} {'Прав.':5} {'Система':24} {'CVE':18} {'Срок':10} {'Ответственный'}")
    for n, i in enumerate(plan.items, 1):
        print(f"{n:>3} {i.priority.value:5} {i.decision.rule_id:5} {i.asset.asset_name[:24]:24} "
              f"{i.finding.cve_id:18} {i.assigned_due.isoformat():10} {i.tracking.assignee}"
              + ("  ПРОСРОЧЕНО" if i.overdue else ""))
    inputs = [args.assets, args.findings, args.reference]
    hashes = summ["hashes"]
    if args.out_csv:
        _write_new(args.out_csv, plan_csv(plan), inputs)
        print(f"CSV: {args.out_csv}")
    if args.out_json:
        _write_new(args.out_json, plan_json(plan, input_hashes=hashes, import_summary=summ), inputs)
        print(f"JSON: {args.out_json}")
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    env = dict(os.environ)
    if args.data_dir:
        env["WHATFIX_DATA_DIR"] = str(Path(args.data_dir).resolve())
    cmd = [
        sys.executable, "-m", "streamlit", "run", str(PKG_DIR / "app.py"),
        "--server.address", "127.0.0.1",
        "--server.port", str(args.port),
        "--server.headless", "true",
        "--browser.gatherUsageStats", "false",
        "--server.maxUploadSize", "6",
        "--global.developmentMode", "false",
        "--client.toolbarMode", "minimal",
        "--client.showErrorDetails", "none",
        "--server.fileWatcherType", "none",
    ]
    print(f"Откройте http://127.0.0.1:{args.port} (Ctrl+C — остановить)")
    return subprocess.call(cmd, env=env)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="whatfix", description="FixFirst: план исправлений уязвимостей")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan", help="построить план по трём файлам (без сохранения состояния)")
    p.add_argument("--assets", required=True)
    p.add_argument("--findings", required=True)
    p.add_argument("--reference", required=True)
    p.add_argument("--date", required=True, type=_date, help="дата расчёта ГГГГ-ММ-ДД")
    p.add_argument("--out-csv")
    p.add_argument("--out-json")
    p.add_argument("--allow-unknown-columns", action="store_true")
    p.add_argument("--allow-partial", action="store_true")
    p.set_defaults(func=cmd_plan)
    u = sub.add_parser("ui", help="запустить локальный интерфейс на 127.0.0.1")
    u.add_argument("--port", type=int, default=8501)
    u.add_argument("--data-dir")
    u.set_defaults(func=cmd_ui)
    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print(f"Файл не найден: {exc.filename}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
