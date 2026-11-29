"""Замер производительности: 1 подготовительный и N измеряемых запусков.

    python scripts/benchmark.py [--data data/load] [--date 2026-11-20] [--runs 5]

Измеряется только вычисление: проверка входов, построение плана и экспорт (CSV+JSON);
отдельно — тот же путь с сохранением в SQLite во временном каталоге. Установка
зависимостей и запуск интерфейса не входят в замер.
"""
from __future__ import annotations

import argparse
import datetime as dt
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

from whatfix.export import plan_csv, plan_json
from whatfix.importer import validate_bundle
from whatfix.plan import build_plan
from whatfix.storage import Project


def run_pure(a: bytes, f: bytes, r: bytes, calc: dt.date) -> int:
    res = validate_bundle(a, f, r, calc)
    assert res.can_commit, [i.message for i in res.errors][:5]
    plan = build_plan(res.assets.assets, res.findings.findings, res.reference.reference, calc)
    plan_csv(plan)
    plan_json(plan)
    return len(plan.items)


def run_stateful(a: bytes, f: bytes, r: bytes, calc: dt.date) -> int:
    with tempfile.TemporaryDirectory() as d:
        p = Project(Path(d), "bench")
        p.commit_import(validate_bundle(a, f, r, calc), role="benchmark")
        plan = p.plan(calc)
        plan_csv(plan)
        plan_json(plan, journal=[j.as_dict() for j in p.journal()])
        return len(plan.items)


def measure(fn, args, runs: int):
    fn(*args)  # подготовительный запуск
    times, n = [], 0
    for _ in range(runs):
        t0 = time.perf_counter()
        n = fn(*args)
        times.append(time.perf_counter() - t0)
    return n, times


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/load")
    ap.add_argument("--date", default="2026-11-20")
    ap.add_argument("--runs", type=int, default=5)
    a = ap.parse_args()
    d = Path(a.data)
    args = ((d / "assets.csv").read_bytes(), (d / "findings.csv").read_bytes(),
            (d / "reference.json").read_bytes(), dt.date.fromisoformat(a.date))
    print(f"Python {sys.version.split()[0]}; {platform.platform()}; "
          f"CPU: {platform.processor() or platform.machine()}")
    for name, fn in (("Проверка + план + экспорт (в памяти)", run_pure),
                     ("Проверка + импорт в SQLite + план + экспорт", run_stateful)):
        n, t = measure(fn, args, a.runs)
        print(f"{name}: находок {n}; запусков {len(t)}; медиана {statistics.median(t):.3f} с; "
              f"максимум {max(t):.3f} с; цель ≤ 60 с — {'выполнена' if max(t) <= 60 else 'НЕ выполнена'}")
        print("  все замеры, с: " + ", ".join(f"{x:.3f}" for x in t))


if __name__ == "__main__":
    main()
