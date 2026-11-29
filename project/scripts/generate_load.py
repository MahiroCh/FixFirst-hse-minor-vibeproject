"""Генерирует детерминированный нагрузочный набор: data/load/ (по умолчанию 1000 уникальных находок).

    python scripts/generate_load.py [--findings 1000] [--assets 200] [--out data/load] [--seed 2026]

Все системы, обозначения CVE-2077-* и статусы вымышлены.
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", type=int, default=1000)
    ap.add_argument("--assets", type=int, default=200)
    ap.add_argument("--out", default="data/load")
    ap.add_argument("--seed", type=int, default=2026)
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    assets = ["asset_id,asset_name,criticality,internet_exposed,owner"]
    for i in range(a.assets):
        assets.append(f"load-{i:04d},Система {i},{rnd.choice(['critical', 'high', 'normal', 'normal', 'unknown'])},"
                      f"{rnd.choice(['true', 'false', 'false', 'unknown'])},{rnd.choice(['Админ 1', 'Админ 2', 'Подрядчик', ''])}")
    n_cve = max(1, a.findings // 3)
    findings = ["asset_id,cve_id,component,cvss_score,cvss_version,first_seen,finding_id"]
    seen = set()
    while len(findings) - 1 < a.findings:
        asset = f"load-{rnd.randrange(a.assets):04d}"
        cve = f"CVE-2077-{10000 + rnd.randrange(n_cve)}"
        comp = f"component-{rnd.randrange(20)}"
        if (asset, cve, comp) in seen:
            continue
        seen.add((asset, cve, comp))
        score = rnd.choice(["", "2.1", "4.3", "5.5", "6.8", "7.0", "7.5", "8.8", "9.1", "9.8", "10.0"])
        findings.append(f"{asset},{cve},{comp},{score},{'3.1' if score else ''},"
                        f"2026-{rnd.randint(6, 11):02d}-{rnd.randint(1, 19):02d},LOAD-{len(findings):05d}")
    records = []
    for c in range(n_cve):
        if rnd.random() < 0.85:
            p = rnd.choice([None, 0.0003, 0.002, 0.009, 0.01, 0.04, 0.1, 0.3, 0.9])
            records.append({"cve_id": f"CVE-2077-{10000 + c}",
                            "kev_status": rnd.choices(["true", "false", "unknown"], [5, 90, 5])[0],
                            "kev_date_added": None, "epss_probability": p,
                            "epss_date": "2026-11-18" if p is not None else None, "reference_url": None})
    ref = {"metadata": {"schema_version": "1", "dataset_kind": "synthetic", "retrieved_at": "2026-11-18T06:00:00Z",
                        "as_of_date": "2026-11-18", "source_urls": [], "kev_catalog_complete": True,
                        "status_provenance": "synthetic_assigned",
                        "note": f"Нагрузочный синтетический набор, seed={a.seed}"},
           "records": records}
    (out / "assets.csv").write_text("\n".join(assets) + "\n", encoding="utf-8")
    (out / "findings.csv").write_text("\n".join(findings) + "\n", encoding="utf-8")
    (out / "reference.json").write_text(json.dumps(ref, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"{out}: систем {a.assets}, находок {a.findings}, записей справочника {len(records)}")


if __name__ == "__main__":
    main()
