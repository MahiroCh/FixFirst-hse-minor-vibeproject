"""Импорт: форматы, ошибки, дубли, конфликты, кодировка, лимиты, справочник."""

from __future__ import annotations

import json

import pytest

from conftest import D, SCEN, bundle, read
from whatfix import schemas as S
from whatfix.importer import parse_assets, parse_findings, parse_reference, validate_bundle

CALC = D(2026, 11, 20)
E = "s06_import_errors/"
KNOWN = {"e-1", "e-2"}


def msgs(issues):
    return " | ".join(f"{i.file}:{i.row}:{i.field}:{i.message}" for i in issues)


def test_full_duplicates_collapsed_with_count():
    r = parse_findings(read(E + "findings_dups.csv"), known_asset_ids=KNOWN, calc_date=CALC)
    c = r.counts
    assert (c.total_rows, c.accepted, c.duplicates, c.rejected) == (4, 2, 2, 0)
    assert c.balanced
    assert not [i for i in r.issues if i.severity == S.Severity.ERROR]


def test_conflict_rejects_whole_group_no_last_row_wins():
    r = parse_findings(read(E + "findings_conflict.csv"), known_asset_ids=KNOWN, calc_date=CALC)
    assert (r.counts.accepted, r.counts.rejected) == (1, 2)
    errs = [i for i in r.issues if i.severity == S.Severity.ERROR]
    assert {i.row for i in errs} == {2, 3}
    assert all("Конфликт" in i.message for i in errs)


def test_unknown_asset_reported_with_file_row_field():
    r = parse_findings(read(E + "findings_unknown_asset.csv"), "f.csv", known_asset_ids=KNOWN, calc_date=CALC)
    [err] = [i for i in r.issues if i.severity == S.Severity.ERROR]
    assert (err.file, err.row, err.field) == ("f.csv", 2, "asset_id")
    assert "ghost" in err.message
    assert r.counts.accepted == 1 and r.counts.rejected == 1


def test_reference_to_previously_saved_asset_is_allowed():
    res = validate_bundle(read(E + "assets.csv"), b"asset_id,cve_id,component,cvss_score,cvss_version,first_seen\n"
                          b"old-asset,CVE-2077-6001,c,1,3.1,2026-11-01\n", read(E + "reference.json"), CALC,
                          existing_asset_ids={"old-asset"})
    assert res.findings.counts.accepted == 1


def test_empty_file_is_structural_error():
    r = parse_findings(read(E + "empty.csv"), known_asset_ids=KNOWN, calc_date=CALC)
    assert r.issues[0].structural and "пуст" in r.issues[0].message


def test_header_only_file_is_valid_and_empty():
    r = parse_findings(read(E + "findings_header_only.csv"), known_asset_ids=KNOWN, calc_date=CALC)
    assert r.counts.total_rows == 0 and not r.issues


def test_wrong_encoding_is_structural_error():
    r = parse_findings(read(E + "findings_cp1251.csv"), known_asset_ids=KNOWN, calc_date=CALC)
    assert r.issues and r.issues[0].structural and "кодировка" in r.issues[0].message


def test_extra_columns_block_unless_confirmed():
    r = parse_assets(read(E + "assets_extra_columns.csv"))
    assert r.issues[0].structural and r.issues[0].field == "notes" and not r.assets
    r2 = parse_assets(read(E + "assets_extra_columns.csv"), allow_unknown_columns=True)
    assert len(r2.assets) == 2
    assert r2.issues[0].severity == S.Severity.WARNING
    # значение лишнего столбца не попало в данные
    assert all("rm -rf" not in repr(a) for a in r2.assets.values())


def test_duplicate_asset_ids_rejected_not_overwritten():
    r = parse_assets(read(E + "assets_dup_ids.csv"))
    assert set(r.assets) == {"e-2"}
    assert (r.counts.accepted, r.counts.rejected) == (1, 2)


def test_asset_bad_values():
    r = parse_assets(read(E + "assets_bad_values.csv"))
    fields = {(i.row, i.field) for i in r.issues if i.severity == S.Severity.ERROR}
    assert (2, "criticality") in fields and (2, "internet_exposed") in fields and (3, "asset_id") in fields
    assert set(r.assets) == {"e-2"}


def test_missing_owner_warns_and_becomes_unassigned():
    r = parse_assets(read("s07_owner_reimport/assets_v1.csv"))
    w = [i for i in r.issues if i.field == "owner"]
    assert w and w[0].severity == S.Severity.WARNING and S.UNASSIGNED in w[0].message


def test_finding_bad_values_each_reported():
    r = parse_findings(read(E + "findings_bad_values.csv"), known_asset_ids=KNOWN, calc_date=CALC)
    err = {(i.row, i.field) for i in r.issues if i.severity == S.Severity.ERROR}
    assert (2, "cve_id") in err
    assert (3, "cvss_score") in err  # NaN
    assert (4, "cvss_score") in err  # 11
    assert (5, "cvss_version") in err  # балл без версии
    assert (6, "cvss_version") in err  # 2.0
    assert (7, "first_seen") in err  # 2026-13-01
    assert (8, "first_seen") in err  # дата позже даты расчёта
    assert (9, "component") in err
    assert (10, "cvss_score") in err  # Infinity
    assert (11, "cvss_score") in err  # -1
    assert (13, None) in err  # неверное число значений
    assert r.counts.accepted == 1  # только «zero-ok»: CVSS 0 допустим
    [ok] = r.findings.values()
    assert ok.cvss_score == 0.0
    assert r.counts.balanced and r.counts.total_rows == 12


def test_missing_required_column_structural():
    r = parse_findings(read(E + "findings_missing_column.csv"), known_asset_ids=KNOWN, calc_date=CALC)
    assert any(i.structural and i.field == "first_seen" for i in r.issues)


def test_bom_quotes_and_newlines_parsed():
    r = parse_findings(read(E + "findings_bom_quotes.csv"), known_asset_ids=KNOWN, calc_date=CALC)
    assert r.counts.accepted == 2, msgs(r.issues)
    comps = sorted(f.component for f in r.findings.values())
    assert comps == ['comp, with comma "quoted"', "multi\nline component"]


def test_cve_case_and_whitespace_normalized_into_same_key():
    r = parse_findings(read(E + "findings_dups.csv"), known_asset_ids=KNOWN, calc_date=CALC)
    assert all(f.cve_id == f.cve_id.upper() for f in r.findings.values())


def test_file_size_limit():
    big = b"asset_id,asset_name,criticality,internet_exposed,owner\n" + b"x" * (S.MAX_FILE_BYTES + 1)
    r = parse_assets(big)
    assert r.issues[0].structural and "МиБ" in r.issues[0].message


def test_row_limits():
    head = "asset_id,cve_id,component,cvss_score,cvss_version,first_seen\n"
    body = "".join(f"e-1,CVE-2077-{i:05d},c,1,3.1,2026-11-01\n" for i in range(S.MAX_FINDING_ROWS + 1))
    r = parse_findings((head + body).encode(), known_asset_ids=KNOWN, calc_date=CALC)
    assert any(i.structural and "Слишком много строк" in i.message for i in r.issues)
    ahead = "asset_id,asset_name,criticality,internet_exposed,owner\n"
    abody = "".join(f"a{i},n,normal,false,o\n" for i in range(S.MAX_ASSET_ROWS + 1))
    ra = parse_assets((ahead + abody).encode())
    assert any(i.structural for i in ra.issues)


def test_long_field_rejected():
    r = parse_findings(read("s10_malicious_strings/findings_too_long.csv"), known_asset_ids={"m-1"}, calc_date=CALC)
    assert r.counts.rejected == 1 and "длиннее 200" in r.issues[0].message


def test_control_characters_rejected():
    data = "asset_id,asset_name,criticality,internet_exposed,owner\na\x01b,n,normal,false,o\n".encode()
    r = parse_assets(data)
    assert r.counts.rejected == 1 and "управляющие" in r.issues[0].message


def test_bundle_with_errors_cannot_commit_by_default_but_partial_possible():
    res = bundle("s06_import_errors", CALC, findings="findings_conflict.csv")
    assert not res.can_commit and res.can_commit_partial
    assert res.findings.counts.balanced


def test_bundle_with_structural_error_cannot_commit_partially():
    res = bundle("s06_import_errors", CALC, findings="findings_cp1251.csv")
    assert not res.can_commit and not res.can_commit_partial


# --- справочник ------------------------------------------------------------

def _ref(meta_over=None, records=None):
    meta = {"schema_version": "1", "dataset_kind": "synthetic", "retrieved_at": "2026-11-18T06:00:00Z",
            "as_of_date": "2026-11-18", "source_urls": [], "kev_catalog_complete": True,
            "status_provenance": "synthetic_assigned"}
    meta.update(meta_over or {})
    return json.dumps({"metadata": meta, "records": records or []}).encode()


def test_reference_from_future_rejected():
    r = parse_reference((SCEN / "s05_stale_reference/reference_future.json").read_bytes(), calc_date=CALC)
    assert r.reference is None and any("позже даты расчёта" in i.message for i in r.issues)


@pytest.mark.parametrize("over,fragment", [
    ({"schema_version": "9"}, "версия схемы"),
    ({"dataset_kind": "official"}, "dataset_kind"),
    ({"status_provenance": "imported_full_catalog"}, "Синтетический набор"),
    ({"retrieved_at": "2026-11-18 06:00"}, "UTC"),
    ({"as_of_date": "18.11.2026"}, "as_of_date"),
    ({"kev_catalog_complete": "yes"}, "kev_catalog_complete"),
    ({"retrieved_at": "2026-11-10T00:00:00Z"}, "раньше даты сведений"),
])
def test_reference_metadata_validation(over, fragment):
    r = parse_reference(_ref(over), calc_date=CALC)
    assert r.reference is None
    assert fragment in " ".join(i.message for i in r.issues)


def test_reference_rejects_nan_and_out_of_range_epss():
    raw = _ref().decode().replace('"records": []', '"records": [{"cve_id": "CVE-2077-0001", "kev_status": "false", "epss_probability": NaN}]')
    assert parse_reference(raw.encode(), calc_date=CALC).reference is None
    for bad in (1.5, -0.1, "0.5", True):
        r = parse_reference(_ref(records=[{"cve_id": "CVE-2077-0001", "kev_status": "false",
                                           "epss_probability": bad, "epss_date": "2026-11-18"}]), calc_date=CALC)
        assert r.reference is None, bad


def test_reference_epss_boundaries_accepted():
    r = parse_reference(_ref(records=[
        {"cve_id": "CVE-2077-0001", "kev_status": "false", "epss_probability": 0, "epss_date": "2026-11-18"},
        {"cve_id": "CVE-2077-0002", "kev_status": "false", "epss_probability": 1, "epss_date": "2026-11-18"},
    ]), calc_date=CALC)
    assert r.reference is not None
    assert r.reference.records["CVE-2077-0001"].epss_probability == 0.0


def test_reference_duplicate_cve_rejected():
    rec = {"cve_id": "CVE-2077-0001", "kev_status": "false"}
    r = parse_reference(_ref(records=[rec, rec]), calc_date=CALC)
    assert r.reference is None and "повторно" in r.issues[0].message


def test_reference_bad_json():
    assert parse_reference(b"{not json", calc_date=CALC).reference is None
    assert parse_reference(b"[]", calc_date=CALC).reference is None
