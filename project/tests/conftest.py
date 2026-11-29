"""Общие фикстуры. Сеть запрещена во всех тестах: любая попытка исходящего
соединения не к loopback-адресу проваливает тест."""

from __future__ import annotations

import datetime as dt
import socket
from pathlib import Path

import pytest

from whatfix.importer import validate_bundle
from whatfix.plan import build_plan
from whatfix.storage import Project

ROOT = Path(__file__).resolve().parent.parent
SCEN = ROOT / "data" / "scenarios"
DEMO = ROOT / "data" / "demo"

NETWORK_ATTEMPTS: list = []


def _is_loopback(address) -> bool:
    if isinstance(address, (str, bytes)):  # AF_UNIX
        return True
    host = address[0]
    return host in ("127.0.0.1", "::1", "localhost")


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def guarded(self, address):
        if not _is_loopback(address):
            NETWORK_ATTEMPTS.append(address)
            raise AssertionError(f"Попытка сетевого соединения: {address!r}")
        return real_connect(self, address)

    def guarded_ex(self, address):
        if not _is_loopback(address):
            NETWORK_ATTEMPTS.append(address)
            raise AssertionError(f"Попытка сетевого соединения: {address!r}")
        return real_connect_ex(self, address)

    def no_dns(*a, **k):
        host = a[0] if a else k.get("host")
        if host not in (None, "localhost", "127.0.0.1", "::1"):
            NETWORK_ATTEMPTS.append(("dns", host))
            raise AssertionError(f"Попытка DNS-запроса: {host!r}")
        return real_getaddrinfo(*a, **k)

    real_getaddrinfo = socket.getaddrinfo
    monkeypatch.setattr(socket.socket, "connect", guarded)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_ex)
    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    yield


def read(rel: str) -> bytes:
    return (SCEN / rel).read_bytes()


def bundle(scenario: str, calc_date: dt.date, *, assets="assets.csv", findings="findings.csv",
           reference="reference.json", **kw):
    d = SCEN / scenario
    return validate_bundle((d / assets).read_bytes(), (d / findings).read_bytes(),
                           (d / reference).read_bytes(), calc_date, **kw)


def plan_for(scenario: str, calc_date: dt.date, **kw):
    res = bundle(scenario, calc_date, **kw)
    assert res.can_commit, [i.message for i in res.errors]
    return build_plan(res.assets.assets, res.findings.findings, res.reference.reference, calc_date)


@pytest.fixture
def project(tmp_path) -> Project:
    counter = iter(range(1, 10_000))
    return Project(tmp_path / "data", "test", clock=lambda: f"2026-11-20T10:00:{next(counter) % 60:02d}Z")


D = dt.date
