"""Запрет исходящей сети для процесса Python (используется при испытании автономности).

Подключается через PYTHONPATH=scripts/netguard. Любая попытка соединения или
DNS-запроса не к loopback-адресу блокируется и записывается в файл NETGUARD_LOG.
"""
import os
import socket

_LOG = os.environ.get("NETGUARD_LOG", "netguard.log")
_LOCAL = {"127.0.0.1", "::1", "localhost", "0.0.0.0", None}


def _record(what):
    with open(_LOG, "a", encoding="utf-8") as fh:
        fh.write(repr(what) + "\n")


_connect, _connect_ex, _gai = socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo


def _ok(address):
    return isinstance(address, (str, bytes)) or address[0] in _LOCAL


def connect(self, address):
    if not _ok(address):
        _record(("connect", address))
        raise OSError("netguard: исходящая сеть запрещена")
    return _connect(self, address)


def connect_ex(self, address):
    if not _ok(address):
        _record(("connect_ex", address))
        return 111
    return _connect_ex(self, address)


def getaddrinfo(host, *a, **k):
    if host not in _LOCAL:
        _record(("dns", host))
        raise socket.gaierror("netguard: DNS запрещён")
    return _gai(host, *a, **k)


socket.socket.connect = connect
socket.socket.connect_ex = connect_ex
socket.getaddrinfo = getaddrinfo
open(_LOG, "a").close()
