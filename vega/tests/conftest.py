"""VEGA unit tests cannot reach real network services."""

import socket
import sys

import pytest


@pytest.fixture(autouse=True)
def forbid_network(request, monkeypatch):
    if "local_net" in request.keywords:
        yield
        return

    original_connect = socket.socket.connect

    def reject(*args, **kwargs):
        caller = sys._getframe(1)
        if (
            caller.f_globals is vars(socket)
            and caller.f_code
            in {
                getattr(getattr(socket, name, None), "__code__", None)
                for name in ("socketpair", "_fallback_socketpair")
            }
            and len(args) == 2
            and args[1][0] in {"127.0.0.1", "::1"}
        ):
            return original_connect(*args, **kwargs)
        raise AssertionError("Real network access is forbidden in VEGA unit tests")

    monkeypatch.setattr(socket.socket, "connect", reject)
    yield
