from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from jeepney import HeaderFields, MessageType

import sandbox.systemd_unit_pin as pinmod


class FakeConnection:
    def __init__(self):
        self.calls = []
        self.closed = False
        self.signal = SimpleNamespace(
            header=SimpleNamespace(fields={HeaderFields.sender: ":1.0"}),
            body=(7, "/org/freedesktop/systemd1/job/77", "frontier-run@run-" + "a" * 24 + ".service", "done"),
        )
        self.signals = []

    def send_and_get_reply(self, message, timeout=None):
        address, method, signature, body = message
        self.calls.append((address, method, signature, body))
        if method == "GetNameOwner":
            payload = (":1.0",)
        elif method == "GetUnit":
            if self.get_unit_error_name:
                return SimpleNamespace(
                    header=SimpleNamespace(
                        message_type=MessageType.error,
                        fields={HeaderFields.error_name: self.get_unit_error_name},
                    ),
                    body=(),
                )
            payload = ("/org/freedesktop/systemd1/unit/frontier_2drun_40run_2d" + "a" * 24 + "_2eservice",)
        elif method == "StopUnit":
            payload = ("/org/freedesktop/systemd1/job/77",)
        else:
            payload = ()
        return SimpleNamespace(header=SimpleNamespace(message_type=MessageType.method_return), body=payload)

    @contextmanager
    def filter(self, _rule):
        yield deque()

    def recv_until_filtered(self, _queue, timeout=None):
        return self.signals.pop(0) if self.signals else self.signal

    def close(self):
        self.closed = True


def install_fakes(monkeypatch):
    connection = FakeConnection()
    monkeypatch.setattr(pinmod, "open_dbus_connection", lambda bus: connection)
    monkeypatch.setattr(pinmod, "DBusAddress", lambda path, bus_name, interface: (path, bus_name, interface))
    monkeypatch.setattr(pinmod, "new_method_call", lambda address, method, signature="", body=(): (address, method, signature, body))
    monkeypatch.setattr(pinmod, "MatchRule", lambda **kwargs: SimpleNamespace(serialise=lambda: "type='signal',interface='org.freedesktop.systemd1.Manager',member='JobRemoved'"))
    return connection


def test_unit_ref_is_held_until_explicit_close(monkeypatch):
    connection = install_fakes(monkeypatch)
    unit = "frontier-run@run-" + "a" * 24 + ".service"
    pin = pinmod.SystemdUnitPin(unit)
    assert [call[1] for call in connection.calls] == ["GetUnit", "Ref"]
    assert pin.unit_path.startswith("/org/freedesktop/systemd1/unit/")
    pin.close()
    assert connection.calls[-1][1] == "Unref"
    assert connection.closed


def test_stop_waits_for_matching_job_removed_done(monkeypatch):
    connection = install_fakes(monkeypatch)
    unit = "frontier-run@run-" + "a" * 24 + ".service"
    connection.signal.body = (7, "/org/freedesktop/systemd1/job/77", unit, "done")
    pin = pinmod.SystemdUnitPin(unit)
    assert pin.stop_and_wait(timeout=2) == "done"
    names = [call[1] for call in connection.calls]
    assert names == ["GetUnit", "Ref", "GetNameOwner", "AddMatch", "Subscribe", "StopUnit", "Unsubscribe", "RemoveMatch"]
    pin.close()




def test_stop_ignores_job_removed_from_unexpected_bus_sender(monkeypatch):
    connection = install_fakes(monkeypatch)
    unit = "frontier-run@run-" + "a" * 24 + ".service"
    wrong = SimpleNamespace(
        header=SimpleNamespace(fields={HeaderFields.sender: ":1.99"}),
        body=(8, "/org/freedesktop/systemd1/job/77", unit, "done"),
    )
    right = SimpleNamespace(
        header=SimpleNamespace(fields={HeaderFields.sender: ":1.0"}),
        body=(7, "/org/freedesktop/systemd1/job/77", unit, "done"),
    )
    connection.signals = [wrong, right]
    pin = pinmod.SystemdUnitPin(unit)
    assert pin.stop_and_wait(timeout=2) == "done"
    pin.close()


def test_stop_rejects_non_done_job_result(monkeypatch):
    connection = install_fakes(monkeypatch)
    unit = "frontier-run@run-" + "a" * 24 + ".service"
    connection.signal.body = (7, "/org/freedesktop/systemd1/job/77", unit, "timeout")
    pin = pinmod.SystemdUnitPin(unit)
    with pytest.raises(pinmod.SystemdUnitPinError, match="timeout"):
        pin.stop_and_wait(timeout=2)
    pin.close()


def test_unit_name_path_traversal_rejected_before_bus_connect(monkeypatch):
    called = []
    monkeypatch.setattr(pinmod, "open_dbus_connection", lambda bus: called.append(bus))
    with pytest.raises(ValueError):
        pinmod.SystemdUnitPin("../attacker.service")
    assert called == []


def test_noncanonical_systemd_unit_name_rejected(monkeypatch):
    called = []
    monkeypatch.setattr(pinmod, "open_dbus_connection", lambda bus: called.append(bus))
    with pytest.raises(ValueError):
        pinmod.SystemdUnitPin("frontier-other.service")
    assert called == []



def test_is_loaded_reports_getunit_success(monkeypatch):
    connection = install_fakes(monkeypatch)
    unit = "frontier-run@run-" + "a" * 24 + ".service"
    assert pinmod.SystemdUnitPin.is_loaded(unit) is True
    assert [call[1] for call in connection.calls] == ["GetUnit"]


def test_is_loaded_reports_nosuchunit_after_gc(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.get_unit_error_name = "org.freedesktop.systemd1.NoSuchUnit"
    unit = "frontier-run@run-" + "a" * 24 + ".service"
    assert pinmod.SystemdUnitPin.is_loaded(unit) is False
