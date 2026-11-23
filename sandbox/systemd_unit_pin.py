"""Pinned systemd D-Bus unit references and synchronous job completion.

The connection is intentionally retained from Unit.Ref() until the caller has
captured post-stop properties and closed the run handle. A pathname or a
GetUnit() reply alone does not keep a systemd Unit object alive.
"""
from __future__ import annotations

import re
import time

from jeepney import (
    DBusAddress,
    DBusErrorResponse,
    HeaderFields,
    MatchRule,
    MessageType,
    new_method_call,
)
from jeepney.io.blocking import open_dbus_connection


SYSTEMD = "org.freedesktop.systemd1"
MANAGER_PATH = "/org/freedesktop/systemd1"
MANAGER_IFACE = SYSTEMD + ".Manager"
UNIT_IFACE = SYSTEMD + ".Unit"
DBUS_IFACE = "org.freedesktop.DBus"


class SystemdUnitPinError(RuntimeError):
    """A systemd unit reference or stop job could not be verified."""


class SystemdUnitPin:
    """One live system-bus connection holding Unit.Ref() for one unit."""

    def __init__(self, unit_name: str, *, timeout: float = 10.0):
        if not isinstance(unit_name, str) or re.fullmatch(r"frontier-run@run-[0-9a-f]{24}\.service", unit_name) is None:
            raise ValueError("unit_name must be a single-use FRONTIER run-template instance")
        self.unit_name = unit_name
        self.timeout = timeout
        self.connection = open_dbus_connection(bus="SYSTEM")
        self.unit_path: str | None = None
        self._referenced = False
        self._closed = False
        try:
            manager = DBusAddress(
                MANAGER_PATH, bus_name=SYSTEMD, interface=MANAGER_IFACE
            )
            reply = self._call(manager, "GetUnit", "s", (unit_name,))
            path = reply.body[0]
            if (
                not isinstance(path, str)
                or not path.startswith("/org/freedesktop/systemd1/unit/")
                or path.endswith("/")
            ):
                raise SystemdUnitPinError("systemd returned an invalid Unit object path")
            self.unit_path = path
            unit = DBusAddress(path, bus_name=SYSTEMD, interface=UNIT_IFACE)
            self._call(unit, "Ref")
            self._referenced = True
        except Exception:
            self.close()
            raise

    def _call(self, address, method: str, signature: str = "", body=()):
        message = self.connection.send_and_get_reply(
            new_method_call(address, method, signature, body),
            timeout=self.timeout,
        )
        if message.header.message_type == MessageType.error:
            raise DBusErrorResponse(message)
        return message

    def stop_and_wait(self, *, timeout: float | None = None) -> str:
        """Stop the exact unit and wait for its matching JobRemoved(result=done)."""
        if self._closed or not self._referenced or not self.unit_path:
            raise SystemdUnitPinError("systemd Unit reference is not live")
        wait_seconds = self.timeout if timeout is None else timeout
        if type(wait_seconds) not in (int, float) or wait_seconds <= 0:
            raise ValueError("stop timeout must be positive")

        manager = DBusAddress(
            MANAGER_PATH, bus_name=SYSTEMD, interface=MANAGER_IFACE
        )
        bus = DBusAddress("/org/freedesktop/DBus", bus_name=DBUS_IFACE, interface=DBUS_IFACE)
        rule = MatchRule(
            type="signal",
            interface=MANAGER_IFACE,
            member="JobRemoved",
            path=MANAGER_PATH,
        )
        owner_reply = self._call(bus, "GetNameOwner", "s", (SYSTEMD,))
        if not owner_reply.body or not isinstance(owner_reply.body[0], str):
            raise SystemdUnitPinError("could not authenticate systemd D-Bus owner")
        expected_sender = owner_reply.body[0]
        deadline = time.monotonic() + wait_seconds
        with self.connection.filter(rule) as signals:
            self._call(bus, "AddMatch", "s", (rule.serialise(),))
            try:
                self._call(manager, "Subscribe")
                reply = self._call(manager, "StopUnit", "ss", (self.unit_name, "replace"))
                if not reply.body or not isinstance(reply.body[0], str):
                    raise SystemdUnitPinError("StopUnit did not return a job object path")
                expected_job_path = reply.body[0]
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise SystemdUnitPinError("timed out waiting for matching JobRemoved")
                    message = self.connection.recv_until_filtered(signals, timeout=remaining)
                    sender = message.header.fields.get(HeaderFields.sender)
                    if sender != expected_sender:
                        continue
                    body = message.body
                    if (
                        len(body) == 4
                        and body[1] == expected_job_path
                        and body[2] == self.unit_name
                    ):
                        if body[3] != "done":
                            raise SystemdUnitPinError(
                                f"systemd stop job completed with result {body[3]!r}"
                            )
                        return body[3]
            finally:
                try:
                    self._call(manager, "Unsubscribe")
                finally:
                    self._call(bus, "RemoveMatch", "s", (rule.serialise(),))

    @classmethod
    def is_loaded(cls, unit_name: str, *, timeout: float = 2.0) -> bool:
        """Query GetUnit without retaining a Unit.Ref; NoSuchUnit proves GC."""
        if not isinstance(unit_name, str) or re.fullmatch(
            r"frontier-run@run-[0-9a-f]{24}\.service", unit_name
        ) is None:
            raise ValueError("unit_name must be a single-use FRONTIER run-template instance")
        connection = open_dbus_connection(bus="SYSTEM")
        try:
            manager = DBusAddress(
                MANAGER_PATH, bus_name=SYSTEMD, interface=MANAGER_INTERFACE
            )
            reply = connection.send_and_get_reply(
                new_method_call(manager, "GetUnit", "s", (unit_name,)),
                timeout=timeout,
            )
            if reply.header.message_type == MessageType.error:
                error_name = reply.header.fields.get(HeaderFields.error_name)
                if error_name == f"{SYSTEMD}.NoSuchUnit":
                    return False
                raise DBusErrorResponse(reply)
            return bool(reply.body and isinstance(reply.body[0], str))
        finally:
            connection.close()

    def close(self) -> None:
        if self._closed:
            return
        try:
            if self._referenced and self.unit_path:
                unit = DBusAddress(
                    self.unit_path, bus_name=SYSTEMD, interface=UNIT_IFACE
                )
                try:
                    self._call(unit, "Unref")
                except Exception:
                    # Closing the bus connection releases the reference even
                    # if Unref cannot be acknowledged during daemon shutdown.
                    pass
        finally:
            self._referenced = False
            self._closed = True
            self.connection.close()

    def __enter__(self):
        if self._closed:
            raise SystemdUnitPinError("systemd Unit reference is closed")
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
