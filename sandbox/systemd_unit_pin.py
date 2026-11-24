"""Pinned systemd D-Bus unit references and synchronous job completion.

The connection is intentionally retained from Unit.Ref() until the caller has
captured post-stop properties and closed the run handle. A pathname or a
GetUnit() reply alone does not keep a systemd Unit object alive.
"""
from __future__ import annotations

import re
import time

from sandbox.systemd_job_events import (
    JobRemovedSignalError,
    StrictSignalDeque,
    validate_job_removed,
)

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

    def __init__(self, unit_name: str, *, timeout: float = 10.0, load_from_disk: bool = False):
        if not isinstance(unit_name, str) or re.fullmatch(r"frontier-run@run-[0-9a-f]{24}\.service", unit_name) is None:
            raise ValueError("unit_name must be a single-use FRONTIER run-template instance")
        self.unit_name = unit_name
        if type(load_from_disk) is not bool:
            raise ValueError("load_from_disk must be a boolean")
        self.timeout = timeout
        self.load_from_disk = load_from_disk
        self.connection = open_dbus_connection(bus="SYSTEM")
        self.systemd_owner: str | None = None
        self.unit_path: str | None = None
        self._referenced = False
        self._closed = False
        try:
            self.systemd_owner = self._get_systemd_owner()
            manager = DBusAddress(
                MANAGER_PATH, bus_name=self.systemd_owner, interface=MANAGER_IFACE
            )
            load_method = "LoadUnit" if load_from_disk else "GetUnit"
            reply = self._call(manager, load_method, "s", (unit_name,))
            if not reply.body:
                raise SystemdUnitPinError("systemd GetUnit returned no object path")
            path = reply.body[0]
            if (
                not isinstance(path, str)
                or not path.startswith("/org/freedesktop/systemd1/unit/")
                or path.endswith("/")
            ):
                raise SystemdUnitPinError("systemd returned an invalid Unit object path")
            self.unit_path = path
            unit = DBusAddress(path, bus_name=self.systemd_owner, interface=UNIT_IFACE)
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

    @staticmethod
    def _bus_address():
        return DBusAddress(
            "/org/freedesktop/DBus", bus_name=DBUS_IFACE, interface=DBUS_IFACE
        )

    def _get_systemd_owner(self) -> str:
        reply = self._call(self._bus_address(), "GetNameOwner", "s", (SYSTEMD,))
        if (
            not reply.body
            or type(reply.body[0]) is not str
            or not reply.body[0].startswith(":")
        ):
            raise SystemdUnitPinError("could not authenticate systemd's unique D-Bus owner")
        return reply.body[0]

    def _assert_systemd_owner(self) -> None:
        if self._get_systemd_owner() != self.systemd_owner:
            raise SystemdUnitPinError(
                "systemd D-Bus owner changed during the pinned unit lifecycle"
            )


    def start_and_wait(self, *, timeout: float | None = None) -> str:
        """Start the pre-loaded, referenced unit and wait for its exact start job."""
        if self._closed or not self._referenced or not self.unit_path or not self.systemd_owner:
            raise SystemdUnitPinError("systemd Unit reference is not live")
        if not self.load_from_disk:
            raise SystemdUnitPinError(
                "start_and_wait requires a Unit instance loaded before the start side effect"
            )
        wait_seconds = self.timeout if timeout is None else timeout
        if (
            type(wait_seconds) not in (int, float)
            or wait_seconds <= 0
            or not float(wait_seconds) < float("inf")
        ):
            raise ValueError("start timeout must be a positive finite number")
        self._assert_systemd_owner()
        manager = DBusAddress(
            MANAGER_PATH, bus_name=self.systemd_owner, interface=MANAGER_IFACE
        )
        bus = self._bus_address()
        rule = MatchRule(
            type="signal",
            sender=self.systemd_owner,
            interface=MANAGER_IFACE,
            member="JobRemoved",
            path=MANAGER_PATH,
        )
        rule.add_arg_condition(2, self.unit_name)
        deadline = time.monotonic() + float(wait_seconds)
        signals = StrictSignalDeque(capacity=32)
        with self.connection.filter(rule, queue=signals):
            self._call(bus, "AddMatch", "s", (rule.serialise(),))
            try:
                self._call(manager, "Subscribe")
                # "fail" prevents this unique run ID from replacing a conflicting
                # queued job; only this exact new start job can be accepted.
                reply = self._call(manager, "StartUnit", "ss", (self.unit_name, "fail"))
                if (
                    not reply.body
                    or type(reply.body[0]) is not str
                    or re.fullmatch(
                        r"/org/freedesktop/systemd1/job/[1-9][0-9]*", reply.body[0]
                    ) is None
                ):
                    raise SystemdUnitPinError("StartUnit did not return a canonical job object path")
                expected_job_path = reply.body[0]
                while True:
                    while signals:
                        message = signals.popleft()
                        sender = message.header.fields.get(HeaderFields.sender)
                        try:
                            event = validate_job_removed(
                                sender=sender,
                                body=message.body,
                                expected_sender=self.systemd_owner,
                                expected_unit=self.unit_name,
                                expected_job_path=expected_job_path,
                            )
                        except JobRemovedSignalError as exc:
                            raise SystemdUnitPinError(str(exc)) from exc
                        if event is None:
                            continue
                        self._assert_systemd_owner()
                        return event.result
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise SystemdUnitPinError("timed out waiting for matching StartUnit JobRemoved")
                    self.connection.recv_until_filtered(signals, timeout=remaining)
            finally:
                try:
                    self._call(manager, "Unsubscribe")
                finally:
                    self._call(bus, "RemoveMatch", "s", (rule.serialise(),))

    def stop_and_wait(self, *, timeout: float | None = None) -> str:
        """Stop the exact unit and require sender-pinned JobRemoved(done)."""
        if self._closed or not self._referenced or not self.unit_path or not self.systemd_owner:
            raise SystemdUnitPinError("systemd Unit reference is not live")
        wait_seconds = self.timeout if timeout is None else timeout
        if (
            type(wait_seconds) not in (int, float)
            or wait_seconds <= 0
            or not float(wait_seconds) < float("inf")
        ):
            raise ValueError("stop timeout must be a positive finite number")
        self._assert_systemd_owner()
        manager = DBusAddress(
            MANAGER_PATH, bus_name=self.systemd_owner, interface=MANAGER_IFACE
        )
        bus = self._bus_address()
        rule = MatchRule(
            type="signal",
            sender=self.systemd_owner,
            interface=MANAGER_IFACE,
            member="JobRemoved",
            path=MANAGER_PATH,
        )
        rule.add_arg_condition(2, self.unit_name)
        deadline = time.monotonic() + float(wait_seconds)
        signals = StrictSignalDeque(capacity=32)
        with self.connection.filter(rule, queue=signals):
            self._call(bus, "AddMatch", "s", (rule.serialise(),))
            try:
                self._call(manager, "Subscribe")
                reply = self._call(manager, "StopUnit", "ss", (self.unit_name, "replace"))
                if (
                    not reply.body
                    or type(reply.body[0]) is not str
                    or re.fullmatch(
                        r"/org/freedesktop/systemd1/job/[1-9][0-9]*", reply.body[0]
                    ) is None
                ):
                    raise SystemdUnitPinError("StopUnit did not return a canonical job object path")
                expected_job_path = reply.body[0]
                while True:
                    while signals:
                        message = signals.popleft()
                        sender = message.header.fields.get(HeaderFields.sender)
                        try:
                            event = validate_job_removed(
                                sender=sender,
                                body=message.body,
                                expected_sender=self.systemd_owner,
                                expected_unit=self.unit_name,
                                expected_job_path=expected_job_path,
                            )
                        except JobRemovedSignalError as exc:
                            raise SystemdUnitPinError(str(exc)) from exc
                        if event is None:
                            continue
                        self._assert_systemd_owner()
                        return event.result
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise SystemdUnitPinError("timed out waiting for matching JobRemoved")
                    self.connection.recv_until_filtered(signals, timeout=remaining)
            finally:
                try:
                    self._call(manager, "Unsubscribe")
                finally:
                    self._call(bus, "RemoveMatch", "s", (rule.serialise(),))

    @classmethod
    def is_loaded(cls, unit_name: str, *, timeout: float = 2.0) -> bool:
        """Query GetUnit; only exact NoSuchUnit proves the object is absent."""
        if not isinstance(unit_name, str) or re.fullmatch(
            r"frontier-run@run-[0-9a-f]{24}\.service", unit_name
        ) is None:
            raise ValueError("unit_name must be a single-use FRONTIER run-template instance")
        connection = open_dbus_connection(bus="SYSTEM")
        try:
            bus = DBusAddress(
                "/org/freedesktop/DBus", bus_name=DBUS_IFACE, interface=DBUS_IFACE
            )
            def call(address, method, signature="", body=()):
                reply = connection.send_and_get_reply(
                    new_method_call(address, method, signature, body),
                    timeout=timeout,
                )
                if reply.header.message_type == MessageType.error:
                    raise DBusErrorResponse(reply)
                return reply
            owner_reply = call(bus, "GetNameOwner", "s", (SYSTEMD,))
            if (
                not owner_reply.body
                or type(owner_reply.body[0]) is not str
                or not owner_reply.body[0].startswith(":")
            ):
                raise SystemdUnitPinError("could not authenticate systemd's unique D-Bus owner")
            owner = owner_reply.body[0]
            manager = DBusAddress(
                MANAGER_PATH, bus_name=owner, interface=MANAGER_IFACE
            )
            try:
                reply = call(manager, "GetUnit", "s", (unit_name,))
            except DBusErrorResponse as exc:
                error_name = exc.message.header.fields.get(HeaderFields.error_name)
                if error_name != f"{SYSTEMD}.NoSuchUnit":
                    raise
                if call(bus, "GetNameOwner", "s", (SYSTEMD,)).body[0] != owner:
                    raise SystemdUnitPinError(
                        "systemd D-Bus owner changed during NoSuchUnit observation"
                    )
                return False
            if (
                not reply.body
                or type(reply.body[0]) is not str
                or not reply.body[0].startswith("/org/freedesktop/systemd1/unit/")
                or reply.body[0].endswith("/")
            ):
                raise SystemdUnitPinError("systemd returned an invalid Unit object path")
            if call(bus, "GetNameOwner", "s", (SYSTEMD,)).body[0] != owner:
                raise SystemdUnitPinError("systemd D-Bus owner changed during GetUnit observation")
            return True
        finally:
            connection.close()

    def close(self) -> None:
        if self._closed:
            return
        try:
            if self._referenced and self.unit_path:
                unit = DBusAddress(
                    self.unit_path, bus_name=self.systemd_owner, interface=UNIT_IFACE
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
