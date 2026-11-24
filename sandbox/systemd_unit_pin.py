"""Systemd D-Bus observation with optional Unit.Ref and synchronous job proof.

The hold_ref=True path retains one connection/reference until post-stop
properties are captured. hold_ref=False is the comparison observer: it keeps a
connection for JobRemoved correlation but does not call Unit.Ref(). A pathname
or GetUnit() reply alone is not treated as an object-lifetime guarantee.
"""
from __future__ import annotations

import re
import time
from collections import deque
from collections.abc import Mapping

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
SERVICE_IFACE = SYSTEMD + ".Service"
DBUS_IFACE = "org.freedesktop.DBus"
PROPERTIES_IFACE = "org.freedesktop.DBus.Properties"


class SystemdUnitPinError(RuntimeError):
    """A systemd unit reference or stop job could not be verified."""


class SystemdUnitStartUncertain(SystemdUnitPinError):
    """StartUnit may have been sent, but its completion was not established."""

    outcome_uncertain = True

    def __init__(
        self, message: str, *, unit_name: str, manager_owner: str,
        job_path: str | None = None,
    ):
        super().__init__(message)
        self.unit_name = unit_name
        self.manager_owner = manager_owner
        self.job_path = job_path


class _BoundedSignalQueue(deque):
    """Bounded Jeepney queue which turns deque's silent eviction into failure."""

    def __init__(self, maxlen: int = 64):
        if type(maxlen) is not int or maxlen < 1:
            raise ValueError("signal queue maxlen must be a positive integer")
        super().__init__(maxlen=maxlen)
        self.overflowed = False

    def append(self, value) -> None:
        if len(self) >= self.maxlen:
            self.overflowed = True
            return
        super().append(value)


class SystemdUnitPin:
    """One system-bus connection observing one unit, optionally holding Unit.Ref()."""

    def __init__(
        self, unit_name: str, *, timeout: float = 10.0, hold_ref: bool = True,
        expected_owner: str | None = None,
    ):
        if not isinstance(unit_name, str) or re.fullmatch(r"frontier-run@run-[0-9a-f]{24}\.service", unit_name) is None:
            raise ValueError("unit_name must be a single-use FRONTIER run-template instance")
        if type(hold_ref) is not bool:
            raise ValueError("hold_ref must be an exact boolean")
        self.unit_name = unit_name
        self.timeout = timeout
        self.hold_ref = hold_ref
        self.expected_owner = expected_owner
        self.connection = open_dbus_connection(bus="SYSTEM")
        self.unit_path: str | None = None
        self.last_job_path: str | None = None
        self.last_job_removed: dict[str, str] | None = None
        self._referenced = False
        self._closed = False
        try:
            manager = DBusAddress(
                MANAGER_PATH, bus_name=SYSTEMD, interface=MANAGER_IFACE
            )
            bus = DBusAddress(
                "/org/freedesktop/DBus", bus_name=DBUS_IFACE, interface=DBUS_IFACE
            )
            owner = self._call(bus, "GetNameOwner", "s", (SYSTEMD,))
            if not owner.body or not isinstance(owner.body[0], str):
                raise SystemdUnitPinError("could not authenticate systemd D-Bus owner")
            if self.expected_owner is not None and owner.body[0] != self.expected_owner:
                raise SystemdUnitPinError("systemd D-Bus owner changed before Unit.Ref")
            self.expected_owner = owner.body[0]
            reply = self._call(manager, "GetUnit", "s", (unit_name,))
            path = reply.body[0]
            if (
                not isinstance(path, str)
                or not path.startswith("/org/freedesktop/systemd1/unit/")
                or path.endswith("/")
            ):
                raise SystemdUnitPinError("systemd returned an invalid Unit object path")
            self.unit_path = path
            if self.hold_ref:
                unit = DBusAddress(path, bus_name=SYSTEMD, interface=UNIT_IFACE)
                self._call(unit, "Ref")
                self._referenced = True
            owner_after = self._call(bus, "GetNameOwner", "s", (SYSTEMD,))
            if not owner_after.body or owner_after.body[0] != self.expected_owner:
                raise SystemdUnitPinError("systemd D-Bus owner changed while acquiring Unit.Ref")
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

    @classmethod
    def get_manager_owner(cls, *, timeout: float = 5.0) -> str:
        """Read systemd's current unique D-Bus owner before durable start intent."""
        connection = open_dbus_connection(bus="SYSTEM")
        bus = DBusAddress(
            "/org/freedesktop/DBus", bus_name=DBUS_IFACE, interface=DBUS_IFACE
        )
        try:
            reply = connection.send_and_get_reply(
                new_method_call(bus, "GetNameOwner", "s", (SYSTEMD,)),
                timeout=timeout,
            )
            if (
                reply.header.message_type == MessageType.error
                or not reply.body
                or not isinstance(reply.body[0], str)
                or re.fullmatch(r":[0-9]+\.[0-9]+", reply.body[0]) is None
            ):
                raise SystemdUnitPinError("systemd unique bus owner is unavailable")
            return reply.body[0]
        finally:
            connection.close()

    @classmethod
    def start_unit_and_wait(
        cls, unit_name: str, *, timeout: float = 15.0, mode: str = "replace",
        expected_owner: str | None = None,
    ) -> dict[str, str]:
        """Start one canonical run unit and correlate its exact JobRemoved.

        The signal match is installed before StartUnit. Jeepney may receive
        JobRemoved while waiting for StartUnit's method reply, so matching
        signals are buffered in a bounded deque and correlated only after the
        reply supplies the job object path. Buffer overflow is a hard failure.
        """
        if not isinstance(unit_name, str) or re.fullmatch(
            r"frontier-run@run-[0-9a-f]{24}\.service", unit_name
        ) is None:
            raise ValueError("unit_name must be a single-use FRONTIER run-template instance")
        if type(timeout) not in (int, float) or timeout <= 0:
            raise ValueError("start timeout must be positive")
        if mode not in {"replace", "fail", "isolate", "flush", "ignore-dependencies", "ignore-requirements"}:
            raise ValueError("unsupported systemd job mode")

        connection = open_dbus_connection(bus="SYSTEM")
        manager = DBusAddress(
            MANAGER_PATH, bus_name=SYSTEMD, interface=MANAGER_IFACE
        )
        bus = DBusAddress(
            "/org/freedesktop/DBus", bus_name=DBUS_IFACE, interface=DBUS_IFACE
        )
        rule = None
        subscribed = False
        matched = False
        primary_error: BaseException | None = None
        try:
            owner_reply = connection.send_and_get_reply(
                new_method_call(bus, "GetNameOwner", "s", (SYSTEMD,)),
                timeout=timeout,
            )
            if (
                owner_reply.header.message_type == MessageType.error
                or not owner_reply.body
                or not isinstance(owner_reply.body[0], str)
            ):
                raise SystemdUnitPinError("could not authenticate systemd D-Bus owner")
            expected_sender = owner_reply.body[0]
            if expected_owner is not None and expected_sender != expected_owner:
                raise SystemdUnitPinError("systemd D-Bus owner changed before StartUnit")
            rule = MatchRule(
                type="signal", sender=expected_sender, interface=MANAGER_IFACE,
                member="JobRemoved", path=MANAGER_PATH, arg2=unit_name,
            )
            signals = _BoundedSignalQueue(maxlen=64)
            with connection.filter(rule, queue=signals):
                add_reply = connection.send_and_get_reply(
                    new_method_call(bus, "AddMatch", "s", (rule.serialise(),)),
                    timeout=timeout,
                )
                if add_reply.header.message_type == MessageType.error:
                    raise DBusErrorResponse(add_reply)
                matched = True
                subscribe_reply = connection.send_and_get_reply(
                    new_method_call(manager, "Subscribe"), timeout=timeout
                )
                if subscribe_reply.header.message_type == MessageType.error:
                    raise DBusErrorResponse(subscribe_reply)
                subscribed = True
                try:
                    start_reply = connection.send_and_get_reply(
                        new_method_call(manager, "StartUnit", "ss", (unit_name, mode)),
                        timeout=timeout,
                    )
                except DBusErrorResponse:
                    # An explicit method error means systemd rejected the
                    # request; it is distinct from a lost reply after send.
                    raise
                except BaseException as exc:
                    raise SystemdUnitStartUncertain(
                        "StartUnit request was sent but its method reply was lost",
                        unit_name=unit_name,
                        manager_owner=expected_sender,
                    ) from exc
                if start_reply.header.message_type == MessageType.error:
                    raise DBusErrorResponse(start_reply)
                if not start_reply.body or not isinstance(start_reply.body[0], str):
                    raise SystemdUnitStartUncertain(
                        "StartUnit reply did not contain a job path",
                        unit_name=unit_name,
                        manager_owner=expected_sender,
                    )
                expected_job_path = start_reply.body[0]
                deadline = time.monotonic() + timeout
                while True:
                    if signals.overflowed:
                        raise SystemdUnitStartUncertain(
                            "JobRemoved pre-reply buffer overflowed; start result is unverified",
                            unit_name=unit_name,
                            manager_owner=expected_sender,
                            job_path=expected_job_path,
                        )
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise SystemdUnitStartUncertain(
                            "timed out waiting for matching StartUnit JobRemoved",
                            unit_name=unit_name,
                            manager_owner=expected_sender,
                            job_path=expected_job_path,
                        )
                    try:
                        message = (
                            signals.popleft() if signals
                            else connection.recv_until_filtered(signals, timeout=remaining)
                        )
                    except BaseException as exc:
                        raise SystemdUnitStartUncertain(
                            "StartUnit job observation was interrupted",
                            unit_name=unit_name,
                            manager_owner=expected_sender,
                            job_path=expected_job_path,
                        ) from exc
                    sender = message.header.fields.get(HeaderFields.sender)
                    body = message.body
                    if sender != expected_sender:
                        continue
                    if (
                        len(body) == 4
                        and body[1] == expected_job_path
                        and body[2] == unit_name
                    ):
                        result = body[3]
                        if result != "done":
                            raise SystemdUnitStartUncertain(
                                f"systemd start job completed with result {result!r}",
                                unit_name=unit_name,
                                manager_owner=expected_sender,
                                job_path=expected_job_path,
                            )
                        owner_after = connection.send_and_get_reply(
                            new_method_call(bus, "GetNameOwner", "s", (SYSTEMD,)),
                            timeout=max(0.1, min(timeout, remaining)),
                        )
                        if (
                            owner_after.header.message_type == MessageType.error
                            or not owner_after.body
                            or owner_after.body[0] != expected_sender
                        ):
                            raise SystemdUnitStartUncertain(
                                "systemd D-Bus owner changed while waiting for StartUnit",
                                unit_name=unit_name,
                                manager_owner=expected_sender,
                                job_path=expected_job_path,
                            )
                        return {
                            "sender": expected_sender,
                            "job_path": expected_job_path,
                            "unit_name": unit_name,
                            "result": result,
                        }
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            cleanup_errors: list[BaseException] = []
            if subscribed:
                try:
                    reply = connection.send_and_get_reply(
                        new_method_call(manager, "Unsubscribe"), timeout=timeout
                    )
                    if reply.header.message_type == MessageType.error:
                        raise DBusErrorResponse(reply)
                except BaseException as exc:
                    cleanup_errors.append(exc)
            if matched and rule is not None:
                try:
                    reply = connection.send_and_get_reply(
                        new_method_call(bus, "RemoveMatch", "s", (rule.serialise(),)),
                        timeout=timeout,
                    )
                    if reply.header.message_type == MessageType.error:
                        raise DBusErrorResponse(reply)
                except BaseException as exc:
                    cleanup_errors.append(exc)
            connection.close()
            if cleanup_errors and primary_error is None:
                raise SystemdUnitStartUncertain(
                    "systemd StartUnit observer cleanup failed; outcome requires reconciliation",
                    unit_name=unit_name,
                    manager_owner=expected_sender if "expected_sender" in locals() else "",
                    job_path=expected_job_path if "expected_job_path" in locals() else None,
                ) from cleanup_errors[0]

    def stop_and_wait(self, *, timeout: float | None = None) -> str:
        """Stop this exact invocation and require its own JobRemoved(done)."""
        if self._closed or not self.unit_path:
            raise SystemdUnitPinError("systemd Unit observer is not live")
        wait_seconds = self.timeout if timeout is None else timeout
        if type(wait_seconds) not in (int, float) or wait_seconds <= 0:
            raise ValueError("stop timeout must be positive")

        manager = DBusAddress(
            MANAGER_PATH, bus_name=SYSTEMD, interface=MANAGER_IFACE
        )
        bus = DBusAddress(
            "/org/freedesktop/DBus", bus_name=DBUS_IFACE, interface=DBUS_IFACE
        )
        owner_reply = self._call(bus, "GetNameOwner", "s", (SYSTEMD,))
        if (
            not owner_reply.body
            or not isinstance(owner_reply.body[0], str)
            or owner_reply.body[0] != self.expected_owner
        ):
            raise SystemdUnitPinError("systemd D-Bus owner changed before StopUnit")
        expected_sender = owner_reply.body[0]
        # The bus daemon pins this signal to the manager's unique owner. The
        # unit argument narrows the queue; job path is correlated after reply.
        rule = MatchRule(
            type="signal",
            sender=expected_sender,
            interface=MANAGER_IFACE,
            member="JobRemoved",
            path=MANAGER_PATH,
            arg2=self.unit_name,
        )
        signals = _BoundedSignalQueue(maxlen=64)
        deadline = time.monotonic() + wait_seconds
        subscribed = False
        matched = False
        primary_error: BaseException | None = None
        try:
            with self.connection.filter(rule, queue=signals):
                self._call(bus, "AddMatch", "s", (rule.serialise(),))
                matched = True
                try:
                    self._call(manager, "Subscribe")
                    subscribed = True
                    reply = self._call(manager, "StopUnit", "ss", (self.unit_name, "replace"))
                    if not reply.body or not isinstance(reply.body[0], str):
                        raise SystemdUnitPinError("StopUnit did not return a job object path")
                    expected_job_path = reply.body[0]
                    self.last_job_path = expected_job_path
                    while True:
                        if signals.overflowed:
                            raise SystemdUnitPinError(
                                "JobRemoved pre-reply buffer overflowed; stop result is unverified"
                            )
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise SystemdUnitPinError(
                                "timed out waiting for matching JobRemoved"
                            )
                        message = (
                            signals.popleft()
                            if signals
                            else self.connection.recv_until_filtered(
                                signals, timeout=remaining
                            )
                        )
                        sender = message.header.fields.get(HeaderFields.sender)
                        body = message.body
                        if sender != expected_sender:
                            continue
                        if (
                            len(body) == 4
                            and body[1] == expected_job_path
                            and body[2] == self.unit_name
                        ):
                            self.last_job_removed = {
                                "sender": str(sender),
                                "job_path": str(body[1]),
                                "unit_name": str(body[2]),
                                "result": str(body[3]),
                            }
                            if body[3] != "done":
                                raise SystemdUnitPinError(
                                    f"systemd stop job completed with result {body[3]!r}"
                                )
                            current_owner = self._call(
                                bus, "GetNameOwner", "s", (SYSTEMD,)
                            )
                            if (
                                not current_owner.body
                                or current_owner.body[0] != expected_sender
                            ):
                                raise SystemdUnitPinError(
                                    "systemd D-Bus owner changed while waiting for JobRemoved"
                                )
                            return body[3]
                except BaseException as exc:
                    primary_error = exc
                    raise
                finally:
                    cleanup_errors: list[BaseException] = []
                    if subscribed:
                        try:
                            self._call(manager, "Unsubscribe")
                        except BaseException as exc:
                            cleanup_errors.append(exc)
                    if matched:
                        try:
                            self._call(bus, "RemoveMatch", "s", (rule.serialise(),))
                        except BaseException as exc:
                            cleanup_errors.append(exc)
                    if cleanup_errors and primary_error is None:
                        raise SystemdUnitPinError(
                            "systemd StopUnit observer cleanup failed; result is not accepted"
                        ) from cleanup_errors[0]
        except BaseException:
            # Do not close this connection here: when hold_ref=True it remains
            # the only reference pin. The owning run handle closes it in its
            # finally/close_run path, which always releases Unit.Ref.
            raise

    def read_properties(
        self,
        names: tuple[str, ...],
        *,
        interfaces: Mapping[str, str] | None = None,
    ) -> dict[str, object]:
        """Read selected Unit properties through this observer's connection.

        For a no-Ref observer, UnknownObject after a completed job is preserved
        as an error by the caller; it is not converted into an empty property.
        """
        if self._closed or not self.unit_path:
            raise SystemdUnitPinError("systemd Unit observer is not live")
        if type(names) is not tuple or any(type(name) is not str or not name for name in names):
            raise ValueError("property names must be a tuple of non-empty strings")
        if interfaces is not None and not isinstance(interfaces, Mapping):
            raise ValueError("interfaces must be a property-to-interface mapping")
        interface_map = dict(interfaces or {})
        if any(
            type(name) is not str or name not in names
            or type(interface) is not str or not interface
            for name, interface in interface_map.items()
        ):
            raise ValueError("interface mapping must name requested properties and non-empty interfaces")
        bus = DBusAddress(
            "/org/freedesktop/DBus", bus_name=DBUS_IFACE, interface=DBUS_IFACE
        )
        owner_before = self._call(bus, "GetNameOwner", "s", (SYSTEMD,))
        if not owner_before.body or owner_before.body[0] != self.expected_owner:
            raise SystemdUnitPinError("systemd D-Bus owner changed before property observation")
        properties = DBusAddress(
            self.unit_path, bus_name=SYSTEMD, interface=PROPERTIES_IFACE
        )
        result: dict[str, object] = {}
        for name in names:
            interface = interface_map.get(name, UNIT_IFACE)
            reply = self._call(properties, "Get", "ss", (interface, name))
            if not reply.body:
                raise SystemdUnitPinError(f"systemd returned no value for Unit property {name}")
            value = reply.body[0]
            # Jeepney exposes D-Bus variants as a value-bearing wrapper. Keep
            # this tolerant of direct scalar decoding across supported versions.
            if hasattr(value, "value"):
                value = value.value
            elif isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], str):
                value = value[1]
            result[name] = value
        owner_after = self._call(bus, "GetNameOwner", "s", (SYSTEMD,))
        if not owner_after.body or owner_after.body[0] != self.expected_owner:
            raise SystemdUnitPinError("systemd D-Bus owner changed during property observation")
        return result

    @classmethod
    def is_loaded(
        cls, unit_name: str, *, timeout: float = 2.0,
        expected_owner: str | None = None,
    ) -> bool:
        """Return False only for explicit NoSuchUnit under the expected manager."""
        if not isinstance(unit_name, str) or re.fullmatch(
            r"frontier-run@run-[0-9a-f]{24}\.service", unit_name
        ) is None:
            raise ValueError("unit_name must be a single-use FRONTIER run-template instance")
        connection = open_dbus_connection(bus="SYSTEM")
        bus = DBusAddress(
            "/org/freedesktop/DBus", bus_name=DBUS_IFACE, interface=DBUS_IFACE
        )
        try:
            owner_before = connection.send_and_get_reply(
                new_method_call(bus, "GetNameOwner", "s", (SYSTEMD,)),
                timeout=timeout,
            )
            if (
                owner_before.header.message_type == MessageType.error
                or not owner_before.body
                or not isinstance(owner_before.body[0], str)
            ):
                raise SystemdUnitPinError("systemd manager owner is unavailable")
            owner = owner_before.body[0]
            if expected_owner is not None and owner != expected_owner:
                raise SystemdUnitPinError("systemd manager owner changed before GetUnit")
            manager = DBusAddress(
                MANAGER_PATH, bus_name=SYSTEMD, interface=MANAGER_IFACE
            )
            reply = connection.send_and_get_reply(
                new_method_call(manager, "GetUnit", "s", (unit_name,)),
                timeout=timeout,
            )
            loaded: bool
            if reply.header.message_type == MessageType.error:
                error_name = reply.header.fields.get(HeaderFields.error_name)
                if error_name == f"{SYSTEMD}.NoSuchUnit":
                    loaded = False
                else:
                    raise DBusErrorResponse(reply)
            else:
                if (
                    not reply.body
                    or not isinstance(reply.body[0], str)
                    or not reply.body[0].startswith("/org/freedesktop/systemd1/unit/")
                    or reply.body[0].endswith("/")
                ):
                    raise SystemdUnitPinError("systemd returned an invalid Unit object path")
                loaded = True
            owner_after = connection.send_and_get_reply(
                new_method_call(bus, "GetNameOwner", "s", (SYSTEMD,)),
                timeout=timeout,
            )
            if not owner_after.body or owner_after.body[0] != owner:
                raise SystemdUnitPinError("systemd manager owner changed during GetUnit")
            return loaded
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
