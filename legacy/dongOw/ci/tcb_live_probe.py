from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import platform
import pwd
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import asdict, replace
from pathlib import Path

from jeepney import DBusAddress, MatchRule, MessageType, new_method_call
from jeepney.bus_messages import message_bus
from jeepney.io.blocking import open_dbus_connection

from sandbox.execution_backend import SandboxExecutionBackend
from sandbox.tcb_post_stop import Pre, Post, classify
from sandbox.unit_lease_journal import LeaseReuseError, UnitLeaseJournal

SD = "org.freedesktop.systemd1"
MANAGER_PATH = "/org/freedesktop/systemd1"
MANAGER_IFACE = SD + ".Manager"
UNIT_IFACE = SD + ".Unit"
PROPERTIES_IFACE = "org.freedesktop.DBus.Properties"


class DBusCallError(RuntimeError):
    pass


def dbus_call(conn, address, method, signature="", body=(), timeout=8):
    reply = conn.send_and_get_reply(new_method_call(address, method, signature, body), timeout=timeout)
    if reply.header.message_type == MessageType.error:
        raise DBusCallError(f"{method}: {reply.body!r} {reply.header.fields!r}")
    return reply.body


def unwrap_variant(value):
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], str):
        return value[1]
    return value


def manager_address():
    return DBusAddress(MANAGER_PATH, bus_name=SD, interface=MANAGER_IFACE)


def property_value(conn, path, interface, name):
    address = DBusAddress(path, bus_name=SD, interface=PROPERTIES_IFACE)
    return unwrap_variant(dbus_call(conn, address, "Get", "ss", (interface, name))[0])


def invocation_text(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (bytearray, list, tuple)):
        try:
            return bytes(value).hex()
        except (TypeError, ValueError):
            return str(value)
    return str(value) if value is not None else None


def get_unit_path(conn, unit):
    return dbus_call(conn, manager_address(), "GetUnit", "s", (unit,))[0]


def start_transient(unit):
    result = subprocess.run(
        ["systemd-run", f"--unit={unit}", "--property=CollectMode=inactive-or-failed",
         "/usr/bin/sleep", "120"],
        capture_output=True, text=True, timeout=20,
    )
    if result.returncode:
        raise RuntimeError(f"systemd-run failed rc={result.returncode}: {result.stderr}")
    return {"stdout": result.stdout.strip(), "stderr": result.stderr.strip()}


def wait_active(conn, unit, timeout=10):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        path = get_unit_path(conn, unit)
        state = property_value(conn, path, UNIT_IFACE, "ActiveState")
        last = {"path": path, "active_state": state}
        if state == "active":
            return path
        time.sleep(0.05)
    raise TimeoutError(f"unit did not become active: {last}")


def snapshot(conn, unit, path):
    cg = property_value(conn, path, SD + ".Service", "ControlGroup")
    if not isinstance(cg, str) or (cg and (not cg.startswith("/") or ".." in Path(cg).parts)):
        raise RuntimeError(f"unsafe ControlGroup value: {cg!r}")
    try:
        restarts = int(property_value(conn, path, SD + ".Service", "NRestarts"))
    except Exception:
        restarts = None
    return {
        "unit": unit, "path": path,
        "invocation_id": invocation_text(property_value(conn, path, UNIT_IFACE, "InvocationID")),
        "n_restarts": restarts,
        "active_state": property_value(conn, path, UNIT_IFACE, "ActiveState"),
        "control_group": cg,
    }


def open_cgroup(data):
    if not data["control_group"]:
        raise RuntimeError("systemd did not expose a ControlGroup path while the unit was active")
    path = os.path.join("/sys/fs/cgroup", data["control_group"].lstrip("/"))
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    st = os.fstat(fd)
    control_fds = {}
    for name in ("cgroup.events", "cgroup.procs", "pids.current"):
        try:
            control_fds[name] = os.open(name, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0), dir_fd=fd)
        except OSError as exc:
            control_fds[name] = None
    return fd, path, {"dev": st.st_dev, "ino": st.st_ino}, control_fds


def read_open_fd(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = []
    while True:
        part = os.read(fd, 4096)
        if not part:
            break
        chunks.append(part)
    return b"".join(chunks).decode("ascii")


def cgroup_observation(fd, control_fds):
    try:
        fd_ino = os.fstat(fd).st_ino
    except OSError as exc:
        return {"fd_state": "dead", "fd_ino": None, "procs_empty": None,
                "pids_current": None, "error": repr(exc)}
    if any(control_fds.get(name) is None for name in ("cgroup.events", "cgroup.procs", "pids.current")):
        return {"fd_state": "unknown", "fd_ino": fd_ino, "procs_empty": None,
                "pids_current": None, "error": "one or more cgroup control FDs unavailable before stop"}
    values, errors = {}, {}
    for name, control_fd in control_fds.items():
        try:
            values[name] = read_open_fd(control_fd)
        except OSError as exc:
            errors[name] = {"errno": exc.errno, "error": repr(exc)}
    if errors:
        detached = (
            len(errors) == 3
            and all(item["errno"] in (errno.ENODEV, errno.ENOENT) for item in errors.values())
        )
        return {"fd_state": "detached" if detached else "unknown",
                "fd_ino": fd_ino, "procs_empty": None, "pids_current": None,
                "control_fd_errors": errors}
    events = dict(line.split() for line in values["cgroup.events"].splitlines())
    procs = values["cgroup.procs"].split()
    pids_current = int(values["pids.current"].strip())
    if events.get("populated") == "1":
        state = "populated"
    elif events.get("populated") == "0" and not procs and pids_current == 0:
        state = "empty"
    else:
        state = "unknown"
    return {"fd_state": state, "fd_ino": fd_ino, "procs_empty": not procs,
            "pids_current": pids_current, "events": events, "procs": procs}


def path_observation(path, pre_identity):
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return "absent", None
    identity = {"dev": st.st_dev, "ino": st.st_ino}
    return ("same_ino" if identity == pre_identity else "other_ino"), identity


def stop_and_wait(conn, unit, timeout=30):
    rule = MatchRule(type="signal", interface=MANAGER_IFACE,
                     member="JobRemoved", path=MANAGER_PATH)
    conn.send_and_get_reply(message_bus.AddMatch(rule), timeout=5)
    dbus_call(conn, manager_address(), "Subscribe")
    try:
        with conn.filter(rule) as matches:
            job_path = dbus_call(conn, manager_address(), "StopUnit", "ss", (unit, "replace"))[0]
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                msg = conn.recv_until_filtered(matches, timeout=max(0.1, deadline - time.monotonic()))
                if len(msg.body) >= 4 and msg.body[1] == job_path:
                    return {"job_path": job_path, "job_result": msg.body[3],
                            "unit": msg.body[2], "job_id": msg.body[0]}
            raise TimeoutError(f"JobRemoved not received for {job_path}")
    finally:
        try:
            dbus_call(conn, manager_address(), "Unsubscribe")
        except Exception:
            pass
        try:
            conn.send_and_get_reply(message_bus.RemoveMatch(rule), timeout=5)
        except Exception:
            pass


def wait_unloaded(conn, unit, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            get_unit_path(conn, unit)
        except DBusCallError as exc:
            return False, str(exc)
        time.sleep(0.05)
    return True, None


def run_stop_probe(label, hold_ref):
    unit = f"frontier-{label.lower()}-{uuid.uuid4().hex[:10]}.service"
    conn = open_dbus_connection(bus="SYSTEM")
    fd = None
    ref_held = False
    try:
        start_info = start_transient(unit)
        unit_path = wait_active(conn, unit)
        before = snapshot(conn, unit, unit_path)
        fd, cgroup_path, pre_identity, control_fds = open_cgroup(before)
        if hold_ref:
            dbus_call(conn, DBusAddress(unit_path, bus_name=SD, interface=UNIT_IFACE), "Ref")
            ref_held = True
        job = stop_and_wait(conn, unit)
        loaded, gc_error = wait_unloaded(conn, unit, timeout=1 if hold_ref else 5)
        after_path = get_unit_path(conn, unit) if loaded else None
        try:
            after = snapshot(conn, unit, after_path) if after_path else None
        except Exception as exc:
            after = {"error": repr(exc)}
        fd_obs = cgroup_observation(fd, control_fds)
        path_state, post_identity = path_observation(cgroup_path, pre_identity)
        post = Post(
            job_result=job.get("job_result"), unit_loaded=loaded,
            active_state=(after or {}).get("active_state"),
            invocation_id=(after or {}).get("invocation_id"),
            n_restarts=(after or {}).get("n_restarts"),
            fd_state=fd_obs["fd_state"], procs_empty=fd_obs["procs_empty"],
            pids_current=fd_obs["pids_current"], path_state=path_state,
            fd_ino=fd_obs["fd_ino"],
        )
        pre = Pre(unit, before["invocation_id"], cgroup_path, pre_identity["ino"],
                  before["n_restarts"], False, False)
        model_pre = replace(pre, name_single_use=True, wal_sealed=True)
        return {
            "unit": unit, "start": start_info,
            "pre": {**before, "cgroup_identity": pre_identity},
            "job": job, "unit_loaded_after_stop": loaded, "gc_error": gc_error,
            "post": {**asdict(post), "fd_observation": fd_obs, "path_identity": post_identity},
            "actual_classifier_verdict": classify(pre, post).value,
            "counterfactual_if_lease_and_wal_were_enforced": classify(model_pre, post).value,
            "unit_after_stop": after, "unit_path_after_stop": after_path,
        }
    finally:
        if ref_held:
            try:
                path = get_unit_path(conn, unit)
                dbus_call(conn, DBusAddress(path, bus_name=SD, interface=UNIT_IFACE), "Unref")
            except Exception:
                pass
        if fd is not None:
            for control_fd in locals().get("control_fds", {}).values():
                if control_fd is not None:
                    try: os.close(control_fd)
                    except OSError: pass
            os.close(fd)
        try:
            subprocess.run(["systemctl", "stop", unit], capture_output=True, text=True, timeout=15)
        except Exception:
            pass
        conn.close()


def run_aba_probe():
    unit = f"frontier-lt3-aba-{uuid.uuid4().hex[:8]}.service"
    conn = open_dbus_connection(bus="SYSTEM")
    new_fd = None
    try:
        first_start = start_transient(unit)
        first_path = wait_active(conn, unit)
        first = snapshot(conn, unit, first_path)
        old_fd, old_cgroup_path, old_identity, old_control_fds = open_cgroup(first)
        for control_fd in old_control_fds.values():
            if control_fd is not None:
                os.close(control_fd)
        os.close(old_fd)  # no Ref and no cgroup FD held during GC/ABA
        stop_job = stop_and_wait(conn, unit)
        unit_loaded, gc_error = wait_unloaded(conn, unit, timeout=5)
        if unit_loaded:
            return {"unit": unit, "first": first, "stop_job": stop_job,
                    "old_unit_unloaded": False, "gc_error": gc_error,
                    "lease_table_enforced": False, "status": "BLOCKED_GC_NOT_OBSERVED"}
        second_start = start_transient(unit)
        second_path = wait_active(conn, unit)
        second = snapshot(conn, unit, second_path)
        new_fd, new_cgroup_path, new_identity, new_control_fds = open_cgroup(second)
        path_state, path_identity = path_observation(new_cgroup_path, old_identity)
        pre = Pre(unit, first["invocation_id"], old_cgroup_path, old_identity["ino"],
                  first["n_restarts"], True, True)
        post = Post("done", True, second["active_state"], second["invocation_id"],
                    second["n_restarts"], "populated", False, None, path_state,
                    new_identity["ino"])
        return {
            "unit": unit, "first_start": first_start, "first": first,
            "stop_job": stop_job, "old_unit_unloaded": True, "gc_error": gc_error,
            "second_start": second_start, "second": second,
            "old_cgroup_identity": old_identity, "new_cgroup_identity": new_identity,
            "path_identity_after_reuse": path_identity, "path_state": path_state,
            "counterfactual_classifier_verdict": classify(pre, post).value,
            "lease_table_enforced": False, "status": "FAIL_LEASE_ABA",
        }
    finally:
        if new_fd is not None:
            for control_fd in locals().get("new_control_fds", {}).values():
                if control_fd is not None:
                    try: os.close(control_fd)
                    except OSError: pass
            os.close(new_fd)
        try:
            subprocess.run(["systemctl", "stop", unit], capture_output=True, text=True, timeout=15)
        except Exception:
            pass
        conn.close()



def worker_path_access_probe(path):
    worker_code = r'''import json, os, sys
try:
 fd=os.open(sys.argv[1],os.O_RDONLY)
 os.close(fd)
 print(json.dumps({"read_allowed":True,"uid":os.getuid()}))
except OSError as e:
 print(json.dumps({"read_allowed":False,"errno":e.errno,"error":str(e),"uid":os.getuid()}))
'''
    backend_code = r'''import json, os, sys
from sandbox.execution_backend import SandboxExecutionBackend
backend=SandboxExecutionBackend(max_cpu_seconds=8,terminate_grace_seconds=0.2)
result=backend.execute([sys.executable,"-c",sys.argv[1],sys.argv[2]],timeout_seconds=10)
print(json.dumps({"uid":os.getuid(),"returncode":result.returncode,"cleanup_verified":result.cleanup_verified,"stdout":result.stdout,"stderr":result.stderr}))
'''
    worker_user = os.environ.get("SUDO_USER", "runner")
    sudo_uid = os.environ.get("SUDO_UID")
    if sudo_uid:
        try: worker_user = pwd.getpwuid(int(sudo_uid)).pw_name
        except (KeyError, ValueError): pass
    cmd = ["sudo", "-u", worker_user, "env", f"PYTHONPATH={os.environ.get('PYTHONPATH','')}",
           sys.executable, "-c", backend_code, worker_code, path]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    if result.returncode:
        return {"status":"BLOCKED","returncode":result.returncode,"stdout":result.stdout,"stderr":result.stderr}
    try:
        outer = json.loads(result.stdout.strip().splitlines()[-1])
        inner = json.loads(outer["stdout"].strip().splitlines()[-1])
    except Exception as exc:
        return {"status":"BLOCKED","parse_error":repr(exc),"stdout":result.stdout,"stderr":result.stderr}
    denied = inner.get("read_allowed") is False and inner.get("errno") in (errno.EACCES, errno.EPERM)
    return {"status":"PASS" if denied and outer.get("cleanup_verified") else "FAIL_LEASE_FILE_EXPOSED",
            "backend_result":outer,"worker_observation":inner}


def run_lt3_lease_probe():
    unit = f"frontier-lt3-lease-{uuid.uuid4().hex[:8]}.service"
    conn = open_dbus_connection(bus="SYSTEM")
    fd = None
    control_fds = {}
    with tempfile.TemporaryDirectory(prefix="frontier-lease-") as root:
        os.chmod(root, 0o700)
        database = os.path.join(root, "leases.sqlite3")
        try:
            start_info = start_transient(unit)
            unit_path = wait_active(conn, unit)
            before = snapshot(conn, unit, unit_path)
            fd, cgroup_path, identity, control_fds = open_cgroup(before)
            payload = {
                "invocation_id": before["invocation_id"],
                "cgroup_path": before["control_group"],
                "cgroup_ino": identity["ino"],
                "n_restarts": before["n_restarts"],
                "cgroup_dev": identity["dev"],
                "active_state": before["active_state"],
            }
            with UnitLeaseJournal(database) as journal:
                receipt = journal.reserve_and_seal(unit, payload)
                job = stop_and_wait(conn, unit)
                loaded, gc_error = wait_unloaded(conn, unit, timeout=5)
                after_path = get_unit_path(conn, unit) if loaded else None
                after = snapshot(conn, unit, after_path) if after_path else None
                fd_obs = cgroup_observation(fd, control_fds)
                path_state, path_identity = path_observation(cgroup_path, identity)
                post = Post(
                    job_result=job.get("job_result"), unit_loaded=loaded,
                    active_state=(after or {}).get("active_state"),
                    invocation_id=(after or {}).get("invocation_id"),
                    n_restarts=(after or {}).get("n_restarts"),
                    fd_state=fd_obs["fd_state"], procs_empty=fd_obs["procs_empty"],
                    pids_current=fd_obs["pids_current"], path_state=path_state,
                    fd_ino=fd_obs["fd_ino"],
                )
                pre = Pre(unit, before["invocation_id"], cgroup_path, identity["ino"],
                          before["n_restarts"], True, True)
                verdict = classify(pre, post).value
                verified_payload = journal.verify_pre_stop(unit, receipt.lease_id)
                chain_head = journal.verify_chain()
            duplicate_rejected = False
            with UnitLeaseJournal(database) as reopened:
                reopened.verify_pre_stop(unit, receipt.lease_id)
                try:
                    reopened.reserve_and_seal(unit, payload)
                except LeaseReuseError:
                    duplicate_rejected = True
                chain_after_restart = reopened.verify_chain()
            worker_access = worker_path_access_probe(database)
            ok = (
                loaded is False and job.get("job_result") == "done"
                and verdict == "TERMINATED_VERIFIED_GC"
                and duplicate_rejected and worker_access.get("status") == "PASS"
                and chain_head == chain_after_restart and verified_payload == payload
            )
            return {
                "unit": unit, "start": start_info, "pre": {**before,"cgroup_identity":identity},
                "job": job, "unit_loaded_after_stop": loaded, "gc_error": gc_error,
                "post": {**asdict(post),"fd_observation":fd_obs,"path_identity":path_identity},
                "lease_receipt": asdict(receipt), "journal_chain_head": chain_head,
                "duplicate_reservation_rejected_after_reopen": duplicate_rejected,
                "worker_file_access": worker_access, "classifier_verdict": verdict,
                "production_integration": False,
                "status": "PASS" if ok else "FAIL_LEASE_WAL_GUARD",
            }
        finally:
            if fd is not None:
                for control_fd in control_fds.values():
                    if control_fd is not None:
                        try: os.close(control_fd)
                        except OSError: pass
                os.close(fd)
            try:
                subprocess.run(["systemctl","stop",unit],capture_output=True,text=True,timeout=15)
            except Exception:
                pass
            conn.close()


def worker_probe(unit):
    worker_code = r'''import json, sys
from jeepney import DBusAddress, new_method_call, MessageType
from jeepney.io.blocking import open_dbus_connection
SD="org.freedesktop.systemd1"
def call(c,a,m,s="",b=()):
 r=c.send_and_get_reply(new_method_call(a,m,s,b),timeout=5)
 if r.header.message_type==MessageType.error: raise RuntimeError(f"DBusDenied:{r.body!r}")
 return r.body
out={"uid":__import__("os").getuid(),"actions":{}}
c=None
try:
 c=open_dbus_connection(bus="SYSTEM")
 mgr=DBusAddress("/org/freedesktop/systemd1",bus_name=SD,interface=SD+".Manager")
 try:
  path=call(c,mgr,"GetUnit","s",(sys.argv[1],))[0]; out["actions"]["GetUnit"]={"allowed":True,"path":path}
 except Exception as e: path=None; out["actions"]["GetUnit"]={"allowed":False,"error":str(e)}
 if path:
  unit=DBusAddress(path,bus_name=SD,interface=SD+".Unit")
  try:
   call(c,unit,"Ref")
   out["actions"]["Ref"]={"allowed":True}
   try: call(c,unit,"Unref")
   except Exception as e: out["actions"]["Unref"]={"allowed":False,"error":str(e)}
  except Exception as e: out["actions"]["Ref"]={"allowed":False,"error":str(e)}
 else: out["actions"]["Ref"]={"allowed":False,"not_attempted":"GetUnit denied"}
 try: call(c,mgr,"StopUnit","ss",(sys.argv[1],"replace")); out["actions"]["StopUnit"]={"allowed":True}
 except Exception as e: out["actions"]["StopUnit"]={"allowed":False,"error":str(e)}
except Exception as e: out["connection_error"]=str(e)
finally:
 if c: c.close()
print(json.dumps(out,sort_keys=True))
'''
    backend_code = r'''import json, os, sys
from sandbox.execution_backend import SandboxExecutionBackend
backend=SandboxExecutionBackend(max_cpu_seconds=10,terminate_grace_seconds=0.2)
result=backend.execute([sys.executable,"-c",sys.argv[1],sys.argv[2]],timeout_seconds=12)
print(json.dumps({"uid":os.getuid(),"returncode":result.returncode,"cleanup_verified":result.cleanup_verified,"stdout":result.stdout,"stderr":result.stderr}))
'''
    worker_user = os.environ.get("SUDO_USER")
    sudo_uid = os.environ.get("SUDO_UID")
    if sudo_uid:
        try:
            worker_user = pwd.getpwuid(int(sudo_uid)).pw_name
        except (KeyError, ValueError):
            pass
    if not worker_user or worker_user == "root":
        worker_user = "runner"
    cmd = ["sudo", "-u", worker_user, "env", f"PYTHONPATH={os.environ.get('PYTHONPATH', '')}",
           sys.executable, "-c", backend_code, worker_code, unit]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
    if result.returncode:
        return {"worker_user": worker_user, "status": "BLOCKED", "returncode": result.returncode,
                "stdout": result.stdout, "stderr": result.stderr}
    try:
        outer = json.loads(result.stdout.strip().splitlines()[-1])
        inner = json.loads(outer["stdout"].strip().splitlines()[-1])
    except Exception as exc:
        return {"worker_user": worker_user, "status": "BLOCKED", "parse_error": repr(exc),
                "stdout": result.stdout, "stderr": result.stderr}
    actions = inner.get("actions", {})
    denied = all(not actions.get(name, {}).get("allowed", False)
                 for name in ("GetUnit", "Ref", "StopUnit"))
    return {"worker_user": worker_user, "backend_result": outer,
            "worker_observation": inner,
            "status": "PASS" if denied and outer.get("cleanup_verified") else "FAIL_OPEN_SURFACE"}



def worker_probe_systemd_confined(unit):
    worker_code = r'''import json, sys
from jeepney import DBusAddress, new_method_call, MessageType
from jeepney.io.blocking import open_dbus_connection
SD="org.freedesktop.systemd1"
def call(c,a,m,s="",b=()):
 r=c.send_and_get_reply(new_method_call(a,m,s,b),timeout=5)
 if r.header.message_type==MessageType.error: raise RuntimeError(f"DBusDenied:{r.body!r}")
 return r.body
out={"uid":__import__("os").getuid(),"actions":{}}
c=None
try:
 c=open_dbus_connection(bus="SYSTEM")
 mgr=DBusAddress("/org/freedesktop/systemd1",bus_name=SD,interface=SD+".Manager")
 try:
  path=call(c,mgr,"GetUnit","s",(sys.argv[1],))[0]; out["actions"]["GetUnit"]={"allowed":True,"path":path}
 except Exception as e: path=None; out["actions"]["GetUnit"]={"allowed":False,"error":str(e)}
 if path:
  unit=DBusAddress(path,bus_name=SD,interface=SD+".Unit")
  try:
   call(c,unit,"Ref"); out["actions"]["Ref"]={"allowed":True}
   try: call(c,unit,"Unref")
   except Exception as e: out["actions"]["Unref"]={"allowed":False,"error":str(e)}
  except Exception as e: out["actions"]["Ref"]={"allowed":False,"error":str(e)}
 else: out["actions"]["Ref"]={"allowed":False,"not_attempted":"GetUnit denied"}
 try: call(c,mgr,"StopUnit","ss",(sys.argv[1],"replace")); out["actions"]["StopUnit"]={"allowed":True}
 except Exception as e: out["actions"]["StopUnit"]={"allowed":False,"error":str(e)}
except Exception as e: out["connection_error"]=str(e)
finally:
 if c: c.close()
print(json.dumps(out,sort_keys=True))
'''
    python_path = os.environ.get("PYTHONPATH", "")
    workspace = os.environ.get("GITHUB_WORKSPACE", os.getcwd())
    runner_user = os.environ.get("SUDO_USER", "runner")
    cmd = [
        "systemd-run", "--wait", "--pipe",
        f"--unit=frontier-lt5-confined-{uuid.uuid4().hex[:8]}.service",
        "--property=CollectMode=inactive-or-failed",
        "--property=RuntimeMaxSec=25s",
        f"--property=User={runner_user}",
        f"--property=Group={runner_user}",
        "--property=NoNewPrivileges=yes",
        "--property=CapabilityBoundingSet=",
        "--property=AmbientCapabilities=",
        "--property=PrivateNetwork=yes",
        "--property=PrivateTmp=yes",
        "--property=PrivateDevices=yes",
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=read-only",
        "--property=ProtectControlGroups=yes",
        "--property=ProtectKernelTunables=yes",
        "--property=ProtectKernelModules=yes",
        "--property=ProtectKernelLogs=yes",
        "--property=ProtectClock=yes",
        "--property=ProtectHostname=yes",
        "--property=RestrictSUIDSGID=yes",
        "--property=LockPersonality=yes",
        "--property=MemoryDenyWriteExecute=yes",
        "--property=RestrictNamespaces=yes",
        "--property=RestrictAddressFamilies=AF_UNIX",
        "--property=InaccessiblePaths=/run/dbus /run/systemd/private",
        f"--property=Environment=PYTHONPATH={python_path}",
        f"--property=WorkingDirectory={workspace}",
        sys.executable, "-c", worker_code, unit,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=35)
    if result.returncode:
        return {"status": "BLOCKED", "returncode": result.returncode,
                "stdout": result.stdout, "stderr": result.stderr}
    try:
        payload = json.loads(result.stdout.strip().splitlines()[-1])
    except Exception as exc:
        return {"status": "BLOCKED", "parse_error": repr(exc),
                "stdout": result.stdout, "stderr": result.stderr}
    actions = payload.get("actions", {})
    denied = all(not actions.get(name, {}).get("allowed", False)
                 for name in ("GetUnit", "Ref", "StopUnit"))
    isolated = bool(payload.get("connection_error")) or denied
    return {"status": "PASS" if isolated else "FAIL_OPEN_SURFACE",
            "worker_observation": payload, "systemd_properties": [
                "NoNewPrivileges", "PrivateNetwork", "PrivateTmp", "PrivateDevices",
                "ProtectSystem=strict", "ProtectHome=read-only", "ProtectControlGroups",
                "InaccessiblePaths=/run/dbus,/run/systemd/private",
                "RestrictAddressFamilies=AF_UNIX", "CapabilityBoundingSet(empty)",
            ], "systemd_run_stdout": result.stdout, "systemd_run_stderr": result.stderr}


def run_lt6(iterations=10000):
    parent = f"/sys/fs/cgroup/frontier-lt6-{uuid.uuid4().hex[:12]}"
    os.mkdir(parent, 0o700)
    inodes, seen, duplicates, created = [], set(), [], []
    started = time.monotonic()
    try:
        for index in range(iterations):
            child = os.path.join(parent, f"probe-{index:05d}")
            os.mkdir(child, 0o700)
            created.append(child)
            inode = os.stat(child).st_ino
            inodes.append(inode)
            if inode in seen:
                duplicates.append({"index": index, "inode": inode})
            seen.add(inode)
            os.rmdir(child)
            created.pop()
    finally:
        for child in reversed(created):
            try:
                os.rmdir(child)
            except OSError:
                pass
        os.rmdir(parent)
    return {
        "iterations": iterations, "unique_inodes": len(set(inodes)),
        "duplicate_count": len(duplicates), "duplicates": duplicates[:20],
        "inode_sequence": inodes, "duration_seconds": time.monotonic() - started,
        "status": "PASS" if len(inodes) == iterations and not duplicates else "FAIL_INODE_REUSE",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="frontier-tcb-live-report.json")
    args = parser.parse_args()
    report = {
        "schema": "frontier.tcb.live.v1",
        "environment": {
            "kernel": platform.release(), "python": sys.version, "uid": os.getuid(),
            "systemd_version": None,
            "system_bus_socket": os.path.exists("/run/dbus/system_bus_socket"),
            "cgroup_mount": next((line for line in Path("/proc/mounts").read_text().splitlines()
                                  if " /sys/fs/cgroup " in line), None),
        },
        "tests": {},
    }
    try:
        version = subprocess.run(["systemctl", "show", "--property=Version"],
                                 capture_output=True, text=True, timeout=5)
        report["environment"]["systemd_version"] = version.stdout.strip()
        lt1 = run_stop_probe("LT1", hold_ref=True)
        fd_obs = lt1["post"]["fd_observation"]
        cgroup_proof = (
            fd_obs.get("fd_state") == "detached" and lt1["post"].get("path_state") == "absent"
        ) or (
            fd_obs.get("fd_state") == "empty" and fd_obs.get("procs_empty") is True
            and fd_obs.get("pids_current") == 0
        )
        ok = (lt1["unit_loaded_after_stop"] is True
              and lt1["job"].get("job_result") == "done"
              and lt1["pre"]["invocation_id"] == lt1["post"].get("invocation_id")
              and lt1["post"].get("active_state") in ("inactive", "failed")
              and cgroup_proof)
        lt1["status"] = "PASS" if ok else "FAIL_DIRECT_EVIDENCE_INCOMPLETE"
        report["tests"]["LT1"] = lt1
    except Exception as exc:
        report["tests"]["LT1"] = {"status": "BLOCKED", "error": repr(exc)}

    try:
        lt2 = run_stop_probe("LT2", hold_ref=False)
        ok = (lt2["unit_loaded_after_stop"] is False
              and lt2["job"].get("job_result") == "done"
              and lt2["post"]["path_state"] == "absent"
              and lt2["post"]["fd_observation"]["fd_state"] == "detached")
        lt2["status"] = "PASS" if ok else "FAIL_GC_HYPOTHESIS_NOT_CONFIRMED"
        report["tests"]["LT2"] = lt2
    except Exception as exc:
        report["tests"]["LT2"] = {"status": "BLOCKED", "error": repr(exc)}

    try:
        report["tests"]["LT3"] = run_aba_probe()
        report["tests"]["LT3_LEASE"] = run_lt3_lease_probe()
    except Exception as exc:
        report["tests"]["LT3"] = {"status": "BLOCKED", "error": repr(exc)}

    try:
        units = subprocess.run(["systemctl", "list-units", "--all", "--type=service", "--no-legend"],
                               capture_output=True, text=True, timeout=8)
        found = [line.strip() for line in units.stdout.splitlines()
                 if "frontier" in line.lower() and "tcb" in line.lower()]
        report["tests"]["LT4"] = {
            "status": "BLOCKED",
            "reason": "No authoritative TCB daemon lifecycle implementation/service is present in this repository; systemd daemon re-exec is not a substitute.",
            "matching_units": found,
        }
    except Exception as exc:
        report["tests"]["LT4"] = {"status": "BLOCKED", "error": repr(exc)}

    try:
        unit = f"frontier-lt5-{uuid.uuid4().hex[:10]}.service"
        start_transient(unit)
        conn = open_dbus_connection(bus="SYSTEM")
        try:
            wait_active(conn, unit)
        finally:
            conn.close()
        report["tests"]["LT5"] = worker_probe(unit)
        report["tests"]["LT5_CONFINED"] = worker_probe_systemd_confined(unit)
        subprocess.run(["systemctl", "stop", unit], capture_output=True, text=True, timeout=15)
    except Exception as exc:
        report["tests"]["LT5"] = {"status": "BLOCKED", "error": repr(exc)}

    try:
        report["tests"]["LT6"] = run_lt6(10000)
    except Exception as exc:
        report["tests"]["LT6"] = {"status": "BLOCKED", "error": repr(exc)}

    statuses = {name: result.get("status", "BLOCKED") for name, result in report["tests"].items()}
    report["summary"] = {
        "pass": sum(value == "PASS" for value in statuses.values()),
        "fail": sum(value.startswith("FAIL") for value in statuses.values()),
        "blocked": sum(value == "BLOCKED" for value in statuses.values()),
        "statuses": statuses,
    }
    output = Path(args.output)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    print(json.dumps({"summary": report["summary"], "artifact": str(output), "sha256": digest}, indent=2))
    return 1 if report["summary"]["fail"] or report["summary"]["blocked"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
