"""R16 SLAVE only. CLI and transport for Linux x86_64. Stdlib, no service."""
import fcntl
import json
import os
from pathlib import Path
import secrets
import select
import signal
import stat
import struct
import sys
import termios
from time import monotonic

import diagnostic_r13 as audit
from slave_r16 import PollLoss, Slave, COMMANDS, WIRE
from param_session import ParameterSession, ClockQuery
from actions import Transaction, PanelTransaction
from parameters import SCOPES, request as param_request
from termios_r16 import RAW, matches

NODE = "/dev/ttyUSB0"
PORT = (188, 0)
FLAGS = os.O_RDWR | os.O_NONBLOCK | os.O_NOCTTY | os.O_NOFOLLOW | os.O_CLOEXEC
MASK = termios.TIOCM_RTS | termios.TIOCM_DTR
# asm-generic/ioctls.h _IOR('T', 0x40, int) on Linux x86-64.
GET_EXCL = getattr(termios, "TIOCGEXCL", 0x80045440)


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _platform():
    _require(sys.platform == "linux" and os.uname().machine == "x86_64"
             and os.geteuid() == 0 and struct.calcsize("i") == 4
             and GET_EXCL == 0x80045440, "linux_x86_64_root_required")


def _driver():
    node = Path(f"/sys/dev/char/{PORT[0]}:{PORT[1]}").resolve(strict=True)
    for part in (node, *node.parents):
        if not part.is_relative_to("/sys/devices"):
            break
        try:
            drv = (part / "driver").resolve(strict=True)
        except FileNotFoundError:
            continue
        _require(drv == Path("/sys/bus/usb-serial/drivers/ftdi_sio"), "driver_mismatch")
        return str(node)
    raise ValueError("driver_unverified")


def _key(st):
    _require(stat.S_ISCHR(st.st_mode) and
             (os.major(st.st_rdev), os.minor(st.st_rdev)) == PORT, "wrong_device")
    return st.st_dev, st.st_ino, st.st_rdev


def _binding():
    expected = (NODE, PORT, audit.USB)
    path = Path(NODE)
    _require(audit.BY_ID.is_symlink() and audit.device_record(audit.BY_ID) == expected
             and audit.device_record(path) == expected, "ftdi_or_alias")
    return _key(path.lstat()), _driver()


def _unique():
    records, errors = audit.devices()
    _require(not errors and [r for r in records if r[2] == audit.USB]
             == [(NODE, PORT, audit.USB)], "adapter_inventory")


def _before(report):
    global NODE,PORT
    _platform()
    if "pinned" not in report:
        node,port,identity=audit.device_record(audit.BY_ID)
        _require(identity==audit.USB and port[0]==188 and node==f"/dev/ttyUSB{port[1]}","ftdi_binding")
        NODE,PORT=node,port
        report["pinned"]=(NODE,PORT)
    _require(report["pinned"]==(NODE,PORT),"port_changed")
    row = audit.preflight()
    report["inventory"] = {k: row.get(k) for k in (
        "inventory_candidate", "device", "adapter_matches", "device_identity_verified",
        "persistent_alias_verified", "major_minor", "visible_holder_fds",
        "visible_holder_pids", "proc_detail", "device_detail", "reasons")}
    _require(row.get("inventory_candidate") is True and row.get("adapter_matches") == 1
             and row.get("persistent_alias_verified") is True
             and row.get("device_identity_verified") is True
             and row.get("device") == NODE and row.get("major_minor") == list(PORT)
             and row.get("visible_holder_fds") == row.get("visible_holder_pids") == 0
             and not row.get("reasons"), "preflight_refused")
    baseline = _binding()
    _unique()
    report["driver"] = "ftdi_sio"
    return baseline


def _bound(fd, baseline):
    _require(_key(os.fstat(fd)) == baseline[0] == _key(os.stat(f"/proc/self/fd/{fd}"))
             and _binding() == baseline, "descriptor_or_binding_changed")
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    _require(flags & os.O_NONBLOCK and flags & os.O_ACCMODE == os.O_RDWR
             and not os.get_inheritable(fd), "descriptor_flags")


class FinalSampleLost(ValueError):
    """No second recheck. Only monitor.cycle can discard at its last gate."""


class InventoryFault(ValueError):
    def __init__(self, detail):
        super().__init__("post_open_inventory")
        self.inventory_detail = detail


def _snapshot(watch=None):
    detail = {}
    if watch is None:
        errors, holders, pids = audit.process_scan(PORT, details=detail)
    else:
        errors, holders, pids = audit.process_scan(PORT, details=detail, watch=watch)
    ref = detail.pop("_vanished", None)
    causes = []
    own = detail.get("self_holder_fds")
    if errors:
        causes.append("incomplete_scan")
    if not detail.get("self_visible") or own != 1:
        causes.append("self_fd_count")
    if own is not None and holders > own:
        causes.append("other_holder")
    if (holders, pids) != (1, 1) and not causes:
        causes.append("holder_count")
    return dict(detail, causes=causes, visible_holder_fds=holders,
                visible_holder_pids=pids, proc_detail=dict(errors)), ref


def _own(fd, baseline, report=None):
    _bound(fd, baseline)
    _unique()
    detail, ref = _snapshot()
    if detail["causes"]:
        # Only after authorization, at most once per cycle. Never re-send,
        # re-open, extend deadlines or retry any incomplete second inventory.
        eligible = (report is not None and "inventory_rechecks" in report
                    and report.get("tx_authorized") is True
                    and report.get("local_checks_passed") is True
                    and report.get("cycle", 0) > 0
                    and report.get("stage") in ("C2","C1","42","44","final_quiet", *SCOPES.get(report.get("parameter_mode"), ()))
                    and not report.get("strict_first_inventory")
                    and detail["causes"] == ["incomplete_scan"]
                    and detail["proc_detail"] == {"other_fd_vanished": 1}
                    and detail["visible_holder_fds"] == detail["visible_holder_pids"] == 1
                    and ref is not None)
        if not eligible:
            raise InventoryFault(detail)
        prior = report.get("last_inventory_recheck") or {}
        if prior.get("cycle") == report["cycle"]:
            if (report.get("continuous") is True and "parameter_mode" not in report
                    and report["stage"] == "final_quiet" and prior.get("passed") is True
                    and prior.get("stage") in ("C2","C1","42","44")
                    and prior.get("cause") == "other_fd_vanished"
                    and detail.get("self_holder_fds") == 1 and detail.get("self_visible") is True):
                raise FinalSampleLost("other_fd_vanished")
            raise InventoryFault(detail)
        report["inventory_rechecks"] += 1
        note = report["last_inventory_recheck"] = dict(
            cycle=report["cycle"], stage=report["stage"], cause="other_fd_vanished",
            passed=False)
        _check(fd, baseline)
        _idle(fd)
        _unique()
        second, _ = _snapshot(ref)
        if second["causes"]:
            second["causes"].append("recheck_failed")
            raise InventoryFault(second)
        _unique()
        _check(fd, baseline)
        _idle(fd)
        _bound(fd, baseline)
        if second.get("verified_non_target") is True:
            note["resolution"] = "verified_non_target"
        note["passed"] = True
        return
    _bound(fd, baseline)


def _int_ioctl(fd, op):
    return struct.unpack("i", fcntl.ioctl(fd, op, struct.pack("i", 0)))[0]


def _exclusive(fd):
    _require(_int_ioctl(fd, GET_EXCL) == 1, "exclusive_not_set")


def _lock(fd):
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    _require(_int_ioctl(fd, GET_EXCL) == 0, "preexisting_exclusive")
    fcntl.ioctl(fd, termios.TIOCEXCL)
    _exclusive(fd)


def _settings(fd):
    actual = termios.tcgetattr(fd)
    _require(matches(actual), "termios_mismatch")


def _raw(fd):
    attrs = termios.tcgetattr(fd)
    attrs[:6] = RAW
    attrs[6][termios.VMIN] = attrs[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    _settings(fd)


def _modem(fd):
    _require(not (_int_ioctl(fd, termios.TIOCMGET) & MASK), "modem_asserted")


def _check(fd, baseline):
    _bound(fd, baseline)
    _exclusive(fd)
    _settings(fd)
    _modem(fd)


def _idle(fd, duration=0):
    readable, _, exceptional = select.select([fd], [], [fd], duration)
    _require(not readable and not exceptional, "unexpected_input_or_hangup")


def _quiet(fd, baseline):
    _check(fd, baseline)
    _idle(fd, 0.1)
    _check(fd, baseline)
    _idle(fd)


def _deadline(end):
    left = end - monotonic()
    if left <= 0:
        raise TimeoutError("deadline")
    return left


def _exchange(fd, baseline, codec, i, report):
    _require(report.get("operator_attested") is True
             and report.get("serial_opened") is True
             and report.get("local_checks_passed") is True
             and report.get("tx_authorized") is True
             and report.get("tx_attempts") == report.get("frames_accepted") == i,
             "no_current_authorization")
    if type(codec) is Slave:
        _require(codec.position == i and 0 <= i < 4, "invalid_step")
        command, expected = COMMANDS[i], WIRE[i]
    elif type(codec) is ClockQuery:
        _require(i==4 and report.get("stage")=="B1" and report["bytes_accepted"]==76
                 and report.get("cycle",0)>1 and report.get("continuous") is True
                 and report.get("strict_first_inventory") is True
                 and report.get("approved_b1") is codec and report.get("read_b1") is True
                 and not any(k in report for k in ("intent","transaction","parameter_mode","discard")),
                 "invalid_b1_step")
        command,expected="B1",param_request("B1")
    elif type(codec) is PanelTransaction:
        _require(report.get("supervised") is True and report.get("intent")==codec.op
                 and report.get("transaction") is codec and report.get("cycle",0)>1
                 and report.get("strict_first_inventory") is True and codec.i+4==i
                 and "parameter_mode" not in report and not report.get("discard")
                 and report["bytes_accepted"]==76+codec.sent_bytes,"invalid_panel_step")
        command=codec.expected()
        _require(command==report["stage"],"invalid_panel_stage")
        expected=None
    elif type(codec) is Transaction:
        _require(report.get("supervised") is True and report.get("intent")==codec.op
                 and report.get("transaction") is codec and report.get("cycle",0)>1
                 and report.get("strict_first_inventory") is True
                 and codec.i+4==i and "parameter_mode" not in report
                 and report["bytes_accepted"]==76+(0,18,48)[codec.i],"invalid_action_step")
        command=codec.expected()
        _require(command==report["stage"],"invalid_action_stage")
        expected=None
    else:
        scope = report.get("parameter_mode")
        _require(type(codec) is ParameterSession and scope in SCOPES and scope == codec.mode
                 and codec.position == i and 4 <= i < 4+len(SCOPES[scope])
                 and report.get('parameter_approved') is True and report.get("cycle")==1 and report.get("bytes_accepted")==76+18*(i-4),
                 "invalid_parameter_step")
        command = SCOPES[scope][i-4]
        _require(report["stage"]==command, "parameter_stage")
        expected = param_request(command)
    timing={"rx_bytes":0,"chunks":0}
    report.setdefault("io_ms",{})[report["stage"]]=timing
    start = monotonic()
    end = start + 2.0
    manual=type(codec) in (Transaction,PanelTransaction)
    request = None if manual else codec.begin(command, start)
    r, w, x = select.select([fd], [fd], [fd], _deadline(end))
    _require(not r and not x and w == [fd], "tx_not_ready_or_input")
    _own(fd, baseline, report)
    _check(fd, baseline)
    _idle(fd)
    if manual:
        _require(not any(select.select([0],[],[0],0)), "control_input")
        request=codec.begin(command,start)
        _deadline(end)
        codec.authorize_wire(command,request,report,monotonic())
    else:
        _require(request == expected, "wire_mismatch")
    _deadline(end)
    if type(codec) is ClockQuery:
        _require(report.pop("approved_b1") is codec and monotonic()<report.pop("b1_expires"),
                 "expired_b1")
    if type(codec) in (ParameterSession,ClockQuery):
        _require(not any(select.select([0],[],[0],0)), "control_input")
        _deadline(end)
    report["tx_attempts"] += 1
    recoverable=(type(codec) is Slave and (codec.master or codec.monitor_only)
                 and ((codec.monitor_only and "intent" not in report and "read_b1" not in report)
                      or (report.get("manual_precheck") is True
                          and report.get("strict_first_inventory") is True))
                 and report.get("supervised") is True and report.get("continuous") is True
                 and not any(k in report for k in ("transaction","attempted_action",
                     "approved_action","parameter_mode","approved_b1","discard")))
    # The one-use write permit has already been consumed. Only a
    # receive deadline after a complete frame can enter this path.
    after_write=(report.get("supervised") is True and report.get("continuous") is True
                 and report.get("attempted_action") is not None
                 and report["attempted_action"]==report.get("intent")
                 and "approved_action" not in report and "parameter_mode" not in report
                 and (manual or type(codec) is Slave))
    panel_read=(report.get("intent")=="read_all" and report.get("supervised") is True
                and report.get("continuous") is True and not any(k in report for k in
                ("attempted_action","parameter_mode","read_b1","discard"))
                and ((type(codec) is PanelTransaction and codec.op=="read_all"
                      and report.get("approved_action")=="read_all")
                     or (type(codec) is Slave and "transaction" not in report)))
    bounded=recoverable or after_write or panel_read
    wire=b""
    written = os.write(fd, request)
    sent=monotonic()
    timing["to_write_ms"]=round((sent-start)*1000,2)
    report["bytes_accepted"] += written
    _require(written == len(request), "partial_write")
    report["frames_accepted"] += 1
    while True:
        _check(fd, baseline)
        left=end-monotonic()
        if left<=0:
            if bounded:
                raise PollLoss("rx_timeout",wire)
            raise TimeoutError("deadline")
        ready, _, x = select.select([fd], [], [fd], left)
        if bounded and not x and monotonic()>=end:
            raise PollLoss("rx_timeout",wire)
        _require(not x and ready == [fd], "rx_timeout_or_exception")
        _check(fd, baseline)
        if monotonic()>=end:
            if bounded:
                raise PollLoss("rx_timeout",wire)
            raise TimeoutError("deadline")
        data = os.read(fd, 4096)
        _require(data, "empty_read")
        received=monotonic()
        timing["rx_bytes"]+=len(data)
        timing["chunks"]+=1
        timing["last_rx_ms"]=round((received-sent)*1000,2)
        timing.setdefault("first_rx_ms",timing["last_rx_ms"])
        if bounded:
            wire+=data
            if received>=end:
                raise PollLoss("rx_timeout",wire)
        try:
            done=codec.feed(data, received)
        except ValueError as exc:
            if panel_read and type(codec) is PanelTransaction and str(exc)=="parameter_checksum":
                raise PollLoss("parameter_checksum",wire) from exc
            if ((recoverable and (codec.master or report["stage"]=="C1" or (report["stage"] in ("42","44") and str(exc)=="BMS return code"))) or (panel_read and type(codec) is Slave)) and str(exc) in ("checksum","BMS return code"):
                raise PollLoss(str(exc),wire) from exc
            raise
        if done:
            _check(fd, baseline)
            _idle(fd)
            if bounded and monotonic()>=end:
                raise PollLoss("rx_timeout",wire)
            _deadline(end)
            return


def _terminal():
    names = [os.ttyname(i) for i in (0, 1, 2)]
    _require(len(set(names)) == 1 and names[0].startswith("/dev/pts/")
             and names[0][9:].isdecimal() and os.tcgetpgrp(0) == os.getpgrp()
             and termios.tcgetattr(0)[3] & termios.ICANON, "foreground_interactive_pty_required")


def _ask(phrase, seconds, fd=None):
    _terminal()
    readers = [0] if fd is None else [0, fd]
    _require(not any(select.select(readers, [], readers, 0)), "queued_input")
    text = phrase + " " + secrets.token_hex(3).upper()
    end = monotonic() + seconds
    print(f"Digita entro {seconds} s per confermare «{text}». Invio da solo annulla.", flush=True)
    ready, _, errors = select.select(readers, [], readers, _deadline(end))
    _require(ready == [0] and not errors, "consent_timeout_or_input")
    _terminal()
    _require(os.read(0, 128) == (text + "\n").encode("ascii"), "consent_denied")
    _deadline(end)
    _require(not any(select.select(readers, [], readers, 0)), "extra_input")


def _abort(signum, frame):
    raise InterruptedError("user_or_watchdog_stop")


def _session(report, open_only):
    _terminal()
    baseline = _before(report)
    report["stage"] = "ownership"
    print("Solo SLAVE configurata. Conferma controllo host HA OS appena eseguito,"
          " porta libera e tutti gli altri consumatori esclusi per la prova.")
    _ask("ATTESTO ESCLUSIVA", 60)
    report["operator_attested"] = True
    report["stage"] = "open_consent"
    print("Una apertura 9600 8N1. Possibili transitori FTDI. Nessun TX PACE in questa fase.")
    _ask("APRI SLAVE", 30)
    report["stage"] = "last_preflight"
    _require(_before(report) == baseline and _binding() == baseline, "changed_before_open")
    codec = Slave()
    report["observations"] = codec.evidence
    fd = None
    try:
        report["stage"] = "open"
        fd = os.open(NODE, FLAGS)
        report["serial_opened"] = True
        report["stage"] = "lock"
        _require(_key(os.fstat(fd)) == baseline[0], "opened_wrong_node")
        _lock(fd)
        report["stage"] = "post_open"
        _own(fd, baseline)
        _idle(fd)
        report["stage"] = "termios"
        _raw(fd)
        report["stage"] = "modem"
        fcntl.ioctl(fd, termios.TIOCMBIC, struct.pack("i", MASK))
        _modem(fd)
        _own(fd, baseline)
        _quiet(fd, baseline)
        report["local_checks_passed"] = True
        if not open_only:
            report["stage"] = "tx_consent"
            print("Esclusiva locale e controlli superati. Una sequenza C2 C1 42 44, nessun retry.")
            _ask("LEGGI SLAVE", 30, fd)
            report["tx_authorized"] = True
            for i, cmd in enumerate(COMMANDS):
                report["stage"] = f"{cmd:02X}"
                _quiet(fd, baseline)
                _exchange(fd, baseline, codec, i, report)
            report["stage"] = "final_quiet"
            _quiet(fd, baseline)
            _own(fd, baseline)
            _check(fd, baseline)
            _idle(fd)
    finally:
        try:
            codec.close()
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except BaseException:
                    report["stage"] = "close"
                    raise
                report["serial_closed"] = True
    report["stage"] = "post_close"
    _require(_before(report) == baseline, "changed_after_close")


def main(argv):
    if len(argv) != 1 or argv[0] not in ("--preflight", "--open-only", "--session"):
        print("Uso: --preflight | --open-only | --session", file=sys.stderr)
        return 2
    mode = argv[0]
    report = dict(revision=16, role="slave", mode=mode, stage="preflight", ok=False,
                  operator_attested=False, tx_authorized=False, serial_opened=False,
                  serial_closed=False, tx_attempts=0, bytes_accepted=0, frames_accepted=0,
                  local_checks_passed=False, scope="current PID namespace",
                  global_exclusivity_proven=False, freshness_proven=False,
                  electrical_measurement=False, qualified_for_automation=False)
    try:
        if mode == "--preflight":
            _before(report)
        else:
            for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGALRM, signal.SIGINT):
                signal.signal(sig, _abort)
            signal.alarm(150)
            try:
                _session(report, mode == "--open-only")
            finally:
                signal.alarm(0)
        report.update(ok=True, stage="done")
    except (Exception, KeyboardInterrupt) as exc:
        report.update(error=type(exc).__name__, detail=str(exc)[:160])
    print(json.dumps(report, indent=2, ensure_ascii=True, sort_keys=True))
    return 0 if report["ok"] else 2
