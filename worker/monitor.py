"""R19. A single authorized connection, controlled by the local HA options flow."""
import fcntl
import json
import re
import os
import secrets
import select
import signal
import stat
import struct
import sys
import termios
from time import monotonic

import field_r16 as hw
from slave_r16 import COMMANDS, Slave, PollLoss

from actions import OPS, Transaction, PanelTransaction, EDITS, verify_result
from parameters import SCOPES, validate_batch
from param_session import ParameterSession, ClockQuery

MODES = ("preflight", "open_only", "trial", "continuous", "supervised", *SCOPES)
INTERVALS = (5, 10, 15, 30, 60)
GRACE = 5
SKIP_LIMIT = 15
ROLE="SLAVE"


def emit(kind, **fields):
    print(json.dumps(dict(event=kind, **fields), separators=(",", ":"), allow_nan=False),
          flush=True)


def guard(seconds):
    signal.setitimer(signal.ITIMER_REAL, seconds)


def watchdog(signum, frame):
    raise TimeoutError("watchdog_expired")


def receive(expected, end, fd=None, baseline=None, skip=None, *, target=False, late=None):
    """No queued replies, unsolicited serial data, silent restarts or retry."""
    readers = [0] if fd is None else [0, fd]
    while True:
        wait = min(hw._deadline(end), 1.0)
        ready, _, faults = select.select(readers, [], readers, wait)
        hw._require(not faults, "unexpected_input_or_hangup")
        if fd is not None and fd in ready:
            hw._require(late is not None and ready==[fd], "unexpected_input_or_hangup")
            hw._check(fd,baseline)
            late(os.read(fd,256))
            continue
        if fd is not None:
            hw._check(fd, baseline)
        if ready:
            hw._require(ready == [0], "consent_or_parent_lost")
            received=os.read(0,256)
            choices=expected if type(expected) is tuple else (expected,)
            if skip is not None:
                choices=(*choices,skip)
            hw._require((re.fullmatch(re.escape(expected.encode("ascii"))+rb" [0-9A-F]{8,16}\n",received)
                         if target else received in [(item+"\n").encode("ascii") for item in choices]),
                        "consent_or_parent_lost")
            hw._deadline(end)
            hw._require(not any(select.select(readers, [], readers, 0)), "extra_input")
            return received[:-1].decode("ascii")


def challenge(stage, phrase, seconds, fd=None, baseline=None):
    guard(seconds + 2)
    readers = [0] if fd is None else [0, fd]
    hw._require(not any(select.select(readers, [], readers, 0)), "queued_input")
    expected = phrase + " " + secrets.token_hex(3).upper()
    end = monotonic() + seconds
    emit("confirm", stage=stage, phrase=expected, deadline=end)
    receive(expected, end, fd, baseline)
    guard(12)


def cycle(fd, baseline, record, number):
    """Counters and identity validation restart together for every complete cycle."""
    guard(11)
    monitor_only=(record.get("continuous") is True and "parameter_mode" not in record
                  and not any(k in record for k in ("intent","transaction","attempted_action","approved_action")))
    codec = Slave(monitor_only=monitor_only)
    record.pop("quality_reasons",None)
    record["exchange_ms"]={}
    record["io_ms"]={}
    record.update(tx_attempts=0, frames_accepted=0, bytes_accepted=0, cycle=number)
    try:
        for i, cmd in enumerate(COMMANDS):
            record["stage"] = f"{cmd:02X}"
            hw._quiet(fd, baseline)
            hw._require(not any(select.select([0], [], [0], 0)), "control_input")
            started=monotonic()
            try:
                hw._exchange(fd, baseline, codec, i, record)
            finally:
                record["exchange_ms"][record["stage"]]=round(1000*(monotonic()-started),2)
            if codec.discard_reasons:
                # The only remaining request is the normal 44 alarm check.
                record["strict_first_inventory"]=True
                record["quality_reasons"]=codec.discard_reasons
            elif not record.get("intent") and not record.get("read_b1"):
                record.pop("strict_first_inventory", None)
        record["stage"] = "final_quiet"
        hw._quiet(fd, baseline)
        try:
            hw._own(fd, baseline, record)
        except hw.FinalSampleLost:
            # No second process scan. Still check device binding, lock and line.
            record["discard"] = True
        hw._check(fd, baseline)
        hw._idle(fd)
        hw._require(codec.position == 4 and codec.identified and record["bytes_accepted"] == 76
                    and record["tx_attempts"] == record["frames_accepted"] == 4, "incomplete_cycle")
        if codec.discard_reasons:
            hw._require(monitor_only and not record.get("discard"),"mixed_discard")
            record["discard"]=True
        if "parameter_mode" in record:
            codec.close()
            read_parameters(fd,baseline,record,codec)
        return codec.evidence
    except BaseException as exc:
        # Only a decoded 42 rejected by the existing quality checks qualifies.
        # A later fault in 44 must not label a previously valid 42 as rejected.
        if (record.get("stage") == "42" and isinstance(exc, ValueError)
                and str(exc) in ("analog_review", "sample_issues")):
            analog = codec.evidence.get("analog")
            if analog:
                details = {key: analog[key] for key in (
                    "raw_payload_hex", "raw_cells_mv", "cell_sum_difference_mv",
                    "exact_voltage_match", "trailing_byte", "trailing_matches_soc", "soc",
                    "full_mah", "remaining_mah", "issues", "current_a", "delta_mv")}
                total = sum(analog["raw_cells_mv"])
                details.update(cycle=number, sum_cells_mv=total, soc_match=analog.get("soc_match"),
                               pack_mv=total + analog["cell_sum_difference_mv"],
                               accepted=False, command="42")
                record["rejected_42"] = details
        # Keep rejected alarm fields solely as diagnostics, never as live measurements.
        alarm = codec.evidence.get("alarms")
        if alarm and record.get("stage") in ("44","final_quiet") and "parameter_failure" not in record:
            record["alarm_hex"] = alarm["raw_payload_hex"]
            record["alarm_details"] = {key: alarm[key] for key in (
                "protections", "warnings", "faults", "issues", "unknown_status_bits",
                "unknown_alarm_codes", "cell_alarm_codes", "temperature_alarm_codes",
                "charge_current_code", "discharge_current_code", "total_voltage_code")}
        raise
    finally:
        codec.close()


def read_parameters(fd,baseline,record,base):
    mode=record["parameter_mode"]
    plan=SCOPES[mode]
    codec=ParameterSession(base,mode)
    token=secrets.token_hex(12)
    guard(6)
    record["stage"]="parameter_authorization"
    emit("parameter_start", mode=mode, observations=base.evidence, stamp=monotonic(),token=token)
    receive("PARAM "+mode+" "+token,monotonic()+4,fd,baseline)
    record["parameter_approved"]=True
    guard(len(plan)*3+3)
    try:
        for i,key in enumerate(plan,4):
            record["stage"]=key
            hw._quiet(fd,baseline)
            hw._require(not any(select.select([0],[],[0],0)), "control_input")
            hw._exchange(fd,baseline,codec,i,record)
        record["stage"]="final_quiet"
        hw._quiet(fd,baseline)
        hw._own(fd,baseline,record)
        hw._check(fd,baseline)
        hw._idle(fd)
        hw._require(not any(select.select([0],[],[0],0)), "control_input")
        hw._require(codec.position==record["tx_attempts"]==record["frames_accepted"]==4+len(plan)
                    and record["bytes_accepted"]==76+18*len(plan), "incomplete_parameters")
        validate_batch(mode,codec.rows)
        record["parameter_rows"]=codec.rows
    except BaseException:
        record["parameter_failure"]=dict(accepted=len(codec.rows),stage=record["stage"],
                                          rx_prefix_hex=codec.buf[:44].hex())
        raise
    finally:
        codec.close()


def read_clock(fd,baseline,record,obs,number):
    hw._require(record.get("read_b1") is True and not record.get("intent")
                and not record.get("discard") and record.get("strict_first_inventory") is True
                and obs.get("both_c2_verified") is True and number>1,"clock_scope")
    record["stage"]="clock_authorization"
    token=secrets.token_hex(12)
    deadline=monotonic()+3
    emit("clock_ready",observations=obs,number=number,stamp=monotonic(),token=token)
    receive("B1 "+token,deadline,fd,baseline)
    query=ClockQuery()
    record.update(stage="B1",approved_b1=query,b1_expires=deadline)
    hw._quiet(fd,baseline)
    start=monotonic()
    try:
        hw._exchange(fd,baseline,query,4,record)
    finally:
        record["exchange_ms"]["B1"]=round(1000*(monotonic()-start),2)
    hw._require(query.done and record["tx_attempts"]==record["frames_accepted"]==5
                and record["bytes_accepted"]==94,"clock_incomplete")
    record["stage"]="clock_quiet"
    hw._quiet(fd,baseline)
    hw._own(fd,baseline,record)
    hw._check(fd,baseline)
    hw._idle(fd)
    hw._require(not any(select.select([0],[],[0],0)), "control_input")
    record.pop("strict_first_inventory")
    return query.buf.decode("ascii")


def transact(fd,baseline,record,obs,number):
    op=record["intent"]
    hw._require(record.get("supervised") and op in OPS and number>1 and
                record["tx_attempts"]==record["frames_accepted"]==4 and not record.get("discard")
                and record.get("strict_first_inventory") is True,"action_base")
    record["stage"]="action_gate"
    panel=op in EDITS or op=="read_all"
    tx=PanelTransaction(op,obs) if panel else Transaction(op,obs)
    guard(65 if op=="read_all" else 22)
    record["transaction"]=tx
    for i,cmd in enumerate(tx.steps):
        record["stage"]=cmd
        if cmd in ("9A","B2") or (panel and (tx.writing() or (op=="read_all" and not i))):
            token=secrets.token_hex(12)
            deadline=monotonic()+3
            emit("authorize_action",op=op,number=number,token=token,observations=obs,
                 stamp=monotonic(),before=tx.result.get("before"))
            prefix="COMMIT "+op+" "+token
            if op in EDITS:
                line=receive(prefix,deadline,fd,baseline,target=True)
                tx.result["target"]=line.split(" ")[-1]
            else:
                receive(prefix,deadline,fd,baseline)
            record["approved_action"]=op
            tx.permit=deadline
        hw._quiet(fd,baseline)
        started=monotonic()
        try:
            hw._exchange(fd,baseline,tx,4+i,record)
        except PollLoss:
            record["exchange_ms"][cmd]=round(1000*(monotonic()-started),2)
            raise
    if op=="read_all":
        from parameters import panel_groups
        panel_groups(tx.result["rows"])
        record["completed_panel"]=tx.result["rows"]
        record.pop("approved_action")
    hw._require((op=="read_all" or record.get("attempted_action")==op) and tx.i==len(tx.steps)
                and record["tx_attempts"]==record["frames_accepted"]==4+tx.i
                and record["bytes_accepted"]==76+(tx.sent_bytes if panel else 66 if op=="clock" else 20),"action_incomplete")
    record.pop("transaction")
    # Independent, fully identified readback. A failure is terminal, no compensation.
    record["stage"]="action_quiet"
    hw._quiet(fd,baseline)
    hw._own(fd,baseline,record)
    post=cycle(fd,baseline,record,number)
    verify_result(op,tx.result,post)
    record.pop("attempted_action",None)
    record.pop("intent")
    record.pop("strict_first_inventory")
    record.pop("completed_panel",None)
    return post,tx.result


class LostReply:
    """One bounded reply only. No TX, no reuse in the next cycle, no flush."""
    def __init__(self,record,loss,*,panel=False):
        import slave_r16 as s
        import pace_protocol as p
        self.record=record
        self.key=record["stage"]
        self.command=int(self.key,16)
        i=COMMANDS.index(self.command)
        self.size=s.LENGTHS[i]
        self.header=f"~25{s.PROFILE.rx:02X}4600{p.length_word(self.size-18):04X}".encode()
        self.wire=b""
        self.complete=False
        self.reason=str(loss)
        hw._require((panel or ROLE=="MASTER" or self.key in ("C1","42","44") or self.reason=="rx_timeout") and record.get("supervised") is True
                    and record.get("continuous") is True and record.get("tx_authorized") is True
                    and record["tx_attempts"]==record["frames_accepted"]==i+1
                    and record["bytes_accepted"]==sum(map(len,hw.WIRE[:i+1]))
                    and record["io_ms"][self.key]["rx_bytes"]==len(loss.wire)
                    and not any(k in record for k in ("intent","transaction","attempted_action",
                        "approved_action","parameter_mode","read_b1","approved_b1","discard")),
                    "poll_loss_scope")
        if loss.wire:
            self.inspect(loss.wire,self.reason=="rx_timeout")
        if self.reason!="rx_timeout":
            hw._require(self.complete,"invalid_poll_loss")

    def __call__(self,chunk):
        self.inspect(chunk,True)

    def inspect(self,chunk,late):
        import pace_protocol as p
        import slave_r16 as s
        from alarm_semantics import interpret
        hw._require(chunk and not self.complete,"unexpected_input_or_hangup")
        wire=self.wire+chunk
        normal=wire[:13]==self.header[:len(wire)]
        # A short negative C2 is never identity evidence. Abandon the entire
        # poll; NEXT always starts from a new C2. C1 firmware is still mandatory.
        can_reject=self.key in ("C2","C1","42","44")
        prefix=f"~25{s.PROFILE.rx:02X}46".encode()
        short=(can_reject and len(wire)<=18 and
               wire[:7]==prefix[:len(wire)] and
               (len(wire)<9 or wire[7:9]!=b"00") and
               wire[9:13]==b"0000"[:max(0,len(wire)-9)])
        negative=short and re.fullmatch(prefix+rb"[0-9A-F]{2}0000[0-9A-F]{4}\r",wire)
        if not wire.endswith(b"\r"):
            hw._require(len(wire)<self.size and re.fullmatch(rb"~[0-9A-F]*",wire)
                        and (normal or (short and len(wire)<18)),
                        "invalid_late_prefix")
            self.wire=wire
            return
        hw._require(negative or (normal and len(wire)==self.size),"unexpected_reply")
        self.complete=True
        try:
            raw=p.parse_response(wire,s.PROFILE.rx)
        except ValueError as exc:
            if str(exc)=="checksum" and (normal or (self.key in ("C2","C1") and negative)) and (late or self.reason=="checksum"):
                return
            if str(exc)=="BMS return code" and negative and (late or self.reason==str(exc)):
                code=wire[7:9].decode()
                if not late:
                    self.reason="rtn_"+code

                return
            raise
        hw._require(late,"unexpected_success")
        if self.key=="C2":
            s.verify_identity(s.PROFILE,wire,s.IDENTITY)
        elif self.key=="C1":
            hw._require(raw.data==s.FIRMWARE,"unexpected_firmware")
        else:
            data=p.replay_ylink(s.PROFILE,self.command,p.request(1,self.command),wire)
            if self.key=="44":
                data.update(interpret(data))
                try:
                    s.check_alarm(data)
                except ValueError:
                    self.record.update(stage="44",alarm_hex=data["raw_payload_hex"],alarm_details=data)
                    raise
        # The late reply is never a sample, even if it is valid.


class PanelGap:
    """One incomplete read only. Never reuse a late reply as the next parameter."""
    def __init__(self,record,exc,tx):
        from parameters import GROUPS
        import slave_r16 as s
        self.key=record["stage"]
        self.reason=str(exc)
        self.wire=b""
        self.header=f"~25{s.PROFILE.rx:02X}46".encode()
        self.sizes=GROUPS[self.key][1]
        hw._require(self.reason in ("rx_timeout","parameter_checksum") and tx.pending
            and tx.op=="read_all" and record["approved_action"]=="read_all" and not tx.key
            and tx.expected()==self.key and tx.i==len(tx.result["rows"])
            and record["tx_attempts"]==record["frames_accepted"]==5+tx.i
            and record["bytes_accepted"]==76+tx.sent_bytes
            and record["io_ms"][self.key]["rx_bytes"]==len(exc.wire),"panel_gap")
        if exc.wire:self(exc.wire)
    def __call__(self,chunk):
        from parameters import batch_group
        import pace_protocol as p
        w=self.wire+chunk
        hw._require(chunk and b"\r" not in self.wire and len(w)<=44 and
                    w[:7]==self.header[:len(w)] and re.fullmatch(rb"~[0-9A-F]*\r?",w),"late_panel_frame")
        headers=[self.header+f"00{p.length_word(n*2):04X}".encode() for n in self.sizes]
        headers.extend(self.header+f"{r:02X}0000".encode() for r in range(1,7))
        hw._require(any(h[:len(w)]==w[:13] and len(w)<=18+(int(h[9:13],16)&4095)
                        for h in headers),"late_panel_header")
        if w.endswith(b"\r"):
            hw._require(len(w)==18+(int(w[9:13],16)&4095),"late_panel_size")
            try:batch_group(self.key,w)
            except ValueError as exc:
                if str(exc)!="parameter_checksum":raise
        self.wire=w


class WriteGap(LostReply):
    """Quarantine at most one delayed reply; never resume the transaction."""
    def __init__(self,record,exc):
        import slave_r16 as s
        import pace_protocol as p
        self.record=record
        self.op=record.get("attempted_action")
        self.key=record["stage"]
        self.reason=str(exc)
        self.wire=b""
        self.complete=False
        hw._require(self.reason=="rx_timeout" and self.op in OPS and self.op!="read_all"
            and record.get("intent")==self.op and record["supervised"] and record["continuous"]
            and record.get("tx_authorized") and record["frames_accepted"]==record["tx_attempts"]
            and record["io_ms"][self.key]["rx_bytes"]==len(exc.wire)
            and not any(k in record for k in ("approved_action","parameter_mode","discard","read_b1")),
            "invalid_write_gap")
        tx=record.get("transaction")
        self.post=tx is None
        if self.post:
            self.command=int(self.key,16)
            i=COMMANDS.index(self.command)
            hw._require(record["tx_attempts"]==i+1 and record["bytes_accepted"]==sum(map(len,hw.WIRE[:i+1])),"invalid_post_poll")
            self.size=s.LENGTHS[i]
            self.phase="post_poll"
        else:
            hw._require(tx.op==self.op and record["tx_attempts"]>=5,"invalid_write_step")
            if self.key in ("9A","B2") or self.op in EDITS and self.key!=self.op[5:]:
                self.size=20 if self.key=="9A" else 18
                self.phase="ack"
            else:
                self.phase="readback"
                self.size=30 if self.key=="B1" else 18+len(tx.result["target"])
        self.header=f"~25{s.PROFILE.rx:02X}4600{p.length_word(self.size-18):04X}".encode()
        if exc.wire:self.inspect(exc.wire,True)

    def inspect(self,chunk,late):
        if self.post:return super().inspect(chunk,True)
        import pace_protocol as p
        import slave_r16 as s
        wire=self.wire+chunk
        hw._require(chunk and not self.complete and len(wire)<=self.size,"unexpected_input_or_hangup")
        prefix=self.header[:7]
        negative=(wire[:7]==prefix[:len(wire)] and len(wire)<=18 and
                  (len(wire)<9 or wire[7:9]!=b"00") and wire[9:13]==b"0000"[:max(0,len(wire)-9)])
        normal=wire[:13]==self.header[:len(wire)]
        if not wire.endswith(b"\r"):
            hw._require(re.fullmatch(rb"~[0-9A-F]*",wire) and
                ((normal and len(wire)<self.size) or (negative and len(wire)<18)),"invalid_late_prefix")
            self.wire=wire
            return
        hw._require((normal and len(wire)==self.size) or (negative and len(wire)==18),"unexpected_reply")
        try:p.parse_response(wire,s.PROFILE.rx)
        except ValueError as err:
            if not (negative and str(err)=="BMS return code"):raise
        self.complete=True


def vanished_only(detail):
    errors=detail.get("proc_detail",{})
    count=errors.get("other_fd_vanished")
    return (len(errors)==1 and type(count) is int and count>0
            and detail.get("self_visible") is True
            and all(type(detail.get(k)) is int and detail[k]==1 for k in
                    ("self_holder_fds","visible_holder_fds","visible_holder_pids")))


def after_loss(fd,baseline,record):
    # The current slot is already cancelled. Never use an incomplete
    # inventory as permission to transmit, including a manual operation.
    hw._check(fd,baseline)
    try:
        hw._own(fd,baseline)
    except hw.InventoryFault as exc:
        d=exc.inventory_detail
        if not (record.get("supervised") and record.get("continuous")
                and record.get("local_checks_passed") and record.get("tx_authorized")
                and not any(k in record for k in ("transaction","intent","attempted_action",
                    "approved_action","parameter_mode","read_b1","approved_b1"))
                and d["causes"]==["incomplete_scan"] and vanished_only(d)):
            raise
        hw._unique()
        hw._check(fd,baseline)
        # Keep late input for the existing bounded reply parser.
        return d


def discardable_inventory(record,detail):
    # Only ordinary monitoring. Never continue a partially completed poll.
    steps=("C2","C1","42","44","final_quiet")
    stage=record["stage"]
    if (stage not in steps or not record.get("supervised") or not record.get("continuous")
            or not record.get("tx_authorized") or not record.get("local_checks_passed")
            or any(k in record for k in ("transaction","intent","attempted_action","approved_action",
                   "parameter_mode","read_b1","approved_b1","quality_reasons","discard"))):
        return False
    i=steps.index(stage)
    return (detail["causes"] in (["incomplete_scan"],["incomplete_scan","recheck_failed"])
            and (vanished_only(detail)
                 or (detail["proc_detail"]=={"other_fd_late":1}
                     and detail["causes"]==["incomplete_scan","recheck_failed"]
                     and record.get("last_inventory_recheck")==dict(
                         cycle=record["cycle"],stage=stage,cause="other_fd_vanished",passed=False)))
            and detail.get("self_visible") is True
            and detail.get("self_holder_fds")==detail["visible_holder_fds"]==detail["visible_holder_pids"]==1
            and record["tx_attempts"]==record["frames_accepted"]==i
            and record["bytes_accepted"]==sum(map(len,hw.WIRE[:i])))


def run(mode, interval, record):
    hw._require(mode in MODES and interval in INTERVALS, "unsupported_session")
    guard(12)
    record["stage"] = "preflight"
    baseline = hw._before(record)
    if mode == "preflight":
        return
    record["stage"] = "ownership"
    challenge("ownership", "ATTESTO ESCLUSIVA", 60)
    record["operator_attested"] = True
    record["stage"] = "opening"
    challenge("opening", "APRI "+ROLE, 30)
    record["stage"] = "recheck"
    hw._require(hw._before(record) == baseline and hw._binding() == baseline, "changed_before_open")
    fd = None
    try:
        record["stage"] = "open"
        fd = os.open(hw.NODE, hw.FLAGS)
        record["serial_opened"] = True
        record["stage"] = "lock"
        hw._require(hw._key(os.fstat(fd)) == baseline[0], "opened_wrong_node")
        hw._lock(fd)
        record["stage"] = "post_open"
        hw._own(fd, baseline)
        hw._idle(fd)
        record["stage"] = "termios"
        hw._raw(fd)
        record["stage"] = "modem"
        fcntl.ioctl(fd, termios.TIOCMBIC, struct.pack("i", hw.MASK))
        hw._modem(fd)
        hw._own(fd, baseline)
        hw._quiet(fd, baseline)
        record["local_checks_passed"] = True
        if mode != "open_only":
            record["stage"] = "reading"
            scope = "ASSISTITA" if mode=="supervised" else "3 CICLI" if mode == "trial" else "CONTINUA"
            if mode in SCOPES:
                scope = "PARAM " + mode.upper()
            challenge("reading", f"LEGGI {ROLE} {scope} {interval}S", 30, fd, baseline)
            record["tx_authorized"] = True
            record["inventory_rechecks"] = 0
            if mode in SCOPES:
                record["parameter_mode"]=mode
            record["continuous"] = mode in ("continuous","supervised")
            record["supervised"] = mode=="supervised"
            number = 1
            while True:
                inventory_gap=None
                loss=None
                cancelled=None
                panel_gap=None
                lost_inventory=None
                if (ROLE=="MASTER" or record.get("intent")=="read_all") and mode=="supervised" and (record.get("intent") or record.get("read_b1")):
                    record["manual_precheck"]=True
                try:
                    obs = cycle(fd, baseline, record, number)
                except hw.InventoryFault as exc:
                    if not discardable_inventory(record,exc.inventory_detail):
                        raise
                    # Keep the existing descriptor and lock. No more TX in this
                    # slot. The next C2 requires a complete first inventory.
                    hw._unique()
                    hw._check(fd,baseline)
                    hw._idle(fd)
                    inventory_gap=exc.inventory_detail
                    record["discard"]=True
                    obs=None
                except PollLoss as exc:
                    if record.get("manual_precheck"):
                        hw._require(not any(k in record for k in ("transaction","attempted_action",
                                    "approved_action","approved_b1","parameter_mode")),"unsafe_cancel")
                        if record.pop("read_b1",False):
                            cancelled="read_clock"
                        else:
                            cancelled=record.pop("intent")
                    loss=LostReply(record,exc,panel=cancelled=="read_all")
                    lost_inventory=after_loss(fd,baseline,record)
                    record["discard"]=True
                    obs=None
                finally:
                    record.pop("manual_precheck",None)
                if mode in SCOPES:
                    break
                result=None
                if record.get("intent"):
                    try:
                        obs,result=transact(fd,baseline,record,obs,number)
                    except PollLoss as exc:
                        if record["intent"]=="read_all":
                            hw._require("attempted_action" not in record,"panel_scope")
                            tx=record.get("transaction")
                            if tx is not None:
                                loss=PanelGap(record,exc,tx)
                                panel_gap=tx.result["rows"]
                                record.pop("transaction")
                                record.pop("approved_action")
                                record.pop("intent")
                            else:
                                panel_gap=record.pop("completed_panel")
                                record.pop("intent")
                                loss=LostReply(record,exc,panel=True)
                        else:
                            loss=WriteGap(record,exc)
                            record.pop("transaction",None)
                            record.pop("attempted_action")
                            record.pop("intent")
                        lost_inventory=after_loss(fd,baseline,record)
                        record["discard"]=True
                        obs=None
                        record["io_ms"]={loss.key:record["io_ms"][loss.key]}
                        record["exchange_ms"]={loss.key:record["exchange_ms"][loss.key]}
                clock_wire=None
                if record.get("read_b1"):
                    if not record.get("discard"):
                        clock_wire=read_clock(fd,baseline,record,obs,number)
                    record.pop("read_b1")
                stamp = monotonic()
                token = secrets.token_hex(12)
                dropped = record.pop("discard", False)
                reasons=record.get("quality_reasons")
                metadata={"clock_wire":clock_wire} if clock_wire else {}
                if dropped:
                    record["strict_first_inventory"] = True
                    metadata=(dict(inventory_gap=inventory_gap,stage=record["stage"],
                                   reason=next(iter(inventory_gap["proc_detail"])),tx_attempts=record["tx_attempts"])
                              if inventory_gap else dict(panel_gap=panel_gap,stage=loss.key,reason=loss.reason)
                              if panel_gap is not None else dict(write_gap=loss.op,phase=loss.phase,stage=loss.key,reason=loss.reason)
                              if isinstance(loss,WriteGap) else dict(stage=loss.key,reason=loss.reason,transport_loss=True,cancelled_precheck=cancelled)
                              if loss else dict(stage="42",reason="measurement_quality",issues=reasons)
                              if reasons else dict(stage="final_quiet",reason="other_fd_vanished"))
                    if lost_inventory is not None:
                        metadata["after_loss_inventory"]=lost_inventory
                emit("discard" if dropped else "sample", interval_s=interval, number=number, stamp=stamp, token=token,
                     observations=obs, **({"action_result":result} if result else {}), exchange_ms=record["exchange_ms"], io_ms=record["io_ms"], **metadata,
                     inventory_rechecks=record["inventory_rechecks"],
                     last_inventory_recheck=record.get("last_inventory_recheck"))
                if mode == "trial" and number == 3:
                    break
                record["stage"] = "interval"
                # Late HA timers may cancel a slot, never authorize late TX.
                grace=SKIP_LIMIT if mode=="supervised" else GRACE
                while True:
                    guard(interval + grace + 1)
                    nxt="NEXT "+token
                    skip="SKIP "+token if mode=="supervised" else None
                    choices,pauses,clock={}, {}, None
                    expected=nxt
                    if record["continuous"] and not dropped:
                        choices={f"PREPARE {op} {token}":op for op in OPS} if mode=="supervised" else {}
                        clock="NEXT_B1 "+token
                        pauses={f"PAUSE {n} {token}":n for n in INTERVALS} if mode=="supervised" else {}
                        expected=(nxt,clock,*choices,*pauses)
                    due=stamp+interval
                    if loss and loss.reason=="rx_timeout":
                        reply=receive(expected,due+grace,fd,baseline,skip,late=loss)
                    else:
                        reply=receive(expected,due+grace,fd,baseline,skip)
                    now=monotonic()
                    hw._require(now>=due,"early_cycle")
                    skipped = skip is not None and reply==skip
                    gap = None
                    if skipped:
                        hw._require(due+GRACE<=now<due+SKIP_LIMIT,"invalid_skip")
                        hw._check(fd,baseline)
                    else:
                        hw._require(now<due+GRACE,"late_parent")
                        if not loss:
                            break
                        hw._quiet(fd,baseline)
                    try:
                        hw._own(fd,baseline)
                    except hw.InventoryFault as exc:
                        d=exc.inventory_detail
                        if not (mode=="supervised" and (skipped or reply==nxt)
                                and record["tx_authorized"] and record["local_checks_passed"]
                                and not any(k in record for k in ("transaction","intent","attempted_action",
                                    "approved_action","parameter_mode","read_b1","approved_b1"))
                                and d["causes"]==["incomplete_scan"]
                                and vanished_only(d)
                                and d.get("self_visible") is True
                                and d.get("self_holder_fds")==d["visible_holder_fds"]==d["visible_holder_pids"]==1):
                            raise
                        gap=d
                        hw._unique()
                    hw._check(fd,baseline)
                    hw._idle(fd)
                    if not skipped and gap is None:
                        break
                    # Consume the slot without TX. Keep the late-frame guard until
                    # the next regular deadline. No pending action is replayed.
                    number+=1
                    token=secrets.token_hex(12)
                    dropped=True
                    record.update(cycle=number,strict_first_inventory=True,tx_attempts=0,
                                  frames_accepted=0,bytes_accepted=0,io_ms={},exchange_ms={})
                    stamp=monotonic()
                    emit("discard",interval_s=interval,number=number,stamp=stamp,token=token,
                         observations=None,stage="interval",tx_attempts=0,
                         reason="other_fd_vanished" if gap else "late_parent",
                         **({"inventory_gap":gap} if gap else {}),
                         lag_ms=round((now-due)*1000,2),io_ms={},exchange_ms={})
                new_interval=interval
                if reply in pauses:
                    new_interval=pauses[reply]
                elif clock and reply==clock:
                    record["read_b1"]=True
                    record["strict_first_inventory"]=True
                elif reply in choices:
                    record["intent"]=choices[reply]
                    record["strict_first_inventory"]=True
                interval=new_interval
                number += 1
    finally:
        guard(0)
        record["tx_authorized"] = False
        if fd is not None:
            try:
                os.close(fd)
            except BaseException:
                record["stage"] = "close"
                raise
            record["serial_closed"] = True
    record["stage"] = "post_close"
    guard(12)
    hw._require(hw._before(record) == baseline, "changed_after_close")


def master_profile():
    # Process-local constants. FF is for the verified C2 discovery frame ONLY.
    import actions,parameters,slave_r16, param_session
    global ROLE
    ROLE="MASTER"
    slave_r16.PROFILE=slave_r16.Profile(1,1,1)
    slave_r16.WIRE=hw.WIRE=(b"~25FF46C20000FD6E\r",*hw.WIRE[1:])
    actions.RX=parameters.RX=param_session.RX=1

def bind_reader(role, packet):
    import binding, slave_r16
    data = binding.decode(role, packet)
    if role == "master":
        master_profile()
    serial = data["usb_serial"]
    hw.audit.USB = ("0403", "6001", serial)
    hw.audit.BY_ID = binding.adapter_path(serial)
    slave_r16.IDENTITY = slave_r16.Identity(data["bms_serial"], data["pack_serial"])


def main():
    if (not sys.flags.isolated or not sys.dont_write_bytecode or not (len(sys.argv)==3 or (len(sys.argv)==4 and sys.argv[3]=="master" and sys.argv[1]=="supervised"))
            or sys.argv[1] not in MODES or sys.argv[2] not in {str(n) for n in INTERVALS}
            or not all(stat.S_ISFIFO(os.fstat(i).st_mode) for i in (0, 1))):
        return 2
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
        signal.signal(sig, watchdog if sig==signal.SIGALRM else hw._abort)
    record = dict(stage="init", serial_opened=False, serial_closed=False, cycle=0)
    try:
        # A single bounded packet from the HA parent before any port access.
        guard(5)
        bind_reader("master" if len(sys.argv)==4 else "slave", os.read(0, 256))
        guard(0)
        run(sys.argv[1], int(sys.argv[2]), record)
    except BaseException as exc:
        guard(0)
        inv = record.get("inventory", {})
        msg = str(exc) if isinstance(exc, (ValueError, TimeoutError)) else type(exc).__name__
        if msg == "preflight_refused":
            msg += " " + ",".join(inv.get("reasons") or [])
        emit("fault", stage=record["stage"], reason=msg[:125], cycle=record["cycle"],
             opened=record["serial_opened"], closed=record["serial_closed"],
             exchange_ms=record.get("exchange_ms",{}), io_ms=record.get("io_ms",{}),
             attempted_action=record.get("attempted_action"),
             parameter_failure=record.get("parameter_failure"),
             inventory_detail=getattr(exc, "inventory_detail", None),
             inventory_rechecks=record.get("inventory_rechecks",0),
             last_inventory_recheck=record.get("last_inventory_recheck"),
             cycle_tx_attempts=record.get("tx_attempts", 0),
             cycle_frames_accepted=record.get("frames_accepted", 0),
             alarm_hex=record.get("alarm_hex"), alarm_details=record.get("alarm_details"),
             rejected_42=record.get("rejected_42"), errno=getattr(exc, "errno", None))
        return 2
    finally:
        guard(0)
    emit("complete", opened=record["serial_opened"], closed=record["serial_closed"],
         cycles=record["cycle"], parameter_rows=record.get("parameter_rows"),
         inventory_rechecks=record.get("inventory_rechecks",0),
         last_inventory_recheck=record.get("last_inventory_recheck"))
    return 0
