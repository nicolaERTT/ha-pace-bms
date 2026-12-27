"""Event-driven supervisor. No serial I/O in Home Assistant's process."""
import asyncio
from datetime import datetime, timezone
from hashlib import sha256
import json
import secrets
import logging
import math
from pathlib import Path
import re
import sys
from time import monotonic

from . import binding
from .parameters import WRITE, PANEL_PLAN, partial_groups, panel_groups, proposal, decode as group_decode
from .actions import OPS, EDITS, validate_obs, verify_result, clock_value
from .parameters import SCOPES, validate_batch, payload as parameter_payload
from .integrity import READER_SHA256
from .soc_policy import ACCEPTED, ratio, verify_42, quality_42

DOMAIN = "pace_yilink"
NAME = "PACE BMS Advanced"
MODES = ("preflight", "open_only", "trial", "continuous", "supervised", *SCOPES)
INTERVALS = (5, 10, 15, 30, 60)
READER = Path(__file__).with_name("reader.pyz")
_LOG = logging.getLogger(__name__)


def vanished_only(detail):
    errors=detail.get("proc_detail",{})
    count=errors.get("other_fd_vanished")
    return (len(errors)==1 and type(count) is int and count>0
            and detail.get("self_visible") is True
            and all(type(detail.get(k)) is int and detail[k]==1 for k in
                    ("self_holder_fds","visible_holder_fds","visible_holder_pids")))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify_reader():
    require(not READER.is_symlink() and sha256(READER.read_bytes()).hexdigest() == READER_SHA256,
            "reader_integrity")


def check_status44(b):
    """Second check on the raw bytes, independent of the worker's alarm labels."""
    raw = bytes.fromhex(b["raw_payload_hex"])
    require(len(raw) == 38 and raw[:3] == b"\x00\x01\x0f" and raw[18] == 6
            and raw[37] == b["ptype"] and list(raw[28:37]) == b["status_bytes"],
            "inconsistent_44")
    # Protection 1/2, system, control, fault, balance 1/2, warning 1/2.
    # Status2 bit 7 denotes full. The 16th balancing bit is forbidden.
    allowed = (0, 0x80, 0xBF, 0x31, 0, 0xFF, 0x7F, 0, 0)
    system = raw[30]
    if system & 0x08:
        require(raw[37] == 0x31 and not system & 0x10, "unqualified_status3")
    require(not any(raw[3:18]+raw[19:28]) and
            not any(value & ~mask for value, mask in zip(raw[28:37],allowed)), "alarm_review")


# Labels from PBmsTools Config/Language/Language.xls, Status1,2,5,8,9.
_BMS_LABELS = {
    "cell_overvoltage":"Sovratensione cella", "cell_undervoltage":"Sottotensione cella",
    "cell_low_voltage":"Sottotensione cella", "pack_overvoltage":"Sovratensione batteria",
    "pack_undervoltage":"Sottotensione batteria", "pack_low_voltage":"Sottotensione batteria",
    "charge_overcurrent":"Sovracorrente in carica", "discharge_overcurrent":"Sovracorrente in scarica",
    "charger_high_voltage":"Sovratensione caricatore", "reverse_connection":"Polarità caricatore invertita",
    "short_circuit":"Cortocircuito", "sampling_fault":"Campionamento", "cell_fault":"Cella",
    "ntc_fault":"Sonda NTC", "discharge_mos_fault":"MOS scarica", "charge_mos_fault":"MOS carica",
    "lang:170.0":"Scheda limitazione corrente", "lang:171.0":"Riscaldatore",
    "lang:161.0":"Sovratensione batteria", "lang:164.13":"SOC basso",
}
for keys, name in (
    (("164.5","171.5"),"Temperatura alta in carica"),
    (("164.6","171.4"),"Temperatura alta in scarica"),
    (("164.7","171.3"),"Temperatura bassa in carica"),
    (("164.8","171.2"),"Temperatura bassa in scarica"),
    (("164.9","172.0"),"Temperatura ambiente alta"),
    (("164.11","173.0"),"Temperatura ambiente bassa"),
    (("164.12","171.1"),"Temperatura MOS alta"),
):
    _BMS_LABELS.update({"lang:"+k:name for k in keys})


def bms_event(details):
    """Report only signals actually present. Keep unqualified codes separate."""
    unknown = list(details.get("issues",()))
    event = {key:[_BMS_LABELS.get(code,code) for code in details.get(key,())]
             for key in ("warnings","protections","faults")}
    def channel(label,value):
        if value:
            target=event["warnings"] if value in (1,2) else unknown
            target.append(f"{label} · codice {value}")
    for key,label in (("cell_alarm_codes","Cella"),("temperature_alarm_codes","Temperatura")):
        for i,value in enumerate(details.get(key,()),1):
            channel(f"{label} {i:02}",value)
    for key,label in (("charge_current_code","Corrente carica"),("total_voltage_code","Tensione batteria"),
                      ("discharge_current_code","Corrente scarica")):
        channel(label,details.get(key))
    unknown.extend(f"Status{i} 0x{v:02X}" for i,v in enumerate(details.get("unknown_status_bits",()),1) if v)
    event["unknown"]=unknown
    if not any(event.values()):
        return None
    return dict(event,utc=datetime.now(timezone.utc).isoformat())


def describe_alarm(details):
    parts = []
    for key in ("protections","faults","warnings","issues"):
        if details.get(key):
            parts.append(key+"="+",".join(details[key]))
    for key,label in (("cell_alarm_codes","cella"),("temperature_alarm_codes","temperatura")):
        parts.extend(f"{label} {i}={v}" for i,v in enumerate(details.get(key,()),1) if v)
    for key in ("charge_current_code","total_voltage_code","discharge_current_code"):
        if details.get(key):
            parts.append(f"{key}={details[key]}")
    parts.extend(f"Status{i} 0x{v:02X} non qualificato"
                 for i,v in enumerate(details.get("unknown_status_bits",()),1) if v)
    return " | ".join(parts)


def validate_envelope(observations, rejected=False,rx=2):
    o = observations
    require(o["both_c2_verified"] is True and o["firmware"] == "P15S100A-17870-1.04T",
            "identity")
    a, b = o["analog"], o["alarms"]
    check_status44(b)
    for row, command, size in ((a, 66, 60), (b, 68, 38)):
        require((row["tx_address"], row["rx_address"], row["internal_pack"], row["command"],
                 row["payload_length"]) == (1, rx, 1, command, size) and (row["issues"] == [] or (rejected and command==66)),
                "invalid_payload")
    require(not any(b[k] for k in ("protections", "warnings", "faults", "unknown_alarm_codes"))
            and not any(b["unknown_status_bits"] + b["cell_alarm_codes"] + b["temperature_alarm_codes"]
                        + [b["charge_current_code"], b["total_voltage_code"], b["discharge_current_code"]]),
            "alarm_review")

def decode(observations,rx=2):
    """Only complete, verified samples can replace the current snapshot."""
    validate_envelope(observations,rx=rx)
    o=observations
    a,b=o["analog"],o["alarms"]
    cells, temps = a["cells_mv"], a["temperatures_c"]
    require(len(cells) == 15 and len(temps) == 6 and all(type(v) is int and v > 0 for v in cells)
            and max(cells) - min(cells) == a["delta_mv"] and sum(cells) / 1000 == a["voltage_v"]
            and a["exact_voltage_match"] is True and a["cell_sum_difference_mv"] == 0,
            "inconsistent_sample")
    match = verify_42(a)
    require(match in ACCEPTED and a.get("soc_match") == match, "inconsistent_soc")
    percent = ratio(a["remaining_mah"], a["full_mah"])
    values = {f"cell_{i:02}": v for i, v in enumerate(cells, 1)}
    values.update({f"temperature_{i}": v for i, v in enumerate(temps, 1)})
    values.update(voltage=a["voltage_v"], current=a["current_a"],
                  power=round(a["voltage_v"] * a["current_a"], 2),
                  soc=a["soc"], soh=a["soh"], cycles=a["cycles"],
                  soc_calculated=float(round(percent, 2)), soc_byte=a["trailing_byte"],
                  soc_gap=float(round(percent - a["trailing_byte"], 2)),
                  remaining=a["remaining_mah"] / 1000, full=a["full_mah"] / 1000,
                  design=a["design_mah"] / 1000, delta=a["delta_mv"],
                  lowest=min(cells), highest=max(cells), low_index=cells.index(min(cells)) + 1,
                  high_index=cells.index(max(cells)) + 1, cell_07_gap=max(cells) - cells[6])
    require(all(type(v) in (float, int) and math.isfinite(v) for v in values.values()), "invalid_value")
    values.update(balancing=bool(b["balancing_cells"]),
                  balance_cells=", ".join(map(str, b["balancing_cells"])) or "—",
                  charge_mos=b["charge_mos_indicator"], discharge_mos=b["discharge_mos_indicator"],
                  ac_in=b["acin_indicator"], heater=b["heater_indicator"],
                  limit=b["limit_indicator"], full_indicator=b["fully_indicator"],
                  firmware=o["firmware"])
    return values


class Runtime:
    def __init__(self, hass, entry):
        self.hass = hass
        self.entry = entry
        self.role="master" if getattr(entry,"unique_id",None)=="yilink_master" else "slave"
        self.binding = binding.validate(self.role, entry.data)
        self.adapter_label = binding.label(self.role, self.binding)
        self.rx=1 if self.role=="master" else 2
        self.changes=None
        self.listeners = set()
        self.status = "idle"
        self.control_id=secrets.token_hex(12)
        self.last_error = None
        self.previous_fault = None
        self.status3_counts = {}
        self.inventory_rechecks = 0
        self.last_inventory_recheck = None
        self.inventory_fault = None
        self.rejected_42 = None
        self.alarm_hex = None
        self.alarm_details = {}
        self.values = {}
        self.stamp = None
        self.last_valid = None
        saved = getattr(entry,"data",{}).get("poll_seconds",15)
        self.preferred = saved if type(saved) is int and saved in INTERVALS else 15
        self.interval = self.preferred
        self.pending_interval = None
        self.skip_pending = False
        self.last_bms_event = self.bms_event = None
        self.count = 0
        self.soc_counts = dict.fromkeys(ACCEPTED, 0)
        self.task = self.proc = self.pending = self.owner = self.timer = None
        self.stopping = self.unloaded = False
        self.prompt = None
        self.mode = None
        self.parameter_snapshot = self.parameter_failure = None
        self.closed = None
        self.offer=self.intent=self.last_action=self.prior_action=self.recent=None
        self.clock_sample=self.clock_request=self.clock_phase=None
        self.discarded = 0
        self.consecutive_discards=0
        self.discard_counts={}
        self.last_discarded_42=None
        self.exchange_ms={}
        self.max_exchange_ms={}
        self.last_io={}
        self.max_rx_ms={}
        self.next_lag_ms=None
        self.max_next_lag_ms=0
        self.delivery_ms=None
        self.max_delivery_ms=0
        self.last_discard = self.restart_id = None

    @property
    def fresh(self):
        return (self.status == "running" and self.stamp is not None
                and 0 <= monotonic() - self.stamp < self.interval + 16)

    @property
    def busy(self):
        return self.task is not None and not self.task.done()

    def auto_enabled(self):
        return getattr(self.entry,"data",{}).get("resume_monitor") is True

    def set_auto(self, enabled):
        require(type(enabled) is bool and not self.unloaded, "invalid_setting")
        if enabled != self.auto_enabled():
            self.hass.config_entries.async_update_entry(self.entry,
                data={**self.entry.data,"resume_monitor":enabled})
            self.control_id=secrets.token_hex(12)
            self.notify()

    def resumable(self):
        return (self.auto_enabled() and self.mode=="supervised" and self.busy
                and self.status in ("running","waiting") and not self.unloaded
                and not self.stopping and not self.intent and not self.clock_request
                and not self.offer and not self.bms_event and self.proc is not None
                and self.proc.returncode is None and not self.last_error
                and (not self.last_action or self.last_action["state"] not in
                     ("queued","checking","reading","unconfirmed")))

    async def begin_monitor(self, automatic=False):
        require(self.entry.runtime_data is self and not self.unloaded and not self.busy
                and self.status in ("idle","stopped") and self.proc is None
                and not self.intent and not self.clock_request and not self.offer
                and (not automatic or (self.status=="idle" and self.auto_enabled())), "not_idle")
        seconds=self.preferred
        owner=object()
        try:
            result=await self.start(owner,"supervised",seconds)
            for stage,prefix in (("ownership","ATTESTO ESCLUSIVA"),
                                 ("opening","APRI "+self.role.upper()),
                                 ("reading",f"LEGGI {self.role.upper()} ASSISTITA {seconds}S")):
                p=self.prompt
                require(self.owner is owner and self.entry.runtime_data is self
                        and not self.unloaded and not self.stopping
                        and (not automatic or self.auto_enabled())
                        and self.mode=="supervised" and self.interval==self.preferred==seconds
                        and result==stage and p and p["stage"]==stage and monotonic()<p["deadline"]
                        and re.fullmatch(re.escape(prefix)+" [0-9A-F]{6}",p["phrase"]),
                        "monitor_scope")
                result=await self.answer(owner,stage,p["phrase"])
            require(result in ("running","waiting") and self.status==result,"start_failed")
        except BaseException:
            if self.owner is owner:
                self.request_stop()
            raise



    def select_interval(self, role, seconds):
        require(role == self.role and not self.unloaded and not self.stopping and
                type(seconds) is int and seconds in INTERVALS, "bad_interval")
        require(not self.busy or (self.mode=="supervised" and
                self.status in ("running","waiting","manual")), "busy")
        if self.preferred != seconds:
            self.hass.config_entries.async_update_entry(self.entry,
                data={**self.entry.data,"poll_seconds":seconds})
            self.preferred=seconds
            if not self.busy and self.mode != "continuous":
                self.interval=seconds
            self.notify()
        return dict(role=self.role,seconds=seconds,active=self.interval if self.busy else None)

    def notify(self):
        for callback in tuple(self.listeners):
            try:
                callback()
            except Exception:
                _LOG.exception("Aggiornamento entità PACE non riuscito")

    def _wake(self, result):
        if self.pending is not None and not self.pending.done():
            self.pending.set_result(result)
        self.pending = None

    async def start(self, owner, mode, interval):
        require(not self.busy and not self.unloaded and owner is not None, "busy")
        require(mode in MODES and type(interval) is int and interval in INTERVALS and (mode!="supervised" or interval==self.preferred), "bad_mode")
        self._clear_action()
        # A later preflight or cancelled flow must never relabel an earlier
        # fault as the result of a session with zero cycles and no open.
        if self.status == "fault":
            self.previous_fault = dict(
                discarded_cycles=self.discarded, last_discard=self.last_discard,
                mode=self.mode, interval_seconds=self.interval, valid_cycles=self.count,
                soc_matches_this_session=dict(self.soc_counts),
                status3_counts=dict(self.status3_counts),
                last_error=self.last_error, serial_closed_reported=self.closed,
                inventory_rechecks=self.inventory_rechecks,
                last_inventory_recheck=self.last_inventory_recheck,
                last_inventory_fault=self.inventory_fault, last_rejected_42=self.rejected_42,
                alarm_44_hex=self.alarm_hex, alarm_details=self.alarm_details)
        self.last_error = self.inventory_fault = self.rejected_42 = self.alarm_hex = None
        self.status3_counts = {}
        self.inventory_rechecks = 0
        self.last_inventory_recheck = None
        self.alarm_details = {}
        if mode in SCOPES or mode=="supervised":
            self.parameter_snapshot = self.parameter_failure = None
        if mode=="supervised" and self.last_action:
            self.prior_action,self.last_action=self.last_action,None
        self.control_id=secrets.token_hex(12)
        self.owner, self.mode, self.interval = owner, mode, interval
        self.pending_interval = self.bms_event = None
        self.status, self.stopping = "checking", False
        self.prompt = self.stamp = self.closed = None
        self.count, self.values = 0, {}
        self.discarded = 0
        self.consecutive_discards=0
        self.discard_counts={}
        self.last_discarded_42=None
        self.exchange_ms={}
        self.max_exchange_ms={}
        self.last_io={}
        self.max_rx_ms={}
        self.next_lag_ms=None
        self.max_next_lag_ms=0
        self.delivery_ms=None
        self.max_delivery_ms=0
        self.restart_id = self.last_discard = None
        self.soc_counts = dict.fromkeys(ACCEPTED, 0)
        self.notify()
        self.skip_pending=False
        self.pending = pending = asyncio.get_running_loop().create_future()
        self.task = self.entry.async_create_background_task(
            self.hass, self._watch(), f"PACE {self.role} reader", eager_start=False)
        return await self._response(pending)

    async def _response(self, pending):
        try:
            return await asyncio.wait_for(pending, 20)
        except BaseException:
            self.request_stop()
            raise

    async def answer(self, owner, stage, answer):
        require(self.owner is owner and self.busy and self.prompt is not None
                and self.prompt["stage"] == stage and not self.stopping, "expired")
        if (monotonic() >= self.prompt["deadline"] or answer != self.prompt["phrase"]):
            self.request_stop()
            raise ValueError("denied")
        self.prompt = None
        self.pending = pending = asyncio.get_running_loop().create_future()
        try:
            self.proc.stdin.write((answer + "\n").encode("ascii"))
            await asyncio.wait_for(self.proc.stdin.drain(), 2)
            return await self._response(pending)
        except BaseException:
            self.request_stop()
            raise

    def _cancel_timer(self):
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None

    def _terminate(self):
        if self.proc is not None and self.proc.returncode is None:
            try:
                self.proc.terminate()
            except ProcessLookupError:
                pass

    def request_stop(self):
        if self.busy and not self.stopping:
            self.stopping = True
            self.status = "stopping"
            self._cancel_timer()
            self.values = {}
            self.prompt = None
            self._terminate()
            self.notify()

    async def stop(self):
        self.request_stop()
        if self.task:
            await asyncio.shield(self.task)

    def _finish_clock(self):
        if self.clock_request:
            connection,link,_=self.clock_request
            connection.subscriptions.pop(link,None)
        self.clock_request=self.clock_phase=None

    def queue_clock(self,connection):
        require(self.mode in ("continuous","supervised") and self.busy and self.fresh
                and self.timer is not None and not self.stopping and not self.unloaded
                and monotonic()-self.stamp<self.interval and connection.user.is_admin
                and not self.intent and not self.clock_request
                and (not self.offer or monotonic()>=self.offer[3]),"clock_unavailable")
        self.offer=None
        link=("pace_yilink_read_b1",secrets.token_hex(16))
        connection.subscriptions[link]=lambda:None
        self.clock_request=(connection,link,self.stamp+self.interval+16)
        self.clock_phase="queued"
        self.notify()

    def _can_read(self):
        conn,link,limit=self.clock_request
        return (self.mode in ("continuous","supervised") and not self.stopping
                and not self.unloaded and self.busy and not self.intent and monotonic()<limit
                and link in conn.subscriptions and conn.user.is_admin)

    def _approve_clock(self,data):
        require(self.clock_request and self.clock_phase=="checking" and self._can_read()
                and data["number"]==self.count+self.discarded+1 and self.status=="running"
                and 0<=monotonic()-data["stamp"]<2 and re.fullmatch("[0-9a-f]{24}",data["token"]),
                "clock_scope")
        decode(data["observations"],self.rx)
        self.clock_phase="reading"
        self.proc.stdin.write(("B1 "+data["token"]+"\n").encode("ascii"))
        self.notify()

    def _available(self, op):
        require(self.mode=="supervised" and self.interval in INTERVALS and self.busy
                and self.fresh and self.timer is not None and not self.unloaded
                and not self.stopping and not self.intent and not self.clock_request and op in OPS
                and monotonic()-self.stamp<min(15,self.interval), "session_not_ready")
        if op=="clock":
            require(self.hass.config.time_zone=="Europe/Rome","timezone")
        validate_obs(op,self.recent)

    def prepare_action(self,connection,op,changes=None,snapshot=None):
        self._available(op)
        require(connection.user.is_admin,"admin_required")
        if op in EDITS:
            snap=self.parameter_snapshot
            require(snap and snap.get("revision",snap["captured_utc"])==snapshot,"stale_parameters")
            key=op[5:]
            require("raw_hex" in snap["groups"].get(key,{}),"unavailable_parameter")
            original=bytes.fromhex(snap["groups"][key]["raw_hex"])
            proposal(key,original,changes)
            self.changes=(original,dict(changes))
        else:
            require(changes is None and snapshot is None,"unexpected_patch")
            self.changes=None
        key=secrets.token_hex(16)
        self.offer=(connection,key,op,monotonic()+30)
        return dict(ticket=key,op=op,action=OPS[op],seconds=30)

    def confirm_action(self,connection,ticket,op,authorize,safe):
        require(self.offer and self.offer[0] is connection,"no_offer")
        _,key,target,deadline=self.offer
        self.offer=None
        require(authorize is True and safe is True and connection.user.is_admin
                and ticket==key and target==op and monotonic()<deadline,"expired")
        self._available(op)
        link=("pace_yilink",key)
        connection.subscriptions[link]=lambda:None
        # Only one next cycle. For long pauses, bound the permission to that
        # cycle and at most 9 seconds for the reader's pre-command checks.
        limit=self.stamp+self.interval+9 if self.interval>15 else monotonic()+24
        self.intent=(op,connection,link,limit)
        self.last_action=dict(op=op,state="queued",utc=datetime.now(timezone.utc).isoformat())
        self.notify()

    def _permit(self,phase):
        op,conn,link,limit=self.intent
        require(self.mode=="supervised" and self.interval in INTERVALS and not self.stopping
                and not self.unloaded and self.busy and op in OPS and self.last_action["op"]==op
                and self.last_action["state"]==phase and monotonic()<limit
                and link in conn.subscriptions and conn.user.is_admin
                and (op!="clock" or self.hass.config.time_zone=="Europe/Rome"),"approval_lost")
        return op

    def _clear_action(self):
        self.changes=None
        self._finish_clock()
        self.offer=self.recent=None
        if self.intent:
            _,conn,link,_=self.intent
            conn.subscriptions.pop(link,None)
            self.intent=None
            if self.last_action["state"] in ("queued","checking","reading"):
                self.last_action["state"]="cancelled"

    def _commit(self,data):
        require(self.intent and self.status=="manual" and data["op"]==self._permit("checking")
                and data["number"]==self.count+self.discarded+1
                and 0<=monotonic()-data["stamp"]<2 and re.fullmatch("[0-9a-f]{24}",data["token"]),
                "action_scope")
        op=data["op"]
        decode(data["observations"],self.rx)
        validate_obs(op,data["observations"])
        if op=="clock":
            require(datetime.fromisoformat(data["before"]).tzinfo is None,"clock_before")
            self.last_action["before"]=data["before"]
        suffix=""
        if op in EDITS:
            original,changes=self.changes
            key=op[5:]
            live=bytes.fromhex(data["before"])
            # A6 remaining capacity may drift. Preserve the fresh value unless
            # the user is explicitly setting that field.
            require(live==original or (key=="A6" and "Residua (mAh)" not in changes
                    and live[2:]==original[2:]),"parameters_changed")
            target=proposal(key,live,changes).hex().upper()
            self.last_action.update(before=data["before"],target=target)
            suffix=" "+target
        self.last_action["state"]="reading" if op=="read_all" else "unconfirmed"
        self.proc.stdin.write(("COMMIT "+op+" "+data["token"]+suffix+"\n").encode("ascii"))
        self.notify()

    def _next(self, token, number):
        self.timer = None
        if self.stopping or not self.busy or number != self.count + self.discarded:
            return
        try:
            require(self.status in ("running","waiting") and self.stamp is not None,"late_parent")
            lag=monotonic()-self.stamp-self.interval
            self.next_lag_ms=round(lag*1000,2)
            self.max_next_lag_ms=max(self.max_next_lag_ms,self.next_lag_ms)
            if (self.mode=="supervised" and 5<=lag<15 and not self.intent
                    and not self.clock_request and self.pending_interval is None and not self.skip_pending):
                # Cancel this opportunity. No old values, no actions, no immediate NEXT.
                self.skip_pending=True
                self._clear_action()
                self.status,self.values="waiting",{}
                self.notify()
                self.proc.stdin.write(("SKIP "+token+"\n").encode("ascii"))
                return
            require(0<=lag<5,"late_parent")
            prefix="NEXT "
            if self.clock_request:
                require(self.clock_phase=="queued" and not self.intent,"clock_phase")
                if self._can_read():
                    self.clock_phase="checking"
                    prefix="NEXT_B1 "
                else:
                    self._finish_clock()
                self.notify()
            if self.intent:
                op=self._permit("queued")
                self.last_action["state"]="checking"
                self.status="manual"
                self.values={}
                self.notify()
                prefix="PREPARE "+op+" "
            if (prefix=="NEXT " and self.mode=="supervised" and self.status=="running"
                    and self.preferred!=self.interval):
                require(self.pending_interval is None and self.preferred in INTERVALS,"pause_pending")
                self.pending_interval=self.preferred
                prefix=f"PAUSE {self.pending_interval} "
            self.proc.stdin.write((prefix + token + "\n").encode("ascii"))
        except (ValueError, OSError, RuntimeError) as exc:
            self.last_error = str(exc)[:155]
            self._terminate()

    def _timing(self, data):
        self.last_io=dict(data.get("io_ms",{}))
        for key,row in self.last_io.items():
            if "last_rx_ms" in row:
                ms=row["last_rx_ms"]
                require(type(ms) in (float,int) and math.isfinite(ms) and ms>=0,"invalid_rx_time")
                self.max_rx_ms[key]=max(self.max_rx_ms.get(key,0),ms)
        self.exchange_ms=dict(data.get("exchange_ms",{}))
        for key,ms in self.exchange_ms.items():
            require(key in ("C2","C1","42","44","B1","9A","B2",*WRITE,*WRITE.values(),*PANEL_PLAN) and type(ms) in (float,int)
                    and math.isfinite(ms) and ms>=0,"invalid_exchange_time")
            self.max_exchange_ms[key]=max(self.max_exchange_ms.get(key,0),ms)

    def _discard(self,data,reason,stage,issues=()):
        # No sample, ownership or outstanding approval survives a gap.
        require(self.mode in ("continuous","supervised") and not self.intent
                and "action_result" not in data and not self.stopping,"unexpected_discard")
        self._clear_action()
        self.discarded+=1
        self.consecutive_discards+=1
        self.discard_counts[reason]=self.discard_counts.get(reason,0)+1
        self.last_discard=dict(cycle=data["number"],stage=stage,reason=reason,
                               received_utc=datetime.now(timezone.utc).isoformat())
        if "inventory_gap" in data:
            self.last_discard.update(tx_attempts=data["tx_attempts"],causes=data["inventory_gap"]["causes"])
        inv=data.get("after_loss_inventory",data.get("inventory_gap"))
        if inv and vanished_only(inv):
            self.last_discard["other_fd_vanished"]=inv["proc_detail"]["other_fd_vanished"]
        if stage=="interval":
            self.last_discard.update(lag_ms=data["lag_ms"],tx_attempts=0)
        if data.get("transport_loss") is True or "write_gap" in data or "panel_gap" in data:
            if data.get("cancelled_precheck"):
                self.last_discard["cancelled_precheck"]=data["cancelled_precheck"]
            self.last_discard.update(rx_bytes=self.last_io[stage]["rx_bytes"],exchange_ms=self.exchange_ms[stage])
        if issues:
            self.last_discard["issues"]=list(issues)
            self.last_discarded_42=dict(self.last_discard,accepted=False,
                                       analog=data["observations"]["analog"])
        self.status,self.stamp,self.values="waiting",data["stamp"],{}
        self.owner=None
        self.notify()
        self._wake("waiting")
        # Always respect the end of the actual cycle. Never make up missed cycles.
        self.timer=asyncio.get_running_loop().call_later(
            max(0,self.interval+.05-(monotonic()-self.stamp)),self._next,data["token"],data["number"])

    def _save_panel(self,groups,captured,post=None):
        errors={k:v["failure"] for k,v in groups.items() if "failure" in v}
        self.parameter_failure=(dict(groups=errors,post=post,utc=captured) if errors or post else None)
        self.parameter_snapshot=dict(mode="panel",groups=groups,captured_utc=captured,automatic_use=False)
        return dict(op="read_all",state="partial" if errors else "verified",utc=captured,**({"post_gap":post} if post else {}))

    def _sample(self, data):
        require(self.mode in ("continuous", "trial","supervised") and data["number"] == self.count + self.discarded + 1
                and (self.mode != "trial" or self.count < 3), "sequence")
        stamp = data["stamp"]
        age=monotonic()-stamp
        if "after_loss_inventory" in data:
            inv=data["after_loss_inventory"]
            require(self.mode=="supervised" and data["event"]=="discard" and data["observations"] is None
                    and inv["causes"]==["incomplete_scan"] and vanished_only(inv)
                    and sum(k in data for k in ("transport_loss","write_gap","panel_gap"))==1
                    and "inventory_gap" not in data and data["stage"]!="interval"
                    and ("transport_loss" not in data or data["transport_loss"] is True),"invalid_loss_inventory")
        if not self.skip_pending:
            self._timing(data)
        self.delivery_ms=round(age*1000,2)
        self.max_delivery_ms=max(self.delivery_ms,self.max_delivery_ms)
        normal=(self.mode in ("continuous","supervised") and not self.intent
                and "action_result" not in data and self.stamp is not None)
        require(0 <= age < (self.interval if normal else 5) and (self.stamp is None or
                self.interval <= stamp - self.stamp < self.interval + (70 if self.intent and self.intent[0]=="read_all" else 26 if self.intent else 16)), "stale")
        require(re.fullmatch("[0-9a-f]{24}", data["token"]), "token")
        # Verify elapsed time against the old pause and acknowledge only the requested change.
        effective=data.get("interval_s",None if self.pending_interval else self.interval)
        require(type(effective) is int and effective in INTERVALS and
                effective==(self.pending_interval or self.interval), "interval_mismatch")
        self.interval=effective
        self.pending_interval=None
        if data.get("stage")=="interval" and "inventory_gap" in data:
            d=data["inventory_gap"]
            require(self.mode=="supervised" and not self.intent and not self.clock_request
                    and self.status=="waiting" and self.stamp is not None
                    and data["event"]=="discard" and data["observations"] is None
                    and data["reason"]=="other_fd_vanished" and data["tx_attempts"]==0
                    and d["causes"]==["incomplete_scan"] and vanished_only(d)
                    and d["self_visible"] is True
                    and d["self_holder_fds"]==d["visible_holder_fds"]==d["visible_holder_pids"]==1
                    and data["io_ms"]==data["exchange_ms"]=={}
                    and not any(k in data for k in ("clock_wire","action_result","issues","transport_loss","write_gap"))
                    and (5000<=data["lag_ms"]<=15000 and stamp>=self.stamp+self.interval+5
                         if self.skip_pending else 0<=data["lag_ms"]<=5000),"invalid_interval_gap")
            self.skip_pending=False
            return self._discard(data,"other_fd_vanished","interval")
        if self.skip_pending or data.get("stage")=="interval":
            require(self.skip_pending and self.mode=="supervised" and not self.intent
                    and not self.clock_request and self.status=="waiting"
                    and data["event"]=="discard" and data.get("stage")=="interval"
                    and data["reason"]=="late_parent" and data["observations"] is None
                    and data["tx_attempts"]==0 and data["io_ms"]==data["exchange_ms"]=={}
                    and "clock_wire" not in data and "action_result" not in data
                    and 5000<=data["lag_ms"]<=15000 and stamp>=self.stamp+self.interval+5,
                    "invalid_skip")
            self.skip_pending=False
            return self._discard(data,"late_parent","interval")
        if "clock_wire" in data:
            require(self.clock_request and self.clock_phase=="reading" and not self.intent
                    and self.mode in ("continuous","supervised") and data.get("event")=="sample"
                    and "action_result" not in data, "unsolicited_clock")
        elif self.clock_request:
            require(self.clock_phase=="checking" and data.get("event")=="discard","missing_clock")
        if "inventory_gap" in data:
            stage,d=data["stage"],data["inventory_gap"]
            order=("C2","C1","42","44","final_quiet")
            require(self.mode=="supervised" and not self.intent and not self.clock_request
                    and stage in order and data["event"]=="discard" and data["observations"] is None
                    and (data["reason"]=="other_fd_vanished"
                         or (data["reason"]=="other_fd_late"
                             and d["causes"]==["incomplete_scan","recheck_failed"]
                             and data.get("last_inventory_recheck")==dict(
                                 cycle=data["number"],stage=stage,cause="other_fd_vanished",passed=False)))
                    and not any(k in data for k in ("clock_wire","action_result","issues","transport_loss","write_gap"))
                    and d["causes"] in (["incomplete_scan"],["incomplete_scan","recheck_failed"])
                    and (vanished_only(d) if data["reason"]=="other_fd_vanished"
                         else d["proc_detail"]=={"other_fd_late":1}) and d["self_visible"] is True
                    and d["self_holder_fds"]==d["visible_holder_fds"]==d["visible_holder_pids"]==1
                    and data["tx_attempts"]==order.index(stage)
                    and list(self.last_io)==list(order[:min(4,order.index(stage)+1)])
                    and set(self.exchange_ms)==set(self.last_io)
                    and (stage=="final_quiet" or self.last_io[stage]=={"rx_bytes":0,"chunks":0}),
                    "invalid_inventory_gap")
            return self._discard(data,data["reason"],stage)
        if "panel_gap" in data:
            rows,stage,reason=data["panel_gap"],data["stage"],data["reason"]
            require(self.mode=="supervised" and self.status=="manual" and self.intent
                    and self.intent[0]=="read_all" and not self.clock_request and not self.stopping
                    and self.last_action["op"]=="read_all" and self.last_action["state"]=="reading"
                    and data["event"]=="discard" and data["observations"] is None
                    and not any(k in data for k in ("write_gap","transport_loss","action_result","issues","clock_wire"))
                    and list(self.last_io)==[stage] and list(self.exchange_ms)==[stage]
                    and type(rows) is list and (stage in ("C2","C1","42","44") or reason=="rx_timeout" and self.exchange_ms[stage]>=2000
                    or reason=="parameter_checksum" and 18<=self.last_io[stage]["rx_bytes"]<=44),"invalid_panel_gap")
            post=None
            if stage in ("C2","C1","42","44"):
                size=self.last_io[stage]["rx_bytes"]
                limit={"C2":98,"C1":58,"42":138,"44":94}[stage]
                require(type(size) is int and ((reason=="rx_timeout" and 0<=size<=limit and self.exchange_ms[stage]>=2000)
                        or (reason=="checksum" and (size==limit or (stage in ("C2","C1") and size==18)))
                        or (size==18 and re.fullmatch(r"rtn_(?!00)[0-9A-F]{2}",reason))),"post_panel_reason")
                groups=panel_groups(rows,self.rx)
                post=stage
            else:
                groups=partial_groups(rows,self.rx,stage,"Timeout" if reason=="rx_timeout" else "Checksum errato")
            self.last_action=self._save_panel(groups,datetime.now(timezone.utc).isoformat(),post)
            self._clear_action()
            return self._discard(data,reason,stage)
        if "write_gap" in data:
            op,stage,phase=data["write_gap"],data["stage"],data["phase"]
            require(self.mode=="supervised" and self.status=="manual" and self.intent
                    and self.intent[0]==op and op in OPS and op!="read_all"
                    and self.last_action and self.last_action["op"]==op
                    and self.last_action["state"]=="unconfirmed" and not self.clock_request
                    and data["event"]=="discard" and data["reason"]=="rx_timeout"
                    and data["observations"] is None and not self.stopping
                    and not any(k in data for k in ("action_result","clock_wire","transport_loss","issues"))
                    and list(self.last_io)==list(self.exchange_ms)==[stage]
                    and self.exchange_ms[stage]>=2000,"invalid_write_gap")
            ack=WRITE[op[5:]] if op in EDITS else "B2" if op=="clock" else "9A"
            expected={"ack":{ack:20 if ack=="9A" else 18},
                      "post_poll":{"C2":98,"C1":58,"42":138,"44":94},
                      "readback":({op[5:]:18+len(self.last_action["target"])} if op in EDITS
                                  else {"B1":30} if op=="clock" else {})}
            size=self.last_io[stage]["rx_bytes"]
            require(stage in expected.get(phase,{}) and type(size) is int
                    and 0<=size<=expected[phase][stage],"invalid_write_stage")
            self.last_action.update(timeout_stage=stage,timeout_phase=phase,
                rx_bytes=size,exchange_ms=self.exchange_ms[stage],monitoring_resumed=True)
            if op=="clock":self.clock_sample=None
            if op in EDITS:self.parameter_snapshot=None
            self._clear_action()
            return self._discard(data,"rx_timeout",stage)
        if data.get("transport_loss") is True:
            stage,reason=data["stage"],data["reason"]
            expected={"C2":98,"C1":58,"42":138,"44":94}
            require((self.role=="master" or (self.role=="slave" and ((not self.intent and (stage=="C1" or reason=="rx_timeout" or (stage in ("42","44") and reason.startswith("rtn_")))) or (self.intent and self.intent[0]=="read_all")) and not self.clock_request)) and self.mode=="supervised"
                    and "action_result" not in data and "clock_wire" not in data
                    and data.get("event")=="discard"
                    and data["observations"] is None and "issues" not in data
                    and stage in expected and list(self.last_io)==list(expected)[:list(expected).index(stage)+1]
                    and set(self.exchange_ms)==set(self.last_io),"invalid_poll_loss")
            size=self.last_io[stage]["rx_bytes"]
            require(type(size) is int and (
                    (reason=="rx_timeout" and 0<=size<=expected[stage] and self.exchange_ms[stage]>=2000)
                    or (reason=="checksum" and (size==expected[stage] or (stage in ("C2","C1") and size==18)))
                    or (stage in ("C2","C1","42","44") and size==18 and re.fullmatch(r"rtn_(?!00)[0-9A-F]{2}",reason))),
                    "invalid_poll_loss")
            cancelled=data.get("cancelled_precheck")
            if self.intent:
                require(not self.clock_request and self.status=="manual" and self.last_action
                        and self.last_action["state"]=="checking"
                        and cancelled==self.intent[0]==self.last_action["op"],"unsafe_cancel")
                self._clear_action()
            elif self.clock_request:
                require(self.clock_phase=="checking" and cancelled=="read_clock","unsafe_cancel")
            else:
                require(cancelled is None,"unsolicited_cancel")
            return self._discard(data,reason,stage)
        if data.get("event")=="discard" and data.get("stage")=="42":
            o=data["observations"]
            validate_envelope(o,rejected=True,rx=self.rx)
            issues=quality_42(o["analog"],self.rx)
            require(issues and data.get("issues")==issues and data.get("reason")=="measurement_quality",
                    "unexpected_discard")
            return self._discard(data,"measurement_quality","42",issues)
        values = decode(data["observations"],self.rx)
        if self.intent:
            op,_,_,_=self.intent
            result=data["action_result"]
            require(self.last_action["state"]==("reading" if op=="read_all" else "unconfirmed") and data["event"]=="sample"
                    and self.mode=="supervised" and self.status=="manual"
                    and result.get("before")==self.last_action.get("before"),"unconfirmed")
            verify_result(op,result,data["observations"])
            captured=datetime.now(timezone.utc).isoformat()
            if op=="read_all":
                groups=panel_groups(result["rows"],self.rx)
                self.last_action=self._save_panel(groups,captured)
            if op in EDITS:
                require(result["target"]==self.last_action["target"],"target_mismatch")
                key=op[5:]
                updated=group_decode(key,bytes.fromhex(result["after"]))
                updated["updated_utc"]=captured
                self.parameter_snapshot["groups"][key]=updated
                self.parameter_snapshot["revision"]=captured
            if op!="read_all":self.last_action=dict(result,state="verified",utc=captured)
            if op=="clock":
                self.clock_sample=dict(value=result["after"],source="B2",utc=self.last_action["utc"])
            self._clear_action()
        else:
            require("action_result" not in data,"unsolicited_action")
        if self.mode=="supervised":
            self.recent=data["observations"]
            if self.offer:
                try:
                    require(monotonic()<self.offer[3] and data["event"]=="sample","expired")
                    validate_obs(self.offer[2],self.recent)
                except (ValueError, KeyError):
                    self.offer=None
        if data.get("event") == "discard":
            check = data.get("last_inventory_recheck") or {}
            require(self.mode in ("continuous","supervised") and data.get("stage") == "final_quiet"
                    and data.get("reason") == "other_fd_vanished"
                    and check.get("passed") is True and check.get("cycle") == data["number"]
                    and check.get("stage") in ("C2","C1","42","44")
                    and check.get("cause") == "other_fd_vanished", "unexpected_discard")
            return self._discard(data,"other_fd_vanished","final_quiet")
        if "clock_wire" in data:
            wire=data["clock_wire"].encode("ascii")
            value=clock_value(parameter_payload("B1",wire,self.rx)).isoformat()
            if age<5:
                self.clock_sample=dict(value=value,source="B1",utc=datetime.now(timezone.utc).isoformat())
            self._finish_clock()
        if age>=5:
            return self._discard(data,"late_delivery","core")
        self.consecutive_discards=0
        system = "0x%02X" % data["observations"]["alarms"]["status_bytes"][2]
        self.status3_counts[system] = self.status3_counts.get(system,0)+1
        self.soc_counts[data["observations"]["analog"]["soc_match"]] += 1
        self.values, self.stamp = values, stamp
        self.status, self.count = "running", self.count + 1
        self.last_valid = datetime.now(timezone.utc)
        self.last_error = self.alarm_hex = None
        self.inventory_fault = None
        self.alarm_details = {}
        self.rejected_42 = None
        self.owner = None
        self.notify()
        self._wake("running")
        if self.mode != "trial" or self.count < 3:
            self.timer = asyncio.get_running_loop().call_later(
                max(0,self.interval+.05-(monotonic()-stamp)), self._next, data["token"], data["number"])

    async def _stream(self):
        steps = [] if self.mode == "preflight" else ["ownership", "opening"]
        if self.mode in ("trial", "continuous", "supervised", *SCOPES):
            steps.append("reading")
        end = monotonic() + 16
        while True:
            async with asyncio.timeout(max(0, end - monotonic())):
                raw = await self.proc.stdout.readline()
            require(raw and len(raw) < 16384, "reader_lost")
            data = json.loads(raw)
            event = data["event"]
            if event in ("fault", "sample", "discard"):
                self.inventory_rechecks = data.get("inventory_rechecks",self.inventory_rechecks)
                self.last_inventory_recheck = data.get("last_inventory_recheck",self.last_inventory_recheck)
            if event in ("complete", "fault"):
                self.closed = data["closed"] if data["opened"] else None
                if event == "fault":
                    self._timing(data)
                    if self.mode in SCOPES:
                        self.parameter_failure = data.get("parameter_failure")
                    self.rejected_42 = None
                    self.inventory_fault = None
                    if data.get("alarm_hex"):
                        self.alarm_hex = data["alarm_hex"]
                        self.alarm_details = data.get("alarm_details") or {}
                        if data["stage"]=="44" and data["reason"] in ("alarm_review","sample_issues"):
                            self.bms_event=bms_event(self.alarm_details)
                            if self.bms_event:
                                self.last_bms_event=self.bms_event
                    reason = f'{data["stage"]}: {data["reason"]}'
                    if data["stage"] == "44" and data.get("alarm_details"):
                        detail44 = describe_alarm(data["alarm_details"])
                        if detail44:
                            reason += " | " + detail44
                    if data["reason"] == "post_open_inventory" and data.get("inventory_detail"):
                        detail = data["inventory_detail"]
                        self.inventory_fault = dict(detail, cycle=data["cycle"], stage=data["stage"],
                            cycle_tx_attempts=data["cycle_tx_attempts"],
                            cycle_frames_accepted=data["cycle_frames_accepted"],
                            received_utc=datetime.now(timezone.utc).isoformat())
                        reason += " | " + ",".join(detail["causes"])
                        if detail["proc_detail"]:
                            reason += " | " + ",".join(sorted(detail["proc_detail"]))
                        reason += f' | fd={detail["visible_holder_fds"]}, pid={detail["visible_holder_pids"]}'
                    if (data["stage"] == "42" and data["reason"] in ("analog_review", "sample_issues")
                            and data.get("rejected_42")):
                        d = data["rejected_42"]
                        self.rejected_42 = dict(d, received_utc=datetime.now(timezone.utc).isoformat())
                        if d["exact_voltage_match"] is False:
                            reason += f' | pacco-somma={d["cell_sum_difference_mv"]:+d} mV'
                        if d.get("soc_match") == "invalid":
                            reason += f' | byte={d["trailing_byte"]}, SOC={d["soc"]}%'
                        if d["issues"]:
                            reason += " | " + ",".join(d["issues"])
                    if data.get("errno") is not None:
                        reason += f' errno={data["errno"]}'
                    if self.stopping and data["reason"] == "InterruptedError" and self.closed is not False:
                        return "stopped"
                    raise ValueError(reason)
                if self.mode in SCOPES:
                    require(not self.stopping and not steps and self.prompt is None
                            and self.count==1 and data["cycles"]==1 and data["opened"] is True
                            and self.closed is True, "incomplete_parameter_session")
                    groups=validate_batch(self.mode,data["parameter_rows"])
                    require(await asyncio.wait_for(self.proc.wait(),3)==0 and not self.stopping,
                            "parameter_exit")
                    require(not await asyncio.wait_for(self.proc.stdout.read(1),2)
                            and not self.stopping,"extra_parameter_event")
                    self.inventory_rechecks=data["inventory_rechecks"]
                    self.last_inventory_recheck=data.get("last_inventory_recheck")
                    self.parameter_snapshot=dict(mode=self.mode,groups=groups,
                        captured_utc=datetime.now(timezone.utc).isoformat(),
                        automatic_use=False, correlation="ordered_requests_no_cid2_echo")
                    return self.mode+"_ok"
                require(not steps and self.prompt is None and data["cycles"] == self.count
                        and ((self.mode == "preflight" and not data["opened"])
                             or (self.mode in ("open_only", "trial") and self.closed is True))
                        and self.count == (3 if self.mode == "trial" else 0), "unexpected_exit")
                require(await asyncio.wait_for(self.proc.wait(), 3) == 0, "reader_exit")
                return self.mode + "_ok"
            if self.stopping:
                continue
            if event=="clock_ready":
                require(not steps and self.prompt is None,"unsolicited_clock")
                self._approve_clock(data)
                await asyncio.wait_for(self.proc.stdin.drain(),2)
            elif event=="authorize_action":
                require(not steps and self.prompt is None,"unsolicited_action")
                self._commit(data)
                await asyncio.wait_for(self.proc.stdin.drain(),2)
                end=monotonic()+(70 if data["op"]=="read_all" else 25)
            elif event=="parameter_start":
                require(self.mode in SCOPES and not steps and self.prompt is None
                        and self.pending is not None and self.owner is not None
                        and self.status=="reading" and data["mode"]==self.mode and self.count==0
                        and 0<=monotonic()-data["stamp"]<4
                        and re.fullmatch("[0-9a-f]{24}",data["token"]),"parameter_scope")
                decode(data["observations"],self.rx)
                self.proc.stdin.write(("PARAM "+self.mode+" "+data["token"]+"\n").encode("ascii"))
                await asyncio.wait_for(self.proc.stdin.drain(),2)
                require(not self.stopping,"stopping")
                self.owner=None
                self.count=1
                self.last_valid=datetime.now(timezone.utc)
                analog=data["observations"]["analog"]
                self.soc_counts[analog["soc_match"]]+=1
                self.status3_counts["0x%02X" % data["observations"]["alarms"]["status_bytes"][2]]=1
                self.notify()
                self._wake("parameters_started")
                end=monotonic()+len(SCOPES[self.mode])*3+19
            elif event == "confirm":
                require(steps and steps.pop(0) == data["stage"] and self.prompt is None
                        and self.pending is not None and monotonic() < data["deadline"], "prompt_order")
                self.prompt = data
                self.status = data["stage"]
                self.notify()
                self._wake(data["stage"])
                end = data["deadline"] + 15
            else:
                require(event in ("sample","discard") and not steps and self.prompt is None, "unexpected_event")
                self._sample(data)
                end = self.stamp + self.interval + 16

    async def _watch(self):
        outcome = "fault"
        try:
            await self.hass.async_add_executor_job(verify_reader)
            if self.stopping:
                outcome = "stopped"
                return
            self.proc = await asyncio.create_subprocess_exec(
                sys.executable, "-I", "-B", str(READER), self.mode, str(self.interval),
                *([self.role] if self.role=="master" else []),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL, limit=16384)
            if self.stopping:
                self._terminate()
            self.proc.stdin.write(binding.encode(self.role, self.binding))
            await asyncio.wait_for(self.proc.stdin.drain(), 2)
            outcome = await self._stream()
        except asyncio.CancelledError:
            outcome = "stopped"
            raise
        except Exception as exc:
            cause=str(exc) or type(exc).__name__
            if self.last_error and cause.endswith("InterruptedError"):
                cause=self.last_error+" · "+cause
            self.last_error=cause[:180]
            _LOG.warning("Arresto lettore PACE %s: %s", self.role,self.last_error)
        finally:
            self._cancel_timer()
            self._clear_action()
            if self.mode=="supervised" and self.last_action and self.last_action["state"]=="unconfirmed" and not self.last_action.get("monitoring_resumed"):
                outcome="fault"
                self.last_error="Esito scrittura incerto · "+(self.last_error or "verificare sul BMS")
            self.status, self.values = outcome, {}
            self.prompt = self.owner = None
            self.notify()
            if self.proc:
                self.proc.stdin.close()
                if self.proc.returncode is None:
                    if not self.stopping and outcome == "fault":
                        self._terminate()
                    try:
                        await asyncio.wait_for(self.proc.wait(), 4)
                    except TimeoutError:
                        self.proc.kill()
                        await self.proc.wait()
                        self.status, self.last_error = "fault", "forced_exit"
                self.proc = None
            if (self.status == "fault" and self.mode in ("continuous","supervised") and self.closed is True
                    and not (self.last_action and self.last_action["state"]=="unconfirmed")
                    and not self.stopping and not self.unloaded and self.last_error != "forced_exit"):
                self.restart_id = "resume_" + secrets.token_hex(12)
            self.notify()
            self.control_id=secrets.token_hex(12)
            self.stopping=False
            self.notify()
            self._wake(self.status)
