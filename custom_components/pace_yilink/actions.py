"""Shared predicates for the explicitly supervised SLAVE session only."""
from datetime import datetime, timedelta, timezone
from time import monotonic

OPS = {"clock":"Sincronizza orologio · B2", "enable":"Abilita MOS carica · 9A",
       "disable":"Disabilita MOS carica · 9A"}


def need(ok,reason):
    if not ok:
        raise ValueError(reason)


def clock_value(raw):
    need(len(raw)==6 and raw[0]<=99, "clock_size")
    return datetime(2000+raw[0],*raw[1:])


RX=2
EDITS=("edit_D1","edit_D3","edit_D5","edit_AF","edit_B6","edit_A6")
OPS.update({op:"Modifica "+op[5:] for op in EDITS})
OPS["read_all"]="Leggi parametri"

def validate_obs(op, obs, after=False):
    """Call after full Slave validation, and again after the HA decoder."""
    need(op in OPS and obs["both_c2_verified"] is True
         and obs["firmware"]=="P15S100A-17870-1.04T","action_identity")
    alarm=bytes.fromhex(obs["alarms"]["raw_payload_hex"])
    need(len(alarm)==38 and alarm[:3]==b"\x00\x01\x0f" and alarm[-1]==0x31
         and alarm[18]==6 and not any(alarm[3:18]+alarm[19:29]+alarm[32:33]+alarm[35:37])
         and not (alarm[29]&127 or alarm[30]&0x50 or alarm[31]&~0x31), "action_alarm")
    if op in ("clock","read_all") or op in EDITS:
        return
    if op=="enable":
        # Request charge permission, never override a fault or force the output.
        # Full, balancing, current and AC-in are observations, not proof of a fault.
        need(bool(alarm[30]&2)==after and obs["alarms"]["charge_mos_indicator"] is after,
             "mos_state_changed")
        return
    analog=obs["analog"]
    raw=bytes.fromhex(analog["raw_payload_hex"])
    need(len(raw)==60 and raw[46:48]==bytes(2) and analog["current_a"]==0, "current_not_zero")
    need(not alarm[29] and analog["remaining_mah"]<analog["full_mah"] and analog["soc"]<100,
         "full_charge")
    need(not any(alarm[33:35]),"balancing_active")
    # Only idle DFET on, no limiter, ACin, supply, heater or uncertain bit.
    enabled=(op=="enable") if after else (op=="disable")
    need(alarm[30]==(6 if enabled else 4) and obs["alarms"]["charge_mos_indicator"] is enabled
         and obs["alarms"]["discharge_mos_indicator"] is True,"mos_state_changed")


def verify_result(op,result,obs):
    need(result["op"]==op, "wrong_action")
    validate_obs(op,obs,True)
    if op=="read_all":
        need("rows" in result and "ack" not in result,"panel_result")
    elif op in EDITS:
        need(result["ack"]=="" and result["after"]==result["target"],"settings_readback")
    elif op=="enable":
        need(len(result["ack"])==2 and int(result["ack"],16)&2 and not int(result["ack"],16)&0x50,"mos_ack")
    elif op=="clock":
        before=datetime.fromisoformat(result["before"])
        target=datetime.fromisoformat(result["target"])
        actual=datetime.fromisoformat(result["after"])
        elapsed=result["elapsed"]
        need(result["ack"]=="" and before!=target and 0<=elapsed<5 and
             -1 <= (actual-target).total_seconds()-elapsed <= 1, "clock_readback")
    else:
        need(result["ack"]==("06" if op=="enable" else "04"),"mos_ack")


class Transaction:
    """Finite command set. No caller-supplied wire, address or clock value."""
    def __init__(self,op,obs):
        validate_obs(op,obs)
        self.op=op
        self.steps=("B1","B2","B1") if op=="clock" else ("9A",)
        self.i=0
        self.obs=obs
        self.pending=False
        self.buf=b""
        self.permit=None
        self.result={"op":op}
        self.start=monotonic()
        self.utc=datetime.now(timezone.utc)

    def expected(self):
        if self.i>=len(self.steps):
            raise ValueError("action_exhausted")
        return self.steps[self.i]

    def _time(self):
        from zoneinfo import ZoneInfo
        now=datetime.now(timezone.utc)
        need(abs((now-self.utc).total_seconds()-(monotonic()-self.start))<1,"system_time_jump")
        local=now.astimezone(ZoneInfo("Europe/Rome"))
        need(local.replace(fold=0).utcoffset()==local.replace(fold=1).utcoffset()
             and (now+timedelta(seconds=10)).astimezone(local.tzinfo).utcoffset()==local.utcoffset()
             and 2000<=local.year<=2099, "ambiguous_local_time")
        return local.replace(tzinfo=None,microsecond=0)

    def begin(self,cmd,now):
        from pace_protocol import length_word
        need(not self.pending and cmd==self.expected(),"action_order")
        self.pending=True
        self.deadline=now+2
        self.buf=b""
        if cmd=="B1":
            from parameters import request
            return request("B1")
        need(self.permit and now<self.permit and "ack" not in self.result,"missing_consent")
        if cmd=="B2":
            t=self._time()
            self.result["target"]=t.isoformat()
            need(self.result["before"]!=t.isoformat(),"clock_already_set")
            data=bytes((t.year-2000,t.month,t.day,t.hour,t.minute,t.second)).hex().upper()
        else:
            data={"enable":"00","disable":"01"}[self.op]
        body=f"250146{cmd}{length_word(len(data)):04X}{data}".encode()
        return b"~"+body+f"{-sum(body)&65535:04X}\r".encode()

    def authorize_wire(self,cmd,wire,report,now):
        need(self.pending and cmd==self.expected() and now<self.deadline,"stale_wire")
        if cmd=="B1":
            from parameters import request
            need(wire==request("B1"),"clock_query")
            return
        need(self.permit and now<self.permit and not report.get("attempted_action")
             and report.get("approved_action")==self.op,"one_use_only")
        validate_obs(self.op,self.obs)
        if cmd=="B2":
            t=self._time()
            need(t.isoformat()==self.result["target"],"clock_second_changed")
            # Payload fields are binary numbers encoded as ASCII hex, not BCD.
            body=b"250146B2400C"+b"".join(b"%02X"%v for v in (t.year-2000,t.month,t.day,t.hour,t.minute,t.second))
        else:
            body={"enable":b"2501469AE00200","disable":b"2501469AE00201"}[self.op]
        need(wire==b"~"+body+b"%04X"%((-sum(body))%65536)+b"\r","write_mismatch")
        self.permit=None
        self.sent=now
        report["attempted_action"]=self.op
        report.pop("approved_action")

    def feed(self,chunk,now):
        from pace_protocol import parse_response
        cmd=self.expected()
        need(self.pending and chunk and now<self.deadline,"action_timeout")
        need(len(chunk)<=30,"action_bounds")
        self.buf+=chunk
        size={"B1":30,"B2":18,"9A":20}[cmd]
        need(self.buf.startswith(b"~") and len(self.buf)<=size,"action_bounds")
        if b"\r" not in self.buf:
            need(len(self.buf)<size,"action_truncated")
            return False
        raw=parse_response(self.buf,RX).data
        need(len(self.buf)==size, "action_layout")
        if cmd=="B1":
            self.result["before" if self.i==0 else "after"]=clock_value(raw).isoformat()
            if self.i:
                self.result["elapsed"]=round(now-self.sent,4)
        else:
            need(hasattr(self,"sent") and self.permit is None,"action_not_sent")
            if self.op=="enable":
                need(len(raw)==1 and raw[0]&2 and not raw[0]&0x50,"action_ack")
            else:
                need(raw=={"clock":b"","disable":b"\x04"}[self.op],"action_ack")
            self.result["ack"]=raw.hex().upper()
        self.pending=False
        self.i+=1
        return True

class PanelTransaction:
    """A fixed batch or read / single write / readback, followed by a full cycle."""
    def __init__(self,op,obs):
        from parameters import PANEL_PLAN, WRITE
        validate_obs(op,obs)
        need(op in EDITS or op=="read_all","panel_op")
        self.op,self.obs=op,obs
        self.key=op[5:] if op in EDITS else None
        self.steps=(self.key,WRITE[self.key],self.key) if self.key else PANEL_PLAN
        self.i=self.sent_bytes=0
        self.pending=False
        self.permit=None
        self.result={"op":op}
        if not self.key:self.result["rows"]=[]
    def expected(self):
        return self.steps[self.i]
    def writing(self):
        return self.key is not None and self.i==1
    def _wire(self,cmd):
        from parameters import request,WRITE,validate_target
        from pace_protocol import length_word
        if not self.writing():return request(cmd)
        need(WRITE[self.key]==cmd,"wrong_setter")
        raw=bytes.fromhex(self.result["target"])
        validate_target(self.key,bytes.fromhex(self.result["before"]),raw)
        body=f"250146{cmd}{length_word(2*len(raw)):04X}{raw.hex().upper()}".encode()
        return b"~"+body+f"{-sum(body)&65535:04X}\r".encode()
    def begin(self,cmd,now):
        need(not self.pending and self.expected()==cmd,"panel_step")
        self.pending=True
        self.buf=b""
        self.deadline=now+2
        return self._wire(cmd)
    def authorize_wire(self,cmd,wire,report,now):
        need(self.pending and self.expected()==cmd and wire==self._wire(cmd)
             and now<self.deadline,"invalid_panel_wire")
        validate_obs(self.op,self.obs)
        if self.writing():
            need(self.permit and now<self.permit and not report.get("attempted_action")
                 and report.pop("approved_action",None)==self.op,"one_use_only")
            report["attempted_action"]=self.op
            self.permit=None
        elif self.key:
            need((self.i==0 and not report.get("attempted_action")) or
                 (self.i==2 and report.get("attempted_action")==self.op and self.result["ack"]==""),"edit_order")
        else:
            need(report.get("approved_action")==self.op and not report.get("attempted_action"),"read_scope")
        self.sent_bytes+=len(wire)
    def feed(self,chunk,now):
        from parameters import panel_group,batch_group
        from pace_protocol import parse_response
        need(self.pending and now<self.deadline and chunk and len(self.buf)+len(chunk)<=44,"panel_bounds")
        self.buf+=chunk
        need(self.buf.startswith(b"~"),"panel_start")
        if b"\r" not in self.buf:
            need(len(self.buf)<44,"truncated_panel")
            return False
        if self.writing():
            need(parse_response(self.buf,RX).data==b"" and len(self.buf)==18,"settings_ack")
            self.result["ack"]=""
        else:
            key=self.expected()
            group=(panel_group if self.key else batch_group)(key,self.buf)
            if self.key:
                self.result["before" if not self.i else "after"]=group["raw_hex"]
                if self.i:need(self.result["after"]==self.result["target"],"settings_readback")
            else:self.result["rows"].append([key,self.buf.decode("ascii")])
        self.i+=1
        self.pending=False
        return True
