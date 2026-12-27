RX=2
"""Finite continuation of a fully validated SLAVE cycle, no arbitrary commands."""
from parameters import SCOPES, check, decode, payload, request
from slave_r16 import Slave, FIRMWARE
from pace_protocol import parse_response


class ParameterSession:
    def __init__(self, base, mode):
        check(type(base) is Slave and base.closed and base.position==4
              and base.evidence.get("both_c2_verified") is True
              and base.evidence.get("c1_payload_hex")==FIRMWARE.hex()
              and base.evidence.get("analog") and base.evidence.get("alarms")
              and not getattr(base,"consumed",False) and mode in SCOPES, "not_verified")
        base.consumed=True
        self.mode=mode
        self.position=4
        self.closed=False
        self.rows=[]
        self.deadline=None
        self.buf=b""

    def close(self):
        self.closed=True

    def begin(self, cmd, now):
        try:
            check(not self.closed and self.deadline is None and self.position==4+len(self.rows)
                  and len(self.rows)<len(SCOPES[self.mode])
                  and cmd==SCOPES[self.mode][len(self.rows)],"parameter_sequence")
            self.deadline=now+2.0
            self.start=now
            self.buf=b""
            return request(cmd)
        except BaseException:
            self.close()
            raise

    def feed(self, chunk, now):
        try:
            check(not self.closed and self.deadline is not None and self.start<=now<self.deadline
                  and type(chunk) is bytes and chunk,"parameter_pending")
            self.buf+=chunk[:45]
            check(self.buf.startswith(b"~") and len(self.buf)<=44,"parameter_bounds")
            if b"\r" not in self.buf:
                check(len(self.buf)<44,"parameter_truncated")
                return False
            cmd=SCOPES[self.mode][len(self.rows)]
            raw=payload(cmd,self.buf)
            check(parse_response(self.buf,RX).data==raw,"parameter_mismatch")
            decode(cmd,raw)
            self.rows.append([cmd,self.buf.decode("ascii")])
            self.position+=1
            self.deadline=None
            self.buf=b""
            return True
        except BaseException:
            self.close()
            raise


class ClockQuery:
    """One read after the complete, valid SLAVE polling sequence."""
    def __init__(self):
        self.deadline=None
        self.buf=b""
        self.done=False

    def begin(self,cmd,now):
        check(cmd=="B1" and self.deadline is None and not self.done,"clock_order")
        self.deadline=now+2.0
        return request("B1")

    def feed(self,chunk,now):
        check(not self.done and self.deadline and now<self.deadline and chunk,"clock_timeout")
        check(len(self.buf)+len(chunk)<=30,"clock_bounds")
        self.buf+=chunk
        check(self.buf.startswith(b"~"),"clock_start")
        if b"\r" not in self.buf:
            check(len(self.buf)<30,"clock_truncated")
            return False
        raw=payload("B1",self.buf)
        check(raw==parse_response(self.buf,RX).data and raw[0]<=99,"clock_layout")
        decode("B1",raw)
        self.done=True
        return True
