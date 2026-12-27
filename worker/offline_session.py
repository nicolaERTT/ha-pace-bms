"""Pure replay state machine. No serial I/O. Caller supplies monotonic timestamps.
A timeout or extra bytes invalidates the session; no automatic recovery is claimed.
Even a valid matching late response cannot be uniquely correlated on this protocol.
"""
import pace_protocol as p
from copy import deepcopy
from identity import firmware, identifiers
from alarm_semantics import interpret
class Session:
    def __init__(self, profile):
        self.profile=profile; self.pending=None; self.buffer=b''; self.failed=False; self.last=None; self.last_time=None; self._samples={}
    @property
    def samples(self):
        return deepcopy(self._samples)
    def begin(self,cmd,now,timeout):
        if self.failed or self.pending or timeout<=0: raise ValueError('session unavailable')
        request=p.request(self.profile.tx,cmd)
        self.pending=(cmd,now,now+timeout); self.buffer=b''
        return request
    def invalidate(self):
        self.failed=True; self.pending=None; self.buffer=b''; self.last=None; self.last_time=None; self._samples={}
    def expire(self,now):
        if self.pending and now>=self.pending[2]: self.invalidate(); return True
        return False
    def feed(self,data,now):
        if self.expire(now) or self.failed or not self.pending: self.invalidate(); raise ValueError('unexpected or late data')
        cmd,start,_=self.pending
        try:
            if now<start or not data: raise ValueError('invalid input')
            self.buffer+=data
            if len(self.buffer)>4113 or self.buffer[:1]!=b'~' or b'~' in self.buffer[1:]: raise ValueError('framing')
            if b'\r' not in self.buffer: return None
            if self.buffer.count(b'\r')!=1 or not self.buffer.endswith(b'\r'): raise ValueError('extra data')
            r=p.parse_response(self.buffer,self.profile.rx)
            if cmd==0xc1: result=firmware(r)
            elif cmd==0xc2: result=identifiers(r)
            else:
                result=p.replay_ylink(self.profile,cmd,p.request(self.profile.tx,cmd),self.buffer)
                if cmd==0x44: result.update(interpret(result))
            self.pending=None; self.buffer=b''; self.last=deepcopy(result); self.last_time=now; self._samples[cmd]=(now,deepcopy(result))
            return result
        except ValueError:
            self.invalidate(); raise
    def available(self,now,max_age,cmd=0x42):
        return not self.failed and cmd in self._samples and 0<=now-self._samples[cmd][0]<=max_age
