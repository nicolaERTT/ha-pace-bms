"""R5 offline identity qualification. No physical I/O or discovery loop."""
from dataclasses import dataclass
import pace_protocol as p

@dataclass(frozen=True)
class Identity:
    barcode: str
    serial: str

def decode_c2(frame, rx):
    data = p.parse_response(frame, rx).data
    if len(data) != 40: raise ValueError('C2 length')
    def field(raw):
        if any(not 32 <= b <= 126 for b in raw): raise ValueError('C2 ASCII')
        value = raw.decode('ascii').rstrip(' ')
        if not value: raise ValueError('empty identity')
        return value
    return Identity(field(data[:20]), field(data[20:]))

def discovery_request(profile):
    if profile == p.Profile(1,1,1):
        body=b'25FF46C20000'
        return b'~'+body+f'{-sum(body)&65535:04X}'.encode()+b'\r'
    if profile == p.Profile(1,2,1): return p.request(1,0xc2)
    raise ValueError('unqualified profile')

def verify_identity(profile, frame, expected):
    discovery_request(profile)
    actual=decode_c2(frame, profile.rx)
    if actual != expected: raise ValueError('battery identity mismatch')
    return actual
