"""Offline-only PACE 25 codec; no serial I/O or configuration writes."""
from dataclasses import dataclass
import re
from soc_policy import ratio

READ_COMMANDS = frozenset((0xC1, 0xC2, 0x42, 0x44))

def length_word(n):
    if not 0 <= n <= 0xfff: raise ValueError('length')
    return n | ((-sum((n >> i) & 15 for i in (0,4,8)) & 15) << 12)

def request(address, command):
    if address not in (1,2) or command not in READ_COMMANDS: raise ValueError('not permitted in R3 RC1')
    data = bytes([address]).hex().upper() if command in (0x42,0x44) else ''
    body = f'25{address:02X}46{command:02X}{length_word(len(data)):04X}{data}'.encode('ascii')
    return b'~'+body+f'{-sum(body)&65535:04X}'.encode()+b'\r'

@dataclass(frozen=True)
class Response:
    address: int
    data: bytes

def parse_response(frame, address):
    if address not in (0, 1, 2): raise ValueError("unqualified RX address")
    if len(frame)<18 or frame[:1]!=b'~' or frame[-1:]!=b'\r': raise ValueError('frame boundaries')
    body=frame[1:-5]
    if not re.fullmatch(b'[0-9A-F]+',frame[1:-1]): raise ValueError('hex')
    if int(frame[-5:-1],16)!=(-sum(body)&65535): raise ValueError('checksum')
    if body[:2]!=b'25' or int(body[2:4],16)!=address or body[4:6]!=b'46': raise ValueError('identity')
    if body[6:8]!=b'00': raise ValueError('BMS return code')
    n=len(body)-12
    if n%2 or n>0xfff or int(body[8:12],16)!=length_word(n): raise ValueError('length')
    return Response(address,bytes.fromhex(body[12:].decode()))

def decode_analog(response, expected_pack, *, ylink=False):
    """Layout 15S/6T. Keep the synthetic R2 profile separate from Ylink."""
    import struct
    data = response.data
    if len(data) != (60 if ylink else 59) or data[2] != 15 or data[33] != 6:
        raise ValueError("unqualified analog layout")
    if expected_pack not in (0, 1, 2) or data[1] != expected_pack:
        raise ValueError("pack address")
    cells = struct.unpack_from(">15H", data, 3)
    temps = struct.unpack_from(">6H", data, 34)
    current, mv, remaining, extra, full, cycles, design = struct.unpack_from(">hHHBHHH", data, 46)
    last = data[59] if ylink else None
    diff = mv - sum(cells)
    issues = []
    if not all(cells):
        issues.append("zero_cell_voltage")
    if not mv:
        issues.append("zero_pack_voltage")
    if not full or remaining > full:
        issues.append("remaining_capacity_inconsistent")
    if not design or not full or full > design:
        issues.append("design_capacity_inconsistent")
    if data[0] != 0 or extra != (2 if ylink else 0):
        issues.append("unqualified_variant_bytes")
    soc_display = round(ratio(min(remaining, full), full)) if full else None
    soc = soc_display if not issues else None
    soh = (100 if cycles < 10 else round(full / design * 100)) if not issues else None
    return dict(
        raw_payload_hex=data.hex(), rx_address=response.address, internal_pack=data[1],
        first_byte=data[0], extra_byte=extra, trailing_byte=last, payload_length=len(data),
        raw_cells_mv=list(cells), cells_mv=list(cells) if all(cells) and mv else None,
        temperatures_c=[(v - 2730) / 10 for v in temps], current_a=current / 100,
        voltage_v=mv / 1000, cell_sum_difference_mv=diff, exact_voltage_match=(diff == 0),
        remaining_mah=remaining * 10, full_mah=full * 10, design_mah=design * 10,
        cycles=cycles, soc_display=soc_display, soc=soc, soh=soh,
        trailing_matches_soc=None if soc is None or last is None else last == soc,
        delta_mv=max(cells) - min(cells) if not issues else None,
        issues=issues, qualified_for_automation=False)


def decode_alarm(response, expected_pack):
    """Decode structural fields and the UI indicators, never infer overall health."""
    d = response.data
    if (expected_pack not in (0, 1, 2) or len(d) not in (37, 38)
            or d[1] != expected_pack or d[2] != 15 or d[18] != 6):
        raise ValueError("unqualified alarm layout or identity")
    states = list(d[28:37])
    balance = states[5] | (states[6] << 8)
    issues = []
    if d[0] != 0:
        issues.append("unqualified_variant_bytes")
    if balance & 0x8000:
        issues.append("balance_bit16_in_15s")
    return dict(
        raw_payload_hex=d.hex(), rx_address=response.address, internal_pack=d[1],
        first_byte=d[0], payload_length=len(d), cell_alarm_codes=list(d[3:18]),
        temperature_alarm_codes=list(d[19:25]), charge_current_code=d[25],
        total_voltage_code=d[26], discharge_current_code=d[27], status_bytes=states,
        balancing_cells=[i+1 for i in range(15) if balance & (1 << i)],
        balance_bit16=bool(balance & 32768), ptype=d[37] if len(d) == 38 else None,
        charge_mos_indicator=bool(states[2] & 2), discharge_mos_indicator=bool(states[2] & 4),
        limit_indicator=bool(states[2] & 1), limit_button_action="ON" if states[3] & 16 else "OFF",
        issues=issues, alarm_health=None, qualified_for_automation=False)


def monitor_cycle(tx_address):
    """Generate only, no serial transport."""
    return tuple(request(tx_address, c) for c in (0xC1, 0xC2, 0x42, 0x44))


@dataclass(frozen=True)
class Profile:
    tx: int
    rx: int
    internal: int


def replay_ylink(profile, command, tx, rx):
    """Replay one pre-paired exchange. The RTN in RX is not a command echo."""
    if command not in (0x42, 0x44) or tx != request(profile.tx, command):
        raise ValueError("unexpected TX or command")
    response = parse_response(rx, profile.rx)
    required = 60 if command == 0x42 else 38
    if len(response.data) != required:
        raise ValueError("unexpected Ylink response size")
    if command == 0x42:
        result = decode_analog(response, profile.internal, ylink=True)
    else:
        result = decode_alarm(response, profile.internal)
    return dict(result, tx_address=profile.tx, command=command)
