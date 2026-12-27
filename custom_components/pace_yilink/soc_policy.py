"""One source bundled into the isolated reader and used again by HA."""
from fractions import Fraction

ACCEPTED = ("both", "floor_only", "nearest_only")


def ratio(remaining, full):
    """Integer capacities in identical units. No binary float in the decision."""
    if not (type(full) is int and type(remaining) is int and 0 <= remaining <= full and full > 0):
        raise ValueError("invalid_capacity")
    return Fraction(100 * remaining, full)


def compare(remaining, full, byte):
    value = ratio(remaining, full)
    floor, nearest = int(value), round(value)  # exact half ties go to the even integer
    if type(byte) is not int or not 0 <= byte <= 100:
        return "invalid"
    if byte == nearest:
        return "both" if floor == nearest else "nearest_only"
    return "floor_only" if byte == floor else "invalid"


def verify_42(a):
    """Require the fixed SLAVE layout and corroborate derived fields from the bytes."""
    raw = bytes.fromhex(a["raw_payload_hex"])
    if (len(raw) != 60 or raw[:3] != b"\x00\x01\x0f" or raw[33] != 6
            or raw[52] != 2 or a["issues"] != []):
        raise ValueError("invalid_soc_layout")
    rem, full, design = (10 * int.from_bytes(raw[i:i+2], "big") for i in (50, 53, 57))
    byte = raw[59]
    value = ratio(rem, full)
    nearest = round(value)
    fields = {"remaining_mah": rem, "full_mah": full, "design_mah": design,
              "trailing_byte": byte, "soc": nearest, "soc_display": nearest}
    if (full > design or any(type(a[k]) is not int or a[k] != v for k, v in fields.items())
            or a["trailing_matches_soc"] is not (byte == nearest)):
        raise ValueError("inconsistent_soc_fields")
    return compare(rem, full, byte)


def quality_42(a,rx=2):
    """Only numeric disagreements in a known packet. Never waive framing or identity."""
    raw=bytes.fromhex(a["raw_payload_hex"])
    if (len(raw)!=60 or raw[:3]!=b"\x00\x01\x0f" or raw[33]!=6 or raw[52]!=2
            or a["command"]!=0x42 or a["tx_address"]!=1 or rx not in (1,2) or a["rx_address"]!=rx
            or a["internal_pack"]!=1 or a["payload_length"]!=60):
        raise ValueError("invalid_soc_layout")
    word=lambda i:int.from_bytes(raw[i:i+2],"big")
    cells=[word(i) for i in range(3,33,2)]
    mv,rem,full,design=map(word,(48,50,53,57))
    issues=[]
    if not all(cells):issues.append("zero_cell_voltage")
    if not mv:issues.append("zero_pack_voltage")
    if not full or rem>full:issues.append("remaining_capacity_inconsistent")
    if not design or not full or full>design:issues.append("design_capacity_inconsistent")
    diff=mv-sum(cells)
    if (a["issues"]!=issues or a["raw_cells_mv"]!=cells or a["voltage_v"]!=mv/1000
            or a["cell_sum_difference_mv"]!=diff or a["exact_voltage_match"] is not (diff==0)
            or a["remaining_mah"]!=rem*10 or a["full_mah"]!=full*10
            or a["design_mah"]!=design*10 or a["trailing_byte"]!=raw[59]):
        raise ValueError("inconsistent_42_fields")
    reasons=list(issues)
    if diff:reasons.append("voltage_sum")
    if not issues:
        match=verify_42(a)
        if a.get("soc_match")!=match:raise ValueError("inconsistent_soc")
        if match=="invalid":reasons.append("soc_mismatch")
    return reasons
