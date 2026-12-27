"""One FTDI FT232R per 15S pack. Shared with the isolated Linux reader."""
from hashlib import sha256
import json
from pathlib import Path
import re

FIELDS = ("usb_serial", "bms_serial", "pack_serial")
PREFIX = "usb-FTDI_FT232R_USB_UART_"
SUFFIX = "-if00-port0"


def validate(role, data):
    if role not in ("master", "slave"):
        raise ValueError("role")
    result = {}
    for key in FIELDS:
        value = data.get(key)
        limit = 32 if key == "usb_serial" else 20
        if (not isinstance(value, str) or not 1 <= len(value) <= limit
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value)
                or value.startswith(("DEMO_", "EXAMPLE_"))):
            raise ValueError(key)
        result[key] = value
    if result["bms_serial"] == result["pack_serial"]:
        raise ValueError("pack_serial")
    return result


def conflict(binding, others):
    return any(binding[k].casefold() == str(other.get(k,"")).casefold()
               for other in others for k in FIELDS)


def adapter_path(serial):
    return Path("/dev/serial/by-id") / (PREFIX + serial + SUFFIX)


def encode(role, data):
    payload = dict(role=role, **validate(role, data))
    return json.dumps(payload, separators=(",",":")).encode("ascii") + b"\n"


def decode(role, packet):
    try:
        binding = validate(role, json.loads(packet))
        if encode(role, binding) == packet:
            return binding
    except (ValueError, TypeError, AttributeError):
        pass
    raise ValueError("invalid_binding")


def label(role, data):
    return "FTDI-" + sha256(encode(role,data)).hexdigest()[:10].upper()
