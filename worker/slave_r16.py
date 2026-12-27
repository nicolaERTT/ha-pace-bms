"""Fixed SLAVE profile and single-use decoder. No operating-system I/O."""
from offline_session import Session
from soc_policy import ACCEPTED, verify_42, quality_42
from pace_protocol import Profile, parse_response
from qualification import Identity, verify_identity

PROFILE = Profile(1, 2, 1)
IDENTITY = None  # Populated once by monitor.bind_reader before preflight.
FIRMWARE = b"P15S100A-17870-1.04T"
COMMANDS = (0xC2, 0xC1, 0x42, 0x44)
WIRE = (b"~250146C20000FD99\r", b"~250146C10000FD9A\r",
        b"~25014642E00201FD30\r", b"~25014644E00201FD2E\r")
LENGTHS = (98, 58, 138, 94)


class PollLoss(ValueError):
    """Only raised in the receive phase of an ordinary MASTER poll."""
    def __init__(self,reason,wire):
        super().__init__(reason)
        self.wire=wire


class Slave:
    def __init__(self, *, monitor_only=False):
        self.monitor_only=monitor_only
        self.master=PROFILE.rx==1
        self.discard_reasons=[]
        self._codec = Session(PROFILE)
        self.position = 0
        self.identified = False
        self.closed = False
        self.evidence = {}

    def close(self):
        self.closed = True
        self.identified = False
        self._codec.invalidate()

    def begin(self, cmd, now):
        try:
            i = self.position
            if (self.closed or i >= 4 or type(cmd) is not int or cmd != COMMANDS[i]
                    or (i and not self.identified)):
                raise ValueError("sequence")
            tx = self._codec.begin(cmd, now, 2.0)
            if i==0 and PROFILE.rx==1:
                from qualification import discovery_request
                tx=discovery_request(PROFILE)
            if tx != WIRE[i]:
                raise ValueError("unexpected_request")
            return tx
        except BaseException:
            self.close()
            raise

    def feed(self, chunk, now):
        try:
            if self.closed or self.position >= 4 or not self._codec.pending:
                raise ValueError("no_pending_request")
            frame = self._codec.buffer + chunk
            size = LENGTHS[self.position]
            if len(frame) > size or (len(frame) == size and not frame.endswith(b"\r")):
                raise ValueError("response_length")
            data = self._codec.feed(chunk, now)
            if data is None:
                return False
            cmd = COMMANDS[self.position]
            if cmd == 0xC2:
                verify_identity(PROFILE, frame, IDENTITY)
                self.identified = True
                self.evidence["both_c2_verified"] = True
            elif cmd == 0xC1:
                raw = parse_response(frame, PROFILE.rx).data
                self.evidence["c1_payload_hex"] = raw.hex()
                if raw != FIRMWARE:
                    raise ValueError("unexpected_firmware")
                self.evidence["firmware"] = data
            else:
                self.evidence["analog" if cmd == 0x42 else "alarms"] = data
                if cmd == 0x42 and self.monitor_only:
                    if not data["issues"]:
                        data["soc_match"] = verify_42(data)
                    self.discard_reasons=quality_42(data,PROFILE.rx)
                elif data["issues"]:
                    raise ValueError("sample_issues")
                elif cmd == 0x42:
                    data["soc_match"] = verify_42(data)
                    if not data["exact_voltage_match"] or data["soc_match"] not in ACCEPTED:
                        raise ValueError("analog_review")
                else:
                    check_alarm(data)
            self.position += 1
            return True
        except BaseException:
            self.close()
            raise


def check_alarm(data):
    if data["issues"]:
        raise ValueError("sample_issues")
    codes = (data["cell_alarm_codes"] + data["temperature_alarm_codes"]
             + [data[k] for k in ("charge_current_code", "discharge_current_code",
                                  "total_voltage_code")])
    if (any(codes) or any(data["unknown_status_bits"])
            or any(data[k] for k in ("protections", "warnings", "faults"))):
        raise ValueError("alarm_review")
