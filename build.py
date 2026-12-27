"""Reproducible isolated reader. Run only on a development copy."""
from pathlib import Path
from zipfile import ZipFile, ZipInfo
from hashlib import sha256
from io import BytesIO

ROOT = Path(__file__).resolve().parent
COMPONENT = ROOT / "custom_components" / "pace_yilink"
MODULES = ("param_session","alarm_semantics", "diagnostic_r13", "field_r16", "identity",
           "monitor", "offline_session", "pace_protocol", "qualification",
           "slave_r16", "termios_r16")


def worker():
    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        def add(name, data):
            info = ZipInfo(name)
            info.create_system = 0
            archive.writestr(info, data)
        add("__main__.py", b"from monitor import main\nraise SystemExit(main())\n")
        add("binding.py", (COMPONENT / "binding.py").read_bytes())
        add("actions.py", (COMPONENT / "actions.py").read_bytes())
        add("parameters.py", (COMPONENT / "parameters.py").read_bytes())
        add("soc_policy.py", (COMPONENT / "soc_policy.py").read_bytes())
        for stem in MODULES:
            name = stem + ".py"
            add(name, (ROOT / "worker" / name).read_bytes())
    return buf.getvalue()


if __name__ == "__main__":
    data = worker()
    (COMPONENT / "reader.pyz").write_bytes(data)
    digest = sha256(data).hexdigest()
    (COMPONENT / "integrity.py").write_bytes(f'READER_SHA256 = "{digest}"\n'.encode())
    print(digest)
