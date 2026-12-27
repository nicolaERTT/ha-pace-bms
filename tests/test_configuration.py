"""Offline contract checks. The flow harness is a stub, not a running HA Core."""
import importlib
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
CC = ROOT / "custom_components" / "pace_yilink"
pkg = types.ModuleType("test_component")
pkg.__path__ = [str(CC)]
sys.modules[pkg.__name__] = pkg
binding = importlib.import_module("test_component.binding")
runtime = importlib.import_module("test_component.runtime")
NS = types.SimpleNamespace
DATA = dict(usb_serial="FT123ABC", bms_serial="BMS100", pack_serial="PACK100")


class BindingTests(unittest.TestCase):
    def test_pipe(self):
        for role in ("master","slave"):
            packet = binding.encode(role, DATA)
            self.assertLess(len(packet), 256)
            self.assertEqual(binding.decode(role, packet), DATA)
            for bad in (packet[:-1],packet*2,b"{}",b"[]",b"not-json"):
                with self.assertRaises(ValueError):
                    binding.decode(role,bad)
        with self.assertRaises(ValueError):
            binding.decode("master",binding.encode("slave",DATA))

    def test_invalid(self):
        for key in DATA:
            for bad in ("",None,True,"../ttyUSB1","abc\n","X"*33,"DEMO_S01","EXAMPLE_MASTER"):
                with self.assertRaises(ValueError):
                    binding.validate("master",{**DATA,key:bad})
        with self.assertRaises(ValueError):
            binding.validate("master",{})
        with self.assertRaises(ValueError):
            binding.validate("slave",{**DATA,"pack_serial":"Q"*21})

    def test_duplicates(self):
        other = dict(usb_serial="FT123BBB", bms_serial="BMS101", pack_serial="PACK101")
        self.assertFalse(binding.conflict(DATA,[other]))
        for key in DATA:
            self.assertTrue(binding.conflict(DATA,[{**other,key:DATA[key].lower()}]))

    def test_runtime(self):
        for role in ("master","slave"):
            entry=NS(unique_id="yilink_"+role,data=DATA)
            reader=runtime.Runtime(None,entry)
            self.assertEqual(reader.binding,DATA)
            self.assertFalse(reader.busy)
            self.assertNotIn(DATA["usb_serial"], reader.adapter_label)
            self.assertRegex(reader.adapter_label,r"^FTDI-[0-9A-F]{10}$")
        self.assertEqual(str(binding.adapter_path("FT123ABC")).replace(chr(92),"/"),
                         "/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_FT123ABC-if00-port0")

    def test_package(self):
        manifest=json.loads((CC/"manifest.json").read_bytes())
        self.assertEqual(manifest["name"],json.loads((ROOT/"hacs.json").read_bytes())["name"])
        for k in ("domain","version","documentation","issue_tracker","codeowners","name"):
            self.assertTrue(manifest[k])
        self.assertEqual([CC],[d for d in CC.parent.iterdir() if d.is_dir() and not d.name.startswith("_")])
        self.assertIn("adapter_label",(CC/"frontend/pace-yilink-panel.js").read_text("utf8"))
        for lang in ("it","en"):
            steps=json.loads((CC/f"translations/{lang}.json").read_bytes())["config"]["step"]
            self.assertEqual(set(steps["reconfigure"]["data"]),set(DATA))
            self.assertEqual(set(steps["user"]["data"]),set(DATA)|{"role"})
        for file in list(CC.glob("*.py"))+list((ROOT/"worker").glob("*.py")):
            compile(file.read_bytes(),str(file),"exec")
        runtime.verify_reader()


class FlowStub:
    def __init_subclass__(cls, **kwargs): pass
    async def async_set_unique_id(self, uid): self.uid=uid
    def _abort_if_unique_id_configured(self): pass
    def _async_current_entries(self): return self.entries
    def _get_reconfigure_entry(self): return self.entries[0]
    def async_create_entry(self, **kw): return kw
    def async_abort(self, **kw): return kw
    def async_update_reload_and_abort(self, entry, **kw): return kw
    def async_show_form(self, **kw): return kw
    def add_suggested_values_to_schema(self, schema, values): return schema


class FlowTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        api=NS(ConfigFlow=FlowStub,OptionsFlow=object)
        vol=NS(Schema=lambda x:x, Required=lambda x:x, In=lambda x:x)
        with patch.dict(sys.modules,{"probatio":vol,"homeassistant.config_entries":api,
                                    "homeassistant.core":NS(callback=lambda f:f)}):
            self.flow=importlib.import_module("test_component.config_flow").PaceFlow()
        self.flow.entries=[]

    async def test_roles(self):
        for role in ("master","slave"):
            result=await self.flow.async_step_user(dict(role=role,**DATA))
            self.assertEqual(self.flow.uid,"yilink_"+role)
            self.assertEqual(result["data"],DATA)

    async def test_conflict(self):
        self.flow.entries=[NS(data=DATA)]
        error=await self.flow.async_step_user(dict(role="master",**DATA))
        self.assertEqual(error["errors"]["base"],"duplicate_binding")

    async def test_reconfigure(self):
        entry=NS(data={},unique_id="yilink_slave",runtime_data=NS(busy=True))
        self.flow.entries=[entry]
        self.assertEqual((await self.flow.async_step_reconfigure(DATA))["reason"],"reader_active")
        entry.runtime_data=None
        self.assertEqual((await self.flow.async_step_reconfigure(DATA))["data_updates"],
                         dict(**DATA,resume_monitor=False))


if __name__=="__main__": unittest.main()
