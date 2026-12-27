from pathlib import Path
import sys, json, hashlib, unittest
ROOT=Path(__file__).resolve().parents[1]
CC=ROOT/"custom_components"/"pace_yilink"
sys.path[:0]=[str(ROOT),str(CC),str(ROOT/"worker")]
import build, integrity, pace_protocol as p, qualification as q

class Offline(unittest.TestCase):
    def test_build(self):
        data=build.worker()
        self.assertEqual(data,(CC/"reader.pyz").read_bytes())
        self.assertEqual(hashlib.sha256(data).hexdigest(),integrity.READER_SHA256)

    def test_profiles(self):
        for rx in (1,2):
            profile=p.Profile(1,rx,1)
            expected=q.Identity("DEMO","PACK")
            payload=b"DEMO".ljust(20)+b"PACK".ljust(20)
            body=f"25{rx:02X}4600{p.length_word(80):04X}{payload.hex().upper()}".encode()
            frame=b"~"+body+f"{-sum(body)&65535:04X}".encode()+b"\r"
            self.assertEqual(q.verify_identity(profile,frame,expected),expected)
            with self.assertRaises(ValueError):
                q.verify_identity(profile,frame,q.Identity("OTHER","PACK"))
            with self.assertRaises(ValueError):
                q.verify_identity(profile,frame[:-5]+b"FFFF\r",expected)

    def test_assets(self):
        for file in CC.rglob("*.json"):
            json.loads(file.read_text("utf8"))
        self.assertEqual(json.loads((CC/"manifest.json").read_text())["domain"],CC.name)
        for name in ("icon","logo"):
            self.assertTrue((CC/"brand"/(name+".png")).read_bytes().startswith(b"\x89PNG"))
if __name__=="__main__": unittest.main()
