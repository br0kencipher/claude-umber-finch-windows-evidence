"""No network, no real user profile, and no historical binaries required."""

import csv
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from datetime import datetime

import verify
import verify_packages as vp

ROOT = Path(__file__).resolve().parent
MEASURED = json.loads((ROOT / "measurements.json").read_bytes())
NATIVE = json.loads((ROOT / "native.json").read_bytes())


class LocalChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.log = self.folder / "main.log"
        self.marker = self.folder / "umber-finch-3.json"
        self.t = datetime(2001, 1, 1, 12).timestamp()
        self.line = "2001-01-01 12:00:00 [info] [umber-finch] worker forked\n"
        self.ver = "WindowsApps/Claude_19.56994.1.0_x64_synthetic/app\n"

    def summary(self):
        return verify.local_summary([self.folder], self.marker)

    def write_marker(self, seconds=3):
        self.marker.write_text('{"a":"private-sentinel"}', encoding="utf-8")
        os.utime(self.marker, (self.t + seconds, self.t + seconds))

    def test_empty(self):
        result = self.summary()
        self.assertEqual(result["main_logs_read"], 0)
        self.assertEqual(result["marker_shape"], "not found")

    def test_label_and_duplicates(self):
        self.log.write_text(self.line * 2 + self.line.replace("umber-finch", "other"))
        self.assertEqual(self.summary()["distinct_start_times"], 1)

    def test_no_launch(self):
        self.write_marker()
        self.assertFalse(self.summary()["within_10_seconds_of_start"])

    def test_invalid_marker(self):
        self.marker.write_text('{"other":"private-sentinel"}')
        self.assertEqual(self.summary()["marker_shape"], "other")

    def test_two_sided(self):
        self.log.write_text(
            "2001-01-01 11:59:05 " + self.ver + self.line + "2001-01-01 12:04:03 " + self.ver
        )
        self.write_marker()
        before = {f: f.read_bytes() for f in self.folder.iterdir()}
        result = self.summary()
        self.assertTrue(result["version_brackets_nearby_start"])
        self.assertTrue(result["within_10_seconds_of_start"])
        for word in ("private-sentinel", str(self.folder), "2001-01-01", "WindowsApps"):
            self.assertNotIn(word, str(result))
        self.assertEqual(before, {f: f.read_bytes() for f in self.folder.iterdir()})

    def test_one_sided(self):
        self.log.write_text("2001-01-01 11:59:05 " + self.ver + self.line)
        self.write_marker()
        self.assertFalse(self.summary()["version_brackets_nearby_start"])

    def test_proximity_bounds(self):
        self.log.write_text(self.line)
        for delta, expected in [(-2, False), (-1, True), (0, True), (10, True), (11, False)]:
            self.write_marker(delta)
            self.assertEqual(self.summary()["within_10_seconds_of_start"], expected)

    def test_different_version(self):
        other = self.ver.replace("19.56994.1", "20.3155.2")
        self.log.write_text("2001-01-01 11:59:05 " + other + self.line + "2001-01-01 12:04:03 " + other)
        self.write_marker()
        self.assertFalse(self.summary()["version_brackets_nearby_start"])


class PublicationChecks(unittest.TestCase):
    def test_unknown_input(self):
        with self.assertRaisesRegex(ValueError, "unrecognized"):
            vp.identify(io.BytesIO(b"not a pinned package"))

    def test_matrix(self):
        self.assertEqual(set(MEASURED), set(vp.PINS))
        self.assertEqual({k[:-5] for k in MEASURED}, set(NATIVE))
        self.assertEqual(len(set(p["sha256"] for p in vp.PINS.values())), 6)
        self.assertEqual(sum(p["block_map"]["blocks"] for p in MEASURED.values()), 73987)
        for key, package in MEASURED.items():
            (member,) = [m for path, m in package["package_members"].items() if path.endswith(".node")]
            self.assertEqual(member["sha256"], NATIVE[key[:-5]]["native_sha256"])
            self.assertTrue(all(v["declared_integrity"] for v in package["components"].values()))

    def test_architecture_agreement(self):
        for v in ["19.56994.1", "20.3155.1", "20.3155.2"]:
            a, b = [MEASURED[f"{v}-{arch}.msix"] for arch in ("arm64", "x64")]
            self.assertEqual(
                {k: x["sha256"] for k, x in a["components"].items()},
                {k: x["sha256"] for k, x in b["components"].items()},
            )
            self.assertNotEqual(a["native_machine"], b["native_machine"])

    def test_negative_controls(self):
        for arch in ("x64", "arm64"):
            prior = MEASURED[f"20.3155.1-{arch}.msix"]
            updated = MEASURED[f"20.3155.2-{arch}.msix"]
            self.assertEqual(
                prior["components"]["web_reporter"]["sha256"],
                updated["components"]["web_reporter"]["sha256"],
            )
            self.assertIn("bluetooth.requestDevice", updated["components"]["view"]["landmarks"])
            self.assertEqual(updated["archive_counts"][vp.WEB]["device_check_token"], 1)
            self.assertEqual(updated["archive_counts"][vp.ASAR]["device_check_token"], 0)
            self.assertNotIn("sender", updated["components"])
            self.assertNotIn("resource", updated["components"])
            self.assertNotIn("umberFinchAsk", updated["components"]["worker"]["landmarks"])
            self.assertFalse(updated["native_names"])
            self.assertFalse(NATIVE[f"20.3155.2-{arch}"]["winsock_imports"])

    def test_crosswalk(self):
        evidence = json.loads((ROOT / "evidence.json").read_bytes())["public_package"]
        original = MEASURED["19.56994.1-x64.msix"]
        self.assertEqual(original["components"]["sender"]["sha256"], evidence["reporter"]["sha256"])
        self.assertEqual(
            original["components"]["resource"]["sha256"], evidence["archive_members"][0]["sha256"]
        )
        self.assertEqual(evidence["sha256"], vp.PINS["19.56994.1-x64.msix"]["sha256"])

    def test_calls(self):
        with (ROOT / "calls.csv").open(newline="", encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len({(r["build"], r["api"]) for r in rows}), 162)
        self.assertEqual(sum(bool(r["call_rva"]) for r in rows), 72)
        self.assertEqual(sum(len(r["direct_edges"].split()) for r in rows), 120)
        for k, v in NATIVE.items():
            found = [r for r in rows if r["build"] == k and r["call_rva"]]
            if "receive" in v:
                self.assertEqual(len(found), 18)
                self.assertTrue(v["receive"]["argument"].endswith("0x200"))
                self.assertEqual(
                    next(r["call_rva"] for r in found if r["api"] == "recv"),
                    v["receive"]["import_call"],
                )
            else:
                self.assertFalse(found)


if __name__ == "__main__":
    unittest.main()
