"""Read pinned Windows MSIX packages as data. Python 3.11+, standard library only."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import struct
from urllib.parse import unquote
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parent
PINS = json.loads((ROOT / "packages.json").read_bytes())
ASAR = "app/resources/app.asar"
WEB = "app/resources/ion-dist.asar"
NAMES = ("umberFinchAsk", "umberFinchNow", "umberFinchStep")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identify(stream):
    sha = hashlib.file_digest(stream, "sha256").hexdigest()
    hits = [name for name, entry in PINS.items() if entry["sha256"] == sha]
    check(len(hits) == 1, "unrecognized package digest")
    return hits[0]


def members(data):
    one, block, _, n = struct.unpack_from("<4I", data)
    check(one == 4 and 0 < n < block < len(data), "bad ASAR header")

    def walk(obj, prefix):
        for name, node in obj["files"].items():
            path = prefix + name
            if "files" in node:
                yield from walk(node, path + "/")
            elif "offset" in node and not node.get("unpacked"):
                pos = 8 + block + int(node["offset"])
                end = pos + node["size"]
                check(8 + block <= pos <= end <= len(data), "bad member range")
                yield path, pos, data[pos:end], node

    yield from walk(json.loads(data[16 : 16 + n]), "")


def offsets(data, labels):
    return {key: data.index(key.encode()) for key in labels if key.encode() in data}


def describe(data):
    return {"bytes": len(data), "sha256": digest(data)}


def read_package(z, pin):
    """Check every declared 64 KiB block and optional whole-file digest."""
    manifest = ET.fromstring(z.read("AppxManifest.xml"))
    entry = manifest.find("{*}Identity")
    arch = entry.get("ProcessorArchitecture").lower()
    check(entry.get("Version") == pin["version"] + ".0" and arch == pin["arch"], "wrong identity")
    check(digest(z.read("AppxSignature.p7x")) == pin["signature_sha256"], "signature bytes differ")
    files = {unquote(p): p for p in z.namelist()}
    check(len(files) == len(z.infolist()), "duplicate package entry")
    table = ET.fromstring(z.read("AppxBlockMap.xml"))
    check(table.get("HashMethod").endswith("#sha256"), "unexpected block algorithm")
    kept, counts, mapped = {}, {"blocks": 0, "whole_file_digests": 0}, set()
    for info in table.findall("{*}File"):
        key = info.get("Name").replace("\\", "/")
        check(key not in mapped, "duplicate block map entry")
        mapped.add(key)
        data = z.read(files[key])
        check(len(data) == int(info.get("Size")), "mapped file size")
        blocks = info.findall("{*}Block")
        check(len(blocks) == (len(data) + 65535) // 65536, "block count")
        for j, block in enumerate(blocks):
            chunk = data[65536 * j : 65536 * (j + 1)]
            check(hashlib.sha256(chunk).digest() == base64.b64decode(block.get("Hash")), "block hash")
        counts["blocks"] += len(blocks)
        full = info.find("{*}FileHash")
        if full is not None:
            check(hashlib.sha256(data).digest() == base64.b64decode(full.get("Hash")), "file hash")
            counts["whole_file_digests"] += 1
        if key in (ASAR, WEB, "app/claude.exe") or key.endswith("/claude-native-binding.node"):
            kept[key] = data
    counts["mapped_files"] = len(mapped)
    counts["outside_map"] = sorted(set(files) - mapped)
    caps = sorted(el.get("Name") for el in manifest.findall(".//{*}Capability"))
    return kept, counts, caps


def measure(path):
    with path.open("rb") as stream:
        name = identify(stream)
        pin = PINS[name]
        stream.seek(0)
        with zipfile.ZipFile(stream) as z:
            kept, counts, caps = read_package(z, pin)
    native = next(b for k, b in kept.items() if k.endswith("/claude-native-binding.node"))
    machine = struct.unpack_from("<H", native, struct.unpack_from("<I", native, 60)[0] + 4)[0]
    check(machine == {"x64": 0x8664, "arm64": 0xAA64}[pin["arch"]], "native architecture")
    app, web = kept[ASAR], kept[WEB]
    out = {
        "block_map": counts,
        "capabilities": caps,
        "package_members": {k: describe(b) for k, b in kept.items()},
        "native_machine": hex(machine),
        "native_names": offsets(native, NAMES),
    }
    out["archive_counts"] = {
        k: {
            t: b.count(t.encode())
            for t in (
                "umber-finch-3",
                "umber-finch.bin",
                "sendUmberFinch",
                "umberFinchAsk",
                "device_check_token",
                "SendBrowserReport",
                "cai_glistening_summit",
            )
        }
        for k, b in ((ASAR, app), (WEB, web))
    }
    selected = {}
    for archive, data in ((ASAR, app), (WEB, web)):
        total = 0
        for member, start, b, node in members(data):
            total += 1
            if member == "resources/umber-finch.bin":
                role, labels = "resource", []
            elif member.endswith(".js") and b"umber-finch-3" in b:
                role = "sender"
                labels = [
                    "getGPUInfo",
                    "getSystemVersion",
                    "totalmem",
                    "getAllDisplays",
                    "slice(0,8)",
                    "getPrimaryDisplay",
                    "getPreferredSystemLanguages",
                    "getSystemLocale",
                    "timeZone",
                    "getAllWebContents",
                    "isWindowsTokenElevated",
                    "statfs",
                    "isOnBatteryPower",
                    "umber-finch-3",
                    "w.store.a",
                    "w.store=",
                    "5e3",
                    "rawKeyDown",
                    "input-event",
                    "net.fetch",
                    "device_check_token",
                    "a:1",
                    "a:2",
                    ".ok&&",
                    "k?.()",
                    "sendUmberFinch",
                    "umberFinchStep",
                    "umberFinchNow",
                ]
            elif member.endswith("/heavyWorkWorker.js"):
                role, labels = "worker", ["umberFinchAsk", "umberFinch", "WebAssembly"]
            elif member.endswith(".js") and b"worker forked" in b and b"utilityProcess.fork" in b:
                role, labels = "launcher", ["utilityProcess.fork", "worker forked", "sendUmberFinch"]
            elif member.endswith("/mainView.js") and archive == ASAR:
                role, labels = "view", ["bluetooth.requestDevice", "gatt.connect"]
            elif member.endswith(".js") and b"device_check_token" in b and b"SendBrowserReport" in b:
                role, labels = (
                    "web_reporter",
                    ["device_check_token", "SendBrowserReport", "browser_report"],
                )
            else:
                continue
            check(role not in selected, "unexpected duplicate role")
            item = dict(
                archive=archive, path=member, offset=start, **describe(b), landmarks=offsets(b, labels)
            )
            item["declared_integrity"] = "integrity" in node
            if item["declared_integrity"]:
                check(node["integrity"]["hash"] == item["sha256"], "ASAR member digest")
            if role == "sender":
                item["conditional_write"] = (
                    b"(await f({a:2" in b
                    and b")).ok&&P.n&&k?.()" in b
                    and b"()=>w.store=" in b
                    and b.count(b"w.store=") == b.count(b"k?.()") == 1
                )
                item["input_counter_shape"] = all(
                    t in b
                    for t in (
                        b"rawKeyDown:0,keyDown:0,mouseDown:1,mouseMove:2,mouseWheel:3",
                        b"5e3",
                        b'.on("input-event"',
                        b'.off("input-event"',
                    )
                )
            selected[role] = item
        out.setdefault("packed_members", {})[archive] = total
    out["components"] = selected
    return name, out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("packages", nargs="+", type=Path, help="One or more original MSIX files")
    ap.add_argument("--all", action="store_true", help="Require the complete six-package set")
    opt = ap.parse_args()
    expected = json.loads((ROOT / "measurements.json").read_bytes())
    seen = set()
    for path in opt.packages:
        name, obs = measure(path)
        check(name not in seen, "duplicate package")
        check(obs == expected[name], "different measurements for " + name)
        seen.add(name)
        print(
            "PASS",
            name,
            obs["block_map"]["blocks"],
            "blocks",
            "resource",
            "resource" in obs["components"],
            "sender",
            "sender" in obs["components"],
        )
    if opt.all:
        check(seen == set(PINS), "incomplete version matrix")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, struct.error) as exc:
        raise SystemExit(
            "INCONCLUSIVE: " + (str(exc) if isinstance(exc, ValueError) else type(exc).__name__)
        ) from None
