"""Offline evidence checks. Never executes Claude or prints log lines, paths or marker values."""
import argparse
import hashlib
import json
import os
import re
import stat
import struct
import sys
import zipfile
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPECTED = "4a0068ff83d22f45d163aa0de7bc9213534926faab608f6babd741fc58641781"
START = b"[umber-finch] worker forked"
VERSION = b"claude_19.56994.1.0_x64"
STAMP = re.compile(rb"^.{0,8}?(20\d\d-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:\d\d)?)")


def digest(stream):
    sha = hashlib.sha256()
    for part in iter(lambda: stream.read(1024 * 1024), b""):
        sha.update(part)
    return sha.hexdigest()


def require(condition):
    if not condition:
        raise ValueError("Unexpected evidence")


def archive_member(raw, directory, block, target):
    """Return only the pinned archive member, verified by name, size and digest."""
    entry = directory
    for part in target["path"].split("/"):
        entry = entry["files"][part]
    offset = 8 + block + int(entry["offset"])
    require(not entry.get("unpacked") and entry["size"] == target["size_bytes"])
    if "offset_in_asar" in target:
        require(offset == target["offset_in_asar"])
    content = raw[offset:offset + entry["size"]]
    require(len(content) == entry["size"])
    require(hashlib.sha256(content).hexdigest() == target["sha256"])
    if "integrity" in entry:
        require(entry["integrity"]["hash"] == target["sha256"])
    return content


def verify_msix(path):
    """Verify the entire public MSIX first, then locate the JS using the ASAR directory."""
    data = json.loads((HERE / "evidence.json").read_bytes())["public_package"]
    with path.open("rb") as stream:
        require(digest(stream) == EXPECTED == data["sha256"])
        require(stream.tell() == data["size_bytes"])
        stream.seek(0)
        with zipfile.ZipFile(stream) as package:
            require(b"19.56994.1.0" in package.read("AppxManifest.xml"))
            for item in data["members"]:
                with package.open(item["path"]) as member:
                    require(digest(member) == item["sha256"])
            raw = package.read("app/resources/app.asar")
            require(b"umber-finch-3" not in package.read("app/resources/ion-dist.asar"))
    require(len(raw) == data["members"][2]["size_bytes"])
    one, block, _, length = struct.unpack_from("<4I", raw)
    require(one == 4 and 0 < length < block)
    directory = json.loads(raw[16:16 + length])
    target = data["reporter"]
    script = archive_member(raw, directory, block, target)
    resources = {member["path"]: member for member in data["archive_members"]}
    binary = resources["resources/umber-finch.bin"]
    view = resources[".vite/build/mainView.js"]
    archive_member(raw, directory, block, binary)
    view_source = archive_member(raw, directory, block, view).lower()
    request_count = view_source.count(b"bluetooth.requestdevice")
    connect_count = view_source.count(b"gatt.connect")
    require(request_count == 1 and connect_count == 1)
    require(b"bluetooth" not in script.lower())

    # Static landmarks in the pinned build. A human still has to interpret their control flow.
    anchors = {
        "marker_name": b"umber-finch-3",
        "read_stored_value": b"w.store.a",
        "assign_store_in_callback": b"w.store={a}",
        "fetch_call": b"net.fetch",
        "route_suffix": b"device_check_token",
        "first_request_stage": b"a:1",
        "callback_binding": b"k]=",
        "marker_helper_call": b"E()",
        "report_request_stage": b"a:2",
        "success_check": b".ok&&",
        "invoke_callback": b"k?.()",
    }
    offsets = data["anchors"]
    require(set(anchors) == set(offsets))
    for name, literal in anchors.items():
        require(script.startswith(literal, offsets[name]))
    require(raw.count(b"umber-finch-3") == 1)
    require(script.count(b"w.store=") == script.count(b"k?.()") == 1)
    require(script.count(b"w.store") == 2)
    require(b"()=>w.store={a}" in script)
    require(b'method:"POST"' in script and b'redirect:"error"' in script)
    require(b"(await f({a:2" in script and b")).ok&&P.n&&k?.()" in script)
    return {"package_sha256": EXPECTED, "reporter_sha256": target["sha256"],
            "resource_bytes": binary["size_bytes"], "resource_sha256": binary["sha256"],
            "view_sha256": view["sha256"], "view_device_request_literals": request_count,
            "view_gatt_connect_literals": connect_count, "reporter_bluetooth_literals": 0,
            "static_anchors_verified": len(anchors), "runtime_confirmed_by_package": False}


def is_link(p):
    flags = getattr(p.lstat(), "st_file_attributes", 0)
    return p.is_symlink() or bool(flags & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def local_summary(logs, marker):
    """Restricted to main logs and one marker. Intended for the observed Windows layout."""
    result = {"main_logs_read": 0, "files_skipped": 0, "distinct_start_times": 0,
              "marker_shape": "not found", "within_10_seconds_of_start": False,
              "version_brackets_nearby_start": False}
    starts, versions = set(), set()
    for directory in logs:
        if not directory.is_dir() or is_link(directory):
            continue
        for f in directory.iterdir():
            if not re.fullmatch(r"main[-.\w]*\.log(?:\.\d+)?", f.name, re.I):
                continue
            try:
                if is_link(f) or not f.is_file() or f.stat().st_size > 100 * 1024**2:
                    result["files_skipped"] += 1
                    continue
                with f.open("rb") as stream:
                    for raw in stream:
                        b = raw.lower()
                        launch = START in b
                        version = VERSION in b and b"windowsapps" in b
                        if not (launch or version):
                            continue
                        parsed = STAMP.search(raw[:80])
                        if not parsed:
                            continue
                        try:
                            ts = datetime.fromisoformat(parsed[1].decode("ascii").replace(",", ".")).timestamp()
                        except (ValueError, OverflowError, OSError):
                            continue
                        if launch:
                            starts.add(ts)
                        if version:
                            versions.add(ts)
                result["main_logs_read"] += 1
            except OSError:
                result["files_skipped"] += 1
    result["distinct_start_times"] = len(starts)
    if not marker.exists():
        return result
    if is_link(marker) or marker.stat().st_size > 65536:
        result["marker_shape"] = "skipped"
        return result
    obj = json.loads(marker.read_bytes())
    correct = isinstance(obj, dict) and set(obj) == {"a"} and isinstance(obj["a"], str) and bool(obj["a"])
    result["marker_shape"] = "single nonempty text field a" if correct else "other"
    write_time = marker.stat().st_mtime
    for start in starts:
        if -1 <= write_time - start <= 10:
            result["within_10_seconds_of_start"] = True
            if any(0 < start - t <= 60 for t in versions) and any(0 < t - start <= 300 for t in versions):
                result["version_brackets_nearby_start"] = True
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--msix", type=Path, help="Check the pinned public Windows x64 package as a ZIP")
    parser.add_argument("--local", action="store_true", help="Report aggregate indicators for this Windows user")
    args = parser.parse_args()
    if not (args.msix or args.local):
        parser.print_help()
        return 0
    try:
        if args.msix:
            print(json.dumps(verify_msix(args.msix), indent=2))
        if args.local:
            if os.name != "nt":
                print("Local check requires Windows.")
                return 2
            base = Path(os.environ["USERPROFILE"]) / "AppData"
            local = base / "Local" / "Claude"
            roaming = base / "Roaming" / "Claude"
            print(json.dumps(local_summary([local / "logs", roaming / "logs"],
                                           roaming / "umber-finch-3.json"), indent=2))
    except Exception:
        print("Inconclusive. Could not read the inputs or verify their format and integrity.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
