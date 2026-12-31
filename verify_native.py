"""Reproduce selected, pinned Windows native-code evidence without loading the DLL.

Requires capstone 5.0.6 and pefile 2024.8.26. The coordinates below are review
inputs. This checks them and derives call paths, it is not a general decompiler.
"""

import argparse
import csv
import functools
import json
import hashlib
from pathlib import Path
import re
import struct
import zipfile

import capstone as cs
import pefile

from verify_packages import ROOT, PINS, check, identify

# Factory, candidate callback, candidate table reference function,
# pointer slot and shared routine. All are RVAs, independent of image base.
POINTS = {
    "19.56994.1-x64": (0x59E340, 0x59C110, 0x7360C0, 0xB336A8, 0x59F010),
    "19.56994.1-arm64": (0x42089C, 0x41ED84, 0x484908, 0x9569C8, 0x421470),
    "20.3155.1-x64": (0x5BC840, 0x5BA610, 0x466830, 0xB3B4F0, 0x5BD4F0),
    "20.3155.1-arm64": (0x5983CC, 0x5968B4, 0x3E8888, 0x96D618, 0x598FB8),
}
SELECTED = """WSASocketW ioctlsocket connect select setsockopt send recv closesocket
CreateFileW NtCreateFile NtReadFile NtQueryDirectoryFile GetFileInformationByHandleEx
GetEnvironmentStringsW RegOpenKeyExW RegQueryValueExW NtQuerySystemInformation
OpenProcess ReadProcessMemory Process32FirstW Process32NextW CreateToolhelp32Snapshot
QueryFullProcessImageNameW GetLastInputInfo GetAsyncKeyState SendInput GetDiskFreeSpaceExW""".split()
FIELDS = [
    "build",
    "api",
    "dll",
    "iat_rva",
    "from_routine",
    "direct_edges",
    "import_reference",
    "call_rva",
    "form",
]


def analyze(path):
    with path.open("rb") as source:
        name = identify(source)
        source.seek(0)
        with zipfile.ZipFile(source) as z:
            (member,) = [n for n in z.namelist() if n.endswith("/claude-native-binding.node")]
            data = z.read(member)
    build = name[:-5]
    arm = PINS[name]["arch"] == "arm64"
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(directories=[1])
    check(pe.FILE_HEADER.Machine == (0xAA64 if arm else 0x8664), "architecture")
    base = pe.OPTIONAL_HEADER.ImageBase
    image = pe.get_memory_mapped_image()
    imports = {
        i.address - base: (d.dll.decode().lower(), i.name.decode())
        for d in pe.DIRECTORY_ENTRY_IMPORT
        for i in d.imports
        if i.name
    }
    api_slots = {v[1]: k for k, v in imports.items() if v[1] in SELECTED}
    tbl = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    pdata = image[tbl.VirtualAddress : tbl.VirtualAddress + tbl.Size]
    if arm:
        dis = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_LITTLE_ENDIAN)
        ends = {}
        for rva, entry in struct.iter_unpack("<II", pdata):
            size = (
                (entry >> 2) & 0x7FF
                if entry & 3
                else struct.unpack_from("<I", image, entry)[0] & 0x3FFFF
            )
            ends[rva] = rva + size * 4
    else:
        dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        ends = {a: b for a, b, _ in struct.iter_unpack("<III", pdata)}

    @functools.lru_cache(None)
    def function(addr):
        return list(dis.disasm_lite(image[addr : ends[addr]], addr))

    def reachable(origin, depth):
        # No arbitrary register edges, exceptions or broad fall-through between functions.
        seen = {origin: []}
        frontier = [origin]
        for _ in range(depth):
            todo = []
            for addr in frontier:
                for p, _, op, arg in function(addr):
                    if op not in ("bl", "b", "call", "jmp") or not arg.lstrip("#").startswith("0x"):
                        continue
                    target = int(arg.lstrip("#"), 16)
                    if target in ends and target not in seen:
                        seen[target] = seen[addr] + [(p, target)]
                        todo.append(target)
            frontier = todo
        return seen

    def refs(addr):
        # Local address constructions, never read process memory or dereference a live pointer.
        code = function(addr)
        for j, (pc, n, op, s) in enumerate(code):
            if not arm:
                m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", s)
                if m and op in ("call", "jmp", "lea", "mov"):
                    value = pc + n + int(m[1] + m[2], 16)
                    yield j, pc, op, s.split(",")[0], value
            elif op == "adrp":
                reg, page = s.split(", #")
                page = int(page, 0)
                for k in range(j + 1, min(j + 9, len(code))):
                    a, _, ins, ops = code[k]
                    dest = ops.split(",")[0]
                    hit = re.fullmatch(r"x\d+, \[" + reg + r"(?:, #(\w+))?\]", ops)
                    add = re.fullmatch(r"x\d+, " + reg + r", #(\w+)", ops)
                    if ins == "ldr" and hit:
                        yield k, a, ins, dest, page + int(hit[1] or "0", 0)
                    if ins == "add" and add:
                        yield k, a, ins, dest, page + int(add[1], 0)
                    if dest == reg and not ins.startswith(("st", "cmp", "cb", "tb")):
                        break

    info = {
        "native_sha256": hashlib.sha256(data).hexdigest(),
        "machine": hex(pe.FILE_HEADER.Machine),
        "unwind_entries": len(ends),
        "normal_named_imports": len(imports),
        "winsock_imports": sorted(a for d, a in imports.values() if d == "ws2_32.dll"),
    }
    paths = {}
    if build in POINTS:
        factory, callback, holding, slot, hub = POINTS[build]
        label = image.index(b"umberFinchAsk\0")
        operands = {}
        for _, p, op, r, v in refs(factory):
            if op in ("lea", "add"):
                operands.setdefault((r, v), p)
        name_pc = operands["x1" if arm else "rdx", label]
        code_pc = operands["x3" if arm else "r9", callback]
        table = slot - 24
        table_pc = next(p for j, p, op, r, v in refs(holding) if op in ("lea", "add") and v == table)
        target = struct.unpack_from("<Q", image, slot)[0] - base

        def serialize(edges):
            return [{"site": hex(pc), "to": hex(next_address)} for pc, next_address in edges]

        info["callback_evidence"] = {
            "factory": hex(factory),
            "name_address": hex(label),
            "name_reference": hex(name_pc),
            "callback_reference": hex(code_pc),
            "candidate_callback": hex(callback),
            "to_table_holder": serialize(reachable(callback, 2)[holding]),
            "table_reference": hex(table_pc),
            "table": hex(table),
            "pointer_slot": hex(slot),
            "stored_target": hex(target),
            "from_stored_target": serialize(reachable(target, 2)[hub]),
            "routine": hex(hub),
        }
        paths = reachable(hub, 5)
        info["visited_unwind_ranges"] = len(paths)

    # A row per selected symbol per build. Emit only one short witness per symbol.
    hits = {}
    for fn, path_edges in paths.items():
        for j, pc, op, reg, slot in refs(fn):
            if slot not in imports or op == "lea" or op == "add":
                continue
            dll, api = imports[slot]
            if api not in SELECTED or api in hits:
                continue
            call = pc
            if op not in ("call", "jmp"):
                call = None
                for a, _, inst, operands in function(fn)[j + 1 : j + 33]:
                    if inst in ("blr", "br", "call", "jmp") and operands == reg:
                        call = a
                        break
                    if operands.split(",")[0] == reg and inst not in ("cmp", "test", "str", "stur"):
                        break
                    if inst in ("ret", "b", "jmp", "br"):
                        break
                if call is None:
                    continue
            hits[api] = [
                hex(fn),
                " ".join(f"{a:x}>{b:x}" for a, b in path_edges),
                hex(pc),
                hex(call),
                op,
            ]
            if api == "recv":
                caller = path_edges[0][0]
                prior = [
                    (a, ops)
                    for a, _, mn, ops in function(hub)
                    if 0 < caller - a <= 16 and mn == "mov" and ops in ("r8d, 0x200", "w2, #0x200")
                ]
                check(len(prior) == 1, "unexpected receive argument")
                info["receive"] = {
                    "setup": hex(prior[0][0]),
                    "argument": prior[0][1],
                    "call": hex(caller),
                    "wrapper": hex(fn),
                    "import_call": hex(call),
                }
    if build in POINTS:
        check(
            {"connect", "send", "recv", "CreateFileW", "NtReadFile"}.issubset(hits), "trace incomplete"
        )
        # Recheck each branch from the beginning of its unwind range, without Capstone's
        # immediate-operand formatter. This validates the CSV locations, not execution.
        for api, (leaf, chain, ref, site, form) in hits.items():
            current = hub
            for item in chain.split():
                source, destination = [int(v, 16) for v in item.split(">")]
                check(
                    current <= source < ends[current] and source in {i[0] for i in function(current)},
                    "edge outside range",
                )
                if arm:
                    word = struct.unpack_from("<I", image, source)[0]
                    check(word & 0x7C000000 == 0x14000000, "expected B or BL")
                    displacement = ((word & 0x3FFFFFF) ^ 0x2000000) - 0x2000000
                    calculated = source + 4 * displacement
                else:
                    check(image[source] in (0xE8, 0xE9), "expected direct call or jump")
                    calculated = source + 5 + struct.unpack_from("<i", image, source + 1)[0]
                check(calculated == destination, "edge disagrees with machine bytes")
                current = destination
            check(current == int(leaf, 16), "leaf differs")
            opcodes = {p: op for p, _, op, _ in function(current)}
            check(opcodes[int(ref, 16)] == form, "import reference boundary")
            check(opcodes[int(site, 16)] in ("blr", "br", "call", "jmp"), "unexpected transfer")
        rx = info["receive"]
        seq = [
            (op, arg)
            for p, _, op, arg in function(int(rx["wrapper"], 16))
            if p < int(rx["import_call"], 16)
        ]
        clamp = (
            [("cmp", "x2, x8"), ("csel", "x2, x2, x8, lo")]
            if arm
            else [("cmp", "r8, 0x7fffffff"), ("cmovae", "r8, rax")]
        )
        check(
            all(pair in seq for pair in clamp) and any("0x7fffffff" in s for _, s in seq),
            "unexpected receive wrapper",
        )
        info["edges_checked_against_bytes"] = sum(len(h[1].split()) for h in hits.values())
    evidence = []
    for api in SELECTED:
        addr = api_slots.get(api)
        record = hits.get(api, ["", "", "", "", "untraced" if addr else "absent"])
        evidence.append(
            [build, api, imports[addr][0] if addr else "", hex(addr) if addr else "", *record]
        )
    function.cache_clear()
    return build, info, evidence


def evaluate(paths):
    summaries, records = {}, []
    for path in paths:
        key, detail, rows = analyze(path)
        check(key not in summaries, "duplicate input")
        summaries[key] = detail
        records.extend(rows)
    return summaries, records


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("packages", type=Path, nargs="+", help="Original Windows packages")
    ap.add_argument("--all", action="store_true", help="Require all six builds")
    opts = ap.parse_args()
    expected = json.loads((ROOT / "native.json").read_bytes())
    with (ROOT / "calls.csv").open(encoding="utf-8", newline="") as source:
        header, *calls = csv.reader(source)
    check(header == FIELDS, "bad CSV schema")
    summaries, records = evaluate(opts.packages)
    if opts.all:
        check(set(summaries) == set(expected), "incomplete version matrix")
    for version, report in summaries.items():
        check(expected[version] == report, "different native measurements: " + version)
        print("PASS", version, "ordinary named imports", report["normal_named_imports"])
    check(sorted(records) == sorted(r for r in calls if r[0] in summaries), "different call witnesses")
    print("Verified", len(records), "CSV rows")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, StopIteration, ValueError, zipfile.BadZipFile) as exc:
        raise SystemExit(
            "INCONCLUSIVE: " + (str(exc) if isinstance(exc, ValueError) else type(exc).__name__)
        ) from None
