# Reproduce the Windows audit

[Overview](README.md) · [Technical report](REPORT.md) · [Limits](LIMITATIONS.md) · [Redacted case](CASE.md)

You can review the evidence at three levels. The first uses only the published measurements and synthetic logs. The second checks the original MSIX files. The third rechecks selected native addresses. The local case checker is optional and separate.

**Safety.** Use the historical installers as data. Do not open them in App Installer, install an old release, register a package or load its native library. The supplied Python checks do not launch Claude, invoke a device check, contact a remote service or print personal log entries. Obtaining packages or installing analysis dependencies is a separate online step.

## 1. Check the repository

Download a release ZIP or clone the project. Open PowerShell at the repository root. Use Python 3.11 or newer. Review the scripts first.

```powershell
$ErrorActionPreference = 'Stop'
foreach ($line in Get-Content -LiteralPath .\SHA256SUMS.txt) {
    $hash, $file = $line -split '  ', 2
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $hash) {
        throw "Checksum failed for $file"
    }
}
py -3 -B .\test_evidence.py -v
```

The checksums cover all distributed files except the list itself. Keep the original UTF-8 files and LF line endings when uploading. A manifest can detect changes but does not independently authenticate its own source. The 14 tests use synthetic local markers and the published records. No downloads, old packages or real profile data are needed for this step.

## 2. Identify the six specimens

These are the actual public release URLs used in the investigation. The labels at left are suggested local names. Both architectures sometimes share a publisher filename. Use separate folders or these unique names to avoid overwriting a specimen.

| Suggested name and publisher download | Bytes | SHA-256 of the entire MSIX |
| --- | ---: | --- |
| [19.56994.1-arm64](https://downloads.claude.ai/releases/win32/arm64/19.56994.1/Claude-2725f49e33ce3f892f8eaae5d66e86c1209260b5.msix) | 298,043,152 | `2a641f34d985a2c10fc4a24fe4ea286ed2189dad16fc77fb5f26e591ffbbba58` |
| [19.56994.1-x64](https://downloads.claude.ai/releases/win32/x64/19.56994.1/Claude-2725f49e33ce3f892f8eaae5d66e86c1209260b5.msix) | 311,777,463 | `4a0068ff83d22f45d163aa0de7bc9213534926faab608f6babd741fc58641781` |
| [20.3155.1-arm64](https://downloads.claude.ai/releases/win32/arm64/20.3155.1/Claude-36341367c8cb1f07dc05a61b28902830e86018f4.msix) | 304,620,126 | `4b02372e57c490e92c93e740d3adfaca8da1da72ea2616fc9579dcd4993efd3e` |
| [20.3155.1-x64](https://downloads.claude.ai/releases/win32/x64/20.3155.1/Claude-36341367c8cb1f07dc05a61b28902830e86018f4.msix) | 318,793,000 | `e15bd89b5847bfb37f310eea81508a768a30c9156756bf9a1e3d44b93942b6d9` |
| [20.3155.2-arm64](https://downloads.claude.ai/releases/win32/arm64/20.3155.2/Claude-1847149e60d3b83cb48e04053a2fc80581d4eea5.msix) | 304,236,566 | `e1ed5a11f869119a36ac8d6776be99a21c8897791b7aaeca9edb14fb92c67829` |
| [20.3155.2-x64](https://downloads.claude.ai/releases/win32/x64/20.3155.2/Claude-1847149e60d3b83cb48e04053a2fc80581d4eea5.msix) | 318,336,453 | `d41b74cd0b93b9f8919d581399c0afe092cf1f8c4299ca28ad8671b994b487d9` |

The [pinned Microsoft WinGet manifest](https://github.com/microsoft/winget-pkgs/blob/86d906515a8f7529dbc9829b001687aac832ac98/manifests/a/Anthropic/Claude/19.56994.1/Anthropic.Claude.installer.yaml) independently lists the MSIX and signature-block hashes for **both 19.56994.1 architectures**. For the 20-series packages the recorded pins are our measurements from the publisher’s downloads. We verified each through Windows Authenticode. A future download may be unavailable or replaced. Report a different digest as a separate specimen.

Place selected files in a new `specimens` folder. To verify signer status independently on Windows, run the following. The local Windows trust provider may perform ordinary certificate checks. The check prints no certificate serial numbers or personal paths.

```powershell
$files = @(Get-ChildItem -LiteralPath .\specimens -Filter '*.msix' -File)
$pins = Get-Content -Raw -LiteralPath .\packages.json | ConvertFrom-Json
foreach ($f in $files) {
    $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    $p = @($pins.PSObject.Properties | Where-Object { $_.Value.sha256 -eq $hash })
    if ($p.Count -ne 1) { throw 'Unrecognized installer' }
    $s = Get-AuthenticodeSignature -LiteralPath $f.FullName
    [pscustomobject]@{
        Build = $p[0].Name
        Status = [string]$s.Status
        AnthropicInSubject = [bool]($s.SignerCertificate.Subject -match 'Anthropic')
        Timestamped = [bool]$s.TimeStamperCertificate
    }
}
```

Our six observed results were `Valid`, `True`, `True`. See [packages.json](packages.json). The string check identifies the publisher label. The trust decision comes from Windows. The Python verifier separately checks the exact bytes of `AppxSignature.p7x`.

## 3. Recompute package measurements

These commands use the Python standard library. The first is a single-build example. The second checks all six files in a clean folder using PowerShell array splatting.

```powershell
py -3 -I -B .\verify_packages.py .\specimens\20.3155.1-x64.msix
$paths = @(Get-ChildItem -LiteralPath .\specimens -File -Filter '*.msix' | Select-Object -ExpandProperty FullName)
py -3 -I -B .\verify_packages.py --all @paths
if ($LASTEXITCODE -ne 0) { throw 'Package verification did not finish successfully' }
```

`verify_packages.py` does the following for each file.

1. Require an exact SHA-256 in the pinned list before reading ZIP members. Check manifest version, architecture and signature-block digest.
2. Read `AppxBlockMap.xml`. Recompute each [declared uncompressed block](https://learn.microsoft.com/en-us/uwp/schemas/blockmapschema/element-block) in 65,536-byte chunks and verify every additional whole-file hash. Each package had 184 map entries and 89 extra whole-file digests. Four ZIP metadata entries sit outside each map. The full MSIX hash covers them.
3. Read the ASAR directory instead of assuming fixed offsets. Count entries with in-archive data separately from unpacked entries. Verify selected member sizes and integrity fields. The native add-on resides outside the ASAR data area. Hash its actual MSIX bytes separately.
4. Collect the named script landmarks and selected literal counts. Inspect the native machine type and named callback strings. Compare the entire computed record with [measurements.json](measurements.json).

The archive-wide counters count **literal byte occurrences**. One filename can appear in both the directory and application code. Use `components.resource` for an actual member, not a string count. `conditional_write` and `input_counter_shape` test specific syntax in these pinned builds. They do not replace reading control flow.

### Locating the marker writer

Open the matching record in `measurements.json`. For 20.3155.1 x64, select the `sender` in `app/resources/app.asar`. Its member begins at decimal byte 33,415,681. Add 9,454 to locate the response test and 9,464 to locate the callback invocation. For ARM64 the member begins at 33,270,657, with the same two intra-member offsets. Review the original member bytes, before text normalization.

For the **19.56994.1 x64 case only**, the original [verify.py](verify.py) also checks 11 landmarks and the role of the third marker. The [case file](CASE.md#verify-the-windows-package) preserves the original filename and invocation. Filenames can change. The verifier uses hashes for identity.

## 4. Reproduce the native call table

This part is optional. Use a separate Python environment. The tested combination is CPython 3.12, `pefile 2024.8.26` and `capstone 5.0.6`. The same analysis environment can read x64 and ARM64 images. No target DLL is loaded.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r .\requirements-native.txt
$paths = @(Get-ChildItem -LiteralPath .\specimens -File -Filter '*.msix' | Select-Object -ExpandProperty FullName)
.\.venv\Scripts\python.exe -B .\verify_native.py --all @paths
if ($LASTEXITCODE -ne 0) { throw 'Native verification did not finish successfully' }
```

Omit `--all` and give one pinned MSIX path for a single-build check. The complete test reproduces six native records and **162 CSV rows**. [native.json](native.json) has the factory references, pointer table, intermediate direct branches, receive-size evidence and ordinary Winsock imports.

| Build | Named imports | Unwind entries | Native binding SHA-256 |
| --- | ---: | ---: | --- |
| 19.56994.1-arm64 | 480 | 47,340 | `8660696bee256a9e43725c628343d1de6b73ddda9ccd75a3902ebd08da842c19` |
| 19.56994.1-x64 | 490 | 50,931 | `0bdea901b9a27ff4dbb6afe5b76cd80c90e584ddc922c91d80e5b2ac09b73226` |
| 20.3155.1-arm64 | 480 | 48,421 | `e706925f2ab84db03483ee21dbbd00634bd028d6813c7749f3f62d30e5a17f7d` |
| 20.3155.1-x64 | 490 | 51,829 | `91020b9faaa9cb1244d7825223e7e3b2ed80ea683a4cd9bb198908277522b262` |
| 20.3155.2-arm64 | 459 | 47,736 | `9fa4da61c1839118e816ea267648f0778098b1bf726e3bb3b2f1c2ac7701a342` |
| 20.3155.2-x64 | 469 | 51,196 | `65c627bfd5f0af77707be3e2429c13a4d27a9077bc35a4f86c673d9913fd1ae1` |

### What the disassembler verifies

The review starts with documented, hand-selected RVAs in `POINTS`. These inputs make the check falsifiable and version-specific. The verifier does not discover an unknown dispatcher automatically.

- **Function boundaries.** Use PE exception directory entries to delimit code ranges. x64 entries supply start and end RVAs. ARM64 entries encode lengths directly or reference an unwind record. These ranges can be function fragments. Leaf code without a runtime function record is outside this walk.
- **Callback.** Check the name and neighboring function references, direct branches into the table holder, the referenced table address, the pointer at offset 24 and direct branches from its target to the shared routine. Treat the connection across the pointer slot as inferred.
- **Import witnesses.** From the selected routine, follow at most five direct call or branch edges to recorded ranges. Keep the first short witness per selected imported symbol. For x64 resolve RIP-relative references. For ARM64 consider a page address and nearby load. Register-held targets require a nearby transfer through the same register.
- **Second arithmetic check.** For every direct step in the published paths, recompute its target from the instruction bytes and check the containing range. These are 120 path steps with repeats. This checks target arithmetic and boundaries. It is not a second independent disassembler.
- **Limits.** The analysis is a bounded, largely linear scan, not a proof of reachability for all basic blocks. It does not emulate register state, resolve every indirect call or model all aliasing. The updated controls receive an import census only. We did not manufacture replacement routine addresses for them.

### How to read calls.csv

| Column | Meaning |
| --- | --- |
| `build`, `api`, `dll` | Package and selected named Windows import |
| `iat_rva` | Normal import address table slot, when present |
| `from_routine` | Start of the final code range containing the import reference |
| `direct_edges` | Space-separated hexadecimal `branch-site>destination` steps, starting at the shared routine. An empty chain can mean a direct import within the routine itself. |
| `import_reference` | Instruction referencing the slot or loading the target |
| `call_rva` | Selected control transfer, which can differ from the load address |
| `form` | `call` or `jmp` for direct IAT transfers, `mov` or `ldr` for register-held targets, `untraced` for an import without a selected witness, `absent` for no ordinary named import |

These are examples, not occurrence counts. A blank call field does not establish that no implementation exists. Delay-loading, runtime resolution, inlining and compiler transformations may change this view.

For an independent check of 20.3155.1, read the `recv` rows from the shared routine outward. Inspect the wrapper as well as its caller. In the [x64 ABI](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention) the third integer argument is passed in R8. In the [Windows ARM64 ABI](https://learn.microsoft.com/en-us/cpp/build/arm64-windows-abi-conventions) it is in X2. The 32-bit writes R8D and W2 set 512. The wrappers cap lengths at the signed 32-bit maximum, which leaves 512 unchanged.

[PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) · [ARM64 exception handling](https://learn.microsoft.com/en-us/cpp/build/arm64-exception-handling) · [Winsock receive semantics](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-recv)

## 5. Keep local evidence private

For an optional local check use `py -3 -I -B .\verify.py --local`. It examines standard Windows Claude main logs and the third marker only. Check coverage before interpreting a negative result. The local checker does not establish an exact status, inspect Bluetooth traffic, read browser caches or reproduce the historical machine’s state. See [the case](CASE.md) for the separate observations.

Report a discrepancy using a public hash, build, architecture, member name and coordinate. Do not attach installers, logs, marker JSON, network captures or user-specific hashes.
