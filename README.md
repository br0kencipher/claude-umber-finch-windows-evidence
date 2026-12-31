# Umber Finch on Windows

**The evidence strongly supports an HTTP success response to one Umber Finch report on Windows.** On the system examined, Claude Desktop logged a worker start and created a populated `umber-finch-3.json` about three seconds later. In the Windows build identified in the surrounding logs, the only marker writer I found runs after the **final report POST returns HTTP 2xx** and a separate local condition passes.

I did not recover the raw HTTP response. The evidence establishes the client's success condition and supports one successful exchange. The exact status code, backend processing and retention remain unknown.

![Windows evidence timeline showing the worker start, marker write and HTTP success condition](./windows-evidence.png)

[Two-page brief](./Umber-Finch-Windows.pdf) · [Evidence summary](./evidence.json) · [Offline verifier](./verify.py) · [Public package fingerprints](./PACKAGE-SHA256.txt) · [Release checksums](./SHA256SUMS.txt)

## What happened on Windows

The case covers **one Windows x64 installation**. The local observations below are a redacted account. The code path in the public Windows package can be checked independently.

| Relative time | Observation | Evidentiary value |
| --- | --- | --- |
| Within a minute before the first launch | A main-log entry referenced the `19.56994.1.0` Windows package and its app archive. | Identifies the likely build in use. |
| T+0 | Claude logged `[umber-finch] worker forked`. | The worker started. This line alone says nothing about submission. |
| About T+3 seconds | Windows file creation and last-write times for `umber-finch-3.json` fell in the same short interval. The file contained one nonempty string property named `a`. | The timing and shape correspond to the success-dependent write in the Windows client. |
| Within five minutes after launch | Additional log entries referenced the same Windows package version. | Corroborates the build attribution on both sides of the event. |
| A later day | A second distinct worker start occurred near a write to `umber-finch.json`. | A second launch is established. A second successful upload remains unverified. |

The log times have whole-second precision. The timeline rounds the file times and omits calendar dates. The surrounding version references and Windows package deployment events support the build attribution. The historical executable itself was no longer available for a direct byte comparison.

## Why the third marker matters

I checked the x64 MSIX for **Claude Desktop 19.56994.1**, published on 22 December 2026. The package and its embedded signature block have the SHA-256 values listed in [Microsoft's pinned WinGet manifest](https://github.com/microsoft/winget-pkgs/blob/86d906515a8f7529dbc9829b001687aac832ac98/manifests/a/Anthropic/Claude/19.56994.1/Anthropic.Claude.installer.yaml). I opened the MSIX as an archive and inspected the JavaScript as data. The installer and device-check program were never run during this verification.

The relevant module is `.vite/build/index.chunk-ck6djmjl.js` inside `app/resources/app.asar`. It is 9,696 bytes long. The module starts at byte 23,814,817 of the uncompressed ASAR. **Offsets in the following table are zero-based offsets inside that module.**

| Byte offset | What to inspect |
| ---: | --- |
| 3,855 | The store is named `umber-finch-3`. |
| 4,009 and 4,158 | The helper reads the existing property, then defines a callback that can write a new value. Defining the callback does not persist the value. |
| 8,161 and 8,226 | Electron's network request function targets `POST /api/organizations/{org}/device_check_token`. |
| 8,458 | The initial request has its own response check. Success here alone does not invoke the writer. |
| 8,740 and 8,767 | The caller takes the helper's third return value as the deferred writer. |
| 9,385 | The client builds the final report request. |
| 9,452 and 9,462 | The client awaits that request and checks the response's `ok` flag. Only after that succeeds and a further condition is truthy can it invoke the writer. |

The reporter has one assignment to this store and one invocation of that callback. The exact store-name literal occurs once in the application archive and zero times in the packaged web archive. The [Electron network API](https://www.electronjs.org/docs/latest/api/net#netfetchinput-init) returns a Fetch response. [`Response.ok`](https://developer.mozilla.org/en-US/docs/Web/API/Response/ok) denotes a status in the **200–299** range.

```text
worker started
    |
    +-- initial request succeeded       insufficient on its own
    |
    +-- final report POST completed
          |
          +-- response.ok false          no marker write on this path
          |
          +-- response.ok true
                |
                +-- additional condition and writer available
                      |
                      +-- persist umber-finch-3.json
```

**This is a one-way test.** A new write by this code requires a successful response. An existing value can be reused, and some requests do not produce a writer. **A missing marker cannot rule out an earlier report.** A populated file in isolation could also have been copied, restored, or changed. The close timing with a worker start is important.

## Public artifact hashes

| Object | SHA-256 |
| --- | --- |
| Official Windows x64 MSIX | `4a0068ff83d22f45d163aa0de7bc9213534926faab608f6babd741fc58641781` |
| Embedded AppxSignature.p7x | `7bc9d25037469391fb7c1a205bdda9ab6a60cdd9b86917551807f719094e9250` |
| app/claude.exe | `3383a519a11793d104b9fb9a2fdaf519dbf1f9f06e87dcf6f52a829078329236` |
| app/resources/app.asar | `5b7dcb9855c227a423d7c5d255e4bd5d25aa8a9bc15b3307837b63a4c328d542` |
| Reporter JavaScript member | `dda7d23299b028b99759dfb619b2d3eae27be3bf67e80df1dc6ca4feb6a6647c` |

The first two digests can be checked against WinGet. The remaining three are calculated from the downloaded package. The reporter digest also agrees with its ASAR integrity entry. The signature-block comparison checks the published bytes. It is not a separate certificate-chain validation.

## Reproduce the package check

1. Use the x64 **MSIX** entry in the [version-pinned manifest](https://github.com/microsoft/winget-pkgs/blob/86d906515a8f7529dbc9829b001687aac832ac98/manifests/a/Anthropic/Claude/19.56994.1/Anthropic.Claude.installer.yaml). Download the listed file from `downloads.claude.ai`. Keep it as data. Do not install or downgrade Claude.
2. Place [verify.py](./verify.py) and [evidence.json](./evidence.json) in the same folder. The verifier uses only Python 3.11+ standard-library modules, makes no network requests and writes no files. It expects this exact version and architecture.
3. From that folder, give the verifier the path to the saved MSIX.

```powershell
py -3 -I -B .\verify.py --msix ".\Claude-2725f49e33ce3f892f8eaae5d66e86c1209260b5.msix"
```

I ran the verifier on the original package and a test copy with one byte changed. It verified the original and rejected the altered copy. A successful check reports the package digest, the reporter digest and **11 verified code landmarks**. These checks locate the relevant branches in a pinned binary. They cannot establish what happened on another person's computer.

## Optional local check

```powershell
py -3 -I -B .\verify.py --local
```

On Windows, the optional check looks in the current profile's standard Local and Roaming Claude main-log folders and checks the Roaming third marker. It returns counts, a structural label and timing flags. It never prints the stored value, paths, account identifiers or log lines. The ten-second proximity check allows one second of timestamp rounding. It is a screening threshold, not a protocol guarantee.

The check covers the observed folder layout. Relocated profiles, rotated logs, modified timestamps and different builds can produce inconclusive results. It reads no browser data. **Do not publish any original marker file or raw log.** Review even aggregate output before sharing.

## What remains unknown

- No retained request/response pair established the exact status, response body, transmitted fields, recipient-side processing or retention period.
- An HTTP success response is consistent with acceptance at the endpoint. It cannot prove that a particular backend process stored or used the report.
- This case does not establish prevalence, a second accepted submission, or current behavior in later Claude versions.

The case summary is limited to product version, relative ordering, marker structure and public software digests. No private evidence file, device identifier, or digest of a user-specific file is distributed. An independent reader can verify the Windows program logic and repeat the local test on their own system. Original-machine observations remain the investigator's account.

## Reproducibility and credit

The interpretation of the third marker was previously described in the [Umber Finch check project](https://github.com/LayoutXML/Umber-Finch-check). The evidence here adds a Windows-specific timeline and traces the writer to the final POST in the historical x64 package. [Electron ASAR documentation](https://github.com/electron/asar) describes the archive format.
