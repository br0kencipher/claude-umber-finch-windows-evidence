# Umber Finch on Windows · technical report

[Overview](README.md) · [Evidence and reproduction](EVIDENCE.md) · [Limits](LIMITATIONS.md) · [Local case](CASE.md) · [Call sites](calls.csv)

## What we set out to test

Two questions led us to different evidence. What could the Windows build do? And on one installation, how far did the device check actually get?

We examined three releases for x64 and ARM64. In the older native bindings, our analysis found a candidate route from the worker’s named callback to code with file, process and socket operations. The **file read and socket send occupy different paths**. We did not trace bytes from the former into the latter, or into the final HTTP request.

Separately, Windows recorded a new local marker seconds after the first worker launch. The matching build’s JavaScript writes that marker after a successful response to the final report request. That gives us a reason to infer one success at the HTTP layer. It tells us nothing about which native operations contributed.

### How to read the findings

| Label | Meaning in this report |
| --- | --- |
| **Observed locally** | A log entry, cache record or filesystem observation on one Windows system. Public material is redacted. |
| **Verified in package** | Recoverable from the identified MSIX or native code. The package does not establish runtime activity. |
| **Inferred** | A conclusion depends on an assumption such as historical version attribution or indirect dispatch. |
| **Unresolved** | The available evidence does not bridge the gap. |

All application offsets are decimal byte offsets in the named, unformatted member. Native coordinates are hexadecimal relative virtual addresses (RVAs) in the indicated `claude-native-binding.node`. They are neither archive offsets nor addresses of a running process. The [measurement file](measurements.json) records the member paths, archive offsets, sizes and full SHA-256 values.

## 1. What changed across six packages

Windows reported valid Authenticode status for each package. The signer subjects named Anthropic and all six had timestamp certificates. We independently recomputed **73,987 SHA-256 block hashes** and **534 whole-file hashes** from the six MSIX block maps. The block check tests consistency with the map. The platform trust check and package hashes address provenance separately.

| Release | x64 / ARM64 blocks | Resource bytes, each | Sender bytes, each | General worker bytes, each |
| --- | ---: | ---: | ---: | ---: |
| 19.56994.1 | 12,341 / 11,927 | 254,789 | 9,696 | 1,186,557 |
| 20.3155.1 | 12,653 / 12,215 | 255,597 | 9,693 | 1,190,261 |
| 20.3155.2 | 12,644 / 12,207 | Absent | Absent | 1,111,473 |

Within each release, x64 and ARM64 have identical SHA-256 digests for each selected JavaScript component and the resource where present. Their native modules differ. For example, in 20.3155.1 the same resource starts at ASAR byte **155,610,836** on x64 and **134,239,260** on ARM64. A scanner that assumes a fixed file offset will miss one.

| Component | SHA-256 for both architectures |
| --- | --- |
| 19.56994.1 resource | `2cc5e41c52ae2337075a7d28574760d62bd96520db93f35fa37d55c605c0d2f1` |
| 20.3155.1 resource | `9f95cf5235891c154b92b2ab55afce0bc15e7ec924621aa1d5cce6fa2f3a3a08` |
| 19.56994.1 sender | `dda7d23299b028b99759dfb619b2d3eae27be3bf67e80df1dc6ca4feb6a6647c` |
| 20.3155.1 sender | `4a598d83702f01b47cf7fa11a3fc5619ffd4e465781ae1d53335b6d0aa7d1c57` |

**The removal test.** In each 20.3155.2 package the named resource and sender were absent, the worker no longer contained `umberFinchAsk`, and all three named Umber Finch strings were absent from the native add-on. The generic worker and its launch log string remained. That is why the full component label in the log matters.

**The endpoint control.** We separately checked `app.asar` and `ion-dist.asar`. In the 20.3155.1 to 20.3155.2 comparison the desktop archive went from one `device_check_token` occurrence to zero. The web archive stayed at one. All four of those packages contain the same 5,332-byte browser reporter with SHA-256 `f90565e9773d051c34cdf72cdaefe1b6e9cb3028954c19c74a0aae617abc24f6`. It refers to `SendBrowserReport` and `browser_report`. That persistence does not tell us whether the separate feature was enabled.

## 2. Desktop process, worker and inputs

Claude Desktop uses [Electron’s process model](https://www.electronjs.org/docs/latest/tutorial/process-model). The main application contains a reference to the sender. Its utility-process machinery can create a separate worker. The worker script exposes a path into a native Node add-on. We inspected the packaged resource as stored. We did not decrypt it, instantiate its code, invoke native callbacks or send any reports.

```text
app.asar
  launcher  -> sender -> initial POST -> final POST -> conditional marker
  worker    -> named native callback -> [indirect association] -> native routines

ion-dist.asar
  separate browser reporter -> same route name
```

This diagram separates the observed interfaces. It does not assert that every native result reaches either POST.

| Member and landmark | 19.56994.1 | 20.3155.1 | 20.3155.2 |
| --- | ---: | ---: | ---: |
| Launcher · `utilityProcess.fork` | 2,106,863 | 2,133,011 | 2,132,715 |
| Launcher · generic `worker forked` log text | 2,354,014 | 2,384,822 | 2,384,526 |
| Launcher · `sendUmberFinch` | 8,747,883 | 8,599,148 | Absent |
| Heavy worker · `umberFinchAsk` | 553,479 | 556,493 | Absent |
| Web reporter · `device_check_token` | 4,387 | 4,387 | 4,387 |
| View · `bluetooth.requestDevice` | 266,924 | 269,272 | 269,272 |

### The five-second listener

**Verified in both older senders.** The JavaScript includes a conditional listener on an app view’s input events. It initializes counters, attaches the listener, waits for a timer set to 5,000 milliseconds and removes it. The handler maps raw key-down and key-down events into a common bucket. It groups mouse-down, mouse-move and wheel events separately. Another counter uses a native classification on mouse-down.

An event count need not equal physical keystrokes. The inspected counter uses the event type. We did not see it assemble typed characters. The timer sets a requested delay, not a measured duration. Nothing in the local markers tells us whether these counters ran.

| Capability in sender | Bounds or observed operation | Byte offsets, 19.56994.1 / 20.3155.1 |
| --- | --- | --- |
| OS, memory and graphics | System version, total memory and up to four GPU entries | 1,616, 1,945, 1,988 / same |
| Displays | Up to eight displays with dimensions, scale, refresh and internal flag. Primary display color depth is separate. | 2,177, 2,194, 2,376 / same |
| Region and power | System locale, up to four preferred languages, time zone and battery status | 2,465, 2,535, 2,642, 2,675 / same |
| Application context | Web contents inspection and an elevation-status check. A status query does not elevate the worker. | 2,775, 2,931 / same |
| Input counts | Timer constant, event-type map and listener | 4,631, 4,638, 4,976 / 4,633, 4,640, 4,978 |

The verifier records individual landmarks and tests the counter shape. The interpretation and limits above come from reading the surrounding code. Available fields do not establish the fields selected for a particular request.

## 3. What the response marker tells us

**Observed locally.** Two distinct main-log records on different days identified the worker. The Windows package reference before and after the first start identified 19.56994.1.0. About three seconds after that first entry, Windows created and wrote `umber-finch-3.json`, containing a single nonempty text property named `a`. The second launch coincided with a write to `umber-finch.json`. We do not infer a second successful report.

The application had been updated before our inspection. We acquired the original public package separately. The timeline has whole-second log precision. Version references support its attribution without proving which bytes ran.

| Sender logic | 19.56994.1 | 20.3155.1 |
| --- | ---: | ---: |
| Third store name | 3,855 | 3,855 |
| Deferred assignment | 4,158 | 4,158 |
| Network function and route | 8,161 / 8,226 | 8,163 / 8,228 |
| Initial exchange | 8,458 | 8,460 |
| Final report | 9,385 | 9,387 |
| Final response test and callback | 9,452 / 9,462 | 9,454 / 9,464 |

**Verified in package.** In the sender’s ordinary path the earlier network exchange has its own status check. The callback that can persist the third marker is prepared before the final request. At the end, the client awaits the final POST to `/api/organizations/{org}/device_check_token`, checks [`Response.ok`](https://developer.mozilla.org/en-US/docs/Web/API/Response/ok), evaluates another condition and invokes the callback if available. There is one assignment to the store and one callback invocation in each sender.

**Inferred.** The timing and structure support a final response in the 200–299 range. The code can reuse an existing value or skip a write. A missing file cannot exclude an earlier submission. A copied or restored file can mislead in the other direction.

**Unresolved.** We have no exact response code, transmitted payload or server-side record. For example, [HTTP 202](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.3) passes the test before processing finishes. We did not observe a 202.

## 4. Native attribution, with the indirect step exposed

The Windows native binding is a PE image. We located the `umberFinchAsk` name and the nearby code reference in a registration routine. We followed direct calls from the candidate callback to code referencing a table. A slot 24 bytes into that table contains a pointer. Starting at the pointed-to function, two direct transfers lead to the routine used for the call-site survey.

| Build | Factory | Callback | Table reference | Slot | Stored target | Shared routine |
| --- | --- | --- | --- | --- | --- | --- |
| 19.56994.1 / x64 | `0x59e340` | `0x59c110` | `0x7364ef` | `0xb336a8` | `0x7583a0` | `0x59f010` |
| 19.56994.1 / arm64 | `0x42089c` | `0x41ed84` | `0x484ca4` | `0x9569c8` | `0x4ce770` | `0x421470` |
| 20.3155.1 / x64 | `0x5bc840` | `0x5ba610` | `0x466c5f` | `0xb3b4f0` | `0x48c3c0` | `0x5bd4f0` |
| 20.3155.1 / arm64 | `0x5983cc` | `0x5968b4` | `0x3e8c3c` | `0x96d618` | `0x40db50` | `0x598fb8` |

**This is the main inference in the native analysis.** The nearby name and function references, the direct branches, the stored pointer and the downstream instructions are observable. We did not observe a running process dispatch through that slot. Code in a routine can have multiple callers or mutually exclusive branches. The complete chain is a candidate association, not an execution trace.

For 20.3155.1 x64, for instance, the name reference at `0x5bc87c` and code reference at `0x5bc883` point to the label and candidate callback. Direct calls at `0x5bb62e` and `0x543b07` lead to the table holder. The reference at `0x466c5f` addresses `0xb3b4d8`. The pointer at `0xb3b4f0` leads to `0x48c3c0`. Two further direct calls at `0x48c4ae` and `0x434e1f` lead to `0x5bd4f0`. [native.json](native.json) gives the analogous evidence for all four specimens.

## 5. The socket exchange

The binding imports twelve named functions from `ws2_32.dll` in the four older packages. The same ordinary-import check found none in either 20.3155.2 binding. The network evidence goes beyond an import list. The same routine contains direct branches into helpers for socket creation, connection, sending and receiving. In each build, the receive helper passes a length argument onward to Winsock.

| Build | Length setup | Argument | Wrapper call | Wrapper | `recv` call |
| --- | --- | --- | --- | --- | --- |
| 19.56994.1 / x64 | `0x5a071f` | `r8d, 0x200` | `0x5a0728` | `0xa42870` | `0xa42890` |
| 19.56994.1 / arm64 | `0x4227d8` | `w2, #0x200` | `0x4227e0` | `0x883788` | `0x8837ac` |
| 20.3155.1 / x64 | `0x5bdc93` | `r8d, 0x200` | `0x5bdc9c` | `0xa62e50` | `0xa62e70` |
| 20.3155.1 / arm64 | `0x599ee8` | `w2, #0x200` | `0x599ef0` | `0x8a4500` | `0x8a4524` |

The third argument to [`recv`](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-recv) is the buffer length. The caller sets it to `0x200`, or **512 bytes**. The wrapper limits the argument to the signed integer range, leaving 512 unchanged. That value applies to one receive operation. It places no general limit on bytes sent, total traffic or number of calls.

The Windows code therefore supports a socket exchange distinct from the JavaScript POST. The destination could be local or remote. We did not establish the peer, who supplied the message, successful connection, execution on this PC or any link between the outgoing buffer and a file read.

## 6. File access, running programs and system state

Below are selected **call instruction RVAs** in the native binding. [calls.csv](calls.csv) includes the intermediate direct edges, import references and missing or untraced symbols. In builds with several routes the file retains one witness per API.

| Windows API | 19 x64 | 19 ARM64 | 20.3155.1 x64 | 20.3155.1 ARM64 |
| --- | ---: | ---: | ---: | ---: |
| `WSASocketW` | `0xa351fc` | `0x876bec` | `0xa558bc` | `0x897a64` |
| `connect` | `0xa34f49` | `0x8767f8` | `0xa55609` | `0x897670` |
| `send` | `0x447f7c` | `0x5cdff8` | `0x63c25c` | `0x6446dc` |
| `recv` | `0xa42890` | `0x8837ac` | `0xa62e70` | `0x8a4524` |
| `closesocket` | `0x5a0765` | `0x422820` | `0x5bdcd9` | `0x599f30` |
| `CreateFileW` | `0x5cbc68` | `0x442894` | `0xa576da` | `0x8990bc` |
| `NtReadFile` | `0xa365eb` | `0x87775c` | `0xa56cab` | `0x8985d4` |
| `GetFileInformationByHandleEx` | `0xa372e4` | `0x87868c` | `0xa579a4` | `0x899504` |
| `RegOpenKeyExW` | `0x5cbec4` | `0x442b38` | `0x49c6d4` | `0x45f454` |
| `CreateToolhelp32Snapshot` | `0x5cc3eb` | `0x443104` | `0x49de8b` | `0x460be4` |
| `Process32FirstW` | `0x313988` | `0x52b7d4` | `0x31c4c8` | `0x462a70` |
| `Process32NextW` | `0x5cdb46` | `0x4444f4` | `0x49f616` | `0x461fbc` |
| `OpenProcess` | `0x583045` | `0x40baa4` | `0x4a00a0` | `0x463078` |
| `GetEnvironmentStringsW` | `0x5a0a2f` | `0x87ade0` | `0x5bdf87` | `0x89bc58` |
| `GetDiskFreeSpaceExW` | `0x5a2110` | `0x423518` | `0x49d826` | `0x4605b4` |

**File operations.** In 20.3155.1 x64 the direct call at `0x5bdee3` reaches `0x787cc0`. Inside that range the two paths diverge. One proceeds through `0x787e9c` to file opening, another through `0x787f57` to reading. On ARM64 the selected shortest witnesses begin at different sites. These APIs operate on files and other Windows handles. The call graph alone does not identify the handle type. We could not establish a filename, handle continuity, transfer of bytes into the report or a file-size limit equivalent to the one described on macOS.

**Processes.** The older routines have paths to snapshot, process enumeration and process opening. Opening a process is different from reading its memory. `ReadProcessMemory` appears in the ordinary imports of all three x64 builds, including the updated control. It is absent from the equivalent ARM64 import lists. Our bounded search did not trace that API to the candidate routine. A broad claim of process-memory collection would exceed the evidence.

**Environment and registry.** The table shows references to an environment block, a registry key operation and disk free-space information. This does not identify registry values read, variables selected, or server fields populated.

**Privileges.** The MSIX manifests declare `runFullTrust`, `localSystemServices`, `packagedServices`, `unvirtualizedResources` and `internetClient`. The generic [Electron utility-process API](https://www.electronjs.org/docs/latest/api/utility-process) and these declarations do not tell us the effective process token for a historical request. We did not establish administrative or SYSTEM execution by this worker.

## 7. Two other attribution traps

**Bluetooth.** A Web Bluetooth device request and a GATT connection call are present in the view script in all six packages. In the 20-series pair they remain at bytes 269,272 and 268,752. [Hardware Buddy](https://github.com/anthropics/claude-desktop-buddy/blob/main/REFERENCE.md) provides a separate explanation for Bluetooth UI. In the historical case, five System log Bluetooth records during the published test period were adapter notices. All five were within two minutes of system startup. None occurred within ten minutes of either worker start. The dedicated logs did not cover those launches. We cannot give a historical count of Umber Finch Bluetooth requests.

**Sift.** We recovered an HTTP 200 script response under the `claude.ai` Chrome cache partition. A script response, an image beacon, and a Desktop report POST answer different questions. The active Chrome cache did not establish a private-title beacon from this PC. [The case study](CASE.md) documents browser attribution, locked caches and the decoded script digest.

## 8. How far the tests go

We verified six package hashes and signatures, compared the package contents across architectures and releases, and rechecked the original case with the local verifier. The native survey considers 27 selected imported interfaces per build. It records 72 positive paths across four libraries and checks the target of each of 120 direct branch steps against the machine bytes, counting repeated edges where paths share code.

We did not run an old installer, load a native add-on, decrypt the device-check payload, initiate a Bluetooth scan or generate a live report. The [reproduction guide](EVIDENCE.md) distinguishes the automated checks from the manual interpretation. [Limits and open questions](LIMITATIONS.md) lists what would change each conclusion.
