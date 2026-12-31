# Umber Finch on Windows

*An investigation of Claude Desktop across six signed Windows packages, two processor architectures and a single Windows case.*

Claude Desktop logged the same message twice, on different days.

```text
[umber-finch] worker forked
```

That tells us the worker started twice. Did either run send a device report that the server acknowledged?

About three seconds after the first entry, Windows created `umber-finch-3.json`. In the historical application code, we found the test of the final HTTP response and the instruction that can invoke the file writer **ten bytes apart**. That sequence is why we think one report received a successful response. We could not establish a second.

The next question was harder. **Could the same component read personal files and send their contents elsewhere?** In the four older Windows bindings we found paths to both handle reads and a separate socket exchange. We could not trace file bytes into either that exchange or the HTTP report. Below we show the exact point where that chain of evidence stops.

[Technical tables](REPORT.md) · [Reproduce the analysis](EVIDENCE.md) · [Original Windows case](CASE.md) · [Limits and open questions](LIMITATIONS.md) · [Two-page case brief](Umber-Finch-Windows.pdf)

## What this investigation adds

Of 27 Windows APIs we selected for analysis, we traced paths to the same 18 in all four older native libraries. In the two updated libraries, **nine of those 18 imports disappeared and nine remained**. The split was identical on x64 and ARM64.

We compared **19.56994.1** and **20.3155.1** with **20.3155.2**, the stable build in which Anthropic says it removed the test. What survived the update was as informative as what disappeared.

| Result from the Windows comparison | Why it changes the interpretation |
| --- | --- |
| Eight socket interfaces and one disk-space interface disappeared together from the selected set. | The network code changed alongside the named Umber Finch components. That association merits closer scrutiny. The comparison does not identify a peer or prove an upload. |
| Nine interfaces for handles, processes, the environment and the registry remained. | These interfaces can serve other features. We could not infer a device report from their presence alone. |
| `ReadProcessMemory` appears in all three x64 bindings and none of the ARM64 import tables. | Its presence follows CPU architecture in this sample. It does not follow the presence of the Umber Finch sender. We found no traced route from the candidate routine to that API. |
| All four older bindings pass `0x200` to the selected receive helper. The argument is visible in different registers on the two architectures. | This extends the published macOS observation to two Windows releases with independently checkable instruction locations. |
| The same 5,332-byte web reporter appears in both 20-series releases on both CPUs. | We can identify the surviving `device_check_token` reference down to the module hash even after the desktop sender disappears. |
| The third-marker response test moves from byte 9,452 to 9,454 across the two older releases. | We can connect a real Windows timeline to the same decision in two different senders, without assuming that an offset stays fixed across updates. |

We reviewed related public work and searched for prior Windows results using the build numbers, callback names, Winsock imports and selected native addresses. **We found no earlier publication documenting this exact 18-API comparison across four Windows libraries and both updated controls.** That is a statement about the scope of our search. We welcome earlier evidence and corrections.

[Recalculate the split from the CSV](#recalculate-the-split-from-the-published-csv) · [Compare our findings with prior research](#where-this-fits-in-the-public-research)

## Findings at a glance

| Question | Finding | Confidence and scope |
| --- | --- | --- |
| Did the worker run? | Claude logged two distinct worker starts. | **Observed** on one PC. A start does not establish completion. |
| Was a report submitted successfully? | The first start coincided with a fresh, populated `umber-finch-3.json`. In the identified build, its writer requires a successful response to the final report request. | **Strong inference** of one HTTP 2xx response. Exact status, submitted bytes and server retention are unknown. |
| What could the Windows code access? | The sender contains system, display and input-event collectors. The older native bindings contain paths to handle reads, process enumeration, registry access and network operations. | **Verified code locations.** Connecting the named worker callback to the shared native routine includes one indirect step. |
| Did the app record what someone typed? | One conditional listener counts categories of input events in an app view for a requested five seconds. | **No text reconstruction found in that listener.** We have no runtime evidence that it ran on this PC. |
| What disappeared in the update? | Both 20.3155.2 packages lacked the identified resource, sender, named worker call and three native callback names. | **Verified in the two MSIX packages.** Other components, including a web reporter using the same route, remained. |
| Did Umber Finch scan for Bluetooth devices? | The package contains Bluetooth functions. We could attribute no device request to Umber Finch. | **Unresolved.** The dedicated Windows logs did not cover the launches. |

### Reading guide

- [The three-second timeline](#the-three-second-timeline) and [the final response check](#the-final-response-check) explain the local finding.
- [The six-package comparison](#the-six-package-comparison) and [tests for false positives](#which-indicators-survived-removal) show how to distinguish the older and updated clients.
- [The input listener](#what-the-five-second-listener-counts), [native evidence](#from-the-worker-to-windows-native-code) and [file and network analysis](#could-a-file-read-have-become-a-network-transfer) examine what the software could do.
- [The browser investigation](#why-we-started-in-the-browser), [Bluetooth](#did-umber-finch-use-bluetooth) and [local checks](#check-your-own-windows-pc) cover the other evidence and how to inspect your own system.

## What Anthropic says happened

[Anthropic’s account of the fraud-prevention test](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) places it between December 15 and 27, 2026. The company says it reached fewer than 10% of Free, Pro, Max and Ultra accounts using the desktop app. It says Team, Enterprise, API accounts and Claude Code in the terminal were excluded.

Anthropic describes collecting different information depending on the device, including identifiers, hardware characteristics, OS and security configuration, network and regional settings, indications of remote access or device management, and the presence of certain tools. It says it did not read chat messages, documents or typed content during the test. It also acknowledges that the code could access more than the test required.

The company says it disabled the test, began deleting the collected information subject to legal retention requirements, and removed the code in stable release **20.3155.2**. We checked that specific removal claim in the x64 and ARM64 packages. We have no access to the company’s backend, account selection records or deletion logs.

One FAQ answer is especially relevant to anyone investigating a Windows installation. Anthropic explains that the application can create a file when it asks the server for permission to run the check. That can occur before collection. Our first task was to distinguish three files with similar names.

| Artifact | Where we found it | What its presence means |
| --- | --- | --- |
| `umber-finch.bin` | Inside the older application archive | The release shipped the resource. Every copy of that package can contain it regardless of account activity. |
| `umber-finch.json` | Local application state | A local state write associated with the check. We would not count this alone as a completed submission. |
| `umber-finch-3.json` | A separate local store | In the examined sender, a deferred write to this store follows a successful final response and an additional condition. Its timing and structure matter. |

[Earlier research on the marker files](https://github.com/LayoutXML/Umber-Finch-check) suggested the third file could distinguish a completed exchange from an initial check. We examined the Windows implementation to test that interpretation.

## The three-second timeline

The following observations come from **one Windows x64 installation**. The corresponding [redacted case record](evidence.json) preserves the relationship between events while withholding clock times, account information and the contents of the files.

| Time relative to the first worker start | What we observed | Contribution to the finding |
| --- | --- | --- |
| Within one minute before | A Claude main-log entry referenced the Windows package `19.56994.1.0` and its application archive. | Establishes a build candidate before the event. |
| **T+0** | The main log recorded `[umber-finch] worker forked`. | Identifies a specific worker launch. |
| **About T+3 seconds** | The creation and last-write times of `umber-finch-3.json` fell in the same short interval. The JSON object contained one nonempty string property named `a`. | Connects a fresh state write to the launch. The structure agrees with the writer in the historical package. |
| Within five minutes after | The same Windows package version appeared again in the main log. | Supports the build attribution on both sides of the event. |
| A later day | Another distinct worker launch occurred close to a write to `umber-finch.json`. | Establishes a second launch. We have no equivalent third-marker evidence for that launch. |

The main log records time to the second. We deliberately report the interval as **about three seconds**. File metadata has finer resolution, but extra digits cannot recover precision the log never recorded.

Windows deployment history supplied additional context about package changes. The application had updated by the time we inspected it. We could obtain the publisher’s historical package and verify its bytes, but we could not compare it byte for byte with the original executable that ran at T+0.

![Original Windows x64 case timeline with the worker start, the third marker and the limit of the HTTP inference](windows-evidence.png)

### Alternative explanations we considered

**A leftover from installation.** The resource ships inside the MSIX. The populated JSON store was in application data, and both its creation and write times were close to the logged start. Those observations weigh against treating it as a static installer artifact.

**An earlier run created the file.** An existing value can be reused. A marker with an old creation time would be weaker evidence for the event under review. Here both file times aligned with the first launch. Copying, restoring, profile migration or filesystem timestamp changes remain possible explanations for apparent freshness.

**A duplicate log line.** The two entries have distinct times on different days. We count distinct starts. We do not infer the total number of starts before the retained log history.

**Only the initial request succeeded.** This is the explanation we could test most directly. It depends on exactly when the application calls the writer.

## The final response check

We opened the historical x64 MSIX as a ZIP and located `app/resources/app.asar`, the [Electron application archive](https://www.electronjs.org/docs/latest/tutorial/asar-archives). Its directory placed a 9,696-byte JavaScript module, `.vite/build/index.chunk-ck6djmjl.js`, at byte **23,814,817** of the uncompressed ASAR.

The sender uses the same organization-scoped endpoint at two stages. The organization value has been replaced with a placeholder.

```http
POST /api/organizations/{org}/device_check_token
```

The initial exchange has its own status check. The application can then obtain a callback, a function that writes a value to disk when invoked. Creating a callback has no effect on the file by itself. We followed the variable holding that function to the end of the submission path.

The following pseudocode summarizes the dependency. It omits request contents and unrelated branches.

```text
prepare optional marker writer
        |
        v
await the final report POST
        |
        +-- no successful HTTP response  -> no write through this branch
        |
        +-- HTTP 200 through 299
                |
                +-- additional condition passes
                +-- marker writer is available
                        |
                        v
                write the third store
```

In the 19.56994.1 reporter, byte **9,452** tests the final response and byte **9,462** begins the optional invocation. We found one assignment to this store and one invocation of the deferred writer in that module. In the newer 20.3155.1 sender, the same decision occurs two bytes later. The x64 and ARM64 copies agree within each release.

| Sender landmark | 19.56994.1 | 20.3155.1 |
| --- | ---: | ---: |
| Third store name | 3,855 | 3,855 |
| Existing value read | 4,009 | 4,009 |
| Assignment inside the callback | 4,158 | 4,158 |
| Network function | 8,161 | 8,163 |
| Endpoint suffix | 8,226 | 8,228 |
| Initial request stage | 8,458 | 8,460 |
| Final report stage | 9,385 | 9,387 |
| Response success test | 9,452 | 9,454 |
| Optional writer invocation | 9,462 | 9,464 |

These are **zero-based decimal byte offsets inside each original module**. Reformatting the minified source changes the positions. The [original x64 check](verify.py#L50-L109) also locates the binding and helper call at 8,740 and 8,767. The [six-package checker](verify_packages.py#L185-L208) verifies the corresponding conditional write structure in the older senders.

### What HTTP success means here

[Electron’s `net.fetch`](https://www.electronjs.org/docs/latest/api/net#netfetchinput-init) returns a Fetch response. The [`ok` property](https://developer.mozilla.org/en-US/docs/Web/API/Response/ok) is true for status codes from 200 through 299. The client therefore permits several successful responses at this point.

For example, [HTTP 202 Accepted](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.3) would satisfy the test even though processing might still be pending. We use 202 to illustrate the distinction. We did not recover a specific response code.

**Our conclusion depends on the direction of the test.** If the identified branch wrote the marker, the final request had returned a response the client considered successful. A successful response need not create a new file. The extra condition might fail, a value might already exist, or no writer might be available. We therefore cannot use missing markers to count failed reports.

The local evidence supports one successful HTTP exchange. It cannot tell us which fields were in the report, how the server evaluated them, how long they were retained, or whether any account decision followed.

## The six-package comparison

The local timeline led us to 19.56994.1. We added the adjacent stable releases 20.3155.1 and 20.3155.2 to test what disappeared when Anthropic says the check was removed. We repeated the comparison on ARM64 to see whether differences in machine code changed the findings.

We obtained all six MSIX files from the publisher. Windows returned **Valid** Authenticode status for each. Each signer subject named Anthropic and each package had a timestamp certificate. The [pinned WinGet manifest](https://github.com/microsoft/winget-pkgs/blob/86d906515a8f7529dbc9829b001687aac832ac98/manifests/a/Anthropic/Claude/19.56994.1/Anthropic.Claude.installer.yaml) independently records the installer and signature-block digests for both 19.56994.1 architectures. For the 20-series builds, [packages.json](packages.json) records the hashes we calculated from the publisher downloads.

| Release | CPU | MSIX bytes | Blocks checked | Resource offset in ASAR | Sender offset in ASAR |
| --- | --- | ---: | ---: | ---: | ---: |
| 19.56994.1 | x64 | 311,777,463 | 12,341 | 149,988,547 | 23,814,817 |
| 19.56994.1 | ARM64 | 298,043,152 | 11,927 | 130,167,279 | 23,671,549 |
| 20.3155.1 | x64 | 318,793,000 | 12,653 | 155,610,836 | 33,415,681 |
| 20.3155.1 | ARM64 | 304,620,126 | 12,215 | 134,239,260 | 33,270,657 |
| 20.3155.2 | x64 | 318,336,453 | 12,644 | Absent | Absent |
| 20.3155.2 | ARM64 | 304,236,566 | 12,207 | Absent | Absent |

We recomputed every [MSIX block-map hash](https://learn.microsoft.com/en-us/uwp/schemas/blockmapschema/element-block), covering **73,987 data blocks** across the six packages. Each package listed 184 files in the block map and 89 additional whole-file digests. We checked all 534 of those digests. The map verifies internal consistency. Windows trust verification and the external pins answer different questions about provenance.

### The same bytes can live at very different offsets

In 20.3155.1, the resource starts at byte 155,610,836 on x64 and 134,239,260 on ARM64. That is a difference of **21,371,576 bytes**. Yet the resource has the same size and SHA-256 on both architectures.

A reader who opened the ARM64 archive at the x64 address would be looking in the wrong place. That is why the [package verifier](verify_packages.py#L36-L52) reads the ASAR directory before it hashes individual members.

```text
Windows MSIX
└── app/resources/
    ├── app.asar                  Desktop launcher, sender, worker and view
    │   └── resources/
    │       └── umber-finch.bin   Present in the two older releases
    ├── app.asar.unpacked/        Native Windows binding, outside the ASAR data
    └── ion-dist.asar             Packaged web application
```

For each release we compared the selected JavaScript members by content across architectures. The corresponding scripts had the same digests. The native libraries differed, as expected for different CPUs. The resource changed between the two older releases.

| Artifact | Bytes | SHA-256, identical on x64 and ARM64 within the release |
| --- | ---: | --- |
| 19.56994.1 resource | 254,789 | `2cc5e41c52ae2337075a7d28574760d62bd96520db93f35fa37d55c605c0d2f1` |
| 20.3155.1 resource | 255,597 | `9f95cf5235891c154b92b2ab55afce0bc15e7ec924621aa1d5cce6fa2f3a3a08` |
| 19.56994.1 sender | 9,696 | `dda7d23299b028b99759dfb619b2d3eae27be3bf67e80df1dc6ca4feb6a6647c` |
| 20.3155.1 sender | 9,693 | `4a598d83702f01b47cf7fa11a3fc5619ffd4e465781ae1d53335b6d0aa7d1c57` |

We verified the protected resource as stored. We did not decrypt it or execute its contents. The observations below come from the surrounding application code, the native Windows binding and the redacted local evidence.

## Which indicators survived removal?

We treated the two 20.3155.2 packages as controls. If an indicator remained after the named sender and resource disappeared, could someone still mistake it for evidence that Umber Finch ran?

| Indicator | Four older packages | Two 20.3155.2 packages | Interpretation |
| --- | ---: | ---: | --- |
| Actual `resources/umber-finch.bin` archive member | 4 of 4 | 0 of 2 | Identifies packaging in this sample. |
| Desktop sender containing the third-marker write | 4 of 4 | 0 of 2 | Identifies the code behind the local inference. |
| `umberFinchAsk` in the heavy worker | 4 of 4 | 0 of 2 | Connects the deployed worker script to a named native interface. |
| All three named native callbacks | 4 of 4 | 0 of 2 | The names disappear from the later bindings. |
| Generic `worker forked` text | 4 of 4 | 2 of 2 | Other tasks use the same worker infrastructure. |
| `device_check_token` somewhere in the package | 4 of 4 | 2 of 2 | The web reporter retains the route. |
| Bluetooth device request in the view | 4 of 4 | 2 of 2 | Separate UI capability survives removal. |

**A search for the endpoint alone flags all six packages.** Searching for the actual member, sender and named worker call together identifies the four older packages. This is a useful result for triage in this sample. The packages were deliberately selected, so we cannot estimate a population-wide false-positive rate.

### The web reporter and Glistening Summit

Searching inside each archive separately explained the apparent contradiction. In `app.asar`, the literal `device_check_token` occurs once in each older package and disappears in both 20.3155.2 packages. In `ion-dist.asar`, it occurs once in **every** package.

In both 20-series releases, on both CPUs, that second reference belongs to the same 5,332-byte web module. It contains `SendBrowserReport` and `browser_report`. The web archive also contains the feature name `cai_glistening_summit`.

```text
Web reporter SHA-256 across all four 20-series packages
f90565e9773d051c34cdf72cdaefe1b6e9cb3028954c19c74a0aae617abc24f6
```

We found a separate browser-reporting implementation using the same route. A bundled module does not establish the live flag state, whether the component mounted, or whether a browser report went out. Even a network observation of that route would need the initiating client and request stage for reliable attribution.

## What the five-second listener counts

The older JavaScript senders contain a conditional listener attached to an Electron app view. Its handling of input events deserves a precise description because a count of events can easily be mistaken for a recording of what someone typed.

When the relevant counters are requested, the code prepares arrays, attaches an input listener, waits on a timer set to 5,000 milliseconds and removes the listener. It groups raw key-down and key-down events together. Mouse-down, mouse-move and mouse-wheel events have separate counters. Another counter can subdivide mouse-down activity using a native classification.

A person holding down a key can generate multiple events. A counter also has no inherent way to reconstruct the characters typed. **In this handler we saw event types being counted. We did not see text being assembled.** The timer is a requested interval. We did not measure the duration of a live collection or establish that the listener ran in the observed session.

### Other inputs available to the sender

| Input area | What the code can obtain | Scope of the observation |
| --- | --- | --- |
| System and graphics | OS version, memory and GPU information | The graphics list is limited to four entries in the inspected code. |
| Displays | Width, height, refresh rate, scale and internal-display status | Up to eight displays. Primary-display color depth is read separately. |
| Regional settings | Locale, preferred languages, time zone and country code | The preferred-language list is filtered and limited to four entries. |
| Application context | Web contents, whether developer tools are open, and an elevation-status check | Querying token status does not grant additional privileges. |
| Power and storage | Battery-power state and filesystem statistics | A filesystem statistics call can report capacity without reading document contents. |

For example, the display code begins its enumeration at byte 2,177 and limits the list at 2,194 in both older senders. The timer constant moves from 4,631 to 4,633 between versions. See the [sender measurements](measurements.json) and [technical tables](REPORT.md) for the other locations.

These are available inputs. The local marker contains no inventory of which ones were selected. It would be inaccurate to turn this table into a list of fields sent from this computer.

## From the worker to Windows native code

The native code poses a harder attribution problem than the JavaScript sender. Electron applications use native libraries for many ordinary tasks. A library can support accessibility features, settings, process management and device checks in the same image. Its list of imports tells us which external functions the library names. To associate an operation with a particular feature, we need a path through the code.

In the two older releases, the packaged heavy worker contains `umberFinchAsk`. The corresponding AMD64 and ARM64 native modules contain that name alongside `umberFinchNow` and `umberFinchStep`. The worker reference and all three names disappear from the updated pair.

The native module sits outside the packed JavaScript in the MSIX under `app.asar.unpacked`. Its filename is `claude-native-binding.node`. We examined it as a [Windows Portable Executable](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), without loading it into a process.

### How to read the addresses

The numbers below are hexadecimal **relative virtual addresses**, or RVAs, within the native Windows image. To look one up, first select the correct build and architecture. These coordinates use a different address space from the decimal JavaScript offsets above. Adding an RVA to an ASAR offset will not locate an instruction.

We used the image’s exception directory to identify code ranges. We followed direct calls and branches between those ranges and resolved a selected set of ordinary import references. The search stops after five direct steps from the shared routine. It keeps one short example per API in each build.

### A worked example from 20.3155.1 x64

Here is the point at which another reviewer could most usefully challenge the analysis.

| Step | What is visible in the image |
| --- | --- |
| Find the name | The registration routine at `0x5bc840` references the `umberFinchAsk` name at instruction `0x5bc87c`. |
| Identify the candidate function | A neighboring reference at `0x5bc883` points to code at `0x5ba610`. |
| Follow direct branches | Instructions at `0x5bb62e` and `0x543b07` lead to a routine beginning at `0x466830`. |
| Locate the table | The instruction at `0x466c5f` references a table at `0xb3b4d8`. |
| Inspect its pointer | The slot at `0xb3b4f0`, 24 bytes into the table, holds a pointer to `0x48c3c0` after accounting for the image base. |
| Continue from that target | Two direct calls at `0x48c4ae` and `0x434e1f` lead to the shared routine at `0x5bd4f0`. |

**The indirect step is the main uncertainty.** We can verify the table reference and the value stored in the slot. We did not see a live process select that slot for an Umber Finch request. A routine may serve multiple callers. Two branches in the same routine can also require mutually exclusive inputs.

Our [native records](native.json) preserve the corresponding coordinates for all four older bindings. The [native verifier](verify_native.py#L138-L173) starts with hand-selected locations, checks the references and follows the direct paths. It does not independently discover which table slot a historical request used. The same inferred step is present in each of the four reconstructions, so agreement across CPUs cannot remove this uncertainty.

### What we counted

We recorded **162 rows** in [calls.csv](calls.csv), one per combination of six packages and 27 selected APIs. The rows fall into three groups.

| Classification | Rows | Meaning |
| --- | ---: | --- |
| Selected call path | 72 | The bounded walk located a transfer to a named import. Each older binding contributed 18. |
| Import present, no selected path | 69 | The search did not establish a path, or the image was an updated control for which we ran an import census only. |
| Ordinary named import absent | 21 | No such entry appeared in the import table we examined. Dynamic resolution remains possible. |

We recomputed the target addresses of **120 direct branch steps** from their instruction bytes. Shared steps count again when different paths use them. This checks the arithmetic used to reach the recorded addresses. It does not prove that the CPU executed a branch or that data flowed unchanged from one end to the other.

The selected call instructions below are a subset of the CSV. A call site is a location in code, not a counter of how many times that code ran.

| Windows API | 19.56994.1 x64 | 19.56994.1 ARM64 | 20.3155.1 x64 | 20.3155.1 ARM64 |
| --- | ---: | ---: | ---: | ---: |
| `connect` | `0xa34f49` | `0x8767f8` | `0xa55609` | `0x897670` |
| `send` | `0x447f7c` | `0x5cdff8` | `0x63c25c` | `0x6446dc` |
| `recv` | `0xa42890` | `0x8837ac` | `0xa62e70` | `0x8a4524` |
| `CreateFileW` | `0x5cbc68` | `0x442894` | `0xa576da` | `0x8990bc` |
| `NtReadFile` | `0xa365eb` | `0x87775c` | `0xa56cab` | `0x8985d4` |
| `OpenProcess` | `0x583045` | `0x40baa4` | `0x4a00a0` | `0x463078` |
| `Process32FirstW` | `0x313988` | `0x52b7d4` | `0x31c4c8` | `0x462a70` |
| `GetEnvironmentStringsW` | `0x5a0a2f` | `0x87ade0` | `0x5bdf87` | `0x89bc58` |
| `RegOpenKeyExW` | `0x5cbec4` | `0x442b38` | `0x49c6d4` | `0x45f454` |

## Could a file read have become a network transfer?

This is the most consequential question the native evidence raises. It is also where the observations leave the largest gap.

### What we found on the file side

In 20.3155.1 x64, a direct call at `0x5bdee3` reaches a helper beginning at `0x787cc0`. That helper contains two paths of interest. One proceeds through `0x787e9c` toward `CreateFileW`. A second proceeds through `0x787f57` toward `NtReadFile`.

```text
Shared routine, x64 20.3155.1
    |
    +-- call at 0x5bdee3  ->  helper 0x787cc0
                              |
                              +-- path via 0x787e9c  ->  CreateFileW
                              |
                              +-- path via 0x787f57  ->  NtReadFile
```

[`CreateFileW`](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew) can open several kinds of Windows objects. [`NtReadFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntreadfile) reads through a handle. To establish that a particular document was read, we would need to identify the object and follow the handle into the read. To establish disclosure, we would also need to follow the resulting bytes.

On ARM64, the selected paths to those imports begin at different call sites. Both architectures support the narrower finding that file and handle operations are available along the candidate path. We did not establish a common filename, handle continuity or a general maximum file size on Windows.

### What we found on the network side

The four older bindings each had **12 named Winsock imports** from `ws2_32.dll`. Both 20.3155.2 bindings had zero. This comparison applies to the native add-on alone. The rest of Claude Desktop, including Chromium’s networking layer, can still communicate.

In each older binding, the shared routine has paths to helpers for connecting, sending, and receiving. The most consistent result was a buffer-length argument. The number `0x200` is 512 in decimal.

| Build | Shared routine | Length setup | Register write | Call to helper | Helper entry | Call to `recv` |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| 19.56994.1 x64 | `0x59f010` | `0x5a071f` | `r8d, 0x200` | `0x5a0728` | `0xa42870` | `0xa42890` |
| 19.56994.1 ARM64 | `0x421470` | `0x4227d8` | `w2, #0x200` | `0x4227e0` | `0x883788` | `0x8837ac` |
| 20.3155.1 x64 | `0x5bd4f0` | `0x5bdc93` | `r8d, 0x200` | `0x5bdc9c` | `0xa62e50` | `0xa62e70` |
| 20.3155.1 ARM64 | `0x598fb8` | `0x599ee8` | `w2, #0x200` | `0x599ef0` | `0x8a4500` | `0x8a4524` |

The Windows [x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention) places the third integer argument in R8. [ARM64](https://learn.microsoft.com/en-us/cpp/build/arm64-windows-abi-conventions) uses X2. In the corresponding sites, the program writes the 32-bit forms R8D and W2. We followed those values through the helper. Its signed-integer limit leaves 512 unchanged.

Microsoft defines the third argument to [Winsock `recv`](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-recv) as the receive buffer length. **512 is the maximum requested for that one read.** It says nothing about how many bytes the peer supplied, how many times the code read, or the amount the program sent. It is easy to reverse the direction of this finding and incorrectly report a 512-byte upload.

We found no basis for naming a destination. A socket can connect to a service on the same machine. It can also connect to another machine. The call sites do not resolve which happened here.

### What would prove that a file left the machine?

A convincing transfer finding would need evidence for the intermediate steps.

```text
specific object opened
    -> same handle read successfully
    -> identifiable bytes returned
    -> those bytes enter a report field or outgoing socket buffer
    -> observable transfer to an identified recipient
```

Our static analysis locates operations relevant to this sequence. It does not join them into a demonstrated transfer. In particular, the third marker belongs to the JavaScript HTTP path. It is not a receipt for the separate socket operation.

## What changed in the native imports?

We took the 18 API names common to all four older path searches. For each name we asked a simpler question in the two updated libraries. Was it still present in the ordinary import table?

| Disposition in both updated libraries | APIs from the older set |
| --- | --- |
| Absent · 8 socket APIs | `WSASocketW`, `ioctlsocket`, `connect`, `select`, `setsockopt`, `send`, `recv`, `closesocket` |
| Absent · 1 storage API | `GetDiskFreeSpaceExW` |
| Still imported · 3 handle APIs | `CreateFileW`, `NtReadFile`, `GetFileInformationByHandleEx` |
| Still imported · 4 process APIs | `OpenProcess`, `Process32FirstW`, `Process32NextW`, `CreateToolhelp32Snapshot` |
| Still imported · 2 other APIs | `RegOpenKeyExW`, `GetEnvironmentStringsW` |

The eight socket names are the subset we selected for path tracing. The total of twelve also includes `WSAStartup`, `WSACleanup`, `WSAGetLastError` and `getsockopt`. The group of nine disappearing names includes one API outside Winsock, `GetDiskFreeSpaceExW`.

### Recalculate the split from the published CSV

Run this from the repository root in PowerShell. It takes the intersection of the four older call-site sets, then looks up those same names in the two updated import tables. It uses only [calls.csv](calls.csv). No installer or live process is needed.

```powershell
$rows = Import-Csv -LiteralPath .\calls.csv
$older = @('19.56994.1-x64', '19.56994.1-arm64', '20.3155.1-x64', '20.3155.1-arm64')
$updated = @('20.3155.2-x64', '20.3155.2-arm64')

$results = foreach ($group in ($rows | Group-Object api)) {
    $old = @($group.Group | Where-Object { $_.build -in $older -and $_.call_rva })
    $new = @($group.Group | Where-Object { $_.build -in $updated })
    if (@($old.build | Sort-Object -Unique).Count -ne 4) { continue }
    if (@($new.build | Sort-Object -Unique).Count -ne 2) { throw 'Incomplete controls' }
    $present = @($new | Where-Object { $_.iat_rva }).Count
    [pscustomobject]@{
        API = $group.Name
        Status = @('Absent in both', 'Different by CPU', 'Present in both')[$present]
    }
}
$results | Group-Object Status | Select-Object Name,Count
$results | Sort-Object Status,API | Format-Table -AutoSize
```

Expected results for this release are **9 absent in both**, **9 present in both** and **0 differing by CPU** within this selected intersection. This calculation checks our comparison of the published rows. To independently regenerate the rows from the Windows binaries, use the [native verification procedure](EVIDENCE.md#4-reproduce-the-native-call-table).

### A useful counterexample from process memory

`ReadProcessMemory` appears in all three x64 import tables, including the updated build. We did not find it in any of the corresponding ARM64 ordinary import tables. Our bounded analysis did not trace it to the candidate shared routine. We therefore excluded it from the 18.

The older paths to `CreateToolhelp32Snapshot`, `Process32FirstW` and `Process32NextW` support process enumeration. [`OpenProcess`](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess) can obtain a handle to a process. [Reading memory](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-readprocessmemory) is a separate operation. These distinctions matter if you are using the import table to assess exposure.

The same caution applies to privileges. All six manifests declared `runFullTrust`, `localSystemServices`, `packagedServices`, `unvirtualizedResources` and `internetClient`. The application can check elevation status. Neither the declarations nor that query tells us the effective token under which this worker ran. We found no evidence establishing administrator or SYSTEM execution for either recorded start.

## Why we started in the browser

We recovered an actual HTTP 200 in Chrome. It belonged to a different request.

Claude Desktop uses [Electron](https://www.electronjs.org/docs/latest/tutorial/process-model). Its windows render web content through Chromium. Its main process can also use Chromium’s network stack through Electron’s network API. That gave us a reason to inspect browser-style records even though we were investigating a desktop application.

We kept the Desktop profile separate from standalone Chrome and Edge profiles. A browser tab visiting `claude.ai` and an Electron window can contact the same host independently. Firefox provided a comparison outside Chromium.

| Source | Observation | What we could attribute |
| --- | --- | --- |
| Claude Desktop | An HTTPS record for `s-cdn.anthropic.com` with positive round-trip timing | Evidence of prior contact with that host. The record contained no request path. |
| Chrome | Two cached HTTP 200 responses for `/s.js` | One entry identified `claude.ai` as both the top-level and current-frame site. We used that one. |
| Edge | A JavaScript cache key for `/js/s-122.js` associated with `claude.ai` | A script reference. We could not verify its HTTP status or response body. |
| Firefox | No target URL in the readable cache keys | No conclusion about previous requests. |

### Why the 200 matters, and why it does not settle the case

[Anthropic lists Sift](https://trust.anthropic.com/subprocessors/) as a fraud and abuse detection provider. We used [Chrome’s cache partition fields](https://developer.chrome.com/blog/http-cache-partitioning) to attribute the selected response. Its gzip-compressed body expanded to 58,420 bytes. A separately published macOS sample yielded the same SHA-256 over the decoded script.

```text
s-cdn.anthropic.com/s.js
f3eca28af55db0ed9921bf3151e1a07b3b43684b50154ef507dcc9e4b57f0b7c
```

The direction of data flow is the key. A browser gets the script from `/s.js`. The script can then issue a separate image request whose URL carries query fields. A one-pixel image comes back. **The 200 we recovered belonged to the script download.**

We did not find the corresponding image request in Chrome’s active HTTP index. The Desktop HTTP databases and Edge HTTP index were locked. We could not establish that a Sift beacon carried a private conversation title, chat URL or account identifier from this PC. And neither Sift request is the Umber Finch report POST.

The [original browser comparison](CASE.md#why-we-started-in-the-browser) and [redacted record](evidence.json) document the selection criteria and reference artifact. The local checker in this release does not read standalone browser profiles.

## Did Umber Finch use Bluetooth?

A Bluetooth controller can be present in Windows even when the computer never searches for nearby devices. A device picker can open without a successful connection. A connection can be made by a different feature of the same application. We looked for ways to distinguish all three.

**Controller presence.** [Symbolic Software’s capability analysis](https://symbolic.software/blog/2026-12-29-umber-finch/) describes a Windows registry check for a Bluetooth controller. We could not determine whether the check was selected here or whether a result reached the server.

**Device selection and connection.** In the historical 19.56994.1 view script, `bluetooth.requestDevice` occurs at byte 266,924 and `gatt.connect` at 266,405. The nearby code references Buddy and the Nordic UART Service. [Anthropic’s Hardware Buddy documentation](https://github.com/anthropics/claude-desktop-buddy/blob/main/REFERENCE.md) describes a Bluetooth picker and a permission prompt. In 20.3155.1 and 20.3155.2 those calls persist at bytes 269,272 and 268,752 respectively. The view scripts differ by hash even though the two locations stayed the same.

**Windows events.** We reviewed 32 Claude log files and found no attributable Bluetooth request. The Windows System log contained five Bluetooth records during Anthropic’s published test period. All five were `BTHUSB` Event ID 18 adapter notices about storage of Bluetooth link keys. All five occurred within two minutes of system startup. None fell within ten minutes of either worker launch.

The dedicated Bluetooth event channels did not retain coverage for the launches. The absence of a Bluetooth literal in the Desktop sender cannot answer what ran inside the protected resource. **Zero Bluetooth requests were attributable to Umber Finch in the records we inspected. The actual historical count remains unknown.**

## Check your own Windows PC

Review [verify.py](verify.py) first. Download the repository and open PowerShell in the extracted folder. The local check uses Python 3.11 or newer and the standard library. It does not make a network request, change the installation or display private marker values.

```powershell
py -3 -I -B .\verify.py --local
```

This is the aggregate result for the installation examined in the original case.

```json
{
  "main_logs_read": 12,
  "files_skipped": 0,
  "distinct_start_times": 2,
  "marker_shape": "single nonempty text field a",
  "within_10_seconds_of_start": true,
  "version_brackets_nearby_start": true
}
```

The checker read twelve **main logs**. The broader Bluetooth review included additional Claude logs. The two file counts refer to different searches.

Start with coverage. The checker looks for standard Windows Claude main logs and one marker file in the current profile. It skips unsuitable files and does not cover every custom or migrated profile. A user who has updated, rotated logs or moved data can get a negative result even if a worker once ran.

The [timing check](verify.py#L116-L169) accepts a marker last-write time between one second before and ten seconds after a logged start. The early allowance accommodates timestamp rounding. The version flag looks for the original 19.56994.1.0 reference within a minute before and five minutes after that start. Those are screening choices for this investigation. They are not protocol rules. Our original case review also checked creation time, which the aggregate verifier does not do.

Do not treat a `true` timing flag as an automatic verdict. Read it alongside marker shape, version context and log coverage. Keep the original files private.

## Verify the Windows package

The [reproduction guide](EVIDENCE.md) lists the publisher URLs, complete installer hashes and signature checks. Treat every historical MSIX as an archive. There is no need to install an older Claude release, register a package, load a native library or contact a reporting endpoint.

| Independent question | Tool and input |
| --- | --- |
| Are the published measurements internally consistent? | Run [the 14 offline tests](test_evidence.py) against synthetic fixtures and the supplied records. |
| Does a particular installer contain these members? | Give [verify_packages.py](verify_packages.py) one of the six pinned MSIX files. The verifier checks the full package digest before parsing members. |
| Can I reproduce the eleven locations in the original case? | Use [verify.py](verify.py) with `--msix` and the 19.56994.1 x64 package. |
| Do the instruction locations and import paths reproduce? | Use [verify_native.py](verify_native.py) with the pinned [optional dependencies](requirements-native.txt) and the same MSIX files. |

To start without any installers, run the regression tests. For example, one test feeds the checker a duplicate log line. Another supplies a marker without a worker start. Other tests exercise both sides of the timing window and check the differences between the older and updated packages.

```powershell
py -3 -B .\test_evidence.py -v
```

To check all six packages, place just those six MSIX files in a `specimens` subfolder. Use distinct local filenames for x64 and ARM64 downloads. Some publisher filenames are identical across architectures.

```powershell
$paths = @(Get-ChildItem -LiteralPath .\specimens -File -Filter '*.msix' |
    Select-Object -ExpandProperty FullName)
py -3 -I -B .\verify_packages.py --all @paths
```

### What we actually ran

We verified the six MSIX signatures, recomputed their declared block hashes and compared the selected application members. We ran the native analysis on all six PE images as data. The native checker reproduced all 162 CSV rows. We also verified the original x64 package and confirmed the original verifier rejected a test copy with one changed byte. All 14 offline tests passed.

We did not execute the historical software during analysis, load the native add-on, decrypt the protected device-check payload, initiate a Bluetooth scan or generate a live device report. We preserved the original case’s redacted observations separately from the package measurements. The historical personal files are not included, so outside reviewers can reproduce the software findings but must evaluate the original timeline as a reported observation.

## Where this fits in the public research

Several parts of this investigation build on work that others had already published.

| Earlier work | What it contributed | What we checked separately |
| --- | --- | --- |
| [Umber Finch check](https://github.com/LayoutXML/Umber-Finch-check) | The distinction between the ordinary and third markers and a method for checking local traces | The temporal link on one Windows installation and the final response branch in two Windows sender versions |
| [macOS static audit](https://github.com/mp9hp2yb47-droid/umber-finch-macos) | Native file and socket analysis, including the 512-byte receive observation on Mac | Windows x64 and ARM64 arguments, helper instructions and call-site coordinates |
| [Desktop risk-control research](https://github.com/LiteLoaderCC/claude-risk-control-report) and [Claude Inspector](https://github.com/msuiche/claude-inspector) | Earlier Windows analysis and checks of the patched desktop build | Three pairs of signed Windows MSIX files, including ARM64, with cross-build digests and native import comparisons |
| [Indicator research](https://github.com/winternewt/umber-finch-ioc) | The risk of false positives from the shared endpoint name | Archive-specific counts, the surviving web module’s digest and the behavior of the selected import set |

We did not discover the existence of Umber Finch or the general meaning of its third marker. Our contribution is the Windows evidence connecting a local timeline to versioned sender logic, and a cross-architecture record that lets readers test which native indicators changed together. The comparison is bounded by the public work we reviewed. Please link earlier results if we have missed them.

## What would change our conclusions?

1. **An alternative writer.** Another verified path that creates the same populated third store without a successful final response would weaken the inference about the local event.
2. **A different interpretation of the pointer table.** Evidence that the candidate callback never uses the selected slot would weaken the attribution of the native routine. It would leave the file and socket instructions in the binding and the separate JavaScript response check intact.
3. **A demonstrated data flow.** Evidence tying an identified source to returned bytes, a report field or socket buffer, and a recipient would materially change the file-transfer assessment.
4. **Server-side evidence.** An authenticated receipt, the categories selected for a specific test, and an auditable account of processing or deletion would address questions the Windows client cannot settle.

The update left us with a useful counterexample. A search for the URL would still have found it. A search for the Bluetooth calls would still have found them. Even the phrase `worker forked` survived. The findings became more precise when we asked which pieces had to appear **together**, which branch had to succeed, and which records the particular installation actually left behind.

## Research materials and independent review

- **Case evidence** · [Windows case study](CASE.md) · [Redacted observations](evidence.json) · [Two-page brief](Umber-Finch-Windows.pdf) · [Seven original software hashes](PACKAGE-SHA256.txt)
- **Comparative evidence** · [Technical report](REPORT.md) · [Six package identities](packages.json) · [Component measurements](measurements.json) · [Native paths](native.json) · [Call-site table](calls.csv)
- **Replication** · [Instructions](EVIDENCE.md) · [Tests](test_evidence.py) · [Release checksums](SHA256SUMS.txt) · [Limitations and publisher questions](LIMITATIONS.md)

We used Codex to assist with the investigation, code analysis and writing. Comparisons made with the same tools and source files are internal cross-checks. We welcome independent replication, especially of the indirect native step and the response-dependent marker write.

When reporting a discrepancy, include only the public build, architecture, software digest, member name, coordinate system and the interpretation you dispute. **Do not post raw logs, marker contents, personal file hashes, original URLs containing query values, account identifiers or proprietary binaries.**
