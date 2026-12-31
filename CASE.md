# Windows case study · Umber Finch

[Overview](README.md) · [Six-package comparison](REPORT.md) · [Methods](EVIDENCE.md) · [Limitations](LIMITATIONS.md)

This is the original Windows x64 case and browser comparison. The expanded package study is separate.

**Claude Desktop logged two Umber Finch worker starts on one Windows PC. We found strong evidence that one device report received a successful HTTP response.**

About three seconds after the first start, Windows created `umber-finch-3.json`. We traced the write in Claude Desktop **19.56994.1 for Windows x64**. The app checks the **final report POST** before saving that file. A worker launch alone would tell us only that the check started.

> **In brief**  
> **What is Umber Finch?** It was a device check in a Claude Desktop fraud-prevention test.  
> **Did a report get through?** The timing and the Windows code point to one HTTP 2xx response. We did not recover the response or the submitted fields.  
> **Did it scan nearby Bluetooth devices?** We couldn’t attribute a scan, pairing request or connection to Umber Finch.

[Windows timeline](#what-happened-on-windows) · [Bluetooth findings](#did-umber-finch-use-bluetooth) · [Check your PC](#check-your-own-windows-pc) · [Verify the package](#verify-the-windows-package)

![Windows evidence timeline showing a worker launch followed about three seconds later by the third marker](./windows-evidence.png)

[Anthropic says](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) it ended the test, began deleting the collected data and removed the code in stable build **20.3155.2**. The company describes device identifiers, hardware, security settings and network information among the data collected across the test. Those categories do not tell us which fields this PC sent.

The same FAQ explains that a file can appear when the app asks permission to run a check. That made **which file appeared, when, and which code wrote it** especially important.

---

## Why we started in the browser

Claude Desktop uses [Electron](https://www.electronjs.org/docs/latest/tutorial/process-model). Chromium renders its web content, and Electron’s [network API](https://www.electronjs.org/docs/latest/api/net#netfetchinput-init) can send requests through Chromium’s network stack. That gave us a starting point for a desktop investigation. We could look for the host, the request path and, where available, the response itself.

We kept Desktop’s own Chromium data separate from visits to `claude.ai` in Chrome and Edge. Those browsers also use Chromium, but each has its own cache. We checked Firefox for comparison.

| Client | What we found on Windows |
| --- | --- |
| Claude Desktop | An HTTPS record with a measured round-trip time for `s-cdn.anthropic.com`. The record showed no request path. |
| Chrome | HTTP 200 for `s-cdn.anthropic.com/s.js`. Only one of two cached responses identified `claude.ai` as both the top-level site and the current frame. |
| Edge | A JavaScript cache key linked `claude.ai` to `s-cdn.anthropic.com/js/s-122.js`. The response body and status were unavailable. |
| Firefox | No Sift URL appeared in the readable cache keys. Earlier requests remain possible. |

<details>
<summary><strong>What the Sift script proves, and where the evidence stops</strong></summary>

We used Chrome’s [cache partition key](https://developer.chrome.com/blog/http-cache-partitioning) to select the response associated with `claude.ai`. Its metadata contained `Sift Science, Inc.` and its gzip-compressed body expanded to **58,420 bytes** of JavaScript.

```text
SHA-256 of the decoded script
f3eca28af55db0ed9921bf3151e1a07b3b43684b50154ef507dcc9e4b57f0b7c
```

We independently decompressed the script in [David Bellamy’s macOS evidence](https://github.com/DavidBellamy/claude-sift-beacon-evidence) and obtained the same digest.

Fetching `/s.js` downloads the script. A separate request to `/images/<number>.gif` can send page information in its query string. The one-pixel image is the response.

We found no such image request in Chrome’s active HTTP index. The Desktop HTTP cache and Edge HTTP index were locked during the review. **We could not establish that a Sift beacon carried a private chat title, link or account ID from this PC.**

</details>

---

## What happened on Windows

Sift’s image requests and Umber Finch’s device reports are separate mechanisms. To investigate **Umber Finch**, we compared the main log, two similarly named files and the code that decides when to write them.

| Relative time | Evidence |
| --- | --- |
| Within a minute before launch | The main log referenced Windows package `19.56994.1.0` and its application archive. |
| **T+0** | Claude logged `[umber-finch] worker forked`. |
| **About T+3 seconds** | Windows created and wrote `umber-finch-3.json`. It contained one nonempty string property named `a`. Its value is withheld. |
| Within five minutes after launch | The same package version appeared again in the log. |
| A later day | A second worker started near a write to `umber-finch.json`. That file alone cannot establish a second successful submission. |

The log records whole seconds. We rounded the timing and omitted personal timestamps. The logs and Windows deployment history identify the likely build. The historical executable had already been replaced, so we checked the public package separately.

### Why the third marker matters

The client uses the same endpoint to start the check and submit the report. **Success at the first stage alone cannot explain the third marker.**

```text
POST /api/organizations/{org}/device_check_token

Initial request succeeds
    |
    +-- Final report POST
          |
          +-- Response outside 200–299  →  No write on this path
          |
          +-- Response in 200–299
                |
                +-- Additional condition passes and writer is available
                      |
                      +-- Write umber-finch-3.json
```

The client checks [`Response.ok`](https://developer.mozilla.org/en-US/docs/Web/API/Response/ok) on the final response before calling the file writer. That property is true for HTTP statuses **200–299**.

A missing marker cannot rule out an earlier report. The client can reuse an existing value or skip the write. A file can also be copied or restored. That’s why we compared its creation and write times with the worker log.

<details>
<summary><strong>Technical evidence · 11 byte offsets inside the Windows reporter</strong></summary>

The module `.vite/build/index.chunk-ck6djmjl.js` starts at byte **23,814,817** of `app/resources/app.asar`. The offsets below start at zero inside the **9,696-byte module**.

| Byte offset | What to inspect |
| ---: | --- |
| 3,855 | The `umber-finch-3` store name |
| 4,009 and 4,158 | Read the saved value and define a deferred write |
| 8,161 and 8,226 | Electron’s request function and the endpoint |
| 8,458 | Initial request stage |
| 8,740 and 8,767 | Obtain the deferred writer from the helper |
| 9,385 | Final report request stage |
| 9,452 and 9,462 | Check the final response and another condition, then invoke the writer |

The exact store name occurs once in `app.asar` and zero times in `ion-dist.asar`, the packaged web archive. We found one assignment to this store and one invocation of the callback in the reporter.

</details>

---

## Did Umber Finch use Bluetooth?

**Checking for an adapter, asking to see nearby devices and connecting to a device are three different actions.** We looked for evidence of each.

| Question | Evidence and limits |
| --- | --- |
| Could the device check detect Bluetooth hardware? | [Symbolic Software’s analysis](https://symbolic.software/blog/2026-12-29-umber-finch/) describes a Windows registry check for the presence of a Bluetooth controller. We could not establish whether this PC ran that check or sent its result. |
| Can Claude Desktop request a Bluetooth device? | Yes. In the historical Windows package, `mainView.js` contains `bluetooth.requestDevice` and `gatt.connect` near Buddy and Nordic UART references. [Anthropic’s Hardware Buddy documentation](https://github.com/anthropics/claude-desktop-buddy/blob/main/REFERENCE.md) describes a Bluetooth device picker and a permission prompt. |
| Can we attribute a scan or connection to Umber Finch? | The reporter had no literal Bluetooth references. We found no Bluetooth or Buddy events in 32 Claude logs. The Windows Bluetooth logs lacked coverage for the launches, so we can neither confirm nor exclude a scan. |

### Where the binary was

In the **19.56994.1** MSIX, `resources/umber-finch.bin` is a **254,789-byte member** of `app/resources/app.asar`. It does not appear as a separate file in the installer’s outer directory. We found no member with that name in the later **20.3155.2** installation we checked.

```text
Windows x64 MSIX
└── app/resources/app.asar
    ├── resources/umber-finch.bin
    ├── .vite/build/index.chunk-ck6djmjl.js
    └── .vite/build/mainView.js
```

[Published analysis](https://objective-see.org/blog/blog_0x8B.html) describes the resource as an encrypted payload. The stored bytes passed the archive’s integrity check. They had no standard Windows PE, ELF or WebAssembly header. [Ghidra can import raw bytes](https://ghidra.re/ghidra_docs/GhidraClass/Beginner/Introduction_to_Ghidra_Student_Guide.html), but interpreting encrypted data as instructions would give us unreliable results. We did not decrypt or execute the payload. Its internal behavior remains unverified in this investigation.

---

## Files included

| File | Contents |
| --- | --- |
| [`evidence.json`](./evidence.json) | Redacted timeline, browser observations, package sources and byte offsets |
| [`verify.py`](./verify.py) | Offline verifier for the Windows package and local Desktop records |
| [`PACKAGE-SHA256.txt`](./PACKAGE-SHA256.txt) | Seven public software hashes, including the binary and Bluetooth-related view script |
| [`SHA256SUMS.txt`](./SHA256SUMS.txt) | Checksums for all other files in this release |
| [`windows-evidence.png`](./windows-evidence.png) | Shareable timeline |
| [`Umber-Finch-Windows.pdf`](./Umber-Finch-Windows.pdf) | Two-page summary of the Windows finding |

## Check your own Windows PC

Open PowerShell in the extracted folder. The verifier uses Python 3.11 or newer, needs no third-party packages and makes no network requests.

```powershell
py -3 -I -B .\verify.py --local
```

This reads the Desktop main logs under `%LOCALAPPDATA%\Claude\logs` and `%APPDATA%\Claude\logs`, plus `%APPDATA%\Claude\umber-finch-3.json`. We reviewed browser caches separately. The verifier does not read them.

| Output | Meaning |
| --- | --- |
| `main_logs_read` and `files_skipped` | Check coverage first. Logs can rotate and profiles can move. |
| `distinct_start_times` | Number of distinct worker launch timestamps |
| `marker_shape` | Whether the third marker has the expected single text property |
| `within_10_seconds_of_start` | Whether the last write fell close to a launch, allowing one second for rounding |
| `version_brackets_nearby_start` | Whether this build appears in the logs before and after that launch |

> [!WARNING]
> Keep raw logs, marker files, cache entries and full request URLs private. The verifier prints counts and status fields. Review the output before sharing it.

## Verify the Windows package

1. Find the **x64 MSIX** for **19.56994.1** in [Microsoft’s pinned WinGet manifest](https://github.com/microsoft/winget-pkgs/blob/86d906515a8f7529dbc9829b001687aac832ac98/manifests/a/Anthropic/Claude/19.56994.1/Anthropic.Claude.installer.yaml).
2. Save the listed MSIX from `downloads.claude.ai` beside `verify.py` and `evidence.json`. Leave it unopened. No installation or downgrade is needed.
3. Run the package check in PowerShell.

```powershell
py -3 -I -B .\verify.py --msix ".\Claude-2725f49e33ce3f892f8eaae5d66e86c1209260b5.msix"
```

The verifier checks the package, the stored binary, the view script and **11 byte offsets** in the reporter. It verified the original MSIX and rejected a test copy with one byte changed. These checks reproduce the code findings. The Windows timeline is a redacted account of one installation.

<details>
<summary><strong>Windows x64 package · file sizes and SHA-256 hashes</strong></summary>

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Windows MSIX | 311,777,463 | `4a0068ff83d22f45d163aa0de7bc9213534926faab608f6babd741fc58641781` |
| `AppxSignature.p7x` | 10,547 | `7bc9d25037469391fb7c1a205bdda9ab6a60cdd9b86917551807f719094e9250` |
| `app/claude.exe` | 251,089,232 | `3383a519a11793d104b9fb9a2fdaf519dbf1f9f06e87dcf6f52a829078329236` |
| `app/resources/app.asar` | 150,243,336 | `5b7dcb9855c227a423d7c5d255e4bd5d25aa8a9bc15b3307837b63a4c328d542` |
| Reporter JavaScript | 9,696 | `dda7d23299b028b99759dfb619b2d3eae27be3bf67e80df1dc6ca4feb6a6647c` |
| `resources/umber-finch.bin` | 254,789 | `2cc5e41c52ae2337075a7d28574760d62bd96520db93f35fa37d55c605c0d2f1` |
| `.vite/build/mainView.js` | 282,063 | `0faa35d8602fc081ea5119d304cb2cd87381667d7b2bc1a4086bbfa7ae5475f3` |

WinGet publishes the first two digests. We calculated the others from the downloaded archive and verified the reporter, binary and view script against their ASAR integrity entries. A signature-block hash does not independently validate the certificate chain.

</details>

## Sources and scope

[LayoutXML’s Umber Finch check](https://github.com/LayoutXML/Umber-Finch-check) documented the third marker. We traced the writer in the Windows build and compared it with the local timeline. [David Bellamy’s Sift investigation](https://github.com/DavidBellamy/claude-sift-beacon-evidence) informed the browser comparison.

This case does not establish how often the check ran across other devices or how current Claude versions behave. No original private files or user-specific hashes are included.
