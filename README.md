# Umber Finch on Windows

**Three Claude Desktop releases, six signed Windows packages and one local timeline.**

On one Windows PC, Claude Desktop logged two starts of its Umber Finch device-check worker. About three seconds after the first start, Windows created `umber-finch-3.json`. In the historical Windows client, Claude checks for an HTTP 2xx response to the **final report POST** before it writes that file. The timing and code give us strong evidence that one submission received a successful response. We could not establish a second successful report.

**Did any personal files leave the PC?** We could not establish that. In four older Windows binaries we found native paths to file reads and to a separate socket exchange. The static evidence does not identify a file selected on this computer, show file bytes entering an outgoing buffer, or tell us where a socket connected.

[Technical report](REPORT.md) · [Evidence and reproduction](EVIDENCE.md) · [Limits and open questions](LIMITATIONS.md) · [Windows case](CASE.md)

## What changed in the Windows builds?

We checked both x64 and ARM64 for every row. The two architectures agree on the findings shown here.

| Windows MSIX | Packaged resource | Desktop sender and named worker call | Winsock imports in the native binding | Web reporter using the same route |
| --- | ---: | --- | ---: | --- |
| 19.56994.1 | 254,789 bytes | Present | 12 | Present |
| 20.3155.1 | 255,597 bytes | Present | 12 | Present |
| 20.3155.2 | Absent | Absent | 0 | Present |

The generic worker survives the update. So does a separate web component that refers to `device_check_token`. **A worker process or that URL alone cannot identify an Umber Finch report.**

## What the evidence supports

| Question | Windows evidence | Boundary |
| --- | --- | --- |
| Did a report get through? | The first launch, a new marker and the client’s response check agree. | No raw response, exact status or backend record. |
| Could the component read files? | Static native paths lead to `CreateFileW` and `NtReadFile`. | The link from the named callback includes an indirect step. No file target or returned bytes were observed. |
| Could it communicate separately? | One native routine has paths to `connect`, `send` and `recv`. A receive call takes a 512-byte limit. | A limit on one read tells us nothing about the destination or how much was sent. |
| Did it record typing? | The sender has a conditional, five-second listener that counts categories of app-view input events. | We saw no text reconstruction in that counter. We cannot establish whether it ran here. |
| Did it scan for Bluetooth devices? | A view script contains device-selection and connection calls in all six packages, including after removal. | No Bluetooth request was attributable to Umber Finch. The historical count is unknown. |

[Anthropic’s account](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) describes a limited fraud-prevention test and says the company disabled it and began deleting the collected data. Our findings cover the six listed artifacts and one historical installation. They do not establish rollout prevalence or retention.

## Check your own Windows PC

With Python 3.11 or newer, open PowerShell in the extracted repository and run the read-only checker.

```powershell
py -3 -I -B .\verify.py --local
```

Start with `main_logs_read` and `files_skipped`. A zero with no usable logs is inconclusive. The checker reports counts and flags. It does not read standalone browser profiles. [How to interpret the output](CASE.md#check-your-own-windows-pc).

## Verify the Windows package

The [reproduction guide](EVIDENCE.md) lists the six publisher URLs and SHA-256 values. It explains how to check Windows trust, validate the MSIX block maps and reproduce the native analysis. No old version needs to be installed. The [call-site table](calls.csv) includes negative results alongside positive ones.

- **Original x64 case** · [Timeline](windows-evidence.png) · [Two-page brief](Umber-Finch-Windows.pdf) · [Redacted observations](evidence.json)
- **Six-package study** · [Installer digests](packages.json) · [Package measurements](measurements.json) · [Native paths](native.json)
- **Replication** · [Package checker](verify_packages.py) · [Native checker](verify_native.py) · [Regression tests](test_evidence.py)

## Independent review

This investigation used Codex for AI-assisted analysis. The [macOS investigation](https://github.com/mp9hp2yb47-droid/umber-finch-macos) informed our comparison questions. We derived the Windows measurements from Windows packages. We particularly welcome corrections to the indirect callback link and independent work on how a native result becomes a report field.

When reporting a discrepancy, include the public build, architecture, artifact hash, location and interpretation. **Keep original logs, private marker files, account or device identifiers, raw URLs with query values and proprietary binaries out of public issues.**
