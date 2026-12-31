# What the Windows evidence can establish

[Overview](README.md) · [Technical report](REPORT.md) · [Reproduction](EVIDENCE.md) · [Local case](CASE.md)

## The central distinction

**A local file write can help answer whether a request succeeded without identifying the contents of that request.** The worker-start record, response-dependent marker, browser cache and static native paths answer different questions. They should not be added together as counts of reports or tracking events.

| Claim | Assessment | What could resolve the uncertainty |
| --- | --- | --- |
| The worker started twice on the examined installation. | Two distinct timestamps in Claude’s main logs support this. Log rotation limits any total. | An independent audit of those original logs, with consent. |
| The first report received an HTTP success response. | Strong client-side inference from the marker write and pinned historical code. | A contemporaneous, authenticated client response record or a corresponding server receipt. |
| Two reports succeeded. | The observed second start was near an ordinary marker write. That is insufficient. | Separate response evidence for the other event. |
| An individual file was read and uploaded. | Neither a specific file nor the path of its bytes into a submitted report was established. | A documented source-to-field data flow and a redacted transmission record from a controlled test. |
| A separate network exchange reached an external server. | The older native libraries have a socket path. Destination and execution are unknown. | Process-attributed network evidence, including a distinction between loopback and external traffic. |
| Typed text was collected. | The inspected JavaScript counts event categories. No character reconstruction was seen in that listener. | Evidence connecting a text source to an actual outgoing field. |
| Umber Finch scanned or paired with nearby devices. | No attributable request was recovered. Hardware presence, device selection and pairing are different operations. | Contemporaneous app-attributed Bluetooth events with adequate coverage. |
| Removing the app code deleted historical server data. | Package inspection cannot establish retention. | A response from the data controller or an independent retention audit. |

## Important controls

- The **same web reporter** appears in both 20-series packages for both architectures, after the separate Desktop sender disappears. A route string alone is ambiguous.
- The **generic worker launch text** survives removal. The component label is essential.
- The Web Bluetooth calls survive removal. They can be associated with a separate feature. A count of source locations cannot establish how many times a device request ran.
- Some broad Windows imports survive removal. For instance, `ReadProcessMemory` is present in the updated x64 library. Treating it as an Umber Finch indicator would yield a false positive.
- The Sift script response establishes a separate script download on a browser profile. It cannot stand in for either an image beacon or a Desktop device report.

## Limits of the static work

The byte checks identify the exact public artifacts listed in [packages.json](packages.json). They cover MSIX, x64 and ARM64 only. Installer channels, update timing, client mix and downloaded web assets can differ. A higher numerical version by itself is not a reliable feature test.

The native paths start at selected RVAs, with an inferred link across a function-pointer table. The search considers direct transfers between code ranges and a narrow set of import-call shapes. It can miss computed targets and include a branch that would never run under a real configuration. The table does not measure the number of runtime calls or total bytes. We have no evidence that an arbitrary request would be accepted.

The Windows evidence does not justify copying per-operation limits from the macOS study. In particular, we did not establish a universal Windows file-read cap. A 512-byte buffer at one socket receive site is the specific numerical bound established here. It is not a send-size limit.

We did not attempt to defeat cryptographic protections, execute the protected payload or submit test reports. We did not verify its internal request selection, the full set of possible report fields, exact endpoint recipients for separate socket traffic, or the historical process token. Runtime behavior outside the reviewed paths remains open.

## Questions for the publisher

1. Which Windows builds and distribution channels were eligible, and which received an active configuration?
2. Which file, process and network operations were permitted on Windows? Which were invoked in production?
3. Could file contents or process-derived values enter a report? What transformations, size limits and exclusions applied?
4. Which socket destinations were permitted? Did any exchange leave the local machine?
5. Which event counters were requested and retained, and what did the backend use them for?
6. Can affected users obtain confirmation of submission, the categories received and the status of deletion?

[Anthropic’s public statement](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) describes the test scope and data categories and states that chats, documents and typed content were not read as part of the test. We cannot independently verify backend behavior.

## Publication boundary

The release contains public software hashes, code coordinates, synthetic fixtures and a redacted account from one installation. It excludes original personal logs, exact local timestamps, private marker values, browser inventories, user-specific file hashes and proprietary binaries. The software checks can be reproduced independently. The local observations remain the investigator’s account.
