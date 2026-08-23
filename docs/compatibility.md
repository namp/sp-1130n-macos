# Compatibility

| Component | Status |
|---|---|
| Ricoh/PFU SP-1130N over Ethernet | Tested |
| Apple Silicon macOS 26 | Tested |
| Second Apple Silicon Mac on the same LAN | Tested |
| Intel macOS | Universal binary produced and inspected; hardware report needed |
| macOS 10.15–15 | Build target; hardware report needed |
| USB connection | Not supported by this project |
| Related SP-series models | Unknown |
| ADF colour JPEG, A4, 300 dpi | Tested |
| Multi-page duplex | Tested |
| Simplex | Tested through back-side filtering |
| Other resolutions, media sizes, colour modes | Not yet validated |

CI verifies protocol parsing, scan sequencing, eSCL responses, packaging, and
both executable architectures. CI cannot replace acceptance testing with a
physical scanner.
