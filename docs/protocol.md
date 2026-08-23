# SP-1130N LAN protocol notes

The SP-1130N network interface does not expose eSCL, AirScan, IPP, or SANE.
The vendor network client opens a TCP stream to port 16888 and exchanges a
PFU PaperStream FCL command protocol. This project presents a local eSCL
service and translates scan requests to that protocol.

These notes describe independently observed facts needed for interoperability.
No vendor binaries or extracted assets are distributed here.

## Transport

- IPv4 TCP port 16888
- TCP_NODELAY is used by the vendor client
- 16-byte little-endian command header
- 32-byte device status reply for ordinary commands
- scan image status blocks are 64 bytes and are followed by JPEG data

The command header is:

| Offset | Type | Meaning |
|---:|---|---|
| 0 | `u32` | magic `0x00000230` |
| 4 | `u8` | opcode |
| 5 | `u8` | session byte |
| 6 | `u8` | subcommand |
| 7 | `u8` | session byte |
| 8 | `u16` | qualifier/word |
| 10 | `u8` | session byte |
| 11 | `u8` | session byte |
| 12 | `u32` | payload length |

## Validated scan sequence

The validated scan path is:

1. Write a 260-byte `FCL_SCAN_PARAM_EXT` block with opcode `0x2a`,
   subcommand `0x09`, word `4`.
2. Commit with `0x14/0x05`.
3. Commit with `0x14/0x04`.
4. Read image blocks with `0x28/0x04` on one persistent TCP connection.
5. Treat status `0x1005` as end of a side and `0x1006` as end of side with no
   paper.

The tested unit commonly ends every page with `0x1005` and closes the TCP
connection when the ADF is empty. Therefore a broken pipe or reset after one
or more complete JPEG pages is normal end-of-batch, not a reason to discard
the pages already collected.

Do not send the read command before a valid scan-parameter block. Invalid or
zero scan geometry can move the transport incorrectly and cause a paper jam.

## Duplex behaviour

The hardware captures both sides of each sheet. A status byte at offset
`0x0b` distinguishes sides (`1` for back, `0` for front). Duplex returns all
pages; simplex is implemented by dropping back-side images.

## eSCL mapping

The bridge advertises an ADF-only local scanner with colour JPEG output,
simplex/duplex input sources, and the validated 300 dpi A4 profile. Scan jobs
are created with `POST /eSCL/ScanJobs`; each page is returned through
`NextDocument`, followed by HTTP 404 at the end of the batch.

## Research provenance

Protocol behaviour was compared with the official Linux/macOS PaperStream
backend and Windows network component, then validated against physical
SP-1130N hardware. Vendor binaries were used only as research inputs and are
not part of this repository or its releases.
