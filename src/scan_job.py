#!/usr/bin/env python3
"""LAN scan using the proven FCL sequence.

scan_page() is one sheet. scan_pages() loops sheets around that same
per-block 0x28/4 GetData. Do not rewrite the inner loop.
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "client"))

from fcl_client import (  # noqa: E402
    PORT,
    SP1130N,
    a4_scan_param_ext,
    windows_read_page,
)

MORE_PAPER = 0x1005  # FCLE_END_OF_SIDE
NO_PAPER = 0x1006    # FCLE_END_OF_SIDE_AND_NO_PAPER
BACK_SIDE = 1        # byBlockLineCase at 0x0b: 1 = back, else front
MAX_PAGES = 50
FOLLOWUP_HEADER_TIMEOUT = 5.0


class ScanError(RuntimeError):
    pass


def _prepare(dev: SP1130N, dpi: int, duplex: bool) -> None:
    """Same prepare as the working CLI `fcl_client.py --cmd page`.

    Official ScanScanner: 0x2a/9/4/0x104, 0x14/5, 0x14/4. If 14/4 does
    not ACK 32 bytes, do not send 0x28/4. Extra 14/4 / 14/6 retries after
    a failed batch hung this unit (~12s per extra 14/4) and still returned
    0 bytes.
    """
    st0 = dev.inquiry_status()
    if st0.last_err:
        raise ScanError("refusing start: last_err=%#x" % st0.last_err)
    param = a4_scan_param_ext(dpi, duplex)
    st = dev.write_scan_param(param)
    if st.last_err:
        raise ScanError("SCAN_PARAM last_err=%#x" % st.last_err)
    old_t = dev.timeout
    dev.timeout = 12.0
    st5, _ = dev.command(0x14, sub=5, word=0, length=0)
    sys.stderr.write("prepare 14/5 last_err=%#x raw_len=%d\n" % (st5.last_err, len(st5.raw)))
    sys.stderr.flush()
    if st5.last_err:
        dev.timeout = old_t
        raise ScanError("14/5 last_err=%#x" % st5.last_err)
    st4, _ = dev.command(0x14, sub=4, word=0, length=0)
    dev.timeout = old_t
    sys.stderr.write("prepare 14/4 last_err=%#x raw_len=%d\n" % (st4.last_err, len(st4.raw)))
    sys.stderr.flush()
    if len(st4.raw) < 32:
        raise ScanError("14/4 short; not sending 0x28/4")
    if st4.last_err not in (0, -1):
        raise ScanError("14/4 last_err=%#x" % st4.last_err)


def _open_image_sock(dev: SP1130N) -> None:
    if dev.sock:
        dev.sock.close()
        dev.sock = None
    dev.connect()
    assert dev.sock


def scan_page(
    host: str,
    port: int = PORT,
    dpi: int = 300,
    duplex: bool = False,
    timeout: float = 30.0,
) -> tuple[bytes, dict]:
    """One sheet: official prepare + per-block 0x28/4 GetData."""
    pages = scan_pages(host, port=port, dpi=dpi, duplex=duplex, timeout=timeout, max_pages=1)
    if not pages:
        raise ScanError("no JPEG page")
    return pages[0]


def scan_pages(
    host: str,
    port: int = PORT,
    dpi: int = 300,
    duplex: bool = False,
    timeout: float = 30.0,
    max_pages: int = MAX_PAGES,
) -> list[tuple[bytes, dict]]:
    """ADF batch. Inner page loop is unchanged windows_read_page().

    After a complete JPEG:
      last_err 0x1006 -> feeder empty, stop. Do not send another 0x28/4.
      last_err 0x1005 -> another sheet MAY follow on the SAME image
                         TCP connection. Official ScanScanner stays on
                         that pipe. Probe the next first header with a
                         short timeout. No JPEG -> feeder empty even
                         though the last page said 0x1005. Stop.
    Never wait more than FOLLOWUP_HEADER_TIMEOUT for that empty-feeder
    probe. Once a header arrives, JPEG payload still uses `timeout`.
    """
    if dpi != 300:
        raise ScanError("unverified dpi %s; only 300 is wired" % dpi)
    dev = SP1130N(host, port)
    pages: list[tuple[bytes, dict]] = []
    try:
        dev.connect()
        _prepare(dev, dpi, duplex)
        # One image TCP connection for the whole ADF job. Official
        # ScanScanner stays on the same pipe and sends another 0x28/4
        # after 0x1005. A new connect per sheet is what jammed page 3.
        _open_image_sock(dev)
        for i in range(max_pages):
            # Follow-up sheets must not hang 30s on an empty feeder.
            # Live last headers are often 0x1005 even when no paper remains.
            first_hdr_t = None if i == 0 else min(timeout, FOLLOWUP_HEADER_TIMEOUT)
            try:
                jpeg, meta = windows_read_page(
                    dev.sock, timeout_s=timeout, poll_s=0.1,
                    first_header_timeout=first_hdr_t,
                )
            except (BrokenPipeError, ConnectionResetError, OSError) as exc:
                # An empty feeder is signalled by the scanner closing the
                # image socket, so the next 0x28/4 write fails. That is a
                # normal end-of-batch, not a scan failure: keep the pages
                # already collected instead of discarding the whole job.
                sys.stderr.write(
                    "scan_pages end-of-batch on page=%d via %s: %s\n"
                    % (i + 1, type(exc).__name__, exc)
                )
                sys.stderr.flush()
                if pages:
                    break
                raise ScanError("no page before socket closed: %s" % exc) from exc
            sys.stderr.write(
                "scan_pages page=%d bytes=%d last_err=%#x side=%s\n"
                % (
                    i + 1,
                    len(jpeg or b""),
                    int(meta.get("last_err") or -1),
                    meta.get("side"),
                )
            )
            sys.stderr.flush()
            err = int(meta.get("last_err") or -1)
            has_eoi = bool(jpeg) and jpeg.startswith(b"\xff\xd8") and b"\xff\xd9" in jpeg
            if not has_eoi:
                if pages:
                    break
                raise ScanError("incomplete JPEG %d eoi=%s last_err=%#x" % (
                    len(jpeg or b""), has_eoi, err
                ))
            # This unit always feeds both sides of a sheet. The 0x43 duplex
            # bit does not suppress the back, so simplex is implemented by
            # dropping back-side images here. side==BACK_SIDE per
            # byBlockLineCase at header offset 0x0b.
            if duplex or int(meta.get("side") or 0) != BACK_SIDE:
                pages.append((jpeg, meta))
            if err == NO_PAPER:
                break
            if err != MORE_PAPER:
                break
        return pages
    finally:
        dev.close()
