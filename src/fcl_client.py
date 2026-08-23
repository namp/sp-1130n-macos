#!/usr/bin/env python3
"""PFU/Ricoh SP-1130N PaperStream FCL client.

Protocol recovered from:
  Image Scanner Driver for Linux 2.3.0 libsane-pfusp2.so (CLuna2ScanFunc)
  PaperStream IP SP Series 3.42.1 SPNetworkCOM.dll

Transport: TCP port 16888
Frame: 16-byte little-endian FCL header, then optional payload.
Reply: 32-byte FCL_DEVICE_STATUS (some Windows paths read 64).
"""
from __future__ import annotations

import argparse
import os
import socket
import time
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

MAGIC = 0x230
PORT = 16888
GETDATA_FAIL_LIMIT = 1000
GETDATA_RETRY_SLEEP = 0.0
WIRE_LOG = Path(os.environ.get("SP1130N_WIRE_LOG", "/var/tmp/sp1130n-wire.log"))


def _wire_log(line: str) -> None:
    WIRE_LOG.parent.mkdir(parents=True, exist_ok=True)
    with WIRE_LOG.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


class LoggedSocket:
    """Log every send/recv after the first image block, no parsing."""

    def __init__(self, sock):
        self._sock = sock
        self.log_enabled = False

    def __getattr__(self, name):
        return getattr(self._sock, name)

    def settimeout(self, timeout):
        return self._sock.settimeout(timeout)

    def close(self):
        if self.log_enabled:
            _wire_log(f"{time.time():.3f} close")
        return self._sock.close()

    def sendall(self, data: bytes) -> None:
        if self.log_enabled:
            raw = data or b""
            _wire_log(
                f"{time.time():.3f} sendall req={len(raw)} got={len(raw)} err=- "
                f"hex={raw[:64].hex()}"
            )
        return self._sock.sendall(data)

    def recv(self, n: int) -> bytes:
        t0 = time.time()
        err = "-"
        try:
            chunk = self._sock.recv(n)
        except socket.timeout:
            if self.log_enabled:
                _wire_log(f"{t0:.3f} recv req={n} got=0 err=timeout hex=")
            raise
        except OSError as exc:
            if self.log_enabled:
                _wire_log(
                    f"{t0:.3f} recv req={n} got=0 err={type(exc).__name__}:{exc.errno} hex="
                )
            raise
        if self.log_enabled:
            raw = chunk or b""
            _wire_log(
                f"{t0:.3f} recv req={n} got={len(raw)} err={err} hex={raw[:64].hex()}"
            )
        return chunk


def default_scan_param_ext(dpi: int = 300, duplex: bool = False) -> bytes:
    """Rebuild FCL_SCAN_PARAM_EXT from Linux InitScanParameter + ModeSelect.

    This is the 0x104 payload for opcode 0x2a / sub 9 / word 4.
    Do not send it, or 0x28/4, until the ADF path is empty.
    """
    buf = bytearray(0x104)
    xres = 0x258 if dpi > 300 else 0x12c
    yres = xres
    width_px = 2550 if xres == 0x12c else 5100
    height_px = 4200 if yres == 0x12c else 8400
    bpp = 0x18
    struct.pack_into("<I", buf, 0, 4)
    buf[4] = 3
    buf[5] = 3
    buf[6] = bpp
    buf[7] = bpp
    struct.pack_into("<I", buf, 8, width_px)
    struct.pack_into("<I", buf, 0x0C, ((bpp * width_px) + 7) >> 3)
    struct.pack_into("<H", buf, 0x10, xres)
    struct.pack_into("<H", buf, 0x12, yres)
    struct.pack_into("<I", buf, 0x14, 0)
    struct.pack_into("<I", buf, 0x18, 0)
    struct.pack_into("<I", buf, 0x1C, width_px)
    struct.pack_into("<I", buf, 0x20, height_px)
    struct.pack_into("<I", buf, 0x24, width_px)
    struct.pack_into("<I", buf, 0x28, height_px)
    struct.pack_into("<H", buf, 0x2C, 0x64)
    struct.pack_into("<H", buf, 0x2E, 0x64)
    struct.pack_into("<H", buf, 0x34, 4)
    struct.pack_into("<H", buf, 0x36, 0x1F)
    struct.pack_into("<Q", buf, 0x38, 0x8000000000000001)
    buf[0x3C] = 0xEA if xres > 0x12C else 0x75
    if duplex:
        buf[0x43] |= 0x04
    struct.pack_into("<I", buf, 0x48, height_px)
    struct.pack_into("<I", buf, 0x4C, 0x20)
    struct.pack_into("<I", buf, 0x84, 0x64)
    return bytes(buf)


def a4_scan_param_ext(dpi: int = 300, duplex: bool = False) -> bytes:
    """Same Luna2 0x104 layout, A4 mm window at 300 dpi.

    SetWindow uses floor(mm * dpi / 1200.0) for extents.
    210mm -> 2480px, 297mm -> 3508px at 300 dpi.
    """
    buf = bytearray(default_scan_param_ext(dpi, duplex))
    xres = 0x258 if dpi > 300 else 0x12c
    width_px = 2480 if xres == 0x12c else 4961
    height_px = 3508 if xres == 0x12c else 7016
    bpp = buf[7]
    struct.pack_into("<I", buf, 8, width_px)
    struct.pack_into("<I", buf, 0x0C, ((bpp * width_px) + 7) >> 3)
    struct.pack_into("<I", buf, 0x1C, width_px)
    struct.pack_into("<I", buf, 0x20, height_px)
    struct.pack_into("<I", buf, 0x24, width_px)
    struct.pack_into("<I", buf, 0x28, height_px)
    struct.pack_into("<I", buf, 0x48, height_px)
    return bytes(buf)


def fcl_header(opcode: int, sub: int = 0, word: int = 0, length: int = 0,
               b5: int = 0, b7: int = 0, b10: int = 0, b11: int = 0) -> bytes:
    buf = bytearray(16)
    struct.pack_into("<I", buf, 0, MAGIC)
    buf[4] = opcode & 0xFF
    buf[5] = b5 & 0xFF
    buf[6] = sub & 0xFF
    buf[7] = b7 & 0xFF
    struct.pack_into("<H", buf, 8, word & 0xFFFF)
    buf[10] = b10 & 0xFF
    buf[11] = b11 & 0xFF
    struct.pack_into("<I", buf, 12, length & 0xFFFFFFFF)
    return bytes(buf)


def recvn(sock, n: int, timeout: float = 30.0, retries: int = 0, retry_sleep: float = 0.0) -> bytes:
    """Read n bytes. Official USBGetData retries short/failed reads after sleep(10).

    retries=0 is one attempt (Windows GetData uses Sleep(0x64) on WSAEWOULDBLOCK
    inside the same attempt). retries>0 is the Linux 10s / Fail_limit path.
    """
    if hasattr(sock, "settimeout"):
        try:
            sock.settimeout(timeout)
        except OSError:
            pass
    data = b""
    attempts = 0
    while len(data) < n:
        try:
            chunk = sock.recv(n - len(data))
        except socket.timeout:
            chunk = b""
        if chunk:
            data += chunk
            continue
        if attempts >= retries:
            break
        attempts += 1
        if retry_sleep:
            time.sleep(retry_sleep)
    return data


def is_fcl_device_status_ack(raw: bytes) -> bool:
    """Idle 32-byte FCL_DEVICE_STATUS, not a truncated FCL_BLKIMG_STATUS."""
    if len(raw) < 32:
        return False
    last_err = struct.unpack_from("<I", raw, 0)[0]
    width = struct.unpack_from("<I", raw, 0x14)[0]
    # Idle ACK seen on this unit: last_err=0, +8 = 0xc5000002 / 0xc5000004,
    # image-width field at +0x14 is 0. A started blkimg has width>0 there.
    return last_err == 0 and width == 0 and raw[8] == 0x02 and raw[11] == 0xC5


def parse_blkimg_status(raw: bytes) -> dict:
    """Parse 32-byte LAN or 0x40 official FCL_BLKIMG_STATUS."""
    info = {
        "complete": False,
        "need": 0,
        "last_err": -1,
        "payload_len": None,
        "width": None,
        "height": None,
        "last_block": False,
        "side": 0,
        "raw": raw,
    }
    if len(raw) < 32:
        info["need"] = 32 - len(raw)
        return info
    u0 = struct.unpack_from("<I", raw, 0)[0]
    u1 = struct.unpack_from("<I", raw, 4)[0]
    info["last_err"] = 0 if u0 == 0x80000 and u1 == 0x80000 else u0
    if len(raw) >= 0x0C:
        info["side"] = raw[0x0B]
    if len(raw) >= 0x18:
        info["width"] = struct.unpack_from("<I", raw, 0x14)[0]
    if len(raw) >= 0x14:
        info["height"] = struct.unpack_from("<I", raw, 0x10)[0]
    if u0 == 0x80000 and u1 == 0x80000:
        info["complete"] = True
        info["payload_len"] = 0x80000
        info["last_err"] = 0
        return info
    if len(raw) < 0x28:
        # 32-byte prefix of official 0x40 FCL_BLKIMG_STATUS. 0x1005/0x1006
        # are end-of-side, not a payload length. Do not guess dwBlockBytes
        # from u0 on a short header.
        info["need"] = 0x40 - len(raw)
        return info
    n_blk = struct.unpack_from("<I", raw, 0x20)[0]
    n_eff = struct.unpack_from("<I", raw, 0x24)[0]
    err = u0
    info["last_err"] = 0 if err == 0x80000 else err
    info["last_block"] = err in (0x1005, 0x1006)
    if 1 <= n_eff <= 8_000_000:
        info["payload_len"] = n_eff
    elif 1 <= n_blk <= 8_000_000:
        info["payload_len"] = n_blk
    info["complete"] = info["payload_len"] is not None or info["last_block"]
    return info


def looks_like_blkimg_prefix(raw: bytes) -> bool:
    if len(raw) < 32:
        return False
    u0 = struct.unpack_from("<I", raw, 0)[0]
    u1 = struct.unpack_from("<I", raw, 4)[0]
    if u0 == 0x80000 and u1 == 0x80000:
        return True
    if u0 in (0, 0x1005, 0x1006) and u1 == 0:
        return True
    return False


def assemble_page_from_chunks(chunks: list[tuple[bytes, bytes]]) -> tuple[bytes, dict]:
    jpeg = bytearray()
    last_block = False
    for hdr, payload in chunks:
        info = parse_blkimg_status(hdr)
        last_block = last_block or info["last_block"]
        jpeg += payload
    complete = last_block or (jpeg.startswith(b"\xff\xd8") and b"\xff\xd9" in jpeg)
    return bytes(jpeg), {"complete": complete, "blocks": len(chunks)}


def _read_one_header(sock, first: bytes = b"") -> bytes:
    hdr = first
    idle = 0
    # Linux USBGetData: Fail_limit 0x3e8 with sleep(10) on short reads.
    # Tests use retry_sleep=0; live page path passes GETDATA_RETRY_SLEEP.
    while len(hdr) < 32 and idle < GETDATA_FAIL_LIMIT:
        more = recvn(sock, 32 - len(hdr), 12.0, retries=0)
        if not more:
            idle += 1
            if GETDATA_RETRY_SLEEP:
                time.sleep(GETDATA_RETRY_SLEEP)
            continue
        idle = 0
        hdr += more
    if len(hdr) < 32:
        return hdr
    info = parse_blkimg_status(hdr)
    if not info["complete"] and info["need"]:
        hdr += recvn(
            sock, info["need"], 10.0, retries=GETDATA_FAIL_LIMIT, retry_sleep=GETDATA_RETRY_SLEEP
        )
    return hdr


def _looks_like_jpeg(buf: bytes) -> bool:
    return bool(buf) and (buf.startswith(b"\xff\xd8") or buf[0] != 0)


def _image_loop(sock, first: bytes) -> tuple[bytes, dict]:
    headers: list[bytes] = []
    jpeg = bytearray()
    leftover = first
    info: dict = {"payload_len": None, "last_block": False, "last_err": -1}
    while True:
        hdr = _read_one_header(sock, leftover)
        leftover = b""
        if len(hdr) < 32:
            if hdr.startswith(b"\xff") or (jpeg and hdr):
                jpeg += hdr
                jpeg += recvn(sock, 0x80000, 30.0, retries=GETDATA_FAIL_LIMIT, retry_sleep=GETDATA_RETRY_SLEEP)
            break
        info = parse_blkimg_status(hdr)
        if info.get("complete") or info.get("payload_len") or info.get("last_block"):
            headers.append(hdr)
            n = info.get("payload_len") or 0
            if n:
                jpeg += recvn(sock, n, 30.0, retries=GETDATA_FAIL_LIMIT, retry_sleep=GETDATA_RETRY_SLEEP)
            if info.get("last_block") or b"\xff\xd9" in jpeg:
                break
            peek = recvn(sock, 32, 30.0, retries=GETDATA_FAIL_LIMIT, retry_sleep=GETDATA_RETRY_SLEEP)
            if not peek:
                break
            leftover = peek
            continue
        if hdr.startswith(b"\xff") or (jpeg and _looks_like_jpeg(hdr)):
            jpeg += hdr
            jpeg += recvn(sock, 0x80000, 30.0, retries=GETDATA_FAIL_LIMIT, retry_sleep=GETDATA_RETRY_SLEEP)
            if b"\xff\xd9" in jpeg:
                break
            continue
        break
    complete = bool(info.get("last_block")) or (
        jpeg.startswith(b"\xff\xd8") and b"\xff\xd9" in jpeg
    )
    return bytes(jpeg), {
        "complete": complete,
        "headers": headers,
        "payload_len": info.get("payload_len"),
        "last_err": info.get("last_err", -1),
    }



def windows_getdata(sock, n: int, timeout_s: float = 30.0, poll_s: float = 0.1) -> bytes:
    """SPNetworkCOM GetData: recv until n, Sleep(0x64) on WSAEWOULDBLOCK, 30s timeout."""
    deadline = time.monotonic() + timeout_s
    data = b""
    while len(data) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        if hasattr(sock, "settimeout"):
            try:
                sock.settimeout(min(left, 30.0))
            except OSError:
                pass
        try:
            chunk = sock.recv(n - len(data))
        except socket.timeout:
            # WSAEWOULDBLOCK: Sleep(0x64) and retry until timeout_s.
            if time.monotonic() >= deadline:
                break
            if poll_s > 0:
                time.sleep(min(poll_s, max(0.0, deadline - time.monotonic())))
            continue
        if not chunk:
            break  # peer closed
        data += chunk
    return data


def windows_read_blkimg_header(sock, timeout_s: float = 30.0, poll_s: float = 0.1) -> bytes:
    """Read one FCL_BLKIMG_STATUS: 32-byte LAN short form or official 0x40.

    Complete short form (u32[0]=u32[1]=0x80000) is 32 bytes; do not wait
    for 32 more or the next JPEG is consumed as header. Official prefix
    (dwLastErr 0/0x1005/0x1006, need=32) waits the full GetData timeout.
    """
    hdr = windows_getdata(sock, 32, timeout_s=timeout_s, poll_s=poll_s)
    if len(hdr) < 32:
        return hdr
    info = parse_blkimg_status(hdr)
    if info.get("complete") or not info.get("need"):
        return hdr
    extra = windows_getdata(sock, info["need"], timeout_s=timeout_s, poll_s=poll_s)
    return hdr + extra


def windows_read_page(
    sock,
    timeout_s: float = 30.0,
    poll_s: float = 0.1,
    first_header_timeout: float | None = None,
) -> tuple[bytes, dict]:
    """Official ScanScanner image loop (Linux USB + SPNetworkCOM LAN).

    CreateCommand(0x28/4) once. Each block: SendCommandNoData (16-byte
    header on the same socket), GetData header (32 or 0x40), GetData(
    dwLastBlockEffBytes). USB GetData is a bulk-IN; LAN recv is not, so
    the next block does not arrive until the next 0x28/4. Stop on
    0x1005/0x1006. Do not send 0x14/6 here.

    first_header_timeout only applies to the first header of this page
    (empty-feeder probe). Later headers and JPEG payloads keep timeout_s.
    """
    headers: list[bytes] = []
    jpeg = bytearray()
    info: dict = {"payload_len": None, "last_block": False, "last_err": -1}
    start = fcl_header(0x28, sub=0x04, word=0, length=0)
    first = True
    for _ in range(64):
        sock.sendall(start)
        hdr_t = first_header_timeout if first and first_header_timeout is not None else timeout_s
        first = False
        hdr = windows_read_blkimg_header(sock, timeout_s=hdr_t, poll_s=poll_s)
        if len(hdr) < 32:
            break
        info = parse_blkimg_status(hdr)
        headers.append(hdr)
        err = info.get("last_err", -1)
        if err not in (0, 0x1005, 0x1006) and not info.get("payload_len"):
            break
        n = info.get("payload_len") or 0
        if n:
            jpeg += windows_getdata(sock, n, timeout_s=timeout_s, poll_s=poll_s)
            if len(jpeg) >= 0x80000 and hasattr(sock, "log_enabled"):
                sock.log_enabled = True
                _wire_log(
                    f"{time.time():.3f} after_block1 jpeg={len(jpeg)} "
                    f"hdr_len={len(hdr)} hdr={hdr[:64].hex()}"
                )
        if info.get("last_block") or err in (0x1005, 0x1006):
            break
        if jpeg.startswith(b"\xff\xd8") and b"\xff\xd9" in jpeg:
            break
    complete = bool(info.get("last_block")) or (
        jpeg.startswith(b"\xff\xd8") and b"\xff\xd9" in jpeg
    )
    return bytes(jpeg), {
        "complete": complete,
        "headers": headers,
        "payload_len": info.get("payload_len"),
        "last_err": info.get("last_err", -1),
        # byBlockLineCase at header offset 0x0b: 1 = back side, else front.
        # This unit returns both sides per sheet, so callers need it to
        # label pages and to implement simplex by dropping backs.
        "side": info.get("side", 0),
    }


def continue_image_after_commit(first32: bytes, sock) -> tuple[bytes, dict]:
    """14/4 already returned a blkimg prefix. Do not send 0x28/4."""
    return _image_loop(sock, first32)


def read_image_loop(sock, first: bytes = b"") -> tuple[bytes, dict]:
    if first and is_fcl_device_status_ack(first):
        first = b""
    return _image_loop(sock, first)


@dataclass
class DeviceStatus:
    raw: bytes

    @property
    def last_err(self) -> int:
        return struct.unpack_from("<I", self.raw, 0)[0] if len(self.raw) >= 4 else -1

    @property
    def sensor(self) -> int:
        return struct.unpack_from("<H", self.raw, 0x18)[0] if len(self.raw) >= 0x1A else -1

    def hex(self) -> str:
        return self.raw.hex()


class SP1130N:
    def __init__(self, host: str, port: int = PORT, timeout: float = 3.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock: socket.socket | None = None

    def connect(self) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.connect((self.host, self.port))
        self.sock = s

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def _recv_exact(self, n: int, extra_wait: float = 0.4) -> bytes:
        assert self.sock
        data = b""
        self.sock.settimeout(self.timeout)
        while len(data) < n:
            try:
                chunk = self.sock.recv(n - len(data))
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        if len(data) < n:
            self.sock.settimeout(extra_wait)
            try:
                while len(data) < n:
                    chunk = self.sock.recv(n - len(data))
                    if not chunk:
                        break
                    data += chunk
            except socket.timeout:
                pass
        return data

    def transact(self, header: bytes, payload: bytes = b"", status_len: int = 32,
                 read_after: int = 0) -> tuple[DeviceStatus, bytes]:
        """Send 16-byte header, optionally payload, then read 32-byte status.

        Windows SPNetworkCOM send/recv helpers always write the 16-byte FCL
        header first and then read 0x20 status bytes (0x10 header echo + 0x10).
        Payload is a separate send after that ACK for WRITE commands.
        """
        assert self.sock
        if len(header) != 16:
            raise ValueError("FCL header must be 16 bytes")
        self.sock.sendall(header)
        status = DeviceStatus(self._recv_exact(status_len))
        extra = b""
        if payload and len(status.raw) >= 16:
            self.sock.sendall(payload)
            # some writes return a second status after payload
            more = self._recv_exact(status_len, extra_wait=0.5)
            if more:
                extra = more
        if read_after:
            extra += self._recv_exact(read_after)
        return status, extra

    def inquiry_status(self) -> DeviceStatus:
        # FOP_INQUIRY first command / Linux GetScannerStatus
        hdr = fcl_header(0x12, sub=0x02, word=0x20, length=0)
        st, _ = self.transact(hdr, status_len=32)
        leftover = self._recv_exact(32, extra_wait=0.2)
        if leftover:
            st = DeviceStatus(st.raw + leftover)
        return st

    def command(self, opcode: int, sub: int = 0, word: int = 0, length: int = 0,
                payload: bytes = b"", read_after: int = 0) -> tuple[DeviceStatus, bytes]:
        """One FCL command on a fresh TCP connection, matching SPNetworkCOM."""
        self.close()
        self.connect()
        hdr = fcl_header(opcode, sub=sub, word=word, length=length)
        st, extra = self.transact(hdr, payload=payload, status_len=32, read_after=read_after)
        return st, extra

    def fop_inquiry(self) -> dict:
        """Windows SPNetworkCOM FOP_INQUIRY sequence (new TCP socket per command)."""
        out = {}
        st, extra = self.command(0x12, sub=0x02, word=0x20, length=0)
        out["status"] = st.hex()
        out["status_extra"] = extra.hex()
        # Zero 0x104 was try 2 (crawl-jam). Do not write it again.
        out["write_param"] = "skipped_zero_0x104"
        return out

    def nvram(self) -> bytes:
        st, extra = self.command(0x28, sub=0x10, word=0, length=0x120, read_after=0x120)
        return extra

    def start_scan(self) -> tuple[DeviceStatus, bytes]:
        raise RuntimeError(
            "refusing 0x28/4: last two starts caused motor-only then crawl-jam. "
            "Clear the ADF first. Build 0x104 with default_scan_param_ext()."
        )

    def write_scan_param(self, payload: bytes) -> DeviceStatus:
        if len(payload) != 0x104:
            raise ValueError("FCL_SCAN_PARAM_EXT must be 0x104 bytes")
        st, _ = self.command(0x2A, sub=0x09, word=0x04, length=0x104, payload=payload)
        return st

    def commit_window(self) -> tuple[DeviceStatus, DeviceStatus]:
        st5, _ = self.command(0x14, sub=5, word=0, length=0)
        st4, _ = self.command(0x14, sub=4, word=0, length=0)
        return st5, st4

    def stop_scan(self) -> DeviceStatus:
        st, _ = self.command(0x14, sub=6, word=0, length=0)
        return st

    def read_page_mac_loop(self, timeout: float = 90.0) -> tuple[DeviceStatus, bytes, list[bytes]]:
        """Official Luna2 image loop from Mac/Linux ScanScanner.

        0x28/4 is USBSendCommandNoData: write 16-byte header only.
        Next GetData is 0x40 FCL_BLKIMG_STATUS (LAN may return 32).
        Then GetData(dwLastBlockEffBytes or dwBlockBytes) on the same
        TCP connection. Never a second 0x28/4. Short reads wait 10s.
        Accept dwLastErr 0 / 0x1005 / 0x1006. Do not send STOP here.
        """
        self.close()
        self.connect()
        assert self.sock
        old_timeout = self.timeout
        self.timeout = timeout
        self.sock.sendall(fcl_header(0x28, sub=0x04, word=0, length=0))
        headers: list[bytes] = []
        jpeg = bytearray()
        try:
            first = self._recv_exact(32, extra_wait=10.0)
            if len(first) < 32:
                return DeviceStatus(first), b"", headers
            first_err = struct.unpack_from("<I", first, 0)[0]
            if first_err in (0x30, 0x3000, 0x2003, 0x2009, 0x200E, 0x4001, 0x4002):
                return DeviceStatus(first), b"", headers
            pending = first
            st = DeviceStatus(first)
            for _ in range(64):
                hdr = pending
                pending = b""
                if len(hdr) == 32:
                    more = self._recv_exact(32, extra_wait=2.0)
                    if more:
                        if more.startswith(b"\xff\xd8"):
                            pending = more
                        else:
                            hdr = hdr + more
                if len(hdr) < 32:
                    idle = 0
                    while len(hdr) < 32 and idle < 3:
                        more = self._recv_exact(32 - len(hdr), extra_wait=10.0)
                        if not more:
                            idle += 1
                            continue
                        hdr += more
                    if len(hdr) < 32:
                        break
                if hdr.startswith(b"\xff\xd8"):
                    jpeg += hdr
                    jpeg += self._recv_exact(0x80000, extra_wait=30.0)
                    if b"\xff\xd9" in jpeg:
                        break
                    continue
                headers.append(hdr)
                err = struct.unpack_from("<I", hdr, 0)[0]
                n1 = err
                n2 = struct.unpack_from("<I", hdr, 4)[0] if len(hdr) >= 8 else 0
                n_eff = struct.unpack_from("<I", hdr, 0x24)[0] if len(hdr) >= 0x28 else 0
                n_blk = struct.unpack_from("<I", hdr, 0x20)[0] if len(hdr) >= 0x24 else 0
                if n1 == 0x80000 or n2 == 0x80000:
                    n = n2 if n2 == 0x80000 else n1
                elif 16 <= n_eff <= 8_000_000:
                    n = n_eff
                elif 16 <= n_blk <= 8_000_000:
                    n = n_blk
                elif err in (0, 0x1005, 0x1006) and (16 <= n2 <= 8_000_000):
                    n = n2
                elif err not in (0, 0x1005, 0x1006):
                    st = DeviceStatus(hdr[:32] if len(hdr) >= 32 else hdr)
                    break
                else:
                    break
                got = bytearray()
                idle = 0
                while len(got) < n and idle < 3:
                    chunk = self._recv_exact(n - len(got), extra_wait=30.0 if idle == 0 else 10.0)
                    if not chunk:
                        idle += 1
                        continue
                    idle = 0
                    got += chunk
                jpeg += got
                if b"\xff\xd9" in jpeg or err in (0x1005, 0x1006):
                    break
                if len(got) < n:
                    break
            return st, bytes(jpeg), headers
        finally:
            self.timeout = old_timeout

    def read_page_blocks(self, timeout: float = 60.0) -> tuple[DeviceStatus, bytes, list[bytes]]:
        """0x28/4 on one TCP connection, then 32-byte chunk headers + payloads.

        Observed on this SP-1130N: command ACK is 32 bytes, then each image
        chunk is a 32-byte header whose first two u32s are dwBlockBytes
        (0x80000) followed by exactly that many JPEG bytes. Last chunk is
        shorter and/or contains FFD9. Do not open a new 0x28/4 per block.
        """
        self.close()
        self.connect()
        assert self.sock
        old_timeout = self.timeout
        self.timeout = timeout
        self.sock.sendall(fcl_header(0x28, sub=0x04, word=0, length=0))
        ack = self._recv_exact(32, extra_wait=8.0)
        st = DeviceStatus(ack)
        headers: list[bytes] = []
        jpeg = bytearray()
        try:
            if len(ack) < 32:
                return st, bytes(jpeg), headers
            if st.last_err in (0x30, 0x3000) or ack[:2] == b"\x00\x30":
                return st, bytes(jpeg), headers
            for _ in range(32):
                hdr = self._recv_exact(32, extra_wait=20.0)
                if len(hdr) < 32:
                    more = self._recv_exact(32, extra_wait=20.0)
                    if len(more) < 32:
                        break
                    hdr = more
                n1 = struct.unpack_from("<I", hdr, 0)[0]
                n2 = struct.unpack_from("<I", hdr, 4)[0]
                looks_hdr = (16 <= n1 <= 2_000_000) or (16 <= n2 <= 2_000_000)
                if hdr.startswith(b"\xff\xd8") or (jpeg and not looks_hdr):
                    jpeg += hdr
                    rest = self._recv_exact(0x80000 - 32, extra_wait=20.0)
                    jpeg += rest
                else:
                    headers.append(hdr)
                    n = n2 if 16 <= n2 <= 2_000_000 else n1
                    if not (16 <= n <= 2_000_000):
                        break
                    chunk = self._recv_exact(n, extra_wait=20.0)
                    jpeg += chunk
                    if len(chunk) < n:
                        break
                    if n < 0x80000:
                        break
                if b"\xff\xd9" in jpeg:
                    break
            return st, bytes(jpeg), headers
        finally:
            self.timeout = old_timeout

    def read_page_stream(self, timeout: float = 90.0) -> tuple[DeviceStatus, bytes, list[bytes]]:
        """0x28/4 once, then JPEG stream on the same TCP connection.

        First payload on this unit is a 32-byte block header with
        dwBlockBytes=0x80000, then JPEG. After that the next 32 bytes may be
        another header or more entropy. Keep reading until FFD9.
        """
        self.close()
        self.connect()
        assert self.sock
        old_timeout = self.timeout
        self.timeout = timeout
        self.sock.sendall(fcl_header(0x28, sub=0x04, word=0, length=0))
        ack = self._recv_exact(32, extra_wait=8.0)
        st = DeviceStatus(ack)
        headers: list[bytes] = []
        jpeg = bytearray()
        try:
            if len(ack) < 32 or st.last_err in (0x30, 0x3000) or ack[:2] == b"\x00\x30":
                return st, b"", headers
            first = self._recv_exact(32, extra_wait=15.0)
            if len(first) < 32:
                return st, b"", headers
            n1 = struct.unpack_from("<I", first, 0)[0]
            n2 = struct.unpack_from("<I", first, 4)[0]
            if first.startswith(b"\xff\xd8"):
                jpeg += first
            elif 16 <= n1 <= 2_000_000 or 16 <= n2 <= 2_000_000:
                headers.append(first)
                n = n2 if 16 <= n2 <= 2_000_000 else n1
                jpeg += self._recv_exact(n, extra_wait=20.0)
            else:
                jpeg += first
            idle = 0
            while b"\xff\xd9" not in jpeg and len(jpeg) < 16_000_000 and idle < 4:
                peek = self._recv_exact(32, extra_wait=12.0)
                if len(peek) == 0:
                    idle += 1
                    continue
                idle = 0
                if len(peek) < 32:
                    jpeg += peek
                    continue
                n1 = struct.unpack_from("<I", peek, 0)[0]
                n2 = struct.unpack_from("<I", peek, 4)[0]
                looks_hdr = (n1 == 0x80000 or n2 == 0x80000) and not peek.startswith(b"\xff")
                if looks_hdr:
                    headers.append(peek)
                    n = n2 if 16 <= n2 <= 2_000_000 else n1
                    jpeg += self._recv_exact(n, extra_wait=20.0)
                else:
                    jpeg += peek
                    jpeg += self._recv_exact(0x80000, extra_wait=12.0)
            return st, bytes(jpeg), headers
        finally:
            self.timeout = old_timeout

    def lock(self, payload: bytes | None = None) -> tuple[DeviceStatus, bytes]:
        payload = payload if payload is not None else bytes(0x28)
        hdr = fcl_header(0x2A, sub=0x78, word=1, length=0x28)
        st, _ = self.transact(hdr, status_len=32)
        if len(st.raw) < 16:
            return st, b""
        self.sock.sendall(payload)
        hdr = fcl_header(0x28, sub=0x78, word=1, length=0x28)
        st2, data = self.transact(hdr, status_len=32, read_after=0x28)
        return st2, data


def main() -> int:
    ap = argparse.ArgumentParser(description="SP-1130N PaperStream FCL probe")
    ap.add_argument("host", nargs="?", help="scanner IPv4 address")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--cmd", choices=["status", "inquiry", "lock", "nvram", "scan", "page", "all"], default="status")
    ap.add_argument(
        "--output-dir",
        default=".",
        help="directory for diagnostic scan output (default: current directory)",
    )
    ap.add_argument("--dump-param", action="store_true",
                    help="print reconstructed 0x104 FCL_SCAN_PARAM_EXT and exit")
    args = ap.parse_args()

    if args.dump_param:
        blob = default_scan_param_ext()
        print(f"FCL_SCAN_PARAM_EXT {len(blob)}")
        for i in range(0, len(blob), 16):
            print(f"{i:03x}: {blob[i:i+16].hex(' ')}")
        return 0
    if not args.host:
        ap.error("host is required unless --dump-param is used")
    if args.cmd == "scan":
        print("scan command disabled after crawl-jam; use --dump-param", file=sys.stderr)
        return 2
    if args.cmd == "inquiry":
        print("inquiry 0x104 write disabled after zero-payload crawl-jam", file=sys.stderr)
        return 2

    dev = SP1130N(args.host, args.port)
    try:
        print(f"connect {args.host}:{args.port}")
        dev.connect()
        print("connected")
        if args.cmd in ("status", "all"):
            st = dev.inquiry_status()
            print(f"INQUIRY/STATUS {len(st.raw)} last_err={st.last_err:#x} sensor={st.sensor:#x}")
            print(" ", st.hex())
        if args.cmd == "inquiry":
            print("inquiry 0x104 write disabled after zero-payload crawl-jam", file=sys.stderr)
            return 2
        if args.cmd in ("nvram", "all"):
            data = dev.nvram()
            serial = ""
            for i,b in enumerate(data):
                if 32 <= b < 127:
                    j=i
                    while j < len(data) and 32 <= data[j] < 127:
                        j += 1
                    s=data[i:j].decode("ascii", "ignore")
                    if len(s) >= 8:
                        serial=s
                        break
            print(f"NVRAM {len(data)} serial={serial!r}")
            print(" ", data[:80].hex())
        if args.cmd == "lock":
            st, data = dev.lock()
            print(f"LOCK status {st.hex()}")
            print(f"LOCK data {data.hex()} {data!r}")
        if args.cmd == "page":
            st0 = dev.inquiry_status()
            print(f"STATUS last_err={st0.last_err:#x} {st0.hex()}")
            if st0.last_err:
                print("refusing start: last_err != 0", file=sys.stderr)
                return 2
            data = dev.nvram()
            if len(data) < 80:
                print("short NVRAM response; refusing page", file=sys.stderr)
                return 2
            param = a4_scan_param_ext(300, False)
            st = dev.write_scan_param(param)
            print(f"SCAN_PARAM last_err={st.last_err:#x} {st.hex()}")
            if st.last_err:
                return 3
            old_t = dev.timeout
            dev.timeout = 12.0
            st5, _ = dev.command(0x14, sub=5, word=0, length=0)
            print(f"14/5 last_err={st5.last_err:#x} {st5.hex()}")
            if st5.last_err:
                dev.timeout = old_t
                return 3
            st4, _ = dev.command(0x14, sub=4, word=0, length=0)
            dev.timeout = old_t
            print(f"14/4 last_err={st4.last_err:#x} {st4.hex()}")
            if len(st4.raw) < 32:
                print("14/4 short; not sending 0x28/4", file=sys.stderr)
                return 3
            out = Path(args.output_dir).expanduser().resolve()
            out.mkdir(parents=True, exist_ok=True)
            # SPNetworkCOM: Close after 14/4, OpenConnect, SendCommandNoData(0x28/4),
            # GetData(0x40) then GetData(dwLastBlockEffBytes) on that socket.
            if dev.sock:
                dev.sock.close()
                dev.sock = None
            dev.connect()
            assert dev.sock
            WIRE_LOG.parent.mkdir(parents=True, exist_ok=True)
            WIRE_LOG.write_text("")
            dev.sock = LoggedSocket(dev.sock)
            jpeg, meta = windows_read_page(dev.sock, timeout_s=30.0, poll_s=0.1)
            headers = meta.get("headers", [])
            st = DeviceStatus(headers[0][:32] if headers else b"")
            has_eoi = b"\xff\xd9" in jpeg
            print(f"START last_err={st.last_err:#x} {st.hex()}")
            print(f"headers {len(headers)} jpeg {len(jpeg)} soi={jpeg[:4].hex() if jpeg else None} eoi={has_eoi}")
            for i, hdr in enumerate(headers):
                print(f"  hdr{i} {len(hdr)} {hdr[:64].hex()}")
            complete = bool(meta.get("complete")) and jpeg.startswith(b"\xff\xd8") and b"\xff\xd9" in jpeg
            dest = out / ("page-front.jpg" if complete else "page-front-partial.jpg")
            dest.write_bytes(jpeg)
            print(f"wrote {dest} {dest.stat().st_size}")
            if not complete and not jpeg.startswith(b"\xff\xd8"):
                print("no JPEG; not sending STOP")
                return 4
            if not complete:
                print("partial JPEG kept; not sending STOP after a live image xfer")
                return 4
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    finally:
        dev.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
