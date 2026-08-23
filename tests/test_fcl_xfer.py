#!/usr/bin/env python3
"""Failing tests for the official Luna2 LAN image loop.

Captured 2026-08-18 A4 start: 0x14/4 returned a 32-byte FCL_BLKIMG_STATUS
prefix (width 2480), not an idle ACK. Closing that socket and sending
0x28/4 on a new connection dropped the rest of the JPEG.
"""
from __future__ import annotations

import io
import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fcl_client import (  # noqa: E402
    assemble_page_from_chunks,
    is_fcl_device_status_ack,
    parse_blkimg_status,
)

A4_14_4 = bytes.fromhex(
    "00000000 00000000 00000001 00000201"
    "00000000 b0090000 801d0000 101d0000".replace(" ", "")
)
IDLE_ACK = bytes.fromhex(
    "00000000 00000000 020000c5 01000400"
    "00000000 00000000 00000000 00000000".replace(" ", "")
)
LAN_BLOCK32 = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
class ParseBlkimgTests(unittest.TestCase):
    def test_idle_ack_is_device_status_not_image(self):
        self.assertTrue(is_fcl_device_status_ack(IDLE_ACK))
        self.assertFalse(is_fcl_device_status_ack(A4_14_4))

    def test_lan_32_byte_dwblockbytes_header(self):
        info = parse_blkimg_status(LAN_BLOCK32)
        self.assertTrue(info["complete"])
        self.assertEqual(info["payload_len"], 0x80000)
        self.assertEqual(info["last_err"], 0)
        self.assertFalse(info["last_block"])

    def test_official_0x40_uses_dw_last_block_eff_bytes(self):
        hdr = bytearray(0x40)
        struct.pack_into("<I", hdr, 0, 0)
        struct.pack_into("<I", hdr, 0x14, 2480)
        struct.pack_into("<I", hdr, 0x20, 0x80000)
        struct.pack_into("<I", hdr, 0x24, 12345)
        hdr[0x0B] = 0
        hdr[0x30] = 3
        info = parse_blkimg_status(bytes(hdr))
        self.assertTrue(info["complete"])
        self.assertEqual(info["payload_len"], 12345)
        self.assertEqual(info["width"], 2480)
        self.assertFalse(info["last_block"])

    def test_end_of_side_is_last_block(self):
        hdr = bytearray(0x40)
        struct.pack_into("<I", hdr, 0, 0x1005)
        struct.pack_into("<I", hdr, 0x24, 100)
        info = parse_blkimg_status(bytes(hdr))
        self.assertTrue(info["last_block"])
        self.assertEqual(info["payload_len"], 100)

    def test_a4_14_4_prefix_is_incomplete_blkimg(self):
        self.assertFalse(is_fcl_device_status_ack(A4_14_4))
        info = parse_blkimg_status(A4_14_4)
        self.assertFalse(info["complete"])
        self.assertEqual(info["need"], 32)
        self.assertEqual(info["width"], 2480)
        self.assertIsNone(info["payload_len"])


class AssemblePageTests(unittest.TestCase):
    def test_two_blocks_until_eoi(self):
        jpeg1 = b"\xff\xd8" + b"A" * 100
        jpeg2 = b"B" * 50 + b"\xff\xd9"
        hdr1 = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        hdr2 = bytearray(0x40)
        struct.pack_into("<I", hdr2, 0, 0x1006)
        struct.pack_into("<I", hdr2, 0x24, len(jpeg2))
        page, meta = assemble_page_from_chunks(
            [(bytes(hdr1), jpeg1), (bytes(hdr2), jpeg2)]
        )
        self.assertTrue(page.startswith(b"\xff\xd8"))
        self.assertIn(b"\xff\xd9", page)
        self.assertEqual(page, jpeg1 + jpeg2)
        self.assertTrue(meta["complete"])
        self.assertEqual(meta["blocks"], 2)

    def test_partial_jpeg_is_not_complete(self):
        data = b"\xff\xd8" + b"partial-image-data"
        self.assertTrue(data.startswith(b"\xff\xd8"))
        self.assertNotIn(b"\xff\xd9", data)
        hdr = struct.pack("<II", len(data), len(data)) + bytes(24)
        page, meta = assemble_page_from_chunks([(hdr, data)])
        self.assertFalse(meta["complete"])
        self.assertEqual(page, data)


class FakeSock:
    def __init__(self, chunks: list[bytes]):
        self._buf = bytearray(b"".join(chunks))
        self.sent = bytearray()
        self.closed = False

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def recv(self, n: int) -> bytes:
        if not self._buf:
            return b""
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def settimeout(self, _t: float) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class ImageLoopTests(unittest.TestCase):
    def test_does_not_send_28_4_when_14_4_already_has_blkimg(self):
        from fcl_client import continue_image_after_commit

        rest = bytearray(32)
        struct.pack_into("<I", rest, 0x00, 0x80000)  # dwBlockBytes at +0x20 of full hdr
        struct.pack_into("<I", rest, 0x04, 8)        # dwLastBlockEffBytes at +0x24
        jpeg = b"\xff\xd8XXXX\xff\xd9"
        sock = FakeSock([bytes(rest), jpeg])
        page, meta = continue_image_after_commit(A4_14_4, sock)
        self.assertNotIn(0x28, sock.sent[4:5] if sock.sent else b"")
        self.assertEqual(page, jpeg)
        self.assertTrue(meta["complete"])
        self.assertEqual(meta["payload_len"], 8)

    def test_getdata_loop_reads_header_then_payload_on_same_sock(self):
        from fcl_client import read_image_loop

        hdr = bytearray(0x40)
        struct.pack_into("<I", hdr, 0, 0)
        struct.pack_into("<I", hdr, 0x24, 8)
        jpeg = b"\xff\xd8XXXX\xff\xd9"
        end = bytearray(0x40)
        struct.pack_into("<I", end, 0, 0x1005)
        sock = FakeSock([bytes(hdr), jpeg, bytes(end)])
        page, meta = read_image_loop(sock, first=b"")
        self.assertEqual(page, jpeg)
        self.assertTrue(meta["complete"])
        self.assertGreaterEqual(len(meta["headers"]), 1)
        self.assertEqual(meta["headers"][0][0x24:0x28], struct.pack("<I", 8))

    def test_lan_32_header_reads_exact_payload_then_next_header(self):
        """Live LAN header is 32 bytes with u32[0]=u32[1]=0x80000, then JPEG.

        GetData reads exactly dwBlockBytes. Next GetData is another header.
        """
        from fcl_client import read_image_loop

        hdr1 = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        jpeg1 = b"\xff\xd8" + b"A" * (0x80000 - 2)
        hdr2 = bytearray(0x40)
        struct.pack_into("<I", hdr2, 0, 0x1005)
        struct.pack_into("<I", hdr2, 0x24, 6)
        jpeg2 = b"BB" + b"\xff\xd9"
        sock = FakeSock([hdr1, jpeg1, bytes(hdr2), jpeg2])
        page, meta = read_image_loop(sock, first=b"")
        self.assertEqual(page, jpeg1 + jpeg2)
        self.assertTrue(meta["complete"])
        self.assertEqual(len(meta["headers"]), 2)

    def test_eof_after_first_block_does_not_spin(self):
        """Closed socket after 512K is EOF. Do not retry 1000 times."""
        from fcl_client import read_image_loop

        hdr1 = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        jpeg1 = b"\xff\xd8" + b"A" * (0x80000 - 2)
        sock = FakeSock([hdr1, jpeg1])
        page, meta = read_image_loop(sock, first=b"")
        self.assertEqual(page, jpeg1)
        self.assertFalse(meta["complete"])

    def test_waits_through_many_timeouts_for_second_512k_block(self):
        """Live A4: first GetData is 0x80000 JPEG, next header is late.

        USBGetData retries far more than 4x12s. Do not stop after idle<=3.
        """
        from fcl_client import read_image_loop

        hdr1 = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        jpeg1 = b"\xff\xd8" + b"A" * (0x80000 - 2)
        hdr2 = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        jpeg2 = b"B" * (0x80000 - 2) + b"\xff\xd9"
        end = bytearray(0x40)
        struct.pack_into("<I", end, 0, 0x1005)
        sock = TimeoutThenDataSock(
            [hdr1, jpeg1], [hdr2, jpeg2, bytes(end)], empty_reads=12
        )
        page, meta = read_image_loop(sock, first=b"")
        self.assertEqual(len(page), 0x100000)
        self.assertTrue(page.startswith(b"\xff\xd8"))
        self.assertTrue(page.endswith(b"\xff\xd9"))
        self.assertTrue(meta["complete"])
        self.assertGreaterEqual(sock.timeouts, 12)

    def test_appends_jpeg_continuation_when_no_second_header(self):
        """If the next bytes after 512K are more JPEG, not a blkimg header, keep them."""
        from fcl_client import read_image_loop

        hdr1 = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        jpeg1 = b"\xff\xd8" + b"A" * (0x80000 - 2)
        jpeg2 = b"C" * 100 + b"\xff\xd9"
        sock = FakeSock([hdr1, jpeg1, jpeg2])
        page, meta = read_image_loop(sock, first=b"")
        self.assertEqual(page, jpeg1 + jpeg2)
        self.assertTrue(meta["complete"])

    def test_retries_next_header_after_short_reads_like_usbgetdata(self):

        """Linux USBGetData: short/timeout -> retry. Do not stop after one empty GetData(0x40)."""
        from fcl_client import read_image_loop

        hdr1 = bytearray(0x40)
        jpeg1 = b"\xff\xd8" + b"A" * 20
        struct.pack_into("<I", hdr1, 0, 0)
        struct.pack_into("<I", hdr1, 0x24, len(jpeg1))
        hdr2 = bytearray(0x40)
        jpeg2 = b"BB" + b"\xff\xd9"
        struct.pack_into("<I", hdr2, 0, 0x1005)
        struct.pack_into("<I", hdr2, 0x24, len(jpeg2))
        sock = TimeoutThenDataSock([bytes(hdr1), jpeg1], [bytes(hdr2), jpeg2], empty_reads=3)
        page, meta = read_image_loop(sock, first=b"")
        self.assertEqual(page, jpeg1 + jpeg2)
        self.assertTrue(meta["complete"])
        self.assertGreaterEqual(sock.timeouts, 3)



class SendGatedSock:
    """Deliver later chunks only after N sendalls. Empty recv otherwise."""

    def __init__(self, by_send: dict[int, list[bytes]]):
        self._by_send = {k: bytearray(b"".join(v)) for k, v in by_send.items()}
        self.sends = 0
        self.sent = bytearray()
        self._buf = bytearray()

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)
        self.sends += 1
        self._buf.extend(self._by_send.get(self.sends, b""))

    def recv(self, n: int) -> bytes:
        if not self._buf:
            raise socket.timeout
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def settimeout(self, _t: float) -> None:
        return None

    def close(self) -> None:
        return None

class TimeoutThenDataSock:
    """First delivers chunks, then socket.timeout N times, then more chunks."""

    def __init__(self, first: list[bytes], later: list[bytes], empty_reads: int):
        self._buf = bytearray(b"".join(first))
        self._later = bytearray(b"".join(later))
        self._empty_left = empty_reads
        self.timeouts = 0
        self.sent = bytearray()

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def recv(self, n: int) -> bytes:
        if self._buf:
            out = bytes(self._buf[:n])
            del self._buf[:n]
            return out
        if self._empty_left > 0:
            self._empty_left -= 1
            self.timeouts += 1
            raise socket.timeout
        if self._later:
            out = bytes(self._later[:n])
            del self._later[:n]
            return out
        return b""

    def settimeout(self, _t: float) -> None:
        return None

    def close(self) -> None:
        return None



class WindowsOfficialLoopTests(unittest.TestCase):
    """SPNetworkCOM ScanScanner: SendCommandNoData(0x28/4) then GetData(0x40)+GetData(n)."""

    def test_getdata_0x40_is_ack_plus_block_fields(self):
        from fcl_client import parse_blkimg_status

        ack = IDLE_ACK
        tail = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        hdr = ack + tail
        self.assertEqual(len(hdr), 0x40)
        info = parse_blkimg_status(hdr)
        self.assertTrue(info["complete"])
        self.assertEqual(info["last_err"], 0)
        self.assertEqual(info["payload_len"], 0x80000)

    def test_sendcommand_nodata_then_getdata_loop(self):
        from fcl_client import windows_read_page

        ack = IDLE_ACK
        tail = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        jpeg1 = b"\xff\xd8" + b"A" * (0x80000 - 2)
        end = bytearray(0x40)
        struct.pack_into("<I", end, 0, 0x1005)
        struct.pack_into("<I", end, 0x24, 6)
        jpeg2 = b"BB" + b"\xff\xd9"
        sock = FakeSock([ack + tail, jpeg1, bytes(end), jpeg2])
        page, meta = windows_read_page(sock)
        self.assertEqual(page, jpeg1 + jpeg2)
        self.assertTrue(meta["complete"])
        self.assertEqual(len(meta["headers"]), 2)
        self.assertEqual(meta["headers"][0][0x24:0x28], struct.pack("<I", 0x80000))

    def test_lan_32_byte_headers_read_second_block(self):
        """Live LAN: 32-byte header, 512K JPEG, then another 32-byte header.

        A 0x40-only GetData hangs after block 1. Accept 32-byte headers so
        the second block is read. Output must be >524288 and end with FFD9.
        Official ScanScanner sends 0x28/4 before each GetData.
        """
        from fcl_client import windows_read_page

        hdr1 = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        jpeg1 = b"\xff\xd8" + b"A" * (0x80000 - 2)
        hdr2 = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        jpeg2 = b"B" * (0x80000 - 2) + b"\xff\xd9"
        sock = FakeSock([hdr1, jpeg1, hdr2, jpeg2])
        page, meta = windows_read_page(sock, timeout_s=1.0, poll_s=0.0)
        self.assertGreater(len(page), 524288)
        self.assertTrue(page.endswith(b"\xff\xd9"))
        self.assertEqual(len(page), 0x100000)
        self.assertEqual(len(meta["headers"]), 2)
        self.assertEqual(len(meta["headers"][0]), 32)
        self.assertEqual(len(meta["headers"][1]), 32)
        self.assertEqual(sock.sent[4::16].count(0x28), 2)

    def test_second_block_arrives_only_after_second_28_4(self):
        """Wire case (b): scanner sends nothing until the next 0x28/4."""
        from fcl_client import windows_read_page

        hdr1 = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        jpeg1 = b"\xff\xd8" + b"A" * (0x80000 - 2)
        hdr2 = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        jpeg2 = b"B" * 100 + b"\xff\xd9"
        sock = SendGatedSock({
            1: [hdr1, jpeg1],
            2: [hdr2, jpeg2],
        })
        page, meta = windows_read_page(sock, timeout_s=1.0, poll_s=0.0)
        self.assertGreater(len(page), 524288)
        self.assertTrue(page.endswith(b"\xff\xd9"))
        self.assertEqual(len(meta["headers"]), 2)
        self.assertEqual(sock.sends, 2)

    def test_followup_page_uses_short_timeout_only_on_first_header(self):
        """Empty-feeder probe is short; once a header arrives, payload uses 30s."""
        from fcl_client import windows_read_page

        hdr = struct.pack("<II", 0x80000, 0x80000) + bytes(24)
        jpeg = b"\xff\xd8" + b"Z" * (0x80000 - 4) + b"\xff\xd9"
        sock = TimeoutThenDataSock([], [hdr, jpeg], empty_reads=2)
        page, meta = windows_read_page(
            sock, timeout_s=30.0, poll_s=0.0, first_header_timeout=1.0
        )
        self.assertTrue(page.startswith(b"\xff\xd8"))
        self.assertTrue(page.endswith(b"\xff\xd9"))
        self.assertEqual(len(page), 0x80000)

    def test_getdata_polls_woouldblock_then_reads(self):


        from fcl_client import windows_getdata

        payload = b"X" * 8
        sock = TimeoutThenDataSock([], [payload], empty_reads=3)
        got = windows_getdata(sock, 8, timeout_s=1.0, poll_s=0.0)
        # socket.timeout == WSAEWOULDBLOCK: retry. Then the payload arrives.
        self.assertEqual(got, payload)
        self.assertGreaterEqual(sock.timeouts, 3)


if __name__ == "__main__":
    unittest.main()
