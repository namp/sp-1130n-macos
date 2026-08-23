#!/usr/bin/env python3
"""Failing tests for the LAN scan job wrapper.

The proven FCL sequence must stay intact:
  0x2a/9/4/0x104, 0x14/5, 0x14/4, then per-block 0x28/4 + GetData.
"""
from __future__ import annotations

import socket
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fcl_client import a4_scan_param_ext, fcl_header  # noqa: E402
from scan_job import ScanError, scan_pages  # noqa: E402


class RecordingSock:
    def __init__(self):
        self.sent = bytearray()
        self.closed = False
        self._buf = bytearray()

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def recv(self, n: int) -> bytes:
        if not self._buf:
            raise socket.timeout
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def settimeout(self, _t: float) -> None:
        return None

    def setsockopt(self, *args, **kwargs) -> None:
        return None

    def connect(self, _addr) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class ScanJobSequenceTests(unittest.TestCase):
    def test_scan_page_sends_official_prepare_then_per_block_28_4(self):
        from scan_job import scan_page

        jpeg1 = b"\xff\xd8" + b"A" * (0x80000 - 2)
        jpeg2 = b"B" * 50 + b"\xff\xd9"
        hdr1 = bytearray(0x40)
        struct.pack_into("<I", hdr1, 0x20, 0x80000)
        struct.pack_into("<I", hdr1, 0x24, len(jpeg1))
        struct.pack_into("<I", hdr1, 0x14, 2480)
        struct.pack_into("<I", hdr1, 0x10, 3508)
        hdr2 = bytearray(0x40)
        struct.pack_into("<I", hdr2, 0, 0x1005)
        struct.pack_into("<I", hdr2, 0x24, len(jpeg2))
        idle = bytes.fromhex(
            "0000000000000004020000c50000040000000000000000000000000000000000"
        )
        nvram = bytearray(0x120)
        nvram[25:35] = b"TEST000001"

        sent_cmds: list[bytes] = []
        replies = {
            (0x12, 0x02): idle,
            (0x28, 0x10): idle + bytes(nvram),
            (0x2A, 0x09): idle,
            (0x14, 0x05): idle,
            (0x14, 0x04): idle,
        }
        page_chunks = [bytes(hdr1), jpeg1, bytes(hdr2), jpeg2]
        page_buf = bytearray()
        page_started = {"n": 0}

        class FakeDev:
            def __init__(self, host, port=16888, timeout=3.0):
                self.host = host
                self.port = port
                self.timeout = timeout
                self.sock = RecordingSock()

            def connect(self):
                self.sock = RecordingSock()

            def close(self):
                if self.sock:
                    self.sock.close()

            def inquiry_status(self):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle)

            def nvram(self):
                return bytes(nvram)

            def write_scan_param(self, payload: bytes):
                from fcl_client import DeviceStatus
                sent_cmds.append(("param", payload))
                return DeviceStatus(idle)

            def command(self, opcode, sub=0, word=0, length=0, payload=b"", read_after=0):
                from fcl_client import DeviceStatus
                sent_cmds.append((opcode, sub, word, length, payload))
                raw = replies[(opcode, sub)]
                return DeviceStatus(raw[:32]), raw[32:]

        def fake_windows_read_page(sock, timeout_s=30.0, poll_s=0.1, **kwargs):
            start = fcl_header(0x28, sub=0x04)
            sock.sendall(start)
            sock.sendall(start)
            return jpeg1 + jpeg2, {
                "complete": True,
                "headers": [bytes(hdr1), bytes(hdr2)],
                "payload_len": len(jpeg2),
                "last_err": 0x1005,
            }

        with patch("scan_job.SP1130N", FakeDev), patch(
            "scan_job.windows_read_page", fake_windows_read_page
        ):
            page, meta = scan_page("192.0.2.228", dpi=300, duplex=False)

        self.assertTrue(page.startswith(b"\xff\xd8"))
        self.assertTrue(page.endswith(b"\xff\xd9"))
        self.assertGreater(len(page), 524288)
        self.assertEqual(meta["headers"][-1][:4], struct.pack("<I", 0x1005))
        opcodes = [c[:2] for c in sent_cmds if isinstance(c, tuple) and isinstance(c[0], int)]
        self.assertEqual(opcodes, [(0x14, 5), (0x14, 4)])
        self.assertEqual(sent_cmds[0][0], "param")
        self.assertEqual(len(sent_cmds[0][1]), 0x104)
        self.assertEqual(sent_cmds[0][1], a4_scan_param_ext(300, False))
        self.assertNotIn((0x14, 6), opcodes)



class ScanPagesTests(unittest.TestCase):
    def test_scan_pages_continues_after_0x1005_stops_on_0x1006(self):
        from scan_job import scan_pages
        from unittest.mock import patch

        jpeg1 = b"\xff\xd8" + b"A" * 100 + b"\xff\xd9"
        jpeg2 = b"\xff\xd8" + b"B" * 100 + b"\xff\xd9"
        jpeg3 = b"\xff\xd8" + b"C" * 100 + b"\xff\xd9"
        pages_out = [
            (jpeg1, {"complete": True, "headers": [b"\x05\x10\x00\x00"], "last_err": 0x1005}),
            (jpeg2, {"complete": True, "headers": [b"\x05\x10\x00\x00"], "last_err": 0x1005}),
            (jpeg3, {"complete": True, "headers": [b"\x06\x10\x00\x00"], "last_err": 0x1006}),
        ]
        calls = {"n": 0}

        def fake_read(sock, timeout_s=30.0, poll_s=0.1, **kwargs):
            i = calls["n"]
            calls["n"] += 1
            return pages_out[i]

        idle = bytes.fromhex(
            "0000000000000004020000c50000040000000000000000000000000000000000"
        )

        class FakeDev:
            def __init__(self, host, port=16888, timeout=3.0):
                self.host = host
                self.port = port
                self.timeout = timeout
                self.sock = RecordingSock()
                self.closed = 0

            def connect(self):
                self.sock = RecordingSock()

            def close(self):
                self.closed += 1
                if self.sock:
                    self.sock.close()

            def inquiry_status(self):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle)

            def write_scan_param(self, payload):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle)

            def command(self, opcode, sub=0, word=0, length=0, payload=b"", read_after=0):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle), b""

        with patch("scan_job.SP1130N", FakeDev), patch(
            "scan_job.windows_read_page", fake_read
        ):
            pages = scan_pages("192.0.2.228", dpi=300)
        self.assertEqual(len(pages), 3)
        self.assertEqual([p["last_err"] for _, p in pages], [0x1005, 0x1005, 0x1006])
        self.assertEqual(calls["n"], 3)
        self.assertTrue(all(j.startswith(b"\xff\xd8") and j.endswith(b"\xff\xd9") for j, _ in pages))

    def test_prepare_refuses_start_when_14_4_is_short(self):
        """Do not send 0x28/4 if 14/4 never ACKs. That path yielded page=1 bytes=0."""
        from scan_job import scan_pages, ScanError
        from unittest.mock import patch
        from fcl_client import DeviceStatus

        idle = bytes.fromhex(
            "0000000000000004020000c50000040000000000000000000000000000000000"
        )
        reads = {"n": 0}

        def fake_read(sock, timeout_s=30.0, poll_s=0.1, **kwargs):
            reads["n"] += 1
            return b"", {"complete": False, "headers": [], "last_err": -1}

        class FakeDev:
            def __init__(self, host, port=16888, timeout=3.0):
                self.host = host
                self.timeout = timeout
                self.sock = RecordingSock()

            def connect(self):
                self.sock = RecordingSock()

            def close(self):
                if self.sock:
                    self.sock.close()

            def inquiry_status(self):
                return DeviceStatus(idle)

            def write_scan_param(self, payload):
                return DeviceStatus(idle)

            def command(self, opcode, sub=0, word=0, length=0, payload=b"", read_after=0):
                if opcode == 0x14 and sub == 4:
                    return DeviceStatus(b""), b""
                return DeviceStatus(idle), b""

        with patch("scan_job.SP1130N", FakeDev), patch(
            "scan_job.windows_read_page", fake_read
        ):
            with self.assertRaises(ScanError) as ctx:
                scan_pages("192.0.2.228")
        self.assertIn("14/4 short", str(ctx.exception))
        self.assertEqual(reads["n"], 0)

    def test_scan_pages_reuses_one_image_socket(self):

        """ADF pages stay on one TCP connection; only prepare uses fresh sockets."""
        from scan_job import scan_pages
        from unittest.mock import patch

        socks = []
        jpeg = b"\xff\xd8X\xff\xd9"
        seq = [
            (jpeg, {"complete": True, "headers": [b"\x05\x10\x00\x00"], "last_err": 0x1005}),
            (jpeg, {"complete": True, "headers": [b"\x06\x10\x00\x00"], "last_err": 0x1006}),
        ]
        n = {"i": 0}

        def fake_read(sock, timeout_s=30.0, poll_s=0.1, **kwargs):
            socks.append(sock)
            i = n["i"]; n["i"] += 1
            return seq[i]

        idle = bytes.fromhex(
            "0000000000000004020000c50000040000000000000000000000000000000000"
        )

        class FakeDev:
            def __init__(self, host, port=16888, timeout=3.0):
                self.host = host
                self.timeout = timeout
                self.sock = None
                self.connects = 0

            def connect(self):
                self.connects += 1
                self.sock = RecordingSock()

            def close(self):
                if self.sock:
                    self.sock.close()

            def inquiry_status(self):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle)

            def write_scan_param(self, payload):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle)

            def command(self, opcode, sub=0, word=0, length=0, payload=b"", read_after=0):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle), b""

        with patch("scan_job.SP1130N", FakeDev), patch(
            "scan_job.windows_read_page", fake_read
        ):
            pages = scan_pages("192.0.2.228")
        self.assertEqual(len(pages), 2)
        self.assertIs(socks[0], socks[1])

    def test_scan_pages_stops_if_next_page_has_no_jpeg(self):

        """Single-sheet jobs on this unit end 0x1005. Next 0x28/4 yields nothing."""
        from scan_job import scan_pages
        from unittest.mock import patch

        jpeg1 = b"\xff\xd8" + b"A" * 100 + b"\xff\xd9"
        seq = [
            (jpeg1, {"complete": True, "headers": [b"\x05\x10\x00\x00"], "last_err": 0x1005}),
            (b"", {"complete": False, "headers": [], "last_err": -1}),
        ]
        n = {"i": 0}

        def fake_read(sock, timeout_s=30.0, poll_s=0.1, **kwargs):
            i = n["i"]
            n["i"] += 1
            return seq[i]

        idle = bytes.fromhex(
            "0000000000000004020000c50000040000000000000000000000000000000000"
        )

        class FakeDev:
            def __init__(self, host, port=16888, timeout=3.0):
                self.host = host
                self.sock = RecordingSock()
                self.timeout = timeout

            def connect(self):
                self.sock = RecordingSock()

            def close(self):
                if self.sock:
                    self.sock.close()

            def inquiry_status(self):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle)

            def write_scan_param(self, payload):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle)

            def command(self, opcode, sub=0, word=0, length=0, payload=b"", read_after=0):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle), b""

        with patch("scan_job.SP1130N", FakeDev), patch(
            "scan_job.windows_read_page", fake_read
        ):
            pages = scan_pages("192.0.2.228")
        self.assertEqual(len(pages), 1)
        self.assertEqual(pages[0][1]["last_err"], 0x1005)
        self.assertEqual(n["i"], 2)

    def test_scan_pages_does_not_probe_after_0x1006(self):
        """Last sheet 0x1006 means feeder empty. Do not send another 0x28/4."""
        from scan_job import scan_pages
        from unittest.mock import patch

        jpeg = b"\xff\xd8" + b"C" * 100 + b"\xff\xd9"
        calls = {"n": 0, "timeouts": []}

        def fake_read(sock, timeout_s=30.0, poll_s=0.1, **kwargs):
            calls["n"] += 1
            calls["timeouts"].append(kwargs.get("first_header_timeout"))
            return jpeg, {"complete": True, "headers": [b"\x06\x10\x00\x00"], "last_err": 0x1006}

        idle = bytes.fromhex(
            "0000000000000004020000c50000040000000000000000000000000000000000"
        )

        class FakeDev:
            def __init__(self, host, port=16888, timeout=3.0):
                self.host = host
                self.sock = RecordingSock()
                self.timeout = timeout

            def connect(self):
                self.sock = RecordingSock()

            def close(self):
                if self.sock:
                    self.sock.close()

            def inquiry_status(self):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle)

            def write_scan_param(self, payload):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle)

            def command(self, opcode, sub=0, word=0, length=0, payload=b"", read_after=0):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle), b""

        with patch("scan_job.SP1130N", FakeDev), patch(
            "scan_job.windows_read_page", fake_read
        ):
            pages = scan_pages("192.0.2.228")
        self.assertEqual(len(pages), 1)
        self.assertEqual(pages[0][1]["last_err"], 0x1006)
        self.assertEqual(calls["n"], 1)
        self.assertEqual(calls["timeouts"], [None])


class EndOfBatchAndDuplexTests(unittest.TestCase):
    """Hardware-observed behaviour: no 0x1006, socket close ends a batch."""

    def _fake_dev(self):
        idle = b"\x00" * 32

        class FakeSock:
            def close(self):
                return None

        class FakeDev:
            def __init__(self, host, port=16888):
                self.sock = FakeSock()
                self.timeout = 30.0

            def connect(self):
                self.sock = FakeSock()
                return None

            def close(self):
                return None

            def inquiry_status(self):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle)

            def write_scan_param(self, payload):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle)

            def command(self, opcode, sub=0, word=0, length=0, payload=b"", read_after=0):
                from fcl_client import DeviceStatus
                return DeviceStatus(idle), b""

        return FakeDev

    def test_broken_pipe_keeps_already_scanned_pages(self):
        """The scanner closes the socket to end a batch.

        Letting BrokenPipeError propagate discarded every page of a good
        8-page job. Pages already read must survive.
        """
        jpeg = b"\xff\xd8body\xff\xd9"
        seq = [
            (jpeg, {"complete": True, "last_err": 0x1005, "side": 0}),
            (jpeg, {"complete": True, "last_err": 0x1005, "side": 1}),
        ]

        def fake_read(sock, timeout_s=30.0, poll_s=0.1, first_header_timeout=None):
            if seq:
                return seq.pop(0)
            raise BrokenPipeError(32, "Broken pipe")

        with patch("scan_job.SP1130N", self._fake_dev()), patch(
            "scan_job.windows_read_page", fake_read
        ):
            pages = scan_pages("192.0.2.228", duplex=True)
        self.assertEqual(len(pages), 2)

    def test_broken_pipe_with_no_pages_still_raises(self):
        def fake_read(sock, timeout_s=30.0, poll_s=0.1, first_header_timeout=None):
            raise BrokenPipeError(32, "Broken pipe")

        with patch("scan_job.SP1130N", self._fake_dev()), patch(
            "scan_job.windows_read_page", fake_read
        ):
            with self.assertRaises(ScanError):
                scan_pages("192.0.2.228")

    def test_simplex_drops_back_sides(self):
        """The ADF always feeds both sides; simplex filters side==1."""
        jpeg = b"\xff\xd8body\xff\xd9"
        seq = [
            (jpeg, {"complete": True, "last_err": 0x1005, "side": 0}),
            (jpeg, {"complete": True, "last_err": 0x1005, "side": 1}),
            (jpeg, {"complete": True, "last_err": 0x1005, "side": 0}),
            (jpeg, {"complete": True, "last_err": 0x1005, "side": 1}),
        ]

        def fake_read(sock, timeout_s=30.0, poll_s=0.1, first_header_timeout=None):
            if seq:
                return seq.pop(0)
            raise BrokenPipeError(32, "Broken pipe")

        with patch("scan_job.SP1130N", self._fake_dev()), patch(
            "scan_job.windows_read_page", fake_read
        ):
            simplex = scan_pages("192.0.2.228", duplex=False)
        self.assertEqual(len(simplex), 2)
        self.assertTrue(all(m.get("side") == 0 for _, m in simplex))


if __name__ == "__main__":
    unittest.main()
