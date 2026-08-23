#!/usr/bin/env python3
"""Failing tests for the local eSCL/AirScan shim."""
from __future__ import annotations

import http.client
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


JPEG = b"\xff\xd8" + b"X" * 1000 + b"\xff\xd9"


class EsclHttpTests(unittest.TestCase):
    def setUp(self):
        from escl_server import make_server

        self.jpeg = JPEG
        self.calls = []

        def fake_scan(host, port=16888, dpi=300, duplex=False, timeout=30.0):
            self.calls.append((host, port, dpi, duplex))
            return self.jpeg, {"complete": True, "headers": [b"\x05\x10\x00\x00"], "last_err": 0x1005}

        def fake_pages(host, port=16888, dpi=300, duplex=False, timeout=30.0, max_pages=50):
            jpeg, meta = fake_scan(host, port=port, dpi=dpi, duplex=duplex, timeout=timeout)
            return [(jpeg, meta)]

        self.patcher = patch("escl_server.scan_pages", fake_pages)
        self.patcher.start()
        self.httpd = make_server("127.0.0.1", 0, scanner_host="192.0.2.228", scanner_port=16888)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.patcher.stop()

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = dict(resp.getheaders())
        status = resp.status
        conn.close()
        return status, hdrs, data

    def test_capabilities_lists_verified_a4_300_color_adf(self):
        status, _, body = self._req("GET", "/eSCL/ScannerCapabilities")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("SP-1130N", text)
        self.assertIn("<scan:XResolution>300</scan:XResolution>", text)
        self.assertIn("RGB24", text)
        self.assertIn("image/jpeg", text)
        self.assertIn("Adf", text)
        self.assertNotIn("<scan:XResolution>200</scan:XResolution>", text)
        self.assertNotIn("600</scan:XResolution>", text)

    def test_status_idle(self):
        status, _, body = self._req("GET", "/eSCL/ScannerStatus")
        self.assertEqual(status, 200)
        self.assertIn(b"Idle", body)

    def test_post_scanjob_does_not_scan_until_nextdocument(self):
        settings = """<?xml version="1.0"?>
<scan:ScanSettings xmlns:scan="http://schemas.hp.com/imaging/escl/2011/05/03"
                   xmlns:pwg="http://www.pwg.org/schemas/2010/12/sm">
  <scan:XResolution>300</scan:XResolution>
  <scan:ColorMode>RGB24</scan:ColorMode>
  <pwg:DocumentFormat>image/jpeg</pwg:DocumentFormat>
</scan:ScanSettings>
"""
        status, headers, _ = self._req(
            "POST", "/eSCL/ScanJobs", body=settings.encode(),
            headers={"Content-Type": "text/xml"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(self.calls, [])
        loc = headers.get("Location") or headers.get("location")
        path = loc.split("://", 1)[-1]
        path = path[path.find("/eSCL"):]
        status, _, body = self._req("GET", "/eSCL/ScannerStatus")
        self.assertEqual(status, 200)
        self.assertIn(b"Processing", body)
        self.assertIn(b"JobUri", body)
        status, _, data = self._req("GET", path.rstrip("/") + "/NextDocument")
        self.assertEqual(status, 200)
        self.assertTrue(data.endswith(b"\xff\xd9"))
        self.assertEqual(self.calls, [("192.0.2.228", 16888, 300, False)])


    def test_nextdocument_returns_each_page_then_404(self):
        """One ScanJobs session yields every ADF page, then 404."""
        pages = [
            (b"\xff\xd8P1\xff\xd9", {"complete": True, "last_err": 0x1005, "headers": [b"\x05\x10\x00\x00"]}),
            (b"\xff\xd8P2\xff\xd9", {"complete": True, "last_err": 0x1005, "headers": [b"\x05\x10\x00\x00"]}),
            (b"\xff\xd8P3\xff\xd9", {"complete": True, "last_err": 0x1006, "headers": [b"\x06\x10\x00\x00"]}),
        ]
        self.page_seq = list(pages)

        def fake_pages(host, port=16888, dpi=300, duplex=False, timeout=30.0):
            self.calls.append(("pages", host, dpi))
            return list(pages)

        from unittest.mock import patch
        with patch("escl_server.scan_pages", fake_pages):
            status, headers, _ = self._req(
                "POST", "/eSCL/ScanJobs",
                body=b"<scan:ScanSettings xmlns:scan=\"http://schemas.hp.com/imaging/escl/2011/05/03\"><scan:XResolution>300</scan:XResolution><scan:ColorMode>RGB24</scan:ColorMode><pwg:DocumentFormat xmlns:pwg=\"http://www.pwg.org/schemas/2010/12/sm\">image/jpeg</pwg:DocumentFormat></scan:ScanSettings>",
                headers={"Content-Type": "text/xml"},
            )
            self.assertEqual(status, 201)
            loc = headers.get("Location") or headers.get("location")
            path = loc.split("://", 1)[-1]
            path = path[path.find("/eSCL"):].rstrip("/")
            got = []
            for _ in range(4):
                st, _, data = self._req("GET", path + "/NextDocument")
                got.append((st, data))
            self.assertEqual([g[0] for g in got], [200, 200, 200, 404])
            self.assertEqual([g[1] for g in got[:3]], [pages[0][0], pages[1][0], pages[2][0]])
            self.assertTrue(got[2][1].endswith(b"\xff\xd9"))

    def test_capabilities_advertise_adf_duplex_but_no_platen(self):
        status, _, body = self._req("GET", "/eSCL/ScannerCapabilities")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertNotIn("<scan:Platen>", text)
        self.assertIn("<scan:Adf>", text)
        # Verified on hardware: 4 sheets -> 8 images, so both input
        # sources must be advertised.
        self.assertIn("<scan:AdfSimplexInputCaps>", text)
        self.assertIn("<scan:AdfDuplexInputCaps>", text)

    def test_scanjob_returns_complete_jpeg_from_scan_page(self):
        settings = """<?xml version="1.0"?>
<scan:ScanSettings xmlns:scan="http://schemas.hp.com/imaging/escl/2011/05/03"
                   xmlns:pwg="http://www.pwg.org/schemas/2010/12/sm">
  <scan:XResolution>300</scan:XResolution>
  <scan:YResolution>300</scan:YResolution>
  <scan:ColorMode>RGB24</scan:ColorMode>
  <pwg:InputSource>Feeder</pwg:InputSource>
  <pwg:DocumentFormat>image/jpeg</pwg:DocumentFormat>
</scan:ScanSettings>
"""
        status, headers, _ = self._req(
            "POST", "/eSCL/ScanJobs", body=settings.encode(),
            headers={"Content-Type": "text/xml"},
        )
        self.assertEqual(status, 201)
        loc = headers.get("Location") or headers.get("location")
        self.assertTrue(loc and "/eSCL/ScanJobs/" in loc)
        path = loc.split("://", 1)[-1]
        path = path[path.find("/eSCL"):]
        status, headers, data = self._req("GET", path.rstrip("/") + "/NextDocument")
        self.assertEqual(status, 200)
        self.assertIn("image/jpeg", headers.get("Content-Type", headers.get("content-type", "")))
        self.assertTrue(data.startswith(b"\xff\xd8"))
        self.assertTrue(data.endswith(b"\xff\xd9"))
        self.assertEqual(self.calls, [("192.0.2.228", 16888, 300, False)])
        status, _, _ = self._req("GET", path.rstrip("/") + "/NextDocument")
        self.assertEqual(status, 404)


class ConfigTests(unittest.TestCase):
    def test_load_config_reads_host_port(self):
        from escl_server import load_config
        import tempfile, os
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("host=10.0.0.9\nport=16888\nhttp_port=9401\n")
            name = fh.name
        try:
            cfg = load_config(name)
        finally:
            os.unlink(name)
        self.assertEqual(cfg["host"], "10.0.0.9")
        self.assertEqual(cfg["port"], 16888)
        self.assertEqual(cfg["http_port"], 9401)


class HostConfigTests(unittest.TestCase):
    def test_load_config_empty_host_is_not_this_lan(self):
        from escl_server import load_config
        import tempfile, os
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("host=\nport=16888\nhttp_port=9400\n")
            name = fh.name
        try:
            cfg = load_config(name)
        finally:
            os.unlink(name)
        self.assertEqual(cfg["host"], "")
        self.assertNotEqual(cfg["host"], "192.0.2.228")

    def test_load_config_missing_file_has_no_baked_host(self):
        from escl_server import load_config
        cfg = load_config("/tmp/sp1130n-missing-scanner.conf")
        self.assertEqual(cfg["host"], "")

    def test_require_scanner_host_fails_loudly_when_nothing_found(self):
        """Empty host + nothing on the network must raise, not guess."""
        import escl_server
        from escl_server import ConfigError, require_scanner_host
        from unittest.mock import patch
        with patch.object(escl_server, "_autodiscover", lambda port: []):
            with self.assertRaises(ConfigError) as ctx:
                require_scanner_host({"host": "", "port": 16888})
        self.assertIn("scanner.conf", str(ctx.exception))

    def test_require_scanner_host_autodiscovers_single_scanner(self):
        """A distributed package must find the scanner without hand editing."""
        import escl_server
        from escl_server import require_scanner_host
        from unittest.mock import patch
        with patch.object(escl_server, "_autodiscover", lambda port: ["192.0.2.228"]):
            self.assertEqual(
                require_scanner_host({"host": "", "port": 16888}), "192.0.2.228"
            )

    def test_require_scanner_host_refuses_ambiguous_result(self):
        import escl_server
        from escl_server import ConfigError, require_scanner_host
        from unittest.mock import patch
        with patch.object(escl_server, "_autodiscover", lambda port: ["10.0.0.1", "10.0.0.2"]):
            with self.assertRaises(ConfigError):
                require_scanner_host({"host": "", "port": 16888})

    def test_main_exits_before_listen_when_host_empty(self):
        import escl_server
        from escl_server import main
        from unittest.mock import patch
        import tempfile, os
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("host=\nport=16888\nhttp_port=0\n")
            name = fh.name
        try:
            # No scanner anywhere: main must give up rather than hang.
            with patch.object(escl_server, "_autodiscover", lambda port: []), \
                 patch.object(escl_server, "_resolve_host_with_retry",
                              lambda h, p, c, attempts=1, delay=0: ""):
                rc = main(["--config", name, "--no-mdns", "--bind", "127.0.0.1"])
        finally:
            os.unlink(name)
        self.assertEqual(rc, 2)


class DiscoverTests(unittest.TestCase):
    def test_local_prefixes_from_ipv4_addrs(self):
        from discover import prefixes_from_addrs
        prefs = prefixes_from_addrs(["192.0.2.10", "10.0.0.5", "127.0.0.1"])
        self.assertEqual(prefs, ["192.0.2", "10.0.0"])

    def test_discover_returns_only_open_16888(self):
        from discover import discover
        def fake_probe(host, port, timeout):
            return host == "198.51.100.77" and port == 16888
        found = discover(prefixes=["198.51.100"], probe_fn=fake_probe, timeout=0.01)
        self.assertEqual(found, ["198.51.100.77"])

    def test_choose_host_picks_single_discovery(self):
        from discover import choose_host
        host, reason = choose_host(configured="", discovered=["10.1.2.3"])
        self.assertEqual(host, "10.1.2.3")
        self.assertEqual(reason, "discovered")

    def test_choose_host_keeps_configured(self):
        from discover import choose_host
        host, reason = choose_host(configured="10.1.2.3", discovered=["10.9.9.9"])
        self.assertEqual(host, "10.1.2.3")
        self.assertEqual(reason, "configured")


class PortAndMdnsTests(unittest.TestCase):
    def test_advertise_mdns_is_adf_duplex(self):
        from escl_server import advertise_mdns
        from unittest.mock import patch

        with patch("escl_server.subprocess.Popen") as popen:
            advertise_mdns("Ricoh SP-1130N", 9400, "f81d4fae-7dec-11d0-a765-00a0c91e6bf6")
        args = popen.call_args[0][0]
        self.assertIn("is=adf", args)
        self.assertNotIn("is=platen,adf", args)
        # Verified on hardware: this unit always feeds both sides, so the
        # advertisement must not claim simplex-only.
        self.assertIn("duplex=T", args)

    def test_main_exits_when_http_port_in_use(self):
        import escl_server
        from escl_server import main
        import tempfile, os
        from unittest.mock import patch
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("host=192.0.2.228\nport=16888\nhttp_port=9400\n")
            name = fh.name
        try:
            # Do not touch the real network from a unit test.
            with patch("escl_server.port_in_use", return_value=True), \
                 patch.object(escl_server, "_resolve_host_with_retry",
                              lambda h, p, c, attempts=1, delay=0: "192.0.2.228"):
                rc = main(["--config", name, "--no-mdns", "--bind", "127.0.0.1"])
        finally:
            os.unlink(name)
        self.assertEqual(rc, 3)


if __name__ == "__main__":
    unittest.main()
