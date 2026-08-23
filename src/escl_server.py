#!/usr/bin/env python3
"""Local eSCL/AirScan front-end for the proven SP-1130N LAN FCL client.

Does not speak FCL itself. Scan jobs call scan_job.scan_pages().
"""
from __future__ import annotations

import argparse
import socket
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from xml.etree import ElementTree as ET

from scan_job import ScanError, scan_pages

NS_SCAN = "http://schemas.hp.com/imaging/escl/2011/05/03"
NS_PWG = "http://www.pwg.org/schemas/2010/12/sm"
ET.register_namespace("scan", NS_SCAN)
ET.register_namespace("pwg", NS_PWG)

DEFAULT_CONFIG = Path("/Library/Application Support/sp1130n-escl/scanner.conf")
DEFAULT_HOST = ""
DEFAULT_PORT = 16888
DEFAULT_HTTP_PORT = 9400
DEFAULT_NAME = "Ricoh SP-1130N"
# Placeholder only. postinstall replaces this per machine; two hosts sharing
# one UUID are collapsed into a single device by macOS.
DEFAULT_UUID = "f81d4fae-7dec-11d0-a765-00a0c91e6bf6"


class ConfigError(RuntimeError):
    pass


def load_config(path: str | Path) -> dict:
    cfg = {
        "host": DEFAULT_HOST,
        "port": DEFAULT_PORT,
        "http_port": DEFAULT_HTTP_PORT,
        "name": DEFAULT_NAME,
        "uuid": DEFAULT_UUID,
    }
    p = Path(path)
    if not p.is_file():
        return cfg
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key in ("port", "http_port"):
            cfg[key] = int(val)
        else:
            cfg[key] = val
    return cfg


def require_scanner_host(cfg: dict) -> str:
    host = str(cfg.get("host") or "").strip()
    port = int(cfg.get("port") or DEFAULT_PORT)
    if host and _reachable(host, port):
        return host
    # A distributable package cannot assume the installer found the
    # scanner: the install-time sweep runs once, on one network, and a
    # laptop may be installed elsewhere or offline at that moment. Sweep
    # at RUNTIME instead, and persist whatever we find.
    found = _autodiscover(port)
    if len(found) == 1:
        return found[0]
    if len(found) > 1:
        raise ConfigError(
            "multiple TCP/%d listeners found: %s. Set host= in scanner.conf "
            "to the SP-1130N." % (port, ", ".join(found))
        )
    if host:
        raise ConfigError(
            "configured scanner %s is not reachable on TCP/%d, and no other "
            "SP-1130N was found on this network." % (host, port)
        )
    raise ConfigError(
        "no SP-1130N found on TCP/%d on this network. Set host= in "
        "scanner.conf once the scanner is reachable." % port
    )


def _reachable(host: str, port: int, timeout: float = 2.0) -> bool:
    # Two attempts: one lost SYN on a lossy Wi-Fi link must not demote a
    # perfectly good configured address into a full subnet sweep.
    for _ in range(2):
        try:
            with socket.create_connection((host, port), timeout):
                return True
        except OSError:
            pass
    return False


def _autodiscover(port: int) -> list[str]:
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from discover import discover as _sweep
    except Exception:
        return []
    try:
        return _sweep(port=port)
    except Exception:
        return []


def persist_host(config_path: str | Path, host: str) -> bool:
    """Write a discovered host back to scanner.conf so later boots are fast."""
    p = Path(config_path)
    try:
        if p.is_file():
            lines = p.read_text(encoding="utf-8").splitlines()
        else:
            lines = []
        out, done = [], False
        for line in lines:
            if line.strip().startswith("host="):
                out.append("host=%s" % host)
                done = True
            else:
                out.append(line)
        if not done:
            out.append("host=%s" % host)
        p.write_text("\n".join(out) + "\n", encoding="utf-8")
        return True
    except OSError:
        return False


def _resolve_host_with_retry(host: str, port: int, config_path: str,
                             attempts: int = 30, delay: float = 10.0) -> str:
    """Find the scanner, tolerating a network that is not up yet."""
    for attempt in range(attempts):
        try:
            resolved = require_scanner_host({"host": host, "port": port})
        except ConfigError as exc:
            if attempt == 0:
                print("%s waiting for network/scanner..." % exc, file=sys.stderr)
            time.sleep(delay)
            continue
        if resolved != host:
            if persist_host(config_path, resolved):
                print("discovered scanner at %s; saved to %s"
                      % (resolved, config_path), file=sys.stderr)
        return resolved
    print("giving up: no SP-1130N on TCP/%d after %d attempts"
          % (port, attempts), file=sys.stderr)
    return ""


def capabilities_xml(name: str = DEFAULT_NAME, uuid_str: str = DEFAULT_UUID) -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<scan:ScannerCapabilities xmlns:scan="{NS_SCAN}" xmlns:pwg="{NS_PWG}">
  <pwg:Version>2.63</pwg:Version>
  <pwg:MakeAndModel>{name}</pwg:MakeAndModel>
  <scan:UUID>{uuid_str}</scan:UUID>
  <scan:Adf>
    <scan:AdfSimplexInputCaps>
      <scan:MinWidth>1</scan:MinWidth>
      <scan:MaxWidth>9920</scan:MaxWidth>
      <scan:MinHeight>1</scan:MinHeight>
      <scan:MaxHeight>14032</scan:MaxHeight>
      <scan:MaxScanRegions>1</scan:MaxScanRegions>
      <scan:SettingProfiles>
        <scan:SettingProfile>
          <scan:ColorModes>
            <scan:ColorMode>RGB24</scan:ColorMode>
          </scan:ColorModes>
          <scan:DocumentFormats>
            <pwg:DocumentFormat>image/jpeg</pwg:DocumentFormat>
            <scan:DocumentFormatExt>image/jpeg</scan:DocumentFormatExt>
          </scan:DocumentFormats>
          <scan:SupportedResolutions>
            <scan:DiscreteResolutions>
              <scan:DiscreteResolution>
                <scan:XResolution>300</scan:XResolution>
                <scan:YResolution>300</scan:YResolution>
              </scan:DiscreteResolution>
            </scan:DiscreteResolutions>
          </scan:SupportedResolutions>
          <scan:ColorSpaces>
            <scan:ColorSpace>sRGB</scan:ColorSpace>
          </scan:ColorSpaces>
        </scan:SettingProfile>
      </scan:SettingProfiles>
      <scan:SupportedIntents>
        <scan:Intent>Document</scan:Intent>
        <scan:Intent>TextAndGraphic</scan:Intent>
      </scan:SupportedIntents>
      <scan:MaxOpticalXResolution>300</scan:MaxOpticalXResolution>
      <scan:MaxOpticalYResolution>300</scan:MaxOpticalYResolution>
    </scan:AdfSimplexInputCaps>
    <scan:AdfDuplexInputCaps>
      <scan:MinWidth>1</scan:MinWidth>
      <scan:MaxWidth>9920</scan:MaxWidth>
      <scan:MinHeight>1</scan:MinHeight>
      <scan:MaxHeight>14032</scan:MaxHeight>
      <scan:MaxScanRegions>1</scan:MaxScanRegions>
      <scan:SettingProfiles>
        <scan:SettingProfile>
          <scan:ColorModes>
            <scan:ColorMode>RGB24</scan:ColorMode>
          </scan:ColorModes>
          <scan:DocumentFormats>
            <pwg:DocumentFormat>image/jpeg</pwg:DocumentFormat>
            <scan:DocumentFormatExt>image/jpeg</scan:DocumentFormatExt>
          </scan:DocumentFormats>
          <scan:SupportedResolutions>
            <scan:DiscreteResolutions>
              <scan:DiscreteResolution>
                <scan:XResolution>300</scan:XResolution>
                <scan:YResolution>300</scan:YResolution>
              </scan:DiscreteResolution>
            </scan:DiscreteResolutions>
          </scan:SupportedResolutions>
          <scan:ColorSpaces>
            <scan:ColorSpace>sRGB</scan:ColorSpace>
          </scan:ColorSpaces>
        </scan:SettingProfile>
      </scan:SettingProfiles>
      <scan:SupportedIntents>
        <scan:Intent>Document</scan:Intent>
        <scan:Intent>TextAndGraphic</scan:Intent>
      </scan:SupportedIntents>
      <scan:MaxOpticalXResolution>300</scan:MaxOpticalXResolution>
      <scan:MaxOpticalYResolution>300</scan:MaxOpticalYResolution>
    </scan:AdfDuplexInputCaps>
    <scan:FeederCapacity>50</scan:FeederCapacity>
    <scan:AdfOptions>
      <scan:AdfOption>DetectPaperLoaded</scan:AdfOption>
    </scan:AdfOptions>
  </scan:Adf>
</scan:ScannerCapabilities>
""".encode("utf-8")


def status_xml(state: str = "Idle", job_uri: str | None = None) -> bytes:
    jobs = ""
    if job_uri:
        jobs = f"""
  <scan:Jobs>
    <scan:JobInfo>
      <pwg:JobUri>{job_uri}</pwg:JobUri>
      <pwg:JobState>Processing</pwg:JobState>
    </scan:JobInfo>
  </scan:Jobs>"""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<scan:ScannerStatus xmlns:scan="{NS_SCAN}" xmlns:pwg="{NS_PWG}">
  <pwg:Version>2.63</pwg:Version>
  <pwg:State>{state}</pwg:State>
  <pwg:StateReasons>
    <pwg:StateReason>None</pwg:StateReason>
  </pwg:StateReasons>
  <scan:AdfState>ScannerAdfLoaded</scan:AdfState>{jobs}
</scan:ScannerStatus>
""".encode("utf-8")


def parse_scan_settings(body: bytes) -> dict:
    out = {"dpi": 300, "duplex": False, "fmt": "image/jpeg"}
    if not body:
        return out
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return out
    tags = {}
    for el in root.iter():
        tags[el.tag.split("}", 1)[-1]] = (el.text or "").strip()
    if tags.get("XResolution"):
        out["dpi"] = int(tags["XResolution"])
    # Clients request both sides via InputSource=AdfDuplex, or via the
    # explicit Duplex flag. Without this the server silently scanned
    # simplex no matter what the client asked for.
    source = tags.get("InputSource", "")
    if source.lower() == "adfduplex":
        out["duplex"] = True
    dup = tags.get("Duplex", "")
    if dup.lower() in ("true", "1", "yes"):
        out["duplex"] = True
    color = tags.get("ColorMode")
    if color and color not in ("RGB24", "Color", "RGB", "24"):
        raise ScanError("unverified color %s" % color)
    fmt = tags.get("DocumentFormat") or tags.get("DocumentFormatExt") or ""
    if fmt:
        out["fmt"] = "image/jpeg" if "jpeg" in fmt.lower() or fmt.endswith("jpg") else fmt
    if not fmt:
        out["fmt"] = "image/jpeg"
    return out


class EsclState:
    def __init__(self, scanner_host: str, scanner_port: int, name: str = DEFAULT_NAME,
                 uuid_str: str = DEFAULT_UUID):
        self.scanner_host = scanner_host
        self.scanner_port = scanner_port
        self.name = name
        # Must be unique per machine or macOS merges two hosts into one device.
        self.uuid = uuid_str
        self.lock = threading.Lock()
        self.jobs: dict[str, dict] = {}
        self.state = "Idle"


class EsclHandler(BaseHTTPRequestHandler):
    server_version = "sp1130n-escl/1.0"

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        path = urlparse(self.path).path.rstrip("/") or "/"
        st: EsclState = self.server.state  # type: ignore[attr-defined]
        if path in ("/eSCL/ScannerCapabilities", "/ScannerCapabilities"):
            self._send(200, capabilities_xml(st.name, st.uuid), "text/xml")
            return
        if path in ("/eSCL/ScannerStatus", "/ScannerStatus"):
            job_uri = None
            with st.lock:
                for jid, job in st.jobs.items():
                    if not job.get("consumed"):
                        job_uri = f"/eSCL/ScanJobs/{jid}"
                        break
            self._send(200, status_xml(st.state, job_uri), "text/xml")
            return
        if path.endswith("/NextDocument"):
            job_id = path.split("/")[-2]
            with st.lock:
                job = st.jobs.get(job_id)
                if not job:
                    self._send(404, b"no document", "text/plain")
                    return
                pages = job.get("pages")
                if pages is None:
                    settings = job["settings"]
                else:
                    settings = None
            if settings is not None:
                try:
                    sys.stderr.write("NextDocument settings=%r\n" % (settings,))
                    sys.stderr.flush()
                    pages = scan_pages(
                        st.scanner_host,
                        port=st.scanner_port,
                        dpi=settings["dpi"],
                        duplex=settings["duplex"],
                    )
                except Exception as exc:
                    sys.stderr.write("NextDocument failed: %s\n" % (exc,))
                    sys.stderr.flush()
                    with st.lock:
                        st.state = "Idle"
                        st.jobs.pop(job_id, None)
                    self._send(503, str(exc).encode(), "text/plain")
                    return
                with st.lock:
                    job = st.jobs.get(job_id)
                    if not job:
                        self._send(404, b"job gone", "text/plain")
                        return
                    job["pages"] = list(pages)
                    job["page_i"] = 0
            with st.lock:
                job = st.jobs.get(job_id)
                if not job:
                    self._send(404, b"job gone", "text/plain")
                    return
                pages = job.get("pages") or []
                i = int(job.get("page_i") or 0)
                if i >= len(pages):
                    st.state = "Idle"
                    # Retire the job. Without this it stays in
                    # ScannerStatus as JobState=Processing forever, and
                    # clients think the scanner is still busy.
                    job["consumed"] = True
                    self._send(404, b"no document", "text/plain")
                    return
                jpeg, meta = pages[i]
                job["page_i"] = i + 1
                job["meta"] = meta
                if job["page_i"] >= len(pages):
                    st.state = "Idle"
                    job["consumed"] = True
            self._send(200, jpeg, "image/jpeg")
            return
        self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:
        path = urlparse(self.path).path.rstrip("/") or "/"
        st: EsclState = self.server.state  # type: ignore[attr-defined]
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        if path not in ("/eSCL/ScanJobs", "/ScanJobs"):
            self._send(404, b"not found", "text/plain")
            return
        try:
            sys.stderr.write("ScanJobs body=%r\n" % (body[:2000],))
            sys.stderr.flush()
            settings = parse_scan_settings(body)
            if settings["dpi"] != 300:
                raise ScanError(f"unverified dpi {settings['dpi']}")
            if settings["fmt"] not in ("image/jpeg", "image/jpg"):
                raise ScanError(f"unverified format {settings['fmt']}")
            job_id = str(uuid.uuid4())
            with st.lock:
                st.jobs[job_id] = {"settings": settings, "pages": None, "page_i": 0}
                st.state = "Processing"
            loc = f"http://{self.headers.get('Host', '127.0.0.1')}/eSCL/ScanJobs/{job_id}"
            self._send(201, b"", "text/plain", extra={"Location": loc})
        except Exception as exc:
            with st.lock:
                st.state = "Idle"
            self._send(503, str(exc).encode(), "text/plain")

    def do_DELETE(self) -> None:
        path = urlparse(self.path).path.rstrip("/") or "/"
        st: EsclState = self.server.state  # type: ignore[attr-defined]
        parts = path.split("/")
        if len(parts) >= 4 and parts[-2] == "ScanJobs":
            with st.lock:
                st.jobs.pop(parts[-1], None)
            self._send(200, b"", "text/plain")
            return
        self._send(404, b"not found", "text/plain")


class EsclHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, state: EsclState):
        super().__init__(addr, EsclHandler)
        self.state = state


def make_server(
    bind: str,
    port: int,
    scanner_host: str,
    scanner_port: int = DEFAULT_PORT,
    name: str = DEFAULT_NAME,
    uuid_str: str = DEFAULT_UUID,
) -> EsclHTTPServer:
    state = EsclState(scanner_host, scanner_port, name=name, uuid_str=uuid_str)
    return EsclHTTPServer((bind, port), state)


def port_in_use(bind: str, port: int) -> bool:
    addr = "127.0.0.1" if bind in ("0.0.0.0", "") else bind
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(0.3)
        s.connect((addr, port))
        s.close()
        return True
    except OSError:
        return False


def advertise_mdns(name: str, port: int, uuid_str: str) -> subprocess.Popen:
    """Register _uscan._tcp for THIS MACHINE ONLY.

    `dns-sd -R` without an interface publishes on every interface, so each
    Mac running this package advertised its bridge to the whole LAN and the
    Add Printer pane filled with competing duplicates of the same scanner.
    Interface index 1 is loopback: the entry is visible locally and never
    leaves this host.
    """
    return subprocess.Popen(
        [
            "/usr/bin/dns-sd",
            "-i",
            "1",
            "-R",
            name,
            "_uscan._tcp",
            "local.",
            str(port),
            "txtvers=1",
            "vers=2.63",
            "rs=eSCL",
            f"ty={name}",
            "pdl=image/jpeg",
            f"uuid={uuid_str}",
            "cs=color",
            "is=adf",
            "duplex=T",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SP-1130N LAN eSCL bridge")
    ap.add_argument("--config", default=str(DEFAULT_CONFIG))
    ap.add_argument("--host")
    ap.add_argument("--port", type=int)
    ap.add_argument("--http-port", type=int)
    # Loopback only. Binding 0.0.0.0 published this Mac's scanner to the
    # whole LAN, so every host running the package advertised a competing
    # entry and Add Printer filled with duplicates. Each Mac serves only
    # itself; the scanner is still reached over the LAN on TCP/16888.
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--no-mdns", action="store_true")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    host = args.host or cfg["host"]
    port = args.port or cfg["port"]
    http_port = args.http_port or cfg["http_port"]
    name = cfg.get("name") or DEFAULT_NAME
    # A LaunchDaemon starts at boot, often before Wi-Fi is up. Dying here
    # would leave the scanner permanently absent until a manual restart,
    # so keep retrying and persist whatever address we resolve.
    host = _resolve_host_with_retry(host, port, args.config)
    if not host:
        return 2
    if port_in_use(args.bind, http_port):
        print(
            "eSCL port %s already in use. Another SP-1130N eSCL instance "
            "(user LaunchAgent vs system LaunchDaemon) is running. "
            "Stop the other one, or set http_port= in scanner.conf."
            % http_port,
            file=sys.stderr,
        )
        return 3
    httpd = make_server(args.bind, http_port, scanner_host=host, scanner_port=port,
                        name=name, uuid_str=cfg["uuid"])
    mdns = None
    if not args.no_mdns and Path("/usr/bin/dns-sd").exists():
        mdns = advertise_mdns(name, httpd.server_address[1], cfg["uuid"])
    print(f"eSCL on {args.bind}:{httpd.server_address[1]} -> {host}:{port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        if mdns:
            mdns.terminate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
