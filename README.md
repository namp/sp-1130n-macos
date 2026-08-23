# Ricoh / PFU SP-1130N network scanner for macOS

An unofficial macOS bridge for the SP-1130N document scanner's network
interface. It makes the scanner appear as a local eSCL/AirScan device, so it
can be used from Image Capture, Preview, VueScan, and other macOS scanning
apps.

The official macOS driver supports USB but not the scanner's LAN interface.
This project implements the LAN protocol and translates it to the eSCL
protocol already understood by macOS.

> Tested with an SP-1130N on macOS 26. The installer contains a universal
> Apple Silicon + Intel executable. Reports from other macOS versions and
> related SP-series scanners are welcome, but those combinations are not yet
> claimed as supported.

See the detailed [compatibility matrix](docs/compatibility.md).

## Install

1. Download `SP1130N-LAN-eSCL-*.pkg` from [Releases](../../releases).
2. Right-click the package and choose **Open**. Confirm the unsigned-package
   warning and complete the installation.
3. Put paper in the ADF and wait up to two minutes for first discovery.
4. Open **Image Capture** and select **Ricoh SP-1130N** under Shared.

The release package has no runtime dependencies: no Homebrew, Python, Xcode,
vendor driver, VM, or files from the machine that built it. It discovers the
scanner on the Mac's active IPv4 networks and stores only the discovered
address in its local configuration.

The package is currently unsigned and not notarized because the project does
not have an Apple Developer ID. Its source and reproducible build scripts are
in this repository. See [Security](#security-and-privacy) before installing.

## What works

- Network-connected Ricoh/PFU SP-1130N on TCP port 16888
- ADF scanning at 300 dpi in colour
- A4 JPEG output
- Multi-page batches
- Duplex and software simplex (the hardware always captures both sides)
- Automatic scanner discovery and rediscovery
- Image Capture, Preview, VueScan, and eSCL/AirScan clients
- Local-only service: the bridge is not advertised to other computers

## Current limitations

- SP-1130N is the only hardware model verified on a real scanner.
- The network interface is supported; this project is not a USB driver.
- The scanner has an ADF, not a flatbed.
- The validated profile is A4, colour, 300 dpi, JPEG.
- The installer is unsigned and therefore requires the right-click **Open**
  flow on current macOS releases.

## How it works

```text
Image Capture / VueScan
         │  eSCL/AirScan on 127.0.0.1:9400
         ▼
  sp1130n-escl bridge
         │  PFU PaperStream FCL on TCP/16888
         ▼
 Ricoh/PFU SP-1130N
```

The LaunchDaemon runs a universal standalone executable. It advertises
`_uscan._tcp` only on the loopback interface, preventing duplicate devices or
cross-Mac interference. Scanner discovery probes local IPv4 subnets with
retries long enough to tolerate ordinary Wi-Fi packet loss, then persists the
result for fast later starts.

No proprietary vendor binaries, firmware, or driver files are included. The
implementation was written from observed protocol behaviour and analysis of
official drivers. Technical details are in [docs/protocol.md](docs/protocol.md).

## Troubleshooting

Check that the scanner is powered on and reachable:

```bash
nc -vz SCANNER_IP 16888
```

Inspect the bridge:

```bash
sudo launchctl print system/com.sp1130n.escl
tail -50 /var/log/sp1130n-escl.log
curl http://127.0.0.1:9400/eSCL/ScannerCapabilities
```

The configuration is stored at:

```text
/Library/Application Support/sp1130n-escl/scanner.conf
```

If automatic discovery cannot distinguish the scanner from another device
listening on TCP/16888, set `host=` to the scanner's address and restart:

```bash
sudo launchctl kickstart -k system/com.sp1130n.escl
```

Uninstall from a cloned source tree:

```bash
sudo packaging/uninstall.sh
```

When opening an issue, attach the bridge log and redact hostnames, usernames,
and public IP addresses.

## Build from source

Runtime users need no dependencies. Building requires macOS, Python, and
PyInstaller:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-build.txt
make check
make package
```

`scripts/build-binary.sh` creates a universal2 standalone executable.
`scripts/build-pkg.sh` refuses to package it unless both `arm64` and `x86_64`
architectures are present. GitHub Actions runs the same tests and build.

## Security and privacy

- The service binds to `127.0.0.1`; it is not a LAN-accessible web server.
- Only the scanner connection leaves the Mac, to TCP/16888 on the local LAN.
- There is no analytics, telemetry, update checker, or cloud service.
- The daemon runs as root because it is installed system-wide. Review the
  small LaunchDaemon and packaging scripts before installing.
- Reverse-engineered protocol software can damage hardware if commands are
  wrong. This release restricts normal use to the scan path tested on actual
  hardware. Use experimental tools at your own risk.

Please report security issues using [SECURITY.md](SECURITY.md), not a public
issue.

## Legal

This is an independent community project. Ricoh, PFU, PaperStream, SP-1130N,
macOS, and AirScan are trademarks of their respective owners. This project is
not affiliated with or endorsed by Ricoh, PFU, or Apple.

Source code is released under the [MIT License](LICENSE).
