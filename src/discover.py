#!/usr/bin/env python3
"""TCP/16888 sweep. Used when scanner.conf has no host."""
from __future__ import annotations

import argparse
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable


ProbeFn = Callable[[str, int, float], bool]


def probe(host: str, port: int, timeout: float) -> bool:
    # One SYN can be lost on a congested Wi-Fi link; a single short-timeout
    # attempt then reports a live scanner as absent. Two attempts with a
    # timeout that survives one SYN retransmit (>1s) make the probe robust
    # against transient loss without slowing the sweep much.
    for _ in range(2):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            return True
        except OSError:
            pass
        finally:
            s.close()
    return False


def prefixes_from_addrs(addrs: list[str]) -> list[str]:
    out: list[str] = []
    seen = set()
    for addr in addrs:
        parts = addr.split(".")
        if len(parts) != 4:
            continue
        if addr.startswith("127."):
            continue
        pref = ".".join(parts[:3])
        if pref not in seen:
            seen.add(pref)
            out.append(pref)
    return out


def local_ipv4_addrs() -> list[str]:
    found: list[str] = []
    try:
        import subprocess
        out = subprocess.check_output(["/sbin/ifconfig"], text=True, errors="replace")
    except OSError:
        return found
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("inet ") and "netmask" in line:
            addr = line.split()[1]
            found.append(addr)
    return found


def discover(
    prefixes: list[str] | None = None,
    port: int = 16888,
    timeout: float = 1.5,
    probe_fn: ProbeFn | None = None,
) -> list[str]:
    probe_fn = probe_fn or probe
    if not prefixes:
        prefixes = prefixes_from_addrs(local_ipv4_addrs())
    found: list[str] = []
    hosts = [f"{pref}.{i}" for pref in prefixes for i in range(1, 255)]
    # 32 workers, not 64: half the concurrent SYN load on the airlink.
    # Worst case per /24 is ~8 batches x 2 tries x 1.5s = ~24s, which the
    # daemon's retry loop tolerates easily.
    with ThreadPoolExecutor(max_workers=32) as pool:
        futs = {pool.submit(probe_fn, host, port, timeout): host for host in hosts}
        for fut in as_completed(futs):
            host = futs[fut]
            try:
                ok = fut.result()
            except Exception:
                ok = False
            if ok:
                found.append(host)
    return sorted(found, key=lambda h: tuple(int(x) for x in h.split(".")))


def choose_host(configured: str, discovered: list[str]) -> tuple[str, str]:
    host = (configured or "").strip()
    if host:
        return host, "configured"
    if len(discovered) == 1:
        return discovered[0], "discovered"
    return "", "unresolved"


def write_host(path: str, host: str) -> None:
    from pathlib import Path
    p = Path(path)
    lines = []
    if p.is_file():
        lines = p.read_text(encoding="utf-8").splitlines()
    out = []
    seen = False
    for line in lines:
        if line.strip().startswith("host="):
            out.append("host=" + host)
            seen = True
        else:
            out.append(line)
    if not seen:
        out.append("host=" + host)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(out) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", action="append", default=[])
    ap.add_argument("--port", type=int, default=16888)
    ap.add_argument("--timeout", type=float, default=0.15)
    ap.add_argument("--write-config")
    args = ap.parse_args()
    prefixes = args.prefix or None
    found = discover(prefixes=prefixes, port=args.port, timeout=args.timeout)
    for host in found:
        print(host)
    if args.write_config and len(found) == 1:
        write_host(args.write_config, found[0])
    if not found:
        return 1
    if args.write_config and len(found) != 1:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
