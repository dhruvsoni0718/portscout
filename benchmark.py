"""Benchmark portscout against Nmap on the same target."""
import re
import subprocess
import sys
import time

from portscout import parse_ports, scan


def run_portscout(host, ports, threads):
    start = time.time()
    found = scan(host, ports, threads)
    return time.time() - start, {r["port"] for r in found}


def run_nmap(host, spec, timing):
    start = time.time()
    out = subprocess.run(
        ["nmap", "-sT", f"-T{timing}", "-Pn", "-p", spec, "--open", "-oG", "-", host],
        capture_output=True, text=True,
    ).stdout
    return time.time() - start, {int(p) for p in re.findall(r"(\d+)/open", out)}


def main():
    host, spec = sys.argv[1], sys.argv[2]
    ports = parse_ports(spec)

    results = []  # (name, seconds, open_ports)
    for threads in (10, 100, 500):
        t, found = run_portscout(host, ports, threads)
        results.append((f"portscout {threads} threads", t, found))
    for timing in (3, 4):
        t, found = run_nmap(host, spec, timing)
        results.append((f"nmap -sT -T{timing}", t, found))

    truth = results[-1][2]  # treat Nmap -T4 as the reference
    print(f"\nTarget {host}, ports {spec}\n")
    print(f"{'TOOL':<24}{'TIME(s)':<10}{'FOUND':<8}{'MISSED':<8}EXTRA")
    for name, t, found in results:
        print(f"{name:<24}{t:<10.2f}{len(found):<8}"
              f"{len(truth - found):<8}{len(found - truth)}")


if __name__ == "__main__":
    main()