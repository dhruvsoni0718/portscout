# portscout

A multithreaded TCP port scanner in Python with banner grabbing, service identification, and JSON/HTML reports. Built from scratch with the standard library (`socket`, `concurrent.futures`) as a learning project, then benchmarked against Nmap.

> **Legal notice:** Only scan systems you own or have explicit written permission to test. Unauthorized scanning may be illegal.

## Features
- TCP connect scan with configurable threads and timeout
- Banner grabbing and service labelling for common ports
- Terminal table, JSON (`-o`) and HTML (`--html`) reports
- Input validation and clean error messages
- Unit tests with pytest
- Benchmark script comparing speed and accuracy against Nmap

## Install
```bash
git clone https://github.com/dhruvsoni0718/portscout.git
cd portscout
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

## Usage
```bash
python3 portscout.py 127.0.0.1 -p 1-1024
python3 portscout.py 192.168.56.10 -p 22,80,443 -t 200 --timeout 1
python3 portscout.py 127.0.0.1 -p 1-9000 -o report.json --html report.html
```

| Option | Meaning |
|---|---|
| `-p, --ports` | Ports to scan, e.g. `1-1024` or `22,80,443` (default `1-1024`) |
| `-t, --threads` | Number of worker threads (default 100) |
| `--timeout` | Per-port timeout in seconds (default 0.5) |
| `-o, --output` | Save a JSON report |
| `--html` | Save an HTML report |

Example output:
```
PORT    SERVICE     BANNER
8000    http-alt    HTTP/1.0 200 OK

1 open port(s) found.
```

## How it works
1. Each port gets a TCP connection attempt (`connect_ex`). A result of 0 means the handshake succeeded, so the port is open.
2. A thread pool checks many ports in parallel.
3. For open ports, the tool reads the service banner (sending a small HEAD request to web ports first).
4. Results are collected into a report and printed or saved.

## Benchmark vs Nmap
Measured with `benchmark.py` against `nmap -sT` (TCP connect scan, same technique). Nmap ran with `-Pn`, no service detection.

**Firewalled host, ports 1-1024** (closed ports time out):

| Tool | Time | Ports found | Missed | Extra |
|---|---|---|---|---|
| portscout, 10 threads | 51.67s | 2 | 0 | 0 |
| portscout, 100 threads | 5.55s | 2 | 0 | 0 |
| portscout, 500 threads | 1.56s | 2 | 0 | 0 |
| nmap -T3 | 6.48s | 2 | 0 | 0 |
| nmap -T4 | 4.56s | 2 | 0 | 0 |

![Firewalled benchmark](docs/benchmark_firewalled.png)

**Localhost, ports 1-9000** (closed ports reject instantly): portscout took about 2.4-2.8s regardless of thread count; Nmap took 0.12-0.24s.

![Localhost benchmark](docs/benchmark_localhost.png)

### Findings
- **Accuracy:** portscout matched Nmap exactly in every run (no missed ports, no false positives).
- **Threads matter when ports are slow.** Against a firewalled host, 10 to 500 threads cut the scan from 51.7s to 1.6s, because most time is spent waiting for timeouts.
- **Threads don't help when ports answer instantly.** On localhost, Python's per-port overhead dominates, and Nmap (C, event-driven) was roughly 20x faster.
- **Nmap's host discovery can mislead.** By default Nmap pinged the firewalled host, got no reply, and reported zero ports. `-Pn` was needed for a fair comparison.

### Limitations
- portscout makes a single attempt per port with a fixed timeout; Nmap retransmits and adapts, so on a lossy network portscout could miss open ports that Nmap finds.
- Banner grabbing is basic and the tools weren't compared on service detection (`nmap -sV`).
- TCP only, IPv4 only, no UDP or SYN scanning.
- Results come from a small test setup (local machine and one firewalled host), not a large lab.

## Tests
```bash
python3 -m pytest -v
```

## Project layout
```
portscout.py      scanner and CLI
benchmark.py      speed/accuracy comparison with Nmap
make_graph.py     builds the benchmark graphs
tests/            pytest unit tests
docs/             graphs
```

## License
MIT