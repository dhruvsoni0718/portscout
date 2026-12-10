"""portscout - multithreaded TCP port scanner with banner grabbing and reports."""

import socket                                    
import argparse                                 
import json    
import html                                  
import time                                      
from concurrent.futures import ThreadPoolExecutor  
from datetime import datetime 

COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https",
    445: "smb", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    8080: "http-alt", 8000: "http-alt",
}



def grab_banner(s, port):
    """Read what the service says about itself."""
    try:
        if port in (80, 8000, 8080):            
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        data = s.recv(1024).decode(errors="ignore").strip()
        return data.split("\n")[0].strip()            
    except OSError:
        return ""


def scan_port(host, port, timeout=0.5):
    """Return (port, banner) if open, else None."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((host, port)) == 0:
            return port, grab_banner(s, port)
    except OSError:
        pass
    finally:
        s.close()
    return None


def scan(host, ports, threads=100, timeout=0.5):
    """Scan many ports in parallel. Returns a list of result dicts."""
    results = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        for r in pool.map(lambda p: scan_port(host, p, timeout), ports):
            if r:
                port, banner = r
                results.append({
                    "port": port,
                    "service": COMMON_SERVICES.get(port, "unknown"),
                    "banner": banner,
                })
    return results


def parse_ports(spec):
    """Turn '1-1024' or '22,80,443' into a sorted list of ports."""
    ports = set()
    for part in spec.split(","):
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)


def print_report(report):
    print(f"\nportscout report for {report['target']} ({report['ip']})")
    print(f"Scanned {report['ports_scanned']} ports in "
          f"{report['duration_sec']}s at {report['timestamp']}\n")
    print(f"{'PORT':<8}{'SERVICE':<12}BANNER")
    for r in report["open_ports"]:
        print(f"{r['port']:<8}{r['service']:<12}{r['banner']}")
    print(f"\n{len(report['open_ports'])} open port(s) found.")

def write_html(report, path):
    """Save the report as a simple HTML page."""
    rows = ""
    for r in report["open_ports"]:
        rows += (f"<tr><td>{r['port']}</td><td>{html.escape(r['service'])}</td>"
                 f"<td>{html.escape(r['banner'])}</td></tr>\n")
    page = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>portscout report - {html.escape(report['target'])}</title>
<style>
  body {{ font-family: sans-serif; margin: 2em; color: #222; }}
  table {{ border-collapse: collapse; margin-top: 1em; }}
  th, td {{ border: 1px solid #ccc; padding: 6px 14px; text-align: left; }}
  th {{ background: #f0f0f0; }}
</style>
</head>
<body>
<h1>portscout report</h1>
<p><b>Target:</b> {html.escape(report['target'])} ({report['ip']})<br>
<b>Scanned:</b> {report['ports_scanned']} ports in {report['duration_sec']}s<br>
<b>Time:</b> {report['timestamp']}</p>
<table>
<tr><th>Port</th><th>Service</th><th>Banner</th></tr>
{rows}</table>
<p>{len(report['open_ports'])} open port(s) found.</p>
</body>
</html>"""
    with open(path, "w") as f:
        f.write(page)

def main():
    parser = argparse.ArgumentParser(description="portscout - TCP port scanner")
    parser.add_argument("target", help="hostname or IP (only scan what you own!)")
    parser.add_argument("-p", "--ports", default="1-1024", help="e.g. 1-1024 or 22,80")
    parser.add_argument("--html", help="save an HTML report to this file")
    parser.add_argument("-t", "--threads", type=int, default=100)
    parser.add_argument("--timeout", type=float, default=0.5)
    parser.add_argument("-o", "--output", help="save a JSON report to this file")
    args = parser.parse_args()

    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        parser.error(f"cannot resolve host: {args.target}")

    try:
        ports = parse_ports(args.ports)
    except ValueError:
        parser.error("invalid ports, use something like 1-1024 or 22,80,443")
    if not ports:
        parser.error("no valid ports (must be between 1 and 65535)")
    if args.threads < 1:
        parser.error("threads must be at least 1")

    start = time.time()
    try:
        open_ports = scan(ip, ports, args.threads, args.timeout)
    except KeyboardInterrupt:
        print("\nScan interrupted.")
        return
    duration = round(time.time() - start, 2)

    report = {
        "target": args.target,
        "ip": ip,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ports_scanned": len(ports),
        "duration_sec": duration,
        "open_ports": open_ports,
    }
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"JSON report saved to {args.output}")
    if args.html:
        write_html(report, args.html)
        print(f"HTML report saved to {args.html}")


if __name__ == "__main__":
    main()