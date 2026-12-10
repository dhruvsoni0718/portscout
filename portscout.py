"""portscout - multithreaded TCP port scanner with banner grabbing and reports."""

import socket                                    
import argparse                                 
import json                                      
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


if __name__ == "__main__":
    import sys
    found = scan(sys.argv[1], range(1, 9001), threads=int(sys.argv[2]))
    print(found)