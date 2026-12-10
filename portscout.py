"""portscout - multithreaded TCP port scanner with banner grabbing and reports."""

import socket                                    
import argparse                                 
import json                                      
import time                                      
from concurrent.futures import ThreadPoolExecutor  
from datetime import datetime 


def scan_port(host, port, timeout=0.5):
    """Return True if the port is open, else False."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, port)) == 0 
    except OSError:
        return False
    finally:
        s.close()

def scan(host, ports, threads=100, timeout=0.5):
    """Scan many ports in parallel. Returns a list of open ports."""
    open_ports = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        results = pool.map(lambda p: (p, scan_port(host, p, timeout)), ports)
        for port, is_open in results:
            if is_open:
                open_ports.append(port)
    return open_ports


if __name__ == "__main__":
    import sys
    found = scan(sys.argv[1], range(1, 1025), threads=int(sys.argv[2]))
    print(found)