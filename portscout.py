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

if __name__ == "__main__":
    for p in range(1, 9001):
        if scan_port("127.0.0.1", p):
            print("open:", p)