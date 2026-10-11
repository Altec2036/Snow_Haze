#!/usr/bin/env python3
"""
Snow Haze UDP log receiver.

Run on PC BEFORE launching the app on device.
Both must be on the same Wi-Fi network.

Usage:
    python log_receiver.py              # listen + print
    python log_receiver.py -o run.log   # also save to file
"""

import socket
import sys
import argparse
from datetime import datetime

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-p", "--port", type=int, default=9876)
    ap.add_argument("-o", "--output", type=str, default=None)
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", args.port))

    out = None
    if args.output:
        out = open(args.output, "a", encoding="utf-8")

    print(f"[*] Listening for Snow Haze logs on UDP :{args.port}")
    print(f"[*] Press Ctrl+C to stop\n")

    try:
        while True:
            data, addr = sock.recvfrom(2048)
            line = data.decode("utf-8", errors="replace")
            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            formatted = f"[{ts} {addr[0]}] {line}"
            print(formatted)
            if out:
                out.write(formatted + "\n")
                out.flush()
    except KeyboardInterrupt:
        print("\n[*] Stopped.")
    finally:
        if out:
            out.close()
        sock.close()

if __name__ == "__main__":
    main()
