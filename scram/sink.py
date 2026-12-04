"""Proxy sink: logs each proxy request line and NEVER forwards. Stdlib only.

Usage: python3 sink.py PORT LOGFILE
Log line: "<unix time>\t<request line>", e.g. "1733300001.512345\tCONNECT api.x.com:443 HTTP/1.1".
For HTTPS only CONNECT host:port is visible; the path is encrypted and never seen.
"""
import socketserver
import sys
import threading
import time

LOCK = threading.Lock()


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        try:
            line = self.rfile.readline(8192).decode("latin-1").rstrip("\r\n")
        except OSError:
            line = ""
        safe = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in line)
        with LOCK, open(self.server.log_path, "a") as log:
            log.write(f"{time.time():.6f}\t{safe or '<empty>'}\n")
        self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")


class Sink(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    server = Sink(("0.0.0.0", int(sys.argv[1])), Handler)
    server.log_path = sys.argv[2]
    open(server.log_path, "a").close()
    server.serve_forever()
