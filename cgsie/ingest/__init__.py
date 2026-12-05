"""Network & file collectors. Each pushes raw lines into SIEM.ingest()."""
from __future__ import annotations

import logging
import os
import socketserver
import threading
import time
from pathlib import Path

from .. import registry

log = logging.getLogger("cgsie.ingest")
for _c in ("ingest.syslog_udp", "ingest.syslog_tcp", "ingest.file_tail", "ingest.http_api"):
    registry.provides(_c, "ingest")


def start_syslog(siem, udp_port: int | None, tcp_port: int | None, host: str = "0.0.0.0") -> list:
    servers = []

    class UDPHandler(socketserver.BaseRequestHandler):
        def handle(self):
            data = self.request[0].decode("utf-8", "replace")
            for line in data.splitlines():
                if line.strip():
                    siem.ingest(line, dataset=None)

    class TCPHandler(socketserver.StreamRequestHandler):
        def handle(self):
            for raw in self.rfile:
                line = raw.decode("utf-8", "replace").strip()
                if line:
                    # octet-counted framing (RFC 6587): "<len> <msg>"
                    head, _, rest = line.partition(" ")
                    siem.ingest(rest if head.isdigit() and rest.startswith("<") else line)

    if udp_port:
        s = socketserver.ThreadingUDPServer((host, udp_port), UDPHandler)
        servers.append(s)
    if tcp_port:
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        s = socketserver.ThreadingTCPServer((host, tcp_port), TCPHandler)
        s.daemon_threads = True
        servers.append(s)
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
        log.info("syslog listening on %s", s.server_address)
    return servers


class FileTailer(threading.Thread):
    """Follows files across rotation (inode change / truncation); persists offsets."""

    def __init__(self, siem, specs: list[dict], interval: float = 1.0):
        super().__init__(daemon=True)
        self.siem, self.specs, self.interval = siem, specs, interval
        self.offsets = siem.store.kv_get("tail_offsets", {})

    def run(self):
        while True:
            for spec in self.specs:
                for path in sorted(Path("/").glob(spec["path"].lstrip("/"))) if "*" in spec["path"] else [Path(spec["path"])]:
                    try:
                        self._poll(path, spec)
                    except FileNotFoundError:
                        pass
                    except Exception:
                        log.exception("tail %s failed", path)
            self.siem.store.kv_set("tail_offsets", self.offsets)
            time.sleep(self.interval)

    def _poll(self, path: Path, spec: dict):
        st = os.stat(path)
        key = str(path)
        inode, off = self.offsets.get(key, (st.st_ino, 0 if spec.get("from_beginning") else st.st_size))
        if inode != st.st_ino or st.st_size < off:
            off = 0
        if st.st_size == off:
            self.offsets[key] = (st.st_ino, off)
            return
        with open(path, "rb") as f:
            f.seek(off)
            data = f.read(8 * 1024 * 1024)
        last_nl = data.rfind(b"\n")
        if last_nl < 0:
            return
        for line in data[: last_nl + 1].decode("utf-8", "replace").splitlines():
            if line.strip():
                self.siem.ingest(line, hint=spec.get("parser"), dataset=spec.get("dataset"))
        self.offsets[key] = (st.st_ino, off + last_nl + 1)
