"""A tiny, real HTTP catalogue server (a stand-in discovery source).

Run as its own process so the proxy talks over a real socket, not a mock:

    python3 -m sdproxy.catalogue_server --port 8788

Control endpoints let the benchmark reproduce the scenario without editing
code:

    POST /ctl/set       {"name", "instances":[{host,port,health}], "version"}
    POST /ctl/delete    {"name"}
    POST /ctl/mode      {"mode": "ok"|"down"|"garbage"}
    POST /ctl/reset_stats
    GET  /ctl/stats

A catalogue that is "down" drops every connection -- including the name
lookups -- which is exactly the transport failure the proxy must distinguish
from a 404.
"""

from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional

from sdproxy.resolver import Address


class Catalogue:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._names: Dict[str, dict] = {}
        self.mode = "ok"  # ok | down | garbage
        self.lookups = 0
        self.lookups_by_name: Dict[str, int] = {}

    def lookup(self, name: str) -> Optional[dict]:
        with self._lock:
            self.lookups += 1
            self.lookups_by_name[name] = self.lookups_by_name.get(name, 0) + 1
            return dict(self._names[name]) if name in self._names else None

    def set(self, name: str, instances, version) -> None:
        with self._lock:
            self._names[name] = {
                "version": None if version is None else str(version),
                "instances": [
                    {"host": i["host"], "port": int(i["port"]),
                     "health": i.get("health", "passing")}
                    for i in instances
                ],
            }

    def delete(self, name: str) -> None:
        with self._lock:
            self._names.pop(name, None)

    def stats(self) -> dict:
        with self._lock:
            return {"lookups": self.lookups,
                    "lookups_by_name": dict(self.lookups_by_name),
                    "mode": self.mode}


def make_handler(cat: Catalogue):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # quiet
            pass

        def _send(self, code: int, body: bytes, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if cat.mode == "down":
                self.close_connection = True
                self.connection.close()
                return
            if self.path == "/ctl/stats":
                self._send(200, json.dumps(cat.stats()).encode())
                return
            if self.path.startswith("/v1/names/"):
                from urllib.parse import unquote
                name = unquote(self.path[len("/v1/names/"):])
                if cat.mode == "garbage":
                    self._send(200, b"{not json")
                    return
                doc = cat.lookup(name)
                if doc is None:
                    self._send(404, b'{"error":"no such name"}')
                    return
                self._send(200, json.dumps(doc).encode())
                return
            self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                self._send(400, b'{"error":"bad json"}')
                return
            if self.path == "/ctl/set":
                cat.set(body["name"], body.get("instances", []),
                        body.get("version"))
                self._send(200, b'{"ok":true}')
            elif self.path == "/ctl/delete":
                cat.delete(body["name"])
                self._send(200, b'{"ok":true}')
            elif self.path == "/ctl/mode":
                cat.mode = body.get("mode", "ok")
                self._send(200, b'{"ok":true}')
            elif self.path == "/ctl/reset_stats":
                with cat._lock:
                    cat.lookups = 0
                    cat.lookups_by_name = {}
                self._send(200, b'{"ok":true}')
            else:
                self._send(404, b'{"error":"not found"}')

    return Handler


def serve(port: int = 8788) -> ThreadingHTTPServer:
    cat = Catalogue()
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(cat))
    server.catalogue = cat  # type: ignore[attr-defined]
    return server


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8788)
    args = ap.parse_args()
    server = serve(args.port)
    host, port = server.server_address[:2]
    print(f"catalogue listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
