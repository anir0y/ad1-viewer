"""Zero-dependency local web server for browsing an AD1 logical image.

Run:  python3 -m server.app <image.ad1> [--port 8000]
Then open http://127.0.0.1:8000/ in your browser.

Stdlib only (http.server) so it runs natively on Apple Silicon with no install.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from functools import lru_cache

# allow running as `python3 -m server.app` from the ad1web/ directory
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ad1.parser import AD1  # noqa: E402
from server import analysis  # noqa: E402

WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")

IMG: AD1 = None          # set in main()
PATH_INDEX: dict = {}     # node.path -> Node
ALL_FILES: list = []      # flat list of file nodes


def build_index(root):
    index, files = {}, []

    def rec(n):
        index[n.path] = n
        if n.is_file:
            files.append(n)
        for c in n.children:
            rec(c)

    rec(root)
    return index, files


def tree_json(node):
    d = {
        "name": node.name,
        "path": node.path,
        "is_dir": node.is_dir,
        "size": node.size,
    }
    if node.is_dir:
        d["children"] = [
            tree_json(c)
            for c in sorted(node.children, key=lambda n: (not n.is_dir, n.name.lower()))
        ]
    return d


@lru_cache(maxsize=512)
def file_bytes(path: str) -> bytes:
    node = PATH_INDEX.get(path)
    if node is None or node.is_dir:
        return b""
    return IMG.read_file(node)


# ---------------------------------------------------------------- HTTP handler
class Handler(BaseHTTPRequestHandler):
    server_version = "AD1Web/0.1"

    def log_message(self, *a):  # quieter console
        pass

    def _send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        route = parsed.path
        q = urllib.parse.parse_qs(parsed.query)

        try:
            if route == "/" or route == "/index.html":
                return self._serve_static("index.html")
            if route.startswith("/static/"):
                return self._serve_static(route[len("/static/"):])
            if route == "/api/info":
                return self._send(200, {
                    "image": os.path.basename(IMG.path),
                    "root": IMG.root.path,
                    "dirs": sum(1 for n in PATH_INDEX.values() if n.is_dir),
                    "files": len(ALL_FILES),
                })
            if route == "/api/tree":
                return self._send(200, tree_json(IMG.root))
            if route == "/api/meta":
                return self._api_meta(q)
            if route == "/api/hash":
                return self._api_hash(q)
            if route == "/api/file":
                return self._api_file(q)
            if route == "/api/download":
                return self._api_download(q)
            if route == "/api/search":
                return self._api_search(q)
            if route == "/api/artifacts":
                return self._api_artifacts()
            return self._send(404, {"error": "not found"})
        except BrokenPipeError:
            pass
        except Exception as e:  # never crash the server on one bad request
            self._send(500, {"error": str(e)})

    # ---- static
    def _serve_static(self, rel):
        rel = rel.lstrip("/")
        full = os.path.normpath(os.path.join(WEB_DIR, rel))
        if not full.startswith(WEB_DIR) or not os.path.isfile(full):
            return self._send(404, {"error": "not found"})
        ctype = {
            ".html": "text/html", ".js": "application/javascript",
            ".css": "text/css", ".svg": "image/svg+xml",
            ".png": "image/png", ".ico": "image/x-icon", ".json": "application/json",
        }.get(os.path.splitext(full)[1], "application/octet-stream")
        with open(full, "rb") as f:
            return self._send(200, f.read(), ctype)

    # ---- api helpers
    def _node(self, q):
        path = q.get("path", [None])[0]
        return PATH_INDEX.get(path) if path else None

    def _api_meta(self, q):
        node = self._node(q)
        if not node:
            return self._send(404, {"error": "path not found"})
        return self._send(200, {"path": node.path, "attrs": IMG.metadata(node)})

    def _api_hash(self, q):
        node = self._node(q)
        if not node or node.is_dir:
            return self._send(404, {"error": "file not found"})
        data = file_bytes(node.path)
        out = analysis.hashes(data)
        out["executable"] = analysis.is_executable(data)
        return self._send(200, out)

    def _api_file(self, q):
        node = self._node(q)
        if not node or node.is_dir:
            return self._send(404, {"error": "file not found"})
        mode = q.get("mode", ["text"])[0]
        data = file_bytes(node.path)
        preview = data[:65536]  # cap preview payload
        if mode == "hex":
            lines = []
            for i in range(0, len(preview), 16):
                chunk = preview[i:i + 16]
                hexs = " ".join(f"{b:02x}" for b in chunk)
                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                lines.append(f"{i:08x}  {hexs:<47}  {asc}")
            return self._send(200, {"mode": "hex", "truncated": len(data) > len(preview),
                                    "size": len(data), "text": "\n".join(lines)})
        # text
        try:
            text = preview.decode("utf-8")
            enc = "utf-8"
        except UnicodeDecodeError:
            try:
                text = preview.decode("utf-16")
                enc = "utf-16"
            except UnicodeDecodeError:
                text = preview.decode("latin-1")
                enc = "latin-1"
        return self._send(200, {"mode": "text", "encoding": enc,
                                "truncated": len(data) > len(preview),
                                "size": len(data), "text": text})

    def _api_download(self, q):
        node = self._node(q)
        if not node or node.is_dir:
            return self._send(404, {"error": "file not found"})
        data = IMG.read_file(node)
        fname = node.name.replace('"', "")
        return self._send(200, data, "application/octet-stream",
                          {"Content-Disposition": f'attachment; filename="{fname}"'})

    def _api_search(self, q):
        term = (q.get("q", [""])[0] or "").lower()
        if not term:
            return self._send(200, {"results": []})
        results = [
            {"path": n.path, "name": n.name, "size": n.size}
            for n in ALL_FILES if term in n.name.lower()
        ]
        return self._send(200, {"results": results[:500], "count": len(results)})

    def _api_artifacts(self):
        return self._send(200, {"hits": analysis.classify_artifacts(ALL_FILES)})


def main():
    global IMG, PATH_INDEX, ALL_FILES
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()

    print(f"Parsing {args.image} ...")
    IMG = AD1(args.image)
    PATH_INDEX, ALL_FILES = build_index(IMG.root)
    print(f"  {sum(1 for n in PATH_INDEX.values() if n.is_dir)} dirs, "
          f"{len(ALL_FILES)} files indexed.")

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"\n  AD1 viewer ready -> http://{args.host}:{args.port}/\n  Ctrl-C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nbye.")


if __name__ == "__main__":
    main()
