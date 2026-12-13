from __future__ import annotations

import argparse
import base64
import json
import mimetypes
import os
import subprocess
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from leaklock_py.config import load_dotenv
from leaklock_py.db import get_db
from leaklock_py.routes import RequestContext, dispatch_api

load_dotenv()

mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("application/javascript", ".mjs")
mimetypes.add_type("text/css", ".css")
mimetypes.add_type("image/jpeg", ".jpg")
mimetypes.add_type("image/png", ".png")
mimetypes.add_type("image/svg+xml", ".svg")


class LeakLockHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], dist_dir: Path | None = None):
        self.dist_dir = dist_dir or (Path.cwd() / "dist")
        super().__init__(server_address, LeakLockHandler)


class LeakLockHandler(BaseHTTPRequestHandler):
    server_version = "LeakLockPython/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        if os.environ.get("LEAKLOCK_QUIET_LOGS") == "1":
            return
        super().log_message(format, *args)

    def _send_json(self, status: int, payload: Any, no_store: bool = True) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if no_store:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> tuple[Any, str | None]:
        length_hdr = self.headers.get("Content-Length")
        if not length_hdr:
            return {}, None
        try:
            length = int(length_hdr)
        except ValueError:
            return None, "Invalid Content-Length header."
        if length <= 0:
            return {}, None
        if length > 1024 * 1024:
            return None, "Request payload exceeds 1MB limit."

        raw = self.rfile.read(length)
        if not raw.strip():
            return {}, None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            return None, "Malformed JSON request body."

        if isinstance(parsed, dict) and isinstance(parsed.get("encodedPayload"), str):
            try:
                decoded = base64.b64decode(parsed["encodedPayload"], validate=True).decode("utf-8")
                inner = json.loads(decoded)
                if isinstance(inner, dict):
                    parsed = inner
            except Exception:
                return None, "Malformed encoded request payload."

        return parsed, None

    def _resolve_ip(self) -> str:
        fwd = self.headers.get("X-Forwarded-For")
        if fwd:
            return fwd.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "unknown"

    def _handle_api(self, method: str) -> None:
        parsed_url = urllib.parse.urlsplit(self.path)
        clean_path = parsed_url.path
        query = urllib.parse.parse_qs(parsed_url.query, keep_blank_values=True)

        body: Any = {}
        if method in ("POST", "PATCH", "PUT", "DELETE"):
            body, body_err = self._read_json_body()
            if body_err:
                self._send_json(400, {"error": body_err})
                return

        headers = {k.lower(): v for k, v in self.headers.items()}
        ctx = RequestContext(
            method=method,
            path=clean_path,
            query=query,
            headers=headers,
            body=body,
            ip=self._resolve_ip(),
            user_agent=self.headers.get("User-Agent", ""),
        )
        try:
            result = dispatch_api(ctx)
            self._send_json(result.status, result.data)
        except Exception as exc:
            print(f"[LeakLock Python] Unhandled API error on {method} {clean_path}: {exc}", file=sys.stderr)
            self._send_json(500, {"error": "Internal server error."})

    def _serve_static(self) -> None:
        dist_dir: Path = self.server.dist_dir
        parsed_url = urllib.parse.urlsplit(self.path)
        req_path = urllib.parse.unquote(parsed_url.path).lstrip("/")

        if not dist_dir.exists():
            self._send_json(503, {"error": "Frontend bundle not built. Run npm run build first."}, no_store=True)
            return

        candidate = (dist_dir / req_path).resolve()
        dist_root = dist_dir.resolve()
        if req_path and candidate.is_file() and (dist_root == candidate or dist_root in candidate.parents):
            target = candidate
        elif req_path.startswith("src/assets/"):
            fallback_asset = (Path.cwd() / req_path).resolve()
            assets_root = (Path.cwd() / "src" / "assets").resolve()
            if fallback_asset.is_file() and assets_root in fallback_asset.parents:
                target = fallback_asset
            else:
                target = dist_root / "index.html"
        else:
            target = dist_root / "index.html"

        if not target.is_file():
            self._send_json(404, {"error": "Asset not found."}, no_store=True)
            return

        content_type, _ = mimetypes.guess_type(str(target))
        if not content_type:
            content_type = "application/octet-stream"
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_HEAD(self) -> None:
        if self.path == "/api/health":
            raw = json.dumps({"status": "ok", "service": "Leak Lock", "runtime": "python"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        dist_dir: Path = self.server.dist_dir
        index_file = dist_dir / "index.html"
        if index_file.is_file():
            data = index_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self) -> None:
        if self.path == "/api" or self.path.startswith("/api/") or self.path.startswith("/api?"):
            self._handle_api("GET")
        else:
            self._serve_static()

    def do_POST(self) -> None:
        if self.path == "/api" or self.path.startswith("/api/") or self.path.startswith("/api?"):
            self._handle_api("POST")
        else:
            self._send_json(404, {"error": "Not found."})

    def do_PATCH(self) -> None:
        if self.path == "/api" or self.path.startswith("/api/") or self.path.startswith("/api?"):
            self._handle_api("PATCH")
        else:
            self._send_json(404, {"error": "Not found."})

    def do_DELETE(self) -> None:
        if self.path == "/api" or self.path.startswith("/api/") or self.path.startswith("/api?"):
            self._handle_api("DELETE")
        else:
            self._send_json(404, {"error": "Not found."})

    def do_PUT(self) -> None:
        if self.path == "/api" or self.path.startswith("/api/") or self.path.startswith("/api?"):
            self._handle_api("PUT")
        else:
            self._send_json(404, {"error": "Not found."})


def create_server(host: str = "0.0.0.0", port: int = 3000, dist_dir: Path | None = None) -> LeakLockHTTPServer:
    get_db()
    return LeakLockHTTPServer((host, port), dist_dir=dist_dir)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Leak Lock Python Server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "3000")))
    args, _ = parser.parse_known_args()

    dist_path = Path.cwd() / "dist"
    if not (dist_path / "index.html").is_file() and os.environ.get("NODE_ENV") != "production":
        subprocess.run(["npm", "run", "build"], check=True)

    httpd = create_server(args.host, args.port, dist_dir=dist_path)
    print(f"Leak Lock Python server listening on http://{args.host}:{args.port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
