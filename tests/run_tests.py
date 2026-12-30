#!/usr/bin/env python3
"""Self-contained local HTTP test server and edge-case/regression test runner for pardl.

Uses only the Python 3.11+ standard library and requires no internet access.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Iterator
from urllib.parse import parse_qs, urlsplit


RANGE_RE = re.compile(r"^bytes=(\d+)-(\d*)$")


def make_synthetic_payload(size_bytes: int, person: bytes = b"pardl-test-data!") -> tuple[bytes, str]:
    """Generate deterministic non-repeating bytes and their SHA-256 hex digest."""
    buf = bytearray(size_bytes)
    block_size = 64
    offset = 0
    counter = 0
    while offset < size_bytes:
        digest = hashlib.blake2b(
            counter.to_bytes(8, "little"),
            digest_size=block_size,
            person=person,
        ).digest()
        take = min(block_size, size_bytes - offset)
        buf[offset : offset + take] = digest[:take]
        offset += take
        counter += 1
    data = bytes(buf)
    return data, hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while True:
            chunk = fp.read(262144)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class TestSkipped(Exception):
    """Raised when a platform/volume precondition required by a test is unavailable."""


class ServerState:
    def __init__(self, payload: bytes, alt_payload: bytes) -> None:
        self.payload = payload
        self.alt_payload = alt_payload
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.secondary_port: int = 0
        self.reset_counters()

    def reset_counters(self) -> None:
        with self.lock:
            self.head_paths: list[str] = []
            self.head_requests: list[dict[str, object]] = []
            self.get_requests: list[dict[str, object]] = []
            self.flaky_drops_done: int = 0
            self.flaky_dropped_ranges: list[tuple[int, int, int]] = []
            self.hung_triggered: bool = False
            self.mixed_200_sent: bool = False
            self.slow_first_chunk_hold = threading.Event()
            self.slow_first_chunk_seen = threading.Event()
            self.etag_version: int = 1
            self.etag_swap_after_first_get: bool = False
            self.etag_gets: int = 0
            self.long_etag_version: int = 1
            self.retry_503_sent: dict[str, int] = {}
            self.retry_428_seen: int = 0
            self.lock_hold_event = threading.Event()
            self.lock_hold_entered = threading.Event()

    def first_get_for_range(self, path: str, rng: tuple[int, int] | None) -> bool:
        # The handler has already recorded this request. Count probes and transfers separately.
        with self.lock:
            return sum(r["path"] == path and r["range"] == rng for r in self.get_requests) == 1


class PardlTestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: PardlHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: object) -> None:
        return

    def _parse_range(self, total: int) -> tuple[int, int] | None:
        raw = self.headers.get("Range")
        if not raw:
            return None
        m = RANGE_RE.match(raw.strip())
        if not m:
            return None
        start = int(m.group(1))
        end = int(m.group(2)) if m.group(2) else total - 1
        if start >= total or end < start:
            return None
        if end >= total:
            end = total - 1
        return start, end

    def _safe_write(self, data: bytes) -> bool:
        try:
            self.wfile.write(data)
            self.wfile.flush()
            return True
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return False

    def _write_chunked(self, data: bytes, trailer: bytes | None = None) -> bool:
        step = 32768
        for off in range(0, len(data), step):
            piece = data[off : off + step]
            if not self._safe_write(f"{len(piece):x}\r\n".encode("ascii") + piece + b"\r\n"):
                return False
        if trailer:
            return self._safe_write(b"0\r\n" + trailer + b"\r\n")
        return self._safe_write(b"0\r\n\r\n")

    def _send_empty(self, code: int, headers: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Connection", "close")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        if not headers or "Content-Length" not in headers:
            self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self) -> None:
        state = self.server.state
        parts = urlsplit(self.path)
        path = parts.path
        total = len(state.payload)

        with state.lock:
            state.head_paths.append(self.path)
            state.head_requests.append(
                {
                    "path": path,
                    "full_path": self.path,
                    "authorization": self.headers.get("Authorization"),
                    "x_custom": self.headers.get("X-Custom"),
                }
            )

        if parts.query == "pause-head":
            state.lock_hold_entered.set()
            state.lock_hold_event.wait(timeout=10)

        if path == "/redirect":
            target = (
                f"http://127.0.0.1:{self.server.server_port}"
                f"/asset?token=ok&msg=hello%20world"
            )
            self._send_empty(302, {"Location": target})
            return

        if path in ("/xorigin-redir", "/xorigin-no-range"):
            if self.headers.get("Authorization") != "Bearer dummy-secret":
                self._send_empty(401)
                return
            dest = "/asset" if path == "/xorigin-redir" else "/no-range"
            target = f"http://127.0.0.1:{state.secondary_port}{dest}"
            self._send_empty(302, {"Location": target})
            return

        if path in (
            "/no-head",
            "/bad-probe-206",
            "/empty-416",
            "/probe-wide-206",
            "/ambiguous-200-cl0",
            "/long-redir-no-head",
            "/long-redir-34k-no-head",
            "/probe-chunked-0b",
            "/probe-chunked-2b",
            "/probe-close-0b",
            "/probe-close-2b",
            "/probe-chunked-1b",
            "/probe-close-1b",
        ):
            self._send_empty(405)
            return

        if path == "/long-redir-head":
            long_seg = "a" * 16950 + "-END-MARKER"
            target = f"http://127.0.0.1:{self.server.server_port}/long-url/{long_seg}"
            self._send_empty(302, {"Location": target})
            return

        if path in ("/long-redir-34k-head", "/long-redir-34k-head-no-ar", "/long-redir-34k-no-range"):
            long_seg = "b" * 34000 + "-END-MARKER"
            prefix = (
                "/long-url-no-ar/"
                if path == "/long-redir-34k-head-no-ar"
                else ("/long-url-no-range/" if path == "/long-redir-34k-no-range" else "/long-url/")
            )
            target = f"http://127.0.0.1:{self.server.server_port}{prefix}{long_seg}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/long-url-no-ar/"):
            # Omit Accept-Ranges on HEAD so pardl follows up with Range 0-0 probe after 34 KB redirect
            self._send_empty(200, {"Content-Length": str(total)})
            return

        if path.startswith("/long-url-no-range/"):
            self._send_empty(200, {"Content-Length": str(total), "Accept-Ranges": "none"})
            return

        if path.startswith("/redir-chain/"):
            rem = int(path.rsplit("/", 1)[1])
            if rem > 0:
                target = f"http://127.0.0.1:{self.server.server_port}/redir-chain/{rem - 1}"
            else:
                target = f"http://127.0.0.1:{self.server.server_port}/small8"
            self._send_empty(302, {"Location": target})
            return

        if path == "/dual-val-etag-drop-lm":
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "Accept-Ranges": "bytes",
                    "ETag": '"dual-v1"',
                    "Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT",
                },
            )
            return

        if path in (
            "/dual-val-new-lm-changes",
            "/dual-val-new-lm-drops",
            "/dual-val-new-lm-consistent",
        ):
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "Accept-Ranges": "bytes",
                    "ETag": '"dual-v1"',
                },
            )
            return

        if path == "/dual-val-head-range-drop-lm":
            # Omit Accept-Ranges on HEAD so Range 0-0 probe reconciles HEAD ETag + LM
            self._send_empty(
                200,
                {
                    "Content-Length": "8",
                    "ETag": '"dual-v1"',
                    "Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT",
                },
            )
            return

        if path == "/dual-val-resume-drop-lm":
            self._send_empty(
                200,
                {
                    "Content-Length": "8",
                    "Accept-Ranges": "bytes",
                    "ETag": '"dual-v1"',
                },
            )
            return

        if path == "/dual-val-fallback-drop-lm":
            self._send_empty(
                200,
                {
                    "Content-Length": "8",
                    "Accept-Ranges": "none",
                    "ETag": '"dual-v1"',
                    "Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT",
                },
            )
            return

        if path in (
            "/fallback-200-drop-lm",
            "/fallback-200-bad-len",
            "/fallback-200-etag-change",
        ):
            self._send_empty(
                200,
                {
                    "Content-Length": "8",
                    "Accept-Ranges": "bytes",
                    "ETag": '"dual-v1"',
                    "Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT",
                },
            )
            return

        if path == "/upper8":
            self._send_empty(200, {"Content-Length": "8", "Accept-Ranges": "bytes"})
            return

        if path == "/upper8-no-range":
            self._send_empty(200, {"Content-Length": "8", "Accept-Ranges": "none"})
            return

        if path in ("/etag-16k-backslashes", "/etag-16k-backslashes-mutate"):
            bs_tag = '"' + ("\\" * 16382) + '"'
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "Accept-Ranges": "bytes",
                    "ETag": bs_tag,
                },
            )
            return

        if path in ("/cond-14k-bs", "/cond-14k-bs-no-range"):
            bs_tag = '"' + ("\\" * 14000) + '"'
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "Accept-Ranges": "bytes" if path == "/cond-14k-bs" else "none",
                    "ETag": bs_tag,
                },
            )
            return

        if path.startswith("/long-orig-to-short-cond-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/short-cond-range"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/long-orig-to-short-cond-no-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/short-cond-no-range"
            self._send_empty(302, {"Location": target})
            return

        if path in ("/short-cond-range", "/short-cond-no-range"):
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "Accept-Ranges": "bytes" if path == "/short-cond-range" else "none",
                    "ETag": '"v1"',
                },
            )
            return

        if path.startswith("/unicode-to-34k-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long34k-plain-range/{'a' * 34000}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/unicode-to-34k-no-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long34k-plain-no-range/{'a' * 34000}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/long34k-plain-range/") or path.startswith("/long34k-plain-no-range/"):
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "Accept-Ranges": "bytes" if path.startswith("/long34k-plain-range/") else "none",
                },
            )
            return

        if path.startswith("/unicode-to-29k-cond-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long29k-cond-range/{'a' * 29000}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/unicode-to-29k-cond-no-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long29k-cond-no-range/{'a' * 29000}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/long29k-cond-range/") or path.startswith("/long29k-cond-no-range/"):
            tag_4k = '"' + ("e" * 4000) + '"'
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "Accept-Ranges": "bytes" if path.startswith("/long29k-cond-range/") else "none",
                    "ETag": tag_4k,
                },
            )
            return

        if path.startswith("/long-orig-to-short-503-cond-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/short-503-cond-range"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/long-orig-to-short-503-cond-no-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/short-503-cond-no-range"
            self._send_empty(302, {"Location": target})
            return

        if path in ("/short-503-cond-range", "/short-503-cond-no-range"):
            tag_4k = '"' + ("e" * 4000) + '"'
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "Accept-Ranges": "bytes" if path == "/short-503-cond-range" else "none",
                    "ETag": tag_4k,
                },
            )
            return

        if path.startswith("/unicode-to-31400-orig503-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long31400-cond-range/{'a' * 31400}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/unicode-to-31400-orig503-no-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long31400-cond-no-range/{'a' * 31400}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/unicode-to-31400-both503-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long31400-flaky503-range/{'a' * 31400}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/unicode-to-31400-both503-no-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long31400-flaky503-no-range/{'a' * 31400}"
            self._send_empty(302, {"Location": target})
            return

        if (
            path.startswith("/long31400-cond-range/")
            or path.startswith("/long31400-cond-no-range/")
            or path.startswith("/long31400-flaky503-range/")
            or path.startswith("/long31400-flaky503-no-range/")
        ):
            is_range = path.startswith("/long31400-cond-range/") or path.startswith("/long31400-flaky503-range/")
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "Accept-Ranges": "bytes" if is_range else "none",
                    "ETag": '"v31400"',
                },
            )
            return

        if path in ("/probe-redir-31400-orig206", "/probe-redir-31400-orig-bad-etag"):
            target = f"http://127.0.0.1:{self.server.server_port}/probe-target-31400-503/{'a' * 31400}"
            self._send_empty(302, {"Location": target})
            return

        if path in ("/probe-redir-31400-flaky-both", "/probe-redir-31400-orig404"):
            target = f"http://127.0.0.1:{self.server.server_port}/probe-target-31400-flaky/{'a' * 31400}"
            self._send_empty(302, {"Location": target})
            return

        if path in ("/probe-redir-head503", "/probe-redir-head404"):
            with state.lock:
                third_head = state.head_paths.count(self.path) == 3
            if third_head:
                self._send_empty(int(path[-3:]))
            else:
                self._send_empty(302, {"Location": "/probe-target-retry"})
            return

        if path == "/probe-redir-overflow403":
            # The URL alone fits, but adding the curl arguments exceeds CreateProcessW's limit.
            self._send_empty(302, {"Location": f"/probe-target-403?pad={'x' * 32700}"})
            return

        if path in ("/probe-redir-target403", "/probe-redir-both405"):
            self._send_empty(302, {"Location": f"/probe-target-{path[-3:]}"})
            return

        if path in ("/probe-orig-206", "/probe-orig-200", "/probe-orig-cdn"):
            self._send_empty(302, {"Location": f"/probe-short-{path[-3:]}"})
            return

        if path in ("/probe-short-206", "/probe-short-200", "/probe-short-cdn"):
            # No Accept-Ranges: force a Range 0-0 probe before choosing the transfer mode.
            self._send_empty(200, {"Content-Length": "131072", "ETag": '"' + "e" * 4000 + '"'})
            return

        if path.startswith("/probe-target-31400-503/"):
            # HEAD omits Accept-Ranges so pardl must run a Range: bytes=0-0 probe
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "ETag": '"vprobe1"',
                },
            )
            return

        if path in ("/probe-target-403", "/probe-target-405", "/probe-target-retry") or path.startswith(
            "/probe-target-31400-flaky/"
        ):
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "ETag": '"vprobe2"',
                },
            )
            return

        if path == "/etag-odd-v3":
            # 297-byte strong ETag (297 % 8 == 1, non-8-byte aligned V3 chunk array offset)
            odd_tag = '"' + ("q" * 295) + '"'
            self._send_empty(
                200,
                {
                    "Content-Length": str(131072),
                    "Accept-Ranges": "bytes",
                    "ETag": odd_tag,
                },
            )
            return

        if path.startswith("/etag-syntax-"):
            kind = path[len("/etag-syntax-"):]
            hdrs = {"Content-Length": "8", "Accept-Ranges": "bytes"}
            if kind == "comma-inside-strong":
                hdrs["ETag"] = '"a,b"'
            elif kind == "comma-inside-weak":
                hdrs["ETag"] = 'W/"a,b"'
            self._send_empty(200, hdrs)
            return

        if path in ("/lm-resume-changed-new-etag", "/lm-resume-dropped-new-etag", "/lm-resume-matching-new-etag"):
            self._send_empty(
                200,
                {
                    "Content-Length": "8",
                    "Accept-Ranges": "bytes",
                    "Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT",
                },
            )
            return

        if path == "/head-lm-range-missing-lm":
            # Omit Accept-Ranges on HEAD so pardl probes Range 0-0 and reconciles HEAD + Range
            self._send_empty(
                200,
                {
                    "Content-Length": "8",
                    "Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT",
                },
            )
            return

        if path == "/etag-300-asset":
            with state.lock:
                ver = state.long_etag_version
            tag = '"' + ("x" * 297) + str(ver) + '"'
            self._send_empty(
                200,
                {
                    "Content-Length": str(total),
                    "Accept-Ranges": "bytes",
                    "ETag": tag,
                },
            )
            return

        if path == "/small8":
            self._send_empty(200, {"Content-Length": "8", "Accept-Ranges": "bytes"})
            return

        if path == "/head-range-mismatch":
            self._send_empty(200, {"Content-Length": "8"})
            return

        if path == "/fallback-changed-len":
            self._send_empty(
                200,
                {
                    "Content-Length": "8",
                    "Accept-Ranges": "none",
                    "ETag": '"v1"',
                },
            )
            return

        if path == "/fallback-412":
            self._send_empty(
                200,
                {
                    "Content-Length": "8",
                    "Accept-Ranges": "bytes",
                    "ETag": '"v1"',
                },
            )
            return

        if path.startswith("/long-url/"):
            self._send_empty(
                200,
                {
                    "Content-Length": str(total),
                    "Accept-Ranges": "bytes",
                },
            )
            return

        if path == "/empty-head":
            self._send_empty(200, {"Content-Length": "0", "Accept-Ranges": "bytes"})
            return

        if path == "/huge-plan":
            # 65 GiB virtual file: exceeds MAX_CHUNKS (1,048,576) with --chunk-size 64K
            self._send_empty(
                200,
                {
                    "Content-Length": str(65 * 1024 * 1024 * 1024),
                    "Accept-Ranges": "bytes",
                },
            )
            return

        if path in ("/no-range", "/chunked-200-trailer"):
            self._send_empty(
                200,
                {
                    "Content-Length": str(total),
                    "Accept-Ranges": "none",
                },
            )
            return

        if path == "/etag-asset":
            with state.lock:
                ver = state.etag_version
            self._send_empty(
                200,
                {
                    "Content-Length": str(total),
                    "Accept-Ranges": "bytes",
                    "ETag": f'"v{ver}"',
                },
            )
            return

        if path in (
            "/asset",
            "/lie-range",
            "/flaky",
            "/excess",
            "/hung",
            "/resume",
            "/missing-cr",
            "/bad-cr-start",
            "/bad-cr-end-over",
            "/bad-cr-end-cl-mismatch",
            "/bad-cr-total",
            "/chunked-206-trailer",
            "/chunked-206-notrailer",
            "/mixed-200",
            "/slow-first-chunk",
            "/lock-hold",
            "/no-head-etag-mixed",
            "/etag-disappeared",
            "/ambiguous-206",
            "/etag-256-mixed",
            "/etag-huge",
            "/etag-dup-conflict",
            "/chunked-206-excess",
            "/chunked-206-bad-term",
        ):
            self._send_empty(
                200,
                {
                    "Content-Length": str(total),
                    "Accept-Ranges": "bytes",
                },
            )
            return

        self._send_empty(404)

    def do_GET(self) -> None:
        state = self.server.state
        parts = urlsplit(self.path)
        path = parts.path
        payload = state.payload
        total = len(payload)
        rng = self._parse_range(total)

        with state.lock:
            state.get_requests.append(
                {
                    "path": path,
                    "full_path": self.path,
                    "query": parts.query,
                    "range": rng,
                    "referer": self.headers.get("Referer"),
                    "x_token": self.headers.get("X-Test-Token"),
                    "x_custom": self.headers.get("X-Custom"),
                    "authorization": self.headers.get("Authorization"),
                    "if_match": self.headers.get("If-Match"),
                    "user_agent": self.headers.get("User-Agent"),
                }
            )

        if path == "/redirect":
            target = (
                f"http://127.0.0.1:{self.server.server_port}"
                f"/asset?token=ok&msg=hello%20world"
            )
            self._send_empty(302, {"Location": target})
            return

        if path in ("/xorigin-redir", "/xorigin-no-range"):
            if self.headers.get("Authorization") != "Bearer dummy-secret":
                self._send_empty(401)
                return
            dest = "/asset" if path == "/xorigin-redir" else "/no-range"
            target = f"http://127.0.0.1:{state.secondary_port}{dest}"
            self._send_empty(302, {"Location": target})
            return

        if path == "/bad-probe-206":
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Content-Range", "bytes 0-0/0")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/probe-wide-206":
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Content-Range", "bytes 0-1/8")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self._safe_write(b"ab")
            return

        if path == "/ambiguous-200-cl0":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Content-Length", "0")
            self.end_headers()
            self._write_chunked(b"12345678")
            return

        if path == "/head-range-mismatch":
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Content-Range", "bytes 0-0/16")
            self.send_header("Content-Length", "1")
            self.end_headers()
            self._safe_write(b"a")
            return

        if path == "/small8":
            small = b"abcdefgh"
            s_rng = self._parse_range(len(small))
            if s_rng is None:
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(len(small)))
                self.end_headers()
                self._safe_write(small)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{len(small)}")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            self.end_headers()
            self._safe_write(small[s0 : s1 + 1])
            return

        if path == "/no-head-etag-mixed":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            ver = 1 if start == 0 else 2
            src = payload if ver == 1 else state.alt_payload
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", f'"v{ver}"')
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(src[start : end + 1])
            return

        if path == "/etag-disappeared":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(state.alt_payload[start : end + 1])
            return

        if path == "/fallback-changed-len":
            # Ignores If-Match and serves a changed 3-byte 200 response after HEAD promised 8 bytes
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("ETag", '"v1"')
            self.send_header("Content-Length", "3")
            self.end_headers()
            self._safe_write(b"xyz")
            return

        if path == "/fallback-412":
            if rng is not None:
                # Ignore Range to force single-stream fallback (carrying matching ETag so fallback is allowed)
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("ETag", '"v1"')
                self.send_header("Content-Length", "8")
                self.end_headers()
                self._safe_write(b"abcdefgh")
                return
            # On single-stream fallback GET, honor If-Match and return 412
            if self.headers.get("If-Match") == '"v1"':
                self._send_empty(412, {"ETag": '"v2"'})
                return
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("ETag", '"v2"')
            self.send_header("Content-Length", "8")
            self.end_headers()
            self._safe_write(b"12345678")
            return

        if path in (
            "/fallback-200-drop-lm",
            "/fallback-200-bad-len",
            "/fallback-200-etag-change",
        ):
            self.send_response(200)
            self.send_header("Connection", "close")
            if path == "/fallback-200-drop-lm":
                # Keeps matching ETag and length, but drops Last-Modified established by HEAD/checkpoint
                self.send_header("ETag", '"dual-v1"')
                self.send_header("Content-Length", "8")
                self.end_headers()
                self._safe_write(b"EFGHEFGH")
            elif path == "/fallback-200-bad-len":
                # Keeps matching ETag + Last-Modified, but Content-Length disagrees with expected 8
                self.send_header("ETag", '"dual-v1"')
                self.send_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")
                self.send_header("Content-Length", "16")
                self.end_headers()
                self._safe_write(b"0123456789ABCDEF")
            else:
                # Changes ETag while keeping Last-Modified and length
                self.send_header("ETag", '"dual-v2"')
                self.send_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")
                self.send_header("Content-Length", "8")
                self.end_headers()
                self._safe_write(b"EFGHEFGH")
            return

        if path == "/upper8":
            upper = b"ABCDEFGH"
            s_rng = self._parse_range(len(upper))
            if s_rng is None:
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(len(upper)))
                self.end_headers()
                self._safe_write(upper)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{len(upper)}")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            self.end_headers()
            self._safe_write(upper[s0 : s1 + 1])
            return

        if path == "/upper8-no-range":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "none")
            self.send_header("Content-Length", "8")
            self.end_headers()
            # A partial first body exercises rewind on the duplicated file descriptor.
            if parts.query == "pause-head" and state.first_get_for_range(path, None):
                self._safe_write(b"ABC")
            else:
                self._safe_write(b"ABCDEFGH")
            return

        if path in ("/etag-16k-backslashes", "/etag-16k-backslashes-mutate"):
            sz = 131072
            s_rng = self._parse_range(sz)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            length = s1 - s0 + 1
            bs_tag = '"' + ("\\" * 16382) + '"'
            if path == "/etag-16k-backslashes-mutate" and s0 > 0:
                tag = '"' + ("\\" * 16381) + 'x"'
                body = b"E" * length
            else:
                tag = bs_tag
                body = payload[s0 : s1 + 1]
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", tag)
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{sz}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(body)
            return

        if path in ("/cond-14k-bs", "/cond-14k-bs-no-range"):
            sz = 131072
            bs_tag = '"' + ("\\" * 14000) + '"'
            if self.headers.get("If-Match") != bs_tag:
                self._send_empty(428, {"ETag": bs_tag})
                return
            if path == "/cond-14k-bs-no-range":
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Accept-Ranges", "none")
                self.send_header("ETag", bs_tag)
                self.send_header("Content-Length", str(sz))
                self.end_headers()
                self._safe_write(payload[:sz])
                return
            s_rng = self._parse_range(sz)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", bs_tag)
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{sz}")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            self.end_headers()
            self._safe_write(payload[s0 : s1 + 1])
            return

        if path.startswith("/long-orig-to-short-cond-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/short-cond-range"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/long-orig-to-short-cond-no-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/short-cond-no-range"
            self._send_empty(302, {"Location": target})
            return

        if path in ("/short-cond-range", "/short-cond-no-range"):
            sz = 131072
            if self.headers.get("If-Match") != '"v1"':
                self._send_empty(428, {"ETag": '"v1"'})
                return
            if path == "/short-cond-no-range":
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Accept-Ranges", "none")
                self.send_header("ETag", '"v1"')
                self.send_header("Content-Length", str(sz))
                self.end_headers()
                self._safe_write(payload[:sz])
                return
            s_rng = self._parse_range(sz)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", '"v1"')
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{sz}")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            self.end_headers()
            self._safe_write(payload[s0 : s1 + 1])
            return

        if path.startswith("/unicode-to-34k-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long34k-plain-range/{'a' * 34000}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/unicode-to-34k-no-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long34k-plain-no-range/{'a' * 34000}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/long34k-plain-range/") or path.startswith("/long34k-plain-no-range/"):
            sz = 131072
            if path.startswith("/long34k-plain-no-range/"):
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Accept-Ranges", "none")
                self.send_header("Content-Length", str(sz))
                self.end_headers()
                self._safe_write(payload[:sz])
                return
            s_rng = self._parse_range(sz)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{sz}")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            self.end_headers()
            self._safe_write(payload[s0 : s1 + 1])
            return

        if path.startswith("/unicode-to-29k-cond-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long29k-cond-range/{'a' * 29000}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/unicode-to-29k-cond-no-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/long29k-cond-no-range/{'a' * 29000}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/long29k-cond-range/") or path.startswith("/long29k-cond-no-range/"):
            sz = 131072
            tag_4k = '"' + ("e" * 4000) + '"'
            if self.headers.get("If-Match") != tag_4k:
                with state.lock:
                    state.retry_428_seen += 1
                self._send_empty(428, {"ETag": tag_4k})
                return
            if path.startswith("/long29k-cond-no-range/"):
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Accept-Ranges", "none")
                self.send_header("ETag", tag_4k)
                self.send_header("Content-Length", str(sz))
                self.end_headers()
                self._safe_write(payload[:sz])
                return
            s_rng = self._parse_range(sz)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", tag_4k)
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{sz}")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            self.end_headers()
            self._safe_write(payload[s0 : s1 + 1])
            return

        if path.startswith("/long-orig-to-short-503-cond-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/short-503-cond-range"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/long-orig-to-short-503-cond-no-range/"):
            target = f"http://127.0.0.1:{self.server.server_port}/short-503-cond-no-range"
            self._send_empty(302, {"Location": target})
            return

        if (
            path.startswith("/unicode-to-31400-orig503-range/")
            or path.startswith("/unicode-to-31400-orig503-no-range/")
            or path.startswith("/unicode-to-31400-both503-range/")
            or path.startswith("/unicode-to-31400-both503-no-range/")
        ):
            # Original URL returns 503 on GET while HEAD redirected to the 31,400-char target
            self._send_empty(503)
            return

        if (
            path.startswith("/long31400-cond-range/")
            or path.startswith("/long31400-cond-no-range/")
            or path.startswith("/long31400-flaky503-range/")
            or path.startswith("/long31400-flaky503-no-range/")
        ):
            sz = 131072
            if self.headers.get("If-Match") != '"v31400"':
                with state.lock:
                    state.retry_428_seen += 1
                self._send_empty(428, {"ETag": '"v31400"'})
                return
            is_flaky = path.startswith("/long31400-flaky503-range/") or path.startswith("/long31400-flaky503-no-range/")
            if is_flaky:
                key = "/long31400-flaky503-range/" if path.startswith("/long31400-flaky503-range/") else "/long31400-flaky503-no-range/"
                with state.lock:
                    sent_503 = state.retry_503_sent.get(key, 0)
                    if sent_503 == 0:
                        state.retry_503_sent[key] = 1
                        do_503 = True
                    else:
                        do_503 = False
                if do_503:
                    self._send_empty(503, {"ETag": '"v31400"'})
                    return
            is_no_range = path.startswith("/long31400-cond-no-range/") or path.startswith("/long31400-flaky503-no-range/")
            if is_no_range:
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Accept-Ranges", "none")
                self.send_header("ETag", '"v31400"')
                self.send_header("Content-Length", str(sz))
                self.end_headers()
                self._safe_write(payload[:sz])
                return
            s_rng = self._parse_range(sz)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", '"v31400"')
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{sz}")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            self.end_headers()
            self._safe_write(payload[s0 : s1 + 1])
            return

        if path.startswith("/probe-target-31400-503/"):
            self._send_empty(503, {"ETag": '"vprobe1"'})
            return

        if path in ("/probe-redir-31400-orig206", "/probe-redir-31400-orig-bad-etag"):
            sz = 131072
            s_rng = self._parse_range(sz)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            etag = '"vprobe1"' if path == "/probe-redir-31400-orig206" else '"vprobe-stale"'
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", etag)
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{sz}")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            self.end_headers()
            self._safe_write(payload[s0 : s1 + 1])
            return

        if path == "/probe-redir-31400-flaky-both":
            self._send_empty(503)
            return

        if path in ("/probe-redir-31400-orig404", "/probe-redir-head503", "/probe-redir-head404", "/probe-orig-cdn"):
            self._send_empty(404)
            return

        if path in ("/probe-target-403", "/probe-target-405"):
            self._send_empty(int(path[-3:]))
            return

        if path == "/probe-short-cdn":
            # Fail the first probe and the first transfer, then redirect each retry.
            if state.first_get_for_range(path, rng):
                self._send_empty(503)
            else:
                self._send_empty(302, {"Location": f"/probe-cdn-206?pad={'x' * 29000}"})
            return

        if path in ("/probe-orig-206", "/probe-orig-200", "/probe-short-206", "/probe-short-200", "/probe-cdn-206"):
            tag = '"' + "e" * 4000 + '"'
            if rng == (0, 0):
                if path.startswith("/probe-short-"):
                    self._send_empty(503)
                    return
            elif self.headers.get("If-Match") != tag:
                self._send_empty(428)
                return
            sz = 131072
            partial = path.endswith("-206") and rng is not None
            start, end = rng if partial else (0, sz - 1)
            self.send_response(206 if partial else 200)
            self.send_header("Connection", "close")
            self.send_header("ETag", tag)
            if partial:
                self.send_header("Content-Range", f"bytes {start}-{end}/{sz}")
            self.send_header("Content-Length", str(end - start + 1))
            self.end_headers()
            self._safe_write(payload[start : end + 1])
            return

        first_probe_error = {
            "/probe-redir-target403": 503,
            "/probe-redir-overflow403": 403,
            "/probe-redir-both405": 405,
            "/probe-target-retry": 503,
        }.get(path)
        if path.startswith("/probe-target-31400-flaky/"):
            first_probe_error = 503
        if first_probe_error is not None:
            sz = 131072
            if rng == (0, 0) and state.first_get_for_range(path, rng):
                self._send_empty(first_probe_error, {"ETag": '"vprobe2"'})
                return
            s_rng = self._parse_range(sz)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", '"vprobe2"')
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{sz}")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            self.end_headers()
            self._safe_write(payload[s0 : s1 + 1])
            return

        if path in ("/short-503-cond-range", "/short-503-cond-no-range"):
            sz = 131072
            tag_4k = '"' + ("e" * 4000) + '"'
            if self.headers.get("If-Match") != tag_4k:
                with state.lock:
                    state.retry_428_seen += 1
                self._send_empty(428, {"ETag": tag_4k})
                return
            with state.lock:
                sent_503 = state.retry_503_sent.get(path, 0)
                if sent_503 == 0:
                    state.retry_503_sent[path] = 1
                    do_503 = True
                else:
                    do_503 = False
            if do_503:
                self._send_empty(503, {"ETag": tag_4k})
                return
            if path == "/short-503-cond-no-range":
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Accept-Ranges", "none")
                self.send_header("ETag", tag_4k)
                self.send_header("Content-Length", str(sz))
                self.end_headers()
                self._safe_write(payload[:sz])
                return
            s_rng = self._parse_range(sz)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", tag_4k)
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{sz}")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            self.end_headers()
            self._safe_write(payload[s0 : s1 + 1])
            return

        if path == "/ambiguous-206":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._write_chunked(payload[start : end + 1])
            return

        if path.startswith("/long-url/"):
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            # Serve expected payload ONLY when the exact full >16.9 KB path arrived intact
            src = payload if path.endswith("-END-MARKER") and len(path) > 16900 else state.alt_payload
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(src[start : end + 1])
            return

        if path == "/empty-416":
            self._send_empty(416, {"Content-Range": "bytes */0"})
            return

        if path == "/empty-head":
            self._send_empty(200, {"Content-Length": "0"})
            return

        if path in ("/no-range", "/lie-range"):
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Content-Length", str(total))
            if path == "/no-range":
                self.send_header("Accept-Ranges", "none")
            self.end_headers()
            step = 65536
            for off in range(0, total, step):
                if not self._safe_write(payload[off : off + step]):
                    return
            return

        # B3: Chunked 200 with HTTP trailer
        if path == "/chunked-200-trailer":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Trailer", "X-Trailer")
            self.end_headers()
            self._write_chunked(payload, b"X-Trailer: trailing-junk\r\n")
            return

        # B3: Chunked 206 with and without HTTP trailer
        if path in ("/chunked-206-trailer", "/chunked-206-notrailer"):
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Transfer-Encoding", "chunked")
            if path == "/chunked-206-trailer":
                self.send_header("Trailer", "X-Trailer")
            self.end_headers()
            trailer = b"X-Trailer: 13-byte-junk!\r\n" if path == "/chunked-206-trailer" else None
            self._write_chunked(payload[start : end + 1], trailer)
            return

        # B2: Missing Content-Range on 206 with wrong payload
        if path == "/missing-cr":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(b"\x55" * length)
            return

        # B2: Bad Content-Range start / end / total
        if path in ("/bad-cr-start", "/bad-cr-end-over", "/bad-cr-end-cl-mismatch", "/bad-cr-total"):
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            self.send_response(206)
            self.send_header("Connection", "close")
            if path == "/bad-cr-start":
                bad_s = start + 1 if start + 1 <= end else max(0, start - 1)
                self.send_header("Content-Range", f"bytes {bad_s}-{end}/{total}")
                self.send_header("Content-Length", str(length))
            elif path == "/bad-cr-end-over":
                bad_e = min(total - 1, end + 16) if end + 1 < total else end + 16
                self.send_header("Content-Range", f"bytes {start}-{bad_e}/{total}")
                self.send_header("Content-Length", str(bad_e - start + 1))
            elif path == "/bad-cr-end-cl-mismatch":
                bad_e = start + 100 if end - start > 200 else start
                self.send_header("Content-Range", f"bytes {start}-{bad_e}/{total}")
                self.send_header("Content-Length", str(length))
            elif path == "/bad-cr-total":
                self.send_header("Content-Range", f"bytes {start}-{end}/{total + 1024}")
                self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(b"\xaa" * length)
            return

        # Mixed HTTP 200 + stalled non-zero range workers
        if path == "/mixed-200":
            if rng is None:
                # Single-stream fallback request -> serve full valid payload
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(total))
                self.end_headers()
                self._safe_write(payload)
                return
            start, _end = rng
            if start == 0:
                # Delay slightly so the second worker enters the stalled range first
                time.sleep(0.15)
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(total))
                self.end_headers()
                self._safe_write(payload[:4096])
                return
            # Stall non-zero range worker until killed by cancellation
            state.stop_event.wait(timeout=10.0)
            return

        # Interrupted checkpoint resume: hold chunk 0 while serving later chunks fast
        if path == "/slow-first-chunk":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            if start == 0 and not state.slow_first_chunk_hold.is_set():
                state.slow_first_chunk_seen.set()
                state.slow_first_chunk_hold.wait(timeout=15.0)
                return
            self._safe_write(payload[start : end + 1])
            return

        # Simultaneous writer lock test: hold chunk 0 briefly until released
        if path == "/lock-hold":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            if start == 0:
                state.lock_hold_entered.set()
                state.lock_hold_event.wait(timeout=10.0)
            self._safe_write(payload[start : end + 1])
            return

        # Validator-checked endpoint (ETag v1 vs v2)
        if path == "/etag-asset":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            with state.lock:
                state.etag_gets += 1
                if state.etag_swap_after_first_get and state.etag_gets > 1:
                    state.etag_version = 2
                ver = state.etag_version
            cur_etag = f'"v{ver}"'
            req_if_match = self.headers.get("If-Match")
            if req_if_match and req_if_match != cur_etag:
                self._send_empty(412, {"ETag": cur_etag})
                return
            src = payload if ver == 1 else state.alt_payload
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", cur_etag)
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(src[start : end + 1])
            return

        # Test 5: Flaky server dropping connections mid-chunk on first 3 large range requests.
        if path == "/flaky":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            should_drop = False
            drop_after = 65536
            with state.lock:
                if state.flaky_drops_done < 3 and length >= 131072:
                    state.flaky_drops_done += 1
                    state.flaky_dropped_ranges.append((start, end, drop_after))
                    should_drop = True

            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()

            if should_drop:
                self._safe_write(payload[start : start + drop_after])
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                return

            self._safe_write(payload[start : end + 1])
            return

        # Test 6: Server sending excess trailing garbage bytes beyond the requested range.
        if path == "/excess":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            extra = b"\xee" * 8192
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.end_headers()
            self._safe_write(payload[start : end + 1] + extra)
            return

        # Test 7: First non-trivial range request stalls past --timeout; retries succeed.
        if path == "/hung":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            should_hang = False
            with state.lock:
                if not state.hung_triggered and length > 1:
                    state.hung_triggered = True
                    should_hang = True

            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()

            if should_hang:
                prefix = min(4096, length)
                self._safe_write(payload[start : start + prefix])
                state.stop_event.wait(timeout=15.0)
                return

            self._safe_write(payload[start : end + 1])
            return

        if path in ("/long-redir-no-head", "/long-redir-head"):
            long_seg = "a" * 16950 + "-END-MARKER"
            target = f"http://127.0.0.1:{self.server.server_port}/long-url/{long_seg}"
            self._send_empty(302, {"Location": target})
            return

        if path in (
            "/long-redir-34k-head",
            "/long-redir-34k-head-no-ar",
            "/long-redir-34k-no-head",
            "/long-redir-34k-no-range",
        ):
            long_seg = "b" * 34000 + "-END-MARKER"
            prefix = (
                "/long-url-no-ar/"
                if path == "/long-redir-34k-head-no-ar"
                else ("/long-url-no-range/" if path == "/long-redir-34k-no-range" else "/long-url/")
            )
            target = f"http://127.0.0.1:{self.server.server_port}{prefix}{long_seg}"
            self._send_empty(302, {"Location": target})
            return

        if path.startswith("/long-url-no-ar/"):
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            src = payload if path.endswith("-END-MARKER") and len(path) > 34000 else state.alt_payload
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(src[start : end + 1])
            return

        if path.startswith("/long-url-no-range/"):
            src = payload if path.endswith("-END-MARKER") and len(path) > 34000 else state.alt_payload
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "none")
            self.send_header("Content-Length", str(total))
            self.end_headers()
            self._safe_write(src)
            return

        if path.startswith("/redir-chain/"):
            rem = int(path.rsplit("/", 1)[1])
            if rem > 0:
                target = f"http://127.0.0.1:{self.server.server_port}/redir-chain/{rem - 1}"
            else:
                target = f"http://127.0.0.1:{self.server.server_port}/small8"
            self._send_empty(302, {"Location": target})
            return

        if path in (
            "/dual-val-etag-drop-lm",
            "/dual-val-new-lm-changes",
            "/dual-val-new-lm-drops",
            "/dual-val-new-lm-consistent",
        ):
            sz = 131072
            s_rng = self._parse_range(sz)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            length = s1 - s0 + 1
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", '"dual-v1"')
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{sz}")
            self.send_header("Content-Length", str(length))
            if path == "/dual-val-etag-drop-lm":
                if s0 == 0:
                    self.send_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")
                    body = b"a" * length
                else:
                    # Drops established Last-Modified while keeping matching ETag
                    body = b"E" * length
            elif path == "/dual-val-new-lm-changes":
                if s0 == 0:
                    self.send_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")
                    body = b"a" * length
                else:
                    self.send_header("Last-Modified", "Tue, 02 Jan 2024 00:00:00 GMT")
                    body = b"E" * length
            elif path == "/dual-val-new-lm-drops":
                if s0 == 0:
                    self.send_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")
                    body = b"a" * length
                else:
                    body = b"E" * length
            else:
                self.send_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")
                body = (b"a" * 65536 + b"b" * 65536)[s0 : s1 + 1]
            self.end_headers()
            self._safe_write(body)
            return

        if path == "/dual-val-head-range-drop-lm":
            s_rng = self._parse_range(8)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", '"dual-v1"')
            self.send_header("Content-Range", f"bytes {s0}-{s1}/8")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            # Keeps matching ETag but omits Last-Modified established by HEAD
            self.end_headers()
            self._safe_write(b"EFGHEFGH"[s0 : s1 + 1])
            return

        if path == "/dual-val-resume-drop-lm":
            s_rng = self._parse_range(8)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", '"dual-v1"')
            self.send_header("Content-Range", f"bytes {s0}-{s1}/8")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            self.end_headers()
            self._safe_write(b"EFGHEFGH"[s0 : s1 + 1])
            return

        if path == "/dual-val-fallback-drop-lm":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("ETag", '"dual-v1"')
            self.send_header("Content-Length", "8")
            # Keeps matching ETag but drops Last-Modified from HEAD
            self.end_headers()
            self._safe_write(b"EFGHEFGH")
            return

        if path == "/etag-odd-v3":
            sz = 131072
            s_rng = self._parse_range(sz)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            length = s1 - s0 + 1
            odd_tag = '"' + ("q" * 295) + '"'
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", odd_tag)
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{sz}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(payload[s0 : s1 + 1])
            return

        if path.startswith("/etag-syntax-"):
            s_rng = self._parse_range(8)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {s0}-{s1}/8")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            kind = path[len("/etag-syntax-"):]
            if kind == "empty":
                self.send_header("ETag", "")
            elif kind == "internal-quote":
                self.send_header("ETag", '"abc"def"')
            elif kind == "comma-strong":
                self.send_header("ETag", '"a", "b"')
            elif kind == "comma-weak":
                self.send_header("ETag", 'W/"a", W/"b"')
            elif kind == "space":
                self.send_header("ETag", '"a b"')
            elif kind == "lower-weak":
                self.send_header("ETag", 'w/"v1"')
            elif kind == "weak-conflict":
                self.send_header("ETag", 'W/"v1"')
                self.send_header("ETag", 'W/"v2"')
            elif kind == "weak-oversized":
                self.send_header("ETag", 'W/"' + ("z" * 18000) + '"')
            elif kind == "weak-ok":
                self.send_header("ETag", 'W/"v1"')
            elif kind == "weak-dup-same":
                self.send_header("ETag", 'W/"v1"')
                self.send_header("ETag", 'W/"v1"')
            elif kind == "comma-inside-strong":
                self.send_header("ETag", '"a,b"')
            elif kind == "comma-inside-weak":
                self.send_header("ETag", 'W/"a,b"')
            self.end_headers()
            self._safe_write(b"abcdefgh"[s0 : s1 + 1])
            return

        if path in ("/lm-resume-changed-new-etag", "/lm-resume-dropped-new-etag", "/lm-resume-matching-new-etag"):
            s_rng = self._parse_range(8)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            length = s1 - s0 + 1
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {s0}-{s1}/8")
            self.send_header("Content-Length", str(length))
            if path == "/lm-resume-changed-new-etag":
                self.send_header("Last-Modified", "Tue, 02 Jan 2024 00:00:00 GMT")
                self.send_header("ETag", '"v2"')
                body = b"BBBBBBBB"[s0 : s1 + 1]
            elif path == "/lm-resume-dropped-new-etag":
                self.send_header("ETag", '"v2"')
                body = b"BBBBBBBB"[s0 : s1 + 1]
            else:
                self.send_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")
                self.send_header("ETag", '"v1"')
                body = b"AAAAAAAA"[s0 : s1 + 1]
            self.end_headers()
            self._safe_write(body)
            return

        if path == "/head-lm-range-missing-lm":
            s_rng = self._parse_range(8)
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {s0}-{s1}/8")
            self.send_header("Content-Length", str(s1 - s0 + 1))
            # Deliberately omit Last-Modified on Range 0-0 after HEAD provided one
            self.end_headers()
            self._safe_write(b"abcdefgh"[s0 : s1 + 1])
            return

        if path == "/etag-256-mixed":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            # Exact 256-byte strong ETags ("..." = 1 + 254 + 1 = 256 bytes)
            tag = ('"' + ("a" * 254) + '"') if start == 0 else ('"' + ("b" * 254) + '"')
            src = payload if start == 0 else state.alt_payload
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", tag)
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(src[start : end + 1])
            return

        if path == "/etag-300-asset":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            with state.lock:
                ver = state.long_etag_version
            cur_tag = '"' + ("x" * 297) + str(ver) + '"'
            req_if_match = self.headers.get("If-Match")
            if req_if_match and req_if_match != cur_tag:
                self._send_empty(412, {"ETag": cur_tag})
                return
            src = payload if ver == 1 else state.alt_payload
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", cur_tag)
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(src[start : end + 1])
            return

        if path == "/etag-huge":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            # > VALIDATOR_MAX_LEN (16384): must be rejected explicitly, never silently discarded
            huge_tag = '"' + ("z" * 18000) + '"'
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", huge_tag)
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(payload[start : end + 1])
            return

        if path == "/etag-dup-conflict":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            length = end - start + 1
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", '"first-tag"')
            self.send_header("ETag", '"second-tag"')
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self._safe_write(payload[start : end + 1])
            return

        if path in (
            "/probe-chunked-0b",
            "/probe-chunked-2b",
            "/probe-close-0b",
            "/probe-close-2b",
            "/probe-chunked-1b",
            "/probe-close-1b",
        ):
            small = b"abcdefgh"
            s_rng = self._parse_range(len(small))
            if s_rng is None:
                self._send_empty(400)
                return
            s0, s1 = s_rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {s0}-{s1}/{len(small)}")
            is_chunked = "chunked" in path
            if is_chunked:
                self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            if s0 == 0 and s1 == 0:
                if path.endswith("-0b"):
                    body = b""
                elif path.endswith("-2b"):
                    body = b"ab"
                else:
                    body = b"a"
            else:
                body = small[s0 : s1 + 1]
            if is_chunked:
                self._write_chunked(body)
            elif body:
                self._safe_write(body)
            return

        if path == "/chunked-206-excess":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self._write_chunked(payload[start : end + 1] + b"X" * 16)
            return

        if path == "/chunked-206-bad-term":
            if rng is None:
                self._send_empty(400)
                return
            start, end = rng
            piece = payload[start : end + 1]
            self.send_response(206)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            # Send chunk payload without the terminating "0\r\n\r\n" chunk
            self._safe_write(f"{len(piece):x}\r\n".encode("ascii") + piece + b"\r\n")
            return

        # Standard Range-capable endpoints: /asset, /no-head, /resume
        if path in ("/asset", "/no-head", "/resume"):
            if rng is not None:
                start, end = rng
                length = end - start + 1
                self.send_response(206)
                self.send_header("Connection", "close")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                self._safe_write(payload[start : end + 1])
                return

            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(total))
            self.end_headers()
            self._safe_write(payload)
            return

        self._send_empty(404)


class PardlHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, payload: bytes, alt_payload: bytes) -> None:
        self.state = ServerState(payload, alt_payload)
        super().__init__(("127.0.0.1", 0), PardlTestHandler)

    def handle_error(self, request: object, client_address: object) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError)):
            return
        super().handle_error(request, client_address)


def run_pardl(
    exe: Path,
    args: list[str],
    timeout: int = 60,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = [str(exe), *args]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(cwd) if cwd else None,
        env=env,
        check=False,
    )


def assert_eq(actual: object, expected: object, label: str) -> None:
    if actual != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {actual!r}")


class TestCtx:
    def __init__(
        self,
        exe: Path,
        base_url: str,
        state: ServerState,
        secondary_state: ServerState,
        expected_sha: str,
        alt_sha: str,
        workdir: Path,
    ) -> None:
        self.exe = exe
        self.base_url = base_url
        self.state = state
        self.secondary_state = secondary_state
        self.expected_sha = expected_sha
        self.alt_sha = alt_sha
        self.workdir = workdir


# ---------- Baseline Tests (1-8) ----------

def test_01_redirect_headers_spaces_status(tc: TestCtx) -> None:
    url = f"{tc.base_url}/redirect?a=1&b=hello%20world"
    out_dir = tc.workdir / "dir with spaces"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "redirected file.bin"
    status_file = tc.workdir / "status info.json"

    res = run_pardl(
        tc.exe,
        [
            url,
            str(out_file),
            "--streams", "4",
            "--chunk-size", "256K",
            "--header", "Referer: https://akirabox.example/file/123",
            "--header", "X-Test-Token: tok-987",
            "--user-agent", "pardl-test-agent/0.1",
            "--status", str(status_file),
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res.returncode, 0, f"exit code (stderr={res.stderr.strip()!r})")
    assert_eq(out_file.stat().st_size, len(tc.state.payload), "file size")
    assert_eq(sha256_file(out_file), tc.expected_sha, "SHA-256")
    assert not Path(f"{out_file}.pardl").exists(), "sidecar .pardl should be deleted"

    asset_gets = [r for r in tc.state.get_requests if r["path"] == "/asset"]
    assert asset_gets, "expected GET requests to redirected /asset endpoint"
    for req in asset_gets:
        qs = parse_qs(str(req["query"]))
        assert_eq(qs.get("token"), ["ok"], "redirected query token")
        assert_eq(qs.get("msg"), ["hello world"], "redirected query msg (%20 preserved)")
        assert_eq(req["referer"], "https://akirabox.example/file/123", "Referer header")
        assert_eq(req["x_token"], "tok-987", "X-Test-Token header")
        assert_eq(req["user_agent"], "pardl-test-agent/0.1", "User-Agent header")

    assert status_file.exists(), "status JSON file missing"
    status = json.loads(status_file.read_text(encoding="utf-8"))
    assert_eq(status["url"], url, "status.url")
    assert_eq(status["output"], str(out_file), "status.output")
    assert_eq(status["total_bytes"], len(tc.state.payload), "status.total_bytes")
    assert_eq(status["downloaded_bytes"], len(tc.state.payload), "status.downloaded_bytes")
    assert_eq(status["active_streams"], 0, "status.active_streams")
    assert_eq(status["done"], True, "status.done")
    assert isinstance(status["approx_speed_bps"], int) and status["approx_speed_bps"] >= 0


def test_02_head_405_range_probe_fallback(tc: TestCtx) -> None:
    out_file = tc.workdir / "head_405.bin"
    res = run_pardl(
        tc.exe,
        [f"{tc.base_url}/no-head", str(out_file), "--streams", "4", "--chunk-size", "256K", "--no-resume", "--quiet"],
    )
    assert_eq(res.returncode, 0, f"exit code (stderr={res.stderr.strip()!r})")
    assert_eq(sha256_file(out_file), tc.expected_sha, "SHA-256")
    assert "/no-head" in tc.state.head_paths, "expected HEAD attempt before fallback"
    probe_gets = [r for r in tc.state.get_requests if r["path"] == "/no-head" and r["range"] == (0, 0)]
    assert probe_gets, "expected Range: bytes=0-0 fallback probe after 405 HEAD"


def test_03_no_range_single_stream_fallback(tc: TestCtx) -> None:
    out_file = tc.workdir / "no_range.bin"
    res = run_pardl(
        tc.exe,
        [f"{tc.base_url}/no-range", str(out_file), "--streams", "4", "--no-resume", "--quiet"],
    )
    assert_eq(res.returncode, 0, f"exit code (stderr={res.stderr.strip()!r})")
    assert_eq(out_file.stat().st_size, len(tc.state.payload), "file size")
    assert_eq(sha256_file(out_file), tc.expected_sha, "SHA-256")
    full_gets = [r for r in tc.state.get_requests if r["path"] == "/no-range" and r["range"] is None]
    assert full_gets, "expected single-stream GET without Range header"


def test_04_http_200_to_range_fallback(tc: TestCtx) -> None:
    out_file = tc.workdir / "lie_range.bin"
    res = run_pardl(
        tc.exe,
        [f"{tc.base_url}/lie-range", str(out_file), "--streams", "4", "--chunk-size", "256K", "--no-resume", "--quiet"],
    )
    assert_eq(res.returncode, 0, f"exit code (stderr={res.stderr.strip()!r})")
    assert_eq(out_file.stat().st_size, len(tc.state.payload), "file size")
    assert_eq(sha256_file(out_file), tc.expected_sha, "SHA-256")
    ranged = [r for r in tc.state.get_requests if r["path"] == "/lie-range" and r["range"] is not None]
    unranged = [r for r in tc.state.get_requests if r["path"] == "/lie-range" and r["range"] is None]
    assert ranged, "expected initial Range GETs before detecting 200 OK"
    assert unranged, "expected fallback single-stream GET after 200 OK to Range"


def test_05_flaky_midchunk_disconnect_retry(tc: TestCtx) -> None:
    out_file = tc.workdir / "flaky.bin"
    res = run_pardl(
        tc.exe,
        [f"{tc.base_url}/flaky", str(out_file), "--streams", "4", "--chunk-size", "256K", "--retries", "5", "--no-resume", "--quiet"],
    )
    assert_eq(res.returncode, 0, f"exit code (stderr={res.stderr.strip()!r})")
    assert_eq(out_file.stat().st_size, len(tc.state.payload), "file size")
    assert_eq(sha256_file(out_file), tc.expected_sha, "SHA-256")
    assert tc.state.flaky_drops_done >= 1, "expected server to inject mid-chunk disconnects"

    expected_resume_starts = {(start + sent, end) for (start, end, sent) in tc.state.flaky_dropped_ranges}
    observed_ranges = {r["range"] for r in tc.state.get_requests if r["path"] == "/flaky"}
    assert expected_resume_starts & observed_ranges, (
        f"expected byte-accurate retry range in {expected_resume_starts}, saw {observed_ranges}"
    )


def test_06_excess_bytes_clamped(tc: TestCtx) -> None:
    out_file = tc.workdir / "excess.bin"
    res = run_pardl(
        tc.exe,
        [f"{tc.base_url}/excess", str(out_file), "--streams", "4", "--chunk-size", "256K", "--no-resume", "--quiet"],
    )
    assert_eq(res.returncode, 0, f"exit code (stderr={res.stderr.strip()!r})")
    assert_eq(out_file.stat().st_size, len(tc.state.payload), "file size")
    assert_eq(sha256_file(out_file), tc.expected_sha, "SHA-256")


def test_07_hung_stream_timeout_recovery(tc: TestCtx) -> None:
    out_file = tc.workdir / "hung.bin"
    res = run_pardl(
        tc.exe,
        [f"{tc.base_url}/hung", str(out_file), "--streams", "4", "--chunk-size", "256K", "--timeout", "2", "--retries", "3", "--no-resume", "--quiet"],
        timeout=45,
    )
    assert_eq(res.returncode, 0, f"exit code (stderr={res.stderr.strip()!r})")
    assert_eq(out_file.stat().st_size, len(tc.state.payload), "file size")
    assert_eq(sha256_file(out_file), tc.expected_sha, "SHA-256")
    assert tc.state.hung_triggered, "expected hung stream path to trigger"


def test_08_tail_truncation_resume(tc: TestCtx) -> None:
    out_file = tc.workdir / "resume.bin"
    total = len(tc.state.payload)
    res1 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/resume", str(out_file), "--streams", "4", "--chunk-size", "256K", "--no-resume", "--quiet"],
    )
    assert_eq(res1.returncode, 0, f"initial download exit code (stderr={res1.stderr.strip()!r})")
    assert_eq(sha256_file(out_file), tc.expected_sha, "initial SHA-256")

    keep_bytes = (total * 5) // 8
    with out_file.open("r+b") as fp:
        fp.truncate(keep_bytes)
    assert_eq(out_file.stat().st_size, keep_bytes, "truncated file size")

    tc.state.reset_counters()
    res2 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/resume", str(out_file), "--streams", "4", "--chunk-size", "256K", "--quiet"],
    )
    assert_eq(res2.returncode, 0, f"resume exit code (stderr={res2.stderr.strip()!r})")
    assert_eq(out_file.stat().st_size, total, "resumed file size")
    assert_eq(sha256_file(out_file), tc.expected_sha, "resumed SHA-256")

    resume_gets = [r for r in tc.state.get_requests if r["path"] == "/resume"]
    assert resume_gets, "expected Range GETs for truncated tail"
    for req in resume_gets:
        rng = req["range"]
        assert isinstance(rng, tuple), f"expected Range tuple, got {rng!r}"
        assert rng[0] >= keep_bytes, f"resume re-fetched prefix byte {rng[0]} < kept prefix {keep_bytes}"


# ---------- 0.1.0 Review Regression Tests (9-20) ----------

def test_09_reject_missing_content_range_on_206(tc: TestCtx) -> None:
    out_file = tc.workdir / "missing_cr.bin"
    status_file = tc.workdir / "missing_cr.status.json"
    res = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/missing-cr",
            str(out_file),
            "--streams", "2",
            "--chunk-size", "256K",
            "--retries", "0",
            "--status", str(status_file),
            "--no-resume",
            "--quiet",
        ],
    )
    assert res.returncode != 0, "missing Content-Range on 206 must fail"
    assert "Content-Range" in res.stderr, f"expected Content-Range diagnostic, got: {res.stderr!r}"
    status = json.loads(status_file.read_text(encoding="utf-8"))
    assert_eq(status["done"], False, "status.done on missing Content-Range failure")


def test_10_reject_bad_content_range_bounds_and_total(tc: TestCtx) -> None:
    for ep in ("/bad-cr-start", "/bad-cr-end-over", "/bad-cr-end-cl-mismatch", "/bad-cr-total"):
        out_file = tc.workdir / f"{ep.lstrip('/')}.bin"
        res = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}{ep}",
                str(out_file),
                "--streams", "2",
                "--chunk-size", "256K",
                "--retries", "0",
                "--no-resume",
                "--quiet",
            ],
        )
        assert res.returncode != 0, f"{ep}: must reject invalid 206 Content-Range"


def test_11_reject_invalid_206_probe_and_accept_valid_empty(tc: TestCtx) -> None:
    # Invalid 206 bytes 0-0/0 must NOT succeed as an empty file
    bad_file = tc.workdir / "bad_empty.bin"
    res_bad = run_pardl(
        tc.exe,
        [f"{tc.base_url}/bad-probe-206", str(bad_file), "--retries", "0", "--no-resume", "--quiet"],
    )
    assert res_bad.returncode != 0, "206 bytes 0-0/0 must be rejected"
    assert not bad_file.exists(), "rejected 206 probe must not create output file"

    # Valid empty file via HEAD 200 Content-Length: 0
    empty1 = tc.workdir / "empty_head.bin"
    res_e1 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/empty-head", str(empty1), "--no-resume", "--quiet"],
    )
    assert_eq(res_e1.returncode, 0, f"empty HEAD exit code (stderr={res_e1.stderr.strip()!r})")
    assert_eq(empty1.stat().st_size, 0, "empty HEAD file size")

    # Valid empty file via 405 HEAD -> 416 Content-Range: bytes */0
    empty2 = tc.workdir / "empty_416.bin"
    res_e2 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/empty-416", str(empty2), "--no-resume", "--quiet"],
    )
    assert_eq(res_e2.returncode, 0, f"empty 416 exit code (stderr={res_e2.stderr.strip()!r})")
    assert_eq(empty2.stat().st_size, 0, "empty 416 file size")


def test_12_chunked_responses_with_http_trailers(tc: TestCtx) -> None:
    for ep, name in (
        ("/chunked-206-trailer", "chunked_206_trailer.bin"),
        ("/chunked-206-notrailer", "chunked_206_notrailer.bin"),
        ("/chunked-200-trailer", "chunked_200_trailer.bin"),
    ):
        out_file = tc.workdir / name
        res = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}{ep}",
                str(out_file),
                "--streams", "4",
                "--chunk-size", "256K",
                "--no-resume",
                "--quiet",
            ],
        )
        assert_eq(res.returncode, 0, f"{ep} exit code (stderr={res.stderr.strip()!r})")
        assert_eq(out_file.stat().st_size, len(tc.state.payload), f"{ep} file size (no trailer contamination)")
        assert_eq(sha256_file(out_file), tc.expected_sha, f"{ep} SHA-256")


def test_13_cross_origin_redirect_withholds_auth_header(tc: TestCtx) -> None:
    # Parallel Range download across origins
    out_file = tc.workdir / "xorigin_range.bin"
    res = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/xorigin-redir",
            str(out_file),
            "--streams", "3",
            "--chunk-size", "256K",
            "--header", "Authorization: Bearer dummy-secret",
            "--header", "X-Custom: keep-me",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res.returncode, 0, f"xorigin range exit code (stderr={res.stderr.strip()!r})")
    assert_eq(sha256_file(out_file), tc.expected_sha, "xorigin range SHA-256")

    # Origin A received Authorization; Origin B must NEVER receive Authorization
    orig_a_auth = [r for r in tc.state.head_requests + tc.state.get_requests if r["path"] == "/xorigin-redir"]
    assert orig_a_auth, "expected requests to origin A"
    assert all(r["authorization"] == "Bearer dummy-secret" for r in orig_a_auth), "origin A should receive Authorization"

    orig_b_reqs = tc.secondary_state.head_requests + tc.secondary_state.get_requests
    assert orig_b_reqs, "expected redirected requests on origin B"
    leaked = [r for r in orig_b_reqs if r["authorization"] is not None]
    assert not leaked, f"Authorization header leaked to cross-origin target: {leaked!r}"

    # Single-stream fallback across origins
    tc.secondary_state.reset_counters()
    out_single = tc.workdir / "xorigin_single.bin"
    res2 = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/xorigin-no-range",
            str(out_single),
            "--streams", "2",
            "--header", "Authorization: Bearer dummy-secret",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res2.returncode, 0, f"xorigin single exit code (stderr={res2.stderr.strip()!r})")
    assert_eq(sha256_file(out_single), tc.expected_sha, "xorigin single SHA-256")
    leaked2 = [r for r in tc.secondary_state.head_requests + tc.secondary_state.get_requests if r["authorization"] is not None]
    assert not leaked2, f"Authorization leaked on single-stream cross-origin redirect: {leaked2!r}"


def test_14_prealloc_failure_chunk_plan_not_marked_complete(tc: TestCtx) -> None:
    # Fresh download exceeding MAX_CHUNKS must fail BEFORE preallocating output file
    out_fresh = tc.workdir / "huge_fresh.bin"
    res1 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/huge-plan", str(out_fresh), "--chunk-size", "64K", "--no-resume", "--quiet"],
    )
    assert res1.returncode != 0, "exceeding MAX_CHUNKS must fail"
    assert "--chunk-size" in res1.stderr, f"expected suggested --chunk-size in stderr, got: {res1.stderr!r}"
    assert not out_fresh.exists(), "failed chunk plan must not create preallocated output file"

    # Prefix-resume exceeding MAX_CHUNKS must fail BEFORE extending the existing partial file
    out_prefix = tc.workdir / "huge_prefix.bin"
    out_prefix.write_bytes(b"X" * 1024)
    res2 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/huge-plan", str(out_prefix), "--chunk-size", "64K", "--quiet"],
    )
    assert res2.returncode != 0, "prefix-resume exceeding MAX_CHUNKS must fail"
    assert_eq(out_prefix.stat().st_size, 1024, "existing partial file must not be extended when chunk plan fails")


def test_15_sidecar_failure_and_corrupt_sidecar_safety(tc: TestCtx) -> None:
    # Case A: blocking directory at <output>.pardl on fresh download
    out_a = tc.workdir / "sidecar_dir.bin"
    blocker = Path(f"{out_a}.pardl")
    blocker.mkdir()
    res_a1 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/asset", str(out_a), "--streams", "2", "--chunk-size", "256K", "--quiet"],
    )
    assert res_a1.returncode != 0, "directory at sidecar path must fail"
    assert not out_a.exists() or out_a.stat().st_size != len(tc.state.payload), (
        "must not leave full-size output without sidecar"
    )
    blocker.rmdir()
    tc.state.reset_counters()
    res_a2 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/asset", str(out_a), "--streams", "2", "--chunk-size", "256K", "--quiet"],
    )
    assert_eq(res_a2.returncode, 0, f"restart after removing blocker failed: {res_a2.stderr!r}")
    assert_eq(sha256_file(out_a), tc.expected_sha, "restarted download SHA-256")
    assert any(r["path"] == "/asset" for r in tc.state.get_requests), "restart must fetch data, not claim already complete"

    # Case B: valid output filename (251 chars) whose .pardl exceeds Windows 255-char component limit
    long_name = "a" * 247 + ".bin"  # 251 chars; + ".pardl" = 257 chars > 255
    out_b = tc.workdir / long_name
    res_b1 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/asset", str(out_b), "--streams", "2", "--chunk-size", "256K", "--quiet"],
    )
    assert res_b1.returncode != 0, "overlong .pardl component must fail"
    assert not out_b.exists() or out_b.stat().st_size != len(tc.state.payload), (
        "overlong .pardl failure must not leave full-length output file"
    )

    # Case C: corrupt sidecar alongside full-length corrupt file must NOT report already complete
    out_c = tc.workdir / "corrupt_state.bin"
    out_c.write_bytes(b"\x00" * len(tc.state.payload))
    Path(f"{out_c}.pardl").write_bytes(b"CORRUPT_STATE_BYTES")
    tc.state.reset_counters()
    res_c = run_pardl(
        tc.exe,
        [f"{tc.base_url}/asset", str(out_c), "--streams", "2", "--chunk-size", "256K", "--quiet"],
    )
    assert_eq(res_c.returncode, 0, f"corrupt sidecar recovery failed: {res_c.stderr!r}")
    assert_eq(sha256_file(out_c), tc.expected_sha, "corrupt sidecar must trigger clean redownload")


def test_16_status_path_collision_and_lifecycle(tc: TestCtx) -> None:
    out_file = tc.workdir / "TargetFile.bin"
    out_file.write_bytes(b"PRESERVE_ME")

    # Exact collision
    res1 = run_pardl(tc.exe, [f"{tc.base_url}/asset", str(out_file), "--status", str(out_file), "--quiet"])
    assert_eq(res1.returncode, 2, "status == output must fail with exit 2")
    assert_eq(out_file.read_bytes(), b"PRESERVE_ME", "output must be untouched on exact collision")

    if (tc.workdir / "targetfile.bin").exists():
        res2 = run_pardl(
            tc.exe,
            [f"{tc.base_url}/asset", str(out_file), "--status", str(tc.workdir / "targetfile.bin"), "--quiet"],
        )
        assert_eq(res2.returncode, 2, "case-insensitive status == output must fail with exit 2")
        assert_eq(out_file.read_bytes(), b"PRESERVE_ME", "output must be untouched on case-insensitive collision")

    # Relative path collision
    res3 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/asset", "TargetFile.bin", "--status", "./TargetFile.bin", "--quiet"],
        cwd=tc.workdir,
    )
    assert_eq(res3.returncode, 2, "relative status == output must fail with exit 2")

    # Sidecar collision
    res4 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/asset", str(out_file), "--status", f"{out_file}.pardl", "--quiet"],
    )
    assert_eq(res4.returncode, 2, "status == sidecar must fail with exit 2")

    # Nonexistent status directory must fail (never exit 0 silently)
    bad_status = tc.workdir / "no-such-dir" / "status.json"
    res5 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/asset", str(tc.workdir / "good.bin"), "--status", str(bad_status), "--quiet"],
    )
    assert res5.returncode != 0, "nonexistent status directory must fail"

    # Failed probe (404) must overwrite prior done: true status file with done: false
    stale_status = tc.workdir / "stale.status.json"
    stale_status.write_text('{"done": true, "total_bytes": 1234}\n', encoding="utf-8")
    res6 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/does-not-exist", str(tc.workdir / "missing.bin"), "--status", str(stale_status), "--retries", "0", "--quiet"],
    )
    assert res6.returncode != 0, "404 probe must fail"
    st_obj = json.loads(stale_status.read_text(encoding="utf-8"))
    assert_eq(st_obj["done"], False, "failed probe must clear previous done: true status")


def test_17_mixed_200_and_stalled_range_cancels_immediately(tc: TestCtx) -> None:
    out_file = tc.workdir / "mixed_200.bin"
    res = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/mixed-200",
            str(out_file),
            "--streams", "2",
            "--chunk-size", "256K",
            "--retries", "2",
            "--timeout", "2",
            "--no-resume",
            "--quiet",
        ],
        timeout=30,
    )
    assert_eq(res.returncode, 0, f"mixed 200 fallback exit code (stderr={res.stderr.strip()!r})")
    assert_eq(sha256_file(out_file), tc.expected_sha, "mixed 200 fallback SHA-256")

    stalled_reqs = [
        r for r in tc.state.get_requests
        if r["path"] == "/mixed-200" and isinstance(r["range"], tuple) and r["range"][0] > 0
    ]
    assert len(stalled_reqs) <= 1, (
        f"canceled stalled range worker must not retry after fallback_single (saw {len(stalled_reqs)} requests)"
    )


def test_18_interrupted_checkpoint_resume_noncontiguous(tc: TestCtx) -> None:
    out_file = tc.workdir / "checkpoint.bin"
    sidecar = Path(f"{out_file}.pardl")
    chunk_bytes = 131072  # 128 KiB -> 4 chunks on 0.5 MiB payload

    proc = subprocess.Popen(
        [
            str(tc.exe),
            f"{tc.base_url}/slow-first-chunk",
            str(out_file),
            "--streams", "4",
            "--chunk-size", str(chunk_bytes),
            "--timeout", "10",
            "--no-resume",
            "--quiet",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert tc.state.slow_first_chunk_seen.wait(timeout=10.0), "chunk 0 never reached server"
        # Wait for periodic 2s checkpoint to commit completed later chunks while chunk 0 is still held
        deadline = time.monotonic() + 8.0
        checkpoint_ready = False
        while time.monotonic() < deadline:
            if sidecar.exists() and sidecar.stat().st_size >= 408 + 4 * 24:
                raw = sidecar.read_bytes()
                # StateHeaderV2: magic(Q), version(I), num_chunks(I), total_bytes(q), etag(256s), lm(128s) = 408 bytes
                hdr_size = struct.calcsize("<QIIq256s128s")
                magic, ver, nchunks, _tot, _, _ = struct.unpack_from("<QIIq256s128s", raw, 0)
                if magic == 0x4C44525054415453 and ver == 2 and nchunks >= 2:
                    chunks = [
                        struct.unpack_from("<qqq", raw, hdr_size + i * 24)
                        for i in range(nchunks)
                    ]
                    # Check chunk 0 unfinished and ALL later chunks completely done
                    if chunks[0][2] == 0 and all(c[2] == c[1] + 1 for c in chunks[1:]):
                        checkpoint_ready = True
                        break
            time.sleep(0.15)
        assert checkpoint_ready, "expected periodic checkpoint with unfinished chunk 0 and completed later chunks"
    finally:
        proc.terminate()
        if os.name == "posix":
            # A second SIGTERM during cleanup must not revert to the default action.
            time.sleep(0.01)
            proc.terminate()
        tc.state.slow_first_chunk_hold.set()
        proc.wait(timeout=5)

    if os.name == "posix":
        assert_eq(proc.returncode, 130, "repeated SIGTERM must checkpoint and exit cleanly")
    assert sidecar.exists(), "sidecar must remain after interrupted transfer"

    # Restart with default --resume and verify ONLY unfinished chunk 0 is fetched
    tc.state.reset_counters()
    tc.state.slow_first_chunk_hold.set()
    res2 = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/slow-first-chunk",
            str(out_file),
            "--streams", "4",
            "--chunk-size", str(chunk_bytes),
            "--quiet",
        ],
    )
    assert_eq(res2.returncode, 0, f"checkpoint resume failed (stderr={res2.stderr.strip()!r})")
    assert_eq(sha256_file(out_file), tc.expected_sha, "checkpoint resumed SHA-256")
    assert not sidecar.exists(), "sidecar must be removed after successful resume"

    resumed_ranges = [r["range"] for r in tc.state.get_requests if r["path"] == "/slow-first-chunk"]
    assert resumed_ranges == [(0, chunk_bytes - 1)], (
        f"expected resume to fetch only missing chunk 0, got {resumed_ranges!r}"
    )


def test_19_validator_mismatch_mid_download_and_resume(tc: TestCtx) -> None:
    # Part A: mid-download same-sized replacement with changed ETag -> must fail cleanly
    out_mid = tc.workdir / "etag_mid.bin"
    tc.state.etag_version = 1
    tc.state.etag_swap_after_first_get = True
    res_mid = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-asset",
            str(out_mid),
            "--streams", "1",
            "--chunk-size", "256K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_mid.returncode != 0, "mid-download ETag change must abort transfer"

    # Part B: stale v2 sidecar with ETag "v1" when server now serves same-sized "v2" -> restarts cleanly
    tc.state.reset_counters()
    tc.state.etag_version = 2
    tc.state.etag_swap_after_first_get = False
    out_res = tc.workdir / "etag_resume.bin"
    total = len(tc.state.payload)
    # Write v1 bytes + valid v2 sidecar claiming half done with ETag "v1"
    out_res.write_bytes(tc.state.payload)
    sidecar = Path(f"{out_res}.pardl")
    half = total // 2
    hdr = struct.pack(
        "<QIIq256s128s",
        0x4C44525054415453,
        2,
        2,
        total,
        b'"v1"',
        b"",
    )
    c0 = struct.pack("<qqq", 0, half - 1, half)
    c1 = struct.pack("<qqq", half, total - 1, half)
    sidecar.write_bytes(hdr + c0 + c1)

    res_swap = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-asset",
            str(out_res),
            "--streams", "2",
            "--chunk-size", "256K",
            "--quiet",
        ],
    )
    assert_eq(res_swap.returncode, 0, f"ETag-invalidated resume failed (stderr={res_swap.stderr.strip()!r})")
    assert_eq(sha256_file(out_res), tc.alt_sha, "must download complete v2 payload, not mix v1 + v2")


def test_20_simultaneous_writer_lock_and_cli_hygiene(tc: TestCtx) -> None:
    # --version
    rv = run_pardl(tc.exe, ["--version"])
    assert_eq(rv.returncode, 0, "--version exit code")
    assert_eq(rv.stdout.strip(), "pardl 0.1.0", "--version output")

    # Attached values on boolean/info flags rejected
    for bad_flag in ("--no-resume=false", "--resume=true", "--quiet=1", "--version=1", "--help=1"):
        r = run_pardl(tc.exe, [f"{tc.base_url}/asset", str(tc.workdir / "x.bin"), bad_flag])
        assert_eq(r.returncode, 2, f"{bad_flag} must be rejected with exit 2")

    # Curl boundary rejections
    for extra_args in (
        ["--header", "@secret.txt"],
        ["--header", "Range: bytes=0-10"],
        ["--header", "If-Match: \"abc\""],
        ["--header", "X-Bad: line1\nInjected: yes"],
        ["--user-agent", "bad\r\nagent"],
    ):
        r = run_pardl(tc.exe, [f"{tc.base_url}/asset", str(tc.workdir / "x.bin"), *extra_args])
        assert_eq(r.returncode, 2, f"invalid curl arg {extra_args!r} must exit 2")

    r_file_proto = run_pardl(tc.exe, ["file:///C:/Windows/win.ini", str(tc.workdir / "x.bin")])
    assert_eq(r_file_proto.returncode, 2, "non-HTTP(S) URL scheme must exit 2")

    # Simultaneous writer lock: second pardl targeting same output fails immediately without corrupting first
    out_lock = tc.workdir / "locked.bin"
    p1 = subprocess.Popen(
        [
            str(tc.exe),
            f"{tc.base_url}/lock-hold",
            str(out_lock),
            "--streams", "2",
            "--chunk-size", "256K",
            "--no-resume",
            "--quiet",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert tc.state.lock_hold_entered.wait(timeout=10.0), "first writer never entered lock-hold"
        r2 = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}/lock-hold",
                str(out_lock),
                "--streams", "2",
                "--chunk-size", "256K",
                "--quiet",
            ],
            timeout=15,
        )
        assert r2.returncode != 0, "second concurrent writer must be rejected"
        assert "locked" in r2.stderr.lower(), f"expected lock error, got: {r2.stderr!r}"
    finally:
        tc.state.lock_hold_event.set()
        out1, err1 = p1.communicate(timeout=15)

    assert_eq(p1.returncode, 0, f"first writer failed (stderr={err1!r})")
    assert_eq(sha256_file(out_lock), tc.expected_sha, "first writer output must be intact")


# ---------- Second Review Pass Regression Tests (21-27) ----------

def test_21_b1_truncated_checkpoint_publish_before_resize(tc: TestCtx) -> None:
    out_file = tc.workdir / "trunc8.bin"
    sidecar = Path(f"{out_file}.pardl")

    # Truncated 3-byte output ("abc") paired with v2 checkpoint claiming bytes [0..5] done
    out_file.write_bytes(b"abc")
    hdr = struct.pack("<QIIq256s128s", 0x4C44525054415453, 2, 2, 8, b"", b"")
    c0 = struct.pack("<qqq", 0, 3, 4)  # claims chunk 0 complete
    c1 = struct.pack("<qqq", 4, 7, 6)  # claims bytes 4..5 done
    sidecar.write_bytes(hdr + c0 + c1)

    if os.name == "nt" or os.geteuid() != 0:
        with block_sidecar_removal(sidecar):
            res_blocked = run_pardl(
                tc.exe,
                [f"{tc.base_url}/small8", str(out_file), "--streams", "1", "--quiet"],
            )
        assert res_blocked.returncode != 0, "blocked checkpoint update must fail"
        assert_eq(out_file.stat().st_size, 3, "truncated output must NOT be extended before checkpoint is published")

    # After releasing the blocker, resume must fetch bytes 3..7 and produce exact "abcdefgh"
    res_ok = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_file), "--streams", "1", "--quiet"],
    )
    assert_eq(res_ok.returncode, 0, f"resume after unblock failed (stderr={res_ok.stderr.strip()!r})")
    assert_eq(out_file.read_bytes(), b"abcdefgh", "resumed bytes must not have zero-filled hole")


def test_22_b5_missing_file_windows_path_aliases(tc: TestCtx) -> None:
    if os.name != "nt":
        raise TestSkipped("requires Windows path aliases")
    drive = os.path.splitdrive(str(tc.workdir))[0]
    assert drive, f"expected Windows drive letter in {tc.workdir}"

    # All of these target nonexistent files and must fail with exit 2 BEFORE writing any artifact
    cases = [
        ("trailing dot", "foo", "foo."),
        ("trailing space", "foo", "foo "),
        ("drive-relative", "foo", f"{drive}foo"),
        ("unicode latin case", "CAF\u00c9.bin", "caf\u00e9.bin"),
        ("unicode cyrillic case", "\u0416.bin", "\u0436.bin"),
        ("sidecar trailing dot", "foo", "foo.pardl."),
        ("alternate data stream", "foo", "foo::$DATA"),
        ("extended prefix", "foo", f"\\\\?\\{tc.workdir}\\foo"),
    ]
    for label, out_arg, status_arg in cases:
        sub = tc.workdir / label.replace(" ", "_")
        sub.mkdir(parents=True, exist_ok=True)
        res = run_pardl(
            tc.exe,
            [f"{tc.base_url}/small8", out_arg, "--status", status_arg, "--quiet"],
            cwd=sub,
        )
        assert_eq(res.returncode, 2, f"{label}: expected exit 2, got {res.returncode} (stderr={res.stderr!r})")
        assert list(sub.iterdir()) == [], f"{label}: must not create any files on disk"

    # Ambiguous trailing dot on output alone is also rejected with exit 2
    sub_amb = tc.workdir / "ambiguous_out"
    sub_amb.mkdir(parents=True, exist_ok=True)
    res_amb = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", "bar.", "--quiet"],
        cwd=sub_amb,
    )
    assert_eq(res_amb.returncode, 2, f"trailing-dot output must exit 2 (stderr={res_amb.stderr!r})")
    assert list(sub_amb.iterdir()) == [], "ambiguous output must not create files on disk"


def test_23_proxy_connect_failure_preserves_existing_output(tc: TestCtx) -> None:
    # Local TCP proxy that replies "200 OK" + "Content-Length: 0" to CONNECT then closes the tunnel
    proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    proxy_sock.bind(("127.0.0.1", 0))
    proxy_port = proxy_sock.getsockname()[1]
    proxy_sock.listen(5)
    proxy_sock.settimeout(0.5)
    stop_proxy = threading.Event()
    connects_seen = 0

    def proxy_loop() -> None:
        nonlocal connects_seen
        while not stop_proxy.is_set():
            try:
                conn, _ = proxy_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                req = b""
                while b"\r\n\r\n" not in req and len(req) < 8192:
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    req += chunk
                if req.startswith(b"CONNECT "):
                    connects_seen += 1
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    pt = threading.Thread(target=proxy_loop, daemon=True)
    pt.start()

    out_file = tc.workdir / "preserve_proxy.bin"
    out_file.write_bytes(b"EXISTING_IMPORTANT_DATA")
    env = os.environ.copy()
    proxy_url = f"http://127.0.0.1:{proxy_port}"
    env["HTTPS_PROXY"] = proxy_url
    env["https_proxy"] = proxy_url
    env.pop("NO_PROXY", None)
    env.pop("no_proxy", None)

    try:
        res = run_pardl(
            tc.exe,
            [
                "https://127.0.0.1:443/asset",
                str(out_file),
                "--retries", "0",
                "--timeout", "5",
                "--quiet",
            ],
            timeout=20,
            env=env,
        )
    finally:
        stop_proxy.set()
        proxy_sock.close()
        pt.join(timeout=2.0)

    assert connects_seen >= 1, "expected curl to hit local CONNECT proxy"
    assert res.returncode != 0, f"failed proxy CONNECT must not exit 0 (stderr={res.stderr!r})"
    assert_eq(out_file.read_bytes(), b"EXISTING_IMPORTANT_DATA", "failed proxy must not truncate existing output")


def test_24_validator_shared_parallel_resume_drop_and_fallback(tc: TestCtx) -> None:
    # Part A: HEAD omits ETag; parallel chunks return differing strong ETags ("v1" vs "v2") -> must fail
    out_a = tc.workdir / "no_head_etag_mixed.bin"
    res_a = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/no-head-etag-mixed",
            str(out_a),
            "--streams", "2",
            "--chunk-size", "256K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_a.returncode != 0, "differing strong ETags across chunks when HEAD had no ETag must fail"

    # Part B: Saved ETag in v2 sidecar disappears on resume -> must NOT mix v1 + v2; restart cleanly
    out_b = tc.workdir / "etag_disappeared.bin"
    total = len(tc.state.payload)
    out_b.write_bytes(tc.state.payload)
    sidecar = Path(f"{out_b}.pardl")
    half = total // 2
    hdr = struct.pack("<QIIq256s128s", 0x4C44525054415453, 2, 2, total, b'"v1"', b"")
    c0 = struct.pack("<qqq", 0, half - 1, half)
    c1 = struct.pack("<qqq", half, total - 1, half)
    sidecar.write_bytes(hdr + c0 + c1)

    res_b = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-disappeared",
            str(out_b),
            "--streams", "2",
            "--chunk-size", "256K",
            "--quiet",
        ],
    )
    assert_eq(res_b.returncode, 0, f"disappeared-ETag restart failed (stderr={res_b.stderr.strip()!r})")
    assert_eq(sha256_file(out_b), tc.alt_sha, "must fetch full new payload rather than mixing unverifiable bytes")

    # Part C1: Single-stream fallback retains expected length & If-Match (rejects changed 3-byte 200 after probing 8 bytes)
    tc.state.reset_counters()
    out_c1 = tc.workdir / "fallback_changed_len.bin"
    res_c1 = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/fallback-changed-len",
            str(out_c1),
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_c1.returncode != 0, "single-stream fallback must reject 3-byte response after probing 8 bytes"
    fb_gets = [r for r in tc.state.get_requests if r["path"] == "/fallback-changed-len" and r["range"] is None]
    assert fb_gets and fb_gets[0]["if_match"] == '"v1"', f"expected If-Match on single-stream fallback, got {fb_gets!r}"

    # Part C2: Single-stream fallback triggered from parallel 200 sends If-Match and aborts on 412
    tc.state.reset_counters()
    out_c2 = tc.workdir / "fallback_412.bin"
    res_c2 = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/fallback-412",
            str(out_c2),
            "--streams", "1",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_c2.returncode != 0, "single-stream fallback must abort on HTTP 412"
    fb412_gets = [r for r in tc.state.get_requests if r["path"] == "/fallback-412" and r["range"] is None]
    assert fb412_gets and fb412_gets[0]["if_match"] == '"v1"', (
        f"expected If-Match on parallel->single fallback, got {fb412_gets!r}"
    )


def test_25_effective_url_long_path_no_truncation(tc: TestCtx) -> None:
    long_seg = "a" * 16950 + "-END-MARKER"
    url = f"{tc.base_url}/long-url/{long_seg}"
    out_file = tc.workdir / "long_url.bin"
    res = run_pardl(
        tc.exe,
        [
            url,
            str(out_file),
            "--streams", "2",
            "--chunk-size", "256K",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res.returncode, 0, f"long URL download failed (stderr={res.stderr.strip()!r})")
    assert_eq(sha256_file(out_file), tc.expected_sha, "GET must receive intact >16.9 KB URL without truncation")


def test_26_b2_probe_exact_0_0_and_ambiguous_framing(tc: TestCtx) -> None:
    # Part A: 0-0 probe returning bytes 0-1/8 must be rejected
    out_a = tc.workdir / "wide_probe.bin"
    res_a = run_pardl(
        tc.exe,
        [f"{tc.base_url}/probe-wide-206", str(out_a), "--retries", "0", "--no-resume", "--quiet"],
    )
    assert res_a.returncode != 0, "0-0 probe returning bytes 0-1/8 must be rejected"
    assert not out_a.exists(), "rejected wide 206 probe must not create output file"

    # Part B: 206 chunk with both Transfer-Encoding: chunked and Content-Length must be rejected
    out_b = tc.workdir / "ambiguous_206.bin"
    res_b = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/ambiguous-206",
            str(out_b),
            "--streams", "2",
            "--chunk-size", "256K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_b.returncode != 0, "ambiguous Transfer-Encoding + Content-Length on 206 must be rejected"

    # Part C: Chunked 200 with Content-Length: 0 carrying 8 payload bytes must fail and NOT erase existing file
    out_c = tc.workdir / "preserve_ambiguous_200.bin"
    out_c.write_bytes(b"DO_NOT_ERASE")
    res_c = run_pardl(
        tc.exe,
        [f"{tc.base_url}/ambiguous-200-cl0", str(out_c), "--retries", "0", "--quiet"],
    )
    assert res_c.returncode != 0, "ambiguous chunked 200 + Content-Length: 0 must be rejected"
    assert_eq(out_c.read_bytes(), b"DO_NOT_ERASE", "ambiguous chunked 200 must not erase existing output")

    # Part D: Reconcile HEAD Content-Length vs Range probe total mismatch
    out_d = tc.workdir / "head_range_mismatch.bin"
    res_d = run_pardl(
        tc.exe,
        [f"{tc.base_url}/head-range-mismatch", str(out_d), "--retries", "0", "--no-resume", "--quiet"],
    )
    assert res_d.returncode != 0, "HEAD vs Range total mismatch must be rejected"
    assert not out_d.exists(), "rejected HEAD/Range mismatch must not leave output file"


def test_27_lock_before_status_and_curl_version_check(tc: TestCtx) -> None:
    # Part A: Rejected second writer must NOT overwrite active writer's status JSON
    out_lock = tc.workdir / "locked_status.bin"
    status_file = tc.workdir / "shared.status.json"
    url1 = f"{tc.base_url}/lock-hold?writer=1"
    url2 = f"{tc.base_url}/lock-hold?writer=2"

    p1 = subprocess.Popen(
        [
            str(tc.exe),
            url1,
            str(out_lock),
            "--streams", "2",
            "--chunk-size", "256K",
            "--status", str(status_file),
            "--no-resume",
            "--quiet",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert tc.state.lock_hold_entered.wait(timeout=10.0), "first writer never entered lock-hold"
        assert status_file.exists(), "first writer should have published initial status"
        st_before = json.loads(status_file.read_text(encoding="utf-8"))
        assert_eq(st_before["url"], url1, "active writer status url before contention")

        r2 = run_pardl(
            tc.exe,
            [
                url2,
                str(out_lock),
                "--streams", "2",
                "--chunk-size", "256K",
                "--status", str(status_file),
                "--quiet",
            ],
            timeout=15,
        )
        assert r2.returncode != 0, "second writer must be rejected"
        assert "locked" in r2.stderr.lower(), f"expected lock error, got: {r2.stderr!r}"

        st_after = json.loads(status_file.read_text(encoding="utf-8"))
        assert_eq(st_after["url"], url1, "rejected second writer must NOT overwrite active writer status JSON")
    finally:
        tc.state.lock_hold_event.set()
        _out1, err1 = p1.communicate(timeout=15)

    assert_eq(p1.returncode, 0, f"first writer failed (stderr={err1!r})")
    assert_eq(sha256_file(out_lock), tc.expected_sha, "first writer output must be intact")
    st_final = json.loads(status_file.read_text(encoding="utf-8"))
    assert_eq(st_final["done"], True, "first writer final status.done")

    # Part B: Startup curl >= 8.10.0 check rejects missing or non-curl curl.exe before creating output
    out_nocurl = tc.workdir / "no_curl.bin"
    env_empty = os.environ.copy()
    env_empty["PATH"] = ""
    r_miss = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_nocurl), "--quiet"],
        env=env_empty,
    )
    assert_eq(r_miss.returncode, 1, "missing curl.exe must exit 1")
    assert "8.10.0" in r_miss.stderr, f"expected curl >= 8.10.0 diagnostic, got: {r_miss.stderr!r}"
    assert not out_nocurl.exists(), "failed curl version check must not create output file"

    fake_dir = tc.workdir / "fake_curl_bin"
    fake_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(tc.exe, fake_dir / ("curl.exe" if os.name == "nt" else "curl"))
    env_fake = os.environ.copy()
    env_fake["PATH"] = str(fake_dir)
    out_fake = tc.workdir / "fake_curl.bin"
    r_fake = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_fake), "--quiet"],
        env=env_fake,
    )
    assert_eq(r_fake.returncode, 1, "unusable curl.exe must exit 1")
    assert "8.10.0" in r_fake.stderr, f"expected curl >= 8.10.0 diagnostic, got: {r_fake.stderr!r}"
    assert not out_fake.exists(), "failed curl version check must not create output file"


# ---------- Third Review Pass Regression Tests (28-32) ----------

def _get_short_path_win(path: Path) -> str:
    buf = ctypes.create_unicode_buffer(1024)
    n = ctypes.windll.kernel32.GetShortPathNameW(str(path), buf, 1024)
    assert n > 0 and n < 1024, f"GetShortPathNameW failed for {path}"
    return buf.value


def test_28_validator_reconcile_lm_before_new_etag_and_head_range_drop(tc: TestCtx) -> None:
    lm = b"Mon, 01 Jan 2024 00:00:00 GMT"

    # Part A: Resumed 8-byte 'AAAA....' file with established Last-Modified; 206 arrives with
    # changed Last-Modified + new ETag -> must NOT adopt ETag before checking Last-Modified!
    out_a = tc.workdir / "lm_changed_new_etag.bin"
    sidecar_a = Path(f"{out_a}.pardl")
    out_a.write_bytes(b"AAAA\x00\x00\x00\x00")
    hdr = struct.pack("<QIIq256s128s", 0x4C44525054415453, 2, 2, 8, b"", lm)
    c0 = struct.pack("<qqq", 0, 3, 4)
    c1 = struct.pack("<qqq", 4, 7, 4)
    sidecar_a.write_bytes(hdr + c0 + c1)

    res_a = run_pardl(
        tc.exe,
        [f"{tc.base_url}/lm-resume-changed-new-etag", str(out_a), "--streams", "1", "--retries", "0", "--quiet"],
    )
    assert res_a.returncode != 0, "changed Last-Modified with new ETag on 206 must fail"
    assert out_a.read_bytes() != b"AAAABBBB", "must not mix AAAA + BBBB across changed Last-Modified"
    assert sidecar_a.exists(), "checkpoint must not be deleted on validator failure"

    # Part B: Same resumed file; 206 drops Last-Modified and sends new ETag -> must fail
    out_b = tc.workdir / "lm_dropped_new_etag.bin"
    sidecar_b = Path(f"{out_b}.pardl")
    out_b.write_bytes(b"AAAA\x00\x00\x00\x00")
    sidecar_b.write_bytes(hdr + c0 + c1)

    res_b = run_pardl(
        tc.exe,
        [f"{tc.base_url}/lm-resume-dropped-new-etag", str(out_b), "--streams", "1", "--retries", "0", "--quiet"],
    )
    assert res_b.returncode != 0, "dropped Last-Modified with new ETag on 206 must fail"
    assert out_b.read_bytes() != b"AAAABBBB", "must not mix bytes when Last-Modified disappeared"
    assert sidecar_b.exists(), "checkpoint must not be deleted on validator failure"

    # Part C: HEAD establishes Last-Modified (no Accept-Ranges -> Range 0-0 probe), Range 0-0
    # omits Last-Modified -> must reject during reconciliation instead of copying from HEAD
    out_c = tc.workdir / "head_lm_range_missing.bin"
    res_c = run_pardl(
        tc.exe,
        [f"{tc.base_url}/head-lm-range-missing-lm", str(out_c), "--retries", "0", "--no-resume", "--quiet"],
    )
    assert res_c.returncode != 0, "missing Last-Modified on Range probe after HEAD must be rejected"
    assert not out_c.exists(), "rejected HEAD/Range validator reconciliation must not leave output file"

    # Part D: Control — matching Last-Modified + newly introduced ETag on 206 succeeds cleanly
    out_d = tc.workdir / "lm_matching_new_etag.bin"
    sidecar_d = Path(f"{out_d}.pardl")
    out_d.write_bytes(b"AAAA\x00\x00\x00\x00")
    sidecar_d.write_bytes(hdr + c0 + c1)

    res_d = run_pardl(
        tc.exe,
        [f"{tc.base_url}/lm-resume-matching-new-etag", str(out_d), "--streams", "1", "--retries", "0", "--quiet"],
    )
    assert_eq(res_d.returncode, 0, f"matching Last-Modified + new ETag control failed (stderr={res_d.stderr!r})")
    assert_eq(out_d.read_bytes(), b"AAAAAAAA", "matching Last-Modified resume output")
    assert not sidecar_d.exists(), "completed control checkpoint should be removed"


def test_29_windows_83_short_name_resume_and_collision(tc: TestCtx) -> None:
    if os.name != "nt":
        raise TestSkipped("requires Windows path aliases")
    long_dir = tc.workdir / "some_long_directory_name"
    long_dir.mkdir(parents=True, exist_ok=True)
    out_long = long_dir / "somelongfilename.bin"
    sidecar_long = Path(f"{out_long}.pardl")

    # Seed incomplete preallocated 8-byte file ("abcd\0\0\0\0") with checkpoint claiming 0..3 done
    out_long.write_bytes(b"abcd\x00\x00\x00\x00")
    hdr = struct.pack("<QIIq256s128s", 0x4C44525054415453, 2, 2, 8, b"", b"")
    c0 = struct.pack("<qqq", 0, 3, 4)
    c1 = struct.pack("<qqq", 4, 7, 4)
    sidecar_bytes = hdr + c0 + c1
    sidecar_long.write_bytes(sidecar_bytes)

    short_out = _get_short_path_win(out_long)
    short_sidecar = _get_short_path_win(sidecar_long)
    short_dir = _get_short_path_win(long_dir)

    # Explicitly report if 8.3 short-name creation is unavailable on this volume
    if (
        Path(short_out).name.upper() == out_long.name.upper()
        or Path(short_dir).name.upper() == long_dir.name.upper()
    ):
        raise TestSkipped(
            f"8.3 short-name creation is unavailable on volume {out_long.drive or out_long.anchor} "
            f"(GetShortPathNameW returned long name unchanged: {short_out})"
        )

    # Part A: Opening 8.3 output alias (both absolute and relative) with --status pointing to
    # original long sidecar must collide (exit 2) without overwriting the sidecar
    res_a = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", short_out, "--status", str(sidecar_long), "--quiet"],
    )
    assert_eq(res_a.returncode, 2, f"8.3 output vs long sidecar --status must exit 2 (stderr={res_a.stderr!r})")
    assert_eq(sidecar_long.read_bytes(), sidecar_bytes, "sidecar must NOT be overwritten by --status")

    res_a_rel = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", Path(short_out).name, "--status", sidecar_long.name, "--quiet"],
        cwd=long_dir,
    )
    assert_eq(res_a_rel.returncode, 2, f"relative 8.3 output vs long sidecar --status must exit 2 (stderr={res_a_rel.stderr!r})")
    assert_eq(sidecar_long.read_bytes(), sidecar_bytes, "sidecar must NOT be overwritten via relative 8.3")

    # Part B: Opening long output with --status pointing to 8.3 alias of sidecar must collide (exit 2)
    res_b = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_long), "--status", short_sidecar, "--quiet"],
    )
    assert_eq(res_b.returncode, 2, f"long output vs 8.3 sidecar --status must exit 2 (stderr={res_b.stderr!r})")
    assert_eq(sidecar_long.read_bytes(), sidecar_bytes, "sidecar must NOT be overwritten via 8.3 --status")

    # Part C: Opening incomplete long file via 8.3 short alias MUST find checkpoint and fetch missing bytes!
    tc.state.reset_counters()
    res_c = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", short_out, "--streams", "1", "--quiet"],
    )
    assert_eq(res_c.returncode, 0, f"8.3 alias resume failed (stderr={res_c.stderr!r})")
    assert_eq(out_long.read_bytes(), b"abcdefgh", "8.3 alias resume must fetch missing bytes [4..7]")
    assert not sidecar_long.exists(), "canonical long sidecar must be removed after completion"
    fetched = [r["range"] for r in tc.state.get_requests if r["path"] == "/small8"]
    assert_eq(fetched, [(4, 7)], f"expected resume to fetch only missing bytes (4, 7), got {fetched!r}")

    # Part D: Nonexistent output under 8.3 parent directory colliding with long parent --status sidecar
    fresh_short = str(Path(short_dir) / "fresh_83_target.bin")
    fresh_long_sidecar = str(long_dir / "fresh_83_target.bin.pardl")
    res_d = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", fresh_short, "--status", fresh_long_sidecar, "--quiet"],
    )
    assert_eq(res_d.returncode, 2, f"8.3 dir alias sidecar collision must exit 2 (stderr={res_d.stderr!r})")
    assert not (long_dir / "fresh_83_target.bin").exists(), "must not create file on 8.3 dir collision"

    # Part E: Legacy 13db1cf short-name checkpoint (SOMELO~1.BIN.pardl) + preallocated abcd\0\0\0\0
    # E1: --status pointing at legacy short-name checkpoint MUST exit 2 and NOT overwrite it with JSON
    out_long.write_bytes(b"abcd\x00\x00\x00\x00")
    if sidecar_long.exists():
        sidecar_long.unlink()
    short_out_now = _get_short_path_win(out_long)
    legacy_sidecar = long_dir / f"{Path(short_out_now).name}.pardl"
    assert legacy_sidecar.name.upper() != sidecar_long.name.upper(), (
        f"expected distinct legacy sidecar name, got {legacy_sidecar}"
    )
    legacy_sidecar.write_bytes(sidecar_bytes)

    res_e1_short = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", short_out_now, "--status", str(legacy_sidecar), "--quiet"],
    )
    assert_eq(res_e1_short.returncode, 2, f"8.3 output vs legacy sidecar --status must exit 2 (stderr={res_e1_short.stderr!r})")
    assert_eq(legacy_sidecar.read_bytes(), sidecar_bytes, "legacy sidecar must NOT be overwritten with JSON")

    res_e1_long = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_long), "--status", str(legacy_sidecar), "--quiet"],
    )
    assert_eq(res_e1_long.returncode, 2, f"long output vs legacy sidecar --status must exit 2 (stderr={res_e1_long.stderr!r})")
    assert_eq(legacy_sidecar.read_bytes(), sidecar_bytes, "legacy sidecar must NOT be overwritten via long output")

    # E2: Resuming via 8.3 alias MUST detect legacy SOMELO~1.BIN.pardl, migrate, fetch [4..7], NOT skip on HEAD!
    tc.state.reset_counters()
    st_e2 = long_dir / "legacy_resume.status.json"
    res_e2 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", short_out_now, "--status", str(st_e2), "--streams", "1", "--quiet"],
    )
    assert_eq(res_e2.returncode, 0, f"legacy 8.3 checkpoint resume via short alias failed (stderr={res_e2.stderr!r})")
    assert_eq(out_long.read_bytes(), b"abcdefgh", "legacy 8.3 checkpoint must fetch missing bytes [4..7]")
    assert not legacy_sidecar.exists(), "migrated legacy 8.3 sidecar must be removed"
    assert not sidecar_long.exists(), "canonical long sidecar must be removed after completion"
    fetched_e2 = [r["range"] for r in tc.state.get_requests if r["path"] == "/small8"]
    assert_eq(fetched_e2, [(4, 7)], f"expected legacy resume to fetch only (4, 7), got {fetched_e2!r}")
    assert_eq(json.loads(st_e2.read_text(encoding="utf-8"))["done"], True, "status.done after legacy resume")

    # Part F: Resuming via LONG filename MUST ALSO detect and migrate legacy SOMELO~1.BIN.pardl
    tc.state.reset_counters()
    out_long.write_bytes(b"abcd\x00\x00\x00\x00")
    legacy_sidecar.write_bytes(sidecar_bytes)
    res_f = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_long), "--streams", "1", "--quiet"],
    )
    assert_eq(res_f.returncode, 0, f"legacy 8.3 checkpoint resume via long name failed (stderr={res_f.stderr!r})")
    assert_eq(out_long.read_bytes(), b"abcdefgh", "long-name resume must migrate legacy 8.3 checkpoint")
    assert not legacy_sidecar.exists(), "legacy sidecar must be removed after long-name migration"
    assert not sidecar_long.exists(), "canonical sidecar must be removed after completion"
    fetched_f = [r["range"] for r in tc.state.get_requests if r["path"] == "/small8"]
    assert_eq(fetched_f, [(4, 7)], f"expected long-name legacy resume to fetch (4, 7), got {fetched_f!r}")

    # Part G: Ambiguous dual sidecars (BOTH canonical and legacy exist) MUST refuse under --resume,
    # and succeed cleanly + remove both under --no-resume
    out_long.write_bytes(b"abcd\x00\x00\x00\x00")
    sidecar_long.write_bytes(sidecar_bytes)
    legacy_sidecar.write_bytes(sidecar_bytes)
    res_g_amb = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_long), "--streams", "1", "--quiet"],
    )
    assert_eq(res_g_amb.returncode, 1, f"ambiguous dual sidecars must fail with exit 1 (stderr={res_g_amb.stderr!r})")
    assert "ambiguous" in res_g_amb.stderr.lower(), f"expected ambiguous resume diagnostic, got: {res_g_amb.stderr!r}"
    assert_eq(out_long.read_bytes(), b"abcd\x00\x00\x00\x00", "ambiguous refusal must leave output untouched")
    assert sidecar_long.exists() and legacy_sidecar.exists(), "ambiguous refusal must preserve both sidecars"

    res_g_nr = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_long), "--no-resume", "--streams", "1", "--quiet"],
    )
    assert_eq(res_g_nr.returncode, 0, f"--no-resume with dual sidecars failed (stderr={res_g_nr.stderr!r})")
    assert_eq(out_long.read_bytes(), b"abcdefgh", "--no-resume output")
    assert not sidecar_long.exists() and not legacy_sidecar.exists(), "--no-resume must remove both sidecars"

    # Part H: Even with NO legacy sidecar on disk yet, --status SOMELO~1.BIN.pardl vs long output must exit 2
    res_h = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_long), "--status", str(legacy_sidecar), "--quiet"],
    )
    assert_eq(res_h.returncode, 2, f"--status at nonexistent 8.3 sidecar alias must exit 2 (stderr={res_h.stderr!r})")
    assert not legacy_sidecar.exists(), "rejected --status must not create legacy sidecar file"

    # Part I: Hardlinked 8.3 legacy sidecar (sharing canonical sidecar inode) must still be caught
    out_long.write_bytes(b"abcd\x00\x00\x00\x00")
    sidecar_long.write_bytes(sidecar_bytes)
    os.link(sidecar_long, legacy_sidecar)
    res_i_amb = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_long), "--streams", "1", "--quiet"],
    )
    assert_eq(res_i_amb.returncode, 1, f"hardlinked 8.3 dual sidecars must fail under --resume (stderr={res_i_amb.stderr!r})")
    assert "ambiguous" in res_i_amb.stderr.lower()
    res_i_nr = run_pardl(
        tc.exe,
        [f"{tc.base_url}/upper8", str(out_long), "--no-resume", "--streams", "1", "--quiet"],
    )
    assert_eq(res_i_nr.returncode, 0, f"--no-resume with hardlinked 8.3 sidecars failed (stderr={res_i_nr.stderr!r})")
    assert_eq(out_long.read_bytes(), b"ABCDEFGH", "hardlinked 8.3 --no-resume output")
    assert not sidecar_long.exists() and not legacy_sidecar.exists(), "both hardlinked 8.3 sidecars must be removed"


def test_30_oversized_and_conflicting_validators(tc: TestCtx) -> None:
    # Part A: Two chunks with different 256-byte strong ETags must fail (never silently discarded)
    out_a = tc.workdir / "etag_256_mixed.bin"
    res_a = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-256-mixed",
            str(out_a),
            "--streams", "2",
            "--chunk-size", "256K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_a.returncode != 0, "differing 256-byte strong ETags across chunks must fail"

    # Part B: Valid 300-byte strong ETag succeeds end-to-end, sends intact 300-byte If-Match,
    # and detects a single-byte change at byte 298 via V3 sidecar on resume
    tc.state.reset_counters()
    tc.state.long_etag_version = 1
    out_b = tc.workdir / "etag_300_ok.bin"
    res_b = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-300-asset",
            str(out_b),
            "--streams", "2",
            "--chunk-size", "256K",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res_b.returncode, 0, f"300-byte strong ETag download failed (stderr={res_b.stderr!r})")
    assert_eq(sha256_file(out_b), tc.expected_sha, "300-byte ETag SHA-256")
    expected_tag_v1 = '"' + ("x" * 297) + "1" + '"'
    etag_reqs = [r for r in tc.state.get_requests if r["path"] == "/etag-300-asset"]
    assert etag_reqs and all(r["if_match"] == expected_tag_v1 for r in etag_reqs), (
        "all chunk GETs must carry full untruncated 300-byte If-Match header"
    )

    # Seed V3 sidecar with matching 300-byte tag v1 -> resumes cleanly, fetching ONLY chunk 1
    tc.state.reset_counters()
    tc.state.long_etag_version = 1
    out_b1 = tc.workdir / "etag_300_v3_match.bin"
    total = len(tc.state.payload)
    half = total // 2
    out_b1.write_bytes(tc.state.payload[:half] + b"\x00" * (total - half))
    tag_bytes = expected_tag_v1.encode("ascii")
    v3_hdr = struct.pack("<QIIqII", 0x4C44525054415453, 3, 2, total, len(tag_bytes), 0)
    c0 = struct.pack("<qqq", 0, half - 1, half)
    c1 = struct.pack("<qqq", half, total - 1, half)
    Path(f"{out_b1}.pardl").write_bytes(v3_hdr + tag_bytes + c0 + c1)
    res_b1 = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-300-asset",
            str(out_b1),
            "--streams", "2",
            "--chunk-size", "256K",
            "--quiet",
        ],
    )
    assert_eq(res_b1.returncode, 0, f"V3 300-byte ETag matching resume failed (stderr={res_b1.stderr!r})")
    assert_eq(sha256_file(out_b1), tc.expected_sha, "V3 matching resume SHA-256")
    match_ranges = [r["range"] for r in tc.state.get_requests if r["path"] == "/etag-300-asset"]
    assert_eq(match_ranges, [(half, total - 1)], f"expected V3 resume to fetch only second half, got {match_ranges!r}")

    # Seed V3 sidecar with 300-byte tag v1; server now serves tag v2 -> must restart cleanly for alt_payload
    tc.state.reset_counters()
    tc.state.long_etag_version = 2
    out_b2 = tc.workdir / "etag_300_v3_resume.bin"
    out_b2.write_bytes(tc.state.payload)
    Path(f"{out_b2}.pardl").write_bytes(v3_hdr + tag_bytes + c0 + c1)
    res_b2 = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-300-asset",
            str(out_b2),
            "--streams", "2",
            "--chunk-size", "256K",
            "--quiet",
        ],
    )
    assert_eq(res_b2.returncode, 0, f"V3 300-byte ETag restart failed (stderr={res_b2.stderr!r})")
    assert_eq(sha256_file(out_b2), tc.alt_sha, "changed 300-byte ETag must restart cleanly for v2")

    # Part C: Truly oversized validator (> VALIDATOR_MAX_LEN = 16384) must fail explicitly
    out_c = tc.workdir / "etag_huge.bin"
    res_c = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-huge",
            str(out_c),
            "--streams", "1",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_c.returncode != 0, "validator exceeding VALIDATOR_MAX_LEN must be rejected explicitly"

    # Part D: Conflicting duplicate ETag headers on a single response must fail explicitly
    out_d = tc.workdir / "etag_dup_conflict.bin"
    res_d = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-dup-conflict",
            str(out_d),
            "--streams", "1",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_d.returncode != 0, "conflicting duplicate ETag headers must be rejected explicitly"


def test_31_long_redirect_after_head_405_and_head_200(tc: TestCtx) -> None:
    # Part A: HEAD returns 405, Range 0-0 probe follows >17 KB Location redirect -> must succeed
    out_a = tc.workdir / "long_redir_no_head.bin"
    res_a = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/long-redir-no-head",
            str(out_a),
            "--streams", "2",
            "--chunk-size", "256K",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res_a.returncode, 0, f"long redirect after HEAD 405 failed (stderr={res_a.stderr!r})")
    assert_eq(sha256_file(out_a), tc.expected_sha, "long redirect after HEAD 405 SHA-256")

    # Part B: HEAD returns 302 with >17 KB Location redirect -> must succeed
    out_b = tc.workdir / "long_redir_head.bin"
    res_b = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/long-redir-head",
            str(out_b),
            "--streams", "2",
            "--chunk-size", "256K",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res_b.returncode, 0, f"long redirect on HEAD failed (stderr={res_b.stderr!r})")
    assert_eq(sha256_file(out_b), tc.expected_sha, "long redirect on HEAD SHA-256")


def test_32_probe_and_206_body_length_verification(tc: TestCtx) -> None:
    # Parts A-D: Chunked & close-delimited 0-0 probes returning 0 or 2 body bytes must ALL fail
    for ep in ("/probe-chunked-0b", "/probe-chunked-2b", "/probe-close-0b", "/probe-close-2b"):
        out_bad = tc.workdir / f"{ep.lstrip('/')}.bin"
        res_bad = run_pardl(
            tc.exe,
            [f"{tc.base_url}{ep}", str(out_bad), "--retries", "0", "--no-resume", "--quiet"],
        )
        assert res_bad.returncode != 0, f"{ep}: 0-0 probe with wrong body length must fail"
        assert not out_bad.exists(), f"{ep}: failed probe must not create output file"

    # Part E: Valid chunked and close-delimited 0-0 probes returning exact 1 byte must succeed
    for ep in ("/probe-chunked-1b", "/probe-close-1b"):
        out_ok = tc.workdir / f"{ep.lstrip('/')}.bin"
        res_ok = run_pardl(
            tc.exe,
            [f"{tc.base_url}{ep}", str(out_ok), "--streams", "1", "--retries", "0", "--no-resume", "--quiet"],
        )
        assert_eq(res_ok.returncode, 0, f"{ep}: valid 1-byte 0-0 probe failed (stderr={res_ok.stderr!r})")
        assert_eq(out_ok.read_bytes(), b"abcdefgh", f"{ep}: payload mismatch")

    # Part F: Chunked 206 chunk response sending excess bytes beyond Content-Range must fail
    out_ex = tc.workdir / "chunked_206_excess.bin"
    res_ex = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/chunked-206-excess",
            str(out_ex),
            "--streams", "2",
            "--chunk-size", "256K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_ex.returncode != 0, "chunked 206 with excess body bytes beyond Content-Range must fail"

    # Part G: Chunked 206 chunk response with missing terminating 0-chunk must fail
    out_bt = tc.workdir / "chunked_206_bad_term.bin"
    res_bt = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/chunked-206-bad-term",
            str(out_bt),
            "--streams", "2",
            "--chunk-size", "256K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_bt.returncode != 0, "chunked 206 with truncated chunked terminator must fail"


# ---------- Fourth Review Pass Regression Tests (33-35) ----------

def test_33_dual_validator_reconciliation(tc: TestCtx) -> None:
    lm1 = b"Mon, 01 Jan 2024 00:00:00 GMT"

    # Part A: HEAD establishes ETag + LM; chunk 0 has both, chunk 1 keeps ETag but drops LM -> MUST fail
    out_a = tc.workdir / "dual_etag_drop_lm.bin"
    res_a = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/dual-val-etag-drop-lm",
            str(out_a),
            "--streams", "1",
            "--chunk-size", "64K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_a.returncode != 0, "dropping established Last-Modified while ETag matches must fail"
    assert out_a.read_bytes() != (b"a" * 65536 + b"E" * 65536), "must never mix chunks when LM disappeared"
    assert Path(f"{out_a}.pardl").exists(), "checkpoint must remain on validator failure"

    # Part B: HEAD establishes ETag ONLY; chunk 0 introduces LM T1 ('a'...), chunk 1 changes to LM T2 ('E'...)
    # (Astra fourth-pass repro: previously ignored new LM whenever ETag existed and exited 0 with mixed bytes!)
    out_b = tc.workdir / "dual_new_lm_changes.bin"
    res_b = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/dual-val-new-lm-changes",
            str(out_b),
            "--streams", "1",
            "--chunk-size", "64K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_b.returncode != 0, "changed newly observed Last-Modified alongside matching ETag must fail"
    assert out_b.read_bytes() != (b"a" * 65536 + b"E" * 65536), "must never mix chunks across changed new LM"
    assert Path(f"{out_b}.pardl").exists(), "checkpoint must remain on new-LM change failure"

    # Part C: HEAD establishes ETag ONLY; chunk 0 introduces LM T1, chunk 1 drops LM -> MUST fail
    out_c = tc.workdir / "dual_new_lm_drops.bin"
    res_c = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/dual-val-new-lm-drops",
            str(out_c),
            "--streams", "1",
            "--chunk-size", "64K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_c.returncode != 0, "dropping newly observed Last-Modified alongside matching ETag must fail"
    assert out_c.read_bytes() != (b"a" * 65536 + b"E" * 65536), "must never mix chunks when new LM disappears"

    # Part D: HEAD establishes ETag + LM (no Accept-Ranges); Range 0-0 keeps ETag but drops LM -> MUST fail
    out_d = tc.workdir / "dual_head_range_drop_lm.bin"
    res_d = run_pardl(
        tc.exe,
        [f"{tc.base_url}/dual-val-head-range-drop-lm", str(out_d), "--retries", "0", "--no-resume", "--quiet"],
    )
    assert res_d.returncode != 0, "HEAD->Range 0-0 dropping LM while ETag matches must fail"
    assert not out_d.exists(), "rejected HEAD/Range dual-validator mismatch must not leave output file"

    # Part E: Resume V2 sidecar stores ETag + LM; server keeps ETag but drops LM -> MUST restart cleanly (not mix!)
    tc.state.reset_counters()
    out_e = tc.workdir / "dual_resume_drop_lm.bin"
    sidecar_e = Path(f"{out_e}.pardl")
    out_e.write_bytes(b"abcd\x00\x00\x00\x00")
    hdr_e = struct.pack("<QIIq256s128s", 0x4C44525054415453, 2, 2, 8, b'"dual-v1"', lm1)
    c0 = struct.pack("<qqq", 0, 3, 4)
    c1 = struct.pack("<qqq", 4, 7, 4)
    sidecar_e.write_bytes(hdr_e + c0 + c1)
    res_e = run_pardl(
        tc.exe,
        [f"{tc.base_url}/dual-val-resume-drop-lm", str(out_e), "--streams", "1", "--quiet"],
    )
    assert_eq(res_e.returncode, 0, f"resume restart on dropped LM failed (stderr={res_e.stderr!r})")
    assert_eq(out_e.read_bytes(), b"EFGHEFGH", "dropped LM with matching ETag must restart cleanly, never mix abcdEFGH")

    # Part F: Single-stream fallback drops established Last-Modified while ETag matches -> MUST fail
    out_f = tc.workdir / "dual_fallback_drop_lm.bin"
    res_f = run_pardl(
        tc.exe,
        [f"{tc.base_url}/dual-val-fallback-drop-lm", str(out_f), "--retries", "0", "--no-resume", "--quiet"],
    )
    assert res_f.returncode != 0, "single-stream fallback dropping LM while ETag matches must fail"

    # Part G: Control — HEAD has ETag only; both 206 chunks carry matching ETag + consistent new LM -> succeeds
    out_g = tc.workdir / "dual_new_lm_ok.bin"
    res_g = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/dual-val-new-lm-consistent",
            str(out_g),
            "--streams", "1",
            "--chunk-size", "64K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res_g.returncode, 0, f"consistent new LM alongside ETag control failed (stderr={res_g.stderr!r})")
    assert_eq(out_g.read_bytes(), b"a" * 65536 + b"b" * 65536, "control dual-validator payload")
    assert not Path(f"{out_g}.pardl").exists(), "control sidecar should be removed on completion"


def test_34_etag_syntax_and_weak_validator_edge_cases(tc: TestCtx) -> None:
    bad_kinds = [
        "empty",
        "internal-quote",
        "comma-strong",
        "comma-weak",
        "space",
        "lower-weak",
        "weak-conflict",
        "weak-oversized",
    ]
    for kind in bad_kinds:
        out_bad = tc.workdir / f"etag_{kind}.bin"
        res_bad = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}/etag-syntax-{kind}",
                str(out_bad),
                "--streams", "1",
                "--retries", "0",
                "--no-resume",
                "--quiet",
            ],
        )
        assert res_bad.returncode != 0, f"malformed/conflicting/oversized ETag case {kind!r} must fail"

    # Valid controls: single weak ETag and identical duplicate weak ETags must succeed
    for kind in ("weak-ok", "weak-dup-same"):
        out_ok = tc.workdir / f"etag_{kind}.bin"
        res_ok = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}/etag-syntax-{kind}",
                str(out_ok),
                "--streams", "1",
                "--retries", "0",
                "--no-resume",
                "--quiet",
            ],
        )
        assert_eq(res_ok.returncode, 0, f"valid weak ETag control {kind!r} failed (stderr={res_ok.stderr!r})")
        assert_eq(out_ok.read_bytes(), b"abcdefgh", f"valid weak ETag control {kind!r} payload")

    # V3 odd-length validator (297-byte ETag -> header_bytes % 8 == 1) aligned write + resume roundtrip
    tc.state.reset_counters()
    out_odd = tc.workdir / "etag_odd_v3.bin"
    odd_tag = ('"' + ("q" * 295) + '"').encode("ascii")
    assert len(odd_tag) == 297 and (len(odd_tag) % 8) == 1
    out_odd.write_bytes(tc.state.payload[:65536] + b"\x00" * 65536)
    v3_hdr = struct.pack("<QIIqII", 0x4C44525054415453, 3, 2, 131072, len(odd_tag), 0)
    c0 = struct.pack("<qqq", 0, 65535, 65536)
    c1 = struct.pack("<qqq", 65536, 131071, 65536)
    Path(f"{out_odd}.pardl").write_bytes(v3_hdr + odd_tag + c0 + c1)
    res_odd = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-odd-v3",
            str(out_odd),
            "--streams", "1",
            "--chunk-size", "64K",
            "--quiet",
        ],
    )
    assert_eq(res_odd.returncode, 0, f"V3 odd-aligned 297-byte ETag resume failed (stderr={res_odd.stderr!r})")
    assert_eq(out_odd.read_bytes(), tc.state.payload[:131072], "V3 odd-aligned resume payload")
    odd_ranges = [r["range"] for r in tc.state.get_requests if r["path"] == "/etag-odd-v3"]
    assert_eq(odd_ranges, [(65536, 131071)], f"expected V3 odd-aligned resume to fetch second chunk only, got {odd_ranges!r}")


def test_35_long_34k_redirect_and_max_redirs(tc: TestCtx) -> None:
    # Parts A-D: 34 KB redirected effective URL (> Windows ~32K CreateProcessW command-line limit)
    # Must succeed even with --retries 0 across HEAD 302, HEAD 200->Range 0-0, HEAD 405->Range 0-0, and single-stream
    for ep in (
        "/long-redir-34k-head",
        "/long-redir-34k-head-no-ar",
        "/long-redir-34k-no-head",
        "/long-redir-34k-no-range",
    ):
        out_f = tc.workdir / f"{ep.lstrip('/')}.bin"
        res = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}{ep}",
                str(out_f),
                "--streams", "2",
                "--chunk-size", "256K",
                "--retries", "0",
                "--no-resume",
                "--quiet",
            ],
        )
        assert_eq(res.returncode, 0, f"{ep}: 34 KB redirect failed (stderr={res.stderr!r})")
        assert_eq(sha256_file(out_f), tc.expected_sha, f"{ep}: 34 KB redirect SHA-256 mismatch")

    # Part E: Redirect chain exceeding explicit --max-redirs 20 fails cleanly with "too many redirects"
    out_loop = tc.workdir / "redir_too_many.bin"
    res_loop = run_pardl(
        tc.exe,
        [f"{tc.base_url}/redir-chain/22", str(out_loop), "--retries", "1", "--no-resume", "--quiet"],
    )
    assert_eq(res_loop.returncode, 1, f"22-hop redirect chain must fail with exit 1 (stderr={res_loop.stderr!r})")
    assert "too many redirects" in res_loop.stderr.lower(), (
        f"expected 'too many redirects' diagnostic, got: {res_loop.stderr!r}"
    )
    assert not out_loop.exists(), "failed too-many-redirects probe must not create output file"


# ---------- Fifth Review Pass Regression Tests (36-39) ----------

def _open_windows_delete_locked(path: Path) -> int:
    """Open an existing file on Windows without FILE_SHARE_DELETE so unlink() fails."""
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateFileW.restype = ctypes.c_void_p
    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    handle = kernel32.CreateFileW(
        str(path),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    assert handle != INVALID_HANDLE_VALUE, f"CreateFileW failed for {path} (err={ctypes.GetLastError()})"
    return handle


@contextmanager
def block_sidecar_removal(path: Path) -> Iterator[None]:
    if os.name == "nt":
        handle = _open_windows_delete_locked(path)
        try:
            yield
        finally:
            ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))
    else:
        mode = path.parent.stat().st_mode
        path.parent.chmod(0o555)
        try:
            yield
        finally:
            path.parent.chmod(mode)


def test_36_ignored_range_200_validates_before_fallback(tc: TestCtx) -> None:
    lm1 = b"Mon, 01 Jan 2024 00:00:00 GMT"
    hdr = struct.pack("<QIIq256s128s", 0x4C44525054415453, 2, 2, 8, b'"dual-v1"', lm1)
    c0 = struct.pack("<qqq", 0, 3, 4)
    c1 = struct.pack("<qqq", 4, 7, 4)
    sidecar_bytes = hdr + c0 + c1
    partial_bytes = b"abcd\x00\x00\x00\x00"

    for ep in ("/fallback-200-drop-lm", "/fallback-200-bad-len", "/fallback-200-etag-change"):
        tc.state.reset_counters()
        out_f = tc.workdir / f"{ep.lstrip('/')}.bin"
        sidecar = Path(f"{out_f}.pardl")
        st_f = tc.workdir / f"{ep.lstrip('/')}.status.json"
        out_f.write_bytes(partial_bytes)
        sidecar.write_bytes(sidecar_bytes)

        res = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}{ep}",
                str(out_f),
                "--status", str(st_f),
                "--streams", "1",
                "--retries", "0",
                "--quiet",
            ],
        )
        assert res.returncode != 0, f"{ep}: mismatched ignored-Range 200 must fail before fallback"
        unranged = [r for r in tc.state.get_requests if r["path"] == ep and r["range"] is None]
        assert_eq(unranged, [], f"{ep}: must NOT initiate single-stream fallback GET on mismatched 200")
        assert_eq(out_f.read_bytes(), partial_bytes, f"{ep}: partial output must NOT be truncated")
        assert sidecar.exists(), f"{ep}: checkpoint sidecar must NOT be deleted"
        assert_eq(json.loads(st_f.read_text(encoding="utf-8"))["done"], False, f"{ep}: status.done")


def test_37_legacy_sidecar_hardlink_locked_unlink_and_ambiguity(tc: TestCtx) -> None:
    # Runs on any hardlink-capable volume (e.g. NTFS) WITHOUT requiring 8.3 short-name creation
    # (8.3-specific checks live in test 29). Gate cleanly on hardlink support so exFAT skips instead of WinError 1.
    hl_work = tc.workdir / "legacy_hardlink_dir"
    hl_work.mkdir(parents=True, exist_ok=True)
    probe_a = hl_work / "_hardlink_probe_a"
    probe_b = hl_work / "_hardlink_probe_b"
    probe_a.write_bytes(b"x")
    try:
        os.link(probe_a, probe_b)
    except OSError as exc:
        winerr = getattr(exc, "winerror", None)
        unsupported_errnos = {
            e
            for e in (
                getattr(errno, "EPERM", None),
                getattr(errno, "ENOTSUP", None),
                getattr(errno, "EOPNOTSUPP", None),
                getattr(errno, "EXDEV", None),
                getattr(errno, "ENOSYS", None),
            )
            if e is not None
        }
        if winerr in (1, 50) or exc.errno in unsupported_errnos:
            raise TestSkipped(f"hardlinks unsupported on volume ({hl_work}): {exc}") from exc
        raise
    finally:
        probe_b.unlink(missing_ok=True)
        probe_a.unlink(missing_ok=True)

    out_main = hl_work / "primary_output.bin"
    out_alias = hl_work / "hardlinked_alias.bin"
    sidecar_main = Path(f"{out_main}.pardl")
    sidecar_alias = Path(f"{out_alias}.pardl")

    hdr = struct.pack("<QIIq256s128s", 0x4C44525054415453, 2, 2, 8, b"", b"")
    c0 = struct.pack("<qqq", 0, 3, 4)
    c1 = struct.pack("<qqq", 4, 7, 4)
    sidecar_bytes = hdr + c0 + c1

    out_main.write_bytes(b"abcd\x00\x00\x00\x00")
    os.link(out_main, out_alias)
    assert out_main.stat().st_ino == out_alias.stat().st_ino

    # Part A: Hardlinked sidecars (distinct alias sidecar entry sharing canonical sidecar's inode)
    sidecar_main.write_bytes(sidecar_bytes)
    os.link(sidecar_main, sidecar_alias)
    assert sidecar_main.stat().st_ino == sidecar_alias.stat().st_ino

    # A1: Under --resume, hardlinked canonical + alias sidecar MUST be rejected as ambiguous
    res_a1 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_main), "--streams", "1", "--quiet"],
    )
    assert_eq(res_a1.returncode, 1, f"hardlinked dual sidecars must fail under --resume (stderr={res_a1.stderr!r})")
    assert "ambiguous" in res_a1.stderr.lower(), f"expected ambiguous diagnostic, got: {res_a1.stderr!r}"
    assert_eq(out_main.read_bytes(), b"abcd\x00\x00\x00\x00", "ambiguous hardlinked sidecars must preserve output")
    assert sidecar_main.exists() and sidecar_alias.exists(), "both hardlinked sidecars must be preserved"

    # A2: Under --no-resume, atomic canonical replacement MUST also unlink the hardlinked alias entry
    res_a2 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/upper8", str(out_main), "--no-resume", "--streams", "1", "--quiet"],
    )
    assert_eq(res_a2.returncode, 0, f"--no-resume with hardlinked sidecars failed (stderr={res_a2.stderr!r})")
    assert_eq(out_main.read_bytes(), b"ABCDEFGH", "hardlinked --no-resume output")
    assert not sidecar_main.exists(), "canonical sidecar must be removed after completion"
    assert not sidecar_alias.exists(), "hardlinked alias sidecar must NOT be left behind"

    # Follow-up --resume against /small8 via alias must NOT find a stale checkpoint and produce ABCDefgh
    res_a3 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_alias), "--streams", "1", "--quiet"],
    )
    assert_eq(res_a3.returncode, 0, f"post-clean follow-up failed (stderr={res_a3.stderr!r})")
    assert_eq(out_alias.read_bytes(), b"ABCDEFGH", "must NOT mix ABCDefgh from leftover hardlinked checkpoint")

    if os.name == "nt" or os.geteuid() != 0:
        # Part B: Locked alias/canonical sidecar unlink failures MUST fail (never silently retain checkpoint)
        # B1: Single-stream fallback with locked alias sidecar
        out_main.write_bytes(b"abcd\x00\x00\x00\x00")
        sidecar_alias.write_bytes(sidecar_bytes)
        st_b1 = tc.workdir / "locked_single.status.json"
        with block_sidecar_removal(sidecar_alias):
            res_b1 = run_pardl(
                tc.exe,
                [f"{tc.base_url}/upper8-no-range", str(out_main), "--status", str(st_b1), "--quiet"],
            )
        assert_eq(res_b1.returncode, 1, f"locked alias sidecar on single-stream must fail (stderr={res_b1.stderr!r})")
        assert_eq(json.loads(st_b1.read_text(encoding="utf-8"))["done"], False, "locked single-stream status.done")
        assert out_main.read_bytes() != b"ABCDEFGH", "must NOT write completed ABCDEFGH while alias sidecar is locked"

        # B2: Empty-file branch with locked alias sidecar
        out_main.write_bytes(b"abcd\x00\x00\x00\x00")
        sidecar_alias.write_bytes(sidecar_bytes)
        st_b2 = tc.workdir / "locked_empty.status.json"
        with block_sidecar_removal(sidecar_alias):
            res_b2 = run_pardl(
                tc.exe,
                [f"{tc.base_url}/empty-head", str(out_main), "--status", str(st_b2), "--quiet"],
            )
        assert_eq(res_b2.returncode, 1, f"locked alias sidecar on empty file must fail (stderr={res_b2.stderr!r})")
        assert_eq(json.loads(st_b2.read_text(encoding="utf-8"))["done"], False, "locked empty-file status.done")

        # B3: Single-stream fallback with locked canonical sidecar
        if sidecar_alias.exists():
            sidecar_alias.unlink()
        out_main.write_bytes(b"abcd\x00\x00\x00\x00")
        sidecar_main.write_bytes(sidecar_bytes)
        st_b3 = tc.workdir / "locked_canon.status.json"
        with block_sidecar_removal(sidecar_main):
            res_b3 = run_pardl(
                tc.exe,
                [f"{tc.base_url}/upper8-no-range", str(out_main), "--status", str(st_b3), "--quiet"],
            )
        assert_eq(res_b3.returncode, 1, f"locked canonical sidecar on single-stream must fail (stderr={res_b3.stderr!r})")
        assert_eq(json.loads(st_b3.read_text(encoding="utf-8"))["done"], False, "locked canonical status.done")
        sidecar_main.unlink()

    # Part C: Ambiguity check MUST run BEFORE empty-file and single-stream destructive branches
    for ep, label in (("/empty-head", "empty-file"), ("/upper8-no-range", "single-stream")):
        out_main.write_bytes(b"abcd\x00\x00\x00\x00")
        sidecar_main.write_bytes(sidecar_bytes)
        sidecar_alias.write_bytes(sidecar_bytes)
        st_c = hl_work / f"amb_{label}.status.json"
        res_c = run_pardl(
            tc.exe,
            [f"{tc.base_url}{ep}", str(out_main), "--status", str(st_c), "--quiet"],
        )
        assert_eq(res_c.returncode, 1, f"ambiguous dual checkpoints before {label} must fail (stderr={res_c.stderr!r})")
        assert "ambiguous" in res_c.stderr.lower(), f"expected ambiguous diagnostic before {label}, got: {res_c.stderr!r}"
        assert_eq(out_main.read_bytes(), b"abcd\x00\x00\x00\x00", f"{label} ambiguity must NOT overwrite/truncate output")
        assert sidecar_main.exists() and sidecar_alias.exists(), f"{label} ambiguity must preserve both checkpoints"
        assert_eq(json.loads(st_c.read_text(encoding="utf-8"))["done"], False, f"{label} ambiguity status.done")

    sidecar_main.unlink()
    sidecar_alias.unlink()

    # Part D: Hardlinked output with alias checkpoint MUST be discovered by inode
    # (never falsely report 'already complete' for abcd\0\0\0\0 when resolved spellings differ)
    hl_dir = tc.workdir / "hardlink_output_dir"
    hl_dir.mkdir(parents=True, exist_ok=True)
    hl_orig = hl_dir / "original_name.bin"
    hl_orig.write_bytes(b"abcd\x00\x00\x00\x00")
    hl_orig_sidecar = Path(f"{hl_orig}.pardl")
    hl_orig_sidecar.write_bytes(sidecar_bytes)
    hl_alias = hl_dir / "hardlinked_other_name.bin"
    os.link(hl_orig, hl_alias)
    assert hl_orig.stat().st_ino == hl_alias.stat().st_ino

    tc.state.reset_counters()
    res_d = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(hl_alias), "--streams", "1", "--quiet"],
    )
    assert_eq(res_d.returncode, 0, f"hardlinked output alias resume failed (stderr={res_d.stderr!r})")
    assert_eq(hl_alias.read_bytes(), b"abcdefgh", "hardlinked output must resume [4..7], not claim already complete")
    assert not hl_orig_sidecar.exists(), "migrated alias checkpoint must be removed"
    fetched_d = [r["range"] for r in tc.state.get_requests if r["path"] == "/small8"]
    assert_eq(fetched_d, [(4, 7)], f"expected hardlinked resume to fetch only (4, 7), got {fetched_d!r}")


def test_38_etag_comma_inside_opaque_tag(tc: TestCtx) -> None:
    # RFC 9110 §8.8.3 permits 0x2C (',') inside opaque-tag for both strong and weak ETags
    tc.state.reset_counters()
    out_s = tc.workdir / "etag_comma_strong.bin"
    res_s = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-syntax-comma-inside-strong",
            str(out_s),
            "--streams", "1",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res_s.returncode, 0, f'valid strong ETag "a,b" failed (stderr={res_s.stderr!r})')
    assert_eq(out_s.read_bytes(), b"abcdefgh", 'valid strong ETag "a,b" payload')

    out_w = tc.workdir / "etag_comma_weak.bin"
    res_w = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-syntax-comma-inside-weak",
            str(out_w),
            "--streams", "1",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res_w.returncode, 0, f'valid weak ETag W/"a,b" failed (stderr={res_w.stderr!r})')
    assert_eq(out_w.read_bytes(), b"abcdefgh", 'valid weak ETag W/"a,b" payload')

    # Verify strong "a,b" persists in checkpoint and round-trips cleanly via If-Match on resume
    tc.state.reset_counters()
    out_r = tc.workdir / "etag_comma_resume.bin"
    out_r.write_bytes(b"abcd\x00\x00\x00\x00")
    hdr = struct.pack("<QIIq256s128s", 0x4C44525054415453, 2, 2, 8, b'"a,b"', b"")
    c0 = struct.pack("<qqq", 0, 3, 4)
    c1 = struct.pack("<qqq", 4, 7, 4)
    Path(f"{out_r}.pardl").write_bytes(hdr + c0 + c1)
    res_r = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-syntax-comma-inside-strong",
            str(out_r),
            "--streams", "1",
            "--retries", "0",
            "--quiet",
        ],
    )
    assert_eq(res_r.returncode, 0, f'resume with strong ETag "a,b" failed (stderr={res_r.stderr!r})')
    assert_eq(out_r.read_bytes(), b"abcdefgh", 'resume with strong ETag "a,b" payload')
    r_reqs = [r for r in tc.state.get_requests if r["path"] == "/etag-syntax-comma-inside-strong"]
    assert_eq([r["range"] for r in r_reqs], [(4, 7)], f'expected comma ETag resume to fetch (4, 7), got {r_reqs!r}')
    assert_eq(r_reqs[0]["if_match"], '"a,b"', 'expected If-Match: "a,b" on comma ETag resume')


def test_39_cmdline_escaping_16k_backslash_etag(tc: TestCtx) -> None:
    # Part A: Valid 16 KiB ETag consisting of backslashes (whose Win32 argv escaping exceeds 32 KiB)
    # must succeed even with --retries 0 by omitting optional If-Match while still verifying response ETag
    out_a = tc.workdir / "etag_16k_bs.bin"
    res_a = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-16k-backslashes",
            str(out_a),
            "--streams", "2",
            "--chunk-size", "64K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res_a.returncode, 0, f"16 KiB backslash ETag download failed (stderr={res_a.stderr!r})")
    assert_eq(out_a.read_bytes(), tc.state.payload[:131072], "16 KiB backslash ETag payload")

    # Part B: When If-Match is omitted due to cmdline escaping budget, client-side ETag validation
    # MUST still catch a 1-byte mutation at the tail of the 16 KiB ETag!
    out_b = tc.workdir / "etag_16k_bs_mutate.bin"
    res_b = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/etag-16k-backslashes-mutate",
            str(out_b),
            "--streams", "1",
            "--chunk-size", "64K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert res_b.returncode != 0, "mutated 16 KiB backslash ETag must still be rejected client-side"
    assert Path(f"{out_b}.pardl").exists(), "checkpoint must remain on 16 KiB ETag mismatch"


# ---------- Sixth Review Pass Regression Tests (40-42) ----------

def test_40_unrelated_trailing_dot_space_pardl_preserved(tc: TestCtx) -> None:
    d = tc.workdir / "trailing_stem_dir"
    d.mkdir(parents=True, exist_ok=True)
    out = d / "ExampleLongFilename.bin"
    out.write_bytes(b"ZZZZZZZZ")

    dot_file = d / "ExampleLongFilename.bin..pardl"
    space_file = d / "ExampleLongFilename.bin .pardl"
    multi_dot_file = d / "ExampleLongFilename.bin...pardl"
    dot_file.write_bytes(b"unrelated dot note\n")
    space_file.write_bytes(b"unrelated space note\n")
    multi_dot_file.write_bytes(b"unrelated multi-dot note\n")

    # Part A: Default --resume must treat existing 8-byte output as already complete
    # and MUST NOT delete or touch unrelated trailing-dot/space *.pardl files!
    tc.state.reset_counters()
    res_a = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out), "--streams", "1", "--quiet"],
    )
    assert_eq(res_a.returncode, 0, f"default resume with trailing-dot/space *.pardl failed (stderr={res_a.stderr!r})")
    assert_eq(out.read_bytes(), b"ZZZZZZZZ", "existing complete output must NOT be overwritten")
    assert_eq(
        [r for r in tc.state.get_requests if r["path"] == "/small8"],
        [],
        "already-complete output must not issue GET requests",
    )
    assert_eq(dot_file.read_bytes(), b"unrelated dot note\n", "trailing-dot .pardl file must be preserved")
    assert_eq(space_file.read_bytes(), b"unrelated space note\n", "trailing-space .pardl file must be preserved")
    assert_eq(multi_dot_file.read_bytes(), b"unrelated multi-dot note\n", "multi-dot .pardl file must be preserved")

    # Part B: --no-resume must overwrite output cleanly while STILL preserving unrelated trailing-dot/space files
    res_b = run_pardl(
        tc.exe,
        [f"{tc.base_url}/upper8", str(out), "--no-resume", "--streams", "1", "--quiet"],
    )
    assert_eq(res_b.returncode, 0, f"--no-resume with trailing-dot/space *.pardl failed (stderr={res_b.stderr!r})")
    assert_eq(out.read_bytes(), b"ABCDEFGH", "--no-resume output")
    assert_eq(dot_file.read_bytes(), b"unrelated dot note\n", "trailing-dot .pardl file must survive --no-resume")
    assert_eq(space_file.read_bytes(), b"unrelated space note\n", "trailing-space .pardl file must survive --no-resume")
    assert_eq(multi_dot_file.read_bytes(), b"unrelated multi-dot note\n", "multi-dot .pardl file must survive --no-resume")

    # Part C: --status pointing to an unrelated trailing-dot *.pardl path is not falsely rejected as a sidecar alias
    st_dot = d / "other_unrelated..pardl"
    out_c = d / "other_unrelated"
    res_c = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_c), "--status", str(st_dot), "--streams", "1", "--quiet"],
    )
    assert_eq(res_c.returncode, 0, f"--status at unrelated trailing-dot .pardl failed (stderr={res_c.stderr!r})")
    assert_eq(out_c.read_bytes(), b"abcdefgh", "unrelated trailing-dot --status output")
    assert_eq(json.loads(st_dot.read_text(encoding="utf-8"))["done"], True, "unrelated trailing-dot --status done")


def test_41_hardlinked_sidecar_case_sensitivity(tc: TestCtx) -> None:
    cs_dir = tc.workdir / "case_sensitive_dir"
    cs_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        enable = subprocess.run(
            ["fsutil.exe", "file", "setCaseSensitiveInfo", str(cs_dir), "enable"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if enable.returncode != 0:
            raise TestSkipped(
                f"fsutil setCaseSensitiveInfo unavailable on {cs_dir} (rc={enable.returncode}: {enable.stderr.strip() or enable.stdout.strip()})"
            )

    hdr = struct.pack("<QIIq256s128s", 0x4C44525054415453, 2, 2, 8, b"", b"")
    c0 = struct.pack("<qqq", 0, 3, 4)
    c1 = struct.pack("<qqq", 4, 7, 4)
    sidecar_bytes = hdr + c0 + c1

    out_upper = cs_dir / "Out.bin"
    out_lower = cs_dir / "out.bin"
    out_allcaps = cs_dir / "OUT.bin"
    sc_upper = cs_dir / "Out.bin.pardl"
    sc_lower = cs_dir / "out.bin.pardl"
    sc_allcaps = cs_dir / "OUT.bin.pardl"

    out_upper.touch()
    if out_lower.exists():
        # Exercise case-insensitive paths on the actual test volume.
        out_upper.unlink()
        for status in (out_lower, sc_lower, cs_dir / "OUT.BIN.PARDL"):
            res = run_pardl(tc.exe, [f"{tc.base_url}/small8", str(out_upper), "--status", str(status)])
            assert_eq(res.returncode, 2, "missing case-variant output or checkpoint collision")
            assert not out_upper.exists() and not status.exists()

        partial = b"abcd" + bytes(4)
        out_upper.write_bytes(partial)
        alias = cs_dir / "Other.bin"
        os.link(out_upper, alias)
        for status in (cs_dir / "OTHER.bin.PARDL", cs_dir / "out.BIN.Pardl"):
            for existing in (False, True):
                if existing:
                    status.write_bytes(sidecar_bytes)
                res = run_pardl(tc.exe, [f"{tc.base_url}/small8", str(out_lower), "--status", str(status)])
                assert_eq(res.returncode, 2, "case-variant checkpoint must not become status")
                assert_eq(out_upper.read_bytes(), partial, "partial output preserved")
                if existing:
                    assert_eq(status.read_bytes(), sidecar_bytes, "checkpoint preserved")
                else:
                    assert not status.exists()

            tc.state.reset_counters()
            res = run_pardl(tc.exe, [f"{tc.base_url}/small8", str(out_lower)])
            assert_eq(res.returncode, 0, res.stderr)
            assert_eq([r["range"] for r in tc.state.get_requests], [(4, 7)], "only missing bytes")
            assert_eq(out_upper.read_bytes(), b"abcdefgh", "case-variant checkpoint resume")
            assert not status.exists()
            out_upper.write_bytes(partial)

        # A fresh checkpoint must survive stale-alias cleanup, even when
        # its previous entry and the alias were links to the same file.
        mixed = cs_dir / "OUT.BIN.PARDL"
        mixed.write_bytes(sidecar_bytes)
        stale = cs_dir / "Other.bin.pardl"
        os.link(mixed, stale)
        tc.state.reset_counters()
        proc = subprocess.Popen(
            [str(tc.exe), f"{tc.base_url}/lock-hold", str(out_lower), "--no-resume", "--quiet"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            assert tc.state.lock_hold_entered.wait(timeout=10), "transfer never started"
            assert mixed.exists() and not stale.exists(), "only fresh checkpoint must remain"
        finally:
            tc.state.lock_hold_event.set()
            _, err = proc.communicate(timeout=15)
        assert_eq(proc.returncode, 0, err)
        assert_eq(sha256_file(out_upper), tc.expected_sha, "fresh transfer via case alias")
        assert not mixed.exists()
        return

    # Part A (Astra repro): hardlinked Out.bin and out.bin; out.bin.pardl exists;
    # --no-resume via Out.bin MUST remove out.bin.pardl so follow-up resume via out.bin never mixes ABCDefgh
    out_upper.write_bytes(b"abcd\x00\x00\x00\x00")
    os.link(out_upper, out_lower)
    assert out_upper.stat().st_ino == out_lower.stat().st_ino
    sc_lower.write_bytes(sidecar_bytes)

    res_a1 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/upper8", str(out_upper), "--no-resume", "--streams", "1", "--quiet"],
    )
    assert_eq(res_a1.returncode, 0, f"case-sensitive --no-resume failed (stderr={res_a1.stderr!r})")
    assert_eq(out_upper.read_bytes(), b"ABCDEFGH", "case-sensitive --no-resume output")
    assert not sc_upper.exists(), "canonical Out.bin.pardl must be removed"
    assert not sc_lower.exists(), "hardlinked case-variant out.bin.pardl MUST be removed on --no-resume"

    res_a2 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_lower), "--streams", "1", "--quiet"],
    )
    assert_eq(res_a2.returncode, 0, f"follow-up via out.bin failed (stderr={res_a2.stderr!r})")
    assert_eq(out_lower.read_bytes(), b"ABCDEFGH", "follow-up via out.bin MUST NOT produce mixed ABCDefgh")

    # Part B: Default --resume via Out.bin MUST discover and migrate out.bin.pardl, fetching only [4..7]
    tc.state.reset_counters()
    out_upper.write_bytes(b"abcd\x00\x00\x00\x00")
    sc_lower.write_bytes(sidecar_bytes)
    res_b = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_upper), "--streams", "1", "--quiet"],
    )
    assert_eq(res_b.returncode, 0, f"case-sensitive resume via Out.bin failed (stderr={res_b.stderr!r})")
    assert_eq(out_upper.read_bytes(), b"abcdefgh", "case-sensitive resume must fetch [4..7]")
    assert not sc_upper.exists() and not sc_lower.exists(), "both canonical and migrated sidecar must be removed"
    fetched_b = [r["range"] for r in tc.state.get_requests if r["path"] == "/small8"]
    assert_eq(fetched_b, [(4, 7)], f"expected case-sensitive resume to fetch (4, 7), got {fetched_b!r}")

    # Part C: Both Out.bin.pardl and out.bin.pardl exist (even hardlinked to the same inode!) -> ambiguous under --resume
    out_upper.write_bytes(b"abcd\x00\x00\x00\x00")
    sc_upper.write_bytes(sidecar_bytes)
    os.link(sc_upper, sc_lower)
    assert sc_upper.stat().st_ino == sc_lower.stat().st_ino
    res_c1 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_upper), "--streams", "1", "--quiet"],
    )
    assert_eq(res_c1.returncode, 1, f"case-sensitive dual sidecars must be ambiguous (stderr={res_c1.stderr!r})")
    assert "ambiguous" in res_c1.stderr.lower()
    assert_eq(out_upper.read_bytes(), b"abcd\x00\x00\x00\x00", "ambiguous case-sensitive sidecars must preserve output")
    assert sc_upper.exists() and sc_lower.exists()

    res_c2 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/upper8", str(out_upper), "--no-resume", "--streams", "1", "--quiet"],
    )
    assert_eq(res_c2.returncode, 0, f"case-sensitive --no-resume dual sidecars failed (stderr={res_c2.stderr!r})")
    assert_eq(out_upper.read_bytes(), b"ABCDEFGH", "case-sensitive --no-resume dual sidecars output")
    assert not sc_upper.exists() and not sc_lower.exists()

    # Part D: Three hardlinks (Out.bin, out.bin, OUT.bin) with BOTH out.bin.pardl & OUT.bin.pardl (no Out.bin.pardl):
    # PathList must NOT case-deduplicate out.bin.pardl and OUT.bin.pardl into 1 entry!
    os.link(out_upper, out_allcaps)
    out_upper.write_bytes(b"abcd\x00\x00\x00\x00")
    sc_lower.write_bytes(sidecar_bytes)
    sc_allcaps.write_bytes(sidecar_bytes)
    res_d1 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(out_upper), "--streams", "1", "--quiet"],
    )
    assert_eq(res_d1.returncode, 1, f"two case-variant legacy sidecars must be ambiguous (stderr={res_d1.stderr!r})")
    assert "ambiguous" in res_d1.stderr.lower()
    assert sc_lower.exists() and sc_allcaps.exists()

    res_d2 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/upper8", str(out_upper), "--no-resume", "--streams", "1", "--quiet"],
    )
    assert_eq(res_d2.returncode, 0, f"--no-resume with two case-variant legacy sidecars failed (stderr={res_d2.stderr!r})")
    assert_eq(out_upper.read_bytes(), b"ABCDEFGH", "--no-resume two case-variant legacy sidecars output")
    assert not sc_lower.exists() and not sc_allcaps.exists(), "both case-variant legacy sidecars must be removed"

    # Part E: Unrelated NON-hardlinked case-variant file + uppercase .PARDL file must NOT be touched
    sep_upper = cs_dir / "Separate.bin"
    sep_lower = cs_dir / "separate.bin"
    sep_lower_sc = cs_dir / "separate.bin.pardl"
    sep_upper_ext = cs_dir / "Separate.bin.PARDL"
    sep_upper.write_bytes(b"ZZZZZZZZ")
    sep_lower.write_bytes(b"abcd\x00\x00\x00\x00")
    sep_lower_sc.write_bytes(sidecar_bytes)
    sep_upper_ext.write_bytes(b"unrelated uppercase ext\n")
    assert sep_upper.stat().st_ino != sep_lower.stat().st_ino

    res_e = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(sep_upper), "--streams", "1", "--quiet"],
    )
    assert_eq(res_e.returncode, 0, f"case-sensitive separate file resume failed (stderr={res_e.stderr!r})")
    assert_eq(sep_upper.read_bytes(), b"ZZZZZZZZ", "unrelated Separate.bin must remain complete")
    assert_eq(sep_lower.read_bytes(), b"abcd\x00\x00\x00\x00", "unrelated separate.bin must remain untouched")
    assert_eq(sep_lower_sc.read_bytes(), sidecar_bytes, "unrelated separate.bin.pardl must remain untouched")
    assert_eq(sep_upper_ext.read_bytes(), b"unrelated uppercase ext\n", "unrelated Separate.bin.PARDL must remain untouched")

    # Part F: Empty case-sensitive NTFS dir must allow distinct initially nonexistent output/status
    # case variants and uppercase .PARDL status paths, while still rejecting exact same-case collisions
    empty_cs = tc.workdir / "empty_case_sensitive_dir"
    empty_cs.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        enable_empty = subprocess.run(
            ["fsutil.exe", "file", "setCaseSensitiveInfo", str(empty_cs), "enable"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert_eq(enable_empty.returncode, 0, f"failed to enable case sensitivity on {empty_cs}")

    # F1: Initially nonexistent Out.bin + --status out.bin in an EMPTY case-sensitive directory
    f1_out = empty_cs / "Out.bin"
    f1_st = empty_cs / "out.bin"
    res_f1 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(f1_out), "--status", str(f1_st), "--streams", "1", "--quiet"],
    )
    assert_eq(res_f1.returncode, 0, f"empty case-sensitive dir nonexistent case variant failed (stderr={res_f1.stderr!r})")
    assert_eq(f1_out.read_bytes(), b"abcdefgh", "F1 output payload")
    assert_eq(json.loads(f1_st.read_text(encoding="utf-8"))["done"], True, "F1 status.done")

    # F2: Distinct nonexistent sidecar case variant (Out2.bin + --status out2.bin.pardl)
    f2_out = empty_cs / "Out2.bin"
    f2_st = empty_cs / "out2.bin.pardl"
    res_f2 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(f2_out), "--status", str(f2_st), "--streams", "1", "--quiet"],
    )
    assert_eq(res_f2.returncode, 0, f"case-sensitive dir sidecar case variant status failed (stderr={res_f2.stderr!r})")
    assert_eq(f2_out.read_bytes(), b"abcdefgh", "F2 output payload")
    assert_eq(json.loads(f2_st.read_text(encoding="utf-8"))["done"], True, "F2 status.done")

    # F3: Uppercase .PARDL status path (Out3.bin + --status Out3.bin.PARDL)
    f3_out = empty_cs / "Out3.bin"
    f3_st = empty_cs / "Out3.bin.PARDL"
    res_f3 = run_pardl(
        tc.exe,
        [f"{tc.base_url}/small8", str(f3_out), "--status", str(f3_st), "--streams", "1", "--quiet"],
    )
    assert_eq(res_f3.returncode, 0, f"case-sensitive dir uppercase .PARDL status failed (stderr={res_f3.stderr!r})")
    assert_eq(f3_out.read_bytes(), b"abcdefgh", "F3 output payload")
    assert_eq(json.loads(f3_st.read_text(encoding="utf-8"))["done"], True, "F3 status.done")

    # F4: Exact same-case collisions MUST still be rejected in case-sensitive dirs
    for st_name in ("Out4.bin", "Out4.bin.pardl"):
        res_f4 = run_pardl(
            tc.exe,
            [f"{tc.base_url}/small8", str(empty_cs / "Out4.bin"), "--status", str(empty_cs / st_name), "--streams", "1", "--quiet"],
        )
        assert_eq(res_f4.returncode, 2, f"exact same-case collision {st_name} must fail with exit 2")

    if os.name == "nt":
        # F5: Ordinary case-insensitive dir MUST still reject case-variant status & uppercase .PARDL
        ci_dir = tc.workdir / "ordinary_ci_dir"
        ci_dir.mkdir(parents=True, exist_ok=True)
        for st_name in ("ciout.bin", "CiOut.bin.PARDL"):
            res_f5 = run_pardl(
                tc.exe,
                [f"{tc.base_url}/small8", str(ci_dir / "CiOut.bin"), "--status", str(ci_dir / st_name), "--streams", "1", "--quiet"],
            )
            assert_eq(res_f5.returncode, 2, f"case-insensitive dir must reject {st_name} with exit 2")


def test_42_if_match_attempted_before_omit(tc: TestCtx) -> None:
    expected_128k = tc.state.payload[:131072]
    tag_14k = '"' + ("\\" * 14000) + '"'

    # Part A: 14,000-backslash ETag fits Windows' actual CreateProcessW limit (~28.4K escaped) —
    # parallel Range mode MUST send If-Match and succeed against HTTP 428 conditional endpoint
    tc.state.reset_counters()
    out_a = tc.workdir / "cond_14k_parallel.bin"
    res_a = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/cond-14k-bs",
            str(out_a),
            "--streams", "2",
            "--chunk-size", "64K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res_a.returncode, 0, f"14k-backslash ETag parallel conditional request failed (stderr={res_a.stderr!r})")
    assert_eq(out_a.read_bytes(), expected_128k, "14k-backslash ETag parallel payload")
    reqs_a = [r for r in tc.state.get_requests if r["path"] == "/cond-14k-bs"]
    assert reqs_a and all(r["if_match"] == tag_14k for r in reqs_a), "all parallel GETs must carry 14k-backslash If-Match"

    # Part B: 14,000-backslash ETag in single-stream mode MUST also send If-Match (no HTTP 428)
    tc.state.reset_counters()
    out_b = tc.workdir / "cond_14k_single.bin"
    res_b = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/cond-14k-bs-no-range",
            str(out_b),
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(res_b.returncode, 0, f"14k-backslash ETag single-stream conditional request failed (stderr={res_b.stderr!r})")
    assert_eq(out_b.read_bytes(), expected_128k, "14k-backslash ETag single-stream payload")
    reqs_b = [r for r in tc.state.get_requests if r["path"] == "/cond-14k-bs-no-range"]
    assert reqs_b and all(r["if_match"] == tag_14k for r in reqs_b), "single-stream GET must carry 14k-backslash If-Match"

    # Part C & D: 29 KB original URL redirecting to short target URL with ordinary 4-byte ETag "v1" —
    # both parallel and single-stream modes MUST send If-Match: "v1" on the short selected URL (no HTTP 428)
    long_seg = "x" * 29000
    for ep_prefix, target_path, label, extra_args in (
        ("/long-orig-to-short-cond-range/", "/short-cond-range", "parallel", ["--streams", "2", "--chunk-size", "64K"]),
        ("/long-orig-to-short-cond-no-range/", "/short-cond-no-range", "single", []),
    ):
        tc.state.reset_counters()
        out_cd = tc.workdir / f"long_orig_short_cond_{label}.bin"
        res_cd = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}{ep_prefix}{long_seg}",
                str(out_cd),
                *extra_args,
                "--retries", "0",
                "--no-resume",
                "--quiet",
            ],
        )
        assert_eq(
            res_cd.returncode,
            0,
            f"long-orig->short-target ({label}) conditional request failed (stderr={res_cd.stderr!r})",
        )
        assert_eq(out_cd.read_bytes(), expected_128k, f"long-orig->short-target ({label}) payload")
        reqs_cd = [r for r in tc.state.get_requests if r["path"] == target_path]
        assert reqs_cd and all(r["if_match"] == '"v1"' for r in reqs_cd), (
            f"long-orig->short-target ({label}) must send If-Match: \"v1\""
        )


def test_43_unicode_url_utf16_cmdline_fallback(tc: TestCtx) -> None:
    expected_128k = tc.state.payload[:131072]

    # Part A (Astra 7th-pass P2 repro): Original URL with 24,000 ASCII + 5,200 'é'
    # (~34,400 UTF-8 bytes > 34,000 target bytes, but ~29,200 UTF-16 code units < 32,767)
    # redirecting to a 34,000-char ASCII target MUST succeed under --retries 0 in both modes.
    uni_seg_a = ("a" * 24000) + ("\u00e9" * 5200)
    for ep_prefix, label, extra_args in (
        ("/unicode-to-34k-range/", "parallel", ["--streams", "2", "--chunk-size", "64K"]),
        ("/unicode-to-34k-no-range/", "single", []),
    ):
        tc.state.reset_counters()
        out_a = tc.workdir / f"unicode_to_34k_{label}.bin"
        res_a = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}{ep_prefix}{uni_seg_a}",
                str(out_a),
                *extra_args,
                "--retries", "0",
                "--no-resume",
                "--quiet",
            ],
        )
        assert_eq(
            res_a.returncode,
            0,
            f"Unicode orig -> 34k ASCII target ({label}) failed under --retries 0 (stderr={res_a.stderr!r})",
        )
        assert_eq(out_a.read_bytes(), expected_128k, f"Unicode orig -> 34k ASCII target ({label}) payload")

    # Part B (Unicode URL comparison premature If-Match omission on first attempt):
    # Original URL has 20,000 ASCII + 6,000 'é' (~32,000 UTF-8 bytes > 29,000 target bytes,
    # but ~26,000 UTF-16 code units < 29,000) redirecting to a 29,000-char ASCII target requiring
    # a 4,002-byte If-Match. Only orig URL + If-Match (~30.4K UTF-16) fits; target + If-Match (~33.4K)
    # overflows CreateProcessW. Both modes MUST keep If-Match and succeed on first attempt (--retries 0).
    uni_seg_b = ("a" * 20000) + ("\u00e9" * 6000)
    tag_4k = '"' + ("e" * 4000) + '"'
    for ep_prefix, target_prefix, label, extra_args in (
        ("/unicode-to-29k-cond-range/", "/long29k-cond-range/", "parallel", ["--streams", "2", "--chunk-size", "64K"]),
        ("/unicode-to-29k-cond-no-range/", "/long29k-cond-no-range/", "single", []),
    ):
        tc.state.reset_counters()
        out_b = tc.workdir / f"unicode_cond_29k_{label}.bin"
        res_b = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}{ep_prefix}{uni_seg_b}",
                str(out_b),
                *extra_args,
                "--retries", "0",
                "--no-resume",
                "--quiet",
            ],
        )
        assert_eq(
            res_b.returncode,
            0,
            f"Unicode orig -> 29k conditional target ({label}) failed (stderr={res_b.stderr!r})",
        )
        assert_eq(out_b.read_bytes(), expected_128k, f"Unicode orig -> 29k conditional target ({label}) payload")
        assert_eq(tc.state.retry_428_seen, 0, f"Unicode conditional ({label}) must never receive HTTP 428")
        reqs_b = [r for r in tc.state.get_requests if r["path"].startswith(target_prefix)]
        assert reqs_b and all(r["if_match"] == tag_4k for r in reqs_b), (
            f"Unicode conditional ({label}) must send 4KB If-Match on every target GET"
        )

    # Part C (Supplementary-plane UTF-16 surrogate pairs): Original URL with 25,000 ASCII + 2,500 '😀'
    # (35,000 UTF-8 bytes > 34,000 target bytes, 55,000 percent-encoded wire bytes < 64 KiB,
    # and 30,000 UTF-16 code units < 32,767) redirecting to a 34,000-char ASCII target MUST succeed under --retries 0.
    uni_seg_c = ("a" * 25000) + ("\U0001F600" * 2500)
    tc.state.reset_counters()
    out_c = tc.workdir / "unicode_surrogate_to_34k_parallel.bin"
    res_c = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/unicode-to-34k-range/{uni_seg_c}",
            str(out_c),
            "--streams", "2",
            "--chunk-size", "64K",
            "--retries", "0",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(
        res_c.returncode,
        0,
        f"Supplementary-plane Unicode orig -> 34k ASCII target failed (stderr={res_c.stderr!r})",
    )
    assert_eq(out_c.read_bytes(), expected_128k, "Supplementary-plane Unicode orig -> 34k ASCII payload")


def test_44_retry_503_keeps_if_match_on_short_target(tc: TestCtx) -> None:
    # Astra 7th-pass P2 repro: 29 KB original URL redirecting to short target with 4,002-byte ETag.
    # Initial GET succeeds spawning short target + If-Match, receives simulated HTTP 503.
    # Retry alternates to long original URL, which overflows CreateProcessW WITH If-Match (~33.5 KB).
    # Spawn fallback MUST try the short origin-safe target WITH If-Match BEFORE omitting If-Match,
    # never triggering HTTP 428 in either parallel or single-stream mode.
    expected_128k = tc.state.payload[:131072]
    long_seg = "x" * 29000
    tag_4k = '"' + ("e" * 4000) + '"'

    for ep_prefix, target_path, label, extra_args in (
        ("/long-orig-to-short-503-cond-range/", "/short-503-cond-range", "parallel", ["--streams", "2", "--chunk-size", "64K"]),
        ("/long-orig-to-short-503-cond-no-range/", "/short-503-cond-no-range", "single", []),
    ):
        tc.state.reset_counters()
        out_f = tc.workdir / f"retry_503_short_cond_{label}.bin"
        res = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}{ep_prefix}{long_seg}",
                str(out_f),
                *extra_args,
                "--retries", "2",
                "--no-resume",
                "--quiet",
            ],
        )
        assert_eq(
            res.returncode,
            0,
            f"29KB orig -> short target 503 retry ({label}) failed (stderr={res.stderr!r})",
        )
        assert_eq(out_f.read_bytes(), expected_128k, f"29KB orig -> short target 503 retry ({label}) payload")
        assert_eq(tc.state.retry_503_sent.get(target_path, 0), 1, f"expected simulated 503 on {target_path}")
        assert_eq(tc.state.retry_428_seen, 0, f"503 retry ({label}) must never omit If-Match / hit HTTP 428")
        reqs = [r for r in tc.state.get_requests if r["path"] == target_path]
        assert len(reqs) >= 2, f"expected initial + retried GETs on {target_path}, got {len(reqs)}"
        assert all(r["if_match"] == tag_4k for r in reqs), (
            f"every GET on {target_path} ({label}) must carry the 4KB If-Match header"
        )


def test_45_unicode_orig_31400_target_used_first(tc: TestCtx) -> None:
    # Astra 8th-pass P2 regression: Unicode original URL (20,000 ASCII + 6,000 'é',
    # ~26,000 UTF-16 code units) redirecting on HEAD to a 31,400-char ASCII target.
    # Original GET returns 503 while target accepts GET with If-Match.
    # Because the 31,400-char effective URL fits CreateProcessW, pardl MUST prefer it first
    # (never skipping it via a conservative estimate) and succeed in both parallel & single-stream modes.
    expected_128k = tc.state.payload[:131072]
    uni_seg = ("a" * 20000) + ("\u00e9" * 6000)

    # Part A: Original GET always returns 503; 31,400-char target accepts GET with If-Match immediately
    for ep_prefix, target_prefix, label, extra_args in (
        ("/unicode-to-31400-orig503-range/", "/long31400-cond-range/", "parallel", ["--streams", "2", "--chunk-size", "64K"]),
        ("/unicode-to-31400-orig503-no-range/", "/long31400-cond-no-range/", "single", []),
    ):
        tc.state.reset_counters()
        out_a = tc.workdir / f"unicode_31400_orig503_{label}.bin"
        res_a = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}{ep_prefix}{uni_seg}",
                str(out_a),
                *extra_args,
                "--retries", "2",
                "--no-resume",
                "--quiet",
            ],
        )
        assert_eq(
            res_a.returncode,
            0,
            f"Unicode orig -> 31400 target orig-503 ({label}) failed (stderr={res_a.stderr!r})",
        )
        assert_eq(out_a.read_bytes(), expected_128k, f"Unicode orig -> 31400 target orig-503 ({label}) payload")
        assert_eq(tc.state.retry_428_seen, 0, f"Unicode orig -> 31400 target ({label}) must never receive HTTP 428")
        orig_gets = [r for r in tc.state.get_requests if r["path"].startswith(ep_prefix)]
        assert_eq(orig_gets, [], f"usable 31400-char target ({label}) should succeed directly without hitting original GET")
        target_gets = [r for r in tc.state.get_requests if r["path"].startswith(target_prefix)]
        assert target_gets and all(r["if_match"] == '"v31400"' for r in target_gets), (
            f"every target GET ({label}) must carry If-Match: \"v31400\""
        )

    # Part B: Target returns one transient 503 on first GET while original GET always returns 503 —
    # both parallel and single-stream retries MUST alternate back to the 31,400-char target on retry 2.
    for ep_prefix, target_prefix, label, extra_args in (
        ("/unicode-to-31400-both503-range/", "/long31400-flaky503-range/", "parallel", ["--streams", "2", "--chunk-size", "64K"]),
        ("/unicode-to-31400-both503-no-range/", "/long31400-flaky503-no-range/", "single", []),
    ):
        tc.state.reset_counters()
        out_b = tc.workdir / f"unicode_31400_both503_{label}.bin"
        res_b = run_pardl(
            tc.exe,
            [
                f"{tc.base_url}{ep_prefix}{uni_seg}",
                str(out_b),
                *extra_args,
                "--retries", "2",
                "--no-resume",
                "--quiet",
            ],
        )
        assert_eq(
            res_b.returncode,
            0,
            f"Unicode orig -> 31400 flaky target retry alternation ({label}) failed (stderr={res_b.stderr!r})",
        )
        assert_eq(out_b.read_bytes(), expected_128k, f"Unicode orig -> 31400 flaky target ({label}) payload")
        assert_eq(tc.state.retry_503_sent.get(target_prefix, 0), 1, f"expected 1 transient 503 on {target_prefix}")
        assert_eq(tc.state.retry_428_seen, 0, f"flaky 31400 target ({label}) must never receive HTTP 428")
        orig_gets = [r for r in tc.state.get_requests if r["path"].startswith(ep_prefix)]
        assert_eq(
            len(orig_gets),
            1,
            f"flaky 31400 target ({label}) must send the intervening odd-retry GET to original URL",
        )
        retried_range = orig_gets[0]["range"]
        retry_seq = [
            "target" if r["path"].startswith(target_prefix) else "orig"
            for r in tc.state.get_requests
            if r["range"] == retried_range
            and (r["path"].startswith(target_prefix) or r["path"].startswith(ep_prefix))
        ]
        assert_eq(
            retry_seq,
            ["target", "orig", "target"],
            f"flaky 31400 target ({label}) must alternate target -> orig -> target on retries",
        )
        target_gets = [r for r in tc.state.get_requests if r["path"].startswith(target_prefix)]
        assert len(target_gets) >= 2 and all(r["if_match"] == '"v31400"' for r in target_gets), (
            f"flaky 31400 target ({label}) must retry target with If-Match"
        )


def test_46_range_probe_retry_url_alternation(tc: TestCtx) -> None:
    # Astra 9th-pass P2 regression: HEAD redirects to a 31,400-char URL with Content-Length
    # and strong ETag but no Accept-Ranges, so pardl runs Range: bytes=0-0 probes.
    # Range probe retries MUST alternate between preferred and alternate origin-safe URLs
    # (attempt 0 -> preferred, attempt 1 -> alt, attempt 2 -> preferred) while preserving
    # HEAD/Range validator reconciliation.
    expected_128k = tc.state.payload[:131072]

    # Part A: Target returns 503 for Range: bytes=0-0; original URL serves valid 206 with matching ETag.
    tc.state.reset_counters()
    out_a = tc.workdir / "probe_alt_orig206.bin"
    res_a = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/probe-redir-31400-orig206",
            str(out_a),
            "--streams", "2",
            "--chunk-size", "64K",
            "--retries", "2",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(
        res_a.returncode,
        0,
        f"Range probe retry alternation to original URL failed (stderr={res_a.stderr!r})",
    )
    assert_eq(out_a.read_bytes(), expected_128k, "Range probe retry alternation payload")
    probe_seq_a = [
        "target" if r["path"].startswith("/probe-target-31400-503/") else "orig"
        for r in tc.state.get_requests
        if r["range"] == (0, 0)
        and (
            r["path"].startswith("/probe-target-31400-503/")
            or r["path"] == "/probe-redir-31400-orig206"
        )
    ]
    assert_eq(
        probe_seq_a,
        ["target", "orig"],
        "Range 0-0 probe must try 31400-char target first, then alternate to original URL on retry 1",
    )
    dl_gets_a = [
        r for r in tc.state.get_requests
        if r["path"] == "/probe-redir-31400-orig206" and r["range"] != (0, 0)
    ]
    assert dl_gets_a and all(r["if_match"] == '"vprobe1"' for r in dl_gets_a), (
        "Chunk downloads after alternated Range probe must use original URL with If-Match"
    )

    # Part B: Target returns 503 on first Range 0-0 probe and 206 on retry 2 while original
    # URL always returns 503 — probe retries MUST follow target -> orig -> target.
    tc.state.reset_counters()
    out_b = tc.workdir / "probe_alt_target_retry2.bin"
    res_b = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/probe-redir-31400-flaky-both",
            str(out_b),
            "--streams", "2",
            "--chunk-size", "64K",
            "--retries", "2",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(
        res_b.returncode,
        0,
        f"Range probe target->orig->target alternation failed (stderr={res_b.stderr!r})",
    )
    assert_eq(out_b.read_bytes(), expected_128k, "Range probe target->orig->target payload")
    probe_seq_b = [
        "target" if r["path"].startswith("/probe-target-31400-flaky/") else "orig"
        for r in tc.state.get_requests
        if r["range"] == (0, 0)
        and (
            r["path"].startswith("/probe-target-31400-flaky/")
            or r["path"] == "/probe-redir-31400-flaky-both"
        )
    ]
    assert_eq(
        probe_seq_b,
        ["target", "orig", "target"],
        "Range 0-0 probe retries must alternate target -> orig -> target",
    )

    # Part C: Validator reconciliation MUST still reject an alternated original-URL 206 probe
    # whose ETag disagrees with HEAD's established strong ETag.
    tc.state.reset_counters()
    out_c = tc.workdir / "probe_alt_bad_etag.bin"
    res_c = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}/probe-redir-31400-orig-bad-etag",
            str(out_c),
            "--streams", "2",
            "--chunk-size", "64K",
            "--retries", "2",
            "--no-resume",
            "--quiet",
        ],
    )
    assert_eq(
        res_c.returncode,
        1,
        f"Alternated Range probe with mismatched ETag must fail with exit 1 (stderr={res_c.stderr!r})",
    )
    assert "etag" in res_c.stderr.lower(), (
        f"Expected ETag reconciliation error in stderr, got: {res_c.stderr!r}"
    )
    probe_seq_c = [
        "target" if r["path"].startswith("/probe-target-31400-503/") else "orig"
        for r in tc.state.get_requests
        if r["range"] == (0, 0)
        and (
            r["path"].startswith("/probe-target-31400-503/")
            or r["path"] == "/probe-redir-31400-orig-bad-etag"
        )
    ]
    assert_eq(
        probe_seq_c,
        ["target", "orig"],
        "Mismatched ETag on alternated Range probe must abort immediately without further retries",
    )


def test_47_range_probe_preserves_short_head_target(tc: TestCtx) -> None:
    # The original URL fits a probe but overflows CreateProcessW with the 4,002-byte If-Match.
    # Both a completed 206 probe and an early-stopped 200 must leave the short HEAD URL usable.
    # curl normalizes HTTP:// to http:// in the effective URL of the last 206.
    tag = '"' + "e" * 4000 + '"'
    for code, base, label in (
        (206, tc.base_url, "parallel"),
        (200, tc.base_url, "single"),
        (206, tc.base_url.upper(), "normalized"),
    ):
        tc.state.reset_counters()
        orig = f"/probe-orig-{code}"
        target = f"/probe-short-{code}"
        out = tc.workdir / f"probe_short_{label}.bin"
        res = run_pardl(
            tc.exe,
            [
                f"{base}{orig}?pad={'x' * 29000}", str(out),
                "--streams", "2", "--chunk-size", "64K", "--retries", "1", "--no-resume", "--quiet",
            ],
        )
        assert_eq(res.returncode, 0, f"{label} alternate probe failed (stderr={res.stderr!r})")
        assert_eq(out.read_bytes(), tc.state.payload[:131072], f"{label} alternate probe payload")
        probes = [r["path"] for r in tc.state.get_requests if r["range"] == (0, 0)]
        assert_eq(probes, [target, orig], f"{label} probe sequence")
        transfers = [r for r in tc.state.get_requests if r["range"] != (0, 0)]
        expected = [(0, 65535), (65536, 131071)] if code == 206 else [None]
        assert_eq(sorted(r["range"] for r in transfers), expected, f"{label} transfer ranges")
        assert all(r["path"] == target and r["if_match"] == tag for r in transfers), (
            f"{label} transfers must use the short HEAD target with the complete If-Match"
        )


def test_48_range_probe_hard_4xx_is_per_url(tc: TestCtx) -> None:
    # Only the URL that returned a transient 503 should get another probe.
    for orig, target, last in (
        ("/probe-redir-31400-orig404", "/probe-target-31400-flaky/", "target"),
        ("/probe-redir-target403", "/probe-target-403", "orig"),
    ):
        tc.state.reset_counters()
        out = tc.workdir / f"probe_retry_{last}.bin"
        res = run_pardl(
            tc.exe,
            [f"{tc.base_url}{orig}", str(out), "--retries", "2", "--no-resume", "--quiet"],
        )
        assert_eq(res.returncode, 0, f"{orig} failed (stderr={res.stderr!r})")
        assert_eq(out.read_bytes(), tc.state.payload[:131072], f"{orig} payload")
        probes = [
            "target" if r["path"].startswith(target) else "orig" if r["path"] == orig else r["path"]
            for r in tc.state.get_requests if r["range"] == (0, 0)
        ]
        assert_eq(probes, ["target", "orig", last], f"{orig} probes")


def test_49_range_probe_retry_403_405_without_alternate(tc: TestCtx) -> None:
    # The target either overflows at spawn or has already returned 405. A transient
    # 403/405 on the remaining original URL must still allow another attempt.
    for orig, target, first_probes in (
        # Linux can spawn curl with the full 32.7 KB target and receive its 403.
        ("/probe-redir-overflow403", "/probe-target-403", [] if os.name == "nt" else ["/probe-target-403"]),
        ("/probe-redir-both405", "/probe-target-405", ["/probe-target-405"]),
    ):
        tc.state.reset_counters()
        out = tc.workdir / f"probe_retry_{orig[-3:]}.bin"
        res = run_pardl(
            tc.exe,
            [f"{tc.base_url}{orig}", str(out), "--retries", "2", "--no-resume", "--quiet"],
        )
        assert_eq(res.returncode, 0, f"{orig} failed (stderr={res.stderr!r})")
        assert_eq(out.read_bytes(), tc.state.payload[:131072], f"{orig} payload")
        probes = [r["path"] for r in tc.state.get_requests if r["range"] == (0, 0)]
        assert_eq(probes, [*first_probes, orig, orig], f"{orig} probes")
        heads = [r["path"] for r in tc.state.head_requests]
        assert_eq(heads, [orig, target] * len(probes), f"{orig} HEAD redirects")


def test_50_range_probe_retry_transient_head_after_404(tc: TestCtx) -> None:
    # After target 503 and original 404, the third HEAD fails before redirecting.
    # Only another HEAD can rediscover the target. Never re-probe the rejected URL.
    target = "/probe-target-retry"
    for status, retries in ((503, 3), (503, 2), (404, 3)):
        tc.state.reset_counters()
        orig = f"/probe-redir-head{status}"
        out = tc.workdir / f"probe_head{status}_{retries}.bin"
        res = run_pardl(
            tc.exe,
            [f"{tc.base_url}{orig}", str(out), "--retries", str(retries), "--no-resume", "--quiet"],
        )
        heads = [r["path"] for r in tc.state.head_requests]
        probes = [r["path"] for r in tc.state.get_requests if r["range"] == (0, 0)]
        if status == 503 and retries == 3:
            assert_eq(res.returncode, 0, f"HEAD recovery failed (stderr={res.stderr!r})")
            assert_eq(out.read_bytes(), tc.state.payload[:131072], "recovered HEAD payload")
            assert_eq(heads, [orig, target, orig, target, orig, orig, target], "HEAD recovery sequence")
            assert_eq(probes, [target, orig, target], "probes around failed HEAD")
        else:
            assert_eq(res.returncode, 1, f"HEAD {status} with {retries} retries")
            assert f"HTTP {status}" in res.stderr and "HEAD" in res.stderr, res.stderr
            assert not out.exists(), "failed HEAD must not leave an output file"
            assert_eq(heads, [orig, target, orig, target, orig], "exhausted retries or terminal HEAD 404")
            assert_eq(probes, [target, orig], "no Range request after failed HEAD")


def test_51_range_probe_retry_head_target_after_get_redirect(tc: TestCtx) -> None:
    # The original and final CDN URLs both overflow with If-Match. After the
    # original's 404 and the target's redirect, keep the short HEAD target even
    # for transfer retry 1, which tries both long URLs before returning to it.
    orig, target, cdn = "/probe-orig-cdn", "/probe-short-cdn", "/probe-cdn-206"
    out = tc.workdir / "probe_cdn.bin"
    res = run_pardl(
        tc.exe,
        [
            f"{tc.base_url}{orig}?pad={'x' * 29000}", str(out),
            "--streams", "1", "--retries", "2", "--no-resume", "--quiet",
        ],
    )
    assert_eq(res.returncode, 0, f"redirected Range probe failed (stderr={res.stderr!r})")
    assert_eq(out.read_bytes(), tc.state.payload[:131072], "redirected Range probe payload")
    probes = [r["path"] for r in tc.state.get_requests if r["range"] == (0, 0)]
    assert_eq(probes, [target, orig, target, cdn], "Range probes through CDN redirect")
    transfers = [r for r in tc.state.get_requests if r["range"] != (0, 0)]
    # On Linux the long CDN URL and If-Match fit together on the first retry.
    expected = [target, target, cdn] if os.name == "nt" else [target, cdn]
    assert_eq([r["path"] for r in transfers], expected, "conditional transfer retry")
    tag = '"' + "e" * 4000 + '"'
    assert all(r["if_match"] == tag for r in transfers), "every transfer must carry the complete If-Match"


def test_posix_paths(tc: TestCtx) -> None:
    alias = tc.workdir / "alias"
    alias.symlink_to(tc.workdir, target_is_directory=True)
    out = tc.workdir / r"POSIX:File\name. "
    url = f"{tc.base_url}/small8"
    for suffix in ("", ".pardl"):
        status = alias / (out.name + suffix)
        result = run_pardl(tc.exe, [url, str(out), "--status", str(status)], cwd=tc.workdir)
        assert_eq(result.returncode, 2, "alias collision before file creation")
        assert not out.exists() and not status.exists()

    status = alias / "status.json"
    result = run_pardl(tc.exe, [url, str(out), "--status", str(status)], cwd=tc.workdir)
    assert_eq(result.returncode, 0, result.stderr)
    assert_eq(out.read_bytes(), b"abcdefgh", "literal POSIX filename")
    assert_eq(json.loads(status.read_text())["output"], str(out), "status filename")
    assert not (tc.workdir / "NUL").exists()

    other = tc.workdir / "other"
    os.link(out, other)
    for path in (other, Path(f"{other}.pardl")):
        result = run_pardl(tc.exe, [url, str(out), "--status", str(path)], cwd=tc.workdir)
        assert_eq(result.returncode, 2, "hard-linked output or checkpoint collision")
    assert_eq(out.read_bytes(), b"abcdefgh", "hard-linked output preserved")


def test_posix_unrelated_checkpoints(tc: TestCtx) -> None:
    url = f"{tc.base_url}/small8"
    (tc.workdir / "foo").touch()
    out = tc.workdir / "foo.pardl"
    out.touch()
    linked = tc.workdir / "linked"
    os.link(out, linked)
    result = run_pardl(tc.exe, [url, str(out)])
    assert_eq(result.returncode, 0, result.stderr)
    assert_eq(linked.read_bytes(), b"abcdefgh", "hard-linked .pardl output")

    # A valid hard link can be too long to have a checkpoint of its own.
    # That must not prevent a download under the short name.
    long_link = tc.workdir / ("a" * 255)
    os.link(out, long_link)
    result = run_pardl(tc.exe, [url, str(linked), "--no-resume"])
    assert_eq(result.returncode, 0, result.stderr)
    assert_eq(long_link.read_bytes(), b"abcdefgh", "long hard link preserved")

    (tc.workdir / "other").touch()
    unrelated = tc.workdir / "other.pardl"
    unrelated.symlink_to("other")
    result = run_pardl(tc.exe, [url, str(linked), "--no-resume"])
    assert_eq(result.returncode, 0, result.stderr)
    assert unrelated.is_symlink()
    unrelated.unlink()
    unrelated.touch()
    result = run_pardl(tc.exe, [url, str(linked), "--status", str(unrelated)])
    assert_eq(result.returncode, 0, result.stderr)
    assert json.loads(unrelated.read_bytes())["done"]

    if os.geteuid() != 0:
        parent = tc.workdir / "search-only"
        child = parent / "directory"
        child.mkdir(parents=True)
        parent.chmod(0o111)
        try:
            result = run_pardl(tc.exe, [url, str(child)])
            assert_eq(result.returncode, 2, "directory rejected without scanning parent")
        finally:
            parent.chmod(0o755)


def test_posix_symlink_metadata(tc: TestCtx) -> None:
    url = f"{tc.base_url}/small8"
    dest = tc.workdir / "dest"
    dest.mkdir()
    target = dest / "target"
    link = tc.workdir / "out"
    link.symlink_to(target)
    result = run_pardl(tc.exe, [url, str(link)])
    assert_eq(result.returncode, 2, "dangling output link")
    assert not target.exists()

    target.write_bytes(b"abcd" + bytes(4))
    state = dest / "target.pardl"
    status = tc.workdir / "status"
    for path in (state, status):
        for referent in (tc.workdir / "missing", tc.workdir / "existing"):
            if referent.name == "existing":
                referent.write_bytes(b"preserve")
            path.symlink_to(referent)
            result = run_pardl(tc.exe, [url, str(link), "--status", str(status)])
            assert_eq(result.returncode, 2, "metadata symlinks must be rejected")
            assert path.is_symlink()
            path.unlink()
            assert_eq(target.read_bytes(), b"abcd" + bytes(4), "preserve partial output")
    assert_eq((tc.workdir / "existing").read_bytes(), b"preserve", "metadata target")
    assert not (tc.workdir / "missing").exists()

    state.write_bytes(struct.pack("<QIIq256s128sqqq", 0x4C44525054415453, 2, 1, 8, b"", b"", 0, 7, 4))
    result = run_pardl(tc.exe, [url, str(link)])
    assert_eq(result.returncode, 0, result.stderr)
    assert_eq([r["range"] for r in tc.state.get_requests], [(4, 7)], "resume at resolved target")
    assert_eq(target.read_bytes(), b"abcdefgh", "resume via symlink")
    assert not state.exists() and not Path(f"{link}.pardl").exists()


def test_posix_status_utf8(tc: TestCtx) -> None:
    url = f"{tc.base_url}/small8"
    status = tc.workdir / "status.json"
    for invalid in (b"\xff", b"\xc0\x80", b"\xed\xa0\x80", b"\xe2\x82"):
        bad = os.fsdecode(invalid)
        for source, name in ((url, "file-" + bad), (url + "?" + bad, "file")):
            out = tc.workdir / name
            result = run_pardl(tc.exe, [source, str(out), "--status", str(status)])
            assert_eq(result.returncode, 2, "invalid UTF-8 in status fields")
            assert "UTF-8" in result.stderr
            assert not out.exists() and not status.exists()

    out = tc.workdir / "日本語-🌐"
    result = run_pardl(tc.exe, [url, str(out), "--status", str(status)])
    assert_eq(result.returncode, 0, result.stderr)
    assert_eq(json.loads(status.read_bytes())["output"], str(out), "UTF-8 preserved")


def test_posix_locked_output(tc: TestCtx) -> None:
    # The probe starts after the output lock is taken and before workers start.
    for endpoint, expected in (("small8", b"abcdefgh"), ("upper8-no-range", b"ABCDEFGH")):
        tc.state.reset_counters()
        original = tc.workdir / endpoint
        original.touch()
        other = tc.workdir / (endpoint + ".other")
        other.write_bytes(b"untouched")
        link = tc.workdir / (endpoint + ".link")
        link.symlink_to(original)
        proc = subprocess.Popen(
            [str(tc.exe), f"{tc.base_url}/{endpoint}?pause-head", str(link), "--quiet"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            assert tc.state.lock_hold_entered.wait(timeout=10), "HEAD did not arrive"
            link.unlink()
            link.symlink_to(other)
        finally:
            tc.state.lock_hold_event.set()
            _, err = proc.communicate(timeout=15)
        assert_eq(other.read_bytes(), b"untouched", "replacement target must be preserved")
        assert_eq(proc.returncode, 0, err)
        assert_eq(original.read_bytes(), expected, "payload belongs to locked file")
        if endpoint == "upper8-no-range":
            assert_eq(len(tc.state.get_requests), 2, "partial single-stream response was retried")


TestFn = Callable[[TestCtx], None]

TESTS: list[tuple[str, TestFn]] = [
    ("redirect_headers_spaces_status", test_01_redirect_headers_spaces_status),
    ("head_405_range_probe_fallback", test_02_head_405_range_probe_fallback),
    ("no_range_single_stream_fallback", test_03_no_range_single_stream_fallback),
    ("http_200_to_range_fallback", test_04_http_200_to_range_fallback),
    ("flaky_midchunk_disconnect_retry", test_05_flaky_midchunk_disconnect_retry),
    ("excess_bytes_clamped", test_06_excess_bytes_clamped),
    ("hung_stream_timeout_recovery", test_07_hung_stream_timeout_recovery),
    ("tail_truncation_resume", test_08_tail_truncation_resume),
    ("reject_missing_content_range_on_206", test_09_reject_missing_content_range_on_206),
    ("reject_bad_content_range_bounds_and_total", test_10_reject_bad_content_range_bounds_and_total),
    ("reject_invalid_206_probe_and_accept_valid_empty", test_11_reject_invalid_206_probe_and_accept_valid_empty),
    ("chunked_responses_with_http_trailers", test_12_chunked_responses_with_http_trailers),
    ("cross_origin_redirect_withholds_auth_header", test_13_cross_origin_redirect_withholds_auth_header),
    ("prealloc_failure_chunk_plan_not_marked_complete", test_14_prealloc_failure_chunk_plan_not_marked_complete),
    ("sidecar_failure_and_corrupt_sidecar_safety", test_15_sidecar_failure_and_corrupt_sidecar_safety),
    ("status_path_collision_and_lifecycle", test_16_status_path_collision_and_lifecycle),
    ("mixed_200_and_stalled_range_cancels_immediately", test_17_mixed_200_and_stalled_range_cancels_immediately),
    ("interrupted_checkpoint_resume_noncontiguous", test_18_interrupted_checkpoint_resume_noncontiguous),
    ("validator_mismatch_mid_download_and_resume", test_19_validator_mismatch_mid_download_and_resume),
    ("simultaneous_writer_lock_and_cli_hygiene", test_20_simultaneous_writer_lock_and_cli_hygiene),
    ("b1_truncated_checkpoint_publish_before_resize", test_21_b1_truncated_checkpoint_publish_before_resize),
    ("b5_missing_file_windows_path_aliases", test_22_b5_missing_file_windows_path_aliases),
    ("proxy_connect_failure_preserves_existing_output", test_23_proxy_connect_failure_preserves_existing_output),
    ("validator_shared_parallel_resume_drop_and_fallback", test_24_validator_shared_parallel_resume_drop_and_fallback),
    ("effective_url_long_path_no_truncation", test_25_effective_url_long_path_no_truncation),
    ("b2_probe_exact_0_0_and_ambiguous_framing", test_26_b2_probe_exact_0_0_and_ambiguous_framing),
    ("lock_before_status_and_curl_version_check", test_27_lock_before_status_and_curl_version_check),
    ("validator_reconcile_lm_before_new_etag_and_head_range_drop", test_28_validator_reconcile_lm_before_new_etag_and_head_range_drop),
    ("windows_83_short_name_resume_and_collision", test_29_windows_83_short_name_resume_and_collision),
    ("oversized_and_conflicting_validators", test_30_oversized_and_conflicting_validators),
    ("long_redirect_after_head_405_and_head_200", test_31_long_redirect_after_head_405_and_head_200),
    ("probe_and_206_body_length_verification", test_32_probe_and_206_body_length_verification),
    ("dual_validator_reconciliation", test_33_dual_validator_reconciliation),
    ("etag_syntax_and_weak_validator_edge_cases", test_34_etag_syntax_and_weak_validator_edge_cases),
    ("long_34k_redirect_and_max_redirs", test_35_long_34k_redirect_and_max_redirs),
    ("ignored_range_200_validates_before_fallback", test_36_ignored_range_200_validates_before_fallback),
    ("legacy_sidecar_hardlink_locked_unlink_and_ambiguity", test_37_legacy_sidecar_hardlink_locked_unlink_and_ambiguity),
    ("etag_comma_inside_opaque_tag", test_38_etag_comma_inside_opaque_tag),
    ("cmdline_escaping_16k_backslash_etag", test_39_cmdline_escaping_16k_backslash_etag),
    ("unrelated_trailing_dot_space_pardl_preserved", test_40_unrelated_trailing_dot_space_pardl_preserved),
    ("hardlinked_sidecar_case_sensitivity", test_41_hardlinked_sidecar_case_sensitivity),
    ("if_match_attempted_before_omit", test_42_if_match_attempted_before_omit),
    ("unicode_url_utf16_cmdline_fallback", test_43_unicode_url_utf16_cmdline_fallback),
    ("retry_503_keeps_if_match_on_short_target", test_44_retry_503_keeps_if_match_on_short_target),
    ("unicode_orig_31400_target_used_first", test_45_unicode_orig_31400_target_used_first),
    ("range_probe_retry_url_alternation", test_46_range_probe_retry_url_alternation),
    ("range_probe_preserves_short_head_target", test_47_range_probe_preserves_short_head_target),
    ("range_probe_hard_4xx_is_per_url", test_48_range_probe_hard_4xx_is_per_url),
    ("range_probe_retry_403_405_without_alternate", test_49_range_probe_retry_403_405_without_alternate),
    ("range_probe_retry_transient_head_after_404", test_50_range_probe_retry_transient_head_after_404),
    ("range_probe_retry_head_target_after_get_redirect", test_51_range_probe_retry_head_target_after_get_redirect),
]


if os.name == "posix":
    TESTS.append(("posix_paths", test_posix_paths))
    TESTS.append(("posix_unrelated_checkpoints", test_posix_unrelated_checkpoints))
    TESTS.append(("posix_symlink_metadata", test_posix_symlink_metadata))
    TESTS.append(("posix_status_utf8", test_posix_status_utf8))
    TESTS.append(("posix_locked_output", test_posix_locked_output))


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Run local edge-case and regression tests for pardl.")
    parser.add_argument(
        "--exe",
        type=Path,
        default=repo_root / ("pardl.exe" if os.name == "nt" else "pardl"),
        help="Path to the pardl executable (default: repository root)",
    )
    parser.add_argument(
        "--size-mb",
        type=float,
        default=2.0,
        help="Synthetic test payload size in MiB (default: 2.0, min: 0.5)",
    )
    parser.add_argument(
        "-k",
        "--filter",
        default="",
        help="Only run tests whose name contains this substring",
    )
    parser.add_argument(
        "--keep-tmp",
        action="store_true",
        help="Keep temporary test artifacts directory after run",
    )
    args = parser.parse_args()

    exe = args.exe.resolve()
    if not exe.is_file():
        print(f"error: pardl binary not found at {exe}", file=sys.stderr)
        print("Build it first with make or build.cmd, or pass --exe <path>.", file=sys.stderr)
        return 2

    if args.size_mb < 0.5:
        print("error: --size-mb must be >= 0.5", file=sys.stderr)
        return 2

    size_bytes = int(args.size_mb * 1024 * 1024)
    payload, expected_sha = make_synthetic_payload(size_bytes, person=b"pardl-test-v1!!")
    alt_payload, alt_sha = make_synthetic_payload(size_bytes, person=b"pardl-test-v2!!")

    server = PardlHTTPServer(payload, alt_payload)
    secondary = PardlHTTPServer(payload, alt_payload)
    server.state.secondary_port = secondary.server_port

    base_url = f"http://127.0.0.1:{server.server_port}"
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    sec_thread = threading.Thread(target=secondary.serve_forever, daemon=True)
    srv_thread.start()
    sec_thread.start()

    tmpdir = Path(tempfile.mkdtemp(prefix="pardl-tests-"))
    passed = 0
    skipped = 0
    failed = 0
    selected = [(n, fn) for (n, fn) in TESTS if args.filter.lower() in n.lower()]
    if not selected:
        print(f"error: no tests matched filter {args.filter!r}", file=sys.stderr)
        server.state.stop_event.set()
        secondary.state.stop_event.set()
        server.shutdown()
        secondary.shutdown()
        server.server_close()
        secondary.server_close()
        shutil.rmtree(tmpdir, ignore_errors=True)
        return 2

    print(
        f"Running {len(selected)} pardl test(s) against {exe} "
        f"(payload={size_bytes} bytes, sha256={expected_sha[:12]}...)"
    )

    try:
        for name, fn in selected:
            server.state.reset_counters()
            secondary.state.reset_counters()
            case_dir = tmpdir / name
            case_dir.mkdir(parents=True, exist_ok=True)
            tc = TestCtx(exe, base_url, server.state, secondary.state, expected_sha, alt_sha, case_dir)
            t0 = time.monotonic()
            try:
                fn(tc)
                dt = time.monotonic() - t0
                print(f"  [PASS] {name} ({dt:.2f}s)")
                passed += 1
            except TestSkipped as exc:
                dt = time.monotonic() - t0
                print(f"  [SKIP] {name} ({dt:.2f}s): {exc}")
                skipped += 1
            except Exception as exc:
                dt = time.monotonic() - t0
                print(f"  [FAIL] {name} ({dt:.2f}s): {exc}")
                failed += 1
    finally:
        server.state.stop_event.set()
        secondary.state.stop_event.set()
        server.shutdown()
        secondary.shutdown()
        server.server_close()
        secondary.server_close()
        srv_thread.join(timeout=2.0)
        sec_thread.join(timeout=2.0)
        if args.keep_tmp:
            print(f"Kept temp directory: {tmpdir}")
        else:
            shutil.rmtree(tmpdir, ignore_errors=True)

    if skipped:
        print(f"\nSummary: {passed} passed, {skipped} skipped, {failed} failed")
    else:
        print(f"\nSummary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
