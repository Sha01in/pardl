# Changelog

All notable changes to `pardl` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-29

### Added
- Parallel HTTP/HTTPS Range downloader (`src/pardl.c`) in C23, built with FTLC (x64-windows) and zero external library dependencies beyond FTLC's POSIX runtime and Windows' built-in `curl.exe`.
- Multi-threaded worker pool (default 64, up to 128 concurrent streams) using OS pthreads and `posix_spawnp()` with startup `curl.exe` >= 8.10.0 verification, `--suppress-connect-headers`, and separate header (`-D %`) and body binary pipes (no `cmd.exe` shell escaping issues and full isolation from HTTP trailers).
- Direct 64-bit `pwrite()` output with per-worker 1 MiB coalesced write buffers, independent file descriptors, Windows path alias canonicalization/rejection, and single-writer `flock()` protection acquired before publishing status (no temporary chunk files or post-download concatenation).
- Strict HTTP 206 `Content-Range`, ambiguous framing (`Transfer-Encoding` + `Content-Length`), and `Content-Length` validation, dynamic effective-URL capture without truncation, origin-aware redirect credential protection, and shared strong `ETag` (`If-Match`) / `Last-Modified` validation across parallel chunks, resume, and single-stream fallback.
- Automatic `HEAD` probe with `Range: bytes=0-0` fallback for servers blocking `HEAD` (`405`/`403`/`501`) and automatic single-stream fallback when byte ranges are unsupported or rejected (`200 OK` to a `Range` request).
- Per-chunk byte-accurate retry with exponential backoff, validated response-interval bounding, and idle-stream timeout watchdog (`--timeout`).
- Resumable downloads (`--resume`, enabled by default) via atomically published `<output>.pardl` binary state sidecar (published before preallocation) and automatic tail-truncation resume when a partial prefix exists on disk.
- Atomic JSON progress reporting (`--status <file>`), custom HTTP headers (`--header` / `-H`), custom `User-Agent` (`--user-agent` / `-A`), configurable chunk sizes (`--chunk-size`), and `--version`.
- NTFS sparse-file support (`fsutil sparse setflag`) set prior to preallocation to avoid synchronous VDL zero-fill stalls on large files, plus automatic 16 MiB chunk capping on exFAT/FAT32 for files over 512 MiB.
- Self-contained Python 3.11+ standard-library edge-case and regression test suite (`tests/run_tests.py`) and SHA-256 verified benchmark example (`examples/github_speed_test.cmd`).
