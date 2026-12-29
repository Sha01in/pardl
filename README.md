# pardl

Fast, standalone parallel HTTP/HTTPS Range downloader for Linux, macOS (Apple silicon), and Windows, written in C23.

`pardl` splits large downloads into byte ranges across concurrent OS threads (default 64, up to 128), fetches each range through the system `curl` over separate header and body binary pipes, and writes directly into the preallocated output file at exact 64-bit offsets via `pwrite()`. No temporary chunk files or concatenation are needed.

## Features

- **Parallel Range transfers**: Up to 128 concurrent OS pthreads (`--streams`, default `64`) with per-worker 1 MiB coalesced write buffers. On Linux and macOS, workers use duplicates of the locked file descriptor so a symlink change during the download cannot redirect their writes.
- **Zero temp files**: Writes directly to 64-bit offsets in the preallocated output file via `pwrite()`.
- **System curl** runs directly via `posix_spawnp()` with `-q` first to ignore `.curlrc`. PARDL restricts protocols to HTTP and HTTPS, suppresses proxy CONNECT headers, and reads response headers and body data from separate pipes. TLS, proxy support and HTTP/2 depend on the installed curl build.
- **Origin-aware redirect handling**: Follows up to 20 HTTP redirects (`--max-redirs 20`), preserves curl's cross-origin credential protection when `Authorization`, `Cookie`, or URL userinfo are present, captures effective URLs dynamically without silent truncation, and automatically falls back to the original URL when a redirected effective URL would exceed Windows' command-line length limit.
- **Strict HTTP 206 Range validation & trailer isolation**: Validates `Content-Range` start, end, total size, and framing on every 206 response before committing bytes, rejects ambiguous responses carrying both `Transfer-Encoding` and `Content-Length`, allows valid chunked (`Transfer-Encoding: chunked`) or close-delimited 206 responses without `Content-Length` bounded strictly by `Content-Range`, isolates HTTP trailers on the dedicated header channel so they cannot contaminate payload data, and enforces consistent strong `ETag` (`If-Match`) / `Last-Modified` validators across parallel chunks, resume, and single-stream fallback (omitting the `If-Match` request header only if the escaped Windows `CreateProcessW` command line overflows, while keeping strict response `ETag` verification).
- **Resilient probing & automatic fallbacks**:
  - Probes via `HEAD` first, then falls back to `GET` with `Range: bytes=0-0` if `HEAD` is blocked (`405`/`403`/`501`) or omits `Content-Length` / `Accept-Ranges`.
  - Automatically falls back to single-stream download when byte ranges are unsupported (`Accept-Ranges: none`, unknown size, or when a server ignores `Range` and replies `200 OK`).
- **Byte-accurate retries & stall recovery**: Resumes dropped chunks from the last flushed byte with exponential backoff, bounds writes to the validated response interval, and terminates stalled streams via `--timeout` plus a hard watchdog (`timeout + 5 s`).
- **Resumable downloads (`--resume`, on by default)**: Supports resuming both interrupted parallel transfers (via atomically published `<output>.pardl` state sidecar) and tail-truncated / partially downloaded files on range-capable endpoints.
- **Machine-readable status**: Optional atomic JSON progress file (`--status <file>`) updated at startup, every ~2 s during transfer, and on completion, error, or interruption.
- **Filesystem-aware preallocation** uses `ftruncate()` directly on Linux and macOS. On Windows it sets the NTFS sparse flag (`fsutil sparse setflag`) before `ftruncate()` to avoid synchronous VDL zero-fill stalls on multi-GB files, and caps automatic chunk size to 16 MiB on non-sparse volumes (exFAT/FAT32) for files >512 MiB.

## Requirements

- **Linux** requires `curl` 8.10.0 or newer on `PATH`, GNU Make and a C23 compiler with pthread support. Tested on x86-64 Omarchy with FTLC 0.5.4, FTLC 0.5.5 and GCC 16.
- **macOS** requires `curl` 8.10.0 or newer on `PATH`, Make, and a C23 compiler. Tested on Apple silicon with Apple Clang 21 and [FTLC 0.5.5](https://github.com/rysana-os/ftlc/releases/tag/0.5.5) (`ftlc-a64-macos`, experimental). Intel Macs are untested.
- **Windows runtime**: Windows 10 or Windows 11 (x64) with **`curl.exe` 8.10.0 or newer** in `PATH` (for example, updated Windows 10/11 `C:\Windows\System32\curl.exe` or a newer official Windows `curl.exe` build). `pardl` checks `curl.exe -q -V` at startup because header-pipe isolation (`-D %`) requires curl 8.10.0+.
- **Optional runtime tool**: `fsutil.exe` (built into Windows) for NTFS sparse-file optimization; if unavailable or on a non-NTFS volume, `pardl` falls back cleanly.
- **Windows build**: FTLC 0.5.4+ (`ftlc.exe`, x64-windows) — see [Building](#building).
- **Tests**: Python 3.11+ (standard library only, no third-party packages).

## Building

### Linux and macOS

On macOS, install the Xcode Command Line Tools with `xcode-select --install` if needed. Check `curl --version` before running PARDL. If the bundled curl is older than 8.10.0, put a newer one first on `PATH`. With Homebrew, run the following in your shell.

```sh
brew install curl
export PATH="$(brew --prefix curl)/bin:$PATH"
curl --version
```

On Linux (including Omarchy) or macOS, run these commands from the repository root. The test suite needs Python 3.11 or newer.

```sh
make
./pardl --version
make test
make install
```

Make prefers `ftlc` on `PATH` and falls back to `cc`. Use `make -B CC=clang`, `make -B CC=gcc`, or `make -B CC=/path/to/ftlc` to rebuild with a specific compiler. The optional install step puts `pardl` in `~/.local/bin` by default. Set `PREFIX` to change the installation directory.

Add `~/.local/bin` to your `PATH` if needed. For example, download the FTLC 0.5.5 release for your platform with four streams.

```sh
# macOS on Apple silicon
pardl https://github.com/rysana-os/ftlc/releases/download/0.5.5/ftlc-a64-macos ftlc-a64-macos --streams 4

# Linux on x86-64
pardl https://github.com/rysana-os/ftlc/releases/download/0.5.5/ftlc-x64-linux ftlc-x64-linux --streams 4
```

### Windows with FTLC

Run `build.cmd` from the repository root (or any directory):

```cmd
build.cmd
```

`build.cmd` looks for `ftlc.exe` in:
1. The `FTLC` environment variable (if set),
2. `PATH`,
3. `..\ftlc\ftlc.exe` (sibling directory).

You can also specify a custom compiler path or output executable path:

```cmd
set FTLC=C:\tools\ftlc\ftlc.exe
build.cmd
```

```cmd
build.cmd C:\temp\pardl.exe
```

Exact compiler invocation:

```cmd
ftlc.exe -std=gnu23 -O3 -Wall -Wextra -Werror -pthread -o pardl.exe src\pardl.c
```

### Porting guidance for other compilers

The Windows build targets **FTLC 0.5.4+ (x64-windows)**. `src/pardl.c` is a single C23 translation unit that relies on a POSIX-style runtime (`64-bit off_t`, `<stdatomic.h>`, `<pthread.h>`, `<spawn.h>`, `<poll.h>`, `flock`, `pwrite`, `ftruncate`, `pipe`, `FD_CLOEXEC`, `posix_spawnp`, `kill`, `waitpid`, `clock_gettime`, `nanosleep`) together with Windows tool names (`curl.exe`, `NUL`, `fsutil.exe`).

- **MSVC / native MinGW-w64** do not provide `posix_spawnp()`, `pwrite()`, `flock()`, or `kill()` natively and would require Win32 shims (`CreateProcessW`, `OVERLAPPED` writes, `LockFileEx`, `TerminateProcess`).
- **Other POSIX environments** such as Cygwin and MSYS2 remain untested. Linux and macOS share the POSIX implementation, which uses `curl` and `/dev/null`.

## CLI Reference

```text
Usage: pardl <url> <output-file> [options]
```

Value-taking long options accept either `--option value` or `--option=value`. Boolean and info flags (`--resume`, `--no-resume`, `--quiet`, `--version`, `--help`) reject attached `=value` syntax. Use `--` to end option parsing before positional arguments that begin with `-`.

| Option | Alias | Default | Description |
| --- | --- | --- | --- |
| `--streams N` | — | `64` | Number of concurrent download streams (`1`–`128`). |
| `--header "Name: Val"` | `-H` | — | Custom HTTP request header (`Name: Value`). Repeatable up to `64` headers. Rejects `@file` syntax, line breaks, and managed transfer headers (`Range`, `If-Range`, `If-Match`, `If-Unmodified-Since`). |
| `--user-agent "..."` | `-A` | curl default | Custom `User-Agent` string. |
| `--retries N` | — | `5` | Consecutive failure retries per chunk (`0`–`1000`). Chunks making forward progress also get a bounded reconnect budget (`retries * 4 + 8`). |
| `--status <file>` | — | off | Path to a JSON status file updated atomically at startup, every ~2 s, and on completion/exit. Must not collide with the output file or `<output>.pardl`. |
| `--timeout <sec>` | — | `60` | Per-request connect and idle timeout in seconds (`1`–`86400`). A hard watchdog kills hung streams after `timeout + 5` s. |
| `--chunk-size <bytes>` | — | auto | Fixed chunk size (minimum `65536` / `64K`). Supports case-insensitive binary suffixes `K`/`KB`/`KiB`, `M`/`MB`/`MiB`, `G`/`GB`/`GiB`. Default `auto` = `ceil(remaining / streams)`, minimum `1 MiB` (capped at `16 MiB` on non-sparse volumes when remaining > `512 MiB`). |
| `--resume` | — | **on** | Keep already-written bytes and fetch missing ranges (via `<output>.pardl` or existing partial file) on range-capable endpoints. |
| `--no-resume` | — | off | Discard any existing output/state and download from scratch. |
| `--quiet` | `-q` | off | Suppress periodic progress lines on `stdout` (errors still print to `stderr`). |
| `--version` | — | — | Print `pardl 0.1.0` and exit `0`. |
| `-h`, `--help` | — | — | Print usage help and exit `0`. |

## Examples

### Basic multi-stream download

```cmd
pardl.exe "https://example.com/archive.7z" "D:\downloads\archive.7z"
```

### CDN / file-host download (e.g. AkiraBox) with `Referer` and `User-Agent`

Many file hosts and CDNs require a matching `Referer` header and browser `User-Agent` on both the initial probe and every range request:

```cmd
pardl.exe "https://cdn.example.invalid/dl/file.7z?token=abc&expires=123" "D:\downloads\file.7z" ^
  --streams 64 ^
  --header "Referer: https://akirabox.com/" ^
  --user-agent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" ^
  --status "D:\downloads\file.status.json"
```

### Overwrite from scratch with custom chunk size and retries

```cmd
pardl.exe "https://example.com/image.iso" "image.iso" --no-resume --streams 32 --chunk-size 8M --retries 10
```

### Resume after interruption or tail truncation

Re-run the same command (`--resume` is enabled by default):

```cmd
pardl.exe "https://example.com/archive.7z" "D:\downloads\archive.7z" --streams 64
```

### Public GitHub asset speed test

See [examples/github_speed_test.cmd](examples/github_speed_test.cmd) for a ready-to-run 109.69 MiB GitHub release download + SHA-256 verification script.

## Status JSON Schema (`--status <file>`)

When `--status <file>` is provided, `pardl` writes to a unique exclusively created temporary file and atomically renames it to `<file>` at startup (clearing any prior `done: true` status before probing), every ~2 seconds during transfer, and upon completion, error, or interruption:

```json
{
  "url": "https://github.com/electron/electron/releases/download/v33.2.1/electron-v33.2.1-win32-x64.zip",
  "output": "C:\\downloads\\electron.zip",
  "total_bytes": 115019899,
  "downloaded_bytes": 115019899,
  "approx_speed_bps": 31835012,
  "active_streams": 0,
  "done": true
}
```

> **Security note**: The `url` field records the exact URL passed on the command line verbatim, including any query-string tokens or signed-URL credentials. Place `--status` files in appropriately protected locations when downloading signed URLs.

| Field | Type | Description |
| --- | --- | --- |
| `url` | string | Original URL passed on the command line (JSON-escaped, verbatim). |
| `output` | string | Output file path passed on the command line (JSON-escaped). |
| `total_bytes` | integer | Expected total file size in bytes, or `-1` while probing or when unknown during single-stream fallback. |
| `downloaded_bytes` | integer | Cumulative committed bytes written to disk so far (including resumed bytes). |
| `approx_speed_bps` | integer | Approximate transfer rate in bytes/sec (rolling ~2 s window while running; average over newly fetched bytes when `done: true`; `0` on failure/abort). |
| `active_streams` | integer | Number of currently active download workers (`0` when finished or stopped). |
| `done` | boolean | `true` only after the transfer finishes cleanly and final file size matches `total_bytes`. |

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Download succeeded (including already-complete files under `--resume` and 0-byte files). |
| `1` | Runtime error (probe failure, exhausted retries, HTTP/Range validation error, status/state persistence error, disk I/O error, lock contention, or final file size mismatch). |
| `2` | Invalid or missing command-line arguments (including colliding `--status` / output / sidecar paths). |
| `130` | Interrupted by `SIGINT` or `SIGTERM` (progress is saved to `<output>.pardl` for `--resume` when in parallel mode). |

## How Resume Works

`--resume` is enabled by default and applies to **range-capable downloads** (single-stream fallback unconditionally truncates and restarts the output file from byte 0):

1. **Interrupted parallel download (`<output>.pardl` sidecar present)**:
   - Before preallocating or extending the output file, `pardl` validates the chunk plan and atomically writes + `fsync()`s `<output>.pardl` (format v2 when `ETag` < 256 bytes and `Last-Modified` < 128 bytes, or format v3 with variable-length validators up to 16 KiB: magic `STATPRDL`, `total_bytes`, strong `ETag` and `Last-Modified` validators when provided, chunk count, and `[start, end, cursor]` per chunk; v1/v2/v3 sidecars are all readable on resume). Updates replace the sidecar atomically so valid checkpoints are preserved if a write fails.
   - On Windows volumes with 8.3 short names enabled, `pardl` derives the canonical `<longname>.pardl` sidecar path, detects both long and legacy 8.3 short-name sidecar spellings (e.g. `SOMELO~1.BIN.pardl` written by earlier versions) before declaring completion or allowing `--status` writes, atomically migrates an unambiguous legacy 8.3 checkpoint to the canonical long-name sidecar, and refuses to guess when both exist under `--resume`.
   - On re-run, if the sidecar validates against the remote `total_bytes`, strong validators (both `ETag` and `Last-Modified`, rejecting resumes where either saved validator changed or disappeared), and forms a contiguous partition of `[0, total_bytes)`, `pardl` clamps any cursor past the actual file size if the output file was externally truncated, atomically publishes the clamped checkpoint **before** resizing the output file, and resumes every unfinished chunk from its saved `cursor`.
   - If the sidecar is corrupt or its `total_bytes` or validator no longer matches (or can no longer be verified against) the remote object, `pardl` restarts from scratch rather than treating the file as complete. If the sidecar exists but cannot be read, `pardl` fails with an error.
   - Once every chunk finishes and `fstat()` confirms the final file size, `<output>.pardl` is automatically deleted.
2. **Existing output file without `.pardl` sidecar (range-capable endpoints only)**:
   - If the local file size equals the remote `Content-Length` and no `.pardl` sidecar exists, `pardl` reports `[100.0%] ... | already complete` and exits `0`.
   - If `0 < local_size < remote_size` and no `.pardl` sidecar exists, `pardl` preserves `[0, local_size)` as an existing prefix, publishes an initial `.pardl` checkpoint, extends the file to `remote_size`, and downloads `[local_size, remote_size)` in parallel.
   - If `local_size > remote_size` or `--no-resume` is specified, the output file is recreated from scratch.

> **Trust assumption for imported partial files**: When resuming a file with a v2/v3 `<output>.pardl` sidecar, `pardl` verifies both strong `ETag` and `Last-Modified` validators when the server provides them and sends `If-Match` on range requests. When resuming a pre-existing file **without** a `.pardl` sidecar (e.g. a tail-truncated or previously single-stream file), no prior validator is stored on disk — `pardl` assumes the existing bytes belong to the same remote object. Pass `--no-resume` if the remote file at the same URL may have changed.

## Limitations

- **Linux and macOS paths** follow the volume’s case rules. On default APFS, `File.bin.PARDL` conflicts with the checkpoint for `file.bin`. On case-sensitive APFS, these names are distinct. The output can be a symlink to an existing regular file. When using `--status`, the URL and output name must be valid UTF-8 so they can be recorded in JSON. PARDL stores its checkpoint next to the resolved target and rejects symlinks for status and checkpoint files. Hard-link checkpoint detection covers only the same directory. Resume using the original path if links span multiple directories.
- **Process-per-stream model**: Each active stream spawns a curl child process. For very small files (<1 MiB), process spawn overhead outweighs parallelism; `pardl` is designed for tens-of-MiB to multi-GiB transfers.
- **FTLC runtime dependency**: The supported Windows build relies on FTLC (0.5.4 experimental x64-windows) for its built-in POSIX runtime (`pthreads`, `posix_spawnp`, `poll`, `flock`, 64-bit `pwrite`).
- **NTFS sparse file attribute**: For fresh files larger than 16 MiB (and prefix resumes with more than 512 MiB remaining), `pardl` sets the NTFS sparse attribute (`fsutil.exe sparse setflag`) before `ftruncate()` so writing high-offset chunks does not trigger a synchronous multi-GB Valid Data Length (VDL) zero-fill stall. Once the download completes, all ranges are populated with real data; the sparse flag itself remains set unless cleared manually (`fsutil sparse setflag <file> 0`).
- **exFAT / FAT32 volumes**: Non-sparse filesystems reject `fsutil sparse setflag`. On those volumes, when remaining transfer size exceeds 512 MiB and `--chunk-size` is not explicitly set, `pardl` automatically caps chunk size to 16 MiB so workers advance sequentially with bounded VDL lead. Passing a very large manual `--chunk-size` on exFAT may still trigger OS zero-fill pauses.
- **Single-stream fallback**: When a server does not support byte ranges, `pardl` falls back to a single stream, truncating the output file and restarting from byte 0 on retry (no mid-file resume).
- **Windows command-line length limit (~32 KiB `CreateProcessW`) and exceptional `If-Match` omission**: `pardl` always attempts each transfer request with `If-Match` whenever a strong `ETag` is present (falling back to the shorter original URL first if a redirected effective URL plus headers would exceed Windows' command-line budget). In the exceptional case where a valid strong `ETag` (for example, ~16 KiB of backslashes whose Win32 argv quoting doubles past 32 KiB) or URL still overflows `CreateProcessW`, `pardl` retries that request without the `If-Match` request header while continuing to enforce strict client-side `ETag` validation on every response. Endpoints that strictly require `If-Match` (e.g. returning HTTP `428 Precondition Required`) cannot be satisfied if the header cannot fit in Windows' command line.
- **No built-in checksum verification**: `pardl` verifies HTTP `Content-Range` alignment, strong validators when present, and final byte length, but does not verify external SHA-256/MD5 digests.

## Testing

On Linux and macOS, run `make test` or `python3 tests/run_tests.py --exe ./pardl`. Two Windows-only path tests are skipped.

The self-contained Python 3.11+ test suite spins up local `127.0.0.1` HTTP servers and verifies redirects, cross-origin credential protection, custom headers, status JSON, `405 HEAD` fallback, strict HTTP 206 Range validation, chunked responses with HTTP trailers, no-range and mixed `200`-to-Range single-stream fallbacks, mid-chunk disconnects, excess trailing bytes, hung-stream timeout recovery, preallocation/sidecar failure safety, checkpoint interrupt/resume, validator-checked resume, path collision rejection, single-writer locking, and CLI validation. On Windows, run the following command.

```cmd
python tests\run_tests.py
```

See [tests/README.md](tests/README.md) for options (`--exe`, `--size-mb`, `-k`).

## License

MIT — see [LICENSE](LICENSE).
