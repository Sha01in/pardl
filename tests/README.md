# pardl Tests

`tests/run_tests.py` is a self-contained Python 3.11+ standard-library test server and runner. It requires no internet access and no third-party packages: it generates deterministic synthetic payloads in memory, binds local `127.0.0.1` HTTP/1.1 servers on ephemeral ports (including a secondary origin for cross-origin redirect testing), and verifies every download with SHA-256.

## Covered Cases

1. **`redirect_headers_spaces_status`** — `302` redirect with `&` and `%20` in the query string, spaces in the output path, repeatable `--header` + `--user-agent` forwarding, and `--status` JSON schema validation.
2. **`head_405_range_probe_fallback`** — Server rejects `HEAD` with `405 Method Not Allowed`; verifies automatic fallback to `GET` with `Range: bytes=0-0`.
3. **`no_range_single_stream_fallback`** — Server advertises `Accept-Ranges: none` and ignores `Range`; verifies clean fallback to single-stream download.
4. **`http_200_to_range_fallback`** — Server advertises `Accept-Ranges: bytes` on `HEAD` but returns `200 OK` to `Range` chunk requests; verifies worker cancellation and automatic single-stream fallback.
5. **`flaky_midchunk_disconnect_retry`** — Server abruptly closes TCP connections partway through chunks; verifies byte-accurate retry starting from the last flushed offset.
6. **`excess_bytes_clamped`** — Server sends trailing garbage bytes beyond the requested byte range; verifies clamping to the validated response interval and exact SHA-256 output.
7. **`hung_stream_timeout_recovery`** — Server stalls a chunk stream indefinitely; verifies `--timeout 2` + watchdog recovery and retry completion.
8. **`tail_truncation_resume`** — Truncates the tail of a completed file and re-runs with default `--resume`; verifies the preserved prefix is not re-fetched and the final file matches SHA-256.
9. **`reject_missing_content_range_on_206`** — Verifies `206` responses missing `Content-Range` are rejected rather than committing corrupt payload bytes.
10. **`reject_bad_content_range_bounds_and_total`** — Verifies `206` responses with wrong `Content-Range` start, end beyond requested bounds, `Content-Length` disagreement, or mismatched total size are rejected.
11. **`reject_invalid_206_probe_and_accept_valid_empty`** — Verifies impossible `206 bytes 0-0/0` probe metadata is rejected while valid empty responses (`HEAD 200 Content-Length: 0` and `416 Content-Range: bytes */0`) succeed.
12. **`chunked_responses_with_http_trailers`** — Verifies chunked `206` and single-stream `200` responses with and without HTTP trailers keep trailer bytes completely out of the output payload.
13. **`cross_origin_redirect_withholds_auth_header`** — Spins up two local origins and verifies `Authorization` is sent to Origin A but withheld from Origin B across `HEAD`, `Range` chunk `GET`s, and single-stream fallback.
14. **`prealloc_failure_chunk_plan_not_marked_complete`** — Verifies chunk-plan failure (`> MAX_CHUNKS`) fails before preallocating fresh or prefix-resumed outputs and reports a suggested `--chunk-size`.
15. **`sidecar_failure_and_corrupt_sidecar_safety`** — Verifies sidecar creation failures (blocked path or overlong `.pardl` filename) and corrupt sidecars never leave a full-length output that a restart treats as already complete.
16. **`status_path_collision_and_lifecycle`** — Verifies `--status` collisions with output/sidecar paths (exact, case-insensitive, relative) exit `2`, nonexistent status directories fail, and failed `404` probes overwrite prior `done: true` status with `done: false`.
17. **`mixed_200_and_stalled_range_cancels_immediately`** — Verifies stalled range workers cancel immediately when another worker triggers HTTP `200` single-stream fallback without extra retries.
18. **`interrupted_checkpoint_resume_noncontiguous`** — Forces termination after a periodic checkpoint with chunk 0 unfinished and later chunks completed, then verifies `--resume` fetches only the missing range and matches SHA-256.
19. **`validator_mismatch_mid_download_and_resume`** — Verifies same-sized remote replacement (changed strong `ETag`) aborts mid-download via `If-Match` / header check and invalidates stale v2 `.pardl` checkpoints on resume.
20. **`simultaneous_writer_lock_and_cli_hygiene`** — Verifies `--version`, rejection of `=value` on boolean flags (`--no-resume=false`), curl boundary validation (`@file`, `Range`, line breaks, non-HTTP schemes), and `flock()` rejection of concurrent writers on the same output.
21. **`b1_truncated_checkpoint_publish_before_resize`** — Truncates an output file with an existing `.pardl` sidecar while blocking sidecar replacement; verifies the output is not extended before the clamped checkpoint is published and subsequent resume produces exact bytes.
22. **`b5_missing_file_windows_path_aliases`** — Verifies nonexistent-file Windows path aliases (`foo.`, `"foo "`, drive-relative `X:foo`, Unicode Latin/Cyrillic case aliases, `foo.pardl.`, `foo::$DATA`, `\\?\` prefix) are rejected with exit `2` before creating any artifact.
23. **`proxy_connect_failure_preserves_existing_output`** — Spins up a local TCP proxy returning `200 OK` + `Content-Length: 0` to `CONNECT` before closing the tunnel; verifies `--suppress-connect-headers` and curl exit checks prevent truncating an existing output file.
24. **`validator_shared_parallel_resume_drop_and_fallback`** — Verifies differing strong ETags across chunks when `HEAD` omits `ETag` fail cleanly, a saved `ETag` disappearing on resume invalidates the stale sidecar, and single-stream fallback retains `If-Match`, validator, and expected-length checks.
25. **`effective_url_long_path_no_truncation`** — Downloads from a >16.9 KB request path and verifies the effective URL reaches `GET` intact without buffer truncation.
26. **`b2_probe_exact_0_0_and_ambiguous_framing`** — Verifies `0-0` probes reject `bytes 0-1/8`, `206` and `200` reject conflicting `Transfer-Encoding: chunked` + `Content-Length` without erasing existing output, and `HEAD` vs Range total mismatches are rejected.
27. **`lock_before_status_and_curl_version_check`** — Verifies a lock-rejected second writer does not overwrite the active writer's `--status` JSON, and startup `curl.exe >= 8.10.0` verification fails cleanly when `curl.exe` is missing or unusable.

## Running

On Linux and macOS, run `make test` from the repository root. To use a specific build, run `python3 tests/run_tests.py --exe ./pardl`. The hard-link test checks the case behavior of its temporary directory. On macOS, set `TMPDIR` to a directory on a case-sensitive APFS volume to exercise distinct case variants. The POSIX tests also cover symlinked directories, literal backslashes, hard-link collisions, checkpoint replacement, and UTF-8 status fields. One test changes the output symlink during the initial HTTP probe and checks that both parallel downloads and single-stream retries write only to the locked target. Windows drive-letter and 8.3 alias tests require Windows.

On Windows, build `pardl.exe` from the repository root.

```cmd
build.cmd
```

Run the full test suite:

```cmd
python tests\run_tests.py
```

### Useful Options

```cmd
REM Test a binary built to a custom/temp path
python tests\run_tests.py --exe C:\temp\pardl.exe

REM Run a single test by substring
python tests\run_tests.py -k trailer

REM Use a larger synthetic payload (default: 2.0 MiB)
python tests\run_tests.py --size-mb 8
```
