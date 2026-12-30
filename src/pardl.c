/*
 * pardl.c — Fast parallel HTTP Range downloader (C23, Linux, macOS and Windows)
 *
 * Uses OS pthreads + independent file descriptors (pwrite at 64-bit offsets) +
 * system curl spawned directly via posix_spawnp() with separate
 * header (-D %) and body pipes (no shell escaping hazards, no temp chunk files).
 */

#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#ifdef __linux__
#define _XOPEN_SOURCE 700
#endif
#endif

#if defined(__linux__) || defined(__APPLE__)
#define PARDL_POSIX 1
#define CURL_PROGRAM "curl"
#define NULL_DEVICE "/dev/null"
#else
/* FTLC targets Windows without defining _WIN32. */
#define CURL_PROGRAM "curl.exe"
#define NULL_DEVICE "NUL"
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

_Static_assert(sizeof(off_t) == 8, "pardl requires 64-bit off_t");
_Static_assert(sizeof(int64_t) == 8, "pardl requires 64-bit int64_t");

extern char **environ;

#define PARDL_VERSION "0.1.0"

enum {
    DEFAULT_STREAMS          = 64,
    MIN_STREAMS              = 1,
    MAX_STREAMS              = 128,
    DEFAULT_RETRIES          = 5,
    MAX_RETRIES              = 1000,
    DEFAULT_TIMEOUT_SEC      = 60,
    MIN_AUTO_CHUNK_BYTES     = 1048576,      /* 1 MiB */
    MAX_NONSPARSE_AUTO_CHUNK = 16777216,     /* 16 MiB cap on exFAT for >512 MiB files */
    NONSPARSE_CAP_THRESHOLD  = 536870912,    /* 512 MiB */
    MIN_USER_CHUNK_BYTES     = 65536,        /* 64 KiB */
    READ_BUF_SIZE            = 262144,       /* 256 KiB pipe read buffer */
    WRITE_BUF_SIZE           = 1048576,      /* 1 MiB coalesced pwrite buffer per stream */
    HDR_BUF_INIT             = 65536,        /* 64 KiB initial header buffer */
    HDR_BUF_MAX_CAP          = 524288,       /* 512 KiB max header buffer cap */
    MAX_HEADERS              = 64,
    MAX_CHUNKS               = 1048576,
    STATUS_INTERVAL_MS       = 2000,
    TICK_MS                  = 200,
    POLL_STEP_MS             = 100,
    ETAG_MAX_LEN             = 256,          /* StateHeaderV2 fixed ETag slot */
    LAST_MOD_MAX_LEN         = 128,          /* StateHeaderV2 fixed Last-Modified slot */
    VALIDATOR_MAX_LEN        = 16384,        /* 16 KiB dynamic validator cap */
    URL_EFFECTIVE_MAX        = 262144,       /* 256 KiB dynamic cap for %{url_effective} & Location */
    WIN_CMDLINE_HARD_MAX     = 32767,        /* Windows CreateProcessW lpCommandLine hard max (UTF-16 units) */
    MAX_HTTP_REDIRECTS       = 20,           /* Explicit curl --max-redirs limit */
    MAX_HEADER_BLOCKS        = 64,           /* Header blocks (redirects + 1xx interim + final) */
    MIN_CURL_MAJOR           = 8,
    MIN_CURL_MINOR           = 10,
    MIN_CURL_PATCH           = 0,
};

#define PARDL_MAX_REDIRS_STR "20"

#define PARDL_STATE_MAGIC     0x4C44525054415453ULL /* "STATPRDL" */
#define PARDL_STATE_VERSION_1 1U
#define PARDL_STATE_VERSION_2 2U
#define PARDL_STATE_VERSION_3 3U

typedef struct {
    const char *url;
    const char *output_path;
    const char *status_path;
    const char *user_agent;
    const char *headers[MAX_HEADERS];
    int         header_count;
    int         streams;
    int         retries;
    int         timeout_sec;
    int64_t     chunk_size; /* 0 = auto */
    bool        resume;
    bool        quiet;
    bool        has_origin_creds;
} Config;

typedef struct {
    int64_t         start;
    int64_t         end;    /* inclusive */
    _Atomic int64_t cursor; /* next byte offset to fetch; end + 1 means done */
} Chunk;

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t num_chunks;
    int64_t  total_bytes;
} StateHeaderV1;

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t num_chunks;
    int64_t  total_bytes;
    char     etag[ETAG_MAX_LEN];
    char     last_modified[LAST_MOD_MAX_LEN];
} StateHeaderV2;

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t num_chunks;
    int64_t  total_bytes;
    uint32_t etag_len;
    uint32_t last_modified_len;
} StateHeaderV3;

typedef struct {
    int64_t start;
    int64_t end;
    int64_t cursor;
} StateChunk;

typedef enum {
    STATE_LOAD_MISSING = 0,
    STATE_LOAD_OK,
    STATE_LOAD_STALE,
    STATE_LOAD_UNREADABLE,
} StateLoadResult;

typedef struct {
    int64_t content_length;        /* -1 if absent */
    int64_t cr_start;
    int64_t cr_end;
    int64_t cr_total;              /* -1 if '*' */
    char   *location;
    char   *etag;                  /* strong ETag only, dynamically allocated */
    char   *weak_etag;             /* weak ETag (W/"..."), tracked for duplicate conflict detection */
    char   *last_modified;         /* dynamically allocated */
    int     status_code;
    bool    has_content_length;
    bool    content_length_invalid;
    bool    accept_ranges_bytes;
    bool    accept_ranges_none;
    bool    has_content_range;
    bool    content_range_valid;
    bool    cr_is_unsatisfied;     /* "bytes * / N" */
    bool    has_transfer_encoding;
    bool    is_chunked;
    bool    has_location;
    bool    location_invalid;
    bool    etag_invalid;
    bool    last_modified_invalid;
    bool    oom;
} HttpHeaders;

typedef struct {
    char   *effective_url;
    char   *head_url;       /* distinct origin-safe HEAD target retained after a Range probe */
    char   *etag;
    char   *last_modified;
    int64_t total_bytes; /* -1 if unknown */
    int     http_status;
    bool    supports_range;
    bool    accept_ranges_none;
    bool    fatal_error;
    char    err_msg[512];
} ProbeResult;

typedef struct {
    const char *items[3];   /* borrowed from Config and ProbeResult */
    int         count;
} RequestUrls;

typedef struct DownloadCtx DownloadCtx;

typedef struct {
    DownloadCtx    *ctx;
    pthread_t       thread;
    pthread_mutex_t pid_mu;
    _Atomic int64_t last_activity_ms;
    int             id;
    pid_t           child_pid;
    _Atomic bool    finished;
} Worker;

struct DownloadCtx {
    const Config   *cfg;
    const RequestUrls *urls;
    const char     *state_path;
    pthread_mutex_t val_mu;
    char           *etag;
    char           *last_modified;
    int64_t         probed_total_bytes; /* immutable probed total for single-stream fallback (-1 if unknown) */
    _Atomic int64_t total_bytes;        /* -1 if unknown (single-stream fallback) */
    Chunk          *chunks;
    size_t          num_chunks;
    _Atomic size_t  next_chunk;
    _Atomic int64_t downloaded_bytes;
    pthread_mutex_t err_mu;
    Worker         *workers;
    int             lock_fd;  /* borrowed until all workers have joined */
    _Atomic int     active_streams;
    int             num_workers;
    bool            saw_missing_etag_206;
    bool            saw_missing_lm_206;
    _Atomic bool    failed;
    _Atomic bool    fallback_single;
    char            err_msg[512];
};

static void http_headers_free(HttpHeaders *h) {
    if (!h) return;
    free(h->location);
    free(h->etag);
    free(h->weak_etag);
    free(h->last_modified);
    h->location = NULL;
    h->etag = NULL;
    h->weak_etag = NULL;
    h->last_modified = NULL;
}

static void probe_result_free(ProbeResult *r) {
    if (!r) return;
    free(r->effective_url);
    free(r->head_url);
    free(r->etag);
    free(r->last_modified);
    r->effective_url = NULL;
    r->head_url = NULL;
    r->etag = NULL;
    r->last_modified = NULL;
}

static bool replace_strdup_len(char **dst, const char *src, size_t len) {
    char *copy = NULL;
    if (src && len > 0) {
        copy = (char *)malloc(len + 1);
        if (!copy) return false;
        memcpy(copy, src, len);
        copy[len] = '\0';
    }
    free(*dst);
    *dst = copy;
    return true;
}

static bool replace_strdup(char **dst, const char *src) {
    if (!src || src[0] == '\0') {
        free(*dst);
        *dst = NULL;
        return true;
    }
    return replace_strdup_len(dst, src, strlen(src));
}

static _Atomic bool     g_abort = false;
static _Atomic uint64_t g_tmp_seq = 0;
static pthread_rwlock_t g_spawn_rwlock = PTHREAD_RWLOCK_INITIALIZER;

static void on_signal(int sig) {
    (void)sig;
    atomic_store(&g_abort, true);
}

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static bool should_stop_ctx(const DownloadCtx *ctx) {
    if (atomic_load(&g_abort)) return true;
    if (ctx && (atomic_load(&ctx->failed) || atomic_load(&ctx->fallback_single))) return true;
    return false;
}

static void sleep_ms_interruptible(int64_t ms, const DownloadCtx *ctx) {
    int64_t deadline = now_ms() + ms;
    while (!should_stop_ctx(ctx)) {
        int64_t rem = deadline - now_ms();
        if (rem <= 0) break;
        int64_t step = rem > 100 ? 100 : rem;
        struct timespec ts;
        ts.tv_sec = (time_t)(step / 1000);
        ts.tv_nsec = (long)((step % 1000) * 1000000L);
        nanosleep(&ts, NULL);
    }
}

static void set_ctx_error(DownloadCtx *ctx, const char *msg) {
    pthread_mutex_lock(&ctx->err_mu);
    if (ctx->err_msg[0] == '\0') {
        snprintf(ctx->err_msg, sizeof(ctx->err_msg), "%s", msg);
    }
    pthread_mutex_unlock(&ctx->err_mu);
    atomic_store(&ctx->failed, true);
}

static const char *curl_exit_desc(int code) {
    switch (code) {
        case 0:  return "ok";
        case 3:  return "malformed URL";
        case 6:  return "could not resolve host";
        case 7:  return "failed to connect";
        case 18: return "partial file";
        case 22: return "HTTP error";
        case 23: return "write error";
        case 28: return "operation timed out";
        case 35: return "TLS/SSL connect error";
        case 47: return "too many redirects";
        case 52: return "empty reply from server";
        case 55: return "network send error";
        case 56: return "network receive error";
        case 60: return "TLS certificate verification failed";
        default: return "transfer error";
    }
}

static int open_cloexec(const char *path, int flags, mode_t mode) {
    pthread_rwlock_wrlock(&g_spawn_rwlock);
    int fd = open(path, flags, mode);
    int saved_errno = errno;
    if (fd >= 0) {
        if (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
            saved_errno = errno;
            close(fd);
            fd = -1;
        }
    }
    pthread_rwlock_unlock(&g_spawn_rwlock);
    if (fd < 0) errno = saved_errno;
    return fd;
}

static bool pwrite_all(int fd, const uint8_t *buf, size_t len, int64_t offset) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = pwrite(fd, buf + written, len - written, (off_t)(offset + (int64_t)written));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) {
            errno = EIO;
            return false;
        }
        written += (size_t)n;
    }
    return true;
}

static bool write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) {
            errno = EIO;
            return false;
        }
        written += (size_t)n;
    }
    return true;
}

static bool read_all_fd(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) {
            errno = 0; /* truncated EOF */
            return false;
        }
        got += (size_t)n;
    }
    return true;
}

/* Open a unique, exclusively created temporary file next to target_path. */
static int open_unique_temp(const char *target_path, char *out_tmp, size_t out_cap) {
    pid_t pid = getpid();
    for (int attempt = 0; attempt < 32; attempt++) {
        uint64_t seq = atomic_fetch_add(&g_tmp_seq, 1) + 1;
        int n = snprintf(out_tmp, out_cap, "%s.tmp.%ld.%" PRIu64,
                         target_path, (long)pid, seq);
        if (n < 0 || (size_t)n >= out_cap) {
            errno = ENAMETOOLONG;
            return -1;
        }
        int fd = open_cloexec(out_tmp, O_WRONLY | O_CREAT | O_EXCL, 0666);
        if (fd >= 0) return fd;
        if (errno != EEXIST) return -1;
    }
    errno = EEXIST;
    return -1;
}

/* URL origin parsing and credential helpers */
typedef struct {
    char scheme[8]; /* "http" or "https" */
    char host[1024];
    int  port;
    bool has_userinfo;
} UrlOrigin;

static bool parse_url_origin(const char *url, UrlOrigin *out) {
    memset(out, 0, sizeof(*out));
    if (!url) return false;

    const char *p = NULL;
    if (strncasecmp(url, "http://", 7) == 0) {
        strcpy(out->scheme, "http");
        out->port = 80;
        p = url + 7;
    } else if (strncasecmp(url, "https://", 8) == 0) {
        strcpy(out->scheme, "https");
        out->port = 443;
        p = url + 8;
    } else {
        return false;
    }

    /* Authority ends at '/', '?', '#', or NUL */
    const char *auth_end = p;
    while (*auth_end && *auth_end != '/' && *auth_end != '?' && *auth_end != '#') {
        auth_end++;
    }
    if (auth_end == p) return false;

    /* Check for userinfo@ inside authority */
    const char *at = NULL;
    for (const char *q = p; q < auth_end; q++) {
        if (*q == '@') at = q;
    }
    if (at) {
        out->has_userinfo = true;
        p = at + 1;
        if (p >= auth_end) return false;
    }

    const char *host_start = p;
    const char *host_end = auth_end;
    const char *port_start = NULL;

    if (*p == '[') {
        /* IPv6 literal */
        const char *rb = (const char *)memchr(p, ']', (size_t)(auth_end - p));
        if (!rb) return false;
        host_start = p;
        host_end = rb + 1;
        if (host_end < auth_end) {
            if (*host_end != ':') return false;
            port_start = host_end + 1;
        }
    } else {
        const char *colon = (const char *)memchr(p, ':', (size_t)(auth_end - p));
        if (colon) {
            host_end = colon;
            port_start = colon + 1;
        }
    }

    size_t hlen = (size_t)(host_end - host_start);
    if (hlen == 0 || hlen >= sizeof(out->host)) return false;
    for (size_t i = 0; i < hlen; i++) {
        out->host[i] = (char)tolower((unsigned char)host_start[i]);
    }
    out->host[hlen] = '\0';

    if (port_start && port_start < auth_end) {
        int port = 0;
        for (const char *q = port_start; q < auth_end; q++) {
            if (!isdigit((unsigned char)*q)) return false;
            port = port * 10 + (*q - '0');
            if (port > 65535) return false;
        }
        if (port <= 0) return false;
        out->port = port;
    }
    return true;
}

static bool urls_same_origin(const char *a, const char *b) {
    UrlOrigin oa, ob;
    if (!parse_url_origin(a, &oa) || !parse_url_origin(b, &ob)) return false;
    return strcmp(oa.scheme, ob.scheme) == 0 &&
           strcmp(oa.host, ob.host) == 0 &&
           oa.port == ob.port;
}

static bool header_name_equals(const char *hdr, const char *name) {
    if (!hdr || !name) return false;
    const char *colon = strchr(hdr, ':');
    if (!colon) return false;
    size_t nlen = (size_t)(colon - hdr);
    return strlen(name) == nlen && strncasecmp(hdr, name, nlen) == 0;
}

static bool is_sensitive_origin_header(const char *hdr) {
    return header_name_equals(hdr, "Authorization") ||
           header_name_equals(hdr, "Cookie");
}

/* Decode one UTF-8 character from *pp and return how many Windows UTF-16 code units it maps to.
 * Valid BMP code points (U+0000..U+FFFF) -> 1 code unit.
 * Valid supplementary code points (U+10000..U+10FFFF) -> 2 code units (surrogate pair).
 * Invalid/overlong/surrogate UTF-8 bytes -> advance 1 byte and return 0. */
static size_t utf8_next_utf16_units(const unsigned char **pp) {
    const unsigned char *p = *pp;
    unsigned char c = *p;
    if (c < 0x80u) {
        *pp = p + 1;
        return 1;
    }
    if (c >= 0xC2u && c <= 0xDFu && (p[1] & 0xC0u) == 0x80u) {
        *pp = p + 2;
        return 1;
    }
    if (c >= 0xE0u && c <= 0xEFu &&
        (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u) {
        uint32_t cp = ((uint32_t)(c & 0x0Fu) << 12) |
                      ((uint32_t)(p[1] & 0x3Fu) << 6) |
                      (uint32_t)(p[2] & 0x3Fu);
        if (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
            *pp = p + 3;
            return 1;
        }
    } else if (c >= 0xF0u && c <= 0xF4u &&
               (p[1] & 0xC0u) == 0x80u &&
               (p[2] & 0xC0u) == 0x80u &&
               (p[3] & 0xC0u) == 0x80u) {
        uint32_t cp = ((uint32_t)(c & 0x07u) << 18) |
                      ((uint32_t)(p[1] & 0x3Fu) << 12) |
                      ((uint32_t)(p[2] & 0x3Fu) << 6) |
                      (uint32_t)(p[3] & 0x3Fu);
        if (cp >= 0x10000u && cp <= 0x10FFFFu) {
            *pp = p + 4;
            return 2;
        }
    }
    *pp = p + 1;
    return 0;
}

#ifdef PARDL_POSIX
static bool valid_utf8(const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        if (!utf8_next_utf16_units(&p)) return false;
    }
    return true;
}
#else
static size_t utf8_utf16_len(const char *s) {
    if (!s) return 0;
    size_t units = 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        size_t u = utf8_next_utf16_units(&p);
        units += u ? u : 1; /* count malformed bytes conservatively */
    }
    return units;
}

/* Exact upper-bound UTF-16 code unit length of a single argument after Windows CreateProcessW
 * CommandLineToArgvW escaping (including separating space and quotes). */
static size_t win_quoted_arg_len(const char *s) {
    if (!s || s[0] == '\0') return 3; /* "" + space */
    bool needs_quote = false;
    for (const char *p = s; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '"' || *p == '\n' || *p == '\r') {
            needs_quote = true;
            break;
        }
    }
    if (!needs_quote) {
        return utf8_utf16_len(s) + 1;
    }
    size_t len = 3; /* opening ", closing ", separating space */
    size_t bs = 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        if (*p == '\\') {
            bs++;
            p++;
        } else if (*p == '"') {
            len += bs * 2 + 2; /* double preceding backslashes + \" */
            bs = 0;
            p++;
        } else {
            size_t u = utf8_next_utf16_units(&p);
            len += bs + (u ? u : 1);
            bs = 0;
        }
    }
    len += bs * 2; /* double trailing backslashes before closing quote */
    return len;
}

#endif

static bool is_cmdline_too_long_errno(int err) {
    return err == ENAMETOOLONG || err == E2BIG;
}

static bool is_origin_safe_effective_url(const Config *cfg, const char *effective_url) {
    if (!effective_url || effective_url[0] == '\0') return false;
    if (strcmp(effective_url, cfg->url) == 0) return true;
    if (urls_same_origin(cfg->url, effective_url)) return true;
    /* Cross-origin redirect: if origin credentials are present, preserve original URL
     * so curl enforces its native cross-origin credential protection on every request. */
    return !cfg->has_origin_creds;
}

/* A successful Range probe can resolve to a third URL. Keep the original and
 * both distinct safe targets, preferring a shorter retained HEAD target. */
static RequestUrls select_request_urls(const Config *cfg, const ProbeResult *probe) {
    RequestUrls urls = {0};
    const char *preferred = cfg->url;
    const char *alt = NULL;
    const char *effective = probe->effective_url;
    if (is_origin_safe_effective_url(cfg, effective) && strcmp(effective, cfg->url) != 0) {
#ifdef PARDL_POSIX
        preferred = effective;
        alt = cfg->url;
#else
        /* Prefer the effective URL unless that argument alone already reaches
         * CreateProcessW's hard limit and the original is strictly shorter. */
        size_t units = win_quoted_arg_len(effective);
        if (units >= WIN_CMDLINE_HARD_MAX && win_quoted_arg_len(cfg->url) < units) {
            alt = effective;
        } else {
            preferred = effective;
            alt = cfg->url;
        }
#endif
    }
    const char *head = probe->head_url;
#ifdef PARDL_POSIX
    bool head_first = head && strlen(head) < strlen(preferred);
#else
    bool head_first = head && win_quoted_arg_len(head) < win_quoted_arg_len(preferred);
#endif
    if (head_first) urls.items[urls.count++] = head;
    urls.items[urls.count++] = preferred;
    if (alt) urls.items[urls.count++] = alt;
    if (head && !head_first) urls.items[urls.count++] = head;
    return urls;
}

/* Alternate on odd retries for two candidates, cycling through all when there are three. */
static const char *request_url_at(const RequestUrls *urls, int attempt) {
    return urls->items[attempt % urls->count];
}

#ifndef PARDL_POSIX
/* Windows-aware path canonicalization for artifact collision detection.
 * Matches Win32 GetFullPathName / NTFS semantics for nonexistent files:
 *  - rejects Win32 device/extended prefixes (\\?\, \\.\) and NTFS alternate data streams (:)
 *  - resolves drive-relative (C:foo) and drive-root-relative (\foo) paths via realpath()
 *  - trims trailing dots and spaces from path components (GetFullPathName rules)
 *  - folds UTF-8 BMP characters via Windows invariant uppercase mapping (NTFS $UpCase / CompareStringOrdinal)
 */
typedef struct {
    uint16_t start;
    uint16_t end;
    uint8_t  step;
    int32_t  delta;
} WinUpperRun;

static const WinUpperRun k_win_upper_runs[] = {
    {0x00E0u, 0x00F6u, 1u, -32}, {0x00F8u, 0x00FEu, 1u, -32}, {0x00FFu, 0x00FFu, 1u, 121},
    {0x0101u, 0x012Fu, 2u, -1}, {0x0133u, 0x0137u, 2u, -1}, {0x013Au, 0x0148u, 2u, -1},
    {0x014Bu, 0x0177u, 2u, -1}, {0x017Au, 0x017Eu, 2u, -1}, {0x0180u, 0x0180u, 1u, 195},
    {0x0183u, 0x0185u, 2u, -1}, {0x0188u, 0x0188u, 1u, -1}, {0x018Cu, 0x018Cu, 1u, -1},
    {0x0192u, 0x0192u, 1u, -1}, {0x0195u, 0x0195u, 1u, 97}, {0x0199u, 0x0199u, 1u, -1},
    {0x019Au, 0x019Au, 1u, 163}, {0x019Eu, 0x019Eu, 1u, 130}, {0x01A1u, 0x01A5u, 2u, -1},
    {0x01A8u, 0x01A8u, 1u, -1}, {0x01ADu, 0x01ADu, 1u, -1}, {0x01B0u, 0x01B0u, 1u, -1},
    {0x01B4u, 0x01B6u, 2u, -1}, {0x01B9u, 0x01B9u, 1u, -1}, {0x01BDu, 0x01BDu, 1u, -1},
    {0x01BFu, 0x01BFu, 1u, 56}, {0x01C6u, 0x01C6u, 1u, -2}, {0x01C9u, 0x01C9u, 1u, -2},
    {0x01CCu, 0x01CCu, 1u, -2}, {0x01CEu, 0x01DCu, 2u, -1}, {0x01DDu, 0x01DDu, 1u, -79},
    {0x01DFu, 0x01EFu, 2u, -1}, {0x01F3u, 0x01F3u, 1u, -2}, {0x01F5u, 0x01F5u, 1u, -1},
    {0x01F9u, 0x021Fu, 2u, -1}, {0x0223u, 0x0233u, 2u, -1}, {0x023Cu, 0x023Cu, 1u, -1},
    {0x0242u, 0x0242u, 1u, -1}, {0x0247u, 0x024Fu, 2u, -1}, {0x0250u, 0x0250u, 1u, 10783},
    {0x0251u, 0x0251u, 1u, 10780}, {0x0253u, 0x0253u, 1u, -210}, {0x0254u, 0x0254u, 1u, -206},
    {0x0256u, 0x0257u, 1u, -205}, {0x0259u, 0x0259u, 1u, -202}, {0x025Bu, 0x025Bu, 1u, -203},
    {0x0260u, 0x0260u, 1u, -205}, {0x0263u, 0x0263u, 1u, -207}, {0x0268u, 0x0268u, 1u, -209},
    {0x0269u, 0x0269u, 1u, -211}, {0x026Bu, 0x026Bu, 1u, 10743}, {0x026Fu, 0x026Fu, 1u, -211},
    {0x0271u, 0x0271u, 1u, 10749}, {0x0272u, 0x0272u, 1u, -213}, {0x0275u, 0x0275u, 1u, -214},
    {0x027Du, 0x027Du, 1u, 10727}, {0x0280u, 0x0280u, 1u, -218}, {0x0283u, 0x0283u, 1u, -218},
    {0x0288u, 0x0288u, 1u, -218}, {0x0289u, 0x0289u, 1u, -69}, {0x028Au, 0x028Bu, 1u, -217},
    {0x028Cu, 0x028Cu, 1u, -71}, {0x0292u, 0x0292u, 1u, -219}, {0x0371u, 0x0373u, 2u, -1},
    {0x0377u, 0x0377u, 1u, -1}, {0x037Bu, 0x037Du, 1u, 130}, {0x03ACu, 0x03ACu, 1u, -38},
    {0x03ADu, 0x03AFu, 1u, -37}, {0x03B1u, 0x03C1u, 1u, -32}, {0x03C3u, 0x03CBu, 1u, -32},
    {0x03CCu, 0x03CCu, 1u, -64}, {0x03CDu, 0x03CEu, 1u, -63}, {0x03D7u, 0x03D7u, 1u, -8},
    {0x03D9u, 0x03EFu, 2u, -1}, {0x03F2u, 0x03F2u, 1u, 7}, {0x03F8u, 0x03F8u, 1u, -1},
    {0x03FBu, 0x03FBu, 1u, -1}, {0x0430u, 0x044Fu, 1u, -32}, {0x0450u, 0x045Fu, 1u, -80},
    {0x0461u, 0x0481u, 2u, -1}, {0x048Bu, 0x04BFu, 2u, -1}, {0x04C2u, 0x04CEu, 2u, -1},
    {0x04CFu, 0x04CFu, 1u, -15}, {0x04D1u, 0x0523u, 2u, -1}, {0x0561u, 0x0586u, 1u, -48},
    {0x1D79u, 0x1D79u, 1u, 35332}, {0x1D7Du, 0x1D7Du, 1u, 3814}, {0x1E01u, 0x1E95u, 2u, -1},
    {0x1EA1u, 0x1EFFu, 2u, -1}, {0x1F00u, 0x1F07u, 1u, 8}, {0x1F10u, 0x1F15u, 1u, 8},
    {0x1F20u, 0x1F27u, 1u, 8}, {0x1F30u, 0x1F37u, 1u, 8}, {0x1F40u, 0x1F45u, 1u, 8},
    {0x1F51u, 0x1F57u, 2u, 8}, {0x1F60u, 0x1F67u, 1u, 8}, {0x1F70u, 0x1F71u, 1u, 74},
    {0x1F72u, 0x1F75u, 1u, 86}, {0x1F76u, 0x1F77u, 1u, 100}, {0x1F78u, 0x1F79u, 1u, 128},
    {0x1F7Au, 0x1F7Bu, 1u, 112}, {0x1F7Cu, 0x1F7Du, 1u, 126}, {0x1F80u, 0x1F87u, 1u, 8},
    {0x1F90u, 0x1F97u, 1u, 8}, {0x1FA0u, 0x1FA7u, 1u, 8}, {0x1FB0u, 0x1FB1u, 1u, 8},
    {0x1FB3u, 0x1FB3u, 1u, 9}, {0x1FC3u, 0x1FC3u, 1u, 9}, {0x1FD0u, 0x1FD1u, 1u, 8},
    {0x1FE0u, 0x1FE1u, 1u, 8}, {0x1FE5u, 0x1FE5u, 1u, 7}, {0x1FF3u, 0x1FF3u, 1u, 9},
    {0x214Eu, 0x214Eu, 1u, -28}, {0x2170u, 0x217Fu, 1u, -16}, {0x2184u, 0x2184u, 1u, -1},
    {0x24D0u, 0x24E9u, 1u, -26}, {0x2C30u, 0x2C5Eu, 1u, -48}, {0x2C61u, 0x2C61u, 1u, -1},
    {0x2C65u, 0x2C65u, 1u, -10795}, {0x2C66u, 0x2C66u, 1u, -10792}, {0x2C68u, 0x2C6Cu, 2u, -1},
    {0x2C73u, 0x2C73u, 1u, -1}, {0x2C76u, 0x2C76u, 1u, -1}, {0x2C81u, 0x2CE3u, 2u, -1},
    {0x2D00u, 0x2D25u, 1u, -7264}, {0xA641u, 0xA65Fu, 2u, -1}, {0xA663u, 0xA66Du, 2u, -1},
    {0xA681u, 0xA697u, 2u, -1}, {0xA723u, 0xA72Fu, 2u, -1}, {0xA733u, 0xA76Fu, 2u, -1},
    {0xA77Au, 0xA77Cu, 2u, -1}, {0xA77Fu, 0xA787u, 2u, -1}, {0xA78Cu, 0xA78Cu, 1u, -1},
    {0xFF41u, 0xFF5Au, 1u, -32},
};

static uint32_t win_fold_codepoint(uint32_t cp) {
    if (cp >= 'a' && cp <= 'z') return cp - 32u;
    if (cp < 0x80u || cp > 0xFFFFu) return cp;
    size_t lo = 0;
    size_t hi = sizeof(k_win_upper_runs) / sizeof(k_win_upper_runs[0]);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const WinUpperRun *r = &k_win_upper_runs[mid];
        if (cp < r->start) {
            hi = mid;
        } else if (cp > r->end) {
            lo = mid + 1;
        } else {
            if (r->step == 1u || ((cp - r->start) % r->step) == 0u) {
                return (uint32_t)((int32_t)cp + r->delta);
            }
            return cp;
        }
    }
    return cp;
}

static bool fold_windows_path_utf8(const char *in, char *out, size_t out_cap) {
    size_t pos = 0;
    const unsigned char *p = (const unsigned char *)in;
    while (*p) {
        uint32_t cp = 0;
        size_t clen = 1;
        if (*p < 0x80u) {
            cp = *p;
            if (cp == '\\') cp = '/';
        } else if ((*p & 0xE0u) == 0xC0u && (p[1] & 0xC0u) == 0x80u) {
            cp = ((uint32_t)(*p & 0x1Fu) << 6) | (uint32_t)(p[1] & 0x3Fu);
            clen = 2;
        } else if ((*p & 0xF0u) == 0xE0u && (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u) {
            cp = ((uint32_t)(*p & 0x0Fu) << 12) | ((uint32_t)(p[1] & 0x3Fu) << 6) |
                 (uint32_t)(p[2] & 0x3Fu);
            clen = 3;
        } else if ((*p & 0xF8u) == 0xF0u && (p[1] & 0xC0u) == 0x80u &&
                   (p[2] & 0xC0u) == 0x80u && (p[3] & 0xC0u) == 0x80u) {
            cp = ((uint32_t)(*p & 0x07u) << 18) | ((uint32_t)(p[1] & 0x3Fu) << 12) |
                 ((uint32_t)(p[2] & 0x3Fu) << 6) | (uint32_t)(p[3] & 0x3Fu);
            clen = 4;
        } else {
            /* Invalid UTF-8 byte: pass through verbatim */
            if (pos + 1 >= out_cap) return false;
            out[pos++] = (char)*p;
            p++;
            continue;
        }

        cp = win_fold_codepoint(cp);
        if (cp < 0x80u) {
            if (pos + 1 >= out_cap) return false;
            out[pos++] = (char)cp;
        } else if (cp < 0x800u) {
            if (pos + 2 >= out_cap) return false;
            out[pos++] = (char)(0xC0u | (cp >> 6));
            out[pos++] = (char)(0x80u | (cp & 0x3Fu));
        } else if (cp < 0x10000u) {
            if (pos + 3 >= out_cap) return false;
            out[pos++] = (char)(0xE0u | (cp >> 12));
            out[pos++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            out[pos++] = (char)(0x80u | (cp & 0x3Fu));
        } else {
            if (pos + 4 >= out_cap) return false;
            out[pos++] = (char)(0xF0u | (cp >> 18));
            out[pos++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
            out[pos++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            out[pos++] = (char)(0x80u | (cp & 0x3Fu));
        }
        p += clen;
    }
    if (pos >= out_cap) return false;
    out[pos] = '\0';
    return true;
}

static bool check_windows_path_syntax(const char *path, char *err_buf, size_t err_cap) {
    if (!path || path[0] == '\0') {
        snprintf(err_buf, err_cap, "path must not be empty");
        return false;
    }
    if ((path[0] == '\\' || path[0] == '/') &&
        (path[1] == '\\' || path[1] == '/') &&
        (path[2] == '?' || path[2] == '.') &&
        (path[3] == '\\' || path[3] == '/')) {
        snprintf(err_buf, err_cap, "Win32 device or extended-length path prefix is not supported: %s", path);
        return false;
    }
    for (size_t i = 0; path[i]; i++) {
        if (path[i] == ':') {
            if (i == 1 && isalpha((unsigned char)path[0])) {
                continue; /* Drive prefix X: */
            }
            snprintf(err_buf, err_cap, "ambiguous colon / alternate data stream in path: %s", path);
            return false;
        }
    }
    return true;
}

/* Normalize an already-absolute Windows path (X:/... or //server/share/...) with GetFullPathName
 * component rules (collapsing ., .., and stripping trailing dots/spaces per component). */
static bool normalize_abs_windows_path(const char *abs_in, char *out, size_t out_cap,
                                       bool *out_had_trailing) {
    if (out_had_trailing) *out_had_trailing = false;
    char tmp[PATH_MAX * 2];
    if (strlen(abs_in) >= sizeof(tmp)) return false;
    strcpy(tmp, abs_in);
    for (char *q = tmp; *q; q++) {
        if (*q == '\\') *q = '/';
    }

    char prefix[8] = "";
    const char *rest = tmp;
    int min_depth = 0;
    if (isalpha((unsigned char)tmp[0]) && tmp[1] == ':' && tmp[2] == '/') {
        prefix[0] = (char)toupper((unsigned char)tmp[0]);
        prefix[1] = ':';
        prefix[2] = '/';
        prefix[3] = '\0';
        rest = tmp + 3;
    } else if (tmp[0] == '/' && tmp[1] == '/') {
        strcpy(prefix, "//");
        rest = tmp + 2;
        min_depth = 2; /* Protect //server/share from '..' pop */
    } else {
        return false;
    }

    const char *comps[512];
    size_t comp_lens[512];
    int depth = 0;

    const char *p = rest;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != '/') p++;
        size_t raw_len = (size_t)(p - start);

        if (raw_len == 1 && start[0] == '.') continue;
        if (raw_len == 2 && start[0] == '.' && start[1] == '.') {
            if (depth > min_depth) depth--;
            continue;
        }

        /* Win32 GetFullPathName strips trailing dots and spaces from path components */
        size_t len = raw_len;
        while (len > 0 && (start[len - 1] == '.' || start[len - 1] == ' ')) {
            len--;
        }
        if (len != raw_len) {
            if (out_had_trailing) *out_had_trailing = true;
            if (len == 0) {
                /* Component consisting solely of dots/spaces (e.g. "..." or "   ") is invalid/ambiguous */
                return false;
            }
        }
        if (depth >= 512) return false;
        comps[depth] = start;
        comp_lens[depth] = len;
        depth++;
    }

    size_t pos = 0;
    size_t plen = strlen(prefix);
    if (plen >= out_cap) return false;
    memcpy(out, prefix, plen);
    pos = plen;

    for (int i = 0; i < depth; i++) {
        if (i > 0 && (pos == 0 || out[pos - 1] != '/')) {
            if (pos + 1 >= out_cap) return false;
            out[pos++] = '/';
        }
        if (pos + comp_lens[i] >= out_cap) return false;
        memcpy(out + pos, comps[i], comp_lens[i]);
        pos += comp_lens[i];
    }
    out[pos] = '\0';
    return true;
}

static bool resolve_artifact_path_unfolded(const char *path, char *out, size_t out_cap,
                                           bool *out_had_trailing) {
    if (out_had_trailing) *out_had_trailing = false;
    if (!path || path[0] == '\0') return false;

    char err_dummy[128];
    if (!check_windows_path_syntax(path, err_dummy, sizeof(err_dummy))) {
        return false;
    }

    /* Convert slashes first */
    char raw[PATH_MAX * 2];
    if (strlen(path) >= sizeof(raw)) return false;
    strcpy(raw, path);
    for (char *p = raw; *p; p++) {
        if (*p == '\\') *p = '/';
    }

    /* Expand relative, drive-relative (X:foo), and drive-root-relative (/foo) paths to absolute */
    char abs_raw[PATH_MAX * 2];
    char resolved[PATH_MAX];
    if (raw[0] == '/' && raw[1] == '/') {
        /* UNC path //server/share/... */
        snprintf(abs_raw, sizeof(abs_raw), "%s", raw);
    } else if (isalpha((unsigned char)raw[0]) && raw[1] == ':' && raw[2] == '/') {
        /* Drive-absolute X:/... */
        snprintf(abs_raw, sizeof(abs_raw), "%s", raw);
    } else if (isalpha((unsigned char)raw[0]) && raw[1] == ':') {
        /* Drive-relative X:foo -> resolve X:'s current directory via realpath("X:.") */
        char drv_dot[4] = {raw[0], ':', '.', '\0'};
        const char *base = NULL;
        char fallback_base[PATH_MAX];
        if (realpath(drv_dot, resolved) != NULL) {
            base = resolved;
        } else {
            char cwd[PATH_MAX];
            if (getcwd(cwd, sizeof(cwd)) &&
                tolower((unsigned char)cwd[0]) == tolower((unsigned char)raw[0]) &&
                cwd[1] == ':') {
                snprintf(fallback_base, sizeof(fallback_base), "%s", cwd);
            } else {
                snprintf(fallback_base, sizeof(fallback_base), "%c:/",
                         (char)toupper((unsigned char)raw[0]));
            }
            base = fallback_base;
        }
        const char *rest = raw + 2;
        int n = rest[0]
            ? snprintf(abs_raw, sizeof(abs_raw), "%s/%s", base, rest)
            : snprintf(abs_raw, sizeof(abs_raw), "%s", base);
        if (n < 0 || (size_t)n >= sizeof(abs_raw)) return false;
    } else if (raw[0] == '/') {
        /* Drive-root-relative /foo -> resolve current drive root via realpath("/") */
        char root_base[16] = "";
        if (realpath("/", resolved) != NULL &&
            isalpha((unsigned char)resolved[0]) && resolved[1] == ':') {
            snprintf(root_base, sizeof(root_base), "%c:/", (char)toupper((unsigned char)resolved[0]));
        } else {
            char cwd[PATH_MAX];
            if (!getcwd(cwd, sizeof(cwd)) || !isalpha((unsigned char)cwd[0]) || cwd[1] != ':') {
                return false;
            }
            snprintf(root_base, sizeof(root_base), "%c:/", (char)toupper((unsigned char)cwd[0]));
        }
        int n = snprintf(abs_raw, sizeof(abs_raw), "%s%s", root_base, raw + 1);
        if (n < 0 || (size_t)n >= sizeof(abs_raw)) return false;
    } else {
        /* Pure relative path in current working directory */
        char cwd[PATH_MAX];
        const char *base_cwd = NULL;
        if (realpath(".", resolved) != NULL) {
            base_cwd = resolved;
        } else if (getcwd(cwd, sizeof(cwd)) != NULL) {
            base_cwd = cwd;
        } else {
            return false;
        }
        int n = snprintf(abs_raw, sizeof(abs_raw), "%s/%s", base_cwd, raw);
        if (n < 0 || (size_t)n >= sizeof(abs_raw)) return false;
    }

    /* Apply GetFullPathName component normalization (., .., trailing dots/spaces) */
    char norm[PATH_MAX * 2];
    if (!normalize_abs_windows_path(abs_raw, norm, sizeof(norm), out_had_trailing)) {
        return false;
    }

    /* Peel trailing segments until an existing path or ancestor resolves via realpath()
     * (resolves symlinks, junctions, and 8.3 short filenames and parent directory names). */
    char work[PATH_MAX * 2];
    strcpy(work, norm);
    char tail[PATH_MAX * 2];
    tail[0] = '\0';
    char combined[PATH_MAX * 2];
    bool resolved_any = false;

    for (;;) {
        if (realpath(work, resolved) != NULL) {
            int n = tail[0]
                ? snprintf(combined, sizeof(combined), "%s/%s", resolved, tail)
                : snprintf(combined, sizeof(combined), "%s", resolved);
            if (n < 0 || (size_t)n >= sizeof(combined)) return false;
            resolved_any = true;
            break;
        }

        char *slash = strrchr(work, '/');
        if (!slash) break;
        if (slash == work + 2 && isalpha((unsigned char)work[0]) && work[1] == ':') {
            break; /* Reached X:/ */
        }
        if (slash <= work + 1 && work[0] == '/' && work[1] == '/') {
            break; /* Reached UNC prefix */
        }

        const char *seg = slash + 1;
        if (seg[0] != '\0') {
            char new_tail[PATH_MAX * 2];
            int n = tail[0]
                ? snprintf(new_tail, sizeof(new_tail), "%s/%s", seg, tail)
                : snprintf(new_tail, sizeof(new_tail), "%s", seg);
            if (n < 0 || (size_t)n >= sizeof(new_tail)) return false;
            strcpy(tail, new_tail);
        }
        *slash = '\0';
    }

    const char *final_unfolded = norm;
    char norm2[PATH_MAX * 2];
    if (resolved_any) {
        if (!normalize_abs_windows_path(combined, norm2, sizeof(norm2), NULL)) {
            return false;
        }
        final_unfolded = norm2;
    }

    size_t flen = strlen(final_unfolded);
    if (flen >= out_cap) return false;
    memcpy(out, final_unfolded, flen + 1);
    return true;
}

static bool canonicalize_artifact_path(const char *path, char *out, size_t out_cap,
                                       bool *out_had_trailing) {
    char unfolded[PATH_MAX * 2];
    if (!resolve_artifact_path_unfolded(path, unfolded, sizeof(unfolded), out_had_trailing)) {
        return false;
    }
    return fold_windows_path_utf8(unfolded, out, out_cap);
}

/* Derive sidecar path from the OS-resolved canonical long output path so Windows 8.3 short
 * aliases (e.g. SOMELO~1.BIN) always map to the same sidecar as the long filename. */
static char *derive_state_path(const char *output_path, bool *out_invalid_syntax) {
    if (out_invalid_syntax) *out_invalid_syntax = false;
    char syn_err[256];
    if (!check_windows_path_syntax(output_path, syn_err, sizeof(syn_err))) {
        fprintf(stderr, "error: invalid output path: %s\n", syn_err);
        if (out_invalid_syntax) *out_invalid_syntax = true;
        return NULL;
    }
    char resolved_out[PATH_MAX * 2];
    bool had_trailing = false;
    if (!resolve_artifact_path_unfolded(output_path, resolved_out, sizeof(resolved_out), &had_trailing)) {
        fprintf(stderr, "error: cannot resolve or ambiguous output path: %s\n", output_path);
        if (out_invalid_syntax) *out_invalid_syntax = true;
        return NULL;
    }
    if (had_trailing) {
        fprintf(stderr, "error: ambiguous Windows output path with trailing dot or space: %s\n",
                output_path);
        if (out_invalid_syntax) *out_invalid_syntax = true;
        return NULL;
    }
#else
/* Resolve the parent even before the leaf exists. Preserve case, trailing
 * dots, backslashes and other ordinary POSIX filename characters. */
static bool resolve_posix_path(const char *path, char out[PATH_MAX]) {
    if (realpath(path, out)) return true;
    if (errno != ENOENT) return false;
    struct stat st;
    if (lstat(path, &st) == 0 || errno != ENOENT) return false; /* dangling link */
    const char *slash = strrchr(path, '/');
    const char *leaf = slash ? slash + 1 : path;
    if (!*leaf || strlen(path) >= PATH_MAX) return false;
    char parent[PATH_MAX];
    size_t len = (size_t)(leaf - path);
    memcpy(parent, path, len);
    parent[len] = '\0';
    if (!realpath(len ? parent : ".", out)) return false;
    size_t used = strlen(out);
    if (used + 1 + strlen(leaf) >= PATH_MAX) return false;
    if (used > 1) out[used++] = '/';
    strcpy(out + used, leaf);
    return true;
}

static char *derive_state_path(const char *output_path, bool *out_invalid_syntax) {
    if (out_invalid_syntax) *out_invalid_syntax = false;
    char resolved_out[PATH_MAX];
    if (!resolve_posix_path(output_path, resolved_out)) {
        fprintf(stderr, "error: cannot resolve output path: %s\n", output_path);
        if (out_invalid_syntax) *out_invalid_syntax = true;
        return NULL;
    }
#endif
    size_t rlen = strlen(resolved_out);
    char *sp = (char *)malloc(rlen + 16);
    if (!sp) {
        fprintf(stderr, "error: out of memory\n");
        return NULL;
    }
    snprintf(sp, rlen + 16, "%s.pardl", resolved_out);
    return sp;
}

typedef struct {
    char **paths;
    size_t count;
    size_t cap;
} PathList;

static void path_list_free(PathList *pl) {
    if (!pl) return;
    for (size_t i = 0; i < pl->count; i++) {
        free(pl->paths[i]);
    }
    free(pl->paths);
    pl->paths = NULL;
    pl->count = 0;
    pl->cap = 0;
}

static bool path_list_add(PathList *pl, const char *path) {
    if (!pl || !path) return false;
    for (size_t i = 0; i < pl->count; i++) {
        if (strcmp(pl->paths[i], path) == 0) return true;
    }
    if (pl->count >= pl->cap) {
        size_t new_cap = pl->cap ? pl->cap * 2 : 4;
        char **grown = (char **)realloc(pl->paths, new_cap * sizeof(char *));
        if (!grown) return false;
        pl->paths = grown;
        pl->cap = new_cap;
    }
    char *copy = strdup(path);
    if (!copy) return false;
    pl->paths[pl->count++] = copy;
    return true;
}

#ifndef PARDL_POSIX
/* Determine whether an existing directory (parent_dir) uses case-sensitive filename lookups
 * (e.g. NTFS per-directory FileCaseSensitiveInfo) using an existing entry name in parent_dir
 * that contains at least one ASCII letter.
 * Returns: 1 = case-sensitive, 0 = case-insensitive, -1 = undetermined. */
static int detect_dir_case_sensitive(const char *parent_dir, const char *entry_name) {
    if (!parent_dir || !entry_name || entry_name[0] == '\0') return -1;
    size_t plen = strlen(parent_dir);
    if (plen == 0) return -1;
    bool parent_has_slash = (parent_dir[plen - 1] == '/');

    char orig_path[PATH_MAX * 2];
    int on = snprintf(orig_path, sizeof(orig_path),
                      parent_has_slash ? "%s%s" : "%s/%s", parent_dir, entry_name);
    if (on < 0 || (size_t)on >= sizeof(orig_path)) return -1;

    struct stat orig_st;
    if (lstat(orig_path, &orig_st) != 0) return -1;

    size_t elen = strlen(entry_name);
    if (elen >= PATH_MAX) return -1;

    int tried = 0;
    for (size_t i = elen; i > 0 && tried < 6; i--) {
        unsigned char c = (unsigned char)entry_name[i - 1];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) continue;
        tried++;

        char alt_name[PATH_MAX];
        memcpy(alt_name, entry_name, elen + 1);
        alt_name[i - 1] = (c >= 'a' && c <= 'z') ? (char)(c - 32) : (char)(c + 32);

        char alt_path[PATH_MAX * 2];
        int an = snprintf(alt_path, sizeof(alt_path),
                          parent_has_slash ? "%s%s" : "%s/%s", parent_dir, alt_name);
        if (an < 0 || (size_t)an >= sizeof(alt_path)) continue;

        struct stat alt_st;
        if (lstat(alt_path, &alt_st) != 0) {
            if (errno == ENOENT) return 1;
            continue;
        }

        if (orig_st.st_ino != 0 && alt_st.st_ino != 0 &&
            (orig_st.st_dev != alt_st.st_dev || orig_st.st_ino != alt_st.st_ino)) {
            return 1;
        }

        if (!S_ISLNK(orig_st.st_mode) && !S_ISLNK(alt_st.st_mode)) {
            char rp[PATH_MAX];
            if (realpath(alt_path, rp) != NULL) {
                for (char *q = rp; *q; q++) {
                    if (*q == '\\') *q = '/';
                }
                const char *slash = strrchr(rp, '/');
                const char *rp_base = slash ? (slash + 1) : rp;
                if (strcmp(rp_base, entry_name) == 0) {
                    return 0;
                }
                if (strcmp(rp_base, alt_name) == 0) {
                    return 1;
                }
            }
        }
    }
    return -1;
}

static bool reap_standalone_child(pid_t pid, bool force_kill, int64_t grace_ms, int *out_status);

/* Fallback directory case-sensitivity query for empty directories (or directories without
 * ASCII-letter entries) via built-in `fsutil.exe file queryCaseSensitiveInfo <dir>`.
 * Returns: 1 = case-sensitive, 0 = case-insensitive, -1 = undetermined. */
static int query_dir_case_sensitive_fsutil(const char *parent_dir) {
    if (!parent_dir || parent_dir[0] == '\0') return -1;
    char win_dir[PATH_MAX * 2];
    size_t dlen = strlen(parent_dir);
    if (dlen >= sizeof(win_dir)) return -1;
    memcpy(win_dir, parent_dir, dlen + 1);
    for (char *q = win_dir; *q; q++) {
        if (*q == '/') *q = '\\';
    }

    int out_pfd[2] = {-1, -1};
    int nul_fd = -1;
    pthread_rwlock_wrlock(&g_spawn_rwlock);
    bool prep_ok = (pipe(out_pfd) == 0) &&
                   (fcntl(out_pfd[0], F_SETFD, FD_CLOEXEC) == 0) &&
                   (fcntl(out_pfd[1], F_SETFD, FD_CLOEXEC) == 0);
    if (prep_ok) {
        nul_fd = open(NULL_DEVICE, O_WRONLY, 0);
        if (nul_fd < 0 || fcntl(nul_fd, F_SETFD, FD_CLOEXEC) != 0) {
            prep_ok = false;
        }
    }
    if (!prep_ok) {
        if (out_pfd[0] >= 0) close(out_pfd[0]);
        if (out_pfd[1] >= 0) close(out_pfd[1]);
        if (nul_fd >= 0) close(nul_fd);
    }
    pthread_rwlock_unlock(&g_spawn_rwlock);
    if (!prep_ok) return -1;

    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0) {
        close(out_pfd[0]);
        close(out_pfd[1]);
        close(nul_fd);
        return -1;
    }
    bool fa_ok =
        posix_spawn_file_actions_adddup2(&fa, out_pfd[1], STDOUT_FILENO) == 0 &&
        posix_spawn_file_actions_adddup2(&fa, nul_fd, STDERR_FILENO) == 0 &&
        posix_spawn_file_actions_addclose(&fa, out_pfd[0]) == 0 &&
        posix_spawn_file_actions_addclose(&fa, out_pfd[1]) == 0 &&
        posix_spawn_file_actions_addclose(&fa, nul_fd) == 0;
    if (!fa_ok) {
        posix_spawn_file_actions_destroy(&fa);
        close(out_pfd[0]);
        close(out_pfd[1]);
        close(nul_fd);
        return -1;
    }

    char *argv[] = {
        (char *)"fsutil.exe",
        (char *)"file",
        (char *)"queryCaseSensitiveInfo",
        win_dir,
        NULL,
    };
    pid_t pid = 0;
    pthread_rwlock_rdlock(&g_spawn_rwlock);
    int rc = posix_spawnp(&pid, "fsutil.exe", &fa, NULL, argv, environ);
    pthread_rwlock_unlock(&g_spawn_rwlock);

    posix_spawn_file_actions_destroy(&fa);
    close(out_pfd[1]);
    close(nul_fd);

    if (rc != 0 || pid <= 0) {
        close(out_pfd[0]);
        return -1;
    }

    char buf[1024];
    size_t have = 0;
    bool eof_hit = false;
    int64_t deadline = now_ms() + 5000;
    while (now_ms() < deadline) {
        struct pollfd pfd = { .fd = out_pfd[0], .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, POLL_STEP_MS);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
            char scratch[256];
            ssize_t n = read(out_pfd[0], scratch, sizeof(scratch));
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) {
                eof_hit = true;
                break;
            }
            if (have < sizeof(buf) - 1) {
                size_t take = (size_t)n;
                if (take > (sizeof(buf) - 1) - have) take = (sizeof(buf) - 1) - have;
                memcpy(buf + have, scratch, take);
                have += take;
            }
        }
    }
    buf[have] = '\0';
    close(out_pfd[0]);

    int st = 0;
    if (!reap_standalone_child(pid, !eof_hit, 2000, &st)) return -1;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return -1;

    /* Trim trailing whitespace and period, then match suffix " is enabled" / " is disabled"
     * so directory names containing those phrases never cause false matches. */
    while (have > 0 && (buf[have - 1] == '\r' || buf[have - 1] == '\n' ||
                        buf[have - 1] == ' ' || buf[have - 1] == '\t' ||
                        buf[have - 1] == '.')) {
        have--;
    }
    buf[have] = '\0';
    if (have >= 11 && strcasecmp(buf + have - 11, " is enabled") == 0) return 1;
    if (have >= 12 && strcasecmp(buf + have - 12, " is disabled") == 0) return 0;
    return -1;
}

static int detect_dir_case_sensitive_any(const char *parent_dir, const char *hint_entry) {
    if (!parent_dir || parent_dir[0] == '\0') return -1;
    if (hint_entry && hint_entry[0] != '\0') {
        int res = detect_dir_case_sensitive(parent_dir, hint_entry);
        if (res >= 0) return res;
    }

    DIR *dir = opendir(parent_dir);
    if (!dir) return -1;
    int probed = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL && probed < 16) {
        const char *name = ent->d_name;
        if (!name || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        bool has_alpha = false;
        for (const char *p = name; *p; p++) {
            unsigned char c = (unsigned char)*p;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                has_alpha = true;
                break;
            }
        }
        if (!has_alpha) continue;
        probed++;
        int res = detect_dir_case_sensitive(parent_dir, name);
        if (res >= 0) {
            closedir(dir);
            return res;
        }
    }
    closedir(dir);

    return query_dir_case_sensitive_fsutil(parent_dir);
}

static bool paths_collide(const char *a, const char *b) {
    if (!a || !b) return false;
    struct stat sa, sb;
    bool has_a = (stat(a, &sa) == 0);
    bool has_b = (stat(b, &sb) == 0);
    if (has_a && has_b && sa.st_ino != 0 && sb.st_ino != 0) {
        return (sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino);
    }
    char ua[PATH_MAX * 2];
    char ub[PATH_MAX * 2];
    if (resolve_artifact_path_unfolded(a, ua, sizeof(ua), NULL) &&
        resolve_artifact_path_unfolded(b, ub, sizeof(ub), NULL)) {
        if (strcmp(ua, ub) == 0) return true;
        char ca[PATH_MAX * 2];
        char cb[PATH_MAX * 2];
        if (fold_windows_path_utf8(ua, ca, sizeof(ca)) &&
            fold_windows_path_utf8(ub, cb, sizeof(cb))) {
            if (strcmp(ca, cb) != 0) return false;

            /* Unfolded paths differ solely by letter case: check whether the directory
             * containing the first differing component uses case-sensitive NTFS lookups
             * (works even when both target files are initially nonexistent). */
            size_t diff_idx = 0;
            while (ua[diff_idx] && ub[diff_idx] && ua[diff_idx] == ub[diff_idx]) {
                diff_idx++;
            }
            size_t slash_idx = diff_idx;
            while (slash_idx > 0 && ua[slash_idx] != '/') {
                slash_idx--;
            }
            bool valid_parent = false;
            size_t copy_len = 0;
            if (isalpha((unsigned char)ua[0]) && ua[1] == ':' && ua[2] == '/' && slash_idx >= 2) {
                copy_len = (slash_idx == 2) ? 3 : slash_idx;
                valid_parent = true;
            } else if (ua[0] == '/' && ua[1] == '/' && slash_idx > 2) {
                int slashes = 0;
                for (size_t i = 0; i <= slash_idx; i++) {
                    if (ua[i] == '/') slashes++;
                }
                if (slashes >= 4) {
                    copy_len = slash_idx;
                    valid_parent = true;
                }
            }
            if (valid_parent && copy_len > 0 && copy_len < PATH_MAX * 2) {
                char pdir[PATH_MAX * 2];
                memcpy(pdir, ua, copy_len);
                pdir[copy_len] = '\0';
                const char *hint = NULL;
                if (strchr(ua + slash_idx + 1, '/') == NULL) {
                    hint = has_a ? (ua + slash_idx + 1) : (has_b ? (ub + slash_idx + 1) : NULL);
                }
                if (detect_dir_case_sensitive_any(pdir, hint) == 1) {
                    return false;
                }
            }
            return true;
        }
    }
    return strcasecmp(a, b) == 0;
}

/* Discover legacy 8.3 or alias checkpoint sidecars (e.g. SOMELO~1.BIN.pardl written by earlier
 * versions when invoked via an 8.3 alias, or another hardlinked/aliased *.pardl entry in the same
 * directory — including case-variant hardlinks on case-sensitive NTFS directories) in the resolved
 * parent directory of output_path.
 * Compares sidecar directory-entry names with directory case-sensitivity awareness (never by inode,
 * so a distinct legacy entry hardlinked to the canonical state_path is still discovered), rejects
 * stems ending in '.' or ' ' before stat() so unrelated files like "foo..pardl" are never treated
 * as aliases, and matches stems to output_path by reliable inode identity. */
static bool find_legacy_alias_sidecars(const char *output_path, const char *state_path,
                                       const struct stat *out_st_opt, PathList *out_list,
                                       int *out_errno) {
    if (out_errno) *out_errno = 0;
    path_list_free(out_list);

    struct stat local_st;
    const struct stat *out_st = out_st_opt;
    if (!out_st) {
        if (stat(output_path, &local_st) == 0) {
            out_st = &local_st;
        } else if (errno == ENOENT) {
            return true; /* Output does not exist on disk yet -> no alias sidecar exists */
        } else {
            if (out_errno) *out_errno = errno;
            return false;
        }
    }

    char resolved_out[PATH_MAX * 2];
    if (!resolve_artifact_path_unfolded(output_path, resolved_out, sizeof(resolved_out), NULL)) {
        if (out_errno) *out_errno = EINVAL;
        return false;
    }
    char out_canon[PATH_MAX * 2];
    if (!fold_windows_path_utf8(resolved_out, out_canon, sizeof(out_canon))) {
        if (out_errno) *out_errno = EINVAL;
        return false;
    }
    char state_canon[PATH_MAX * 2];
    if (!fold_windows_path_utf8(state_path, state_canon, sizeof(state_canon))) {
        if (out_errno) *out_errno = EINVAL;
        return false;
    }

    char *slash = strrchr(resolved_out, '/');
    if (!slash) return true;
    const char *out_base = slash + 1;
    const char *state_slash = strrchr(state_path, '/');
    const char *state_base = state_slash ? (state_slash + 1) : state_path;

    char parent_dir[PATH_MAX * 2];
    size_t plen = (size_t)(slash - resolved_out);
    if (plen == 2 && isalpha((unsigned char)resolved_out[0]) && resolved_out[1] == ':') {
        plen = 3; /* Keep X:/ */
    }
    if (plen == 0 || plen >= sizeof(parent_dir)) return true;
    memcpy(parent_dir, resolved_out, plen);
    parent_dir[plen] = '\0';
    bool parent_has_slash = (parent_dir[plen - 1] == '/');

    int dir_cs = detect_dir_case_sensitive(parent_dir, out_base);

    DIR *dir = opendir(parent_dir);
    if (!dir) {
        int saved = errno;
        if (saved == ENOENT) return true;
        if (out_errno) *out_errno = saved;
        return false;
    }

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        const char *dname = ent->d_name;
        if (!dname || strcmp(dname, ".") == 0 || strcmp(dname, "..") == 0) continue;
        size_t dlen = strlen(dname);
        if (dlen <= 6 || strcasecmp(dname + dlen - 6, ".pardl") != 0) continue;

        if (dir_cs < 0) {
            dir_cs = detect_dir_case_sensitive(parent_dir, dname);
        }
        /* On case-sensitive directories, pardl only ever creates/reads lowercase ".pardl" sidecars. */
        if (dir_cs == 1 && strcmp(dname + dlen - 6, ".pardl") != 0) continue;

        size_t stem_len = dlen - 6;
        /* Reject stems ending in '.' or ' ' BEFORE stat() so Win32 trailing-dot/space stripping
         * never causes unrelated files (e.g. "foo.bin..pardl" or "foo.bin .pardl") to match. */
        if (stem_len == 0 || stem_len >= PATH_MAX ||
            dname[stem_len - 1] == '.' || dname[stem_len - 1] == ' ') {
            continue;
        }

        char entry_path[PATH_MAX * 2];
        int en = snprintf(entry_path, sizeof(entry_path),
                          parent_has_slash ? "%s%s" : "%s/%s", parent_dir, dname);
        if (en < 0 || (size_t)en >= sizeof(entry_path)) continue;

        /* Skip ONLY the canonical sidecar directory entry, respecting directory case sensitivity:
         * - Exact name match is always the canonical sidecar entry.
         * - Case-folded match is the same entry ONLY on case-insensitive directories; on a
         *   case-sensitive NTFS directory, "out.bin.pardl" is a distinct entry from "Out.bin.pardl". */
        if (strcmp(dname, state_base) == 0) continue;
        if (dir_cs != 1) {
            char entry_canon[PATH_MAX * 2];
            if (!fold_windows_path_utf8(entry_path, entry_canon, sizeof(entry_canon))) continue;
            if (strcmp(entry_canon, state_canon) == 0) continue;
        }

        char stem[PATH_MAX];
        memcpy(stem, dname, stem_len);
        stem[stem_len] = '\0';

        char stem_path[PATH_MAX * 2];
        int sn = snprintf(stem_path, sizeof(stem_path),
                          parent_has_slash ? "%s%s" : "%s/%s", parent_dir, stem);
        if (sn < 0 || (size_t)sn >= sizeof(stem_path)) continue;

        struct stat stem_st;
        if (stat(stem_path, &stem_st) != 0) continue;
        if (S_ISDIR(stem_st.st_mode)) continue;

        bool matches_output = false;
        if (out_st->st_ino != 0 && stem_st.st_ino != 0) {
            matches_output = (stem_st.st_dev == out_st->st_dev &&
                              stem_st.st_ino == out_st->st_ino);
        } else if (dir_cs == 1) {
            char stem_unfolded[PATH_MAX * 2];
            if (resolve_artifact_path_unfolded(stem_path, stem_unfolded, sizeof(stem_unfolded), NULL) &&
                strcmp(stem_unfolded, resolved_out) == 0) {
                matches_output = true;
            }
        } else {
            char stem_canon[PATH_MAX * 2];
            if (canonicalize_artifact_path(stem_path, stem_canon, sizeof(stem_canon), NULL) &&
                strcmp(stem_canon, out_canon) == 0) {
                matches_output = true;
            }
        }
        if (!matches_output) continue;

        if (!path_list_add(out_list, entry_path)) {
            closedir(dir);
            path_list_free(out_list);
            if (out_errno) *out_errno = ENOMEM;
            return false;
        }
    }

    closedir(dir);
    return true;
}

#else
/* realpath may preserve caller case on a case-insensitive volume. Drop
 * the canonical checkpoint by identity only when it identifies one entry.
 * Two distinct hard-linked checkpoints must still be treated as ambiguous. */
static int exclude_canonical_checkpoint(PathList *list, const char *state_path) {
    if (!list->count) return 0;
    struct stat canon;
    if (lstat(state_path, &canon) != 0) return errno == ENOENT ? 0 : errno;
    size_t match = list->count;
    for (size_t i = 0; i < list->count; ++i) {
        struct stat st;
        if (lstat(list->paths[i], &st) != 0) return errno;
        if (st.st_dev != canon.st_dev || st.st_ino != canon.st_ino) continue;
        if (match != list->count) return 0;
        match = i;
    }
    if (match != list->count) {
        free(list->paths[match]);
        list->paths[match] = list->paths[--list->count];
    }
    return 0;
}

/* A hard link may have its own checkpoint in this directory. Otherwise a
 * preallocated, incomplete file could be mistaken for a finished download. */
static bool find_legacy_alias_sidecars(const char *output_path, const char *state_path,
                                       const struct stat *out_st_opt, PathList *out_list,
                                       int *out_errno) {
    path_list_free(out_list);
    if (out_errno) *out_errno = 0;
    struct stat output_st;
    if (!out_st_opt) {
        if (stat(output_path, &output_st) != 0) {
            if (errno == ENOENT) return true;
            if (out_errno) *out_errno = errno;
            return false;
        }
        out_st_opt = &output_st;
    }
    if (!S_ISREG(out_st_opt->st_mode) || out_st_opt->st_nlink < 2) return true;

    /* state_path is absolute and already resolved, including parent symlinks. */
    size_t prefix = (size_t)(strrchr(state_path, '/') + 1 - state_path);
    char path[PATH_MAX];
    memcpy(path, state_path, prefix);
    path[prefix] = '\0';
    DIR *dir = opendir(path);
    if (!dir) {
        if (out_errno) *out_errno = errno;
        return false;
    }
    int error = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            error = errno;
            break;
        }
        /* Scan actual checkpoints. A hard link may be too long to append
         * ".pardl", and d_ino need not match stat on every filesystem. */
        const char *name = entry->d_name;
        size_t len = strlen(name);
        if (len <= 6 || strcasecmp(name + len - 6, ".pardl")) continue;
        if (prefix + len >= sizeof(path)) {
            error = ENAMETOOLONG;
            break;
        }
        memcpy(path + prefix, name, len - 6);
        path[prefix + len - 6] = '\0';
        struct stat entry_st;
        if (lstat(path, &entry_st) != 0 || entry_st.st_dev != out_st_opt->st_dev ||
            entry_st.st_ino != out_st_opt->st_ino) continue;

        /* Probe the lowercase suffix used for checkpoints. On case-sensitive
         * volumes this leaves unrelated .PARDL files alone. */
        memcpy(path + prefix + len - 6, ".pardl", 7);
        if (lstat(path, &entry_st) != 0) {
            if (errno == ENOENT) continue;
            error = errno;
            break;
        }
        if (!path_list_add(out_list, path)) {
            error = ENOMEM;
            break;
        }
    }
    closedir(dir);
    if (!error) error = exclude_canonical_checkpoint(out_list, state_path);
    if (out_errno) *out_errno = error;
    return error == 0;
}
#endif

static bool unlink_legacy_sidecars_checked(const PathList *legacy_sidecars, int *out_errno,
                                           const char **out_failed_path) {
    if (out_errno) *out_errno = 0;
    if (out_failed_path) *out_failed_path = NULL;
    if (!legacy_sidecars) return true;
    for (size_t i = 0; i < legacy_sidecars->count; i++) {
        if (unlink(legacy_sidecars->paths[i]) != 0 && errno != ENOENT) {
            if (out_errno) *out_errno = errno;
            if (out_failed_path) *out_failed_path = legacy_sidecars->paths[i];
            return false;
        }
    }
    return true;
}

#ifdef PARDL_POSIX
/* A status file may also name the checkpoint of a hard link. Check
 * mixed-case suffixes using the volume. Without _PC_CASE_SENSITIVE
 * (e.g. stock FTLC 0.5.5), repeat the lookup after status creation. */
static bool status_is_checkpoint(const char *status, const struct stat *output) {
    size_t len = strlen(status);
    if (len <= 6 || len >= PATH_MAX || strcasecmp(status + len - 6, ".pardl")) return false;
    char path[PATH_MAX];
    memcpy(path, status, len - 6);
    path[len - 6] = '\0';
    struct stat stem;
    if (stat(path, &stem) != 0 || stem.st_dev != output->st_dev ||
        stem.st_ino != output->st_ino) return false;
    if (!strcmp(status + len - 6, ".pardl")) return true;
#ifdef _PC_CASE_SENSITIVE
    long sensitive = pathconf(path, _PC_CASE_SENSITIVE);
    if (sensitive >= 0) return !sensitive;
#endif
    memcpy(path + len - 6, ".pardl", 7);
    struct stat a, b;
    return lstat(path, &a) == 0 && lstat(status, &b) == 0 &&
           a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

static bool validate_artifact_paths(const Config *cfg, const char *state_path,
                                    const PathList *legacy_sidecars) {
    const char *paths[] = {cfg->output_path, state_path, cfg->status_path};
    char resolved[3][PATH_MAX];
    struct stat info[3];
    bool exists[3];
    for (int i = 0; i < 3 && paths[i]; ++i) {
        /* Atomic replacement of a sidecar/status symlink would change its
         * meaning on the next run. Only follow symlinks for the output. */
        exists[i] = (i == 0 ? stat(paths[i], &info[i]) : lstat(paths[i], &info[i])) == 0;
        if ((exists[i] ? !S_ISREG(info[i].st_mode) : errno != ENOENT) ||
            !resolve_posix_path(paths[i], resolved[i])) {
            fprintf(stderr, "error: invalid download or metadata path: %s\n", paths[i]);
            return false;
        }
        for (int j = 0; j < i; ++j) {
            if (strcmp(resolved[i], resolved[j]) == 0 ||
                (exists[i] && exists[j] && info[i].st_dev == info[j].st_dev &&
                 info[i].st_ino == info[j].st_ino)) {
                fprintf(stderr, "error: conflicting paths: %s and %s\n", paths[i], paths[j]);
                return false;
            }
        }
    }
    for (size_t n = 0; n < legacy_sidecars->count; ++n) {
        const char *alias = legacy_sidecars->paths[n];
        struct stat st;
        if (lstat(alias, &st) != 0 || !S_ISREG(st.st_mode) ||
            (exists[0] && st.st_dev == info[0].st_dev && st.st_ino == info[0].st_ino) ||
            (cfg->status_path && exists[2] && st.st_dev == info[2].st_dev &&
             st.st_ino == info[2].st_ino)) {
            fprintf(stderr, "error: invalid or conflicting alias checkpoint: %s\n", alias);
            return false;
        }
    }
    if (cfg->status_path && exists[0] && status_is_checkpoint(resolved[2], &info[0])) {
        fprintf(stderr, "error: --status conflicts with an output alias checkpoint\n");
        return false;
    }
    return true;
}
#else
static bool validate_artifact_paths(const Config *cfg, const char *state_path,
                                    const PathList *legacy_sidecars) {
    char syn_err[256];
    if (!check_windows_path_syntax(cfg->output_path, syn_err, sizeof(syn_err))) {
        fprintf(stderr, "error: invalid output path: %s\n", syn_err);
        return false;
    }
    if (!check_windows_path_syntax(state_path, syn_err, sizeof(syn_err))) {
        fprintf(stderr, "error: invalid resume state path: %s\n", syn_err);
        return false;
    }
    if (cfg->status_path && cfg->status_path[0] != '\0' &&
        !check_windows_path_syntax(cfg->status_path, syn_err, sizeof(syn_err))) {
        fprintf(stderr, "error: invalid --status path: %s\n", syn_err);
        return false;
    }

    char out_canon[PATH_MAX * 2];
    char state_canon[PATH_MAX * 2];
    char status_canon[PATH_MAX * 2];
    bool out_trailing = false;
    bool state_trailing = false;
    bool status_trailing = false;

    if (!canonicalize_artifact_path(cfg->output_path, out_canon, sizeof(out_canon), &out_trailing)) {
        fprintf(stderr, "error: cannot resolve or ambiguous output path: %s\n", cfg->output_path);
        return false;
    }
    if (!canonicalize_artifact_path(state_path, state_canon, sizeof(state_canon), &state_trailing)) {
        fprintf(stderr, "error: cannot resolve resume state path: %s\n", state_path);
        return false;
    }
    if (cfg->status_path && cfg->status_path[0] != '\0') {
        if (!canonicalize_artifact_path(cfg->status_path, status_canon, sizeof(status_canon), &status_trailing)) {
            fprintf(stderr, "error: cannot resolve or ambiguous --status path: %s\n", cfg->status_path);
            return false;
        }
    }

    struct stat st;
    if (stat(cfg->output_path, &st) == 0) {
        if (S_ISDIR(st.st_mode)) {
            fprintf(stderr, "error: output path is a directory: %s\n", cfg->output_path);
            return false;
        }
    } else if (errno != ENOENT) {
        fprintf(stderr, "error: cannot inspect output path %s: %s\n",
                cfg->output_path, strerror(errno));
        return false;
    }

    if (stat(state_path, &st) == 0) {
        if (S_ISDIR(st.st_mode)) {
            fprintf(stderr, "error: resume state path is a directory: %s\n", state_path);
            return false;
        }
    } else if (errno != ENOENT) {
        fprintf(stderr, "error: cannot inspect resume state path %s: %s\n",
                state_path, strerror(errno));
        return false;
    }

    if (paths_collide(cfg->output_path, state_path)) {
        fprintf(stderr, "error: output path collides with resume state path\n");
        return false;
    }

    if (legacy_sidecars) {
        for (size_t i = 0; i < legacy_sidecars->count; i++) {
            const char *lp = legacy_sidecars->paths[i];
            if (stat(lp, &st) == 0) {
                if (S_ISDIR(st.st_mode)) {
                    fprintf(stderr, "error: legacy resume state path is a directory: %s\n", lp);
                    return false;
                }
            } else if (errno != ENOENT) {
                fprintf(stderr, "error: cannot inspect legacy resume state path %s: %s\n",
                        lp, strerror(errno));
                return false;
            }
            if (paths_collide(cfg->output_path, lp)) {
                fprintf(stderr, "error: output path collides with legacy resume state path (%s)\n", lp);
                return false;
            }
        }
    }

    if (cfg->status_path && cfg->status_path[0] != '\0') {
        if (stat(cfg->status_path, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                fprintf(stderr, "error: --status path is a directory: %s\n", cfg->status_path);
                return false;
            }
        } else if (errno != ENOENT) {
            fprintf(stderr, "error: cannot inspect --status path %s: %s\n",
                    cfg->status_path, strerror(errno));
            return false;
        }

        if (paths_collide(cfg->status_path, cfg->output_path)) {
            fprintf(stderr, "error: --status path must not match output file path\n");
            return false;
        }
        if (paths_collide(cfg->status_path, state_path)) {
            fprintf(stderr, "error: --status path must not match resume state path (%s)\n",
                    state_path);
            return false;
        }
        /* Reject --status matching caller's literal <output_path>.pardl spelling (e.g. 8.3 alias) */
        size_t olen = strlen(cfg->output_path);
        char *raw_state = (char *)malloc(olen + 16);
        if (!raw_state) {
            fprintf(stderr, "error: out of memory\n");
            return false;
        }
        snprintf(raw_state, olen + 16, "%s.pardl", cfg->output_path);
        bool raw_collide = paths_collide(cfg->status_path, raw_state);
        free(raw_state);
        if (raw_collide) {
            fprintf(stderr, "error: --status path must not match resume state path alias\n");
            return false;
        }
        /* Reject --status matching any discovered legacy 8.3 alias sidecar on disk */
        if (legacy_sidecars) {
            for (size_t i = 0; i < legacy_sidecars->count; i++) {
                if (paths_collide(cfg->status_path, legacy_sidecars->paths[i])) {
                    fprintf(stderr, "error: --status path must not match legacy resume state path (%s)\n",
                            legacy_sidecars->paths[i]);
                    return false;
                }
            }
        }
        /* Reject --status ending with .pardl whose stem resolves to output_path (e.g. --status
         * SOMELO~1.BIN.pardl when output is somelongfilename.bin, even before a sidecar exists).
         * Skip stems ending in '.' or ' ' (unrelated files like "foo.bin..pardl"), and on
         * case-sensitive directories skip non-lowercase ".pardl" suffixes (e.g. ".PARDL")
         * because pardl only ever creates/reads lowercase ".pardl" sidecars there. */
        char status_unfolded[PATH_MAX * 2];
        if (resolve_artifact_path_unfolded(cfg->status_path, status_unfolded,
                                           sizeof(status_unfolded), NULL)) {
            size_t slen = strlen(status_unfolded);
            if (slen > 6 && strcasecmp(status_unfolded + slen - 6, ".pardl") == 0) {
                bool exact_lower_ext = (strcmp(status_unfolded + slen - 6, ".pardl") == 0);
                bool skip_cs_upper_ext = false;
                if (!exact_lower_ext) {
                    const char *st_slash = strrchr(status_unfolded, '/');
                    if (st_slash) {
                        char st_parent[PATH_MAX * 2];
                        size_t plen = (size_t)(st_slash - status_unfolded);
                        if (plen == 2 && isalpha((unsigned char)status_unfolded[0]) &&
                            status_unfolded[1] == ':') {
                            plen = 3;
                        }
                        if (plen > 0 && plen < sizeof(st_parent)) {
                            memcpy(st_parent, status_unfolded, plen);
                            st_parent[plen] = '\0';
                            if (detect_dir_case_sensitive_any(st_parent, NULL) == 1) {
                                skip_cs_upper_ext = true;
                            }
                        }
                    }
                }
                if (!skip_cs_upper_ext) {
                    size_t stem_end = slen - 6;
                    if (stem_end > 0 && status_unfolded[stem_end - 1] != '/' &&
                        status_unfolded[stem_end - 1] != '.' &&
                        status_unfolded[stem_end - 1] != ' ') {
                        status_unfolded[stem_end] = '\0';
                        if (paths_collide(status_unfolded, cfg->output_path)) {
                            fprintf(stderr, "error: --status path must not match an alias of the resume state path\n");
                            return false;
                        }
                    }
                }
            }
        }
    }

    /* Also reject ambiguous trailing dot/space spellings (Win32 silently trims them, which
     * causes sidecar path mismatch like "foo." opening "foo" while sidecar is "foo..pardl"). */
    if (out_trailing) {
        fprintf(stderr, "error: ambiguous Windows output path with trailing dot or space: %s\n",
                cfg->output_path);
        return false;
    }
    if (status_trailing) {
        fprintf(stderr, "error: ambiguous Windows --status path with trailing dot or space: %s\n",
                cfg->status_path);
        return false;
    }

    return true;
}

#endif

/* Defense-in-depth post-lock identity check: once output_path is open and locked on disk,
 * verify that neither state_path nor status_path resolves via OS filesystem aliases
 * (e.g. 8.3 short names, junctions, hard links, or astral case folds) to the same inode. */
static bool verify_locked_output_identity(const Config *cfg, const char *state_path,
                                          const struct stat *out_st) {
    if (!out_st || out_st->st_ino == 0) return true;
    struct stat st;
    if (stat(state_path, &st) == 0 &&
        st.st_dev == out_st->st_dev && st.st_ino == out_st->st_ino) {
        fprintf(stderr, "error: output path collides with resume state path\n");
        return false;
    }
    if (cfg->status_path && cfg->status_path[0] != '\0' &&
        stat(cfg->status_path, &st) == 0 &&
        st.st_dev == out_st->st_dev && st.st_ino == out_st->st_ino) {
        fprintf(stderr, "error: --status path must not match output file path\n");
        return false;
    }
    return true;
}

/* JSON string escaping into a growing buffer */
typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    bool   oom;
} StrBuf;

static void sb_append_raw(StrBuf *sb, const char *s, size_t n) {
    if (sb->oom || n == 0) return;
    if (sb->len + n + 1 > sb->cap) {
        size_t new_cap = sb->cap ? sb->cap * 2 : 512;
        while (new_cap < sb->len + n + 1) new_cap *= 2;
        char *p = (char *)realloc(sb->data, new_cap);
        if (!p) {
            sb->oom = true;
            return;
        }
        sb->data = p;
        sb->cap = new_cap;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append_str(StrBuf *sb, const char *s) {
    sb_append_raw(sb, s, strlen(s));
}

static void sb_append_json_str(StrBuf *sb, const char *s) {
    sb_append_raw(sb, "\"", 1);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            switch (c) {
                case '"':  sb_append_raw(sb, "\\\"", 2); break;
                case '\\': sb_append_raw(sb, "\\\\", 2); break;
                case '\b': sb_append_raw(sb, "\\b", 2);  break;
                case '\f': sb_append_raw(sb, "\\f", 2);  break;
                case '\n': sb_append_raw(sb, "\\n", 2);  break;
                case '\r': sb_append_raw(sb, "\\r", 2);  break;
                case '\t': sb_append_raw(sb, "\\t", 2);  break;
                default:
                    if (c < 0x20) {
                        char esc[8];
                        snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)c);
                        sb_append_raw(sb, esc, 6);
                    } else {
                        char ch = (char)c;
                        sb_append_raw(sb, &ch, 1);
                    }
                    break;
            }
        }
    }
    sb_append_raw(sb, "\"", 1);
}

static bool write_status_json(const Config *cfg, int64_t total_bytes, int64_t downloaded_bytes,
                              int64_t speed_bps, int active_streams, bool done, int *out_errno) {
    if (out_errno) *out_errno = 0;
    if (!cfg->status_path || cfg->status_path[0] == '\0') return true;

    StrBuf sb = {0};
    sb_append_str(&sb, "{\n  \"url\": ");
    sb_append_json_str(&sb, cfg->url);
    sb_append_str(&sb, ",\n  \"output\": ");
    sb_append_json_str(&sb, cfg->output_path);

    char tail[256];
    int tn = snprintf(tail, sizeof(tail),
                      ",\n  \"total_bytes\": %" PRId64
                      ",\n  \"downloaded_bytes\": %" PRId64
                      ",\n  \"approx_speed_bps\": %" PRId64
                      ",\n  \"active_streams\": %d"
                      ",\n  \"done\": %s\n}\n",
                      total_bytes, downloaded_bytes, speed_bps, active_streams,
                      done ? "true" : "false");
    if (tn < 0 || (size_t)tn >= sizeof(tail)) {
        free(sb.data);
        if (out_errno) *out_errno = EINVAL;
        return false;
    }
    sb_append_raw(&sb, tail, (size_t)tn);
    if (sb.oom) {
        free(sb.data);
        if (out_errno) *out_errno = ENOMEM;
        return false;
    }

    size_t tmp_cap = strlen(cfg->status_path) + 64;
    char *tmp_path = (char *)malloc(tmp_cap);
    if (!tmp_path) {
        free(sb.data);
        if (out_errno) *out_errno = ENOMEM;
        return false;
    }

    int fd = open_unique_temp(cfg->status_path, tmp_path, tmp_cap);
    if (fd < 0) {
        int saved = errno;
        free(tmp_path);
        free(sb.data);
        if (out_errno) *out_errno = saved;
        return false;
    }

    bool ok = write_all_fd(fd, (const uint8_t *)sb.data, sb.len);
    int saved = ok ? 0 : errno;
    if (close(fd) != 0 && ok) {
        ok = false;
        saved = errno;
    }
    free(sb.data);

    if (ok) {
        if (rename(tmp_path, cfg->status_path) != 0) {
            saved = errno;
            ok = false;
            unlink(tmp_path);
        }
    } else {
        unlink(tmp_path);
    }

    free(tmp_path);
    if (!ok && out_errno) *out_errno = saved;
    return ok;
}

/* Atomically write and fsync binary resume state sidecar so valid checkpoints are preserved on failure.
 * Uses V2 when validators fit fixed V2 slots (<256 / <128), and V3 for variable-length validators
 * up to VALIDATOR_MAX_LEN so strong validators are never silently truncated. */
static bool save_state_file_atomic(const char *state_path, int64_t total_bytes,
                                   const char *etag, const char *last_modified,
                                   const Chunk *chunks, size_t num_chunks,
                                   int *out_errno) {
    if (out_errno) *out_errno = 0;
    if (!state_path || !chunks || num_chunks == 0 || num_chunks > MAX_CHUNKS) {
        if (out_errno) *out_errno = EINVAL;
        return false;
    }

    size_t etag_len = (etag && etag[0] != '\0') ? strlen(etag) : 0;
    size_t lm_len = (last_modified && last_modified[0] != '\0') ? strlen(last_modified) : 0;
    if (etag_len > VALIDATOR_MAX_LEN || lm_len > VALIDATOR_MAX_LEN) {
        if (out_errno) *out_errno = EINVAL;
        return false;
    }

    bool use_v3 = (etag_len >= ETAG_MAX_LEN || lm_len >= LAST_MOD_MAX_LEN);
    size_t chunks_bytes = num_chunks * sizeof(StateChunk);
    size_t header_bytes = use_v3 ? (sizeof(StateHeaderV3) + etag_len + lm_len) : sizeof(StateHeaderV2);
    size_t total_len = header_bytes + chunks_bytes;
    uint8_t *buf = (uint8_t *)malloc(total_len);
    if (!buf) {
        if (out_errno) *out_errno = ENOMEM;
        return false;
    }

    if (!use_v3) {
        StateHeaderV2 hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = PARDL_STATE_MAGIC;
        hdr.version = PARDL_STATE_VERSION_2;
        hdr.num_chunks = (uint32_t)num_chunks;
        hdr.total_bytes = total_bytes;
        if (etag_len > 0) memcpy(hdr.etag, etag, etag_len);
        if (lm_len > 0) memcpy(hdr.last_modified, last_modified, lm_len);
        memcpy(buf, &hdr, sizeof(hdr));
    } else {
        StateHeaderV3 hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = PARDL_STATE_MAGIC;
        hdr.version = PARDL_STATE_VERSION_3;
        hdr.num_chunks = (uint32_t)num_chunks;
        hdr.total_bytes = total_bytes;
        hdr.etag_len = (uint32_t)etag_len;
        hdr.last_modified_len = (uint32_t)lm_len;
        memcpy(buf, &hdr, sizeof(hdr));
        if (etag_len > 0) memcpy(buf + sizeof(hdr), etag, etag_len);
        if (lm_len > 0) memcpy(buf + sizeof(hdr) + etag_len, last_modified, lm_len);
    }

    uint8_t *chunk_out = buf + header_bytes;
    for (size_t i = 0; i < num_chunks; i++) {
        StateChunk rec;
        rec.start = chunks[i].start;
        rec.end = chunks[i].end;
        rec.cursor = atomic_load(&chunks[i].cursor);
        memcpy(chunk_out + i * sizeof(StateChunk), &rec, sizeof(StateChunk));
    }

    size_t tmp_cap = strlen(state_path) + 64;
    char *tmp_path = (char *)malloc(tmp_cap);
    if (!tmp_path) {
        free(buf);
        if (out_errno) *out_errno = ENOMEM;
        return false;
    }

    int fd = open_unique_temp(state_path, tmp_path, tmp_cap);
    if (fd < 0) {
        int saved = errno;
        free(tmp_path);
        free(buf);
        if (out_errno) *out_errno = saved;
        return false;
    }

    bool ok = write_all_fd(fd, buf, total_len);
    int saved = ok ? 0 : errno;
    if (ok && fsync(fd) != 0) {
        /* Ignore EINVAL/ENOSYS on filesystems that don't support fsync on regular files */
        if (errno != EINVAL && errno != ENOSYS) {
            ok = false;
            saved = errno;
        }
    }
    if (close(fd) != 0 && ok) {
        ok = false;
        saved = errno;
    }
    free(buf);

    if (ok) {
        if (rename(tmp_path, state_path) != 0) {
            saved = errno;
            ok = false;
            unlink(tmp_path);
        }
    } else {
        unlink(tmp_path);
    }

    free(tmp_path);
    if (!ok && out_errno) *out_errno = saved;
    return ok;
}

static bool save_ctx_state(DownloadCtx *ctx, int *out_errno) {
    char *etag_copy = NULL;
    char *lm_copy = NULL;
    bool oom = false;
    pthread_mutex_lock(&ctx->val_mu);
    if (ctx->etag && ctx->etag[0] != '\0') {
        etag_copy = strdup(ctx->etag);
        if (!etag_copy) oom = true;
    }
    if (!oom && ctx->last_modified && ctx->last_modified[0] != '\0') {
        lm_copy = strdup(ctx->last_modified);
        if (!lm_copy) oom = true;
    }
    pthread_mutex_unlock(&ctx->val_mu);
    if (oom) {
        free(etag_copy);
        free(lm_copy);
        if (out_errno) *out_errno = ENOMEM;
        return false;
    }
    bool ok = save_state_file_atomic(ctx->state_path,
                                     atomic_load(&ctx->total_bytes),
                                     etag_copy,
                                     lm_copy,
                                     ctx->chunks,
                                     ctx->num_chunks,
                                     out_errno);
    free(etag_copy);
    free(lm_copy);
    return ok;
}

static StateLoadResult load_state_file(const char *state_path, int64_t expected_total,
                                       int64_t file_size, const char *remote_etag,
                                       const char *remote_last_mod,
                                       Chunk **out_chunks, size_t *out_count,
                                       int64_t *out_done_bytes, int *out_errno) {
    if (out_errno) *out_errno = 0;

    int fd = open_cloexec(state_path, O_RDONLY, 0);
    if (fd < 0) {
        int saved = errno;
        if (out_errno) *out_errno = saved;
        return (saved == ENOENT) ? STATE_LOAD_MISSING : STATE_LOAD_UNREADABLE;
    }

    StateHeaderV1 base;
    if (!read_all_fd(fd, (uint8_t *)&base, sizeof(base))) {
        int saved = errno;
        close(fd);
        if (saved != 0) {
            if (out_errno) *out_errno = saved;
            return STATE_LOAD_UNREADABLE;
        }
        return STATE_LOAD_STALE;
    }

    if (base.magic != PARDL_STATE_MAGIC ||
        (base.version != PARDL_STATE_VERSION_1 &&
         base.version != PARDL_STATE_VERSION_2 &&
         base.version != PARDL_STATE_VERSION_3) ||
        base.total_bytes != expected_total ||
        base.num_chunks == 0 ||
        base.num_chunks > MAX_CHUNKS) {
        close(fd);
        return STATE_LOAD_STALE;
    }

    char *saved_etag = NULL;
    char *saved_last_mod = NULL;
    if (base.version == PARDL_STATE_VERSION_2) {
        uint8_t extra[sizeof(StateHeaderV2) - sizeof(StateHeaderV1)];
        if (!read_all_fd(fd, extra, sizeof(extra))) {
            int saved = errno;
            close(fd);
            if (saved != 0) {
                if (out_errno) *out_errno = saved;
                return STATE_LOAD_UNREADABLE;
            }
            return STATE_LOAD_STALE;
        }
        StateHeaderV2 full;
        memcpy(&full, &base, sizeof(base));
        memcpy(((uint8_t *)&full) + sizeof(base), extra, sizeof(extra));
        full.etag[sizeof(full.etag) - 1] = '\0';
        full.last_modified[sizeof(full.last_modified) - 1] = '\0';
        if ((full.etag[0] != '\0' && !replace_strdup(&saved_etag, full.etag)) ||
            (full.last_modified[0] != '\0' && !replace_strdup(&saved_last_mod, full.last_modified))) {
            free(saved_etag);
            free(saved_last_mod);
            close(fd);
            if (out_errno) *out_errno = ENOMEM;
            return STATE_LOAD_UNREADABLE;
        }
    } else if (base.version == PARDL_STATE_VERSION_3) {
        uint8_t extra[sizeof(StateHeaderV3) - sizeof(StateHeaderV1)];
        if (!read_all_fd(fd, extra, sizeof(extra))) {
            int saved = errno;
            close(fd);
            if (saved != 0) {
                if (out_errno) *out_errno = saved;
                return STATE_LOAD_UNREADABLE;
            }
            return STATE_LOAD_STALE;
        }
        StateHeaderV3 full;
        memcpy(&full, &base, sizeof(base));
        memcpy(((uint8_t *)&full) + sizeof(base), extra, sizeof(extra));
        if (full.etag_len > VALIDATOR_MAX_LEN || full.last_modified_len > VALIDATOR_MAX_LEN) {
            close(fd);
            return STATE_LOAD_STALE;
        }
        if (full.etag_len > 0) {
            saved_etag = (char *)malloc((size_t)full.etag_len + 1);
            if (!saved_etag) {
                close(fd);
                if (out_errno) *out_errno = ENOMEM;
                return STATE_LOAD_UNREADABLE;
            }
            if (!read_all_fd(fd, (uint8_t *)saved_etag, (size_t)full.etag_len)) {
                int saved = errno;
                free(saved_etag);
                close(fd);
                if (saved != 0) {
                    if (out_errno) *out_errno = saved;
                    return STATE_LOAD_UNREADABLE;
                }
                return STATE_LOAD_STALE;
            }
            saved_etag[full.etag_len] = '\0';
            if (memchr(saved_etag, '\0', (size_t)full.etag_len) != NULL) {
                free(saved_etag);
                close(fd);
                return STATE_LOAD_STALE;
            }
        }
        if (full.last_modified_len > 0) {
            saved_last_mod = (char *)malloc((size_t)full.last_modified_len + 1);
            if (!saved_last_mod) {
                free(saved_etag);
                close(fd);
                if (out_errno) *out_errno = ENOMEM;
                return STATE_LOAD_UNREADABLE;
            }
            if (!read_all_fd(fd, (uint8_t *)saved_last_mod, (size_t)full.last_modified_len)) {
                int saved = errno;
                free(saved_etag);
                free(saved_last_mod);
                close(fd);
                if (saved != 0) {
                    if (out_errno) *out_errno = saved;
                    return STATE_LOAD_UNREADABLE;
                }
                return STATE_LOAD_STALE;
            }
            saved_last_mod[full.last_modified_len] = '\0';
            if (memchr(saved_last_mod, '\0', (size_t)full.last_modified_len) != NULL) {
                free(saved_etag);
                free(saved_last_mod);
                close(fd);
                return STATE_LOAD_STALE;
            }
        }
    }

    if (base.version >= PARDL_STATE_VERSION_2) {
        /* Reject resume if EITHER saved validator disappeared or changed despite identical size */
        if (saved_etag && saved_etag[0] != '\0') {
            if (!remote_etag || remote_etag[0] == '\0' || strcmp(saved_etag, remote_etag) != 0) {
                free(saved_etag);
                free(saved_last_mod);
                close(fd);
                return STATE_LOAD_STALE;
            }
        }
        if (saved_last_mod && saved_last_mod[0] != '\0') {
            if (!remote_last_mod || remote_last_mod[0] == '\0' ||
                strcmp(saved_last_mod, remote_last_mod) != 0) {
                free(saved_etag);
                free(saved_last_mod);
                close(fd);
                return STATE_LOAD_STALE;
            }
        }
    }
    free(saved_etag);
    free(saved_last_mod);

    size_t need = (size_t)base.num_chunks * sizeof(StateChunk);
    uint8_t *raw = (uint8_t *)malloc(need);
    Chunk *chunks = (Chunk *)calloc((size_t)base.num_chunks, sizeof(Chunk));
    if (!raw || !chunks) {
        free(raw);
        free(chunks);
        close(fd);
        if (out_errno) *out_errno = ENOMEM;
        return STATE_LOAD_UNREADABLE;
    }

    if (!read_all_fd(fd, raw, need)) {
        int saved = errno;
        free(raw);
        free(chunks);
        close(fd);
        if (saved != 0) {
            if (out_errno) *out_errno = saved;
            return STATE_LOAD_UNREADABLE;
        }
        return STATE_LOAD_STALE;
    }
    close(fd);

    /* Validate chunks form a contiguous partition of [0, expected_total) */
    int64_t expected_pos = 0;
    int64_t done_bytes = 0;
    for (size_t i = 0; i < (size_t)base.num_chunks; i++) {
        StateChunk rec;
        memcpy(&rec, raw + i * sizeof(StateChunk), sizeof(StateChunk));
        int64_t s = rec.start;
        int64_t e = rec.end;
        int64_t c = rec.cursor;
        if (s != expected_pos || e < s || e >= expected_total || c < s || c > e + 1) {
            free(raw);
            free(chunks);
            return STATE_LOAD_STALE;
        }
        /* Clamp cursor if the output file was externally truncated */
        if (c > file_size) {
            c = file_size > s ? file_size : s;
        }
        chunks[i].start = s;
        chunks[i].end = e;
        atomic_init(&chunks[i].cursor, c);
        done_bytes += (c - s);
        expected_pos = e + 1;
    }
    free(raw);

    if (expected_pos != expected_total) {
        free(chunks);
        return STATE_LOAD_STALE;
    }

    *out_chunks = chunks;
    *out_count = (size_t)base.num_chunks;
    *out_done_bytes = done_bytes;
    return STATE_LOAD_OK;
}

typedef enum {
    REAP_ALREADY_CLEAR = 0,
    REAP_REAPED,
    REAP_STILL_RUNNING,
    REAP_ECHILD,
    REAP_ERROR,
} ReapAttemptResult;

/* Single non-blocking reap attempt; preserves *pid_slot ownership on REAP_STILL_RUNNING / REAP_ERROR. */
static ReapAttemptResult try_reap_pid_once(pthread_mutex_t *mu, pid_t *pid_slot,
                                           bool send_kill, int *out_status) {
    int st = 0;
    pthread_mutex_lock(mu);
    pid_t p = *pid_slot;
    if (p <= 0) {
        pthread_mutex_unlock(mu);
        return REAP_ALREADY_CLEAR;
    }
    if (send_kill) {
        kill(p, SIGKILL);
    }
    pid_t r = waitpid(p, &st, WNOHANG);
    if (r == p) {
        *pid_slot = 0;
        pthread_mutex_unlock(mu);
        if (out_status) *out_status = st;
        return REAP_REAPED;
    }
    if (r == 0 || (r < 0 && errno == EINTR)) {
        pthread_mutex_unlock(mu);
        return REAP_STILL_RUNNING;
    }
    if (r < 0 && errno == ECHILD) {
        *pid_slot = 0;
        pthread_mutex_unlock(mu);
        return REAP_ECHILD;
    }
    /* Unexpected waitpid failure: retain *pid_slot ownership for later retries */
    pthread_mutex_unlock(mu);
    return REAP_ERROR;
}

/* Reap a child process while retaining PID ownership until waitpid resolves. */
static bool reap_child_supervised(pthread_mutex_t *mu, pid_t *pid_slot,
                                  bool force_kill, int64_t grace_ms,
                                  int *out_status) {
    int st = 0;
    bool reaped = false;
    int64_t deadline = now_ms() + grace_ms;
    bool kill_sent = false;
    bool pending_kill = force_kill;
    int err_retries = 0;

    for (;;) {
        bool want_kill = pending_kill;
        pending_kill = false;
        if (!kill_sent && (now_ms() >= deadline || atomic_load(&g_abort))) {
            want_kill = true;
        }
        if (want_kill) kill_sent = true;

        ReapAttemptResult rr = try_reap_pid_once(mu, pid_slot, want_kill, &st);
        if (rr == REAP_REAPED) {
            reaped = true;
            break;
        }
        if (rr == REAP_ALREADY_CLEAR || rr == REAP_ECHILD) {
            break;
        }
        if (rr == REAP_ERROR) {
            err_retries++;
            if (err_retries >= 5) {
                /* Retain unresolved *pid_slot > 0 so caller/process retains ownership and retries */
                break;
            }
            pending_kill = true;
            struct timespec ts = {0, 20 * 1000000L}; /* 20 ms */
            nanosleep(&ts, NULL);
            continue;
        }
        struct timespec ts = {0, 10 * 1000000L}; /* 10 ms */
        nanosleep(&ts, NULL);
    }

    if (out_status) *out_status = st;
    return reaped;
}

/* Process-lifetime registry for any child PID or Worker pool whose waitpid failed exceptionally.
 * Uses preallocated static fallback slots so OOM during retention never drops retry tracking,
 * and guarantees we NEVER free a Worker or destroy its pid_mu while a child PID remains unresolved. */
enum {
    STATIC_RETAINED_PIDS  = 64,
    STATIC_RETAINED_POOLS = 8,
};

typedef struct RetainedPidNode {
    pthread_mutex_t         mu;
    struct RetainedPidNode *next;
    pid_t                   pid;
} RetainedPidNode;

typedef struct RetainedPoolNode {
    Worker                  *workers;
    struct RetainedPoolNode *next;
    int                      count;
} RetainedPoolNode;

static pthread_mutex_t   g_retained_mu = PTHREAD_MUTEX_INITIALIZER;
static pid_t             g_static_retained_pids[STATIC_RETAINED_PIDS];
static RetainedPoolNode  g_static_retained_pools[STATIC_RETAINED_POOLS];
static RetainedPidNode  *g_retained_pids = NULL;
static RetainedPoolNode *g_retained_pools = NULL;

static void retain_unresolved_pid(pid_t pid) {
    if (pid <= 0) return;

    /* Prefer lock-protected static slot so OOM never drops retry tracking */
    pthread_mutex_lock(&g_retained_mu);
    for (int i = 0; i < STATIC_RETAINED_PIDS; i++) {
        if (g_static_retained_pids[i] <= 0) {
            g_static_retained_pids[i] = pid;
            pthread_mutex_unlock(&g_retained_mu);
            return;
        }
    }
    pthread_mutex_unlock(&g_retained_mu);

    RetainedPidNode *node = (RetainedPidNode *)calloc(1, sizeof(RetainedPidNode));
    if (node) {
        if (pthread_mutex_init(&node->mu, NULL) == 0) {
            node->pid = pid;
            pthread_mutex_lock(&g_retained_mu);
            node->next = g_retained_pids;
            g_retained_pids = node;
            pthread_mutex_unlock(&g_retained_mu);
            return;
        }
        free(node);
    }

    /* Static table full AND heap allocation failed: make a final direct synchronous effort */
    pthread_mutex_t tmp_mu = PTHREAD_MUTEX_INITIALIZER;
    pid_t slot = pid;
    reap_child_supervised(&tmp_mu, &slot, true, 1000, NULL);
    pthread_mutex_destroy(&tmp_mu);
}

static bool retry_single_pid_locked(pid_t *pid_slot, bool final_pass) {
    pid_t p = *pid_slot;
    if (p <= 0) return true;
    int attempts = final_pass ? 10 : 1;
    for (int a = 0; a < attempts; a++) {
        kill(p, SIGKILL);
        int st = 0;
        pid_t r = waitpid(p, &st, WNOHANG);
        if (r == p || (r < 0 && errno == ECHILD)) {
            *pid_slot = 0;
            return true;
        }
        if (a + 1 < attempts) {
            struct timespec ts = {0, 20 * 1000000L};
            nanosleep(&ts, NULL);
        }
    }
    return false;
}

static bool retry_pool_entry(Worker *workers, int count, bool final_pass) {
    bool all_clear = true;
    for (int i = 0; i < count; i++) {
        if (final_pass) {
            reap_child_supervised(&workers[i].pid_mu, &workers[i].child_pid, true, 1000, NULL);
        } else {
            try_reap_pid_once(&workers[i].pid_mu, &workers[i].child_pid, true, NULL);
        }
        pthread_mutex_lock(&workers[i].pid_mu);
        if (workers[i].child_pid > 0) all_clear = false;
        pthread_mutex_unlock(&workers[i].pid_mu);
    }
    if (all_clear) {
        for (int i = 0; i < count; i++) {
            pthread_mutex_destroy(&workers[i].pid_mu);
        }
        free(workers);
    }
    return all_clear;
}

/* Retry reaping all retained standalone PIDs and worker pools; frees entries once fully resolved. */
static void retry_retained_children(bool final_pass) {
    pthread_mutex_lock(&g_retained_mu);

    for (int i = 0; i < STATIC_RETAINED_PIDS; i++) {
        if (g_static_retained_pids[i] > 0) {
            retry_single_pid_locked(&g_static_retained_pids[i], final_pass);
        }
    }

    RetainedPidNode **pp = &g_retained_pids;
    while (*pp) {
        RetainedPidNode *cur = *pp;
        bool resolved = false;
        if (final_pass) {
            reap_child_supervised(&cur->mu, &cur->pid, true, 1000, NULL);
            pthread_mutex_lock(&cur->mu);
            resolved = (cur->pid <= 0);
            pthread_mutex_unlock(&cur->mu);
        } else {
            ReapAttemptResult rr = try_reap_pid_once(&cur->mu, &cur->pid, true, NULL);
            resolved = (rr == REAP_ALREADY_CLEAR || rr == REAP_REAPED || rr == REAP_ECHILD);
        }
        if (resolved) {
            *pp = cur->next;
            pthread_mutex_destroy(&cur->mu);
            free(cur);
        } else {
            pp = &cur->next;
        }
    }

    for (int i = 0; i < STATIC_RETAINED_POOLS; i++) {
        if (g_static_retained_pools[i].workers != NULL) {
            if (retry_pool_entry(g_static_retained_pools[i].workers,
                                 g_static_retained_pools[i].count, final_pass)) {
                g_static_retained_pools[i].workers = NULL;
                g_static_retained_pools[i].count = 0;
            }
        }
    }

    RetainedPoolNode **pl = &g_retained_pools;
    while (*pl) {
        RetainedPoolNode *cur = *pl;
        if (retry_pool_entry(cur->workers, cur->count, final_pass)) {
            *pl = cur->next;
            free(cur);
        } else {
            pl = &cur->next;
        }
    }

    pthread_mutex_unlock(&g_retained_mu);
}

/* Reap any unresolved worker children after pthread_join; only destroy mutexes and free workers
 * once every worker's child_pid == 0. Otherwise retain ownership in static/dynamic registry. */
static bool reclaim_workers(Worker *workers, int initialized_count) {
    if (!workers || initialized_count <= 0) {
        free(workers);
        return true;
    }
    bool all_clear = true;
    for (int i = 0; i < initialized_count; i++) {
        pthread_mutex_lock(&workers[i].pid_mu);
        bool has_pid = (workers[i].child_pid > 0);
        pthread_mutex_unlock(&workers[i].pid_mu);
        if (has_pid) {
            reap_child_supervised(&workers[i].pid_mu, &workers[i].child_pid, true, 2000, NULL);
            pthread_mutex_lock(&workers[i].pid_mu);
            if (workers[i].child_pid > 0) all_clear = false;
            pthread_mutex_unlock(&workers[i].pid_mu);
        }
    }
    if (all_clear) {
        for (int i = 0; i < initialized_count; i++) {
            pthread_mutex_destroy(&workers[i].pid_mu);
        }
        free(workers);
        return true;
    }

    /* Retain ownership in static pool registry first (cannot fail on OOM) */
    pthread_mutex_lock(&g_retained_mu);
    for (int i = 0; i < STATIC_RETAINED_POOLS; i++) {
        if (g_static_retained_pools[i].workers == NULL) {
            g_static_retained_pools[i].workers = workers;
            g_static_retained_pools[i].count = initialized_count;
            pthread_mutex_unlock(&g_retained_mu);
            return false;
        }
    }
    pthread_mutex_unlock(&g_retained_mu);

    RetainedPoolNode *node = (RetainedPoolNode *)calloc(1, sizeof(RetainedPoolNode));
    if (node) {
        node->workers = workers;
        node->count = initialized_count;
        pthread_mutex_lock(&g_retained_mu);
        node->next = g_retained_pools;
        g_retained_pools = node;
        pthread_mutex_unlock(&g_retained_mu);
    } else {
        /* Fallback: transfer each unresolved PID into static PID retention table while leaving
         * workers array intentionally leaked (never destroying active pid_mu). */
        for (int i = 0; i < initialized_count; i++) {
            pthread_mutex_lock(&workers[i].pid_mu);
            pid_t p = workers[i].child_pid;
            pthread_mutex_unlock(&workers[i].pid_mu);
            if (p > 0) retain_unresolved_pid(p);
        }
    }
    return false;
}

static bool reap_standalone_child(pid_t pid, bool force_kill, int64_t grace_ms, int *out_status) {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pid_t slot = pid;
    bool ok = reap_child_supervised(&mu, &slot, force_kill, grace_ms, out_status);
    pthread_mutex_destroy(&mu);
    if (slot > 0) {
        retain_unresolved_pid(slot);
    }
    return ok;
}

#ifdef PARDL_POSIX
/* ftruncate can extend a file with holes directly on Linux and macOS. */
static bool try_set_sparse_flag(const char *path) {
    (void)path;
    return true;
}
#else
/* Try setting NTFS sparse flag via built-in fsutil.exe so ftruncate + high-offset pwrite
 * avoids synchronous VDL zero-filling on huge files. Returns true on NTFS, false on exFAT/FAT32. */
static bool try_set_sparse_flag(const char *path) {
    int nul_fd = open_cloexec(NULL_DEVICE, O_WRONLY, 0);
    if (nul_fd < 0) return false;

    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0) {
        close(nul_fd);
        return false;
    }

    bool fa_ok =
        posix_spawn_file_actions_adddup2(&fa, nul_fd, STDOUT_FILENO) == 0 &&
        posix_spawn_file_actions_adddup2(&fa, nul_fd, STDERR_FILENO) == 0 &&
        posix_spawn_file_actions_addclose(&fa, nul_fd) == 0;
    if (!fa_ok) {
        posix_spawn_file_actions_destroy(&fa);
        close(nul_fd);
        return false;
    }

    char *argv[] = {(char *)"fsutil.exe", (char *)"sparse", (char *)"setflag", (char *)path, NULL};
    pid_t pid = 0;
    pthread_rwlock_rdlock(&g_spawn_rwlock);
    int rc = posix_spawnp(&pid, "fsutil.exe", &fa, NULL, argv, environ);
    pthread_rwlock_unlock(&g_spawn_rwlock);

    posix_spawn_file_actions_destroy(&fa);
    close(nul_fd);

    if (rc != 0 || pid <= 0) return false;
    int st = 0;
    if (!reap_standalone_child(pid, false, 5000, &st)) return false;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

#endif

/* Parse curl major.minor[.patch] from `curl -q -V` first line ("curl X.Y.Z ..."). */
static bool parse_curl_version_str(const char *out, int *out_maj, int *out_min, int *out_pat) {
    if (!out) return false;
    const char *p = out;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (strncasecmp(p, "curl ", 5) != 0) return false;
    p += 5;
    while (*p == ' ' || *p == '\t') p++;
    if (!isdigit((unsigned char)*p)) return false;

    int parts[3] = {0, 0, 0};
    for (int idx = 0; idx < 3; idx++) {
        if (!isdigit((unsigned char)*p)) {
            if (idx < 2) return false;
            break;
        }
        int val = 0;
        int digits = 0;
        while (isdigit((unsigned char)*p) && digits < 6) {
            val = val * 10 + (*p - '0');
            p++;
            digits++;
        }
        parts[idx] = val;
        if (idx < 2) {
            if (*p != '.') {
                if (idx == 0) return false;
                break;
            }
            p++;
        }
    }
    *out_maj = parts[0];
    *out_min = parts[1];
    *out_pat = parts[2];
    return true;
}

/* Verify installed curl is >= 8.10.0 (required for `-D %` stderr header dumping). */
static bool check_curl_version(void) {
    int out_pfd[2] = {-1, -1};
    int nul_fd = -1;

    pthread_rwlock_wrlock(&g_spawn_rwlock);
    bool prep_ok = (pipe(out_pfd) == 0) &&
                   (fcntl(out_pfd[0], F_SETFD, FD_CLOEXEC) == 0) &&
                   (fcntl(out_pfd[1], F_SETFD, FD_CLOEXEC) == 0);
    if (prep_ok) {
        nul_fd = open(NULL_DEVICE, O_WRONLY, 0);
        if (nul_fd < 0 || fcntl(nul_fd, F_SETFD, FD_CLOEXEC) != 0) {
            prep_ok = false;
        }
    }
    int saved_errno = prep_ok ? 0 : errno;
    if (!prep_ok) {
        if (out_pfd[0] >= 0) close(out_pfd[0]);
        if (out_pfd[1] >= 0) close(out_pfd[1]);
        if (nul_fd >= 0) close(nul_fd);
    }
    pthread_rwlock_unlock(&g_spawn_rwlock);
    if (!prep_ok) {
        fprintf(stderr, "error: failed to prepare curl version check: %s\n", strerror(saved_errno));
        return false;
    }

    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0) {
        saved_errno = errno;
        close(out_pfd[0]);
        close(out_pfd[1]);
        close(nul_fd);
        fprintf(stderr, "error: failed to prepare curl version check: %s\n", strerror(saved_errno));
        return false;
    }

    bool fa_ok =
        posix_spawn_file_actions_adddup2(&fa, out_pfd[1], STDOUT_FILENO) == 0 &&
        posix_spawn_file_actions_adddup2(&fa, nul_fd, STDERR_FILENO) == 0 &&
        posix_spawn_file_actions_addclose(&fa, out_pfd[0]) == 0 &&
        posix_spawn_file_actions_addclose(&fa, out_pfd[1]) == 0 &&
        posix_spawn_file_actions_addclose(&fa, nul_fd) == 0;
    if (!fa_ok) {
        saved_errno = errno;
        posix_spawn_file_actions_destroy(&fa);
        close(out_pfd[0]);
        close(out_pfd[1]);
        close(nul_fd);
        fprintf(stderr, "error: failed to prepare curl version check: %s\n", strerror(saved_errno));
        return false;
    }

    char *argv[] = {(char *)CURL_PROGRAM, (char *)"-q", (char *)"-V", NULL};
    pid_t pid = 0;
    pthread_rwlock_rdlock(&g_spawn_rwlock);
    int rc = posix_spawnp(&pid, CURL_PROGRAM, &fa, NULL, argv, environ);
    pthread_rwlock_unlock(&g_spawn_rwlock);

    posix_spawn_file_actions_destroy(&fa);
    close(out_pfd[1]);
    close(nul_fd);

    if (rc != 0 || pid <= 0) {
        close(out_pfd[0]);
        fprintf(stderr,
                "error: cannot run curl (%s); pardl requires curl >= %d.%d.%d in PATH\n",
                strerror(rc != 0 ? rc : ENOENT), MIN_CURL_MAJOR, MIN_CURL_MINOR, MIN_CURL_PATCH);
        return false;
    }

    char vbuf[1024];
    size_t have = 0;
    bool eof_hit = false;
    int64_t deadline = now_ms() + 5000;
    while (now_ms() < deadline) {
        struct pollfd pfd = { .fd = out_pfd[0], .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, POLL_STEP_MS);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
            char scratch[512];
            ssize_t n = read(out_pfd[0], scratch, sizeof(scratch));
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) {
                eof_hit = true;
                break;
            }
            if (have < sizeof(vbuf) - 1) {
                size_t take = (size_t)n;
                if (take > (sizeof(vbuf) - 1) - have) take = (sizeof(vbuf) - 1) - have;
                memcpy(vbuf + have, scratch, take);
                have += take;
            }
        }
    }
    vbuf[have] = '\0';
    close(out_pfd[0]);

    int st = 0;
    bool reaped = reap_standalone_child(pid, !eof_hit, 2000, &st);
    if (!reaped || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr,
                "error: curl -q -V failed; pardl requires curl >= %d.%d.%d in PATH\n",
                MIN_CURL_MAJOR, MIN_CURL_MINOR, MIN_CURL_PATCH);
        return false;
    }

    int maj = 0, min = 0, pat = 0;
    if (!parse_curl_version_str(vbuf, &maj, &min, &pat)) {
        fprintf(stderr,
                "error: could not parse curl version output; pardl requires curl >= %d.%d.%d\n",
                MIN_CURL_MAJOR, MIN_CURL_MINOR, MIN_CURL_PATCH);
        return false;
    }
    bool ok = (maj > MIN_CURL_MAJOR) ||
              (maj == MIN_CURL_MAJOR && min > MIN_CURL_MINOR) ||
              (maj == MIN_CURL_MAJOR && min == MIN_CURL_MINOR && pat >= MIN_CURL_PATCH);
    if (!ok) {
        fprintf(stderr,
                "error: curl %d.%d.%d is unsupported; pardl requires curl >= %d.%d.%d "
                "(required for -D %% header pipe isolation)\n",
                maj, min, pat, MIN_CURL_MAJOR, MIN_CURL_MINOR, MIN_CURL_PATCH);
        return false;
    }
    return true;
}

/* Spawn curl with separate stdout (body/metadata) and stderr (headers via -D %) pipes.
 * Uses rwlock: exclusive wrlock during pipe+FD_CLOEXEC setup, shared rdlock during posix_spawnp. */
static bool spawn_curl_dual(char *const argv[], pid_t *out_pid,
                            int *out_body_fd, int *out_hdr_fd) {
    *out_pid = 0;
    *out_body_fd = -1;
    *out_hdr_fd = -1;

    int body_pfd[2] = {-1, -1};
    int hdr_pfd[2] = {-1, -1};

    pthread_rwlock_wrlock(&g_spawn_rwlock);
    bool pipe_ok = (pipe(body_pfd) == 0) &&
                   (pipe(hdr_pfd) == 0) &&
                   (fcntl(body_pfd[0], F_SETFD, FD_CLOEXEC) == 0) &&
                   (fcntl(body_pfd[1], F_SETFD, FD_CLOEXEC) == 0) &&
                   (fcntl(hdr_pfd[0], F_SETFD, FD_CLOEXEC) == 0) &&
                   (fcntl(hdr_pfd[1], F_SETFD, FD_CLOEXEC) == 0);
    int saved_errno = pipe_ok ? 0 : errno;
    if (!pipe_ok) {
        if (body_pfd[0] >= 0) close(body_pfd[0]);
        if (body_pfd[1] >= 0) close(body_pfd[1]);
        if (hdr_pfd[0] >= 0) close(hdr_pfd[0]);
        if (hdr_pfd[1] >= 0) close(hdr_pfd[1]);
    }
    pthread_rwlock_unlock(&g_spawn_rwlock);
    if (!pipe_ok) {
        errno = saved_errno;
        return false;
    }

    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0) {
        saved_errno = errno;
        close(body_pfd[0]);
        close(body_pfd[1]);
        close(hdr_pfd[0]);
        close(hdr_pfd[1]);
        errno = saved_errno;
        return false;
    }

    bool fa_ok =
        posix_spawn_file_actions_adddup2(&fa, body_pfd[1], STDOUT_FILENO) == 0 &&
        posix_spawn_file_actions_adddup2(&fa, hdr_pfd[1], STDERR_FILENO) == 0 &&
        posix_spawn_file_actions_addclose(&fa, body_pfd[0]) == 0 &&
        posix_spawn_file_actions_addclose(&fa, body_pfd[1]) == 0 &&
        posix_spawn_file_actions_addclose(&fa, hdr_pfd[0]) == 0 &&
        posix_spawn_file_actions_addclose(&fa, hdr_pfd[1]) == 0;
    if (!fa_ok) {
        saved_errno = errno;
        posix_spawn_file_actions_destroy(&fa);
        close(body_pfd[0]);
        close(body_pfd[1]);
        close(hdr_pfd[0]);
        close(hdr_pfd[1]);
        errno = saved_errno;
        return false;
    }

    pid_t pid = 0;
    pthread_rwlock_rdlock(&g_spawn_rwlock);
    int rc = posix_spawnp(&pid, CURL_PROGRAM, &fa, NULL, argv, environ);
    pthread_rwlock_unlock(&g_spawn_rwlock);

    posix_spawn_file_actions_destroy(&fa);

    close(body_pfd[1]);
    close(hdr_pfd[1]);

    if (rc != 0 || pid <= 0) {
        close(body_pfd[0]);
        close(hdr_pfd[0]);
        errno = rc != 0 ? rc : ECHILD;
        return false;
    }

    *out_pid = pid;
    *out_body_fd = body_pfd[0];
    *out_hdr_fd = hdr_pfd[0];
    return true;
}

static void trim_ws(const char **start, size_t *len) {
    const char *s = *start;
    size_t l = *len;
    while (l > 0 && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')) {
        s++;
        l--;
    }
    while (l > 0 && (s[l - 1] == ' ' || s[l - 1] == '\t' || s[l - 1] == '\r' || s[l - 1] == '\n')) {
        l--;
    }
    *start = s;
    *len = l;
}

static bool parse_int64_str(const char *s, size_t len, int64_t *out) {
    trim_ws(&s, &len);
    if (len == 0 || len > 30) return false;
    /* Require pure ASCII decimal digits (no sign or whitespace inside) */
    for (size_t i = 0; i < len; i++) {
        if (!isdigit((unsigned char)s[i])) return false;
    }
    char tmp[32];
    memcpy(tmp, s, len);
    tmp[len] = '\0';
    char *endp = NULL;
    errno = 0;
    long long v = strtoll(tmp, &endp, 10);
    if (errno != 0 || endp == tmp || *endp != '\0' || v < 0) return false;
    *out = (int64_t)v;
    return true;
}

static bool contains_token_ci(const char *val, size_t val_len, const char *tok) {
    size_t tlen = strlen(tok);
    size_t i = 0;
    while (i < val_len) {
        while (i < val_len && (val[i] == ' ' || val[i] == '\t' || val[i] == ',')) i++;
        size_t start = i;
        while (i < val_len && val[i] != ',') i++;
        size_t seg_len = i - start;
        const char *seg = val + start;
        trim_ws(&seg, &seg_len);
        if (seg_len == tlen && strncasecmp(seg, tok, tlen) == 0) return true;
    }
    return false;
}

/* RFC 9112 §6.3: reject responses carrying both Transfer-Encoding and Content-Length. */
static bool has_ambiguous_framing(const HttpHeaders *h) {
    return h->has_transfer_encoding && h->has_content_length;
}

/* Validate complete RFC 9110 §8.8.3 entity-tag syntax and length cap BEFORE classifying strength:
 *   entity-tag = [ "W/" ] DQUOTE *etagc DQUOTE
 *   etagc      = %x21 / %x23-7E / %x80-FF (disallowing CTLs, SP, DQUOTE, DEL; comma 0x2C is valid)
 * Rejects empty values, oversized weak/strong tags, unquoted/malformed values, internal quotes,
 * and comma-joined ETag lists (which contain internal DQUOTE characters). */
static bool validate_etag_syntax(const char *val, size_t val_len, bool *out_is_weak) {
    *out_is_weak = false;
    if (!val || val_len == 0 || val_len > VALIDATOR_MAX_LEN) {
        return false;
    }
    const char *q = val;
    size_t qlen = val_len;
    if (qlen >= 2 && q[0] == 'W' && q[1] == '/') {
        *out_is_weak = true;
        q += 2;
        qlen -= 2;
    }
    if (qlen < 2 || q[0] != '"' || q[qlen - 1] != '"') {
        return false;
    }
    for (size_t i = 1; i + 1 < qlen; i++) {
        unsigned char c = (unsigned char)q[i];
        if (c == 0x22 || c <= 0x20 || c == 0x7F) {
            return false;
        }
    }
    return true;
}

static bool validate_last_modified_syntax(const char *val, size_t val_len) {
    if (!val || val_len == 0 || val_len > VALIDATOR_MAX_LEN) {
        return false;
    }
    for (size_t i = 0; i < val_len; i++) {
        unsigned char c = (unsigned char)val[i];
        if ((c < 0x20 && c != '\t') || c == 0x7F) {
            return false;
        }
    }
    return true;
}

/* Parse a single HTTP header block (from "HTTP/..." up to blank line). */
static bool parse_header_block(const char *block, size_t block_len, HttpHeaders *h) {
    memset(h, 0, sizeof(*h));
    h->content_length = -1;
    h->cr_start = -1;
    h->cr_end = -1;
    h->cr_total = -1;

    const char *p = block;
    const char *end = block + block_len;

    /* First line: HTTP/<ver> <code> [reason] */
    const char *eol = (const char *)memchr(p, '\n', (size_t)(end - p));
    size_t line_len = eol ? (size_t)(eol - p) : (size_t)(end - p);
    if (line_len > 0 && p[line_len - 1] == '\r') line_len--;

    if (line_len < 9 || strncasecmp(p, "HTTP/", 5) != 0) {
        return false;
    }
    const char *sp = (const char *)memchr(p, ' ', line_len);
    if (!sp) return false;
    while (sp < p + line_len && *sp == ' ') sp++;
    if (sp >= p + line_len || !isdigit((unsigned char)*sp)) return false;

    int code = 0;
    int digits = 0;
    const char *c = sp;
    while (c < p + line_len && isdigit((unsigned char)*c) && digits < 4) {
        code = code * 10 + (*c - '0');
        c++;
        digits++;
    }
    if (digits != 3) return false;
    h->status_code = code;

    if (!eol) return true;
    p = eol + 1;

    while (p < end) {
        eol = (const char *)memchr(p, '\n', (size_t)(end - p));
        line_len = eol ? (size_t)(eol - p) : (size_t)(end - p);
        size_t clean_len = line_len;
        if (clean_len > 0 && p[clean_len - 1] == '\r') clean_len--;
        if (clean_len == 0) break;

        const char *colon = (const char *)memchr(p, ':', clean_len);
        if (colon) {
            size_t name_len = (size_t)(colon - p);
            const char *val = colon + 1;
            size_t val_len = clean_len - name_len - 1;
            trim_ws(&val, &val_len);

            if (name_len == 14 && strncasecmp(p, "Content-Length", 14) == 0) {
                int64_t cl = -1;
                if (parse_int64_str(val, val_len, &cl) && cl >= 0) {
                    if (h->has_content_length && h->content_length != cl) {
                        h->content_length_invalid = true;
                    }
                    h->has_content_length = true;
                    h->content_length = cl;
                } else {
                    h->has_content_length = true;
                    h->content_length_invalid = true;
                }
            } else if (name_len == 13 && strncasecmp(p, "Accept-Ranges", 13) == 0) {
                if (contains_token_ci(val, val_len, "bytes")) {
                    h->accept_ranges_bytes = true;
                }
                if (contains_token_ci(val, val_len, "none")) {
                    h->accept_ranges_none = true;
                }
            } else if (name_len == 17 && strncasecmp(p, "Transfer-Encoding", 17) == 0) {
                h->has_transfer_encoding = true;
                if (contains_token_ci(val, val_len, "chunked")) {
                    h->is_chunked = true;
                }
            } else if (name_len == 13 && strncasecmp(p, "Content-Range", 13) == 0) {
                /* Formats: "bytes 0-100/200", "bytes 0-100/star", "bytes star/0" */
                if (h->has_content_range) {
                    /* Multiple Content-Range headers are ambiguous */
                    h->content_range_valid = false;
                } else {
                    h->has_content_range = true;
                    h->content_range_valid = false;
                    if (val_len > 6 && strncasecmp(val, "bytes ", 6) == 0) {
                        const char *v = val + 6;
                        size_t vl = val_len - 6;
                        trim_ws(&v, &vl);
                        const char *slash = (const char *)memchr(v, '/', vl);
                        if (slash) {
                            size_t rng_len = (size_t)(slash - v);
                            const char *tot_s = slash + 1;
                            size_t tot_len = vl - rng_len - 1;
                            trim_ws(&tot_s, &tot_len);

                            bool total_ok = false;
                            int64_t total_v = -1;
                            if (tot_len == 1 && tot_s[0] == '*') {
                                total_ok = true;
                                total_v = -1;
                            } else if (parse_int64_str(tot_s, tot_len, &total_v) && total_v >= 0) {
                                total_ok = true;
                            }

                            if (total_ok) {
                                if (rng_len == 1 && v[0] == '*') {
                                    /* Unsatisfied range must carry a numeric total */
                                    if (total_v >= 0) {
                                        h->content_range_valid = true;
                                        h->cr_is_unsatisfied = true;
                                        h->cr_start = -1;
                                        h->cr_end = -1;
                                        h->cr_total = total_v;
                                    }
                                } else {
                                    const char *dash = (const char *)memchr(v, '-', rng_len);
                                    if (dash) {
                                        int64_t rs = -1, re = -1;
                                        if (parse_int64_str(v, (size_t)(dash - v), &rs) &&
                                            parse_int64_str(dash + 1, rng_len - (size_t)(dash - v) - 1, &re) &&
                                            rs >= 0 && re >= rs &&
                                            (total_v < 0 || (total_v > 0 && re < total_v))) {
                                            h->content_range_valid = true;
                                            h->cr_is_unsatisfied = false;
                                            h->cr_start = rs;
                                            h->cr_end = re;
                                            h->cr_total = total_v;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else if (name_len == 8 && strncasecmp(p, "Location", 8) == 0) {
                if (val_len > 0) {
                    if (val_len > URL_EFFECTIVE_MAX) {
                        h->location_invalid = true;
                        h->has_location = true;
                    } else if (!replace_strdup_len(&h->location, val, val_len)) {
                        h->oom = true;
                        h->location_invalid = true;
                        h->has_location = true;
                    } else {
                        h->has_location = true;
                    }
                }
            } else if (name_len == 4 && strncasecmp(p, "ETag", 4) == 0) {
                /* Validate complete RFC 9110 entity-tag syntax and length limits BEFORE classifying
                 * weak vs strong, and reject empty, malformed, oversized, or conflicting duplicates. */
                bool is_weak = false;
                if (!validate_etag_syntax(val, val_len, &is_weak)) {
                    h->etag_invalid = true;
                } else if (is_weak) {
                    if (h->etag != NULL) {
                        h->etag_invalid = true;
                    } else if (h->weak_etag != NULL) {
                        if (strlen(h->weak_etag) != val_len ||
                            memcmp(h->weak_etag, val, val_len) != 0) {
                            h->etag_invalid = true;
                        }
                    } else if (!replace_strdup_len(&h->weak_etag, val, val_len)) {
                        h->oom = true;
                        h->etag_invalid = true;
                    }
                } else {
                    if (h->weak_etag != NULL) {
                        h->etag_invalid = true;
                    } else if (h->etag != NULL) {
                        if (strlen(h->etag) != val_len || memcmp(h->etag, val, val_len) != 0) {
                            h->etag_invalid = true;
                        }
                    } else if (!replace_strdup_len(&h->etag, val, val_len)) {
                        h->oom = true;
                        h->etag_invalid = true;
                    }
                }
            } else if (name_len == 13 && strncasecmp(p, "Last-Modified", 13) == 0) {
                if (!validate_last_modified_syntax(val, val_len)) {
                    h->last_modified_invalid = true;
                } else if (h->last_modified != NULL) {
                    if (strlen(h->last_modified) != val_len ||
                        memcmp(h->last_modified, val, val_len) != 0) {
                        h->last_modified_invalid = true;
                    }
                } else if (!replace_strdup_len(&h->last_modified, val, val_len)) {
                    h->oom = true;
                    h->last_modified_invalid = true;
                }
            }
        }

        if (!eol) break;
        p = eol + 1;
    }
    return true;
}

/* Find end of header block ("\r\n\r\n" or "\n\n"). Returns offset right after delimiter, or 0 if not found. */
static size_t find_header_end(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i + 1 < len; i++) {
        if (buf[i] == '\n' && buf[i + 1] == '\n') {
            return i + 2;
        }
        if (i + 3 < len &&
            buf[i] == '\r' && buf[i + 1] == '\n' &&
            buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return i + 4;
        }
    }
    return 0;
}

/* Read HTTP header blocks from curl's dedicated stderr (-D %) pipe until the final response.
 * Uses poll() so cancellation and timeouts are observed promptly without blocking.
 * Dynamically grows the header buffer up to HDR_BUF_MAX_CAP so long Location headers work. */
static bool read_final_http_headers_pipe(int hdr_fd, HttpHeaders *out_hdr,
                                         const DownloadCtx *ctx,
                                         int64_t timeout_ms,
                                         _Atomic int64_t *activity_ms,
                                         bool *out_timed_out,
                                         char *err_buf, size_t err_cap,
                                         bool *out_fatal) {
    memset(out_hdr, 0, sizeof(*out_hdr));
    if (out_timed_out) *out_timed_out = false;
    if (out_fatal) *out_fatal = false;
    if (err_buf && err_cap > 0) err_buf[0] = '\0';

    size_t cap = HDR_BUF_INIT;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "out of memory reading HTTP headers");
        if (out_fatal) *out_fatal = true;
        return false;
    }

    size_t have = 0;
    int64_t last_io = now_ms();

    for (int block_idx = 0; block_idx < MAX_HEADER_BLOCKS; block_idx++) {
        size_t hdr_end = 0;
        while ((hdr_end = find_header_end(buf, have)) == 0) {
            if (should_stop_ctx(ctx)) {
                free(buf);
                return false;
            }
            if (timeout_ms > 0 && (now_ms() - last_io) > timeout_ms) {
                if (out_timed_out) *out_timed_out = true;
                free(buf);
                return false;
            }
            if (have >= cap) {
                if (cap >= HDR_BUF_MAX_CAP) {
                    if (err_buf && err_cap > 0) {
                        snprintf(err_buf, err_cap,
                                 "HTTP response headers exceeded maximum supported size (%d bytes)",
                                 HDR_BUF_MAX_CAP);
                    }
                    if (out_fatal) *out_fatal = true;
                    free(buf);
                    return false;
                }
                size_t new_cap = cap * 2;
                if (new_cap > HDR_BUF_MAX_CAP) new_cap = HDR_BUF_MAX_CAP;
                uint8_t *grown = (uint8_t *)realloc(buf, new_cap);
                if (!grown) {
                    if (err_buf && err_cap > 0) {
                        snprintf(err_buf, err_cap, "out of memory growing HTTP header buffer");
                    }
                    if (out_fatal) *out_fatal = true;
                    free(buf);
                    return false;
                }
                buf = grown;
                cap = new_cap;
            }

            struct pollfd pfd;
            pfd.fd = hdr_fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, POLL_STEP_MS);
            if (pr < 0) {
                if (errno == EINTR) continue;
                free(buf);
                return false;
            }
            if (pr == 0) continue;

            if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t n = read(hdr_fd, buf + have, cap - have);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    free(buf);
                    return false;
                }
                if (n == 0) {
                    free(buf);
                    return false;
                }
                have += (size_t)n;
                last_io = now_ms();
                if (activity_ms) atomic_store(activity_ms, last_io);
            }
        }

        HttpHeaders h;
        if (!parse_header_block((const char *)buf, hdr_end, &h)) {
            http_headers_free(&h);
            free(buf);
            return false;
        }

        size_t rem = have - hdr_end;
        if (rem > 0) memmove(buf, buf + hdr_end, rem);
        have = rem;

        bool is_redirect_code = (h.status_code == 301 || h.status_code == 302 ||
                                 h.status_code == 303 || h.status_code == 307 ||
                                 h.status_code == 308);
        if (is_redirect_code && h.location_invalid) {
            if (err_buf && err_cap > 0) {
                snprintf(err_buf, err_cap,
                         h.oom ? "out of memory parsing redirect Location header"
                               : "redirect Location header exceeded maximum supported length (%d bytes)",
                         URL_EFFECTIVE_MAX);
            }
            if (out_fatal) *out_fatal = true;
            http_headers_free(&h);
            free(buf);
            return false;
        }

        bool is_redirect = is_redirect_code && h.has_location;
        bool is_interim = (h.status_code >= 100 && h.status_code < 200);

        if (!is_redirect && !is_interim) {
            *out_hdr = h;
            free(buf);
            return true;
        }
        http_headers_free(&h);
    }

    if (err_buf && err_cap > 0) {
        snprintf(err_buf, err_cap, "too many HTTP header blocks or redirects");
    }
    free(buf);
    return false;
}

/* Drain remaining bytes on a pipe with a bounded timeout.
 * When sb != NULL, appends dynamically up to max_bytes and flags overflow/EOF explicitly
 * so effective URLs are never silently truncated. */
static void drain_pipe_strbuf(int fd, StrBuf *sb, size_t max_bytes,
                              bool *out_truncated, bool *out_eof,
                              const DownloadCtx *ctx, int64_t timeout_ms) {
    if (out_truncated) *out_truncated = false;
    if (out_eof) *out_eof = false;
    uint8_t scratch[4096];
    int64_t deadline = now_ms() + timeout_ms;
    bool truncated = false;

    while (!should_stop_ctx(ctx) && now_ms() < deadline) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, POLL_STEP_MS);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = read(fd, scratch, sizeof(scratch));
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) {
                if (out_eof) *out_eof = true;
                break;
            }
            if (sb && !truncated) {
                if ((size_t)n > max_bytes || sb->len > max_bytes - (size_t)n) {
                    truncated = true;
                } else {
                    sb_append_raw(sb, (const char *)scratch, (size_t)n);
                    if (sb->oom) truncated = true;
                }
            }
        }
    }
    if (out_truncated) *out_truncated = truncated;
}

/* Build base curl argv for probe or chunk requests. Caller owns argv array (not strings). */
static int build_curl_common_args(const Config *cfg, const char *target_url,
                                  char **argv, int max_args,
                                  char *timeout_buf, size_t timeout_cap,
                                  bool is_probe) {
    int n = 0;
    snprintf(timeout_buf, timeout_cap, "%d", cfg->timeout_sec);
    bool same_orig = urls_same_origin(cfg->url, target_url);

    argv[n++] = (char *)CURL_PROGRAM;
    argv[n++] = (char *)"-q"; /* Must be first option: disable ambient .curlrc */
    argv[n++] = (char *)"-s";
    argv[n++] = (char *)"-L";
    argv[n++] = (char *)"-g";
    argv[n++] = (char *)"-N";
    argv[n++] = (char *)"--suppress-connect-headers";
    argv[n++] = (char *)"--proto";
    argv[n++] = (char *)"=http,https";
    argv[n++] = (char *)"--proto-redir";
    argv[n++] = (char *)"=http,https";
    argv[n++] = (char *)"--max-redirs";
    argv[n++] = (char *)PARDL_MAX_REDIRS_STR;
    argv[n++] = (char *)"--connect-timeout";
    argv[n++] = timeout_buf;
    if (is_probe) {
        argv[n++] = (char *)"--max-time";
        argv[n++] = timeout_buf;
    } else {
        argv[n++] = (char *)"--speed-limit";
        argv[n++] = (char *)"1";
        argv[n++] = (char *)"--speed-time";
        argv[n++] = timeout_buf;
    }
    /* Dedicated header output channel on stderr, completely separate from payload stdout */
    argv[n++] = (char *)"-D";
    argv[n++] = (char *)"%";

    if (cfg->user_agent) {
        argv[n++] = (char *)"-A";
        argv[n++] = (char *)cfg->user_agent;
    }
    for (int i = 0; i < cfg->header_count && n + 2 < max_args; i++) {
        /* Defense-in-depth: never send origin-scoped credentials directly to a different origin */
        if (!same_orig && is_sensitive_origin_header(cfg->headers[i])) {
            continue;
        }
        argv[n++] = (char *)"-H";
        argv[n++] = (char *)cfg->headers[i];
    }
    return n;
}

static bool store_effective_url_slice(ProbeResult *res, const char *s, size_t len,
                                      bool truncated, bool eof,
                                      char *err_buf, size_t err_cap) {
    if (truncated) {
        snprintf(err_buf, err_cap,
                 "effective URL exceeded maximum supported length (%d bytes)", URL_EFFECTIVE_MAX);
        return false;
    }
    if (!eof) {
        snprintf(err_buf, err_cap, "failed to read complete effective URL from curl");
        return false;
    }
    if (!s || len == 0) {
        return true;
    }
    trim_ws(&s, &len);
    if (len == 0) return true;
    if (len > URL_EFFECTIVE_MAX) {
        snprintf(err_buf, err_cap,
                 "effective URL exceeded maximum supported length (%d bytes)", URL_EFFECTIVE_MAX);
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '\r' || s[i] == '\n') {
            snprintf(err_buf, err_cap, "effective URL contains invalid line break");
            return false;
        }
    }
    char *copy = (char *)malloc(len + 1);
    if (!copy) {
        snprintf(err_buf, err_cap, "out of memory storing effective URL");
        return false;
    }
    memcpy(copy, s, len);
    copy[len] = '\0';
    UrlOrigin orig;
    if (!parse_url_origin(copy, &orig)) {
        free(copy);
        snprintf(err_buf, err_cap, "effective URL has unsupported or invalid origin");
        return false;
    }
    free(res->effective_url);
    res->effective_url = copy;
    return true;
}

static bool store_effective_url(ProbeResult *res, const StrBuf *sb, bool truncated, bool eof,
                                char *err_buf, size_t err_cap) {
    return store_effective_url_slice(res, sb ? sb->data : NULL, sb ? sb->len : 0,
                                     truncated || (sb && sb->oom), eof, err_buf, err_cap);
}

/* Parse `%{size_download}\n%{url_effective}` emitted by curl -w on probe_range_zero. */
static bool parse_probe_size_and_url(ProbeResult *res, const StrBuf *sb, bool truncated, bool eof,
                                     int64_t *out_size_download, char *err_buf, size_t err_cap) {
    *out_size_download = -1;
    if (truncated || (sb && sb->oom)) {
        snprintf(err_buf, err_cap,
                 "effective URL exceeded maximum supported length (%d bytes)", URL_EFFECTIVE_MAX);
        return false;
    }
    if (!eof || !sb || !sb->data || sb->len == 0) {
        snprintf(err_buf, err_cap, "failed to read complete probe metadata from curl");
        return false;
    }
    const char *nl = (const char *)memchr(sb->data, '\n', sb->len);
    if (!nl) {
        snprintf(err_buf, err_cap, "malformed curl probe metadata (missing delimiter)");
        return false;
    }
    size_t line1_len = (size_t)(nl - sb->data);
    int64_t sz = -1;
    if (!parse_int64_str(sb->data, line1_len, &sz) || sz < 0) {
        snprintf(err_buf, err_cap, "invalid size_download reported by curl");
        return false;
    }
    *out_size_download = sz;
    const char *url_s = nl + 1;
    size_t url_len = sb->len - line1_len - 1;
    return store_effective_url_slice(res, url_s, url_len, false, true, err_buf, err_cap);
}

/* Step 1a: Probe via HEAD to resolve redirects, Content-Length, Accept-Ranges, and validators.
 * Headers arrive on stderr (-D %), effective URL arrives unambiguously on stdout (-o to null device, -w). */
static bool probe_head(const Config *cfg, ProbeResult *res) {
    char *argv[256];
    char timeout_buf[32];
    int argc = build_curl_common_args(cfg, cfg->url, argv, 240, timeout_buf, sizeof(timeout_buf), true);
    argv[argc++] = (char *)"--head";
    argv[argc++] = (char *)"-o";
    argv[argc++] = (char *)NULL_DEVICE;
    argv[argc++] = (char *)"-w";
    argv[argc++] = (char *)"%{url_effective}";
    argv[argc++] = (char *)"--url";
    argv[argc++] = (char *)cfg->url;
    argv[argc] = NULL;

    pid_t pid = 0;
    int body_fd = -1;
    int hdr_fd = -1;
    if (!spawn_curl_dual(argv, &pid, &body_fd, &hdr_fd)) {
        snprintf(res->err_msg, sizeof(res->err_msg),
                 "failed to spawn curl for HEAD probe: %s", strerror(errno));
        return false;
    }

    HttpHeaders h;
    bool timed_out = false;
    bool hdr_fatal = false;
    char hdr_err[256] = "";
    int64_t limit_ms = ((int64_t)cfg->timeout_sec + 5) * 1000LL;
    bool hdr_ok = read_final_http_headers_pipe(hdr_fd, &h, NULL, limit_ms, NULL, &timed_out,
                                               hdr_err, sizeof(hdr_err), &hdr_fatal);

    StrBuf eff_sb = {0};
    bool eff_trunc = false;
    bool eff_eof = false;
    if (hdr_ok && !atomic_load(&g_abort)) {
        drain_pipe_strbuf(hdr_fd, NULL, 0, NULL, NULL, NULL, 2000);
        drain_pipe_strbuf(body_fd, &eff_sb, URL_EFFECTIVE_MAX, &eff_trunc, &eff_eof, NULL, 2000);
    }

    bool force_kill = !hdr_ok || timed_out || atomic_load(&g_abort);
    close(body_fd);
    close(hdr_fd);

    int status = 0;
    bool reaped = reap_standalone_child(pid, force_kill, 2000, &status);

    if (atomic_load(&g_abort)) {
        http_headers_free(&h);
        free(eff_sb.data);
        snprintf(res->err_msg, sizeof(res->err_msg), "HEAD probe interrupted");
        return false;
    }
    if (timed_out) {
        http_headers_free(&h);
        free(eff_sb.data);
        snprintf(res->err_msg, sizeof(res->err_msg), "HEAD probe timed out after %ds", cfg->timeout_sec);
        return false;
    }
    if (!reaped) {
        http_headers_free(&h);
        free(eff_sb.data);
        snprintf(res->err_msg, sizeof(res->err_msg), "failed to reap curl after HEAD probe");
        return false;
    }
    if (!hdr_ok) {
        http_headers_free(&h);
        free(eff_sb.data);
        if (hdr_fatal) res->fatal_error = true;
        if (hdr_err[0] != '\0') {
            snprintf(res->err_msg, sizeof(res->err_msg), "HEAD probe failed: %s", hdr_err);
        } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
            if (code == 47) res->fatal_error = true;
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "HEAD probe failed (curl exit %d: %s)", code, curl_exit_desc(code));
        } else {
            snprintf(res->err_msg, sizeof(res->err_msg), "HEAD probe received no valid HTTP headers");
        }
        return false;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (code == 47) res->fatal_error = true;
        http_headers_free(&h);
        free(eff_sb.data);
        snprintf(res->err_msg, sizeof(res->err_msg),
                 "HEAD probe failed (curl exit %d: %s)", code, curl_exit_desc(code));
        return false;
    }

    res->http_status = h.status_code;
    bool eff_ok = store_effective_url(res, &eff_sb, eff_trunc, eff_eof,
                                      res->err_msg, sizeof(res->err_msg));
    free(eff_sb.data);
    if (!eff_ok) {
        http_headers_free(&h);
        res->fatal_error = true;
        return false;
    }

    if (h.status_code == 200) {
        if (has_ambiguous_framing(&h)) {
            http_headers_free(&h);
            res->fatal_error = true;
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "HEAD probe received ambiguous HTTP framing (both Transfer-Encoding and Content-Length)");
            return false;
        }
        if (h.content_length_invalid) {
            http_headers_free(&h);
            res->fatal_error = true;
            snprintf(res->err_msg, sizeof(res->err_msg), "HEAD probe received invalid Content-Length");
            return false;
        }
        if (h.etag_invalid || h.last_modified_invalid || h.oom) {
            http_headers_free(&h);
            res->fatal_error = true;
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "HEAD probe received oversized or conflicting ETag/Last-Modified validator");
            return false;
        }
        res->total_bytes = h.content_length;
        if (h.accept_ranges_bytes && !h.accept_ranges_none) {
            res->supports_range = true;
        } else if (h.accept_ranges_none) {
            res->supports_range = false;
            res->accept_ranges_none = true;
        }
        if (h.etag && !replace_strdup(&res->etag, h.etag)) {
            http_headers_free(&h);
            res->fatal_error = true;
            snprintf(res->err_msg, sizeof(res->err_msg), "out of memory storing ETag");
            return false;
        }
        if (h.last_modified && !replace_strdup(&res->last_modified, h.last_modified)) {
            http_headers_free(&h);
            res->fatal_error = true;
            snprintf(res->err_msg, sizeof(res->err_msg), "out of memory storing Last-Modified");
            return false;
        }
        http_headers_free(&h);
        return true;
    }

    http_headers_free(&h);
    snprintf(res->err_msg, sizeof(res->err_msg), "HTTP %d from server on HEAD", res->http_status);
    return false;
}

/* Step 1b: Fallback probe via GET with Range: bytes=0-0.
 * Requires exact bytes 0-0 and exact 1-byte decoded body (via %{size_download}) on 206,
 * exact 0-byte decoded body on empty 200 Content-Length: 0, rejects ambiguous framing and
 * oversized/conflicting validators, and requires curl exit 0 before accepting tiny responses.
 * Kills curl early only on non-empty/unknown-size 200 OK (no Range support) before single-stream fallback. */
static bool probe_range_zero(const Config *cfg, const char *target_url,
                             const char *alt_url, ProbeResult *res) {
    const char *req_url = target_url ? target_url : cfg->url;
    char *argv[256];
    char timeout_buf[32];
    pid_t pid = 0;
    int body_fd = -1;
    int hdr_fd = -1;
    bool spawned = false;
    int spawn_errno = 0;

    for (int url_try = 0; url_try < 2; url_try++) {
        /* Remember the actual candidate, including a spawn fallback. Tiny responses
         * replace it with curl's final URL; early-stopped 200s and errors cannot. */
        if (!replace_strdup(&res->effective_url, req_url)) {
            res->fatal_error = true;
            snprintf(res->err_msg, sizeof(res->err_msg), "out of memory storing effective URL");
            return false;
        }
        int argc = build_curl_common_args(cfg, req_url, argv, 240, timeout_buf, sizeof(timeout_buf), true);
        argv[argc++] = (char *)"-H";
        argv[argc++] = (char *)"Range: bytes=0-0";
        argv[argc++] = (char *)"-o";
        argv[argc++] = (char *)NULL_DEVICE;
        argv[argc++] = (char *)"-w";
        argv[argc++] = (char *)"%{size_download}\n%{url_effective}";
        argv[argc++] = (char *)"--url";
        argv[argc++] = (char *)req_url;
        argv[argc] = NULL;

        spawned = spawn_curl_dual(argv, &pid, &body_fd, &hdr_fd);
        if (spawned) break;
        spawn_errno = errno;
        if (!is_cmdline_too_long_errno(spawn_errno)) break;
        if (!alt_url || alt_url[0] == '\0' || strcmp(req_url, alt_url) == 0) break;
        /* Selected URL exceeded Windows CreateProcessW command-line limit: retry alternate origin-safe URL */
        req_url = alt_url;
    }
    if (!spawned) {
        snprintf(res->err_msg, sizeof(res->err_msg),
                 "failed to spawn curl for Range probe: %s", strerror(spawn_errno));
        return false;
    }

    HttpHeaders h;
    bool timed_out = false;
    bool hdr_fatal = false;
    char hdr_err[256] = "";
    int64_t limit_ms = ((int64_t)cfg->timeout_sec + 5) * 1000LL;
    bool hdr_ok = read_final_http_headers_pipe(hdr_fd, &h, NULL, limit_ms, NULL, &timed_out,
                                               hdr_err, sizeof(hdr_err), &hdr_fatal);

    bool ambiguous = hdr_ok && has_ambiguous_framing(&h);
    bool bad_validators = hdr_ok && (h.etag_invalid || h.last_modified_invalid || h.oom);
    /* Only wait for curl to finish naturally on valid tiny responses (exact 206 0-0, 416, or 200 CL=0) */
    bool small_response = hdr_ok && !ambiguous && !bad_validators &&
                          ((h.status_code == 206 && h.content_range_valid &&
                            !h.cr_is_unsatisfied && h.cr_start == 0 && h.cr_end == 0 &&
                            !h.content_length_invalid &&
                            (!h.has_content_length || h.content_length == 1)) ||
                           (h.status_code == 416 && h.content_range_valid &&
                            h.cr_is_unsatisfied && h.cr_total == 0) ||
                           (h.status_code == 200 && !h.has_transfer_encoding &&
                            h.has_content_length && !h.content_length_invalid &&
                            h.content_length == 0));

    StrBuf meta_sb = {0};
    bool meta_trunc = false;
    bool meta_eof = false;
    if (small_response && !atomic_load(&g_abort)) {
        int64_t drain_ms = limit_ms < 5000 ? limit_ms : 5000;
        drain_pipe_strbuf(hdr_fd, NULL, 0, NULL, NULL, NULL, drain_ms);
        drain_pipe_strbuf(body_fd, &meta_sb, URL_EFFECTIVE_MAX + 64, &meta_trunc, &meta_eof, NULL, drain_ms);
    }

    bool force_kill = !small_response || !meta_eof || timed_out || atomic_load(&g_abort);
    close(body_fd);
    close(hdr_fd);

    int st = 0;
    bool reaped = reap_standalone_child(pid, force_kill, 2000, &st);

    if (atomic_load(&g_abort)) {
        http_headers_free(&h);
        free(meta_sb.data);
        snprintf(res->err_msg, sizeof(res->err_msg), "Range probe interrupted");
        return false;
    }
    if (timed_out) {
        http_headers_free(&h);
        free(meta_sb.data);
        snprintf(res->err_msg, sizeof(res->err_msg), "Range probe timed out after %ds", cfg->timeout_sec);
        return false;
    }
    if (!reaped) {
        http_headers_free(&h);
        free(meta_sb.data);
        snprintf(res->err_msg, sizeof(res->err_msg), "failed to reap curl after Range probe");
        return false;
    }
    if (!hdr_ok) {
        http_headers_free(&h);
        free(meta_sb.data);
        if (hdr_fatal) res->fatal_error = true;
        int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        if (code == 47) res->fatal_error = true;
        if (hdr_err[0] != '\0') {
            snprintf(res->err_msg, sizeof(res->err_msg), "Range 0-0 probe failed: %s", hdr_err);
        } else if (code > 0) {
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "Range 0-0 probe failed (curl exit %d: %s)", code, curl_exit_desc(code));
        } else {
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "Range 0-0 probe failed to read HTTP headers");
        }
        return false;
    }
    if (ambiguous) {
        http_headers_free(&h);
        free(meta_sb.data);
        res->fatal_error = true;
        snprintf(res->err_msg, sizeof(res->err_msg),
                 "Range 0-0 probe received ambiguous HTTP framing (both Transfer-Encoding and Content-Length)");
        return false;
    }
    if (bad_validators) {
        http_headers_free(&h);
        free(meta_sb.data);
        res->fatal_error = true;
        snprintf(res->err_msg, sizeof(res->err_msg),
                 "Range 0-0 probe received oversized or conflicting ETag/Last-Modified validator");
        return false;
    }
    if (small_response && (!WIFEXITED(st) || WEXITSTATUS(st) != 0)) {
        int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        if (code == 47) res->fatal_error = true;
        http_headers_free(&h);
        free(meta_sb.data);
        snprintf(res->err_msg, sizeof(res->err_msg),
                 "Range 0-0 probe failed (curl exit %d: %s)", code, curl_exit_desc(code));
        return false;
    }

    int64_t size_download = -1;
    if (small_response) {
        bool meta_ok = parse_probe_size_and_url(res, &meta_sb, meta_trunc, meta_eof,
                                                &size_download, res->err_msg, sizeof(res->err_msg));
        free(meta_sb.data);
        if (!meta_ok) {
            http_headers_free(&h);
            res->fatal_error = true;
            return false;
        }
    } else {
        free(meta_sb.data);
    }

    res->http_status = h.status_code;
    if (h.status_code == 206) {
        /* Require exact 0-0 and exact 1-byte decoded body for the 0-0 probe */
        if (!h.content_range_valid || h.cr_is_unsatisfied || h.cr_start != 0 || h.cr_end != 0) {
            http_headers_free(&h);
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "invalid 206 Content-Range metadata on Range 0-0 probe (expected bytes 0-0/...)");
            return false;
        }
        if (h.cr_total >= 0 && (h.cr_total == 0 || h.cr_end >= h.cr_total)) {
            http_headers_free(&h);
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "impossible 206 Content-Range interval on Range 0-0 probe");
            return false;
        }
        if (h.content_length_invalid) {
            http_headers_free(&h);
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "invalid Content-Length on Range 0-0 probe");
            return false;
        }
        if (h.has_content_length && h.content_length != 1) {
            http_headers_free(&h);
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "206 Content-Length (%" PRId64 ") does not match Content-Range length (1)",
                     h.content_length);
            return false;
        }
        if (size_download != 1) {
            http_headers_free(&h);
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "Range 0-0 probe body length mismatch (received %" PRId64 " bytes, expected 1)",
                     size_download);
            return false;
        }
        if (h.etag && !replace_strdup(&res->etag, h.etag)) {
            http_headers_free(&h);
            res->fatal_error = true;
            snprintf(res->err_msg, sizeof(res->err_msg), "out of memory storing ETag");
            return false;
        }
        if (h.last_modified && !replace_strdup(&res->last_modified, h.last_modified)) {
            http_headers_free(&h);
            res->fatal_error = true;
            snprintf(res->err_msg, sizeof(res->err_msg), "out of memory storing Last-Modified");
            return false;
        }

        if (h.cr_total > 0) {
            res->supports_range = true;
            res->total_bytes = h.cr_total;
        } else {
            /* Valid 206 with unknown total ("bytes 0-0/star") -> single stream fallback */
            res->supports_range = false;
            res->total_bytes = -1;
        }
        http_headers_free(&h);
        return true;
    } else if (h.status_code == 200) {
        if (h.content_length_invalid) {
            http_headers_free(&h);
            snprintf(res->err_msg, sizeof(res->err_msg), "invalid Content-Length on 200 response");
            return false;
        }
        if (small_response && size_download != 0) {
            http_headers_free(&h);
            snprintf(res->err_msg, sizeof(res->err_msg),
                     "empty 200 response body length mismatch (received %" PRId64 " bytes, expected 0)",
                     size_download);
            return false;
        }
        res->supports_range = false;
        if (h.has_content_length && !h.has_transfer_encoding && h.content_length >= 0) {
            res->total_bytes = h.content_length;
        } else {
            res->total_bytes = -1;
        }
        if (h.etag && !replace_strdup(&res->etag, h.etag)) {
            http_headers_free(&h);
            res->fatal_error = true;
            snprintf(res->err_msg, sizeof(res->err_msg), "out of memory storing ETag");
            return false;
        }
        if (h.last_modified && !replace_strdup(&res->last_modified, h.last_modified)) {
            http_headers_free(&h);
            res->fatal_error = true;
            snprintf(res->err_msg, sizeof(res->err_msg), "out of memory storing Last-Modified");
            return false;
        }
        http_headers_free(&h);
        return true;
    } else if (h.status_code == 416 && h.content_range_valid &&
               h.cr_is_unsatisfied && h.cr_total == 0) {
        /* Valid empty 0-byte file ("bytes star/0") */
        res->supports_range = true;
        res->total_bytes = 0;
        http_headers_free(&h);
        return true;
    }

    http_headers_free(&h);
    snprintf(res->err_msg, sizeof(res->err_msg), "HTTP %d from server", res->http_status);
    return false;
}

typedef enum {
    PROBE_RETRY_ANY,
    PROBE_PREFER_ALTERNATE,
    PROBE_REQUIRE_ALTERNATE,
} ProbeRetryPolicy;

/* A 403 or 405 rules out a candidate only when another URL is available.
 * A 408 or 429 leaves the normal retry rotation intact. */
static ProbeRetryPolicy probe_retry_policy(int status) {
    if (status == 403 || status == 405) return PROBE_PREFER_ALTERNATE;
    if (status >= 400 && status < 500 && status != 408 && status != 429) {
        return PROBE_REQUIRE_ALTERNATE;
    }
    return PROBE_RETRY_ANY;
}

static bool probe_target(const Config *cfg, ProbeResult *res) {
    memset(res, 0, sizeof(*res));
    res->total_bytes = -1;
    char *rejected_url = NULL;
    bool success = false;

    int max_attempts = cfg->retries > 3 ? 3 : cfg->retries;
    for (int attempt = 0; attempt <= max_attempts && !atomic_load(&g_abort); attempt++) {
        if (attempt > 0) {
            sleep_ms_interruptible(500LL * attempt, NULL);
            if (atomic_load(&g_abort)) break;
        }

        probe_result_free(res);
        memset(res, 0, sizeof(*res));
        res->total_bytes = -1;
        res->effective_url = strdup(cfg->url);
        if (!res->effective_url) {
            snprintf(res->err_msg, sizeof(res->err_msg), "out of memory");
            break;
        }

        bool head_ok = probe_head(cfg, res);
        if (atomic_load(&g_abort) || res->fatal_error) break;

        if (head_ok && res->http_status == 200 &&
            (res->total_bytes == 0 || (res->total_bytes > 0 && res->supports_range) ||
             res->accept_ranges_none)) {
            success = true;
            break;
        }

        /* HEAD was blocked (e.g. 405/403/501) or lacked Content-Length / Accept-Ranges: probe Range 0-0.
         * Apply origin-safe odd-retry alternation while preserving spawn-overflow fallback. */
        RequestUrls urls = select_request_urls(cfg, res);
        const char *url_for_range = request_url_at(&urls, attempt);
        const char *alt_for_range = urls.count > 1 ? request_url_at(&urls, attempt + 1) : NULL;
        /* A fresh HEAD may resolve to a different target. Exclude only the exact
         * rejected candidate, including from command-line overflow fallback. */
        if (rejected_url && strcmp(url_for_range, rejected_url) == 0) {
            url_for_range = alt_for_range;
            alt_for_range = NULL;
            if (!url_for_range) {
                /* A transient HEAD failure may hide the redirect for just this
                 * attempt. Keep its diagnostic if the retry budget runs out. */
                if (head_ok) {
                    snprintf(res->err_msg, sizeof(res->err_msg),
                             "no alternate URL for Range probe after HTTP 4xx");
                    break;
                }
                if (probe_retry_policy(res->http_status) == PROBE_REQUIRE_ALTERNATE) break;
                continue;
            }
        } else if (rejected_url && alt_for_range && strcmp(alt_for_range, rejected_url) == 0) {
            alt_for_range = NULL;
        }
        ProbeResult rng_res;
        memset(&rng_res, 0, sizeof(rng_res));
        rng_res.total_bytes = -1;

        bool rng_ok = probe_range_zero(cfg, url_for_range, alt_for_range, &rng_res);
        if (atomic_load(&g_abort)) {
            probe_result_free(&rng_res);
            break;
        }
        if (rng_ok) {
            /* Reconcile HEAD and Range 0-0 totals & BOTH validators independently when HEAD succeeded */
            if (head_ok && res->http_status == 200) {
                if (res->total_bytes >= 0 && rng_res.total_bytes >= 0 &&
                    rng_res.total_bytes != res->total_bytes) {
                    snprintf(res->err_msg, sizeof(res->err_msg),
                             "HEAD Content-Length (%" PRId64 ") disagrees with Range probe total (%" PRId64 ")",
                             res->total_bytes, rng_res.total_bytes);
                    probe_result_free(&rng_res);
                    break;
                }
                if (res->total_bytes >= 0 && rng_res.total_bytes < 0) {
                    rng_res.total_bytes = res->total_bytes;
                }
                if (res->etag && res->etag[0] != '\0') {
                    if (!rng_res.etag || rng_res.etag[0] == '\0' ||
                        strcmp(res->etag, rng_res.etag) != 0) {
                        snprintf(res->err_msg, sizeof(res->err_msg),
                                 "remote ETag changed or disappeared between HEAD and Range probe");
                        probe_result_free(&rng_res);
                        break;
                    }
                }
                if (res->last_modified && res->last_modified[0] != '\0') {
                    /* Previously established Last-Modified MUST remain present and unchanged
                     * even when ETag matches. */
                    if (!rng_res.last_modified || rng_res.last_modified[0] == '\0' ||
                        strcmp(res->last_modified, rng_res.last_modified) != 0) {
                        snprintf(res->err_msg, sizeof(res->err_msg),
                                 "remote Last-Modified changed or disappeared between HEAD and Range probe");
                        probe_result_free(&rng_res);
                        break;
                    }
                }
            }
            /* Rejecting the original can leave the safe HEAD target as the only
             * probe candidate. Keep it if the GET resolves to another URL. */
            bool head_target_usable = urls.count > 1 &&
                                      (!rejected_url || strcmp(res->effective_url, rejected_url) != 0);
            if (head_target_usable && strcmp(rng_res.effective_url, res->effective_url) != 0) {
                rng_res.head_url = res->effective_url;
                res->effective_url = NULL;
            }
            probe_result_free(res);
            *res = rng_res;
            success = true;
            break;
        }

        /* Propagate Range probe error/status */
        res->http_status = rng_res.http_status;
        res->fatal_error = rng_res.fatal_error;
        snprintf(res->err_msg, sizeof(res->err_msg), "%s", rng_res.err_msg);
        /* Exclude a candidate only if its alternate remains available. A spawn
         * overflow may have already forced the request onto that alternate. */
        ProbeRetryPolicy policy = probe_retry_policy(res->http_status);
        if (policy != PROBE_RETRY_ANY && alt_for_range &&
            strcmp(rng_res.effective_url, url_for_range) == 0) {
            free(rejected_url);
            rejected_url = rng_res.effective_url;
            rng_res.effective_url = NULL;
        } else if (policy == PROBE_REQUIRE_ALTERNATE) {
            probe_result_free(&rng_res);
            break;
        }
        probe_result_free(&rng_res);
        if (res->fatal_error) break;
    }
    free(rejected_url);
    return success;
}

/* Validate HTTP 206 headers against requested [cur, chunk_end], established total_bytes,
 * and shared validator state.
 *
 * Explicit HTTP 206 framing rules:
 *  - Every 206 response MUST carry a single valid Content-Range: bytes <start>-<end>/<total|*>.
 *  - Conflicting Transfer-Encoding + Content-Length framing is always rejected (RFC 9112 §6.3).
 *  - When Content-Length is present (without Transfer-Encoding), it MUST equal (end - start) + 1.
 *  - Valid chunked (Transfer-Encoding: chunked, no Content-Length) 206 responses MUST match
 *    Content-Range payload length exactly (verified at EOF and clean curl exit).
 *  - Close-delimited (neither Transfer-Encoding nor Content-Length) 206 responses are bounded to
 *    [start, end], and short bodies retry from the last committed byte.
 */
static bool validate_206_response(const HttpHeaders *h, int64_t cur, int64_t chunk_end,
                                  int64_t expected_total, DownloadCtx *ctx,
                                  int64_t *out_resp_end, bool *out_fatal,
                                  char *reason, size_t reason_cap) {
    *out_fatal = false;
    *out_resp_end = -1;

    if (!h->has_content_range) {
        snprintf(reason, reason_cap, "missing Content-Range header on HTTP 206");
        return false;
    }
    if (!h->content_range_valid || h->cr_is_unsatisfied) {
        snprintf(reason, reason_cap, "malformed Content-Range header on HTTP 206");
        return false;
    }
    if (h->cr_start != cur) {
        snprintf(reason, reason_cap,
                 "Content-Range start %" PRId64 " does not match requested %" PRId64,
                 h->cr_start, cur);
        return false;
    }
    if (h->cr_end < cur || h->cr_end > chunk_end || h->cr_end >= expected_total) {
        snprintf(reason, reason_cap,
                 "Content-Range end %" PRId64 " outside requested [%" PRId64 "-%" PRId64 "] (total %" PRId64 ")",
                 h->cr_end, cur, chunk_end, expected_total);
        return false;
    }
    if (h->cr_total >= 0 && h->cr_total != expected_total) {
        snprintf(reason, reason_cap,
                 "Content-Range total %" PRId64 " does not match expected %" PRId64,
                 h->cr_total, expected_total);
        *out_fatal = true;
        return false;
    }
    if (has_ambiguous_framing(h)) {
        snprintf(reason, reason_cap,
                 "ambiguous HTTP 206 framing (both Transfer-Encoding and Content-Length)");
        return false;
    }
    if (h->content_length_invalid) {
        snprintf(reason, reason_cap, "invalid or conflicting Content-Length on HTTP 206");
        return false;
    }
    if (h->etag_invalid || h->last_modified_invalid || h->oom) {
        snprintf(reason, reason_cap,
                 "oversized or conflicting ETag/Last-Modified validator on HTTP 206");
        *out_fatal = true;
        return false;
    }
    int64_t cr_len = (h->cr_end - h->cr_start) + 1;
    if (h->has_content_length && h->content_length != cr_len) {
        snprintf(reason, reason_cap,
                 "Content-Length %" PRId64 " disagrees with Content-Range length %" PRId64,
                 h->content_length, cr_len);
        return false;
    }

    /* Enforce shared validator consistency across all parallel chunks.
     * Reconcile BOTH ETag and Last-Modified independently:
     *  - Step 1: Every previously established validator MUST remain present and unchanged.
     *  - Step 2: Any newly observed validator (including Last-Modified when ETag exists)
     *            is stored and enforced on all subsequent responses. */
    pthread_mutex_lock(&ctx->val_mu);
    bool val_ok = true;
    bool had_etag = (ctx->etag && ctx->etag[0] != '\0');
    bool had_lm = (ctx->last_modified && ctx->last_modified[0] != '\0');
    bool resp_has_etag = (h->etag && h->etag[0] != '\0');
    bool resp_has_lm = (h->last_modified && h->last_modified[0] != '\0');

    /* Step 1: Validate all previously established validators independently */
    if (had_etag) {
        if (!resp_has_etag) {
            snprintf(reason, reason_cap, "remote ETag missing on HTTP 206 chunk response");
            *out_fatal = true;
            val_ok = false;
        } else if (strcmp(ctx->etag, h->etag) != 0) {
            snprintf(reason, reason_cap, "remote ETag changed during download");
            *out_fatal = true;
            val_ok = false;
        }
    }
    if (val_ok && had_lm) {
        if (!resp_has_lm) {
            snprintf(reason, reason_cap, "remote Last-Modified missing on HTTP 206 chunk response");
            *out_fatal = true;
            val_ok = false;
        } else if (strcmp(ctx->last_modified, h->last_modified) != 0) {
            snprintf(reason, reason_cap, "remote Last-Modified changed during download");
            *out_fatal = true;
            val_ok = false;
        }
    }

    /* Step 2: Only after established validators matched, adopt newly observed validators */
    if (val_ok && !had_etag) {
        if (resp_has_etag) {
            if (ctx->saw_missing_etag_206) {
                snprintf(reason, reason_cap, "inconsistent ETag across HTTP 206 chunk responses");
                *out_fatal = true;
                val_ok = false;
            } else if (!replace_strdup(&ctx->etag, h->etag)) {
                snprintf(reason, reason_cap, "out of memory storing remote ETag");
                *out_fatal = true;
                val_ok = false;
            }
        } else {
            ctx->saw_missing_etag_206 = true;
        }
    }

    if (val_ok && !had_lm) {
        if (resp_has_lm) {
            if (ctx->saw_missing_lm_206) {
                snprintf(reason, reason_cap, "inconsistent Last-Modified across HTTP 206 chunk responses");
                *out_fatal = true;
                val_ok = false;
            } else if (!replace_strdup(&ctx->last_modified, h->last_modified)) {
                snprintf(reason, reason_cap, "out of memory storing remote Last-Modified");
                *out_fatal = true;
                val_ok = false;
            }
        } else {
            ctx->saw_missing_lm_206 = true;
        }
    }
    pthread_mutex_unlock(&ctx->val_mu);

    if (!val_ok) {
        return false;
    }

    *out_resp_end = h->cr_end;
    return true;
}

/* Validate an ignored-Range HTTP 200 response against established total_bytes and shared
 * validators BEFORE initiating single-stream fallback (which truncates partial output and
 * removes checkpoints). Also adopts newly observed consistent validators for the fallback GET. */
static bool validate_fallback_200_response(const HttpHeaders *h, int64_t expected_total,
                                           DownloadCtx *ctx, bool *out_fatal,
                                           char *reason, size_t reason_cap) {
    *out_fatal = false;

    if (has_ambiguous_framing(h)) {
        snprintf(reason, reason_cap,
                 "ambiguous HTTP 200 framing (both Transfer-Encoding and Content-Length)");
        *out_fatal = true;
        return false;
    }
    if (h->content_length_invalid) {
        snprintf(reason, reason_cap, "invalid or conflicting Content-Length on HTTP 200");
        *out_fatal = true;
        return false;
    }
    if (h->etag_invalid || h->last_modified_invalid || h->oom) {
        snprintf(reason, reason_cap,
                 "oversized or conflicting ETag/Last-Modified validator on HTTP 200");
        *out_fatal = true;
        return false;
    }
    if (expected_total >= 0 && h->has_content_length && h->content_length != expected_total) {
        snprintf(reason, reason_cap,
                 "HTTP 200 Content-Length (%" PRId64 ") does not match expected total (%" PRId64 ")",
                 h->content_length, expected_total);
        *out_fatal = true;
        return false;
    }

    pthread_mutex_lock(&ctx->val_mu);
    bool val_ok = true;
    bool had_etag = (ctx->etag && ctx->etag[0] != '\0');
    bool had_lm = (ctx->last_modified && ctx->last_modified[0] != '\0');
    bool resp_has_etag = (h->etag && h->etag[0] != '\0');
    bool resp_has_lm = (h->last_modified && h->last_modified[0] != '\0');

    if (had_etag) {
        if (!resp_has_etag) {
            snprintf(reason, reason_cap, "remote ETag missing on HTTP 200 fallback response");
            *out_fatal = true;
            val_ok = false;
        } else if (strcmp(ctx->etag, h->etag) != 0) {
            snprintf(reason, reason_cap, "remote ETag changed on HTTP 200 fallback response");
            *out_fatal = true;
            val_ok = false;
        }
    }
    if (val_ok && had_lm) {
        if (!resp_has_lm) {
            snprintf(reason, reason_cap, "remote Last-Modified missing on HTTP 200 fallback response");
            *out_fatal = true;
            val_ok = false;
        } else if (strcmp(ctx->last_modified, h->last_modified) != 0) {
            snprintf(reason, reason_cap, "remote Last-Modified changed on HTTP 200 fallback response");
            *out_fatal = true;
            val_ok = false;
        }
    }

    if (val_ok && !had_etag && resp_has_etag) {
        if (ctx->saw_missing_etag_206) {
            snprintf(reason, reason_cap, "inconsistent ETag on HTTP 200 fallback response");
            *out_fatal = true;
            val_ok = false;
        } else if (!replace_strdup(&ctx->etag, h->etag)) {
            snprintf(reason, reason_cap, "out of memory storing remote ETag");
            *out_fatal = true;
            val_ok = false;
        }
    }
    if (val_ok && !had_lm && resp_has_lm) {
        if (ctx->saw_missing_lm_206) {
            snprintf(reason, reason_cap, "inconsistent Last-Modified on HTTP 200 fallback response");
            *out_fatal = true;
            val_ok = false;
        } else if (!replace_strdup(&ctx->last_modified, h->last_modified)) {
            snprintf(reason, reason_cap, "out of memory storing remote Last-Modified");
            *out_fatal = true;
            val_ok = false;
        }
    }
    pthread_mutex_unlock(&ctx->val_mu);

    return val_ok;
}

/* Try every distinct origin-safe URL with If-Match before omitting it. Only
 * advance on genuine CreateProcessW overflow, keeping response ETag checks. */
static bool spawn_curl_request(const DownloadCtx *ctx, int retry,
                               const char *range_hdr, const char *if_match_hdr,
                               pid_t *out_pid, int *out_body_fd, int *out_hdr_fd,
                               int *out_errno) {
    const Config *cfg = ctx->cfg;
    const RequestUrls *urls = ctx->urls;
    bool has_if_match = if_match_hdr && if_match_hdr[0] != '\0';
    int num_tries = urls->count * (has_if_match ? 2 : 1);
    int last_err = 0;
    for (int attempt = 0; attempt < num_tries; attempt++) {
        const char *cur_url = request_url_at(urls, retry + attempt);
        char *argv[256];
        char timeout_buf[32];
        int argc = build_curl_common_args(cfg, cur_url, argv, 236,
                                          timeout_buf, sizeof(timeout_buf), false);
        if (range_hdr) {
            argv[argc++] = (char *)"-H";
            argv[argc++] = (char *)range_hdr;
        }
        if (has_if_match && attempt < urls->count) {
            argv[argc++] = (char *)"-H";
            argv[argc++] = (char *)if_match_hdr;
        }
        argv[argc++] = (char *)"--url";
        argv[argc++] = (char *)cur_url;
        argv[argc] = NULL;

        if (spawn_curl_dual(argv, out_pid, out_body_fd, out_hdr_fd)) {
            if (out_errno) *out_errno = 0;
            return true;
        }
        last_err = errno;
        if (!is_cmdline_too_long_errno(last_err)) {
            break;
        }
    }

    if (out_errno) *out_errno = last_err;
    return false;
}

/* Download a single chunk [start, end] with byte-accurate resume, coalesced 1 MiB writes, and retries */
static bool download_chunk(Worker *w, int out_fd, uint8_t *write_buf, Chunk *chunk) {
    DownloadCtx *ctx = w->ctx;
    const Config *cfg = ctx->cfg;
    int64_t expected_total = atomic_load(&ctx->total_bytes);

    int consec_fails = 0;
    int total_reconnects = 0;
    int max_reconnects = cfg->retries > 0 ? (cfg->retries * 4 + 8) : 0;

    while (!should_stop_ctx(ctx)) {
        int64_t cur = atomic_load(&chunk->cursor);
        if (cur > chunk->end) return true;

        int64_t attempt_start = cur;

        char range_hdr[96];
        snprintf(range_hdr, sizeof(range_hdr), "Range: bytes=%" PRId64 "-%" PRId64, cur, chunk->end);

        char *if_match_hdr = NULL;
        bool had_etag_for_if_match = false;
        pthread_mutex_lock(&ctx->val_mu);
        if (ctx->etag && ctx->etag[0] != '\0') {
            had_etag_for_if_match = true;
            size_t elen = strlen(ctx->etag);
            if_match_hdr = (char *)malloc(elen + 16);
            if (if_match_hdr) {
                memcpy(if_match_hdr, "If-Match: ", 10);
                memcpy(if_match_hdr + 10, ctx->etag, elen + 1);
            }
        }
        pthread_mutex_unlock(&ctx->val_mu);
        if (had_etag_for_if_match && !if_match_hdr) {
            set_ctx_error(ctx, "out of memory building If-Match header");
            return false;
        }

        pid_t pid = 0;
        int body_fd = -1;
        int hdr_fd = -1;
        int spawn_errno = 0;
        bool spawned = spawn_curl_request(ctx, consec_fails, range_hdr, if_match_hdr,
                                          &pid, &body_fd, &hdr_fd, &spawn_errno);
        free(if_match_hdr);
        if (!spawned) {
            if (should_stop_ctx(ctx)) return false;
            consec_fails++;
            if (consec_fails > cfg->retries) {
                char emsg[256];
                snprintf(emsg, sizeof(emsg),
                         "failed to spawn curl for chunk stream: %s", strerror(spawn_errno));
                set_ctx_error(ctx, emsg);
                return false;
            }
            sleep_ms_interruptible(500, ctx);
            continue;
        }

        pthread_mutex_lock(&w->pid_mu);
        w->child_pid = pid;
        pthread_mutex_unlock(&w->pid_mu);
        atomic_store(&w->last_activity_ms, now_ms());

        HttpHeaders h;
        bool hdr_timed_out = false;
        bool hdr_fatal = false;
        char hdr_err[256] = "";
        int64_t hdr_limit_ms = ((int64_t)cfg->timeout_sec + 5) * 1000LL;
        bool hdr_ok = read_final_http_headers_pipe(hdr_fd, &h, ctx, hdr_limit_ms,
                                                   &w->last_activity_ms, &hdr_timed_out,
                                                   hdr_err, sizeof(hdr_err), &hdr_fatal);

        bool write_err = false;
        int write_errno = 0;
        bool range_rejected_200 = false;
        bool bad_status = false;
        bool fatal_validation = false;
        bool body_eof = false;
        bool strict_framing = false;
        bool excess_body = false;
        int64_t deferred_bytes = 0;
        char fail_detail[256] = "";
        int64_t resp_end = -1;
        size_t wbuf_len = 0;

        if (!hdr_ok) {
            bad_status = true;
            if (hdr_fatal) fatal_validation = true;
            if (hdr_timed_out) {
                snprintf(fail_detail, sizeof(fail_detail), "timed out waiting for HTTP headers");
            } else if (hdr_err[0] != '\0') {
                snprintf(fail_detail, sizeof(fail_detail), "%s", hdr_err);
            }
        } else if (h.status_code == 200) {
            /* Server ignored Range header and sent full 200 OK.
             * Validate established total and validators BEFORE initiating fallback so a
             * changed/mismatched 200 never destroys existing partial output or checkpoint. */
            if (!validate_fallback_200_response(&h, expected_total, ctx,
                                                &fatal_validation,
                                                fail_detail, sizeof(fail_detail))) {
                bad_status = true;
            } else {
                range_rejected_200 = true;
            }
        } else if (h.status_code == 412) {
            bad_status = true;
            fatal_validation = true;
            snprintf(fail_detail, sizeof(fail_detail),
                     "remote file changed during transfer (HTTP 412 Precondition Failed)");
        } else if (h.status_code != 206) {
            bad_status = true;
            snprintf(fail_detail, sizeof(fail_detail), "HTTP %d", h.status_code);
        } else if (!validate_206_response(&h, cur, chunk->end, expected_total, ctx,
                                          &resp_end, &fatal_validation,
                                          fail_detail, sizeof(fail_detail))) {
            bad_status = true;
        } else {
            /* Stream pure decoded body from body_fd while draining hdr_fd (trailers) concurrently.
             * Writes are strictly bounded by validated resp_end. For framed 206 responses
             * (Content-Length or Transfer-Encoding), verify exact body length at EOF and clean
             * curl exit before committing the final bytes to chunk->cursor. */
            strict_framing = h.has_content_length || h.has_transfer_encoding;
            bool hdr_open = true;
            uint8_t trailer_discard[4096];
            int64_t last_flush_ms = now_ms();

            while (!write_err && !excess_body &&
                   (cur + deferred_bytes + (int64_t)wbuf_len) <= resp_end &&
                   !should_stop_ctx(ctx)) {
                struct pollfd pfds[2];
                int nfds = 0;
                int body_idx = nfds;
                pfds[nfds].fd = body_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;

                int hdr_idx = -1;
                if (hdr_open) {
                    hdr_idx = nfds;
                    pfds[nfds].fd = hdr_fd;
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    nfds++;
                }

                int pr = poll(pfds, (nfds_t)nfds, POLL_STEP_MS);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    break;
                }

                if (hdr_idx >= 0 && (pfds[hdr_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
                    ssize_t tn = read(hdr_fd, trailer_discard, sizeof(trailer_discard));
                    if (tn == 0 || (tn < 0 && errno != EINTR)) {
                        hdr_open = false;
                    }
                }

                if (pr > 0 && (pfds[body_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
                    size_t space = (size_t)WRITE_BUF_SIZE - wbuf_len;
                    size_t req = space < (size_t)READ_BUF_SIZE ? space : (size_t)READ_BUF_SIZE;
                    ssize_t n = read(body_fd, write_buf + wbuf_len, req);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    if (n == 0) {
                        body_eof = true;
                        break;
                    }

                    int64_t remain = resp_end - (cur + deferred_bytes + (int64_t)wbuf_len) + 1;
                    if (remain <= 0) {
                        if (strict_framing) excess_body = true;
                        break;
                    }
                    if (strict_framing && (int64_t)n > remain) {
                        excess_body = true;
                        break;
                    }
                    size_t to_take = (int64_t)n > remain ? (size_t)remain : (size_t)n;
                    wbuf_len += to_take;
                    atomic_store(&w->last_activity_ms, now_ms());
                }

                int64_t tnow = now_ms();
                bool hit_resp_end = ((cur + deferred_bytes + (int64_t)wbuf_len) > resp_end);
                bool need_flush = (wbuf_len >= (size_t)WRITE_BUF_SIZE) ||
                                  hit_resp_end ||
                                  (wbuf_len > 0 && (tnow - last_flush_ms) >= STATUS_INTERVAL_MS);
                if (need_flush) {
                    if (!pwrite_all(out_fd, write_buf, wbuf_len, cur + deferred_bytes)) {
                        write_errno = errno;
                        write_err = true;
                        break;
                    }
                    if (strict_framing && hit_resp_end) {
                        deferred_bytes += (int64_t)wbuf_len;
                        wbuf_len = 0;
                    } else {
                        cur += (int64_t)wbuf_len;
                        atomic_fetch_add(&ctx->downloaded_bytes, (int64_t)wbuf_len);
                        wbuf_len = 0;
                        atomic_store(&chunk->cursor, cur);
                    }
                    last_flush_ms = tnow;
                }
            }

            /* Flush any remaining buffered bytes on partial EOF / abort so committed progress is kept */
            if (!write_err && !excess_body && wbuf_len > 0) {
                if (!pwrite_all(out_fd, write_buf, wbuf_len, cur + deferred_bytes)) {
                    write_errno = errno;
                    write_err = true;
                } else if (strict_framing && (cur + deferred_bytes + (int64_t)wbuf_len) > resp_end) {
                    deferred_bytes += (int64_t)wbuf_len;
                    wbuf_len = 0;
                } else {
                    cur += (int64_t)wbuf_len;
                    atomic_fetch_add(&ctx->downloaded_bytes, (int64_t)wbuf_len);
                    wbuf_len = 0;
                    atomic_store(&chunk->cursor, cur);
                }
            }

            /* For framed 206 responses (Content-Length or chunked), verify clean EOF with no
             * excess bytes while draining any chunked trailer headers on hdr_fd. */
            if (strict_framing && !write_err && !excess_body &&
                deferred_bytes > 0 && !body_eof && !should_stop_ctx(ctx)) {
                int64_t eof_deadline = now_ms() + hdr_limit_ms;
                uint8_t extra_probe[64];
                while (!body_eof && !excess_body && !should_stop_ctx(ctx) && now_ms() < eof_deadline) {
                    struct pollfd pfds[2];
                    int nfds = 0;
                    int body_idx = nfds;
                    pfds[nfds].fd = body_fd;
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    nfds++;

                    int hdr_idx = -1;
                    if (hdr_open) {
                        hdr_idx = nfds;
                        pfds[nfds].fd = hdr_fd;
                        pfds[nfds].events = POLLIN;
                        pfds[nfds].revents = 0;
                        nfds++;
                    }

                    int pr = poll(pfds, (nfds_t)nfds, POLL_STEP_MS);
                    if (pr < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    if (hdr_idx >= 0 && (pfds[hdr_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
                        ssize_t tn = read(hdr_fd, trailer_discard, sizeof(trailer_discard));
                        if (tn == 0 || (tn < 0 && errno != EINTR)) {
                            hdr_open = false;
                        }
                    }
                    if (pr > 0 && (pfds[body_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
                        ssize_t n = read(body_fd, extra_probe, sizeof(extra_probe));
                        if (n < 0) {
                            if (errno == EINTR) continue;
                            break;
                        }
                        if (n == 0) {
                            body_eof = true;
                            break;
                        }
                        excess_body = true;
                        break;
                    }
                }
            }

            /* Drain trailing headers if body completed cleanly at EOF */
            if (body_eof && hdr_open && !excess_body && !should_stop_ctx(ctx)) {
                drain_pipe_strbuf(hdr_fd, NULL, 0, NULL, NULL, ctx, 500);
            }
        }

        http_headers_free(&h);

        /* Keep PID ownership until waitpid succeeds so coordinator watchdog stays effective */
        bool need_kill = bad_status || range_rejected_200 || write_err || excess_body ||
                         should_stop_ctx(ctx) ||
                         (!body_eof && resp_end >= 0 && (cur + deferred_bytes) > resp_end);
        close(body_fd);
        close(hdr_fd);

        int st = 0;
        bool reaped = reap_child_supervised(&w->pid_mu, &w->child_pid, need_kill, 2000, &st);
        if (!reaped) {
            /* Retain unresolved child ownership in w->child_pid and abort worker cleanly */
            set_ctx_error(ctx, "failed to reap curl child process");
            return false;
        }

        if (write_err) {
            char emsg[256];
            snprintf(emsg, sizeof(emsg), "disk write error at offset %" PRId64 ": %s",
                     cur, strerror(write_errno));
            set_ctx_error(ctx, emsg);
            return false;
        }
        if (range_rejected_200) {
            atomic_store(&ctx->fallback_single, true);
            return false;
        }
        if (excess_body) {
            fatal_validation = true;
            snprintf(fail_detail, sizeof(fail_detail),
                     "HTTP 206 response body exceeded Content-Range length");
        } else if (deferred_bytes > 0) {
            bool curl_ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
            if (body_eof && curl_ok && !should_stop_ctx(ctx)) {
                cur += deferred_bytes;
                atomic_fetch_add(&ctx->downloaded_bytes, deferred_bytes);
                atomic_store(&chunk->cursor, cur);
            } else if (!should_stop_ctx(ctx)) {
                int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
                snprintf(fail_detail, sizeof(fail_detail),
                         "HTTP 206 framed transfer terminated abnormally (curl exit %d: %s)",
                         code, curl_exit_desc(code));
            }
        }
        if (fatal_validation) {
            char emsg[320];
            snprintf(emsg, sizeof(emsg), "chunk [%" PRId64 "-%" PRId64 "] aborted: %s",
                     chunk->start, chunk->end, fail_detail);
            set_ctx_error(ctx, emsg);
            return false;
        }
        if (cur > chunk->end) {
            return true; /* Chunk complete! */
        }
        if (should_stop_ctx(ctx)) {
            return false;
        }

        /* Decide retry budget: progress resets consecutive failures, bounded by max_reconnects */
        if (cur > attempt_start) {
            consec_fails = 0;
            total_reconnects++;
            if (cfg->retries == 0 || total_reconnects > max_reconnects) {
                char emsg[256];
                snprintf(emsg, sizeof(emsg),
                         "chunk [%" PRId64 "-%" PRId64 "] exceeded max reconnects at %" PRId64,
                         chunk->start, chunk->end, cur);
                set_ctx_error(ctx, emsg);
                return false;
            }
        } else {
            consec_fails++;
            if (consec_fails > cfg->retries) {
                char emsg[384];
                int curl_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
                if (fail_detail[0] != '\0') {
                    snprintf(emsg, sizeof(emsg),
                             "chunk [%" PRId64 "-%" PRId64 "] failed after %d retries (%s)",
                             chunk->start, chunk->end, cfg->retries, fail_detail);
                } else if (curl_code > 0) {
                    snprintf(emsg, sizeof(emsg),
                             "chunk [%" PRId64 "-%" PRId64 "] failed after %d retries (curl exit %d: %s)",
                             chunk->start, chunk->end, cfg->retries, curl_code, curl_exit_desc(curl_code));
                } else if (WIFSIGNALED(st)) {
                    snprintf(emsg, sizeof(emsg),
                             "chunk [%" PRId64 "-%" PRId64 "] failed after %d retries (stream timed out / killed)",
                             chunk->start, chunk->end, cfg->retries);
                } else {
                    snprintf(emsg, sizeof(emsg),
                             "chunk [%" PRId64 "-%" PRId64 "] failed after %d retries at offset %" PRId64,
                             chunk->start, chunk->end, cfg->retries, cur);
                }
                set_ctx_error(ctx, emsg);
                return false;
            }
        }

        int shift = consec_fails > 4 ? 4 : consec_fails;
        int64_t backoff_ms = (500LL << shift);
        if (backoff_ms > 10000) backoff_ms = 10000;
        backoff_ms += (int64_t)((w->id % 7) * 73);
        sleep_ms_interruptible(backoff_ms, ctx);
    }

    return false;
}

static int open_worker_output(const DownloadCtx *ctx, bool reset) {
#ifdef PARDL_POSIX
    /* A symlink can change during the probe. Keep writing to the inode
     * we locked. F_DUPFD_CLOEXEC also prevents inheritance by curl. */
    int fd = fcntl(ctx->lock_fd, F_DUPFD_CLOEXEC, 3);
    if (fd >= 0 && reset && (ftruncate(fd, 0) != 0 || lseek(fd, 0, SEEK_SET) < 0)) {
        /* A duplicate shares its file offset. Rewind on every single-stream retry. */
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
#else
    return open_cloexec(ctx->cfg->output_path, O_RDWR | (reset ? O_CREAT | O_TRUNC : 0), 0666);
#endif
}

static void *parallel_worker_main(void *arg) {
    Worker *w = (Worker *)arg;
    DownloadCtx *ctx = w->ctx;

    int out_fd = open_worker_output(ctx, false);
    if (out_fd < 0) {
        int saved = errno;
        char emsg[256];
        snprintf(emsg, sizeof(emsg), "worker %d failed to open output file: %s",
                 w->id, strerror(saved));
        set_ctx_error(ctx, emsg);
        atomic_store(&w->finished, true);
        return NULL;
    }

    uint8_t *write_buf = (uint8_t *)malloc(WRITE_BUF_SIZE);
    if (!write_buf) {
        close(out_fd);
        set_ctx_error(ctx, "out of memory allocating stream buffer");
        atomic_store(&w->finished, true);
        return NULL;
    }

    for (;;) {
        if (should_stop_ctx(ctx)) break;
        size_t idx = atomic_fetch_add(&ctx->next_chunk, 1);
        if (idx >= ctx->num_chunks) break;

        Chunk *ch = &ctx->chunks[idx];
        if (atomic_load(&ch->cursor) > ch->end) {
            continue; /* Already complete from resume */
        }

        atomic_fetch_add(&ctx->active_streams, 1);
        bool ok = download_chunk(w, out_fd, write_buf, ch);
        atomic_fetch_sub(&ctx->active_streams, 1);

        if (!ok) break;
    }

    free(write_buf);
    close(out_fd);
    atomic_store(&w->finished, true);
    return NULL;
}

/* Single-stream worker for servers that don't support Range requests */
static void *single_worker_main(void *arg) {
    Worker *w = (Worker *)arg;
    DownloadCtx *ctx = w->ctx;
    const Config *cfg = ctx->cfg;

    uint8_t *io_buf = (uint8_t *)malloc(READ_BUF_SIZE);
    if (!io_buf) {
        set_ctx_error(ctx, "out of memory allocating stream buffer");
        atomic_store(&w->finished, true);
        return NULL;
    }

    atomic_fetch_add(&ctx->active_streams, 1);

    for (int attempt = 0; attempt <= cfg->retries && !atomic_load(&g_abort); attempt++) {
        if (attempt > 0) {
            int shift = attempt > 4 ? 4 : attempt;
            int64_t backoff = 500LL << shift;
            if (backoff > 10000) backoff = 10000;
            sleep_ms_interruptible(backoff, ctx);
            if (atomic_load(&g_abort)) break;
        }

        int out_fd = open_worker_output(ctx, true);
        if (out_fd < 0) {
            int saved = errno;
            char emsg[256];
            snprintf(emsg, sizeof(emsg), "failed to open output file: %s", strerror(saved));
            set_ctx_error(ctx, emsg);
            break;
        }
        atomic_store(&ctx->downloaded_bytes, 0);

        char *if_match_hdr = NULL;
        if (ctx->etag && ctx->etag[0] != '\0') {
            size_t elen = strlen(ctx->etag);
            if_match_hdr = (char *)malloc(elen + 16);
            if (!if_match_hdr) {
                close(out_fd);
                set_ctx_error(ctx, "out of memory building If-Match header");
                break;
            }
            memcpy(if_match_hdr, "If-Match: ", 10);
            memcpy(if_match_hdr + 10, ctx->etag, elen + 1);
        }

        pid_t pid = 0;
        int body_fd = -1;
        int hdr_fd = -1;
        int spawn_errno = 0;
        bool spawned = spawn_curl_request(ctx, attempt, NULL, if_match_hdr,
                                          &pid, &body_fd, &hdr_fd, &spawn_errno);
        free(if_match_hdr);
        if (!spawned) {
            close(out_fd);
            if (attempt == cfg->retries) {
                char emsg[256];
                snprintf(emsg, sizeof(emsg),
                         "failed to spawn curl for single-stream download: %s", strerror(spawn_errno));
                set_ctx_error(ctx, emsg);
            }
            continue;
        }

        pthread_mutex_lock(&w->pid_mu);
        w->child_pid = pid;
        pthread_mutex_unlock(&w->pid_mu);
        atomic_store(&w->last_activity_ms, now_ms());

        HttpHeaders h;
        bool hdr_timed_out = false;
        bool hdr_fatal = false;
        char hdr_err[256] = "";
        int64_t hdr_limit_ms = ((int64_t)cfg->timeout_sec + 5) * 1000LL;
        bool hdr_ok = read_final_http_headers_pipe(hdr_fd, &h, ctx, hdr_limit_ms,
                                                   &w->last_activity_ms, &hdr_timed_out,
                                                   hdr_err, sizeof(hdr_err), &hdr_fatal);

        int64_t written = 0;
        bool ok = false;
        bool write_err = false;
        int write_errno = 0;
        bool body_eof = false;
        bool fatal_validation = false;
        char fail_detail[320] = "";
        int64_t probed_total = ctx->probed_total_bytes;
        int64_t req_expected = probed_total;
        atomic_store(&ctx->total_bytes, probed_total);

        bool headers_valid = false;
        if (!hdr_ok) {
            if (hdr_fatal) fatal_validation = true;
            if (hdr_err[0] != '\0') {
                snprintf(fail_detail, sizeof(fail_detail), "single-stream download failed: %s", hdr_err);
            }
        } else {
            bool had_etag = (ctx->etag && ctx->etag[0] != '\0');
            bool had_lm = (ctx->last_modified && ctx->last_modified[0] != '\0');
            bool resp_has_etag = (h.etag && h.etag[0] != '\0');
            bool resp_has_lm = (h.last_modified && h.last_modified[0] != '\0');

            if (h.status_code == 412) {
                fatal_validation = true;
                snprintf(fail_detail, sizeof(fail_detail),
                         "remote file changed during single-stream fallback (HTTP 412 Precondition Failed)");
            } else if (h.status_code != 200) {
                snprintf(fail_detail, sizeof(fail_detail),
                         "single-stream download failed with HTTP %d", h.status_code);
            } else if (has_ambiguous_framing(&h)) {
                fatal_validation = true;
                snprintf(fail_detail, sizeof(fail_detail),
                         "single-stream download received ambiguous HTTP framing (both Transfer-Encoding and Content-Length)");
            } else if (h.content_length_invalid) {
                snprintf(fail_detail, sizeof(fail_detail),
                         "single-stream download received invalid Content-Length");
            } else if (h.etag_invalid || h.last_modified_invalid || h.oom) {
                fatal_validation = true;
                snprintf(fail_detail, sizeof(fail_detail),
                         "single-stream download received oversized or conflicting ETag/Last-Modified validator");
            } else if (had_etag && (!resp_has_etag || strcmp(ctx->etag, h.etag) != 0)) {
                fatal_validation = true;
                snprintf(fail_detail, sizeof(fail_detail),
                         "remote ETag changed or disappeared during single-stream fallback");
            } else if (had_lm && (!resp_has_lm || strcmp(ctx->last_modified, h.last_modified) != 0)) {
                fatal_validation = true;
                snprintf(fail_detail, sizeof(fail_detail),
                         "remote Last-Modified changed or disappeared during single-stream fallback");
            } else if (probed_total >= 0 && h.has_content_length && h.content_length != probed_total) {
                fatal_validation = true;
                snprintf(fail_detail, sizeof(fail_detail),
                         "single-stream Content-Length (%" PRId64 ") does not match probed size (%" PRId64 ")",
                         h.content_length, probed_total);
            } else {
                headers_valid = true;
                if (probed_total < 0 && h.has_content_length && !h.has_transfer_encoding &&
                    h.content_length >= 0) {
                    req_expected = h.content_length;
                    atomic_store(&ctx->total_bytes, req_expected);
                }
            }
        }
        http_headers_free(&h);

        if (headers_valid) {
            bool hdr_open = true;
            uint8_t trailer_discard[4096];

            while (!write_err && !fatal_validation && !atomic_load(&g_abort)) {
                struct pollfd pfds[2];
                int nfds = 0;
                int body_idx = nfds;
                pfds[nfds].fd = body_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;

                int hdr_idx = -1;
                if (hdr_open) {
                    hdr_idx = nfds;
                    pfds[nfds].fd = hdr_fd;
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    nfds++;
                }

                int pr = poll(pfds, (nfds_t)nfds, POLL_STEP_MS);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    break;
                }

                if (hdr_idx >= 0 && (pfds[hdr_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
                    ssize_t tn = read(hdr_fd, trailer_discard, sizeof(trailer_discard));
                    if (tn == 0 || (tn < 0 && errno != EINTR)) {
                        hdr_open = false;
                    }
                }

                if (pr > 0 && (pfds[body_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
                    ssize_t n = read(body_fd, io_buf, READ_BUF_SIZE);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    if (n == 0) {
                        body_eof = true;
                        break;
                    }
                    if (req_expected >= 0 && (written > req_expected - (int64_t)n)) {
                        fatal_validation = true;
                        snprintf(fail_detail, sizeof(fail_detail),
                                 "single-stream response exceeded expected length (%" PRId64 " bytes)",
                                 req_expected);
                        break;
                    }
                    if (!write_all_fd(out_fd, io_buf, (size_t)n)) {
                        write_errno = errno;
                        write_err = true;
                        break;
                    }
                    written += (int64_t)n;
                    atomic_store(&ctx->downloaded_bytes, written);
                    atomic_store(&w->last_activity_ms, now_ms());
                }
            }

            if (body_eof && hdr_open && !fatal_validation && !atomic_load(&g_abort)) {
                drain_pipe_strbuf(hdr_fd, NULL, 0, NULL, NULL, ctx, 500);
            }
        }

        bool need_kill = !headers_valid || fatal_validation || write_err || atomic_load(&g_abort);
        close(body_fd);
        close(hdr_fd);

        int st = 0;
        bool reaped = reap_child_supervised(&w->pid_mu, &w->child_pid, need_kill, 2000, &st);
        if (close(out_fd) != 0 && !write_err) {
            write_errno = errno;
            write_err = true;
        }

        if (!reaped) {
            set_ctx_error(ctx, "failed to reap curl child process in single-stream download");
            break;
        }

        if (write_err) {
            char emsg[256];
            snprintf(emsg, sizeof(emsg), "disk write error during single-stream download: %s",
                     strerror(write_errno));
            set_ctx_error(ctx, emsg);
            break;
        }

        if (fatal_validation) {
            set_ctx_error(ctx, fail_detail);
            break;
        }

        bool curl_ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
        if (headers_valid && body_eof && curl_ok) {
            if (req_expected < 0 || written == req_expected) {
                if (req_expected < 0) atomic_store(&ctx->total_bytes, written);
                ok = true;
            } else {
                snprintf(fail_detail, sizeof(fail_detail),
                         "single-stream download length mismatch (%" PRId64 " / %" PRId64 " bytes)",
                         written, req_expected);
            }
        }

        if (ok) {
            break;
        }
        if (attempt == cfg->retries && !atomic_load(&g_abort)) {
            char emsg[384];
            int curl_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
            if (hdr_timed_out) {
                snprintf(emsg, sizeof(emsg), "single-stream download timed out waiting for headers");
            } else if (fail_detail[0] != '\0') {
                snprintf(emsg, sizeof(emsg), "%s", fail_detail);
            } else if (curl_code > 0) {
                snprintf(emsg, sizeof(emsg),
                         "single-stream download failed (curl exit %d: %s, %" PRId64 " bytes written)",
                         curl_code, curl_exit_desc(curl_code), written);
            } else {
                snprintf(emsg, sizeof(emsg),
                         "single-stream download incomplete (%" PRId64 " / %" PRId64 " bytes)",
                         written, req_expected);
            }
            set_ctx_error(ctx, emsg);
        }
    }

    atomic_fetch_sub(&ctx->active_streams, 1);
    free(io_buf);
    atomic_store(&w->finished, true);
    return NULL;
}

static void kill_all_children(DownloadCtx *ctx) {
    for (int i = 0; i < ctx->num_workers; i++) {
        pthread_mutex_lock(&ctx->workers[i].pid_mu);
        pid_t p = ctx->workers[i].child_pid;
        if (p > 0) kill(p, SIGKILL);
        pthread_mutex_unlock(&ctx->workers[i].pid_mu);
    }
}

static void run_coordinator_loop(DownloadCtx *ctx, int64_t start_ms, int64_t initial_downloaded,
                                 bool save_state) {
    int64_t last_report_ms = start_ms;
    int64_t last_reported_bytes = initial_downloaded;
    int64_t watchdog_limit_ms = ((int64_t)ctx->cfg->timeout_sec + 5) * 1000LL;

    for (;;) {
        bool all_done = true;
        int64_t tnow = now_ms();

        for (int i = 0; i < ctx->num_workers; i++) {
            if (!atomic_load(&ctx->workers[i].finished)) {
                all_done = false;
                /* Hard watchdog safety net if curl hangs past timeout + 5s */
                int64_t last_act = atomic_load(&ctx->workers[i].last_activity_ms);
                if (last_act > 0 && (tnow - last_act) > watchdog_limit_ms) {
                    pthread_mutex_lock(&ctx->workers[i].pid_mu);
                    pid_t p = ctx->workers[i].child_pid;
                    if (p > 0) kill(p, SIGKILL);
                    pthread_mutex_unlock(&ctx->workers[i].pid_mu);
                    atomic_store(&ctx->workers[i].last_activity_ms, tnow);
                }
            } else {
                /* Retry reaping any unresolved child PID retained by a finished worker */
                try_reap_pid_once(&ctx->workers[i].pid_mu, &ctx->workers[i].child_pid, true, NULL);
            }
        }

        retry_retained_children(false);

        if (should_stop_ctx(ctx)) {
            kill_all_children(ctx);
        }

        if (all_done) break;

        if (tnow - last_report_ms >= STATUS_INTERVAL_MS) {
            int64_t cur_bytes = atomic_load(&ctx->downloaded_bytes);
            int64_t tot_bytes = atomic_load(&ctx->total_bytes);
            int active = atomic_load(&ctx->active_streams);
            double dt = (double)(tnow - last_report_ms) / 1000.0;
            double bps = dt > 0.0 ? (double)(cur_bytes - last_reported_bytes) / dt : 0.0;
            if (bps < 0.0) bps = 0.0;

            if (!ctx->cfg->quiet) {
                double done_mib = (double)cur_bytes / (1024.0 * 1024.0);
                double speed_mib = bps / (1024.0 * 1024.0);
                if (tot_bytes > 0) {
                    double tot_mib = (double)tot_bytes / (1024.0 * 1024.0);
                    double pct = 100.0 * (double)cur_bytes / (double)tot_bytes;
                    if (pct > 100.0) pct = 100.0;
                    printf("[%5.1f%%] %.2f / %.2f MiB | %.2f MiB/s | streams: %d\n",
                           pct, done_mib, tot_mib, speed_mib, active);
                } else {
                    printf("[  ?  ] %.2f MiB | %.2f MiB/s | streams: %d\n",
                           done_mib, speed_mib, active);
                }
                fflush(stdout);
            }

            if (save_state) {
                int serr = 0;
                if (!save_ctx_state(ctx, &serr)) {
                    char emsg[256];
                    snprintf(emsg, sizeof(emsg), "failed to persist resume state: %s",
                             strerror(serr));
                    set_ctx_error(ctx, emsg);
                }
            }
            int st_err = 0;
            if (!write_status_json(ctx->cfg, tot_bytes, cur_bytes, (int64_t)bps,
                                   active, false, &st_err)) {
                fprintf(stderr, "warning: failed to update status file %s: %s\n",
                        ctx->cfg->status_path, strerror(st_err));
            }

            last_report_ms = now_ms();
            last_reported_bytes = cur_bytes;
        }

        struct timespec ts = {0, TICK_MS * 1000000L};
        nanosleep(&ts, NULL);
    }
}

/* Overflow-safe ceiling division for positive a, b */
static int64_t ceil_div_i64(int64_t a, int64_t b) {
    return (a / b) + ((a % b) != 0 ? 1 : 0);
}

/* Partition [0, total_bytes) where [0, existing_prefix) is already downloaded on disk. */
static bool build_chunks(int64_t total_bytes, int64_t existing_prefix, int streams,
                         int64_t user_chunk_size, bool is_sparse,
                         Chunk **out_chunks, size_t *out_count,
                         char *err_buf, size_t err_cap) {
    if (total_bytes <= 0 || existing_prefix < 0 || existing_prefix >= total_bytes || streams < 1) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "invalid chunk planning parameters");
        return false;
    }

    int64_t remaining = total_bytes - existing_prefix;
    int64_t csize = user_chunk_size;
    if (csize <= 0) {
        csize = ceil_div_i64(remaining, (int64_t)streams);
        if (csize < MIN_AUTO_CHUNK_BYTES) csize = MIN_AUTO_CHUNK_BYTES;
        /* On non-sparse filesystems (exFAT/FAT32), cap auto chunk size for large files (>512 MiB)
         * so workers sweep sequentially with bounded VDL lead instead of triggering a multi-GB zero-fill. */
        if (!is_sparse && remaining > NONSPARSE_CAP_THRESHOLD && csize > MAX_NONSPARSE_AUTO_CHUNK) {
            csize = MAX_NONSPARSE_AUTO_CHUNK;
        }
    }

    int64_t prefix_chunk = (existing_prefix > 0) ? 1 : 0;
    int64_t max_tail = (int64_t)MAX_CHUNKS - prefix_chunk;
    int64_t tail_chunks_i64 = ceil_div_i64(remaining, csize);
    if (tail_chunks_i64 <= 0 || tail_chunks_i64 > max_tail) {
        int64_t suggested = ceil_div_i64(remaining, max_tail);
        if (suggested < MIN_USER_CHUNK_BYTES) suggested = MIN_USER_CHUNK_BYTES;
        if (err_buf && err_cap > 0) {
            snprintf(err_buf, err_cap,
                     "chunk count %" PRId64 " exceeds maximum (%d); use --chunk-size >= %" PRId64 " bytes",
                     tail_chunks_i64 + prefix_chunk, MAX_CHUNKS, suggested);
        }
        return false;
    }

    size_t total_chunks = (size_t)(tail_chunks_i64 + prefix_chunk);
    Chunk *chunks = (Chunk *)calloc(total_chunks, sizeof(Chunk));
    if (!chunks) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "out of memory planning %zu chunks", total_chunks);
        return false;
    }

    size_t idx = 0;
    if (existing_prefix > 0) {
        chunks[idx].start = 0;
        chunks[idx].end = existing_prefix - 1;
        atomic_init(&chunks[idx].cursor, existing_prefix);
        idx++;
    }

    int64_t pos = existing_prefix;
    while (pos < total_bytes) {
        int64_t rem = total_bytes - pos;
        int64_t len = rem < csize ? rem : csize;
        int64_t end = pos + (len - 1);
        chunks[idx].start = pos;
        chunks[idx].end = end;
        atomic_init(&chunks[idx].cursor, pos);
        idx++;
        if (end == total_bytes - 1) break;
        pos = end + 1;
    }

    *out_chunks = chunks;
    *out_count = idx;
    return true;
}

static bool parse_int_arg(const char *s, int min_v, int max_v, int *out) {
    if (!s || *s == '\0') return false;
    char *endp = NULL;
    errno = 0;
    long v = strtol(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0') return false;
    if (v < min_v || v > max_v) return false;
    *out = (int)v;
    return true;
}

static bool parse_size_arg(const char *s, int64_t *out) {
    if (!s || *s == '\0') return false;
    char *endp = NULL;
    errno = 0;
    long long v = strtoll(s, &endp, 10);
    if (errno != 0 || endp == s || v <= 0) return false;
    int64_t mult = 1;
    if (*endp != '\0') {
        if (strcasecmp(endp, "k") == 0 || strcasecmp(endp, "kb") == 0 || strcasecmp(endp, "kib") == 0) {
            mult = 1024LL;
        } else if (strcasecmp(endp, "m") == 0 || strcasecmp(endp, "mb") == 0 || strcasecmp(endp, "mib") == 0) {
            mult = 1024LL * 1024LL;
        } else if (strcasecmp(endp, "g") == 0 || strcasecmp(endp, "gb") == 0 || strcasecmp(endp, "gib") == 0) {
            mult = 1024LL * 1024LL * 1024LL;
        } else {
            return false;
        }
    }
    if ((int64_t)v > INT64_MAX / mult) return false;
    *out = (int64_t)v * mult;
    return true;
}

static bool has_crlf(const char *s) {
    if (!s) return false;
    for (const char *p = s; *p; p++) {
        if (*p == '\r' || *p == '\n') return true;
    }
    return false;
}

static bool validate_custom_header(const char *hdr, char *err_buf, size_t err_cap) {
    if (!hdr || hdr[0] == '\0') {
        snprintf(err_buf, err_cap, "--header value must not be empty");
        return false;
    }
    if (hdr[0] == '@') {
        snprintf(err_buf, err_cap, "--header file syntax ('@file') is not allowed");
        return false;
    }
    if (has_crlf(hdr)) {
        snprintf(err_buf, err_cap, "--header must not contain CR or LF line breaks");
        return false;
    }
    const char *colon = strchr(hdr, ':');
    if (!colon || colon == hdr) {
        snprintf(err_buf, err_cap, "--header must be in 'Name: Value' format");
        return false;
    }
    for (const char *p = hdr; p < colon; p++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c >= 0x7f) {
            snprintf(err_buf, err_cap, "--header contains invalid character in header name");
            return false;
        }
    }
    if (header_name_equals(hdr, "Range") ||
        header_name_equals(hdr, "If-Range") ||
        header_name_equals(hdr, "If-Match") ||
        header_name_equals(hdr, "If-Unmodified-Since")) {
        snprintf(err_buf, err_cap, "--header must not override managed transfer header (Range / If-*)");
        return false;
    }
    return true;
}

static void print_usage(FILE *fp) {
    fprintf(fp,
        "Usage: pardl <url> <output-file> [options]\n\n"
        "Options:\n"
        "  --streams N            Concurrent streams (default: 64, min: 1, max: 128)\n"
        "  --header \"Name: Val\"   Custom HTTP header (repeatable)\n"
        "  --user-agent \"...\"     Custom User-Agent string\n"
        "  --retries N            Retries per chunk (default: 5)\n"
        "  --status <file>        JSON status file updated every ~2 s\n"
        "  --timeout <sec>        Per-request connect/idle timeout in seconds (default: 60)\n"
        "  --chunk-size <bytes>   Chunk size in bytes (auto: ceil(total/N), min 1 MiB)\n"
        "  --resume               Resume partial output file if present (default: ON)\n"
        "  --no-resume            Overwrite output file from scratch\n"
        "  --quiet                Suppress periodic progress output\n"
        "  --version              Show version and exit\n"
        "  -h, --help             Show this help\n");
}

static bool parse_cli(int argc, char **argv, Config *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->streams = DEFAULT_STREAMS;
    cfg->retries = DEFAULT_RETRIES;
    cfg->timeout_sec = DEFAULT_TIMEOUT_SEC;
    cfg->chunk_size = 0;
    cfg->resume = true;
    cfg->quiet = false;

    const char *pos_args[2] = {NULL, NULL};
    int pos_count = 0;
    bool end_opts = false;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!end_opts && strcmp(a, "--") == 0) {
            end_opts = true;
            continue;
        }
        if (!end_opts && a[0] == '-' && a[1] != '\0') {
            const char *opt = a;
            const char *eq_val = NULL;
            char opt_name[64];

            const char *eq = strchr(a, '=');
            if (eq && a[1] == '-') {
                size_t nlen = (size_t)(eq - a);
                if (nlen >= sizeof(opt_name)) {
                    fprintf(stderr, "error: unknown option: %s\n", a);
                    return false;
                }
                memcpy(opt_name, a, nlen);
                opt_name[nlen] = '\0';
                opt = opt_name;
                eq_val = eq + 1;
            }

            if (strcmp(opt, "-h") == 0 || strcmp(opt, "--help") == 0) {
                if (eq_val) {
                    fprintf(stderr, "error: option %s does not accept a value\n", opt);
                    return false;
                }
                print_usage(stdout);
                exit(0);
            } else if (strcmp(opt, "--version") == 0) {
                if (eq_val) {
                    fprintf(stderr, "error: option %s does not accept a value\n", opt);
                    return false;
                }
                printf("pardl %s\n", PARDL_VERSION);
                exit(0);
            } else if (strcmp(opt, "--resume") == 0) {
                if (eq_val) {
                    fprintf(stderr, "error: option %s does not accept a value\n", opt);
                    return false;
                }
                cfg->resume = true;
            } else if (strcmp(opt, "--no-resume") == 0) {
                if (eq_val) {
                    fprintf(stderr, "error: option %s does not accept a value\n", opt);
                    return false;
                }
                cfg->resume = false;
            } else if (strcmp(opt, "--quiet") == 0 || strcmp(opt, "-q") == 0) {
                if (eq_val) {
                    fprintf(stderr, "error: option %s does not accept a value\n", opt);
                    return false;
                }
                cfg->quiet = true;
            } else {
                const char *val = eq_val;
                if (!val) {
                    if (i + 1 >= argc) {
                        fprintf(stderr, "error: option %s requires a value\n", opt);
                        return false;
                    }
                    val = argv[++i];
                }

                if (strcmp(opt, "--streams") == 0) {
                    if (!parse_int_arg(val, MIN_STREAMS, MAX_STREAMS, &cfg->streams)) {
                        fprintf(stderr, "error: --streams must be between %d and %d\n",
                                MIN_STREAMS, MAX_STREAMS);
                        return false;
                    }
                } else if (strcmp(opt, "--header") == 0 || strcmp(opt, "-H") == 0) {
                    if (cfg->header_count >= MAX_HEADERS) {
                        fprintf(stderr, "error: too many --header options (max %d)\n", MAX_HEADERS);
                        return false;
                    }
                    char herr[160];
                    if (!validate_custom_header(val, herr, sizeof(herr))) {
                        fprintf(stderr, "error: %s\n", herr);
                        return false;
                    }
                    if (is_sensitive_origin_header(val)) {
                        cfg->has_origin_creds = true;
                    }
                    cfg->headers[cfg->header_count++] = val;
                } else if (strcmp(opt, "--user-agent") == 0 || strcmp(opt, "-A") == 0) {
                    if (has_crlf(val)) {
                        fprintf(stderr, "error: --user-agent must not contain CR or LF\n");
                        return false;
                    }
                    cfg->user_agent = val;
                } else if (strcmp(opt, "--retries") == 0) {
                    if (!parse_int_arg(val, 0, MAX_RETRIES, &cfg->retries)) {
                        fprintf(stderr, "error: --retries must be between 0 and %d\n", MAX_RETRIES);
                        return false;
                    }
                } else if (strcmp(opt, "--status") == 0) {
                    if (val[0] == '\0') {
                        fprintf(stderr, "error: --status path must not be empty\n");
                        return false;
                    }
                    cfg->status_path = val;
                } else if (strcmp(opt, "--timeout") == 0) {
                    if (!parse_int_arg(val, 1, 86400, &cfg->timeout_sec)) {
                        fprintf(stderr, "error: --timeout must be between 1 and 86400 seconds\n");
                        return false;
                    }
                } else if (strcmp(opt, "--chunk-size") == 0) {
                    if (!parse_size_arg(val, &cfg->chunk_size) || cfg->chunk_size < MIN_USER_CHUNK_BYTES) {
                        fprintf(stderr, "error: --chunk-size must be >= %d bytes\n", MIN_USER_CHUNK_BYTES);
                        return false;
                    }
                } else {
                    fprintf(stderr, "error: unknown option: %s\n", opt);
                    return false;
                }
            }
        } else {
            if (pos_count >= 2) {
                fprintf(stderr, "error: unexpected positional argument: %s\n", a);
                return false;
            }
            pos_args[pos_count++] = a;
        }
    }

    if (pos_count < 2) {
        print_usage(stderr);
        return false;
    }
    cfg->url = pos_args[0];
    cfg->output_path = pos_args[1];

#ifdef PARDL_POSIX
    /* POSIX argv can contain arbitrary bytes, but these two strings must
     * round-trip through the UTF-8 status document. */
    if (cfg->status_path && (!valid_utf8(cfg->url) || !valid_utf8(cfg->output_path))) {
        fprintf(stderr, "error: --status requires a UTF-8 URL and output path\n");
        return false;
    }
#endif
    if (has_crlf(cfg->url)) {
        fprintf(stderr, "error: URL must not contain CR or LF\n");
        return false;
    }
    UrlOrigin orig;
    if (!parse_url_origin(cfg->url, &orig)) {
        fprintf(stderr, "error: URL must use http:// or https:// with a valid host\n");
        return false;
    }
    if (orig.has_userinfo) {
        cfg->has_origin_creds = true;
    }
    if (cfg->output_path[0] == '\0') {
        fprintf(stderr, "error: output path must not be empty\n");
        return false;
    }
    return true;
}

static void report_terminal_status(const Config *cfg, int64_t total_bytes,
                                   int64_t downloaded_bytes, int64_t speed_bps,
                                   bool done, int *exit_code) {
    int st_err = 0;
    if (!write_status_json(cfg, total_bytes, downloaded_bytes, speed_bps, 0, done, &st_err)) {
        fprintf(stderr, "error: failed to write final status file %s: %s\n",
                cfg->status_path, strerror(st_err));
        if (*exit_code == 0) *exit_code = 1;
    }
}

static int run_single_stream_fallback(const Config *cfg, const RequestUrls *urls,
                                      int64_t total_bytes, const char *etag,
                                      const char *last_modified, const char *state_path,
                                      const PathList *legacy_sidecars, int lock_fd) {
    /* Maintain B1 invariant: truncate any preallocated output file BEFORE removing sidecars
     * so an incomplete full-length file can never exist without a sidecar. */
    if (ftruncate(lock_fd, 0) != 0) {
        int saved = errno;
        fprintf(stderr, "error: failed to reset output file before single-stream fallback: %s\n",
                strerror(saved));
        int ec = 1;
        report_terminal_status(cfg, total_bytes, 0, 0, false, &ec);
        return ec;
    }

    if (state_path && unlink(state_path) != 0 && errno != ENOENT) {
        int saved = errno;
        fprintf(stderr, "error: failed to remove resume state %s before single-stream download: %s\n",
                state_path, strerror(saved));
        int ec = 1;
        report_terminal_status(cfg, total_bytes, 0, 0, false, &ec);
        return ec;
    }
    {
        int uerr = 0;
        const char *ufailed = NULL;
        if (!unlink_legacy_sidecars_checked(legacy_sidecars, &uerr, &ufailed)) {
            fprintf(stderr, "error: failed to remove legacy resume state %s before single-stream download: %s\n",
                    ufailed, strerror(uerr));
            int ec = 1;
            report_terminal_status(cfg, total_bytes, 0, 0, false, &ec);
            return ec;
        }
    }

    if (atomic_load(&g_abort)) {
        fprintf(stderr, "error: download interrupted\n");
        int ec = 130;
        report_terminal_status(cfg, total_bytes, 0, 0, false, &ec);
        return ec;
    }

    DownloadCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.cfg = cfg;
    ctx.lock_fd = lock_fd;
    ctx.urls = urls;
    ctx.probed_total_bytes = total_bytes;
    if ((etag && etag[0] != '\0' && !replace_strdup(&ctx.etag, etag)) ||
        (last_modified && last_modified[0] != '\0' && !replace_strdup(&ctx.last_modified, last_modified))) {
        free(ctx.etag);
        free(ctx.last_modified);
        fprintf(stderr, "error: out of memory storing validators\n");
        int ec = 1;
        report_terminal_status(cfg, total_bytes, 0, 0, false, &ec);
        return ec;
    }
    atomic_init(&ctx.total_bytes, total_bytes);
    atomic_init(&ctx.downloaded_bytes, 0);
    atomic_init(&ctx.active_streams, 0);
    atomic_init(&ctx.failed, false);
    atomic_init(&ctx.fallback_single, false);
    if (pthread_mutex_init(&ctx.err_mu, NULL) != 0) {
        fprintf(stderr, "error: failed to initialize mutex\n");
        free(ctx.etag);
        free(ctx.last_modified);
        int ec = 1;
        report_terminal_status(cfg, total_bytes, 0, 0, false, &ec);
        return ec;
    }
    if (pthread_mutex_init(&ctx.val_mu, NULL) != 0) {
        fprintf(stderr, "error: failed to initialize validator mutex\n");
        pthread_mutex_destroy(&ctx.err_mu);
        free(ctx.etag);
        free(ctx.last_modified);
        int ec = 1;
        report_terminal_status(cfg, total_bytes, 0, 0, false, &ec);
        return ec;
    }

    Worker *worker = (Worker *)calloc(1, sizeof(Worker));
    if (!worker) {
        fprintf(stderr, "error: out of memory allocating worker\n");
        pthread_mutex_destroy(&ctx.val_mu);
        pthread_mutex_destroy(&ctx.err_mu);
        free(ctx.etag);
        free(ctx.last_modified);
        int ec = 1;
        report_terminal_status(cfg, total_bytes, 0, 0, false, &ec);
        return ec;
    }
    worker->id = 0;
    worker->ctx = &ctx;
    if (pthread_mutex_init(&worker->pid_mu, NULL) != 0) {
        fprintf(stderr, "error: failed to initialize worker mutex\n");
        free(worker);
        pthread_mutex_destroy(&ctx.val_mu);
        pthread_mutex_destroy(&ctx.err_mu);
        free(ctx.etag);
        free(ctx.last_modified);
        int ec = 1;
        report_terminal_status(cfg, total_bytes, 0, 0, false, &ec);
        return ec;
    }

    ctx.workers = worker;
    ctx.num_workers = 1;

    int64_t t0 = now_ms();
    atomic_init(&worker->last_activity_ms, t0);
    atomic_init(&worker->finished, false);

    int st_err = 0;
    if (!write_status_json(cfg, total_bytes, 0, 0, 1, false, &st_err)) {
        fprintf(stderr, "error: failed to write status file %s: %s\n",
                cfg->status_path, strerror(st_err));
        reclaim_workers(worker, 1);
        pthread_mutex_destroy(&ctx.val_mu);
        pthread_mutex_destroy(&ctx.err_mu);
        free(ctx.etag);
        free(ctx.last_modified);
        return 1;
    }

    if (pthread_create(&worker->thread, NULL, single_worker_main, worker) != 0) {
        fprintf(stderr, "error: failed to start download thread\n");
        reclaim_workers(worker, 1);
        pthread_mutex_destroy(&ctx.val_mu);
        pthread_mutex_destroy(&ctx.err_mu);
        free(ctx.etag);
        free(ctx.last_modified);
        int ec = 1;
        report_terminal_status(cfg, total_bytes, 0, 0, false, &ec);
        return ec;
    }

    run_coordinator_loop(&ctx, t0, 0, false);
    pthread_join(worker->thread, NULL);
    if (!reclaim_workers(worker, 1)) {
        set_ctx_error(&ctx, "curl child process could not be reaped");
    }
    ctx.workers = NULL;

    int64_t elapsed_ms = now_ms() - t0;
    if (elapsed_ms < 1) elapsed_ms = 1;
    int64_t final_bytes = atomic_load(&ctx.downloaded_bytes);
    int64_t exp_total = atomic_load(&ctx.total_bytes);
    int64_t avg_bps = (int64_t)((double)final_bytes * 1000.0 / (double)elapsed_ms);

    int exit_code = 0;
    if (atomic_load(&g_abort)) {
        fprintf(stderr, "error: download interrupted\n");
        exit_code = 130;
        report_terminal_status(cfg, exp_total, final_bytes, 0, false, &exit_code);
    } else if (atomic_load(&ctx.failed)) {
        fprintf(stderr, "error: %s\n", ctx.err_msg[0] ? ctx.err_msg : "single-stream download failed");
        exit_code = 1;
        report_terminal_status(cfg, exp_total, final_bytes, 0, false, &exit_code);
    } else {
        struct stat st;
        if (fstat(lock_fd, &st) != 0) {
            int saved = errno;
            fprintf(stderr, "error: cannot stat final output file %s: %s\n",
                    cfg->output_path, strerror(saved));
            exit_code = 1;
            report_terminal_status(cfg, exp_total, final_bytes, 0, false, &exit_code);
        } else if (exp_total >= 0 && (int64_t)st.st_size != exp_total) {
            fprintf(stderr, "error: final file size mismatch (actual %" PRId64 ", expected %" PRId64 ")\n",
                    (int64_t)st.st_size, exp_total);
            exit_code = 1;
            report_terminal_status(cfg, exp_total, (int64_t)st.st_size, 0, false, &exit_code);
        } else {
            report_terminal_status(cfg, (int64_t)st.st_size, (int64_t)st.st_size, avg_bps, true, &exit_code);
            if (exit_code == 0 && !cfg->quiet) {
                double mib = (double)st.st_size / (1024.0 * 1024.0);
                double avg_mib = (double)avg_bps / (1024.0 * 1024.0);
                printf("[100.0%%] %.2f / %.2f MiB | avg %.2f MiB/s | done in %.2fs (single stream)\n",
                       mib, mib, avg_mib, (double)elapsed_ms / 1000.0);
                fflush(stdout);
            }
        }
    }

    pthread_mutex_destroy(&ctx.val_mu);
    pthread_mutex_destroy(&ctx.err_mu);
    free(ctx.etag);
    free(ctx.last_modified);
    return exit_code;
}

static int acquire_output_lock(const char *path, bool create_if_missing,
                               bool *out_created_new) {
    if (out_created_new) *out_created_new = false;
    int fd = -1;
    if (create_if_missing) {
        fd = open_cloexec(path, O_RDWR | O_CREAT | O_EXCL, 0666);
        if (fd >= 0) {
            if (out_created_new) *out_created_new = true;
        } else if (errno == EEXIST) {
            fd = open_cloexec(path, O_RDWR, 0666);
        }
    } else {
        fd = open_cloexec(path, O_RDWR, 0666);
    }
    if (fd < 0) {
        int saved = errno;
        fprintf(stderr, "error: cannot open %s: %s\n", path, strerror(saved));
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int saved = errno;
        close(fd);
        if (saved == EAGAIN || saved == EWOULDBLOCK) {
            fprintf(stderr, "error: output file is locked by another process: %s\n", path);
        } else {
            fprintf(stderr, "error: cannot lock output file %s: %s\n", path, strerror(saved));
        }
        return -1;
    }
    return fd;
}

int main(int argc, char **argv) {
    Config cfg;
    if (!parse_cli(argc, argv, &cfg)) {
        return 2;
    }

    /* Derive sidecar path from the OS-resolved canonical long output path so Windows 8.3
     * short aliases (e.g. SOMELO~1.BIN) always map to the real long-filename sidecar, and
     * also detect any legacy 8.3 short-name sidecars (e.g. SOMELO~1.BIN.pardl) BEFORE
     * touching any file or publishing status. */
    bool bad_out_syntax = false;
    char *state_path = derive_state_path(cfg.output_path, &bad_out_syntax);
    if (!state_path) {
        return bad_out_syntax ? 2 : 1;
    }

    PathList legacy_sidecars = {0};
    int legacy_err = 0;
    if (!find_legacy_alias_sidecars(cfg.output_path, state_path, NULL, &legacy_sidecars, &legacy_err)) {
        fprintf(stderr, "error: cannot inspect parent directory for legacy resume state: %s\n",
                strerror(legacy_err));
        path_list_free(&legacy_sidecars);
        free(state_path);
        return 1;
    }

    /* Validate all artifact paths BEFORE touching any file on disk */
    if (!validate_artifact_paths(&cfg, state_path, &legacy_sidecars)) {
        path_list_free(&legacy_sidecars);
        free(state_path);
        return 2;
    }

    /* Verify curl >= 8.10.0 is available (required for -D % header pipe isolation) */
    if (!check_curl_version()) {
        path_list_free(&legacy_sidecars);
        free(state_path);
        retry_retained_children(true);
        return 1;
    }

#ifdef PARDL_POSIX
    /* Keep both handlers installed while an interrupted transfer checkpoints. */
    struct sigaction action = {0};
    action.sa_handler = on_signal;
    if (sigemptyset(&action.sa_mask) != 0 || sigaction(SIGINT, &action, NULL) != 0 ||
        sigaction(SIGTERM, &action, NULL) != 0) {
        fprintf(stderr, "error: cannot install interrupt handlers: %s\n", strerror(errno));
        path_list_free(&legacy_sidecars);
        free(state_path);
        retry_retained_children(true);
        return 1;
    }
#else
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
#endif

    /* Acquire exclusive output lock BEFORE publishing initial status so a rejected
     * second writer can never overwrite the active writer's status JSON. */
    bool created_new_out = false;
    int lock_fd = acquire_output_lock(cfg.output_path, true, &created_new_out);
    if (lock_fd < 0) {
        path_list_free(&legacy_sidecars);
        free(state_path);
        retry_retained_children(true);
        return 1;
    }
    bool out_existed_before = !created_new_out;

    struct stat out_st;
    if (fstat(lock_fd, &out_st) != 0) {
        int saved = errno;
        fprintf(stderr, "error: cannot stat locked output file %s: %s\n",
                cfg.output_path, strerror(saved));
        close(lock_fd);
        if (created_new_out) unlink(cfg.output_path);
        path_list_free(&legacy_sidecars);
        free(state_path);
        retry_retained_children(true);
        return 1;
    }

    /* Re-resolve sidecar path and legacy 8.3 sidecars after lock (now output definitely exists
     * on disk) and re-verify collisions so concurrent 8.3 creation or OS aliases can never diverge. */
    {
        bool post_bad = false;
        char *post_state_path = derive_state_path(cfg.output_path, &post_bad);
        if (!post_state_path) {
            close(lock_fd);
            if (created_new_out) unlink(cfg.output_path);
            path_list_free(&legacy_sidecars);
            free(state_path);
            retry_retained_children(true);
            return post_bad ? 2 : 1;
        }
        free(state_path);
        state_path = post_state_path;
        if (!find_legacy_alias_sidecars(cfg.output_path, state_path, &out_st,
                                        &legacy_sidecars, &legacy_err)) {
            fprintf(stderr, "error: cannot inspect parent directory for legacy resume state: %s\n",
                    strerror(legacy_err));
            close(lock_fd);
            if (created_new_out) unlink(cfg.output_path);
            path_list_free(&legacy_sidecars);
            free(state_path);
            retry_retained_children(true);
            return 1;
        }
        if (!validate_artifact_paths(&cfg, state_path, &legacy_sidecars)) {
            close(lock_fd);
            if (created_new_out) unlink(cfg.output_path);
            path_list_free(&legacy_sidecars);
            free(state_path);
            retry_retained_children(true);
            return 2;
        }
    }

    /* Post-lock runtime identity check against OS-resolved filesystem aliases */
    if (!verify_locked_output_identity(&cfg, state_path, &out_st)) {
        close(lock_fd);
        if (created_new_out) unlink(cfg.output_path);
        path_list_free(&legacy_sidecars);
        free(state_path);
        retry_retained_children(true);
        return 2;
    }

    /* Publish initial status immediately (validates status directory and clears stale done:true) */
    int st_err = 0;
    if (!write_status_json(&cfg, -1, 0, 0, 0, false, &st_err)) {
        fprintf(stderr, "error: cannot write status file %s: %s\n",
                cfg.status_path, strerror(st_err));
        close(lock_fd);
        if (created_new_out) unlink(cfg.output_path);
        path_list_free(&legacy_sidecars);
        free(state_path);
        retry_retained_children(true);
        return 1;
    }

#ifdef PARDL_POSIX
    /* If both names were missing on a case-folding filesystem, an initial
     * status write may have created the checkpoint name too. Detect that
     * before the probe can consume JSON as a checkpoint or overwrite it. */
    if (cfg.status_path) {
        struct stat status_st, state_st;
        if ((lstat(state_path, &state_st) == 0 && lstat(cfg.status_path, &status_st) == 0 &&
             state_st.st_dev == status_st.st_dev && state_st.st_ino == status_st.st_ino) ||
            status_is_checkpoint(cfg.status_path, &out_st)) {
            fprintf(stderr, "error: --status aliases the resume state path\n");
            unlink(cfg.status_path);
            if (created_new_out) unlink(cfg.output_path);
            close(lock_fd);
            path_list_free(&legacy_sidecars);
            free(state_path);
            retry_retained_children(true);
            return 2;
        }
    }
#endif

    ProbeResult probe;
    if (!probe_target(&cfg, &probe)) {
        int ec = atomic_load(&g_abort) ? 130 : 1;
        if (ec == 130) {
            fprintf(stderr, "error: download interrupted during probe\n");
        } else {
            fprintf(stderr, "error: failed to probe URL: %s\n",
                    probe.err_msg[0] ? probe.err_msg : "unknown error");
        }
        report_terminal_status(&cfg, -1, 0, 0, false, &ec);
        close(lock_fd);
        if (created_new_out) unlink(cfg.output_path);
        probe_result_free(&probe);
        path_list_free(&legacy_sidecars);
        free(state_path);
        retry_retained_children(true);
        return ec;
    }

    if (atomic_load(&g_abort)) {
        fprintf(stderr, "error: download interrupted\n");
        int ec = 130;
        report_terminal_status(&cfg, probe.total_bytes, 0, 0, false, &ec);
        close(lock_fd);
        if (created_new_out) unlink(cfg.output_path);
        probe_result_free(&probe);
        path_list_free(&legacy_sidecars);
        free(state_path);
        retry_retained_children(true);
        return ec;
    }

    RequestUrls urls = select_request_urls(&cfg, &probe);

    /* Check canonical sidecar accessibility and refuse ambiguous dual/multiple checkpoints
     * BEFORE any destructive branch (empty-file, single-stream fallback, or truncation). */
    bool canon_exists = false;
    if (cfg.resume && out_existed_before) {
        struct stat canon_st;
        int canon_stat_err = 0;
        if (stat(state_path, &canon_st) == 0) {
            canon_exists = true;
        } else if (errno != ENOENT) {
            canon_stat_err = errno;
        }

        if (canon_stat_err != 0) {
            fprintf(stderr, "error: cannot inspect resume state %s: %s\n",
                    state_path, strerror(canon_stat_err));
            close(lock_fd);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, 0, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }

        if ((canon_exists && legacy_sidecars.count > 0) || legacy_sidecars.count > 1) {
            if (canon_exists) {
                fprintf(stderr,
                        "error: ambiguous resume state: both canonical sidecar (%s) and legacy "
                        "alias sidecar (%s) exist; remove the unwanted sidecar or pass --no-resume\n",
                        state_path, legacy_sidecars.paths[0]);
            } else {
                fprintf(stderr,
                        "error: ambiguous resume state: multiple legacy alias sidecars exist (%s, %s); "
                        "remove stale sidecars or pass --no-resume\n",
                        legacy_sidecars.paths[0], legacy_sidecars.paths[1]);
            }
            close(lock_fd);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, 0, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }
    }

    /* Handle valid empty 0-byte remote file */
    if (probe.total_bytes == 0) {
        if (ftruncate(lock_fd, 0) != 0) {
            int saved = errno;
            fprintf(stderr, "error: cannot truncate %s: %s\n", cfg.output_path, strerror(saved));
            close(lock_fd);
            if (created_new_out) unlink(cfg.output_path);
            int ec = 1;
            report_terminal_status(&cfg, 0, 0, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }
        if (unlink(state_path) != 0 && errno != ENOENT) {
            int saved = errno;
            fprintf(stderr, "error: failed to remove resume state %s for empty file: %s\n",
                    state_path, strerror(saved));
            close(lock_fd);
            int ec = 1;
            report_terminal_status(&cfg, 0, 0, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }
        {
            int uerr = 0;
            const char *ufailed = NULL;
            if (!unlink_legacy_sidecars_checked(&legacy_sidecars, &uerr, &ufailed)) {
                fprintf(stderr, "error: failed to remove legacy resume state %s for empty file: %s\n",
                        ufailed, strerror(uerr));
                close(lock_fd);
                int ec = 1;
                report_terminal_status(&cfg, 0, 0, 0, false, &ec);
                path_list_free(&legacy_sidecars);
                free(state_path);
                probe_result_free(&probe);
                retry_retained_children(true);
                return ec;
            }
        }
        close(lock_fd);
        int ec = 0;
        report_terminal_status(&cfg, 0, 0, 0, true, &ec);
        if (ec == 0 && !cfg.quiet) {
            printf("[100.0%%] 0.00 / 0.00 MiB | done (empty file)\n");
            fflush(stdout);
        }
        path_list_free(&legacy_sidecars);
        free(state_path);
        probe_result_free(&probe);
        retry_retained_children(true);
        return ec;
    }

    /* Fall back immediately to single stream if server does not support Range or size unknown */
    if (!probe.supports_range || probe.total_bytes < 0) {
        if (!cfg.quiet) {
            printf("info: server does not support byte ranges (or size unknown); using single stream\n");
            fflush(stdout);
        }
        int rc = run_single_stream_fallback(&cfg, &urls, probe.total_bytes,
                                            probe.etag, probe.last_modified,
                                            state_path, &legacy_sidecars, lock_fd);
        close(lock_fd);
        path_list_free(&legacy_sidecars);
        free(state_path);
        probe_result_free(&probe);
        retry_retained_children(true);
        return rc;
    }

    Chunk *chunks = NULL;
    size_t num_chunks = 0;
    int64_t initial_done = 0;
    StateLoadResult state_res = STATE_LOAD_MISSING;
    int state_err = 0;
    const char *migrating_legacy_path = NULL;

    if (cfg.resume && out_existed_before) {
        const char *load_path = state_path;
        if (!canon_exists && legacy_sidecars.count == 1) {
            load_path = legacy_sidecars.paths[0];
            migrating_legacy_path = load_path;
        }

        state_res = load_state_file(load_path, probe.total_bytes, (int64_t)out_st.st_size,
                                    probe.etag, probe.last_modified,
                                    &chunks, &num_chunks, &initial_done, &state_err);
        if (state_res == STATE_LOAD_UNREADABLE) {
            fprintf(stderr, "error: cannot read resume state %s: %s\n",
                    load_path, strerror(state_err));
            close(lock_fd);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, 0, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }
    }

    if (state_res == STATE_LOAD_OK) {
        /* B1 invariant: ALWAYS publish the clamped/upgraded/migrated checkpoint atomically to the
         * canonical state_path BEFORE removing any legacy 8.3 sidecar or extending a truncated output. */
        int serr = 0;
        if (!save_state_file_atomic(state_path, probe.total_bytes, probe.etag,
                                    probe.last_modified, chunks, num_chunks, &serr)) {
            fprintf(stderr, "error: cannot update resume state %s: %s\n",
                    state_path, strerror(serr));
            close(lock_fd);
            free(chunks);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, initial_done, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }
        if (migrating_legacy_path) {
            if (unlink(migrating_legacy_path) != 0 && errno != ENOENT) {
                int saved = errno;
                fprintf(stderr, "error: migrated checkpoint to %s but failed to remove legacy sidecar %s: %s\n",
                        state_path, migrating_legacy_path, strerror(saved));
                close(lock_fd);
                free(chunks);
                int ec = 1;
                report_terminal_status(&cfg, probe.total_bytes, initial_done, 0, false, &ec);
                path_list_free(&legacy_sidecars);
                free(state_path);
                probe_result_free(&probe);
                retry_retained_children(true);
                return ec;
            }
            if (!cfg.quiet) {
                printf("resume: migrated legacy 8.3 checkpoint to %s\n", state_path);
                fflush(stdout);
            }
        }
        if ((int64_t)out_st.st_size != probe.total_bytes) {
            if (ftruncate(lock_fd, (off_t)probe.total_bytes) != 0) {
                int saved = errno;
                fprintf(stderr, "error: failed to resize %s to %" PRId64 " bytes: %s\n",
                        cfg.output_path, probe.total_bytes, strerror(saved));
                close(lock_fd);
                free(chunks);
                int ec = 1;
                report_terminal_status(&cfg, probe.total_bytes, initial_done, 0, false, &ec);
                path_list_free(&legacy_sidecars);
                free(state_path);
                probe_result_free(&probe);
                retry_retained_children(true);
                return ec;
            }
        }
        if (!cfg.quiet && initial_done > 0) {
            printf("resume: keeping %.2f / %.2f MiB from previous state\n",
                   (double)initial_done / (1024.0 * 1024.0),
                   (double)probe.total_bytes / (1024.0 * 1024.0));
            fflush(stdout);
        }
    } else if (cfg.resume && out_existed_before && state_res == STATE_LOAD_MISSING &&
               legacy_sidecars.count == 0 && (int64_t)out_st.st_size == probe.total_bytes) {
        /* Complete file already on disk (verified neither canonical nor legacy sidecar exists) */
        close(lock_fd);
        int ec = 0;
        report_terminal_status(&cfg, probe.total_bytes, probe.total_bytes, 0, true, &ec);
        if (ec == 0 && !cfg.quiet) {
            double mib = (double)probe.total_bytes / (1024.0 * 1024.0);
            printf("[100.0%%] %.2f / %.2f MiB | already complete\n", mib, mib);
            fflush(stdout);
        }
        path_list_free(&legacy_sidecars);
        free(state_path);
        probe_result_free(&probe);
        retry_retained_children(true);
        return ec;
    } else if (cfg.resume && out_existed_before && state_res == STATE_LOAD_MISSING &&
               legacy_sidecars.count == 0 &&
               (int64_t)out_st.st_size > 0 && (int64_t)out_st.st_size < probe.total_bytes) {
        /* Prefix resume: set sparse flag, plan chunks, AND publish initial checkpoint BEFORE extending output! */
        initial_done = (int64_t)out_st.st_size;
        bool is_sparse = (probe.total_bytes - initial_done > NONSPARSE_CAP_THRESHOLD)
                         ? try_set_sparse_flag(cfg.output_path) : false;

        char plan_err[256] = "";
        if (!build_chunks(probe.total_bytes, initial_done, cfg.streams, cfg.chunk_size,
                          is_sparse, &chunks, &num_chunks, plan_err, sizeof(plan_err))) {
            fprintf(stderr, "error: failed to plan resume chunks: %s\n", plan_err);
            close(lock_fd);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, initial_done, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }

        /* Durably publish initial checkpoint BEFORE ftruncate() extends the file */
        int serr = 0;
        if (!save_state_file_atomic(state_path, probe.total_bytes, probe.etag,
                                    probe.last_modified, chunks, num_chunks, &serr)) {
            fprintf(stderr, "error: cannot create resume state %s: %s\n",
                    state_path, strerror(serr));
            close(lock_fd);
            free(chunks);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, initial_done, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }

        if (ftruncate(lock_fd, (off_t)probe.total_bytes) != 0) {
            int saved = errno;
            fprintf(stderr, "error: failed to preallocate %s to %" PRId64 " bytes: %s\n",
                    cfg.output_path, probe.total_bytes, strerror(saved));
            close(lock_fd);
            free(chunks);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, initial_done, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }

        if (!cfg.quiet) {
            printf("resume: keeping existing prefix %.2f / %.2f MiB, fetching remaining %.2f MiB\n",
                   (double)initial_done / (1024.0 * 1024.0),
                   (double)probe.total_bytes / (1024.0 * 1024.0),
                   (double)(probe.total_bytes - initial_done) / (1024.0 * 1024.0));
            fflush(stdout);
        }
    } else {
        /* Fresh download (or stale/mismatched sidecar or --no-resume) */
        if (state_res == STATE_LOAD_STALE && !cfg.quiet) {
            printf("info: existing resume state is invalid or stale; restarting download\n");
            fflush(stdout);
        }

        /* Pre-validate fixed user chunk plan BEFORE modifying output or sidecar */
        if (cfg.chunk_size > 0) {
            Chunk *test_chunks = NULL;
            size_t test_count = 0;
            char plan_err[256] = "";
            if (!build_chunks(probe.total_bytes, 0, cfg.streams, cfg.chunk_size,
                              false, &test_chunks, &test_count, plan_err, sizeof(plan_err))) {
                fprintf(stderr, "error: failed to plan download chunks: %s\n", plan_err);
                close(lock_fd);
                if (created_new_out) unlink(cfg.output_path);
                int ec = 1;
                report_terminal_status(&cfg, probe.total_bytes, 0, 0, false, &ec);
                path_list_free(&legacy_sidecars);
                free(state_path);
                probe_result_free(&probe);
                retry_retained_children(true);
                return ec;
            }
            free(test_chunks);
        }

        /* Reset output to 0 bytes (never full size) before setting sparse flag / planning */
        if (ftruncate(lock_fd, 0) != 0) {
            int saved = errno;
            fprintf(stderr, "error: cannot truncate %s: %s\n", cfg.output_path, strerror(saved));
            close(lock_fd);
            if (created_new_out) unlink(cfg.output_path);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, 0, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }

        bool is_sparse = (probe.total_bytes > 16LL * 1024 * 1024)
                         ? try_set_sparse_flag(cfg.output_path) : false;

        char plan_err[256] = "";
        if (!build_chunks(probe.total_bytes, 0, cfg.streams, cfg.chunk_size,
                          is_sparse, &chunks, &num_chunks, plan_err, sizeof(plan_err))) {
            fprintf(stderr, "error: failed to plan download chunks: %s\n", plan_err);
            close(lock_fd);
            if (created_new_out) unlink(cfg.output_path);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, 0, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }

        /* Durably publish initial checkpoint BEFORE ftruncate() extends output to total_bytes! */
        int serr = 0;
        if (!save_state_file_atomic(state_path, probe.total_bytes, probe.etag,
                                    probe.last_modified, chunks, num_chunks, &serr)) {
            fprintf(stderr, "error: cannot create resume state %s: %s\n",
                    state_path, strerror(serr));
            close(lock_fd);
            if (created_new_out) unlink(cfg.output_path);
            free(chunks);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, 0, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }

        /* Atomic replacement gives the new checkpoint its own inode, even
         * when --no-resume started with hard-linked, ambiguous sidecars. */
        int uerr = 0;
        const char *ufailed = state_path;
#ifdef PARDL_POSIX
        uerr = exclude_canonical_checkpoint(&legacy_sidecars, state_path);
#endif
        if (uerr || !unlink_legacy_sidecars_checked(&legacy_sidecars, &uerr, &ufailed)) {
            fprintf(stderr, "error: failed to remove stale legacy resume state %s: %s\n",
                    ufailed, strerror(uerr));
            close(lock_fd);
            free(chunks);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, 0, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }

        if (ftruncate(lock_fd, (off_t)probe.total_bytes) != 0) {
            int saved = errno;
            fprintf(stderr, "error: failed to preallocate %s to %" PRId64 " bytes: %s\n",
                    cfg.output_path, probe.total_bytes, strerror(saved));
            close(lock_fd);
            free(chunks);
            int ec = 1;
            report_terminal_status(&cfg, probe.total_bytes, 0, 0, false, &ec);
            path_list_free(&legacy_sidecars);
            free(state_path);
            probe_result_free(&probe);
            retry_retained_children(true);
            return ec;
        }
    }

    if (atomic_load(&g_abort)) {
        fprintf(stderr, "error: download interrupted (progress saved for --resume)\n");
        close(lock_fd);
        free(chunks);
        int ec = 130;
        report_terminal_status(&cfg, probe.total_bytes, initial_done, 0, false, &ec);
        path_list_free(&legacy_sidecars);
        free(state_path);
        probe_result_free(&probe);
        retry_retained_children(true);
        return ec;
    }

    /* Now that any legacy 8.3 sidecar has been migrated or superseded, release the list */
    path_list_free(&legacy_sidecars);

    /* Count pending chunks to size worker pool accurately */
    size_t pending_chunks = 0;
    for (size_t i = 0; i < num_chunks; i++) {
        if (atomic_load(&chunks[i].cursor) <= chunks[i].end) {
            pending_chunks++;
        }
    }

    int planned_workers = cfg.streams;
    if ((size_t)planned_workers > pending_chunks) planned_workers = (int)pending_chunks;
    if (planned_workers < 1) planned_workers = 1;

    DownloadCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.cfg = &cfg;
    ctx.lock_fd = lock_fd;
    ctx.urls = &urls;
    ctx.state_path = state_path;
    ctx.probed_total_bytes = probe.total_bytes;
    if ((probe.etag && !replace_strdup(&ctx.etag, probe.etag)) ||
        (probe.last_modified && !replace_strdup(&ctx.last_modified, probe.last_modified))) {
        fprintf(stderr, "error: out of memory storing validators\n");
        free(ctx.etag);
        free(ctx.last_modified);
        close(lock_fd);
        free(chunks);
        int ec = 1;
        report_terminal_status(&cfg, probe.total_bytes, initial_done, 0, false, &ec);
        free(state_path);
        probe_result_free(&probe);
        retry_retained_children(true);
        return ec;
    }
    atomic_init(&ctx.total_bytes, probe.total_bytes);
    ctx.chunks = chunks;
    ctx.num_chunks = num_chunks;
    atomic_init(&ctx.next_chunk, 0);
    atomic_init(&ctx.downloaded_bytes, initial_done);
    atomic_init(&ctx.active_streams, 0);
    atomic_init(&ctx.failed, false);
    atomic_init(&ctx.fallback_single, false);
    if (pthread_mutex_init(&ctx.err_mu, NULL) != 0) {
        fprintf(stderr, "error: failed to initialize error mutex\n");
        free(ctx.etag);
        free(ctx.last_modified);
        close(lock_fd);
        free(chunks);
        int ec = 1;
        report_terminal_status(&cfg, probe.total_bytes, initial_done, 0, false, &ec);
        free(state_path);
        probe_result_free(&probe);
        retry_retained_children(true);
        return ec;
    }
    if (pthread_mutex_init(&ctx.val_mu, NULL) != 0) {
        fprintf(stderr, "error: failed to initialize validator mutex\n");
        pthread_mutex_destroy(&ctx.err_mu);
        free(ctx.etag);
        free(ctx.last_modified);
        close(lock_fd);
        free(chunks);
        int ec = 1;
        report_terminal_status(&cfg, probe.total_bytes, initial_done, 0, false, &ec);
        free(state_path);
        probe_result_free(&probe);
        retry_retained_children(true);
        return ec;
    }

    Worker *workers = (Worker *)calloc((size_t)planned_workers, sizeof(Worker));
    if (!workers) {
        fprintf(stderr, "error: out of memory allocating workers\n");
        pthread_mutex_destroy(&ctx.val_mu);
        pthread_mutex_destroy(&ctx.err_mu);
        free(ctx.etag);
        free(ctx.last_modified);
        close(lock_fd);
        free(chunks);
        int ec = 1;
        report_terminal_status(&cfg, probe.total_bytes, initial_done, 0, false, &ec);
        free(state_path);
        probe_result_free(&probe);
        retry_retained_children(true);
        return ec;
    }
    ctx.workers = workers;

    int64_t t0 = now_ms();
    if (!write_status_json(&cfg, probe.total_bytes, initial_done, 0, planned_workers, false, &st_err)) {
        fprintf(stderr, "error: failed to update status file %s: %s\n",
                cfg.status_path, strerror(st_err));
        free(workers);
        pthread_mutex_destroy(&ctx.val_mu);
        pthread_mutex_destroy(&ctx.err_mu);
        free(ctx.etag);
        free(ctx.last_modified);
        close(lock_fd);
        free(chunks);
        free(state_path);
        probe_result_free(&probe);
        retry_retained_children(true);
        return 1;
    }

    /* Track initialized mutexes and started threads separately (B6) */
    int initialized = 0;
    int started = 0;
    for (int i = 0; i < planned_workers; i++) {
        workers[i].id = i;
        workers[i].ctx = &ctx;
        if (pthread_mutex_init(&workers[i].pid_mu, NULL) != 0) {
            set_ctx_error(&ctx, "failed to initialize worker mutex");
            break;
        }
        initialized++;
        atomic_init(&workers[i].last_activity_ms, t0);
        atomic_init(&workers[i].finished, false);
        if (pthread_create(&workers[i].thread, NULL, parallel_worker_main, &workers[i]) != 0) {
            atomic_store(&workers[i].finished, true);
            set_ctx_error(&ctx, "failed to create worker thread");
            break;
        }
        started++;
    }
    ctx.num_workers = started;

    if (started > 0) {
        run_coordinator_loop(&ctx, t0, initial_done, true);
        for (int i = 0; i < started; i++) {
            pthread_join(workers[i].thread, NULL);
        }
    }
    /* Retry any unresolved child PIDs; never free workers or destroy pid_mu while a PID is unresolved */
    if (!reclaim_workers(workers, initialized)) {
        set_ctx_error(&ctx, "one or more curl child processes could not be reaped");
    }
    ctx.workers = NULL;

    /* Only fall back to single-stream if fallback was requested AND no genuine fatal error occurred */
    bool need_fallback = atomic_load(&ctx.fallback_single) &&
                         !atomic_load(&g_abort) &&
                         !atomic_load(&ctx.failed);
    if (need_fallback) {
        char *fb_etag = ctx.etag;
        char *fb_lm = ctx.last_modified;
        ctx.etag = NULL;
        ctx.last_modified = NULL;
        free(chunks);
        pthread_mutex_destroy(&ctx.val_mu);
        pthread_mutex_destroy(&ctx.err_mu);
        if (!cfg.quiet) {
            printf("info: server returned HTTP 200 to Range request; falling back to single stream\n");
            fflush(stdout);
        }
        int rc = run_single_stream_fallback(&cfg, &urls, probe.total_bytes,
                                            fb_etag, fb_lm, state_path, NULL, lock_fd);
        free(fb_etag);
        free(fb_lm);
        close(lock_fd);
        free(state_path);
        probe_result_free(&probe);
        retry_retained_children(true);
        return rc;
    }

    int64_t elapsed_ms = now_ms() - t0;
    if (elapsed_ms < 1) elapsed_ms = 1;
    int64_t cur_bytes = atomic_load(&ctx.downloaded_bytes);
    int64_t fetched_now = cur_bytes - initial_done;
    if (fetched_now < 0) fetched_now = 0;
    int64_t avg_bps = (int64_t)((double)fetched_now * 1000.0 / (double)elapsed_ms);

    /* Verify every chunk finished cleanly */
    bool all_chunks_complete = true;
    for (size_t i = 0; i < num_chunks; i++) {
        if (atomic_load(&chunks[i].cursor) != chunks[i].end + 1) {
            all_chunks_complete = false;
            break;
        }
    }

    int exit_code = 0;
    if (atomic_load(&g_abort)) {
        int serr = 0;
        if (!save_ctx_state(&ctx, &serr)) {
            fprintf(stderr, "warning: failed to save final resume state %s: %s\n",
                    state_path, strerror(serr));
        }
        fprintf(stderr, "error: download interrupted (progress saved for --resume)\n");
        exit_code = 130;
        report_terminal_status(&cfg, probe.total_bytes, cur_bytes, 0, false, &exit_code);
    } else if (atomic_load(&ctx.failed) || !all_chunks_complete) {
        int serr = 0;
        if (!save_ctx_state(&ctx, &serr)) {
            fprintf(stderr, "warning: failed to save final resume state %s: %s\n",
                    state_path, strerror(serr));
        }
        fprintf(stderr, "error: %s\n", ctx.err_msg[0] ? ctx.err_msg : "download incomplete");
        exit_code = 1;
        report_terminal_status(&cfg, probe.total_bytes, cur_bytes, 0, false, &exit_code);
    } else {
        struct stat final_st;
        if (fstat(lock_fd, &final_st) != 0) {
            int saved = errno;
            fprintf(stderr, "error: cannot stat final output file %s: %s\n",
                    cfg.output_path, strerror(saved));
            exit_code = 1;
            report_terminal_status(&cfg, probe.total_bytes, cur_bytes, 0, false, &exit_code);
        } else if ((int64_t)final_st.st_size != probe.total_bytes) {
            fprintf(stderr, "error: final file size mismatch (actual %" PRId64 ", expected %" PRId64 ")\n",
                    (int64_t)final_st.st_size, probe.total_bytes);
            exit_code = 1;
            report_terminal_status(&cfg, probe.total_bytes, (int64_t)final_st.st_size, 0, false, &exit_code);
        } else {
            if (unlink(state_path) != 0 && errno != ENOENT) {
                int saved = errno;
                fprintf(stderr, "error: failed to remove completed resume state %s: %s\n",
                        state_path, strerror(saved));
                exit_code = 1;
                report_terminal_status(&cfg, probe.total_bytes, probe.total_bytes, 0, false, &exit_code);
            } else {
                report_terminal_status(&cfg, probe.total_bytes, probe.total_bytes, avg_bps, true, &exit_code);
                if (exit_code == 0 && !cfg.quiet) {
                    double tot_mib = (double)probe.total_bytes / (1024.0 * 1024.0);
                    double avg_mib = (double)avg_bps / (1024.0 * 1024.0);
                    printf("[100.0%%] %.2f / %.2f MiB | avg %.2f MiB/s | done in %.2fs\n",
                           tot_mib, tot_mib, avg_mib, (double)elapsed_ms / 1000.0);
                    fflush(stdout);
                }
            }
        }
    }

    close(lock_fd);
    free(chunks);
    pthread_mutex_destroy(&ctx.val_mu);
    pthread_mutex_destroy(&ctx.err_mu);
    free(ctx.etag);
    free(ctx.last_modified);
    free(state_path);
    probe_result_free(&probe);
    retry_retained_children(true);
    return exit_code;
}
