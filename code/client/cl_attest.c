/*
===========================================================================
Copyright (C) 2026 Sevenduce contributors

QLGuard v2 client attestation integration.  Disk and network operations are
confined to one process-lifetime worker.  The game thread only validates and
queues bounded challenge transcripts, then sends completed reliable commands.
===========================================================================
*/
#include "client.h"
#include "cl_attest_core.h"
#include "cl_attest_trust.h"

#include "../sys/sys_local.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#include <winhttp.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#define QLG2_RESULT_COMMANDS 4
#define QLG2_FETCH_COOLDOWN_US INT64_C(30000000)
#define QLG2_FETCH_DEADLINE_US INT64_C(5000000)

typedef enum {
    QLG2_READ_OK,
    QLG2_READ_MISSING,
    QLG2_READ_FAILED
} qlg2_read_result_t;

typedef enum {
    QLG2_FETCH_OK,
    QLG2_FETCH_UNAVAILABLE,
    QLG2_FETCH_INVALID
} qlg2_fetch_result_t;

typedef struct {
    qlg2_challenge_t challenge;
    uint64_t generation;
} qlg2_job_t;

typedef struct {
    uint64_t generation;
    int count;
    char command[QLG2_RESULT_COMMANDS][QLG2_MAX_PROOF_COMMAND + 1];
} qlg2_result_t;

typedef struct {
    void *mutex;
    void *semaphore;
    qboolean initialized;
    qboolean job_pending;
    qboolean challenge_active;
    qboolean result_pending;
    qboolean diagnostic_pending;
    uint64_t generation;
    qlg2_job_t job;
    qlg2_result_t result;
    char diagnostic[192];

    /* Main-thread-only connection transcript and rate limiter. */
    char session_hex[65];
    uint32_t last_counter;
    qlg2_bucket_t bucket;

    /* Worker-only signed policy cache and cold-fetch limits. */
    qboolean cache_valid;
    qboolean cache_full_scan;
    qboolean cache_scan_failed;
    int cache_scan_index;
    char cache_scan_error[24];
    qlg2_manifest_t cache;
    int64_t last_fetch_at;
} qlg2_state_t;

static qlg2_state_t qlg2;

static int QLG2_TrustKey(uint8_t key[32]) {
    const char *hex = QLGUARD_PINNED_ED25519_KEY_HEX;
    int i, nonzero = 0;
    if (strlen(QLGUARD_PINNED_REPOSITORY_ID) < 9 || strlen(hex) != 64 ||
        !QLG2_HexDecodeExact(hex, 64, key)) return 0;
    for (i = 0; i < 32; ++i) nonzero |= key[i];
    return nonzero != 0;
}

static void QLG2_SetDiagnostic(const char *text) {
    Sys_MutexLock(qlg2.mutex);
    if (text != qlg2.diagnostic)
        Q_strncpyz(qlg2.diagnostic, text, sizeof(qlg2.diagnostic));
    qlg2.diagnostic_pending = qtrue;
    Sys_MutexUnlock(qlg2.mutex);
}

#ifdef _WIN32
static qboolean QLG2_WindowsRoot(wchar_t *root, size_t root_count) {
    wchar_t module[2048], final_path[2048];
    DWORD length;
    HANDLE handle;
    wchar_t *slash;

    length = GetModuleFileNameW(NULL, module, (DWORD)ARRAY_LEN(module));
    if (!length || length >= ARRAY_LEN(module)) return qfalse;
    slash = wcsrchr(module, L'\\');
    if (!slash) slash = wcsrchr(module, L'/');
    if (!slash) return qfalse;
    *slash = L'\0';
    handle = CreateFileW(module, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (handle == INVALID_HANDLE_VALUE) return qfalse;
    length = GetFinalPathNameByHandleW(handle, final_path,
        (DWORD)ARRAY_LEN(final_path), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(handle);
    if (!length || length >= ARRAY_LEN(final_path) || length + 1 > root_count) return qfalse;
    wcscpy(root, final_path);
    while (length > 3 && (root[length - 1] == L'\\' || root[length - 1] == L'/'))
        root[--length] = L'\0';
    return qtrue;
}

static int QLG2_WindowsMissing(DWORD error) {
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ||
           error == ERROR_INVALID_NAME;
}

static qlg2_read_result_t QLG2_ReadRootFile(const char *relative,
                                             uint64_t expected_size,
                                             uint64_t max_size,
                                             uint8_t **data,
                                             size_t *data_length) {
    wchar_t root[2048], current[4096], final_path[4096], segment[QLG2_MAX_PATH + 1];
    const char *p = relative;
    HANDLE handle = INVALID_HANDLE_VALUE;
    FILE_ATTRIBUTE_TAG_INFO attributes;
    BY_HANDLE_FILE_INFORMATION before, after;
    LARGE_INTEGER size;
    uint8_t *buffer = NULL;
    size_t used = 0;
    qlg2_read_result_t result = QLG2_READ_FAILED;

    *data = NULL; *data_length = 0;
    if (!relative || !relative[0] || !QLG2_WindowsRoot(root, ARRAY_LEN(root)))
        return QLG2_READ_FAILED;
    wcscpy(current, root);
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t bytes = slash ? (size_t)(slash - p) : strlen(p);
        int wide;
        qboolean last = slash ? qfalse : qtrue;
        DWORD access = last ? GENERIC_READ : FILE_READ_ATTRIBUTES;
        DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT |
                      (last ? FILE_FLAG_SEQUENTIAL_SCAN : FILE_FLAG_BACKUP_SEMANTICS);
        if (!bytes || bytes > QLG2_MAX_PATH ||
            wcslen(current) + 1 + bytes + 1 >= ARRAY_LEN(current)) goto done;
        wide = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, p, (int)bytes,
                                   segment, (int)ARRAY_LEN(segment) - 1);
        if (wide <= 0) goto done;
        segment[wide] = L'\0'; wcscat(current, L"\\"); wcscat(current, segment);
        handle = CreateFileW(current, access, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                             flags, NULL);
        if (handle == INVALID_HANDLE_VALUE) {
            result = QLG2_WindowsMissing(GetLastError()) ? QLG2_READ_MISSING : QLG2_READ_FAILED;
            goto done;
        }
        if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo,
                                           &attributes, sizeof(attributes)) ||
            (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            (!last && !(attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) ||
            (last && (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY))) goto done;
        if (!last) { CloseHandle(handle); handle = INVALID_HANDLE_VALUE; p = slash + 1; }
        else break;
    }
    if (handle == INVALID_HANDLE_VALUE || GetFileType(handle) != FILE_TYPE_DISK ||
        !GetFileSizeEx(handle, &size) || size.QuadPart < 0 ||
        (uint64_t)size.QuadPart > max_size ||
        (expected_size != UINT64_MAX && (uint64_t)size.QuadPart != expected_size) ||
        !GetFileInformationByHandle(handle, &before)) goto done;
    {
        DWORD final_length = GetFinalPathNameByHandleW(handle, final_path,
            (DWORD)ARRAY_LEN(final_path), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        size_t root_length = wcslen(root);
        if (!final_length || final_length >= ARRAY_LEN(final_path) ||
            _wcsnicmp(final_path, root, root_length) || final_path[root_length] != L'\\') goto done;
    }
    buffer = (uint8_t *)malloc((size_t)size.QuadPart ? (size_t)size.QuadPart : 1);
    if (!buffer) goto done;
    while (used < (size_t)size.QuadPart) {
        DWORD got = 0;
        DWORD want = (DWORD)(((size_t)size.QuadPart - used) > 1048576 ?
                             1048576 : ((size_t)size.QuadPart - used));
        if (!ReadFile(handle, buffer + used, want, &got, NULL) || !got) goto done;
        used += got;
    }
    if (!GetFileInformationByHandle(handle, &after) ||
        before.dwVolumeSerialNumber != after.dwVolumeSerialNumber ||
        before.nFileIndexHigh != after.nFileIndexHigh || before.nFileIndexLow != after.nFileIndexLow ||
        before.nFileSizeHigh != after.nFileSizeHigh || before.nFileSizeLow != after.nFileSizeLow ||
        before.ftLastWriteTime.dwHighDateTime != after.ftLastWriteTime.dwHighDateTime ||
        before.ftLastWriteTime.dwLowDateTime != after.ftLastWriteTime.dwLowDateTime) goto done;
    *data = buffer; *data_length = used; buffer = NULL; result = QLG2_READ_OK;
done:
    if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    if (buffer) { memset(buffer, 0, used); free(buffer); }
    return result;
}

static int QLG2_SetHttpTimeout(HINTERNET session, int64_t deadline) {
    int64_t remaining = deadline - Sys_Microseconds();
    int timeout;
    if (remaining <= 0) return 0;
    timeout = (int)((remaining + 999) / 1000);
    if (timeout < 1) timeout = 1;
    return WinHttpSetTimeouts(session, timeout, timeout, timeout, timeout) ? 1 : 0;
}

static int QLG2_FetchUrl(const char *url, size_t max_bytes, int64_t deadline,
                         uint8_t **body, size_t *body_length) {
    wchar_t wide_url[512], host[256], path[512];
    URL_COMPONENTS parts;
    HINTERNET session = NULL, connection = NULL, request = NULL;
    DWORD status = 0, status_size = sizeof(status), available, got;
    uint8_t *buffer = NULL;
    size_t used = 0;
    int ok = 0;
    *body = NULL; *body_length = 0;
    if (!url || strlen(url) > 300 || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            url, -1, wide_url, (int)ARRAY_LEN(wide_url))) return 0;
    memset(&parts, 0, sizeof(parts)); parts.dwStructSize = sizeof(parts);
    parts.lpszHostName = host; parts.dwHostNameLength = (DWORD)ARRAY_LEN(host);
    parts.lpszUrlPath = path; parts.dwUrlPathLength = (DWORD)ARRAY_LEN(path);
    if (!WinHttpCrackUrl(wide_url, 0, 0, &parts) || parts.nScheme != INTERNET_SCHEME_HTTPS ||
        parts.nPort != INTERNET_DEFAULT_HTTPS_PORT || _wcsicmp(host, L"raw.githubusercontent.com")) return 0;
    session = WinHttpOpen(L"Sevenduce-QLGuard/2", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                          WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session || !QLG2_SetHttpTimeout(session, deadline)) goto done;
    connection = WinHttpConnect(session, host, parts.nPort, 0);
    if (!connection || Sys_Microseconds() >= deadline || !QLG2_SetHttpTimeout(session, deadline)) goto done;
    request = WinHttpOpenRequest(connection, L"GET", path, NULL, WINHTTP_NO_REFERER,
                                 WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!request || !QLG2_SetHttpTimeout(request, deadline)) goto done;
    {
        DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if (!WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy))) goto done;
    }
    if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) || Sys_Microseconds() >= deadline ||
        !QLG2_SetHttpTimeout(request, deadline) || !WinHttpReceiveResponse(request, NULL) ||
        Sys_Microseconds() >= deadline || !WinHttpQueryHeaders(request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
            WINHTTP_NO_HEADER_INDEX) || status != 200) goto done;
    buffer = (uint8_t *)malloc(max_bytes ? max_bytes : 1);
    if (!buffer) goto done;
    for (;;) {
        if (Sys_Microseconds() >= deadline || !QLG2_SetHttpTimeout(request, deadline) ||
            !WinHttpQueryDataAvailable(request, &available)) goto done;
        if (!available) break;
        while (available) {
            DWORD want = available > 4096 ? 4096 : available;
            if (used + want > max_bytes || !QLG2_SetHttpTimeout(request, deadline) ||
                !WinHttpReadData(request, buffer + used, want, &got) || !got) goto done;
            used += got; available -= got;
            if (Sys_Microseconds() >= deadline) goto done;
        }
    }
    if (!used) goto done;
    *body = buffer; *body_length = used; buffer = NULL; ok = 1;
done:
    if (buffer) free(buffer);
    if (request) WinHttpCloseHandle(request);
    if (connection) WinHttpCloseHandle(connection);
    if (session) WinHttpCloseHandle(session);
    return ok;
}
#else
static int QLG2_PosixRoot(char *root, size_t root_size) {
    char executable[PATH_MAX], resolved[PATH_MAX], *slash;
    if (!Sys_ExecutablePath(executable, sizeof(executable)) ||
        !realpath(executable, resolved)) return 0;
    slash = strrchr(resolved, '/'); if (!slash) return 0; *slash = '\0';
    if (strlen(resolved) + 1 > root_size) return 0;
    strcpy(root, resolved); return 1;
}

static qlg2_read_result_t QLG2_ReadRootFile(const char *relative,
                                             uint64_t expected_size,
                                             uint64_t max_size,
                                             uint8_t **data,
                                             size_t *data_length) {
    char root[PATH_MAX], path[QLG2_MAX_PATH + 1], *p, *slash;
    int fd = -1, next = -1;
    struct stat before, after;
    uint8_t *buffer = NULL;
    size_t used = 0;
    qlg2_read_result_t result = QLG2_READ_FAILED;
    *data = NULL; *data_length = 0;
    if (!QLG2_PosixRoot(root, sizeof(root)) || strlen(relative) > QLG2_MAX_PATH) return result;
    strcpy(path, relative); fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return result;
    p = path;
    while ((slash = strchr(p, '/')) != NULL) {
        *slash = '\0'; next = openat(fd, p, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        close(fd); fd = next; next = -1;
        if (fd < 0) { result = errno == ENOENT ? QLG2_READ_MISSING : QLG2_READ_FAILED; goto done; }
        p = slash + 1;
    }
    next = openat(fd, p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    close(fd); fd = next;
    if (fd < 0) { result = errno == ENOENT ? QLG2_READ_MISSING : QLG2_READ_FAILED; goto done; }
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_size < 0 ||
        (uint64_t)before.st_size > max_size ||
        (expected_size != UINT64_MAX && (uint64_t)before.st_size != expected_size)) goto done;
    buffer = (uint8_t *)malloc(before.st_size ? (size_t)before.st_size : 1);
    if (!buffer) goto done;
    while (used < (size_t)before.st_size) {
        ssize_t got = read(fd, buffer + used, (size_t)before.st_size - used);
        if (got <= 0) goto done; used += (size_t)got;
    }
    if (fstat(fd, &after) || before.st_dev != after.st_dev || before.st_ino != after.st_ino ||
        before.st_size != after.st_size || before.st_mtime != after.st_mtime ||
        before.st_ctime != after.st_ctime) goto done;
    *data = buffer; *data_length = used; buffer = NULL; result = QLG2_READ_OK;
done:
    if (fd >= 0) close(fd);
    if (buffer) { memset(buffer, 0, used); free(buffer); }
    return result;
}

static int QLG2_FetchUrl(const char *url, size_t max_bytes, int64_t deadline,
                         uint8_t **body, size_t *body_length) {
    (void)url; (void)max_bytes; (void)deadline; *body = NULL; *body_length = 0;
    return 0; /* Production v2 currently targets Windows x64. */
}
#endif

static const char *QLG2_MeasureFile(const qlg2_file_t *file, uint8_t digest[32]) {
    uint8_t *bytes = NULL;
    size_t length = 0;
    qlg2_read_result_t result = QLG2_ReadRootFile(file->path, file->size,
                                                   QLG2_MAX_FILE_BYTES,
                                                   &bytes, &length);
    if (result == QLG2_READ_MISSING) return "file_missing";
    if (result != QLG2_READ_OK) return "file_read";
    if (!QLG2_FileBytesMatch(file, bytes, length, digest)) {
        if (bytes) { memset(bytes, 0, length); free(bytes); }
        return "file_mismatch";
    }
    if (bytes) { memset(bytes, 0, length); free(bytes); }
    return NULL;
}

static void QLG2_ResetScan(void) {
    qlg2.cache_full_scan = qfalse;
    qlg2.cache_scan_failed = qfalse;
    qlg2.cache_scan_index = 0;
    qlg2.cache_scan_error[0] = '\0';
}

static const char *QLG2_ScanNext(void) {
    uint8_t digest[32];
    const char *error;
    if (!qlg2.cache_valid || qlg2.cache_scan_index >= qlg2.cache.file_count) {
        qlg2.cache_full_scan = qlg2.cache_valid;
        return NULL;
    }
    error = QLG2_MeasureFile(&qlg2.cache.files[qlg2.cache_scan_index], digest);
    if (error) {
        qlg2.cache_scan_failed = qtrue;
        Q_strncpyz(qlg2.cache_scan_error, error, sizeof(qlg2.cache_scan_error));
        return error;
    }
    ++qlg2.cache_scan_index;
    if (qlg2.cache_scan_index == qlg2.cache.file_count) qlg2.cache_full_scan = qtrue;
    return NULL;
}

static const char *QLG2_CompleteScan(void) {
    const char *error;
    if (qlg2.cache_scan_failed) QLG2_ResetScan();
    while (!qlg2.cache_full_scan) {
        error = QLG2_ScanNext();
        if (error) return error;
    }
    return NULL;
}

static void QLG2_ResultError(qlg2_result_t *result,
                             const qlg2_challenge_t *challenge,
                             int index, const char *code) {
    uint8_t binding[32];
    char binding_hex[65], index_text[16];
    QLG2_ErrorBinding(challenge, index, code, binding);
    QLG2_HexEncode(binding, 32, binding_hex);
    if (index < 0) strcpy(index_text, "-");
    else Com_sprintf(index_text, sizeof(index_text), "%d", index);
    result->count = 1;
    Com_sprintf(result->command[0], sizeof(result->command[0]),
        "qlg_attest_error 2 %s %s %s %s %u %s %s %s",
        challenge->session_hex, challenge->nonce_hex, challenge->manifest_id_hex,
        challenge->release_id, challenge->counter, index_text, code, binding_hex);
}

static int QLG2_LoadBundled(qlg2_manifest_t *manifest, uint8_t key[32],
                            char *reason, size_t reason_size) {
    uint8_t *raw = NULL, *signature = NULL;
    size_t raw_length = 0, signature_length = 0;
    int ok = 0;
    if (!QLG2_TrustKey(key)) {
        Q_strncpyz(reason, "production trust is not configured", (int)reason_size);
        return 0;
    }
    if (QLG2_ReadRootFile(QLGUARD_BUNDLED_MANIFEST, UINT64_MAX,
                          QLG2_MAX_MANIFEST, &raw, &raw_length) != QLG2_READ_OK ||
        QLG2_ReadRootFile(QLGUARD_BUNDLED_SIGNATURE, UINT64_MAX,
                          QLG2_MAX_SIGNATURE, &signature, &signature_length) != QLG2_READ_OK) {
        Q_strncpyz(reason, "bundled signed manifest is unavailable", (int)reason_size);
        goto done;
    }
    ok = QLG2_VerifyManifest(raw, raw_length, signature, signature_length,
                             QLGUARD_PINNED_REPOSITORY_ID, key,
                             (uint64_t)time(NULL), manifest, reason, reason_size);
done:
    if (raw) { memset(raw, 0, raw_length); free(raw); }
    if (signature) { memset(signature, 0, signature_length); free(signature); }
    return ok;
}

static qlg2_fetch_result_t QLG2_FetchManifest(const qlg2_job_t *job,
                                               qlg2_manifest_t *manifest,
                                               char *reason,
                                               size_t reason_size) {
    uint8_t key[32], *raw = NULL, *signature = NULL;
    size_t raw_length = 0, signature_length = 0;
    char signature_url[300];
    int64_t deadline = Sys_Microseconds() + QLG2_FETCH_DEADLINE_US;
    qlg2_fetch_result_t result = QLG2_FETCH_INVALID;
    if (!QLG2_TrustKey(key)) {
        Q_strncpyz(reason, "trust_not_configured", (int)reason_size);
        return QLG2_FETCH_INVALID;
    }
    Com_sprintf(signature_url, sizeof(signature_url), "%s.sig", job->challenge.url);
    if (!QLG2_FetchUrl(job->challenge.url, QLG2_MAX_MANIFEST, deadline, &raw, &raw_length) ||
        !QLG2_FetchUrl(signature_url, QLG2_MAX_SIGNATURE, deadline,
                       &signature, &signature_length)) {
        Q_strncpyz(reason, "fetch_failed", (int)reason_size);
        result = QLG2_FETCH_UNAVAILABLE;
        goto done;
    }
    if (Sys_Microseconds() >= deadline) {
        Q_strncpyz(reason, "fetch_deadline", (int)reason_size);
        result = QLG2_FETCH_UNAVAILABLE;
        goto done;
    }
    if (QLG2_VerifyManifest(raw, raw_length, signature, signature_length,
                            QLGUARD_PINNED_REPOSITORY_ID, key,
                            (uint64_t)time(NULL), manifest, reason, reason_size)) {
        if (Sys_Microseconds() < deadline) result = QLG2_FETCH_OK;
        else {
            Q_strncpyz(reason, "fetch_deadline", (int)reason_size);
            result = QLG2_FETCH_UNAVAILABLE;
        }
    }
done:
    if (raw) { memset(raw, 0, raw_length); free(raw); }
    if (signature) { memset(signature, 0, signature_length); free(signature); }
    return result;
}

static void QLG2_ProcessJob(const qlg2_job_t *job, qlg2_result_t *result) {
    const qlg2_challenge_t *challenge = &job->challenge;
    const char *error;
    uint64_t selected_bytes = 0;
    char fetch_reason[128];
    int i;
    memset(result, 0, sizeof(*result)); result->generation = job->generation;

    if (!qlg2.cache_valid || memcmp(qlg2.cache.manifest_id, challenge->manifest_id, 32) ||
        strcmp(qlg2.cache.release_id, challenge->release_id) ||
        (uint64_t)time(NULL) >= qlg2.cache.expires_at) {
        int64_t now = Sys_Microseconds();
        qlg2_manifest_t fetched;
        if (qlg2.last_fetch_at && now - qlg2.last_fetch_at < QLG2_FETCH_COOLDOWN_US) {
            QLG2_ResultError(result, challenge, -1, "manifest_unavailable"); return;
        }
        qlg2.last_fetch_at = now;
        qlg2_fetch_result_t fetch_result =
            QLG2_FetchManifest(job, &fetched, fetch_reason, sizeof(fetch_reason));
        if (fetch_result != QLG2_FETCH_OK) {
            char message[192];
            Com_sprintf(message, sizeof(message),
                "QLGuard v2: policy fetch/verification failed (%s)", fetch_reason);
            QLG2_SetDiagnostic(message);
            QLG2_ResultError(result, challenge, -1,
                fetch_result == QLG2_FETCH_INVALID ? "manifest_invalid" :
                                                      "manifest_unavailable");
            return;
        }
        if (memcmp(fetched.manifest_id, challenge->manifest_id, 32) ||
            strcmp(fetched.release_id, challenge->release_id)) {
            QLG2_ResultError(result, challenge, -1, "manifest_invalid"); return;
        }
        qlg2.cache = fetched; qlg2.cache_valid = qtrue; QLG2_ResetScan();
    }
    if (!qlg2.cache_full_scan) {
        error = QLG2_CompleteScan();
        if (error) { QLG2_ResultError(result, challenge, -1, error); return; }
    }
    for (i = 0; i < challenge->index_count; ++i) {
        uint32_t index = challenge->indices[i];
        if (index >= (uint32_t)qlg2.cache.file_count) {
            QLG2_ResultError(result, challenge, -1, "manifest_invalid"); return;
        }
        selected_bytes += qlg2.cache.files[index].size;
        if (selected_bytes > QLG2_MAX_FILE_BYTES) {
            QLG2_ResultError(result, challenge, -1, "manifest_invalid"); return;
        }
    }
    for (i = 0; i < challenge->index_count; ++i) {
        uint32_t index = challenge->indices[i];
        uint8_t digest[32], leaf[32], proof[QLG2_MAX_PROOF_BYTES], depth, binding[32];
        size_t proof_length;
        char leaf_hex[65], proof_b64[257], binding_hex[65];
        error = QLG2_MeasureFile(&qlg2.cache.files[index], digest);
        if (error) { QLG2_ResultError(result, challenge, (int)index, error); return; }
        if (!QLG2_MakeProof(&qlg2.cache, index, leaf, proof, &proof_length, &depth)) {
            QLG2_ResultError(result, challenge, (int)index, "proof_unavailable"); return;
        }
        QLG2_ReplyBinding(challenge, index, leaf, proof, depth, binding);
        QLG2_HexEncode(leaf, 32, leaf_hex); QLG2_HexEncode(binding, 32, binding_hex);
        if (!proof_length) strcpy(proof_b64, "-");
        else if (!QLG2_Base64UrlEncode(proof, proof_length, proof_b64, sizeof(proof_b64))) {
            QLG2_ResultError(result, challenge, (int)index, "internal"); return;
        }
        Com_sprintf(result->command[result->count], sizeof(result->command[0]),
            "qlg_attest_proof 2 %s %s %s %s %u %u %s %s %s",
            challenge->session_hex, challenge->nonce_hex, challenge->manifest_id_hex,
            challenge->release_id, challenge->counter, index, leaf_hex, proof_b64,
            binding_hex);
        if (strlen(result->command[result->count]) > QLG2_MAX_PROOF_COMMAND) {
            QLG2_ResultError(result, challenge, (int)index, "internal"); return;
        }
        ++result->count;
    }
}

static void QLG2_StartupManifest(void) {
    qlg2_manifest_t manifest;
    uint8_t key[32];
    char reason[128];
    char message[192];
    if (!QLG2_LoadBundled(&manifest, key, reason, sizeof(reason))) {
        Com_sprintf(message, sizeof(message),
                    "QLGuard v2: %s (attestation fails closed)", reason);
        QLG2_SetDiagnostic(message); return;
    }
    qlg2.cache = manifest; qlg2.cache_valid = qtrue;
    QLG2_ResetScan();
    QLG2_SetDiagnostic("QLGuard v2: signed policy verified; package scan started");
}

static void QLG2_Worker(void *unused) {
    (void)unused;
    QLG2_StartupManifest();
    for (;;) {
        qlg2_job_t job;
        qlg2_result_t result;
        qboolean have_job = qfalse;
        Sys_MutexLock(qlg2.mutex);
        if (qlg2.job_pending) {
            job = qlg2.job; qlg2.job_pending = qfalse; have_job = qtrue;
        }
        Sys_MutexUnlock(qlg2.mutex);
        if (have_job) {
            QLG2_ProcessJob(&job, &result);
            Sys_MutexLock(qlg2.mutex);
            if (job.generation == qlg2.generation) {
                qlg2.result = result; qlg2.result_pending = qtrue;
            }
            Sys_MutexUnlock(qlg2.mutex);
            continue;
        }
        if (qlg2.cache_valid && !qlg2.cache_full_scan && !qlg2.cache_scan_failed) {
            const char *error = QLG2_ScanNext();
            if (error) {
                char message[128];
                Com_sprintf(message, sizeof(message),
                            "QLGuard v2: startup package check failed (%s)", error);
                QLG2_SetDiagnostic(message);
            } else if (qlg2.cache_full_scan) {
                QLG2_SetDiagnostic("QLGuard v2: signed package verified");
            }
            continue;
        }
        Sys_SemaphoreWait(qlg2.semaphore);
    }
}

void CL_AttestInit(void) {
    if (qlg2.initialized) return;
    memset(&qlg2, 0, sizeof(qlg2));
    qlg2.mutex = Sys_MutexCreate(); qlg2.semaphore = Sys_SemaphoreCreate();
    if (!qlg2.mutex || !qlg2.semaphore) {
        Com_Printf("^3QLGuard v2: could not initialize verifier synchronization\n"); return;
    }
    qlg2.generation = 1; QLG2_BucketInit(&qlg2.bucket, Sys_Microseconds());
    qlg2.initialized = qtrue;
    if (!Sys_ThreadCreate(QLG2_Worker, NULL)) {
        qlg2.initialized = qfalse;
        Com_Printf("^3QLGuard v2: could not create persistent verifier\n");
    }
}

void CL_AttestConnectionReset(void) {
    if (!qlg2.initialized) return;
    Sys_MutexLock(qlg2.mutex);
    ++qlg2.generation;
    qlg2.job_pending = qfalse; qlg2.challenge_active = qfalse;
    qlg2.result_pending = qfalse;
    Sys_MutexUnlock(qlg2.mutex);
    qlg2.session_hex[0] = '\0'; qlg2.last_counter = 0;
    QLG2_BucketInit(&qlg2.bucket, Sys_Microseconds());
}

static void QLG2_ImmediateError(const qlg2_challenge_t *challenge, const char *code) {
    qlg2_result_t result;
    memset(&result, 0, sizeof(result));
    QLG2_ResultError(&result, challenge, -1, code);
    if (result.command[0][0] && clc.state >= CA_CONNECTED && !clc.demoplaying)
        CL_AddReliableCommand(result.command[0], qfalse);
}

static qboolean QLG2_SameChallenge(const qlg2_challenge_t *a,
                                   const qlg2_challenge_t *b) {
    return a->counter == b->counter && a->index_count == b->index_count &&
           !memcmp(a->session, b->session, 32) && !memcmp(a->nonce, b->nonce, 32) &&
           !memcmp(a->manifest_id, b->manifest_id, 32) &&
           !strcmp(a->release_id, b->release_id) && !strcmp(a->url, b->url) &&
           !memcmp(a->indices, b->indices, (size_t)a->index_count * sizeof(a->indices[0]));
}

static void QLG2_SendResult(const qlg2_result_t *result) {
    int i;
    if (!result || clc.state < CA_CONNECTED || clc.demoplaying) return;
    for (i = 0; i < result->count; ++i)
        if (result->command[i][0]) CL_AddReliableCommand(result->command[i], qfalse);
}

void CL_AttestChallenge(const char *raw_command) {
    qlg2_challenge_t challenge;
    qlg2_result_t replay = {0};
    int64_t now;
    qboolean same_session, replay_ready = qfalse;
    if (!qlg2.initialized || clc.demoplaying || clc.state < CA_CONNECTED) return;
    if (!QLG2_ParseChallenge(raw_command, QLGUARD_PINNED_REPOSITORY_ID, &challenge)) {
        Com_Printf("^3QLGuard v2: rejected malformed attestation challenge\n");
        return;
    }

    Sys_MutexLock(qlg2.mutex);
    /* A duplicate of the accepted transcript must never create a late busy
       that can cross the final proof.  While work/result delivery is pending,
       the original response remains authoritative.  Once delivered, replay
       the cached response verbatim without consuming a limiter token. */
    if (qlg2.job.generation == qlg2.generation &&
        QLG2_SameChallenge(&challenge, &qlg2.job.challenge)) {
        if (!qlg2.challenge_active && !qlg2.result_pending &&
            qlg2.result.generation == qlg2.generation && qlg2.result.count > 0) {
            replay = qlg2.result;
            replay_ready = qtrue;
        }
        Sys_MutexUnlock(qlg2.mutex);
        if (replay_ready) QLG2_SendResult(&replay);
        return;
    }
    Sys_MutexUnlock(qlg2.mutex);

    same_session = qlg2.session_hex[0] && !strcmp(qlg2.session_hex, challenge.session_hex);
    if ((same_session && (qlg2.last_counter == UINT32_MAX ||
                          challenge.counter != qlg2.last_counter + 1)) ||
        (!same_session && challenge.counter != 1)) {
        QLG2_ImmediateError(&challenge, "internal"); return;
    }
    now = Sys_Microseconds();
    Sys_MutexLock(qlg2.mutex);
    if (qlg2.challenge_active) {
        Sys_MutexUnlock(qlg2.mutex); QLG2_ImmediateError(&challenge, "busy"); return;
    }
    if (!QLG2_BucketTake(&qlg2.bucket, now)) {
        Sys_MutexUnlock(qlg2.mutex); QLG2_ImmediateError(&challenge, "busy"); return;
    }
    qlg2.challenge_active = qtrue; qlg2.job_pending = qtrue;
    qlg2.job.challenge = challenge; qlg2.job.generation = qlg2.generation;
    Sys_MutexUnlock(qlg2.mutex);
    Q_strncpyz(qlg2.session_hex, challenge.session_hex, sizeof(qlg2.session_hex));
    qlg2.last_counter = challenge.counter;
    Sys_SemaphorePost(qlg2.semaphore);
}

void CL_AttestFrame(void) {
    qlg2_result_t result = {0};
    char diagnostic[192];
    qboolean have_result = qfalse, have_diagnostic = qfalse;
    if (!qlg2.initialized) return;
    Sys_MutexLock(qlg2.mutex);
    if (qlg2.result_pending) {
        result = qlg2.result; qlg2.result_pending = qfalse;
        have_result = result.generation == qlg2.generation;
        if (have_result) qlg2.challenge_active = qfalse;
    }
    if (qlg2.diagnostic_pending) {
        Q_strncpyz(diagnostic, qlg2.diagnostic, sizeof(diagnostic));
        qlg2.diagnostic_pending = qfalse; have_diagnostic = qtrue;
    }
    Sys_MutexUnlock(qlg2.mutex);
    if (have_diagnostic) Com_Printf("%s\n", diagnostic);
    if (have_result) QLG2_SendResult(&result);
}
