#include "../code/client/cl_attest_core.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>

#define BENCH_FILES 2
#define BENCH_CHUNK (1024U * 1024U)

/* TweetNaCl links this symbol even though this benchmark only uses SHA-256. */
void randombytes(unsigned char *out, unsigned long long length) {
    memset(out, 0, (size_t)length);
}

static double now_seconds(void) {
    LARGE_INTEGER counter, frequency;
    QueryPerformanceCounter(&counter);
    QueryPerformanceFrequency(&frequency);
    return (double)counter.QuadPart / (double)frequency.QuadPart;
}

static int write_file(const char *path, const uint8_t *data, size_t length) {
    HANDLE handle = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_WRITE_THROUGH,
                                NULL);
    size_t used = 0;
    int ok = 0;
    if (handle == INVALID_HANDLE_VALUE) return 0;
    while (used < length) {
        DWORD wrote = 0;
        DWORD want = (DWORD)((length - used) > BENCH_CHUNK ?
                             BENCH_CHUNK : (length - used));
        if (!WriteFile(handle, data + used, want, &wrote, NULL) || wrote != want)
            goto done;
        used += wrote;
    }
    ok = FlushFileBuffers(handle) != 0;
done:
    CloseHandle(handle);
    return ok;
}

static int read_and_match(const char *path, const qlg2_file_t *file,
                          int unbuffered) {
    DWORD flags = FILE_FLAG_SEQUENTIAL_SCAN |
                  (unbuffered ? FILE_FLAG_NO_BUFFERING : 0);
    HANDLE handle = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                                OPEN_EXISTING, flags, NULL);
    uint8_t *data = NULL;
    size_t used = 0;
    int ok = 0;
    if (handle == INVALID_HANDLE_VALUE) return 0;
    data = unbuffered ? (uint8_t *)VirtualAlloc(NULL, (SIZE_T)file->size,
                                                MEM_COMMIT | MEM_RESERVE,
                                                PAGE_READWRITE)
                      : (uint8_t *)malloc((size_t)file->size);
    if (!data) goto done;
    while (used < (size_t)file->size) {
        DWORD got = 0;
        DWORD want = (DWORD)(((size_t)file->size - used) > BENCH_CHUNK ?
                             BENCH_CHUNK : ((size_t)file->size - used));
        if (!ReadFile(handle, data + used, want, &got, NULL) || got != want)
            goto done;
        used += got;
    }
    ok = QLG2_FileBytesMatch(file, data, used, NULL);
done:
    if (data) {
        SecureZeroMemory(data, used);
        if (unbuffered) VirtualFree(data, 0, MEM_RELEASE);
        else free(data);
    }
    CloseHandle(handle);
    return ok;
}

static int run_pass(char paths[BENCH_FILES][MAX_PATH], const qlg2_file_t *file,
                    int reads, int unbuffered, double *elapsed) {
    double start = now_seconds();
    int i;
    for (i = 0; i < reads; ++i)
        if (!read_and_match(paths[i % BENCH_FILES], file, unbuffered)) return 0;
    *elapsed = now_seconds() - start;
    return 1;
}

int main(void) {
    char directory[MAX_PATH], paths[BENCH_FILES][MAX_PATH];
    uint8_t *source;
    qlg2_file_t file;
    double scan_buffered = 0.0, scan_uncached = 0.0;
    double admission_buffered = 0.0, admission_uncached = 0.0;
    DWORD directory_length;
    size_t i;
    int file_count, ok = 0;

    memset(&file, 0, sizeof(file));
    memset(paths, 0, sizeof(paths));
    file.size = QLG2_MAX_FILE_BYTES;
    source = (uint8_t *)malloc((size_t)file.size);
    if (!source) { fprintf(stderr, "could not allocate benchmark input\n"); return 2; }
    for (i = 0; i < (size_t)file.size; ++i)
        source[i] = (uint8_t)((i * 131U + (i >> 7) + 17U) & 0xffU);
    QLG2_SHA256(source, (size_t)file.size, file.sha256);

    directory_length = GetTempPathA((DWORD)sizeof(directory), directory);
    if (!directory_length || directory_length >= sizeof(directory)) goto done;
    for (file_count = 0; file_count < BENCH_FILES; ++file_count) {
        if (!GetTempFileNameA(directory, "qlg", 0, paths[file_count]) ||
            !write_file(paths[file_count], source, (size_t)file.size)) goto done;
    }
    free(source); source = NULL;

    if (!run_pass(paths, &file, 2, 0, &scan_buffered) ||
        !run_pass(paths, &file, 3, 0, &admission_buffered)) goto done;
    if (!run_pass(paths, &file, 2, 1, &scan_uncached) ||
        !run_pass(paths, &file, 3, 1, &admission_uncached)) {
        fprintf(stderr, "unbuffered pass unavailable on this filesystem\n");
        scan_uncached = admission_uncached = 0.0;
    }
    printf("QLGuard v2 full scan, 64 MiB buffered: %.3f s (%.1f MiB/s)\n",
           scan_buffered, 64.0 / scan_buffered);
    printf("QLGuard v2 initial max, 96 MiB buffered: %.3f s (%.1f MiB/s)\n",
           admission_buffered, 96.0 / admission_buffered);
    if (scan_uncached > 0.0) {
        printf("QLGuard v2 full scan, 64 MiB no-cache: %.3f s (%.1f MiB/s)\n",
               scan_uncached, 64.0 / scan_uncached);
        printf("QLGuard v2 initial max, 96 MiB no-cache: %.3f s (%.1f MiB/s)\n",
               admission_uncached, 96.0 / admission_uncached);
    }
    ok = 1;

done:
    if (source) { SecureZeroMemory(source, (SIZE_T)file.size); free(source); }
    for (file_count = 0; file_count < BENCH_FILES; ++file_count)
        if (paths[file_count][0]) DeleteFileA(paths[file_count]);
    if (!ok) fprintf(stderr, "QLGuard v2 scan benchmark failed\n");
    return ok ? 0 : 1;
}

#else
int main(void) {
    fputs("This release benchmark targets the supported Windows x64 client.\n", stderr);
    return 77;
}
#endif
