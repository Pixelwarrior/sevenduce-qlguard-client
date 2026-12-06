/*
===========================================================================
Copyright (C) 2026 Sevenduce contributors

This file is part of ioQuakeLive and is distributed under the GNU GPL v2
or (at your option) any later version.
===========================================================================
*/
#include "cl_attest_core.h"
#include "tweetnacl.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const uint8_t *p;
    const uint8_t *end;
} qlg2_parser_t;

typedef struct {
    uint32_t h[8];
    uint8_t block[64];
    size_t used;
    uint64_t total;
} qlg2_sha256_t;

static const uint32_t qlg2_sha_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static uint32_t QLG2_RotR(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void QLG2_SHA256Block(qlg2_sha256_t *s, const uint8_t *p) {
    uint32_t w[64], v[8];
    int i;
    for (i = 0; i < 16; ++i)
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8) | p[i*4+3];
    for (i = 16; i < 64; ++i) {
        uint32_t a = QLG2_RotR(w[i-15],7) ^ QLG2_RotR(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t b = QLG2_RotR(w[i-2],17) ^ QLG2_RotR(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + a + w[i-7] + b;
    }
    memcpy(v, s->h, sizeof(v));
    for (i = 0; i < 64; ++i) {
        uint32_t e = QLG2_RotR(v[4],6) ^ QLG2_RotR(v[4],11) ^ QLG2_RotR(v[4],25);
        uint32_t t1 = v[7] + e + ((v[4]&v[5]) ^ (~v[4]&v[6])) + qlg2_sha_k[i] + w[i];
        uint32_t a = QLG2_RotR(v[0],2) ^ QLG2_RotR(v[0],13) ^ QLG2_RotR(v[0],22);
        uint32_t t2 = a + ((v[0]&v[1]) ^ (v[0]&v[2]) ^ (v[1]&v[2]));
        v[7]=v[6]; v[6]=v[5]; v[5]=v[4]; v[4]=v[3]+t1;
        v[3]=v[2]; v[2]=v[1]; v[1]=v[0]; v[0]=t1+t2;
    }
    for (i = 0; i < 8; ++i) s->h[i] += v[i];
}

static void QLG2_SHA256Init(qlg2_sha256_t *s) {
    static const uint32_t initial[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    memcpy(s->h, initial, sizeof(initial)); s->used = 0; s->total = 0;
}

static void QLG2_SHA256Update(qlg2_sha256_t *s, const uint8_t *p, size_t length) {
    s->total += length;
    while (length) {
        size_t take = 64 - s->used;
        if (take > length) take = length;
        memcpy(s->block + s->used, p, take); s->used += take; p += take; length -= take;
        if (s->used == 64) { QLG2_SHA256Block(s, s->block); s->used = 0; }
    }
}

static void QLG2_SHA256Final(qlg2_sha256_t *s, uint8_t out[32]) {
    uint64_t bits = s->total * 8;
    uint8_t byte = 0x80, length[8];
    int i;
    QLG2_SHA256Update(s, &byte, 1); byte = 0;
    while (s->used != 56) QLG2_SHA256Update(s, &byte, 1);
    for (i = 0; i < 8; ++i) length[i] = (uint8_t)(bits >> (56 - 8*i));
    QLG2_SHA256Update(s, length, 8);
    for (i = 0; i < 8; ++i) {
        out[i*4]=(uint8_t)(s->h[i]>>24); out[i*4+1]=(uint8_t)(s->h[i]>>16);
        out[i*4+2]=(uint8_t)(s->h[i]>>8); out[i*4+3]=(uint8_t)s->h[i];
    }
}

static void QLG2_Reason(char *reason, size_t size, const char *text) {
    if (reason && size) {
        size_t n = strlen(text);
        if (n >= size) n = size - 1;
        memcpy(reason, text, n);
        reason[n] = '\0';
    }
}

void QLG2_SHA256(const void *data, size_t length, uint8_t out[32]) {
    qlg2_sha256_t state;
    QLG2_SHA256Init(&state);
    if (length) QLG2_SHA256Update(&state, (const uint8_t *)data, length);
    QLG2_SHA256Final(&state, out);
}

int QLG2_FileBytesMatch(const qlg2_file_t *file, const void *data,
                        size_t length, uint8_t digest[32]) {
    uint8_t measured[32];
    if (!file || (!data && length) || file->size > QLG2_MAX_FILE_BYTES ||
        file->size != (uint64_t)length) return 0;
    QLG2_SHA256(data, length, measured);
    if (digest) memcpy(digest, measured, sizeof(measured));
    return !memcmp(measured, file->sha256, sizeof(measured));
}

void QLG2_HexEncode(const uint8_t *data, size_t length, char *out) {
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < length; ++i) {
        out[i * 2] = hex[data[i] >> 4];
        out[i * 2 + 1] = hex[data[i] & 15];
    }
    out[length * 2] = '\0';
}

int QLG2_HexDecodeExact(const char *text, size_t chars, uint8_t *out) {
    size_t i;
    if (!text || !out || (chars & 1)) return 0;
    for (i = 0; i < chars; i += 2) {
        int hi, lo;
        if (text[i] >= '0' && text[i] <= '9') hi = text[i] - '0';
        else if (text[i] >= 'a' && text[i] <= 'f') hi = text[i] - 'a' + 10;
        else return 0;
        if (text[i + 1] >= '0' && text[i + 1] <= '9') lo = text[i + 1] - '0';
        else if (text[i + 1] >= 'a' && text[i + 1] <= 'f') lo = text[i + 1] - 'a' + 10;
        else return 0;
        out[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static const char qlg2_b64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int QLG2_Base64UrlEncode(const uint8_t *data, size_t length, char *out,
                         size_t out_size) {
    size_t i, o = 0;
    size_t need = (length / 3) * 4 + (length % 3 ? length % 3 + 1 : 0);
    if (!out || out_size <= need) return 0;
    for (i = 0; i + 3 <= length; i += 3) {
        uint32_t v = ((uint32_t)data[i] << 16) |
                     ((uint32_t)data[i + 1] << 8) | data[i + 2];
        out[o++] = qlg2_b64[(v >> 18) & 63];
        out[o++] = qlg2_b64[(v >> 12) & 63];
        out[o++] = qlg2_b64[(v >> 6) & 63];
        out[o++] = qlg2_b64[v & 63];
    }
    if (length - i == 1) {
        uint32_t v = (uint32_t)data[i] << 16;
        out[o++] = qlg2_b64[(v >> 18) & 63];
        out[o++] = qlg2_b64[(v >> 12) & 63];
    } else if (length - i == 2) {
        uint32_t v = ((uint32_t)data[i] << 16) |
                     ((uint32_t)data[i + 1] << 8);
        out[o++] = qlg2_b64[(v >> 18) & 63];
        out[o++] = qlg2_b64[(v >> 12) & 63];
        out[o++] = qlg2_b64[(v >> 6) & 63];
    }
    out[o] = '\0';
    return (int)o;
}

static int QLG2_B64Value(char c) {
    const char *p = strchr(qlg2_b64, c);
    return c && p && p < qlg2_b64 + 64 ? (int)(p - qlg2_b64) : -1;
}

int QLG2_Base64UrlDecodeExact(const char *text, size_t chars, uint8_t *out,
                              size_t out_size, size_t *decoded) {
    size_t i = 0, o = 0;
    if (!text || !out || chars % 4 == 1) return 0;
    while (i + 4 <= chars) {
        int a = QLG2_B64Value(text[i]);
        int b = QLG2_B64Value(text[i + 1]);
        int c = QLG2_B64Value(text[i + 2]);
        int d = QLG2_B64Value(text[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0 || o + 3 > out_size) return 0;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
        out[o++] = (uint8_t)((b << 4) | (c >> 2));
        out[o++] = (uint8_t)((c << 6) | d);
        i += 4;
    }
    if (chars - i == 2) {
        int a = QLG2_B64Value(text[i]), b = QLG2_B64Value(text[i + 1]);
        if (a < 0 || b < 0 || (b & 15) || o + 1 > out_size) return 0;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
    } else if (chars - i == 3) {
        int a = QLG2_B64Value(text[i]), b = QLG2_B64Value(text[i + 1]);
        int c = QLG2_B64Value(text[i + 2]);
        if (a < 0 || b < 0 || c < 0 || (c & 3) || o + 2 > out_size) return 0;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
        out[o++] = (uint8_t)((b << 4) | (c >> 2));
    }
    if (decoded) *decoded = o;
    return 1;
}

static int QLG2_Take(qlg2_parser_t *p, const char *literal) {
    size_t n = strlen(literal);
    if ((size_t)(p->end - p->p) < n || memcmp(p->p, literal, n)) return 0;
    p->p += n;
    return 1;
}

static int QLG2_ReadString(qlg2_parser_t *p, char *out, size_t out_size,
                           int (*valid)(char)) {
    size_t n = 0;
    if (p->p >= p->end || *p->p++ != '"') return 0;
    while (p->p < p->end && *p->p != '"') {
        char c = (char)*p->p++;
        if (!valid(c) || n + 1 >= out_size) return 0;
        out[n++] = c;
    }
    if (p->p >= p->end || *p->p++ != '"') return 0;
    out[n] = '\0';
    return 1;
}

static int QLG2_ReadUInt(qlg2_parser_t *p, uint64_t max, uint64_t *out) {
    uint64_t value = 0;
    const uint8_t *start = p->p;
    if (p->p >= p->end || *p->p < '0' || *p->p > '9') return 0;
    if (*p->p == '0' && p->p + 1 < p->end && p->p[1] >= '0' && p->p[1] <= '9') return 0;
    while (p->p < p->end && *p->p >= '0' && *p->p <= '9') {
        unsigned digit = (unsigned)(*p->p++ - '0');
        if (value > (max - digit) / 10) return 0;
        value = value * 10 + digit;
    }
    if (p->p == start) return 0;
    *out = value;
    return 1;
}

static int QLG2_PathChar(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '/';
}
static int QLG2_LowerRepoChar(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '.' || c == '_' || c == '-' || c == '/' || c == ':';
}
static int QLG2_HexChar(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}
static int QLG2_B64Char(char c) { return QLG2_B64Value(c) >= 0; }

static int QLG2_DeviceName(const char *s, size_t n) {
    char b[9];
    size_t i, base = 0;
    while (base < n && s[base] != '.') ++base;
    if (base == 0 || base >= sizeof(b)) return 0;
    for (i = 0; i < base; ++i) b[i] = (char)toupper((unsigned char)s[i]);
    b[base] = '\0';
    if (!strcmp(b, "CON") || !strcmp(b, "PRN") || !strcmp(b, "AUX") ||
        !strcmp(b, "NUL")) return 1;
    return base == 4 && ((!memcmp(b, "COM", 3) || !memcmp(b, "LPT", 3)) &&
                         b[3] >= '1' && b[3] <= '9');
}

static int QLG2_SafeSegments(const char *text, int reject_devices) {
    const char *s = text, *p = text;
    if (!text[0] || text[0] == '/' || text[strlen(text) - 1] == '/') return 0;
    for (;;) {
        if (*p == '/' || *p == '\0') {
            size_t n = (size_t)(p - s);
            if (!n || (n == 1 && s[0] == '.') ||
                (n == 2 && s[0] == '.' && s[1] == '.') || s[n - 1] == '.' ||
                (reject_devices && QLG2_DeviceName(s, n))) return 0;
            if (!*p) break;
            s = p + 1;
        }
        ++p;
    }
    return 1;
}

static int QLG2_RepoValid(const char *repo) {
    const char *slash = strchr(repo, '/');
    size_t a, b;
    const char *p;
    if (!slash || strchr(slash + 1, '/')) return 0;
    a = (size_t)(slash - repo); b = strlen(slash + 1);
    if (a < 1 || a > 64 || b < 1 || b > 64 || repo[a - 1] == '.' ||
        slash[1 + b - 1] == '.' || QLG2_DeviceName(repo, a) ||
        QLG2_DeviceName(slash + 1, b)) return 0;
    for (p = repo; *p; ++p) {
        if (*p == '/') continue;
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') ||
              *p == '_' || *p == '-' || *p == '.')) return 0;
    }
    return 1;
}

static int QLG2_ReleaseIdValid(const char *s) {
    size_t i, n = strlen(s);
    if (n < 1 || n > QLG2_MAX_RELEASE_ID ||
        !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= '0' && s[0] <= '9'))) return 0;
    for (i = 1; i < n; ++i)
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') ||
              s[i] == '.' || s[i] == '_' || s[i] == '-')) return 0;
    return s[n - 1] != '.';
}

static void QLG2_U16BE(uint8_t out[2], uint16_t v) {
    out[0] = (uint8_t)(v >> 8); out[1] = (uint8_t)v;
}
static void QLG2_U32BE(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v >> 24); out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8); out[3] = (uint8_t)v;
}
static void QLG2_U64BE(uint8_t out[8], uint64_t v) {
    int i; for (i = 7; i >= 0; --i) { out[i] = (uint8_t)v; v >>= 8; }
}

static void QLG2_LeafHash(uint32_t index, const qlg2_file_t *file,
                          uint8_t out[32]) {
    static const char domain[] = "QLG2-LEAF\0";
    uint8_t data[sizeof(domain) - 1 + 4 + 2 + QLG2_MAX_PATH + 8 + 32];
    size_t n = 0, path_length = strlen(file->path);
    memcpy(data + n, domain, sizeof(domain) - 1); n += sizeof(domain) - 1;
    QLG2_U32BE(data + n, index); n += 4;
    QLG2_U16BE(data + n, (uint16_t)path_length); n += 2;
    memcpy(data + n, file->path, path_length); n += path_length;
    QLG2_U64BE(data + n, file->size); n += 8;
    memcpy(data + n, file->sha256, 32); n += 32;
    QLG2_SHA256(data, n, out);
}

static void QLG2_NodeHash(const uint8_t left[32], const uint8_t right[32],
                          uint8_t out[32]) {
    static const char domain[] = "QLG2-NODE\0";
    uint8_t data[sizeof(domain) - 1 + 64];
    memcpy(data, domain, sizeof(domain) - 1);
    memcpy(data + sizeof(domain) - 1, left, 32);
    memcpy(data + sizeof(domain) - 1 + 32, right, 32);
    QLG2_SHA256(data, sizeof(data), out);
}

static int QLG2_BuildTree(qlg2_manifest_t *m) {
    int i, level = 0, width = m->file_count;
    for (i = 0; i < width; ++i) QLG2_LeafHash((uint32_t)i, &m->files[i], m->tree[0][i]);
    m->tree_width[0] = width;
    while (width > 1) {
        int next = (width + 1) / 2;
        if (++level >= 7) return 0;
        for (i = 0; i < next; ++i) {
            int left = i * 2, right = left + 1 < width ? left + 1 : left;
            QLG2_NodeHash(m->tree[level - 1][left], m->tree[level - 1][right],
                          m->tree[level][i]);
        }
        width = next;
        m->tree_width[level] = width;
    }
    m->tree_levels = level + 1;
    return !memcmp(m->tree[level][0], m->merkle_root, 32);
}

static int QLG2_ParseManifestRaw(const uint8_t *raw, size_t length,
                                 const char *pinned_repository_id,
                                 uint64_t now, qlg2_manifest_t *m) {
    qlg2_parser_t p;
    char hash[65];
    uint64_t total = 0;
    int i;
    if (!raw || length < 1 || length > QLG2_MAX_MANIFEST || !m ||
        now > UINT64_C(9007199254740991) ||
        !pinned_repository_id || !pinned_repository_id[0]) return 0;
    for (i = 0; i < (int)length; ++i)
        if (raw[i] < 0x20 || raw[i] > 0x7e) return 0;
    memset(m, 0, sizeof(*m)); p.p = raw; p.end = raw + length;
    if (!QLG2_Take(&p, "{\"build_id\":\"") ||
        !QLG2_Take(&p, QLG2_BUILD_ID) || !QLG2_Take(&p, "\",\"created_at\":")) return 0;
    if (!QLG2_ReadUInt(&p, UINT64_C(9007199254740991), &m->created_at) ||
        !QLG2_Take(&p, ",\"expires_at\":") ||
        !QLG2_ReadUInt(&p, UINT64_C(9007199254740991), &m->expires_at) ||
        !QLG2_Take(&p, ",\"files\":[")) return 0;
    if (m->created_at >= m->expires_at || m->created_at > now + 300 || now >= m->expires_at) return 0;
    for (i = 0; i < QLG2_MAX_FILES; ++i) {
        qlg2_file_t *f = &m->files[i];
        if (!QLG2_Take(&p, "{\"path\":")) return 0;
        if (!QLG2_ReadString(&p, f->path, sizeof(f->path), QLG2_PathChar) ||
            !QLG2_SafeSegments(f->path, 1) || !QLG2_Take(&p, ",\"sha256\":")) return 0;
        if (!QLG2_ReadString(&p, hash, sizeof(hash), QLG2_HexChar) || strlen(hash) != 64 ||
            !QLG2_HexDecodeExact(hash, 64, f->sha256) || !QLG2_Take(&p, ",\"size\":")) return 0;
        if (!QLG2_ReadUInt(&p, QLG2_MAX_FILE_BYTES, &f->size) || !QLG2_Take(&p, "}")) return 0;
        if (i && strcmp(m->files[i - 1].path, f->path) >= 0) return 0;
        {
            int prior;
            for (prior = 0; prior < i; ++prior) {
                const char *a = m->files[prior].path, *b = f->path;
                while (*a && *b && tolower((unsigned char)*a) ==
                                    tolower((unsigned char)*b)) { ++a; ++b; }
                if (!*a && !*b) return 0;
            }
        }
        total += f->size; if (total > QLG2_MAX_TOTAL_BYTES) return 0;
        ++m->file_count;
        if (p.p >= p.end) return 0;
        if (*p.p == ',') { ++p.p; continue; }
        if (*p.p == ']') { ++p.p; break; }
        return 0;
    }
    if (m->file_count < 1 || !QLG2_Take(&p, ",\"merkle_root\":")) return 0;
    if (!QLG2_ReadString(&p, hash, sizeof(hash), QLG2_HexChar) || strlen(hash) != 64 ||
        !QLG2_HexDecodeExact(hash, 64, m->merkle_root) ||
        !QLG2_Take(&p, ",\"release\":{\"repository\":")) return 0;
    if (!QLG2_ReadString(&p, m->repository, sizeof(m->repository), QLG2_LowerRepoChar) ||
        !QLG2_RepoValid(m->repository) || !QLG2_Take(&p, ",\"source_commit\":")) return 0;
    if (!QLG2_ReadString(&p, m->source_commit, sizeof(m->source_commit), QLG2_HexChar) ||
        strlen(m->source_commit) != 40 || !QLG2_Take(&p, ",\"source_ref\":")) return 0;
    if (!QLG2_ReadString(&p, m->source_ref, sizeof(m->source_ref), QLG2_PathChar) ||
        (strncmp(m->source_ref, "refs/heads/", 11) && strncmp(m->source_ref, "refs/tags/", 10)) ||
        !QLG2_SafeSegments(m->source_ref, 1) || !QLG2_Take(&p, "},\"release_id\":")) return 0;
    if (!QLG2_ReadString(&p, m->release_id, sizeof(m->release_id), QLG2_LowerRepoChar) ||
        !QLG2_ReleaseIdValid(m->release_id) || !QLG2_Take(&p, ",\"repository_id\":")) return 0;
    if (!QLG2_ReadString(&p, m->repository_id, sizeof(m->repository_id), QLG2_LowerRepoChar) ||
        strcmp(m->repository_id, pinned_repository_id) || strncmp(m->repository_id, "github:", 7) ||
        strcmp(m->repository_id + 7, m->repository) || !QLG2_Take(&p, ",\"schema\":\"")) return 0;
    if (!QLG2_Take(&p, QLG2_SCHEMA) || !QLG2_Take(&p, "\"}" ) || p.p != p.end) return 0;
    QLG2_SHA256(raw, length, m->manifest_id);
    return QLG2_BuildTree(m);
}

static int QLG2_Ed25519ScalarCanonical(const uint8_t signature[64]) {
    static const uint8_t order_l[32] = {
        0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,
        0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10
    };
    int i;
    for (i = 31; i >= 0; --i) {
        if (signature[32 + i] < order_l[i]) return 1;
        if (signature[32 + i] > order_l[i]) return 0;
    }
    return 0; /* S == L is non-canonical. */
}

static int QLG2_ParseSignature(const uint8_t *raw, size_t length, uint8_t signature[64]) {
    qlg2_parser_t p;
    char b64[87];
    size_t decoded = 0;
    int i;
    if (!raw || length < 1 || length > QLG2_MAX_SIGNATURE) return 0;
    for (i = 0; i < (int)length; ++i)
        if (raw[i] < 0x20 || raw[i] > 0x7e) return 0;
    p.p = raw; p.end = raw + length;
    if (!QLG2_Take(&p, "{\"key_id\":\"") || !QLG2_Take(&p, QLG2_KEY_ID) ||
        !QLG2_Take(&p, "\",\"signature\":" ) ||
        !QLG2_ReadString(&p, b64, sizeof(b64), QLG2_B64Char) ||
        strlen(b64) != 86 || !QLG2_Take(&p, "}") || p.p != p.end ||
        !QLG2_Base64UrlDecodeExact(b64, 86, signature, 64, &decoded) || decoded != 64 ||
        !QLG2_Ed25519ScalarCanonical(signature)) return 0;
    return 1;
}

int QLG2_VerifyManifest(const uint8_t *raw, size_t raw_length,
                        const uint8_t *signature_json, size_t signature_length,
                        const char *pinned_repository_id,
                        const uint8_t pinned_public_key[32], uint64_t verify_now,
                        qlg2_manifest_t *manifest, char *reason,
                        size_t reason_size) {
    static const uint8_t domain[] = "QLGUARD-MANIFEST-V2\0";
    uint8_t signature[64];
    uint8_t *signed_message = NULL, *opened = NULL;
    unsigned long long opened_length = 0;
    size_t message_length;
    int ok = 0, i, all_zero = 1;
    if (!raw || raw_length < 1 || raw_length > QLG2_MAX_MANIFEST ||
        !signature_json || signature_length < 1 ||
        signature_length > QLG2_MAX_SIGNATURE || !manifest) {
        QLG2_Reason(reason, reason_size, "bounds"); return 0;
    }
    if (!pinned_public_key || !pinned_repository_id || !pinned_repository_id[0]) {
        QLG2_Reason(reason, reason_size, "trust_not_configured"); return 0;
    }
    for (i = 0; i < 32; ++i) if (pinned_public_key[i]) all_zero = 0;
    if (all_zero) { QLG2_Reason(reason, reason_size, "trust_not_configured"); return 0; }
    if (!QLG2_ParseSignature(signature_json, signature_length, signature)) {
        QLG2_Reason(reason, reason_size, "signature_json"); return 0;
    }
    message_length = sizeof(domain) - 1 + raw_length;
    signed_message = (uint8_t *)malloc(64 + message_length);
    /* Classic TweetNaCl copies the full signed message (n bytes) into m
       before stripping the 64-byte signature, so m must also be n bytes. */
    opened = (uint8_t *)malloc(64 + message_length);
    if (!signed_message || !opened) { QLG2_Reason(reason, reason_size, "memory"); goto done; }
    memcpy(signed_message, signature, 64);
    memcpy(signed_message + 64, domain, sizeof(domain) - 1);
    memcpy(signed_message + 64 + sizeof(domain) - 1, raw, raw_length);
    if (crypto_sign_open(opened, &opened_length, signed_message,
                         (unsigned long long)(64 + message_length),
                         pinned_public_key) || opened_length != message_length ||
        memcmp(opened, signed_message + 64, message_length)) {
        QLG2_Reason(reason, reason_size, "bad_signature"); goto done;
    }
    if (!QLG2_ParseManifestRaw(raw, raw_length, pinned_repository_id,
                               verify_now, manifest)) {
        QLG2_Reason(reason, reason_size, "bad_manifest"); goto done;
    }
    ok = 1; QLG2_Reason(reason, reason_size, "ok");
done:
    if (signed_message) { memset(signed_message, 0, 64 + message_length); free(signed_message); }
    if (opened) { memset(opened, 0, 64 + message_length); free(opened); }
    return ok;
}

static int QLG2_SplitExact(const char *raw, char tokens[][769], int max_tokens) {
    size_t length, i, start = 0;
    int count = 0;
    if (!raw) return 0;
    length = strlen(raw);
    /* PyMinqlx_SendServerCommand frames the reliable command with one LF.
       Treat that byte as transport framing, while keeping every other byte
       subject to the strict canonical command grammar below. */
    if (length && raw[length - 1] == '\n') --length;
    if (!length || length > QLG2_MAX_CHALLENGE || raw[0] == ' ' || raw[length - 1] == ' ') return 0;
    for (i = 0; i <= length; ++i) {
        if (i == length || raw[i] == ' ') {
            size_t n = i - start;
            if (!n || count >= max_tokens || n >= 769) return 0;
            memcpy(tokens[count], raw + start, n); tokens[count][n] = '\0';
            ++count; start = i + 1;
        } else if ((unsigned char)raw[i] < 0x21 || (unsigned char)raw[i] > 0x7e) return 0;
    }
    return count;
}

static int QLG2_ParseU32Token(const char *s, uint32_t *out) {
    uint64_t v = 0; size_t i, n = strlen(s);
    if (!n || (n > 1 && s[0] == '0')) return 0;
    for (i = 0; i < n; ++i) {
        if (s[i] < '0' || s[i] > '9') return 0;
        v = v * 10 + (unsigned)(s[i] - '0');
        if (v > UINT32_MAX) return 0;
    }
    if (!v) return 0;
    *out = (uint32_t)v; return 1;
}

static int QLG2_ParseIndexToken(const char *s, uint32_t *out) {
    uint32_t v = 0;
    size_t i, n = strlen(s);
    if (!n || (n > 1 && s[0] == '0')) return 0;
    for (i = 0; i < n; ++i) {
        if (s[i] < '0' || s[i] > '9') return 0;
        v = v * 10U + (uint32_t)(s[i] - '0');
        if (v > 63U) return 0;
    }
    *out = v;
    return 1;
}

static int QLG2_ExpectedUrl(const char *repo_id, const char *release_id,
                            char *out, size_t out_size) {
    int n;
    if (!repo_id || strncmp(repo_id, "github:", 7) || !QLG2_RepoValid(repo_id + 7) ||
        !QLG2_ReleaseIdValid(release_id)) return 0;
    n = snprintf(out, out_size,
        "https://raw.githubusercontent.com/%s/main/releases/%s/manifest.json",
        repo_id + 7, release_id);
    return n > 0 && (size_t)n < out_size && n <= 256;
}

int QLG2_ParseChallenge(const char *raw_command,
                        const char *pinned_repository_id,
                        qlg2_challenge_t *c) {
    char t[9][769], expected[257];
    char indices[128], *p, *comma;
    uint32_t value;
    int count, n = 0;
    if (!c || !pinned_repository_id) return 0;
    memset(c, 0, sizeof(*c));
    count = QLG2_SplitExact(raw_command, t, 9);
    if (count != 9 || strcmp(t[0], "qlg_attest_challenge") || strcmp(t[1], "2") ||
        strlen(t[2]) != 64 || strlen(t[3]) != 64 || strlen(t[4]) != 64 ||
        !QLG2_HexDecodeExact(t[2], 64, c->session) ||
        !QLG2_HexDecodeExact(t[3], 64, c->nonce) ||
        !QLG2_HexDecodeExact(t[4], 64, c->manifest_id) ||
        !QLG2_ReleaseIdValid(t[5]) || !QLG2_ParseU32Token(t[6], &c->counter) ||
        strlen(t[7]) >= sizeof(indices) || strlen(t[8]) > 256 ||
        !QLG2_ExpectedUrl(pinned_repository_id, t[5], expected, sizeof(expected)) ||
        strcmp(t[8], expected)) return 0;
    strcpy(indices, t[7]); p = indices;
    while (p && *p) {
        comma = strchr(p, ','); if (comma) *comma = '\0';
        if (n >= 4 || !QLG2_ParseIndexToken(p, &value) ||
            (n && value <= c->indices[n - 1])) return 0;
        c->indices[n++] = value;
        if (comma && !comma[1]) return 0;
        p = comma ? comma + 1 : NULL;
    }
    if (n < 1) return 0;
    c->index_count = n;
    strcpy(c->session_hex, t[2]); strcpy(c->nonce_hex, t[3]);
    strcpy(c->manifest_id_hex, t[4]); strcpy(c->release_id, t[5]);
    strcpy(c->url, t[8]);
    return 1;
}

int QLG2_MakeProof(const qlg2_manifest_t *m, uint32_t index,
                   uint8_t leaf_hash[32], uint8_t proof[QLG2_MAX_PROOF_BYTES],
                   size_t *proof_length, uint8_t *depth) {
    uint32_t pos = index;
    int level;
    size_t n = 0;
    if (!m || index >= (uint32_t)m->file_count || m->tree_levels < 1) return 0;
    memcpy(leaf_hash, m->tree[0][index], 32);
    for (level = 0; level + 1 < m->tree_levels; ++level) {
        int width = m->tree_width[level];
        uint32_t sibling = pos ^ 1U;
        if (sibling >= (uint32_t)width) sibling = pos;
        if (n + 32 > QLG2_MAX_PROOF_BYTES) return 0;
        memcpy(proof + n, m->tree[level][sibling], 32); n += 32; pos >>= 1;
    }
    *proof_length = n; *depth = (uint8_t)(m->tree_levels - 1); return 1;
}

static void QLG2_Append(uint8_t *data, size_t *n, const void *part, size_t length) {
    memcpy(data + *n, part, length); *n += length;
}

void QLG2_ReplyBinding(const qlg2_challenge_t *c, uint32_t index,
                       const uint8_t leaf_hash[32], const uint8_t *proof,
                       uint8_t depth, uint8_t binding[32]) {
    static const uint8_t domain[] = "QLG2-REPLY\0";
    uint8_t data[11 + 32 * 4 + 1 + QLG2_MAX_RELEASE_ID + 8 + 1 + QLG2_MAX_PROOF_BYTES];
    uint8_t be[4], len = (uint8_t)strlen(c->release_id); size_t n = 0;
    QLG2_Append(data, &n, domain, sizeof(domain) - 1);
    QLG2_Append(data, &n, c->session, 32); QLG2_Append(data, &n, c->nonce, 32);
    QLG2_Append(data, &n, c->manifest_id, 32); QLG2_Append(data, &n, &len, 1);
    QLG2_Append(data, &n, c->release_id, len); QLG2_U32BE(be, c->counter);
    QLG2_Append(data, &n, be, 4); QLG2_U32BE(be, index); QLG2_Append(data, &n, be, 4);
    QLG2_Append(data, &n, leaf_hash, 32); QLG2_Append(data, &n, &depth, 1);
    QLG2_Append(data, &n, proof, (size_t)depth * 32); QLG2_SHA256(data, n, binding);
}

int QLG2_ErrorCodeValid(const char *code) {
    static const char *codes[] = { "manifest_unavailable", "manifest_invalid",
        "file_missing", "file_read", "file_mismatch", "proof_unavailable",
        "busy", "internal" };
    int i; for (i = 0; i < (int)(sizeof(codes) / sizeof(codes[0])); ++i)
        if (!strcmp(code, codes[i])) return 1;
    return 0;
}

void QLG2_ErrorBinding(const qlg2_challenge_t *c, int index,
                       const char *code, uint8_t binding[32]) {
    static const uint8_t domain[] = "QLG2-ERROR\0";
    uint8_t data[11 + 96 + 1 + QLG2_MAX_RELEASE_ID + 8 + 32];
    uint8_t be[4], len = (uint8_t)strlen(c->release_id); size_t n = 0;
    QLG2_Append(data, &n, domain, sizeof(domain) - 1);
    QLG2_Append(data, &n, c->session, 32); QLG2_Append(data, &n, c->nonce, 32);
    QLG2_Append(data, &n, c->manifest_id, 32); QLG2_Append(data, &n, &len, 1);
    QLG2_Append(data, &n, c->release_id, len); QLG2_U32BE(be, c->counter);
    QLG2_Append(data, &n, be, 4); QLG2_U32BE(be, (uint32_t)index);
    QLG2_Append(data, &n, be, 4); QLG2_Append(data, &n, code, strlen(code));
    QLG2_SHA256(data, n, binding);
}

void QLG2_BucketInit(qlg2_bucket_t *bucket, int64_t now) {
    bucket->tokens = 2;
    bucket->refill_at = now;
}

int QLG2_BucketTake(qlg2_bucket_t *bucket, int64_t now) {
    const int64_t period = INT64_C(30000000);
    if (now > bucket->refill_at) {
        int64_t elapsed = (now - bucket->refill_at) / period;
        if (elapsed > 0) {
            if (elapsed >= 2) bucket->tokens = 2;
            else if (bucket->tokens < 2) ++bucket->tokens;
            bucket->refill_at += elapsed * period;
        }
    }
    if (bucket->tokens <= 0) return 0;
    --bucket->tokens;
    return 1;
}
