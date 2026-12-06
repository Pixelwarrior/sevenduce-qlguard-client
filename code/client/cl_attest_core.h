/*
 * QLGuard v2 attestation wire and manifest primitives.
 *
 * This file deliberately has no engine dependencies so the exact wire
 * contract can be exercised by a small, deterministic test harness.
 */
#ifndef CL_ATTEST_CORE_H
#define CL_ATTEST_CORE_H

#include <stddef.h>
#include <stdint.h>

#define QLG2_BUILD_ID "sevenduce-qlguard-v2"
#define QLG2_SCHEMA "qlguard-release-manifest-v2"
#define QLG2_KEY_ID "sevenduce-release-v1"

#define QLG2_MAX_FILES 64
#define QLG2_MAX_PATH 96
#define QLG2_MAX_RELEASE_ID 64
#define QLG2_MAX_REPOSITORY_ID 136
#define QLG2_MAX_MANIFEST 16384
#define QLG2_MAX_SIGNATURE 512
#define QLG2_MAX_FILE_BYTES 33554432U
#define QLG2_MAX_TOTAL_BYTES 67108864U
#define QLG2_MAX_CHALLENGE 768
#define QLG2_MAX_PROOF_COMMAND 896
#define QLG2_MAX_ERROR_COMMAND 512
#define QLG2_MAX_PROOF_BYTES 192

typedef struct {
    char path[QLG2_MAX_PATH + 1];
    uint64_t size;
    uint8_t sha256[32];
} qlg2_file_t;

typedef struct {
    char release_id[QLG2_MAX_RELEASE_ID + 1];
    char repository_id[QLG2_MAX_REPOSITORY_ID + 1];
    char repository[130];
    char source_commit[41];
    char source_ref[129];
    uint64_t created_at;
    uint64_t expires_at;
    int file_count;
    qlg2_file_t files[QLG2_MAX_FILES];
    uint8_t merkle_root[32];
    uint8_t manifest_id[32];
    uint8_t tree[7][QLG2_MAX_FILES][32];
    int tree_width[7];
    int tree_levels;
} qlg2_manifest_t;

typedef struct {
    uint8_t session[32];
    uint8_t nonce[32];
    uint8_t manifest_id[32];
    char session_hex[65];
    char nonce_hex[65];
    char manifest_id_hex[65];
    char release_id[QLG2_MAX_RELEASE_ID + 1];
    uint32_t counter;
    int index_count;
    uint32_t indices[4];
    char url[257];
} qlg2_challenge_t;

typedef struct {
    int tokens;
    int64_t refill_at;
} qlg2_bucket_t;

void QLG2_SHA256(const void *data, size_t length, uint8_t out[32]);
int QLG2_FileBytesMatch(const qlg2_file_t *file, const void *data,
                        size_t length, uint8_t digest[32]);
void QLG2_HexEncode(const uint8_t *data, size_t length, char *out);
int QLG2_HexDecodeExact(const char *text, size_t chars, uint8_t *out);
int QLG2_Base64UrlEncode(const uint8_t *data, size_t length, char *out,
                         size_t out_size);
int QLG2_Base64UrlDecodeExact(const char *text, size_t chars, uint8_t *out,
                              size_t out_size, size_t *decoded);

int QLG2_VerifyManifest(const uint8_t *raw, size_t raw_length,
                        const uint8_t *signature_json, size_t signature_length,
                        const char *pinned_repository_id,
                        const uint8_t pinned_public_key[32], uint64_t verify_now,
                        qlg2_manifest_t *manifest, char *reason,
                        size_t reason_size);

int QLG2_ParseChallenge(const char *raw_command,
                        const char *pinned_repository_id,
                        qlg2_challenge_t *challenge);

int QLG2_MakeProof(const qlg2_manifest_t *manifest, uint32_t index,
                   uint8_t leaf_hash[32], uint8_t proof[QLG2_MAX_PROOF_BYTES],
                   size_t *proof_length, uint8_t *depth);
void QLG2_ReplyBinding(const qlg2_challenge_t *challenge, uint32_t index,
                       const uint8_t leaf_hash[32], const uint8_t *proof,
                       uint8_t depth, uint8_t binding[32]);
void QLG2_ErrorBinding(const qlg2_challenge_t *challenge, int index,
                       const char *code, uint8_t binding[32]);
int QLG2_ErrorCodeValid(const char *code);
void QLG2_BucketInit(qlg2_bucket_t *bucket, int64_t now);
int QLG2_BucketTake(qlg2_bucket_t *bucket, int64_t now);

#endif
