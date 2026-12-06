#include "../code/client/cl_attest_core.h"
#include "../code/client/tweetnacl.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); ++failures; } } while (0)

/* Frozen backend fixture SHA-256:
   1f116016d1ea4c072ecde07ed619e3826fa8a986e6a2fa271b3709f80eb31d25 */
static const char manifest_raw[] =
    "{\"build_id\":\"sevenduce-qlguard-v2\",\"created_at\":1700000000,\"expires_at\":4102444800,\"files\":["
    "{\"path\":\"baseq3/pak0.pk3\",\"sha256\":\"43729710aeaf3be1874292ea05bfa12ecc622373ed9fc2cdc08c93119faeca23\",\"size\":3},"
    "{\"path\":\"sevenduce.exe\",\"sha256\":\"e6db3d20da1fca8420a0313ccda1f20e227a077458dea39c4294a5b8745adc60\",\"size\":9},"
    "{\"path\":\"zlib1.dll\",\"sha256\":\"0ea55c28f8014d8886b6248fe3da5d588f55c0823847a6b4579f1131b051b5e2\",\"size\":4}],"
    "\"merkle_root\":\"39dfca0b192b77c64a4528984e2537a07e0051b7d69977e8abd05b946ed51749\","
    "\"release\":{\"repository\":\"sevenduce/qlguard-client\",\"source_commit\":\"0123456789abcdef0123456789abcdef01234567\",\"source_ref\":\"refs/tags/fixture-v2\"},"
    "\"release_id\":\"fixture-v2\",\"repository_id\":\"github:sevenduce/qlguard-client\",\"schema\":\"qlguard-release-manifest-v2\"}";

static const char signature_json[] =
    "{\"key_id\":\"sevenduce-release-v1\",\"signature\":\"1ZavjmwQQ90kYZX90fDT8RMBhBZRuJd_t5fI5gRr2oaQO3cYbMgE7FKx-vAoQj8YbDqLvmZ4t-FoHsW91IUUCw\"}";
static const char repository_id[] = "github:sevenduce/qlguard-client";
static const char public_key_hex[] = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
static const char manifest_id_hex[] = "9b36d181a4fe1ecba35a1610c1558969b7e7cae9b3a29bf4e5373b88406221bc";
static const char root_hex[] = "39dfca0b192b77c64a4528984e2537a07e0051b7d69977e8abd05b946ed51749";
static const char *leaf_hex[3] = {
    "9d76a579b6f6504a1341680741a26d011af119265b57835ef5f59fe0d2daed09",
    "83481c7ecbe21eae5186f32245fd9ef5d03e43d24f97792c8cd3fd771f3cc63f",
    "d833cf047697ba486d578f9e5e27613e3026e19fd0e82af808c87bb1e81b0dc0"
};
static const char *proof_b64[3] = {
    "g0gcfsviHq5RhvMiRf2e9dA-Q9JPl3ksjNP9dx88xj_IiqA3t5SLEHwpRzaxsWwEMc1-awWz8MXwN1P-b7N29A",
    "nXalebb2UEoTQWgHQaJtARrxGSZbV4Ne9fWf4NLa7QnIiqA3t5SLEHwpRzaxsWwEMc1-awWz8MXwN1P-b7N29A",
    "2DPPBHaXukhtV4-eXidhPjAm4Z_Q6Cr4CMh7segbDcCp3bG8s8dn-Tz7sehOSVxqxvwdLV28q-hZh1cmlUAT0w"
};
static const char *binding_hex[3] = {
    "edd16e15667f4b8552e2a9c56c54e6e56e4effdaee5251f0a95ecfdc205a256b",
    "89fdbf4fb5e4c0522ef555bf510926c741d10ba33683390b655e3401a5fdd325",
    "93164fcd24de9aa6a93a84be451e8e13209eefc912f1af1d4d15140bc0fb73cb"
};

void randombytes(unsigned char *out, unsigned long long length) {
    memset(out, 1, (size_t)length);
}

static void sign_document(const char *raw, char *document, size_t size) {
    static const unsigned char domain[] = "QLGUARD-MANIFEST-V2\0";
    unsigned char public_key[32], secret_key[64], *message, *signed_message;
    unsigned long long signed_length = 0;
    char encoded[87];
    size_t raw_length = strlen(raw), message_length = sizeof(domain) - 1 + raw_length;
    CHECK(QLG2_HexDecodeExact(public_key_hex, 64, public_key));
    memset(secret_key, 1, 32); memcpy(secret_key + 32, public_key, 32);
    message = (unsigned char *)malloc(message_length);
    signed_message = (unsigned char *)malloc(message_length + 64);
    CHECK(message && signed_message);
    if (!message || !signed_message) exit(2);
    memcpy(message, domain, sizeof(domain) - 1);
    memcpy(message + sizeof(domain) - 1, raw, raw_length);
    CHECK(crypto_sign(signed_message, &signed_length, message,
                      (unsigned long long)message_length, secret_key) == 0);
    CHECK(signed_length == message_length + 64);
    CHECK(QLG2_Base64UrlEncode(signed_message, 64, encoded, sizeof(encoded)) == 86);
    snprintf(document, size, "{\"key_id\":\"sevenduce-release-v1\",\"signature\":\"%s\"}", encoded);
    free(message); free(signed_message);
}

static int verify(const char *raw, const char *signature, qlg2_manifest_t *manifest) {
    unsigned char key[32];
    char reason[64];
    CHECK(QLG2_HexDecodeExact(public_key_hex, 64, key));
    return QLG2_VerifyManifest((const unsigned char *)raw, strlen(raw),
        (const unsigned char *)signature, strlen(signature), repository_id,
        key, UINT64_C(1800000000), manifest, reason, sizeof(reason));
}

static void expect_signed_reject(const char *raw) {
    char signature[256];
    qlg2_manifest_t manifest;
    sign_document(raw, signature, sizeof(signature));
    CHECK(!verify(raw, signature, &manifest));
}

static void test_fixture(void) {
    qlg2_manifest_t manifest;
    qlg2_challenge_t challenge;
    unsigned char expected[32], leaf[32], proof[QLG2_MAX_PROOF_BYTES], binding[32];
    char hex[65], encoded[257], challenge_raw[768];
    size_t proof_length;
    unsigned char depth;
    int i;
    CHECK(verify(manifest_raw, signature_json, &manifest));
    CHECK(manifest.file_count == 3);
    CHECK(QLG2_HexDecodeExact(manifest_id_hex, 64, expected));
    CHECK(!memcmp(expected, manifest.manifest_id, 32));
    CHECK(QLG2_HexDecodeExact(root_hex, 64, expected));
    CHECK(!memcmp(expected, manifest.merkle_root, 32));
    snprintf(challenge_raw, sizeof(challenge_raw),
        "qlg_attest_challenge 2 %s %s %s fixture-v2 1 0,1,2 %s",
        "1111111111111111111111111111111111111111111111111111111111111111",
        "2222222222222222222222222222222222222222222222222222222222222222",
        manifest_id_hex,
        "https://raw.githubusercontent.com/sevenduce/qlguard-client/main/releases/fixture-v2/manifest.json");
    CHECK(QLG2_ParseChallenge(challenge_raw, repository_id, &challenge));
    for (i = 0; i < 3; ++i) {
        CHECK(QLG2_MakeProof(&manifest, (uint32_t)i, leaf, proof, &proof_length, &depth));
        QLG2_HexEncode(leaf, 32, hex); CHECK(!strcmp(hex, leaf_hex[i]));
        CHECK(depth == 2 && proof_length == 64);
        CHECK(QLG2_Base64UrlEncode(proof, proof_length, encoded, sizeof(encoded)) > 0);
        CHECK(!strcmp(encoded, proof_b64[i]));
        QLG2_ReplyBinding(&challenge, (uint32_t)i, leaf, proof, depth, binding);
        QLG2_HexEncode(binding, 32, hex); CHECK(!strcmp(hex, binding_hex[i]));
    }
    QLG2_ErrorBinding(&challenge, -1, "busy", binding);
    QLG2_HexEncode(binding, 32, hex);
    CHECK(!strcmp(hex, "d0fc536705876f4f413b6650042f042d82271d206348be70217e874bb8c54894"));
}

static void test_package_file_mismatch(void) {
    static const unsigned char pak[] = "pak";
    static const unsigned char exe[] = "client-v2";
    static const unsigned char dll[] = "zlib";
    const unsigned char *contents[] = { pak, exe, dll };
    const size_t lengths[] = { sizeof(pak) - 1, sizeof(exe) - 1, sizeof(dll) - 1 };
    qlg2_manifest_t manifest;
    unsigned char changed[16], digest[32];
    int i;

    CHECK(verify(manifest_raw, signature_json, &manifest));
    CHECK(manifest.file_count == 3);
    for (i = 0; i < manifest.file_count; ++i) {
        CHECK(QLG2_FileBytesMatch(&manifest.files[i], contents[i], lengths[i], digest));
        memcpy(changed, contents[i], lengths[i]);
        changed[lengths[i] / 2] ^= 0x01;
        CHECK(!QLG2_FileBytesMatch(&manifest.files[i], changed, lengths[i], digest));
    }
    CHECK(!QLG2_FileBytesMatch(&manifest.files[0], pak, sizeof(pak), digest));
}

static void build_edge_manifest(int count, const char *root, char *raw, size_t raw_size) {
    size_t used;
    int i;
    used = (size_t)snprintf(raw, raw_size,
        "{\"build_id\":\"sevenduce-qlguard-v2\",\"created_at\":1700000000,\"expires_at\":4102444800,\"files\":[");
    for (i = 0; i < count; ++i) {
        unsigned char value = (unsigned char)i, digest[32]; char hash[65];
        QLG2_SHA256(&value, 1, digest); QLG2_HexEncode(digest, 32, hash);
        used += (size_t)snprintf(raw + used, raw_size - used,
            "%s{\"path\":\"f%02d.bin\",\"sha256\":\"%s\",\"size\":1}", i ? "," : "", i, hash);
    }
    snprintf(raw + used, raw_size - used,
        "],\"merkle_root\":\"%s\",\"release\":{\"repository\":\"sevenduce/qlguard-client\","
        "\"source_commit\":\"0123456789abcdef0123456789abcdef01234567\",\"source_ref\":\"refs/tags/fixture-v2\"},"
        "\"release_id\":\"fixture-v2\",\"repository_id\":\"github:sevenduce/qlguard-client\","
        "\"schema\":\"qlguard-release-manifest-v2\"}", root);
}

static void test_merkle_edges(void) {
    static const int counts[] = {1,3,5,63,64};
    static const char *roots[] = {
        "293d89ccb4c01822bd85664460d4ec95a6b1ad90154c294276809a00d447a68e",
        "72bc17f4b824f398cf766cfcf345471406ac16c95f6d4390f2499ce205668e9e",
        "772b763f17ad41830c239f04580021f2e1b923c7e15c6d7a7ed73626c0fd6633",
        "f71643ccf809ce4f5e980602d9c2af4e19540d68a257893db5acea135f48cbda",
        "790945961a5667e9f6ae39c094f987c3bcd21e07f873230c4231b685705c7317"
    };
    char raw[QLG2_MAX_MANIFEST + 1], signature[256];
    qlg2_manifest_t manifest;
    int i;
    for (i = 0; i < 5; ++i) {
        unsigned char leaf[32], proof[QLG2_MAX_PROOF_BYTES], depth;
        char encoded[QLG2_MAX_PROOF_BYTES * 2];
        size_t proof_length;
        build_edge_manifest(counts[i], roots[i], raw, sizeof(raw));
        CHECK(strlen(raw) <= QLG2_MAX_MANIFEST);
        sign_document(raw, signature, sizeof(signature));
        CHECK(verify(raw, signature, &manifest));
        CHECK(manifest.file_count == counts[i]);
        CHECK(QLG2_MakeProof(&manifest, (uint32_t)(counts[i] - 1), leaf,
                             proof, &proof_length, &depth));
        if (counts[i] == 64) {
            CHECK(depth == 6 && proof_length == QLG2_MAX_PROOF_BYTES);
            CHECK(QLG2_Base64UrlEncode(proof, proof_length, encoded,
                                       sizeof(encoded)) == 256);
        }
    }
}

static void test_parser_rejections(void) {
    char changed[QLG2_MAX_MANIFEST + 256], signature[256];
    char ref[130];
    qlg2_manifest_t manifest;
    const char *at;
    char *changed_at;
    unsigned char key[32];
    strcpy(changed, manifest_raw); strcat(changed, "\n"); expect_signed_reject(changed);
    snprintf(changed, sizeof(changed), " {0}"); expect_signed_reject(changed);
    at = strstr(manifest_raw, "baseq3/pak0.pk3");
    CHECK(at != NULL);
    snprintf(changed, sizeof(changed), "%.*sbaseq3/../x.pk3%s",
             (int)(at - manifest_raw), manifest_raw, at + strlen("baseq3/pak0.pk3"));
    expect_signed_reject(changed);
    snprintf(changed, sizeof(changed), "%.*sbaseq3/CON.pk3%s",
             (int)(at - manifest_raw), manifest_raw, at + strlen("baseq3/pak0.pk3"));
    expect_signed_reject(changed);
    snprintf(changed, sizeof(changed), "%.*sbaseq3/pak0.%s",
             (int)(at - manifest_raw), manifest_raw, at + strlen("baseq3/pak0.pk3"));
    expect_signed_reject(changed);
    at = strstr(manifest_raw, "\"created_at\":1700000000");
    snprintf(changed, sizeof(changed), "%.*s\"created_at\":01700000000%s",
             (int)(at - manifest_raw), manifest_raw, at + strlen("\"created_at\":1700000000"));
    expect_signed_reject(changed);
    at = strstr(manifest_raw, "{\"build_id\"");
    snprintf(changed, sizeof(changed), "{\"build_id\":\"sevenduce-qlguard-v2\",%s", at + 1);
    expect_signed_reject(changed);
    at = strstr(manifest_raw, "\"schema\":");
    snprintf(changed, sizeof(changed), "%.*s\"unknown\":0,%s",
             (int)(at - manifest_raw), manifest_raw, at);
    expect_signed_reject(changed);

    at = strstr(manifest_raw, "refs/tags/fixture-v2");
    CHECK(at != NULL);
    memcpy(ref, "refs/heads/", 11); memset(ref + 11, 'a', 117); ref[128] = '\0';
    snprintf(changed, sizeof(changed), "%.*s%s%s", (int)(at - manifest_raw),
             manifest_raw, ref, at + strlen("refs/tags/fixture-v2"));
    sign_document(changed, signature, sizeof(signature));
    CHECK(verify(changed, signature, &manifest));
    ref[128] = 'a'; ref[129] = '\0';
    snprintf(changed, sizeof(changed), "%.*s%s%s", (int)(at - manifest_raw),
             manifest_raw, ref, at + strlen("refs/tags/fixture-v2"));
    expect_signed_reject(changed);

    CHECK(QLG2_HexDecodeExact(public_key_hex, 64, key));
    /* Trust-root negatives must fail at signature verification, independently
       of canonical manifest parsing. */
    {
        char reason[64];
        unsigned char wrong_key[32], sig[64];
        char encoded[87];
        size_t decoded = 0;

        strcpy(changed, manifest_raw);
        changed_at = strstr(changed, "1700000000");
        CHECK(changed_at != NULL); changed_at[9] = '1';
        CHECK(!QLG2_VerifyManifest((const unsigned char *)changed, strlen(changed),
            (const unsigned char *)signature_json, strlen(signature_json),
            repository_id, key, 1800000000, &manifest, reason, sizeof(reason)));
        CHECK(!strcmp(reason, "bad_signature"));

        memcpy(wrong_key, key, sizeof(wrong_key)); wrong_key[0] ^= 0x01;
        CHECK(!QLG2_VerifyManifest((const unsigned char *)manifest_raw,
            strlen(manifest_raw), (const unsigned char *)signature_json,
            strlen(signature_json), repository_id, wrong_key, 1800000000,
            &manifest, reason, sizeof(reason)));
        CHECK(!strcmp(reason, "bad_signature"));

        at = strstr(signature_json, "\"signature\":\"") + 13;
        CHECK(QLG2_Base64UrlDecodeExact(at, 86, sig, sizeof(sig), &decoded) &&
              decoded == sizeof(sig));
        sig[0] ^= 0x01; /* Change R while preserving canonical S < L. */
        CHECK(QLG2_Base64UrlEncode(sig, sizeof(sig), encoded, sizeof(encoded)) == 86);
        snprintf(signature, sizeof(signature),
            "{\"key_id\":\"sevenduce-release-v1\",\"signature\":\"%s\"}",
            encoded);
        CHECK(!QLG2_VerifyManifest((const unsigned char *)manifest_raw,
            strlen(manifest_raw), (const unsigned char *)signature,
            strlen(signature), repository_id, key, 1800000000, &manifest,
            reason, sizeof(reason)));
        CHECK(!strcmp(reason, "bad_signature"));
    }
    CHECK(!QLG2_VerifyManifest(NULL, 1, (const unsigned char *)signature_json,
        strlen(signature_json), repository_id, key, 1800000000, &manifest, NULL, 0));
    CHECK(!QLG2_VerifyManifest((const unsigned char *)manifest_raw, SIZE_MAX,
        (const unsigned char *)signature_json, strlen(signature_json), repository_id,
        key, 1800000000, &manifest, NULL, 0));
    CHECK(!QLG2_VerifyManifest((const unsigned char *)manifest_raw, QLG2_MAX_MANIFEST + 1,
        (const unsigned char *)signature_json, strlen(signature_json), repository_id,
        key, 1800000000, &manifest, NULL, 0));
    CHECK(!QLG2_VerifyManifest((const unsigned char *)manifest_raw, strlen(manifest_raw),
        (const unsigned char *)signature_json, strlen(signature_json), repository_id,
        key, UINT64_MAX, &manifest, NULL, 0));
    {
        unsigned char zero_key[32] = {0};
        CHECK(!QLG2_VerifyManifest((const unsigned char *)manifest_raw, strlen(manifest_raw),
            (const unsigned char *)signature_json, strlen(signature_json), repository_id,
            zero_key, 1800000000, &manifest, NULL, 0));
        CHECK(!QLG2_VerifyManifest((const unsigned char *)manifest_raw, strlen(manifest_raw),
            (const unsigned char *)signature_json, strlen(signature_json), "",
            key, 1800000000, &manifest, NULL, 0));
    }

    /* Strict S < L: reject both S+L malleability and S == L. */
    {
        static const unsigned char L[32] = {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,
            0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10};
        const char *b64 = strstr(signature_json, "\"signature\":\"") + 13;
        unsigned char sig[64]; size_t decoded; char encoded[87]; unsigned carry = 0; int i;
        CHECK(QLG2_Base64UrlDecodeExact(b64, 86, sig, sizeof(sig), &decoded) && decoded == 64);
        for (i = 0; i < 32; ++i) { unsigned sum = sig[32+i] + L[i] + carry; sig[32+i]=(unsigned char)sum; carry=sum>>8; }
        CHECK(!carry); QLG2_Base64UrlEncode(sig, 64, encoded, sizeof(encoded));
        snprintf(signature, sizeof(signature), "{\"key_id\":\"sevenduce-release-v1\",\"signature\":\"%s\"}", encoded);
        CHECK(!verify(manifest_raw, signature, &manifest));
        memcpy(sig + 32, L, 32); QLG2_Base64UrlEncode(sig, 64, encoded, sizeof(encoded));
        snprintf(signature, sizeof(signature), "{\"key_id\":\"sevenduce-release-v1\",\"signature\":\"%s\"}", encoded);
        CHECK(!verify(manifest_raw, signature, &manifest));
    }
}

static void test_wire_rejections(void) {
    qlg2_challenge_t challenge;
    char command[1024], long_command[900];
    const char *prefix =
        "qlg_attest_challenge 2 1111111111111111111111111111111111111111111111111111111111111111 "
        "2222222222222222222222222222222222222222222222222222222222222222 "
        "9b36d181a4fe1ecba35a1610c1558969b7e7cae9b3a29bf4e5373b88406221bc fixture-v2 ";
    const char *url = "https://raw.githubusercontent.com/sevenduce/qlguard-client/main/releases/fixture-v2/manifest.json";
#define WIRE(counter, indices) snprintf(command, sizeof(command), "%s%s %s %s", prefix, counter, indices, url)
    WIRE("4294967295", "0,63"); CHECK(QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("4294967296", "0"); CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("01", "0"); CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", "0,1,2,3,4"); CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", "0,"); CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", ",0"); CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", "0,,1"); CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", "00"); CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", "2,1"); CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", "0,0"); CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", "0"); strcat(command, " "); CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", "0"); command[3] = '\t'; CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", "0"); strstr(command, "2222")[0] = 'A'; CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", "0"); strcpy(strstr(command, "https://"), "https://evil.invalid/x"); CHECK(!QLG2_ParseChallenge(command, repository_id, &challenge));
    WIRE("1", "0"); CHECK(!QLG2_ParseChallenge(command, "github:con/repo", &challenge));
    memset(long_command, 'a', sizeof(long_command)); long_command[sizeof(long_command)-1] = '\0';
    CHECK(!QLG2_ParseChallenge(long_command, repository_id, &challenge));
#undef WIRE

    /* Exact maximum owner/repo/release lengths produce the 256-byte URL. */
    {
        char max_repository[QLG2_MAX_REPOSITORY_ID + 1];
        char max_release[QLG2_MAX_RELEASE_ID + 1];
        char max_url[257];
        char proof_command[QLG2_MAX_PROOF_COMMAND + 1];
        unsigned char proof[QLG2_MAX_PROOF_BYTES] = {0};
        unsigned char leaf[32] = {0}, binding[32];
        char proof_b64[257], leaf_hex[65], binding_hex[65];
        int written;

        memcpy(max_repository, "github:", 7);
        memset(max_repository + 7, 'a', 64);
        max_repository[71] = '/';
        memset(max_repository + 72, 'b', 64);
        max_repository[136] = '\0';
        max_release[0] = 'r'; memset(max_release + 1, 'c', 63);
        max_release[64] = '\0';
        snprintf(max_url, sizeof(max_url),
            "https://raw.githubusercontent.com/%s/main/releases/%s/manifest.json",
            max_repository + 7, max_release);
        CHECK(strlen(max_url) == 256);
        snprintf(command, sizeof(command),
            "qlg_attest_challenge 2 %s %s %s %s 4294967295 0,1,2,63 %s",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222222222222222222222222222",
            manifest_id_hex, max_release, max_url);
        CHECK(strlen(command) <= QLG2_MAX_CHALLENGE);
        CHECK(QLG2_ParseChallenge(command, max_repository, &challenge));
        CHECK(QLG2_Base64UrlEncode(proof, sizeof(proof), proof_b64,
                                   sizeof(proof_b64)) == 256);
        QLG2_ReplyBinding(&challenge, 63, leaf, proof, 6, binding);
        QLG2_HexEncode(leaf, sizeof(leaf), leaf_hex);
        QLG2_HexEncode(binding, sizeof(binding), binding_hex);
        written = snprintf(proof_command, sizeof(proof_command),
            "qlg_attest_proof 2 %s %s %s %s %u 63 %s %s %s",
            challenge.session_hex, challenge.nonce_hex, challenge.manifest_id_hex,
            challenge.release_id, challenge.counter, leaf_hex, proof_b64,
            binding_hex);
        CHECK(written > 0 && written <= QLG2_MAX_PROOF_COMMAND);
    }
}

static void test_live_challenge_framing(void) {
    static const char repository[] =
        "github:pixelwarrior/sevenduce-qlguard-client";
    static const char live_command[] =
        "qlg_attest_challenge 2 "
        "512960d167edf9d87600d9c0e74be6b6408241b00f6707d5b725a100a5495f1f "
        "595ab9ef6ab22673a4d14c979326eecc21ce80758a5e3f3d3a62ce2f6f5f5790 "
        "d9e5497045483cd849404bc87bd36c0846200edd2b832b90a48afc31f457be35 "
        "sevenduce-qlguard-v2-windows-x64-2 1 2,4,6,7 "
        "https://raw.githubusercontent.com/pixelwarrior/sevenduce-qlguard-client/"
        "main/releases/sevenduce-qlguard-v2-windows-x64-2/manifest.json";
    qlg2_challenge_t challenge;
    char framed[sizeof(live_command) + 3];

    /* The deployed minqlx native hook frames server commands with exactly one
       terminal LF.  The engine preserves that byte in the reliable command. */
    snprintf(framed, sizeof(framed), "%s\n", live_command);
    CHECK(QLG2_ParseChallenge(framed, repository, &challenge));
    CHECK(challenge.counter == 1 && challenge.index_count == 4);
    CHECK(challenge.indices[0] == 2 && challenge.indices[1] == 4 &&
          challenge.indices[2] == 6 && challenge.indices[3] == 7);
    CHECK(!strcmp(challenge.release_id,
                  "sevenduce-qlguard-v2-windows-x64-2"));

    /* Only the one-byte transport terminator is tolerated.  It must not turn
       into general trailing-whitespace normalization. */
    snprintf(framed, sizeof(framed), "%s\n\n", live_command);
    CHECK(!QLG2_ParseChallenge(framed, repository, &challenge));
    snprintf(framed, sizeof(framed), "%s\r\n", live_command);
    CHECK(!QLG2_ParseChallenge(framed, repository, &challenge));
    snprintf(framed, sizeof(framed), "%s\r", live_command);
    CHECK(!QLG2_ParseChallenge(framed, repository, &challenge));
    snprintf(framed, sizeof(framed), "%s\t", live_command);
    CHECK(!QLG2_ParseChallenge(framed, repository, &challenge));
    snprintf(framed, sizeof(framed), "%s \n", live_command);
    CHECK(!QLG2_ParseChallenge(framed, repository, &challenge));
}

static void test_crypto_helpers(void) {
    unsigned char digest[32], out[8]; size_t decoded = 0; char hex[65];
    char embedded_nul[2] = {'A','\0'};
    QLG2_SHA256("abc", 3, digest); QLG2_HexEncode(digest, 32, hex);
    CHECK(!strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK(!QLG2_Base64UrlDecodeExact(embedded_nul, 2, out, sizeof(out), &decoded));
    CHECK(!QLG2_Base64UrlDecodeExact("A", 1, out, sizeof(out), &decoded));
}

static void test_throttle(void) {
    qlg2_bucket_t bucket;
    QLG2_BucketInit(&bucket, 100);
    CHECK(QLG2_BucketTake(&bucket, 100));       /* initial admission */
    CHECK(QLG2_BucketTake(&bucket, 101));       /* immediate plugin reload */
    CHECK(!QLG2_BucketTake(&bucket, 102));      /* third is bound busy */
    CHECK(!QLG2_BucketTake(&bucket, 29999999));
    CHECK(QLG2_BucketTake(&bucket, 30000100));  /* one token / 30 seconds */
    CHECK(!QLG2_BucketTake(&bucket, 30000101));
    /* Only the local network-generation reset calls Init; a server session
       token change does not touch this state. */
    QLG2_BucketInit(&bucket, 40000000);
    CHECK(QLG2_BucketTake(&bucket, 40000000));
    CHECK(QLG2_BucketTake(&bucket, 40000000));
}

int main(void) {
    test_crypto_helpers();
    test_fixture();
    test_package_file_mismatch();
    test_merkle_edges();
    test_parser_rejections();
    test_wire_rejections();
    test_live_challenge_framing();
    test_throttle();
    if (failures) { fprintf(stderr, "%d QLGuard v2 test(s) failed\n", failures); return 1; }
    puts("QLGuard v2 core tests passed");
    return 0;
}
