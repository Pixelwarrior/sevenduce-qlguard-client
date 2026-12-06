/*
 * QLGuard production release trust root.  These are deliberately not cvars
 * or runtime files: changing the signing key or repository identity requires
 * a rebuilt client and a new published release.
 */
#ifndef CL_ATTEST_TRUST_H
#define CL_ATTEST_TRUST_H

#define QLGUARD_PINNED_REPOSITORY_ID \
    "github:pixelwarrior/sevenduce-qlguard-client"
#define QLGUARD_PINNED_ED25519_KEY_HEX \
    "676f6649ccc569acd3c3eba933f19788a18cb4e624ead2707cb02af630c20763"

#define QLGUARD_BUNDLED_MANIFEST "qlguard/manifest.json"
#define QLGUARD_BUNDLED_SIGNATURE "qlguard/manifest.json.sig"

#endif
