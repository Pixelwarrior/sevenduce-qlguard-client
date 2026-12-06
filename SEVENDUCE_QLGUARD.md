# Sevenduce QLGuard client v2

This branch implements the client half of QLGuard's signed-package attestation
protocol.  It replaces the v1 executable-only hash reply.

The client release version is `2.2.30-sevenduce-qlguard-v2`, avoiding collision
with the inherited upstream `v2.2.30` tag.

## Release trust

This production release pins two values at compile time in
`code/client/cl_attest_trust.h`:

- repository identity `github:pixelwarrior/sevenduce-qlguard-client`; and
- Ed25519 public key
  `676f6649ccc569acd3c3eba933f19788a18cb4e624ead2707cb02af630c20763`.

Only the public verification material is checked in.  Do not commit, package,
or copy the offline private signing seed into source, CI, the release package,
or any server.

Release ceremony ordering matters: generate the 32-byte signing seed on the
offline signer with owner-only permissions and derive its public key there;
embed only that public key and the repository identity in the client; then
build the client, stage the final package, create its manifest, and sign the
manifest offline.  Never discover or rotate the key after measuring a build,
and never copy the private seed into source, CI, the package, or an untrusted
build host.

A production package places these detached, signed policy files beside the
executable:

```
qlguard/manifest.json
qlguard/manifest.json.sig
```

The canonical manifest enumerates the executable and every approved shipped
DLL/PK3 using a relative path, exact size, and SHA-256.  The manifest and its
signature are policy metadata and do not list themselves.  A release is built
first, its files are measured, and the external manifest is then signed.  This
avoids a self-referential executable hash.

## Runtime behavior

One process-lifetime worker verifies the bundled signature and manifest, then
measures every declared package file.  It uses no-follow, regular-file,
root-contained handle reads.  A challenge queued during the startup scan is
prioritized between files and completes the remaining full scan before any
proof is returned.  Every renewal freshly reopens and rehashes its selected
files, so startup hashes are never reused as proof of later file contents.

The game/frame thread performs no file hashing, HTTP, or signature work.  It
only validates bounded command tokens, queues one job, and sends completed
reliable commands.  Disconnecting invalidates stale worker results by a local
connection generation.

The client normally uses the bundled policy.  On a new manifest ID it may fetch
only the exact derived URL below, with redirects disabled, bounded bodies, and
a five-second transaction deadline:

```
https://raw.githubusercontent.com/<pinned owner>/<pinned repo>/main/releases/<release_id>/manifest.json
```

The URL is transport, not trust: the compiled repository identity, compiled
Ed25519 key, exact server-supplied manifest digest, and recomputed Merkle root
remain authoritative.  Cold fetches have a 30-second cooldown.  Challenges use
a per-local-connection token bucket (capacity two, one token per 30 seconds)
and exactly one queued/running job, preventing a server from forcing continuous
large reads.  A server-supplied session token never resets this limiter.

## Wire protocol

```
server: qlg_attest_challenge 2 <session64> <nonce64> <manifest_id64> <release_id> <counter> <indices_csv> <url>
client: qlg_attest_proof 2 <session64> <nonce64> <manifest_id64> <release_id> <counter> <index> <leaf64> <proof_b64url_or_-> <binding64>
client: qlg_attest_error 2 <session64> <nonce64> <manifest_id64> <release_id> <counter> <index_or_-> <code> <binding64>
```

Parsing requires exact token counts, single ASCII spaces, canonical lower-case
hex, canonical decimal integers, canonical unpadded base64url, normalized safe
paths, and the frozen size/count limits in `cl_attest_core.h`.  Protocol verbs
are consumed by the engine before cgame sees them.  The deployed MinQLX native
sender adds exactly one terminal LF transport delimiter; the client removes
that delimiter before canonical parsing.  Every other trailing whitespace form
(including CRLF, multiple LFs, tabs, or a space before LF) remains invalid.  V1
replies are not emitted.

## Security boundary

This detects modified or missing files in the declared package and binds proof
messages to the server transcript.  It samples only files declared by the
signed manifest: extra adjacent PK3/DLL/config files, loaded modules, and code
injection are outside this v2 check.  The binding is a public hash, not client
authentication.  A hostile reimplementation can still answer using a clean
sidecar copy or proof oracle, hook reads, or emulate the protocol.  Server-side
demo, telemetry, command, and behavioral analysis remain necessary anti-cheat
signals.  Extra Quake Live/user data outside the signed release file list is
intentionally not treated as a package violation.

Both inherited ioquakelive self-update mechanisms remain compile-time disabled.
Upgrade only through a deliberately signed, hash-published Sevenduce release.

## Tests

`tests/qlguard_v2_core_test.c` consumes the backend's frozen cross-language
fixture and covers the canonical manifest/signature, manifest ID, Merkle roots
for 1/3/5/63/64 leaves, proofs, reply/error bindings, strict Ed25519 `S < L`,
parser and API bounds, EXE/DLL/PK3 byte-flip mismatches, maximum and malformed
wire commands, and the challenge limiter.  The Windows-only
`tests/qlguard_v2_scan_benchmark.c` exercises the full 64 MiB package cap using
the release SHA-256 implementation and both buffered and no-cache file reads.
It also measures the 96 MiB maximum initial path: a full 64 MiB scan followed
by the fresh selected-file rehash capped at 32 MiB.
