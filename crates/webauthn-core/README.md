# webauthn-core

webauthn-core verifies the strict WebAuthn profile over caller-supplied bytes
and a validated relying-party policy. It parses client data and authenticator
data, validates RP ID hashes and flags, bounds and ignores extension data,
strictly decodes ES256 (P-256), EdDSA (Ed25519) and RS256 (2048 to 4096 bit RSA) COSE
keys, verifies each signature with the algorithm stored for the credential,
classifies counter regressions, and validates `none` and self attestation
objects. Cross-origin ceremonies require an explicit caller-provided allow-list of normalized
`topOrigin` values; the default policy rejects them.

Policies require canonical base64url challenges containing 16..128 bytes. HTTPS
is required for deployed origins; cleartext HTTP is accepted only for explicit
loopback hosts (`localhost`, `127.0.0.1`, or `::1`). CBOR is preflighted before
decoding with byte, depth, and value-count budgets to keep attacker-controlled
credential and attestation data bounded.

All CBOR must be in the canonical form of CTAP 2.1 section 8, at every level:
shortest integers and lengths, definite lengths, map keys in order without
duplicates, and no tags. CTAP keeps the width of a float as part of its value,
so a float is accepted in any width. Map keys must be integers, byte strings or
text, and `undefined` is refused, so that no two encodings decode to equal keys.

Extension data is optional. Browsers and keys add outputs the relying party did
not request: Chromium asks for `credProtect` by itself for a discoverable
credential, and the key reports it in the signed data. When the ED flag is set,
the bytes after the fixed fields must be exactly one CTAP2 canonical map with
text keys, of at most 1024 bytes, four levels and 64 values. Its content is
discarded: no result or decision depends on it, and the returned credential key
holds only the COSE key bytes. A set flag without data, data without the flag,
and trailing bytes are refused.

Browsers pass a `packed` self attestation through even when `none` was
requested. Its signature is verified with the credential key; it proves nothing
about the authenticator model, and the returned `aaguid` can hold any value. A statement with certificates is unsupported.

Counters are classified as `Initial`, `Increased`, `NotIncreased`, or
`ZeroCounter`. `NotIncreased` covers an equal or lower counter after a non-zero
counter, which WebAuthn treats as a possible-clone signal. A zero counter with
no history (`previous == 0 && current == 0`) reports `ZeroCounter`, not
`Initial`: the authenticator may not implement a counter, so first use and
unlimited replays are indistinguishable and the result must not back
replay-detection-sensitive decisions.

The default profile rejects raw r||s signatures, duplicate or trailing CBOR,
wrong key type/curve/algorithm, malformed credential boundaries, malformed or
oversized extension data, and unsupported attestation formats. The caller owns challenge
freshness/consumption, credential and user binding, tenant policy, atomic
counter persistence, and audit.

## Target support

`wasm32-unknown-unknown` is a compile-only supported target, checked by
`cargo check -p webauthn-core --target wasm32-unknown-unknown`; this crate has no WASM runtime harness. Verification does
not require runtime entropy, so its P-256 dependency enables only the ECDSA
feature and keeps default features disabled. In particular, the crate does not
enable `getrandom/wasm_js`: browser-specific entropy must remain an explicit
opt-in of the consumer that needs it. `wasm32-wasip1` is not a promised target
in this repository.
