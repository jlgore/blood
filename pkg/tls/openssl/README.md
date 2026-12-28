# tls.openssl

Linux-only OpenSSL 3.0+ client backend (`namespace tls.openssl`) implementing
[`tls.Tls`](../service.blood) via `tls.openssl.Sys` and `tls.openssl.Live` over a minimal C11
memory-BIO shim (`tls_shim.c`).

## Platform and native dependency

- **Linux:** compiles `tls_shim.c` (`-std=c11 -Wall -Wextra -O2`) and dynamically links `libssl`
  and `libcrypto` (OpenSSL 3.0+, for example `libssl-dev` on Debian/Ubuntu). OpenSSL must be built
  with `OPENSSL_THREADS`, enforced at compile time in `tls_shim.c`.
- **Other targets:** `package.blood` defines only a `linux` `Link` entry; macOS, Windows, and
  WebAssembly are not wired yet.

## Usage

Opt into native FFI explicitly on the dependency edge and provide both `tls.openssl.Sys` and
`tls.openssl.Live` at an authorized root. `tls.Tls` has no default layer, and `tls.openssl` never
silently falls back to `tls.Unaudited` or plaintext.

```blood
Package {
    name: "my_app"
    caps: [.Fs, .Random]
    deps: [
        Dep { name: "tls", caps: [.Fs] },
        Dep { name: "tls.openssl", allow_ffi: true, caps: [.Fs, .Random] },
    ]
}
```

```blood
provide { tls.openssl.Sys, tls.openssl.Live } {
    // Call tls.Tls operations with an explicit tls.TrustStore and timestamp.
}
```

## Trust boundary and capabilities

- **`allow_ffi: true`:** `tls_shim.c`, `libssl`, and `libcrypto` run as trusted native code with
  full host process privileges. Blood does not sandbox foreign libraries. Blood code in this
  package uses zero `std.Unsafe`, keeps every `Sys` operation `priv fn`, lists the exact 12
  `blood_tls_*` symbols with no wildcards, and holds opaque `@repr(transparent)` native handles
  solely inside `Live`'s mutex-guarded `std.SlotMap` (which owns slot generations, lease exclusion,
  deferred close, and context teardown).
- **`caps: [.Fs, .Random]`:** `.Fs` is forwarded solely to satisfy
  `Dep { name: "tls", caps: [.Fs] }` (used by `TrustStore.system()`); `tls.openssl` never requests
  `std.sys.Fs` and never reads `openssl.cnf` or default CA files. `.Random` declares OpenSSL's
  OS-seeded DRBG.

## Behavior and limits

- **Client-only, TLS 1.3 only, sans-I/O:** sets both minimum and maximum protocol version to TLS
  1.3 over memory BIOs, disables session caching (`SSL_SESS_CACHE_OFF`) and `SSL_OP_NO_TICKET`
  (any TLS 1.3 `NewSessionTicket` sent by a server is absorbed and discarded without caching or
  resumption), and restricts cipher suites, groups, and handshake signature schemes to variants
  representable in `tls.CipherSuite`, `tls.Group`, and `tls.SigScheme`. Offered
  `signature_algorithms` also append `tls.SIG_CERT_ONLY` (`rsa_pkcs1_sha256`, `rsa_pkcs1_sha384`,
  `rsa_pkcs1_sha512`) for certificate chains, never accepted in TLS 1.3 `CertificateVerify`.
- **No automatic AEAD key rotation:** unlike `tls.Unaudited`, `tls.openssl.Live` does not
  automatically rotate AEAD traffic keys at `2^23` records. Callers on very long connections must
  call `Tls.update_keys`.
- **`seed` is ignored:** `open_client` ignores its `seed` parameter because OpenSSL uses its own
  OS-seeded DRBG. It does not obey a mocked `std.sys.Random`.
- **Isolated context, no config, no default roots:** each `provide { tls.openssl.Live }` scope
  creates its own `OSSL_LIB_CTX` and loads only the `default` provider. Before creating the first
  context, the shim calls `OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)` so OpenSSL 3.0's
  `SSL_CTX_new_ex` does not implicitly open `OPENSSL_CONF` or the system `openssl.cnf` (that
  one-shot suppression applies process-wide when `tls.openssl` initializes OpenSSL first). Every
  shim exit path touching that context calls `OPENSSL_thread_stop_ex` so persistent worker threads
  can outlive the scope. It never calls `OSSL_LIB_CTX_load_config` or default verify-path loaders;
  anchors come strictly from `TrustStore.anchors()`, and an empty store fails closed with
  `CertError.UnknownIssuer`.
- **SAN-only verification and explicit time:** checks `dNSName` and `iPAddress` SAN entries only
  (`X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`, no CN fallback),
  omits SNI for IPv4 and IPv6 literals, enables `X509_V_FLAG_PARTIAL_CHAIN` for pinned non-CA leaves
  and trusted intermediates, always rejects a `CA:TRUE` leaf at depth 0 (`CertError.CaAsLeaf` with
  unsent bytes discarded and no fatal alert, or `CertError.ExtendedKeyUsage` when its `keyUsage`
  lacks `digitalSignature`), and validates against `open_client`'s `now` timestamp (floored to whole
  Unix seconds).
- **`TrustStore` deny-set check:** when `roots.has_denied()` is true, `step` checks every
  certificate in `SSL_get0_verified_chain` (leaf through anchor) with `TrustStore.is_denied` before
  draining the outbound BIO. On a match, unsent bytes (including the client `Finished` flight) are
  discarded with no fatal alert sent, the connection is marked failed, and `step` fails with
  `Error.Cert { fault: .UnknownIssuer, depth }`. OpenSSL does not backtrack to an alternate chain
  when the selected verified chain contains a denied certificate; it fails closed instead.

## Verification

```sh
blood check pkg/tls/openssl/
blood lint pkg/tls/openssl/
blood test pkg/tls/openssl/openssl_tests.blood
```
