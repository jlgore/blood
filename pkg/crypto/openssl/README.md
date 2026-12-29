# crypto.openssl

> [!WARNING]
> **EARLY PRE-ALPHA and UNAUDITED bindings.** APIs will change. Upstream OpenSSL `libcrypto` is
> maintained separately; these Blood bindings and `crypto_shim.c` are unaudited. This package loads
> OpenSSL's `default` provider and makes **no FIPS validation claim**.

Linux-only OpenSSL 3.0+ (`libcrypto`) backend for [`crypto.Crypto`](../) (`pkg/crypto`), exposing
`crypto.openssl.Sys` and `crypto.openssl.Live`.

## Platform and native dependency

- **Linux only:** `package.blood` defines only a `linux` `Link` entry compiling `crypto_shim.c`
  (`-std=c11 -Wall -Wextra -O2`) and linking `-lcrypto` (for example `libssl-dev` on Debian/Ubuntu,
  OpenSSL 3.0 or newer, built with `OPENSSL_THREADS`, enforced at compile time in
  `crypto_shim.c`). There are no `macos` or `windows` `Link` entries.
- **Capabilities and trust boundary:** `crypto.openssl` declares `caps: []` (all 10 `crypto.Crypto`
  operations are deterministic; `test_caps: [.Scheduler]` is used only by its own concurrency test),
  uses zero `std.Unsafe`, and restricts `ffi.symbols` to the 9 `blood_crypto_*` functions. All raw
  operations on `Sys` are `priv fn`. Linking this package executes trusted native C code from
  `crypto_shim.c` and `libcrypto` with host process privileges; Blood does not sandbox foreign code.

## Wiring

There is no `default` layer and no silent fallback to `crypto.Unaudited`. Opt in with
`allow_ffi: true` on the dependency edge (or a root `Grant` for transitive use):

```blood
Package {
    name: "my_app"
    caps: []
    deps: [
        Dep { name: "crypto" },
        Dep { name: "crypto.openssl", allow_ffi: true },
    ]
}
```

Wire both `crypto.openssl.Sys` and `crypto.openssl.Live` at an authorized root (`main` or `test`):

```blood
provide { crypto.openssl.Sys, crypto.openssl.Live } {
    let tag = crypto.hmac.sha256(b"key", b"message")?
}
```

## Context isolation and OpenSSL initialization

- **One-shot process-wide init:** creating a context calls
  `OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)` before any other OpenSSL call so
  OpenSSL skips loading `OPENSSL_CONF` / default config files. Because OpenSSL's global
  initialization is one-shot per process, whichever component calls `OPENSSL_init_crypto` first
  determines global config loading for the whole process (if `Live` runs first, later callers in
  the same process will not trigger automatic default config loading; if another library already
  initialized OpenSSL, that earlier initialization stands).
- **Per-`provide` isolation:** each `provide` scope allocates its own `OSSL_LIB_CTX` (without
  calling `OSSL_LIB_CTX_load_config`), loads only the `default` provider, and pre-fetches `HMAC`,
  `PBKDF2`, `AES-128-GCM`, and `AES-256-GCM`. If context creation fails, `Live` does not trap;
  every OpenSSL-backed operation fails closed after input validation (`crypto.Error.Backend`, or
  `false` for `ed25519_verify`).
- **Concurrency and teardown:** `Live` holds the immutable, thread-safe context handle in an
  affine, non-copyable `std.sync.Atomic<u64>` with no per-call Blood-side lock, never lets it
  escape, and frees it once by `move` via `defer` when the `provide` scope exits. Because forked
  tasks borrow that state rather than copying it, the compiler rejects tasks that could outlive
  `provide` into an enclosing `scope` (such as returning a `Task` or calling `Task.cancel` without
  an inner `scope`). Every C call clears the OpenSSL error queue on entry and calls
  `ERR_clear_error()` followed by `OPENSSL_thread_stop_ex(libctx)` (which may acquire an internal
  OpenSSL lock) on every exit path so persistent worker threads (such as `std.tasks.PoolTasks`) do
  not retain per-thread state past `OSSL_LIB_CTX_free`.

## Operations and limits

| Operation | OpenSSL 3 API | Notes |
| --- | --- | --- |
| `hmac_sha{256,384,512}` | `EVP_MAC` (`HMAC`) | Empty key and data supported; key `<= INT_MAX` |
| `pbkdf2_sha256_into` | `EVP_KDF` (`PBKDF2`) | `PKCS5 = 1`; pass, salt, out `<= INT_MAX` |
| `argon2_hash_into` | None | Always fails `crypto.Error.Unsupported` |
| `ed25519_{public_key,sign,verify}` | `EVP_PKEY` / `EVP_Digest*` | See strictness table below |
| `aes_gcm_{seal,open}_into` | `EVP_CIPHER` (AES-GCM) | 12 B nonce, 16 B tag, `<= 1 GiB` chunks |

- **Argon2:** `argon2_hash_into` (and therefore `crypto.argon2.hash_into`, plus
  `crypto.argon2.hash` for valid output lengths) unconditionally fails with
  `crypto.Error.Unsupported` and leaves `out` untouched. OpenSSL 3.0.x lacks Argon2, and this
  package does not include a version-gated OpenSSL 3.2+ branch.
- **HMAC / PBKDF2 length limits:** OpenSSL 3.0's internal `HMAC_Init_ex` takes an `int` key length,
  and its `PBKDF2` implementation (called with `OSSL_KDF_PARAM_PKCS5 = 1`) narrows password, salt,
  and output lengths to `int` (`INT_MAX = 2_147_483_647` bytes on Linux). `live.blood` validates all
  four limits before calling `Sys`: HMAC keys, PBKDF2 passwords, and PBKDF2 salts above `INT_MAX`
  fail `crypto.Error.InputTooLong`, and PBKDF2 output lengths above `INT_MAX` (tighter than
  `std.crypto.PBKDF2_SHA256_MAX_LEN`) fail `crypto.Error.InvalidOutputLength`. `crypto_shim.c` keeps
  matching C-ABI safety guards and asserts `INT_MAX == 2147483647`.
- **AES-GCM error hygiene:** `live.blood` enforces 16/32-byte keys, `sealed.len() >= 16`, NIST
  SP 800-38D plaintext/ciphertext/AAD limits, and output-length overflow before touching `out`.
  Empty-plaintext opens never resize `out`. When `out.cap()` already fits the result, `live.blood`
  writes directly into `out`'s tail and on error wipes and truncates back via
  `std.Vec.truncate_zeroize` (alongside `OPENSSL_cleanse` in `crypto_shim.c`). When appending would
  grow `out`, `live.blood` stages into a private `Vec<u8>`, wiping it with
  `std.crypto.Wipe.wipe_in_place` on error (and after appending on success, or moving it directly
  into an empty zero-capacity `out`). Failures (`crypto.Error.AuthFailed` or `crypto.Error.Backend`)
  leave `out`'s length, contents, and capacity unchanged with zero unauthenticated plaintext
  exposed.
- **No FIPS claim:** this package loads only the `default` provider (never `fips`) and has not been
  evaluated or validated under FIPS 140.

## Ed25519 strictness vs `crypto.Unaudited`

`ed25519_verify` delegates directly to OpenSSL's `EVP_DigestVerify` and returns `true` strictly
when OpenSSL returns `1`. Observed on OpenSSL 3.0.13 (where `k = SHA-512(R || A || M) mod L` and
OpenSSL checks the cofactorless equation `S * B - k * A == R` by comparing the canonically encoded
left-hand side against `R`):

| Input class (equation-valid where noted) | `crypto.Unaudited` | `crypto.openssl.Live` (3.0.13) |
| --- | --- | --- |
| `S >= L` (`s + L`, `s + 2L`, `S = L` with `A = R = O`) | Rejects | Rejects |
| Non-canonical `R` (`y = p + 1`, or `y = 1` with sign bit `1`) | Rejects | Rejects |
| Cofactored-only (`8*S*B == 8*(R + k*A)`, `S*B != R + k*A`) | Rejects | Rejects |
| Non-canonical `A` with `y >= p` (`y = p`, `y = p + 1`) | Rejects | Accepts when `S*B == R + k*A` |
| Non-canonical `A`, `x = 0`, sign `1` (`y = 1`, `p - 1`) | Rejects | Accepts if `S*B == R + k*A` |
| Identity public key `A = O` (`R = O`, `S = 0`) | Rejects | Accepts |
| Small-order `A` (orders 2, 4, 8; `R = O`, `S = 0`) | Rejects | Accepts when `k mod ord(A) == 0` |
| Mixed-order `A` (order `2L`, `A = B + T2`) | Rejects | Accepts when `S*B == R + k*A` |

Callers that require canonical, non-identity, prime-order public keys across backends (for example
consensus or untrusted-key protocols) must validate public keys before calling `verify` or account
for OpenSSL's verification rules.
