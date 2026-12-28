# brotli

Pure-Blood RFC 7932 Brotli encoder and decoder with no capabilities and no FFI.

## Key exports

- Decoding: `Error`, `DEFAULT_MAX_OUT`, `Bits`, `decompress`, and `decompress_into`.
- Encoding: `EncodeOptions` (`quality = 4`, `window_log = 22`), `EncodeError`, `compress`, `compress_with`, `compress_into`, and `compress_with_into`.
- Quality `0` stores bytes; qualities `1..=6` increase hash-chain search depth. `window_log` accepts `10..=24`.
- `compress_into` and `compress_with_into` append one stream and return the number of bytes appended. Invalid explicit options leave the destination unchanged.

Encoding emits meta-blocks of at most 1 MiB and retains match history across those boundaries up to the selected window. History remains available after compressed or uncompressed meta-blocks, and distance-ring state is preserved between compressed meta-blocks.

## Tests

```sh
blood check pkg/brotli/
blood test pkg/brotli/
```
