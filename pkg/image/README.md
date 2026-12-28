# image

`image.decode` returns tightly packed **straight** RGBA, left to right and top to bottom.
A pixel occupies four bytes, including the RGB behind zero alpha. No EXIF rotation,
gamma correction, ICC transform or automatic matte is applied.

```blood
fn thumbnail(bytes: [u8]) -> Vec<u8> fails { image.Error } {
    let src = image.decode(bytes, image.Caps.default())?
    let thumb = image.resample(src, 320, 180, .Lanczos)?
    image.png_encode(thumb)?
}
```

`image.inspect(bytes, caps)` reads the dimensions and source layout. A valid header
doesn't certify the raster. `image.probe` returns `None` on any inspection error.
`image.normalize` applies the size, byte and transparency policy in `image.Limits`.

## Each format has an explicit encoder

| Format | Decode | Encode |
|---|---|---|
| PNG | Gray, gray-alpha, RGB, RGBA and indexed; legal 1/2/4/8/16-bit depths, tRNS, Adam7 | `png_encode(src)` writes RGB8 if opaque, otherwise RGBA8; `png_encode_16(src)` writes 16-bit PNG |
| JPEG | 8-bit Huffman sequential and progressive, L/RGB/YCbCr/CMYK/YCCK; scaled decode below | `jpeg_encode(src, quality)` writes baseline 4:4:4; `jpeg_encode_420(src, quality)` writes baseline 4:2:0. Both take quality 1–100 |
| GIF | First image, or iterate a composited animation below | `gif_encode(src)` writes one exact GIF89a frame; at most 256 RGBA colors, alpha 0/255, one transparent color |
| WebP | VP8, VP8L, ALPH; first frame of an animation | `webp_encode(src)` writes lossless VP8L, up to 16,384 per side |
| BMP | Indexed, RLE4/8, RGB and bitfields, top-down/bottom-up | `bmp_encode(src)` writes 32-bit V4 BGRA with explicit alpha mask |
| QOI | RGB/RGBA, both colorspace hints | `qoi_encode(src)` writes RGBA with sRGB hint |
| PPM | P3/P6, comments and maxima 1–65,535 | `ppm_encode(src)` writes binary P6, 8 bits/sample |
| TGA | Truevision TGA: color-mapped, true-color and grayscale (uncompressed and RLE), 8/15/16/24/32-bit, all four origins, TGA 2.0 extension alpha | `tga_encode(src, options = TgaEncodeOptions {})` writes TGA 2.0 gray, RGB or RGBA (uncompressed or per-scanline RLE, bottom-left or top-left) |
| TIFF | TIFF 6.0 (`II`/`MM`, first IFD): 8/16-bit gray (black- or white-is-zero), gray-alpha, RGB, RGBA and 8-bit palette; chunky and planar strips; Uncompressed, PackBits, LZW and Deflate (8 and 32946), with horizontal differencing predictor (2) | `tiff_encode(src, color = .Rgba, options = TiffEncodeOptions {})` writes 8-bit; `tiff_encode_16(src, options = TiffEncodeOptions {})` writes 16-bit. `TiffEncodeOptions` selects byte order, Uncompressed/PackBits/Deflate and chunky/planar |

For 4:2:0, each 2×2 group of pixels shares a pair of chroma samples.
The encoder extends the last row and column at odd edges.
JPEG and PPM keep the straight color channels and discard alpha. Use
`image.flatten_rgba(src, 0xffffff)` first to composite onto white. GIF refuses
unrepresentable colors with `Unsupported`; quantization is a caller decision.
PPM scales against the declared maximum, rounding ties to even.

`png_decode_16(bytes, caps)` decodes 16-bit grayscale, gray-alpha, RGB and RGBA
PNGs into an `Image16` with exact native-endian `u16` samples (preserving both
bytes of each big-endian PNG sample), including Adam7 and all five filter types;
`tRNS` promotes grayscale to gray-alpha and RGB to RGBA. It probes with
`image_source` first, propagating probe errors; once probed, other formats,
other bit depths and indexed PNGs fail with `Unsupported`. Its `color` field is a
`ColorType` (`.Gray`, `.GrayAlpha`, `.Rgb` or `.Rgba`), and `samples` stores
values row by row. `png_encode_16(src)` writes a non-interlaced 16-bit PNG using
adaptive per-row filtering and the existing zlib path. `Image16.to_rgba8(src)`
returns straight RGBA8 by keeping each sample's high byte. `Image16.validate` and
`pixel_samples16` enforce the caller pixel cap, `MAX_RASTER_PIXELS` and the
256 MiB `MAX_RASTER_SAMPLES16` ceiling; both 16-bit PNG functions also keep the
256 MiB filtered-stream limit.

For TIFF, `tiff_inspect(bytes, caps)` validates the header, the full IFD chain
(bounds, cycles and overlaps), the first IFD's tags and out-of-line table
bounds, `MAX_RASTER_PIXELS` (and `MAX_RASTER_SAMPLES16` for 16-bit source
samples), per-strip bounds and minimum byte counts, and an aggregate strip-byte
budget (at most the bytes outside the header, first IFD and its recorded layout
tables) without decoding pixels (single-page files do not allocate).
`tiff_decode_16(bytes, caps)` decodes the first IFD of a 16-bit TIFF into a
straight native-endian `Image16`, and `tiff_decode(bytes, caps)` returns
straight RGBA8 (decoding 16-bit inputs through `tiff_decode_16` and keeping each
sample's high byte). `ExtraSamples` value `1` (associated alpha) is
un-premultiplied with half-up rounding (`(c * max + a / 2) / a` clamped to
`max`, and `0` when `a == 0`; Pillow truncates `(c * 255) / a`), while `2`
(unassociated), `0` (unspecified) and omitted keep the extra sample unchanged.
BigTIFF (magic 43), tiled images, `FillOrder = 2`, non-unsigned `SampleFormat`,
and other bit depths or codings fail with `Unsupported`; `Orientation` is not
applied. `tiff_encode` and `tiff_encode_16` write single-IFD TIFF 6.0 with
`XResolution = 1/1`, `YResolution = 1/1`, `ResolutionUnit = 1` (square pixels,
no physical unit), `ExtraSamples = 2` for alpha, per-scanline PackBits packets
(decode still accepts cross-row packets within a strip), and `RowsPerStrip`
scaled so total strips stay within `DEFAULT_MAX_CHUNKS`. `tiff_encode` discards
alpha for `.Rgb` and writes the red channel byte (no luma conversion) for
`.Gray` and `.GrayAlpha`.

For PNG, `decode` and `png_decode(bytes, caps, .Libpng)` compare the original
samples to the tRNS key, then strip the low byte of 16-bit samples.
`png_decode(bytes, caps, .Pillow)` matches Pillow 13's `convert("RGBA")`:
16-bit grayscale saturates at 255 and transparency compares converted bytes.
For example, gray16 samples 2 and 258 with key 258 yield gray/alpha pairs
(0, 255) and (1, 0) with libpng, (2, 0) and (255, 255) with Pillow.

PNG decoding ignores unused IDAT bytes after the verified zlib checksum.
An index outside the palette produces an opaque black pixel. A missing or
malformed palette in an indexed image still fails with `Malformed`.

`decode` uses libjpeg-turbo's packed saturation and Pillow's nearest-byte
CMYK rounding. `jpeg_decode(bytes, caps, scale)` follows the scaled ABI:
scalar IJG range limiting and truncating CMYK. For a Pillow-style half-size
decode use `jpeg_decode_with(bytes, caps, image.JpegOptions { scale: 4 })`.
Both take 1, 2, 4 or 8 eighths. The same transform handles both conversions.

For TGA, `inspect`, `probe` and `decode` auto-detect only TGA 2.0 streams ending
in the 26-byte footer (`TRUEVISION-XFILE.\0` signature). On footerless TGA and
other unrecognized inputs, `inspect` and `decode` fail with `Unsupported` (and
`probe` returns `None`) instead of scanning RLE or returning `PixelLimit`. Use
`tga_inspect(bytes, caps)` and `tga_decode(bytes, caps)` for
both TGA 1.0 (no footer) and TGA 2.0; both read the Image ID before the color
map, bound the raster before any TGA 2.0 extension or developer metadata, and
validate raster framing before allocating (while still accepting cross-scanline
RLE packets on decode; TGA 1.0 interleaving returns `Unsupported`). `tga_encode`
always appends the TGA 2.0 footer, ends every RLE and raw packet at scanline
boundaries, discards alpha for `.Rgb`, and writes the red channel byte (no luma
conversion) for `.Gray`.

## Choose how the intermediate samples round

`image.resize(src, w, h)` uses high-precision premultiplied Lanczos3. It delays
rounding until after both passes. `resize_with_cap` takes an additional pixel budget.

`image.resample(src, w, h, filter)` matches Pillow 13 RGBA8, including intermediate
byte rounding, premultiplication and pass order. Filters: `.Nearest`, `.Box`,
`.Bilinear`, `.Hamming`, `.Bicubic`, `.Lanczos`, `.Mks2013`, `.Mks2021`.
Identity and nearest preserve hidden RGB; filtered pixels may lose it.

## Compare two frames

`image.diff(expected, actual, options)` compares two RGBA8 frames of the same size on
the CPU, eight pixels per vector with a scalar tail. A pixel's delta is its largest
absolute channel difference. `DiffOptions.exact()` passes only identical frames;
`DiffOptions.within(n)` allows up to `n` per channel (for example, `DiffOptions.within(1)`
absorbs ±1 LSB GPU/Metal rounding).

```blood
fn frames_match(golden: image.Image, frame: image.Image) -> bool fails { image.Error } {
    let report = image.diff(golden, frame, image.DiffOptions.within(1))?
    report.passed()
}
```

The `DiffReport` counts each pixel once in `exact`, `within_tolerance` or `mismatched`,
keeps `max_delta`, a 256-bin `histogram` of deltas and a `dirty` rectangle around the
mismatched pixels. Frames of different sizes fail `Unsupported`; a buffer whose length
doesn't match its size fails `Malformed`.

## Cache resolution-matched LODs

`image.lod_for(w, h, target_w, target_h)` picks the smallest longest-edge tier in
`LOD_EDGES` (128 to 4,096) that covers the target, or `Natural` when the source is no
larger; it never upscales. `lod_size` gives the tier's raster size.

`LodCache.load(bytes, target_w, target_h, caps)` returns a `LodKey` (a BLAKE3 digest of
the encoded bytes plus the tier) and keeps that LOD resident; `get_view(key)` borrows it.
Targets that share a tier share an entry. `caps` bounds the header before any pixel is
allocated, and a LOD larger than `LodLimits.max_bytes` fails `PixelLimit` before decoding.
A miss evicts the least recently loaded entries until the new raster fits both
`max_bytes` and `max_entries`; `stats()` counts hits, misses, evictions and evicted bytes.

## Read an animation one canvas at a time

```blood
fn duration_ms(bytes: [u8]) -> u64 fails { image.Error } {
    let reader = image.gif_open(bytes, image.Caps.default())?
    let total: u64 = 0
    while image.gif_next(bytes, mut reader)? is .Some(frame) {
        total += frame.delay_ms.to_u64()
        // reader.frame() is the composed Image until the next step.
    }
    total
}
```

Pass the same input slice on every step. `reader.loop_count()` is `None` until a
loop extension appears and `Some(0)` for an infinite loop. The reader retains one
canvas plus the prior rectangle when disposal requires it. A first image extending
outside the logical screen is malformed. Later images clip to the canvas. A trailer
returns `None`; `decode` by itself reads only the first image.

## Limits are checked before allocating by dimensions

`Caps.default()` allows 32,000,000 pixels and 4,096 chunks. `PixelLimit { w, h }`
also covers internal working-set limits: a single RGBA raster is capped at
67,108,864 pixels (256 MiB), a PNG inflated stream at 256 MiB, and a filter
coefficient plan at 64 MiB per axis. A very long strip can hit a scratch limit
even if its pixel count fits. The limits are per structure, not total process RSS.
A corrupt stream can return `Malformed`; an unknown mode or coding returns
`Unsupported`. Some damaged files still contain a complete decodable image.

The `image.abi` header is 16 bytes, little endian: u32 width, u32 height,
u8 format, u8 source channels, u8 alpha hint and five zero bytes. Format IDs:
1 PNG, 2 JPEG, 3 GIF, 4 WebP, 5 BMP, 6 QOI, 7 PPM, 8 TGA, 9 TIFF. The exported C and
WebAssembly symbols (`img_probe`, `img_normalize`, `img_root`) live in the
nested `pkg/image/cabi` package (`namespace image.cabi`) so `pkg/image` needs
no `ffi` declaration.
