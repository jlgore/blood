# blood-lang.org

Built in pure Blood on [`anomalyco/blood-web`](https://github.com/anomalyco/blood-web) and deployed to Cloudflare Workers + Static Assets with Thermite (`thermite.js`).

## Build

Requires Blood `0.0.23`, `clang`, and `lld` (`wasm-ld`):

```sh
sh site/build.sh
```

Outputs `site/dist/assets/` and `site/dist/worker/` (matching `site/thermite.js`). Set `BLOOD_WEB_DIR` to point at a local `blood-web` checkout instead of fetching the pinned commit. Set `CHANGELOG_GITHUB_JSON` to a saved GitHub Releases API JSON array (and optional `EXPECTED_RELEASE_TAG=vX.Y.Z`) to overlay newer published stable releases onto `../releases/v*.md` when building `/changelog`; the build fails if the JSON is invalid or the expected tag is missing.

## Layout

- `app/` — shared `page.wasm` (all 13 SSR-resumed homepage exhibits + `dance.blood`).
- `worker/` — `server.wasm` (canonical/tool redirects, `/api/stars`, `/install.sh`, `/install.ps1`, CSP/security headers).
- `requiem/` — lazy `requiem.wasm` (Requiem stage FX, WebGL2 shaders, `hemo_rig`, `requiem_sim`, `hemo_sky`, and Hemo-chan kawaii mode; 0 bytes on cold load).
- `seq/` — lazy `blood-seq.wasm` (48 kHz stereo `INFINITE BLOOD` AudioWorklet synth, Run #1).
- `anime_seq/` — lazy `blood-anime-seq.wasm` (48 kHz stereo `HEMO ANIME OP` AudioWorklet synth, Run #2).
- `builder/` — static site generator (`/` SSR, `/changelog.html` from `../releases`, `/404.html`).
- `*.css`, `public/`, `vendor/landing-base/` — stylesheets, self-hosted fonts, audio, stickers, and `highlight.ts` (still read by `compiler/syntax/editor_drift_tests.blood`).