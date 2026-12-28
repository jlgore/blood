#!/bin/sh
# Build blood-lang.org (pure Blood via anomalyco/blood-web, zero Node/npm/Bun).
# Outputs dist/assets/ and dist/worker/ for site/thermite.js.
set -eu

BLOOD_WEB_REPO="${BLOOD_WEB_REPO:-https://github.com/anomalyco/blood-web.git}"
BLOOD_WEB_REV="${BLOOD_WEB_REV:-c5a040364734a80a847bca44cd63f6c66fcfdd15}"
BLOOD_BIN="${BLOOD_BIN:-blood}"
BLOOD_DB="${BLOOD_DB:-target/blood-store}"
BASE_PATH="${BASE_PATH:-}"

cd "$(dirname "$0")"

if [ ! -d .blood-web/pkg/web ]; then
  if [ -n "${BLOOD_WEB_DIR:-}" ]; then
    ln -s "$BLOOD_WEB_DIR" .blood-web
  else
    rm -rf .blood-web
    git init -q .blood-web
    git -C .blood-web remote add origin "$BLOOD_WEB_REPO"
    git -C .blood-web fetch -q --depth 1 origin "$BLOOD_WEB_REV"
    git -C .blood-web checkout -q FETCH_HEAD
  fi
fi

mkdir -p target
export BLOOD_CALLS=off

"$BLOOD_BIN" --db "$BLOOD_DB" check --all-errors
"$BLOOD_BIN" --db "$BLOOD_DB" lint
if [ "${SKIP_TESTS:-0}" != "1" ]; then
  "$BLOOD_BIN" --db "$BLOOD_DB" test --engine native worker/worker_tests.blood
  "$BLOOD_BIN" --db "$BLOOD_DB" test --engine native builder/changelog_tests.blood
fi

"$BLOOD_BIN" --db "$BLOOD_DB" build bl_app.root -o target/page.wasm --emit cdylib --target wasm32-unknown-unknown --opt z
"$BLOOD_BIN" --db "$BLOOD_DB" build bl_worker.root -o target/server.wasm --emit cdylib --target wasm32-unknown-unknown --opt z
"$BLOOD_BIN" --db "$BLOOD_DB" build bl_seq.root -o target/seq.wasm --emit cdylib --target wasm32-unknown-unknown --opt z
"$BLOOD_BIN" --db "$BLOOD_DB" build bl_anime_seq.root -o target/anime-seq.wasm --emit cdylib --target wasm32-unknown-unknown --opt z
"$BLOOD_BIN" --db "$BLOOD_DB" build bl_req.root -o target/requiem.wasm --emit cdylib --target wasm32-unknown-unknown --opt z
"$BLOOD_BIN" --db "$BLOOD_DB" build bl_site.main -o target/site-build

rm -rf dist
mkdir -p dist/worker
if [ -n "$BASE_PATH" ]; then
  ./target/site-build dist/assets .. "$BASE_PATH"
else
  ./target/site-build dist/assets ..
fi

mv dist/assets/server/server.wasm dist/worker/server.wasm
mv dist/assets/server/blood-worker.js dist/worker/blood-worker.js
rm -rf dist/assets/server
cat > dist/worker/index.js <<'EOF'
import wasm from "./server.wasm";
import { createWorker } from "./blood-worker.js";
export default createWorker(wasm);
EOF