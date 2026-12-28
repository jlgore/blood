#!/bin/sh
# tools/build-bdev.sh <blood-bin> <src-dir> <db-dir> <out-bin> [repo-root]
# Stage the minimal 4-member bdev workspace from a checkout and build blood-dev
# with <blood-bin> (--dev). Shared by .github/actions/build-bdev and
# tools/release-tarball-lib.sh so the bdev member list is stated once.
set -eu

if [ $# -lt 4 ] || [ $# -gt 5 ]; then
    printf 'usage: %s <blood-bin> <src-dir> <db-dir> <out-bin> [repo-root]\n' "$0" >&2
    exit 2
fi

blood=$1
src=$2
db=$3
out=$4
root=${5:-$(CDPATH='' cd "$(dirname "$0")/.." && pwd)}

rm -rf -- "$src" "$db" "$out"
mkdir -p "$src/pkg" "$src/apps"
cp -R "$root/std" "$src/std"
cp -R "$root/pkg/binfmt" "$root/pkg/tar" "$src/pkg/"
cp -R "$root/apps/bdev" "$src/apps/bdev"
printf 'Workspace { members: ["std", "pkg/binfmt", "pkg/tar", "apps/bdev"] }\n' > "$src/workspace.blood"
(
    cd "$src"
    env -u BLOOD_CPU -u BLOOD_NO_RELR -u BLOOD_NATIVE_TARGET BLOOD_STD_STORE=0 \
        "$blood" --db "$db" build --dev bdev.main -o "$out"
)
chmod 0755 "$out"
