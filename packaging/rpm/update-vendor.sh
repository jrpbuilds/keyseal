#!/usr/bin/env bash
# Generate the source and vendor tarballs used by packaging/rpm/keyseal.spec.
# Usage: update-vendor.sh <version> [output-dir]   e.g. update-vendor.sh 1.2.0 dist
set -euo pipefail

version="${1:?version, e.g. 1.2.0}"
version="${version#v}"
outdir="${2:-.}"
tag="v${version}"
mkdir -p "$outdir"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

# Ensure the tag exists locally (works for a fresh clone).
git fetch --tags --quiet

worktree="$(mktemp -d)"
cleanup() {
	git -C "$repo_root" worktree remove --force "$worktree" 2>/dev/null || rm -rf "$worktree"
}
trap cleanup EXIT

git worktree add --detach "$worktree" "$tag"

# Source tarball must extract to keyseal-<version>/ — git archive needs --prefix.
git archive --format=tar.gz --prefix="keyseal-${version}/" \
	-o "${outdir}/keyseal-${version}.tar.gz" "$tag" -- ':!packaging/rpm'

# Vendor tree: top-level vendor/ dir, arch-independent, one tarball for all chroots.
(cd "$worktree" && go mod vendor)
tar -czf "${outdir}/keyseal-${version}-vendor.tar.gz" -C "$worktree" vendor

# Deterministic timestamps: SOURCE_DATE_EPOCH from the tagged commit (also
# feeds the spec's buildinfo.Date via make srpm --define "date ...").
SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct "$tag")"
export SOURCE_DATE_EPOCH
(cd "$outdir" && sha256sum "keyseal-${version}.tar.gz" "keyseal-${version}-vendor.tar.gz")
echo "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"
echo "DATE=$(git log -1 --pretty=%cI "$tag")"
echo "COMMIT=$(git rev-parse --short "$tag")"
