#!/bin/sh
# Downloads the release samples and ISFs into the layout the tests read (sample/work, sample/work-6.12,
# sample/work-5.10) and checks every sha256. GitHub turns '+' into '.' in asset names, so the 6.12 files get their
# kernel version back here. The captures (also in the serial logs as base64) are only checked. Assets come through
# the releases API; GH_TOKEN, when set (CI), lifts the rate limit.
set -eu
cd "$(dirname "$0")"
api=https://api.github.com/repos/DesignMaster-Solutions/vol3-ktls

sum() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
get() { # <release> <asset>...
  rel=$1; shift
  mkdir -p "$tmp/$rel"
  (
    cd "$tmp/$rel"
    dl() { curl -fsSL --retry 8 --retry-delay 15 --retry-all-errors ${GH_TOKEN:+-H "Authorization: Bearer $GH_TOKEN"} "$@"; }
    dl "$api/releases/tags/$rel" > release.json
    for f in SHA256SUMS "$@"; do
      url=$(python3 -c 'import json, sys
print(next(a["url"] for a in json.load(open("release.json"))["assets"] if a["name"] == sys.argv[1]))' "$f")
      dl -H "Accept: application/octet-stream" -o "$f" "$url"
    done
    sum -c SHA256SUMS
  )
}
get v1.0.0 ktls-6.1.0-54-cloud-amd64.elf.zst ktls-6.12.115.deb13.1-cloud-amd64.elf.zst \
  ktls-5.10.0-32-cloud-amd64.elf.zst 6.1.0-54-cloud-amd64.json.xz 6.12.115.deb13.1-cloud-amd64.json.xz \
  5.10.0-32-cloud-amd64.json.xz ktls-6.1.0-54-cloud-amd64-ns1.pcap ktls-6.1.0-54-cloud-amd64-ns2.pcap \
  ktls-6.12.115.deb13.1-cloud-amd64-ns1.pcap ktls-6.12.115.deb13.1-cloud-amd64-ns2.pcap
put() { # <kernel as named in the asset> <kernel version> <work dir>
  mkdir -p "$3/isf/linux"
  cp "$tmp/v1.0.0/$1.json.xz" "$3/isf/linux/$2.json.xz"
  zstd -dqf "$tmp/v1.0.0/ktls-$1.elf.zst" -o "$3/ktls-$2.elf"
  (cd "$3" && sum -c "../expected/ktls-$2.elf.sha256")
}
put 6.1.0-54-cloud-amd64 6.1.0-54-cloud-amd64 work
put 6.12.115.deb13.1-cloud-amd64 6.12.115+deb13.1-cloud-amd64 work-6.12
put 5.10.0-32-cloud-amd64 5.10.0-32-cloud-amd64 work-5.10
