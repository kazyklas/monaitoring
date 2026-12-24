#!/bin/sh
# One image for both platforms, made of the archives (`docker save`) that were start-tested.
#
# Usage: release-image.sh push NAME:TAG DIGESTFILE ARCHIVE...   amd64 and arm64 archive
#        release-image.sh tag NAME DIGEST TAG...                more names for the same digest
#
# TLS_VERIFY=false for a throwaway registry on this machine.
set -eu

tls=${TLS_VERIFY:-true}

digest_of() {
    skopeo inspect --raw --tls-verify="$tls" "docker://$1" | sha256sum | sed 's/^/sha256:/;s/ .*//'
}

expect() {
    found=$(digest_of "$1")
    if [ "$found" != "$2" ]; then
        echo "$1 has the digest $found, expected $2" >&2
        exit 1
    fi
}

case $1 in
push)
    ref=$2
    digestfile=$3
    shift 3
    list=localhost/monaitoring-release:$$
    podman manifest create "$list" >/dev/null
    trap 'podman manifest rm "$list" >/dev/null 2>&1 || true' EXIT
    for archive; do
        id=$(podman pull --quiet "docker-archive:$archive")
        podman manifest add "$list" "containers-storage:$id" >/dev/null
    done
    # Before anything is public: both platforms, and each once.
    podman manifest inspect "$list" | python3 -I -c '
import json, sys
found = sorted(
    f"{m['"'"'platform'"'"']['"'"'os'"'"']}/{m['"'"'platform'"'"']['"'"'architecture'"'"']}"
    for m in json.load(sys.stdin)["manifests"]
)
if found != ["linux/amd64", "linux/arm64"]:
    sys.exit(f"the image must have linux/amd64 and linux/arm64, it has {found}")
'
    podman manifest push --all --tls-verify="$tls" --digestfile "$digestfile" \
        "$list" "docker://$ref"
    # What people pull is what gets signed.
    expect "$ref" "$(cat "$digestfile")"
    ;;
tag)
    name=$2
    digest=$3
    shift 3
    for tag; do
        skopeo copy --all --preserve-digests --src-tls-verify="$tls" --dest-tls-verify="$tls" \
            "docker://$name@$digest" "docker://$name:$tag"
        expect "$name:$tag" "$digest"
    done
    ;;
*)
    echo "usage: $0 push|tag ..." >&2
    exit 2
    ;;
esac
