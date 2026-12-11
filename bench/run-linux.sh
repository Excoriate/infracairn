#!/bin/sh
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
context=$(docker context show)
endpoint=$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}')
case "$endpoint" in
    unix://*) test -S "${endpoint#unix://}" ;;
    *) printf '%s\n' 'Select a local Unix-socket Docker context.' >&2; exit 1 ;;
esac
engine=$(docker --context "$context" info --format '{{.OSType}}/{{.Architecture}}')
case "$engine" in
    linux/aarch64|linux/arm64) platform=linux/arm64 ;;
    linux/x86_64|linux/amd64) platform=linux/amd64 ;;
    *) printf 'Unsupported Docker engine platform %s\n' "$engine" >&2; exit 1 ;;
esac
cpus=${INFRACAIRN_BENCH_CPUS:-4}
memory_gib=${INFRACAIRN_BENCH_MEMORY_GIB:-8}
case "$cpus:$memory_gib" in
    *[!0-9:]*|0:*|*:0) printf '%s\n' 'CPU and memory bounds must be positive integers.' >&2; exit 1 ;;
esac
available_cpus=$(docker --context "$context" info --format '{{.NCPU}}')
available_memory=$(docker --context "$context" info --format '{{.MemTotal}}')
if [ "$available_cpus" -lt "$cpus" ] || [ "$available_memory" -lt "$((memory_gib * 1073741824))" ]; then
    printf 'Docker provides %s CPUs and %s bytes of memory, below the requested %s CPUs and %s GiB.\n' \
        "$available_cpus" "$available_memory" "$cpus" "$memory_gib" >&2
    exit 1
fi
scratch=$(mktemp -d "${TMPDIR:-/tmp}/infracairn-bench.XXXXXXXX")
id=${scratch##*.}
image="infracairn-catalog-bench:$id"
label="io.infracairn.catalog-benchmark=$id"

cleanup() {
    found=$(docker --context "$context" image inspect "$image" \
        --format '{{ index .Config.Labels "io.infracairn.catalog-benchmark" }}' 2>/dev/null || :)
    if [ "$found" = "$id" ]; then
        docker --context "$context" image rm "$image" >/dev/null
    fi
    rmdir "$scratch"
}
trap cleanup EXIT

docker --context "$context" buildx inspect "$context" | awk '
    $1 == "Driver:" && $2 == "docker" { local_builder = 1 }
    END { exit !local_builder }
'
docker --context "$context" buildx build --builder "$context" --load --platform "$platform" \
    --tag "$image" --label "$label" --file "$repo/bench/Dockerfile" "$repo" >&2
docker --context "$context" run --rm --init --network none --cpus "$cpus" \
    --memory "${memory_gib}g" --memory-swap "${memory_gib}g" \
    --cap-drop ALL --security-opt no-new-privileges --label "$label" "$image" "$@"
