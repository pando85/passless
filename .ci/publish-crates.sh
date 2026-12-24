#!/bin/bash
# Publish the crates of the workspace to crates.io, without those it already has at this version: a rerun after
# a partial upload publishes the rest, and one after a complete upload has nothing to do.
# .ci/publish-crates.sh [cargo publish options]
set -euo pipefail

crates=$(cargo metadata --no-deps --format-version 1 |
	jq -r '.packages[] | select(.publish != []) | "\(.name) \(.version)"')

missing=()
while read -r name version; do
	status=$(curl -sS --retry 5 --retry-all-errors -o /dev/null -w '%{http_code}' -A passless-release \
		"https://crates.io/api/v1/crates/$name/$version")
	case $status in
	200) echo "$name $version is already on crates.io" ;;
	404) missing+=(--package "$name") ;;
	*)
		echo "crates.io answered $status for $name $version" >&2
		exit 1
		;;
	esac
done <<<"$crates"

if [ ${#missing[@]} -eq 0 ]; then exit 0; fi
# In one command: cargo sorts the crates by their dependencies and waits for each to be available.
cargo publish "${missing[@]}" "$@"
