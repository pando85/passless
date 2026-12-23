#!/bin/bash
# Package the Helm chart for a release: .ci/package-chart.sh VERSION OUTPUT_DIR
# The chart, its appVersion and the image get VERSION, whatever Chart.yaml says. Signed with GPG when
# CHART_SIGNING_KEY names a key in CHART_KEYRING.
set -euo pipefail

version=${1:?usage: package-chart.sh VERSION OUTPUT_DIR}
output=${2:?usage: package-chart.sh VERSION OUTPUT_DIR}
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp -R "$repo/charts/passless-raa" "$work/"
prerelease=false
if [[ $version == *-* ]]; then prerelease=true; fi
sed -i -E "s/^((version|appVersion): ).*/\1\"$version\"/
	s|(image: ghcr.io/pando85/passless-raa:).*|\1$version|
	s|(artifacthub.io/prerelease: ).*|\1\"$prerelease\"|" "$work/passless-raa/Chart.yaml"

sign=()
if [ -n "${CHART_SIGNING_KEY:-}" ]; then
	sign=(--sign --key "$CHART_SIGNING_KEY" --keyring "${CHART_KEYRING:?}")
fi
mkdir -p "$output"
helm package "$work/passless-raa" --destination "$output" "${sign[@]}"
