#!/bin/bash
# Tests the chart's alerts and the queries of its dashboard with Prometheus' promtool, which runs in a container.
# Needs helm, jq and docker, or PROMTOOL with a promtool of your own.
set -euo pipefail

chart=$(cd "$(dirname "$0")/.." && pwd)
prometheus_image=docker.io/prom/prometheus:v3.17.0
work=$(mktemp -d "${TMPDIR:-/tmp}/raa-alerts.XXXXXX")
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"

render() {
	helm template passless-raa "$chart" -n raa -f "$chart/tests/values/minimal.yaml" --show-only templates/monitoring.yaml \
		--set metrics.enabled=true "$@"
}
render --set metrics.prometheusRule.enabled=true | sed '1,/^spec:/d; s/^  //' >"$work/rules.yaml"
cp "$chart/tests/alerts.promtool.yaml" "$work/"

# Every query of the dashboard as a rule, with values for Grafana's variables.
render --set metrics.dashboard.enabled=true | sed '1,/passless-raa.json:/d; s/^    //' >"$work/dashboard.json"
# shellcheck disable=SC2016 # Grafana's variables
jq '[.panels[] | .title as $title | .targets[]? | {record: "query", labels: {title: $title, legend: .legendFormat}, expr: (.expr
	| gsub("\\$__rate_interval"; "5m") | gsub("\\$(namespace|job|pod)"; "x"))}]
	| {groups: [{name: "dashboard", rules: .}]}' "$work/dashboard.json" >"$work/dashboard-queries.yaml"

echo "the rates of the dashboard also work with a scrape every minute"
# "Min step" of the query: Grafana then takes the rate over 4 of them or more. That of the panel does not do this.
# shellcheck disable=SC2016 # Grafana's variable
jq -e 'all(.panels[].targets[]? | select(.expr | contains("$__rate_interval")); .interval == "1m")' "$work/dashboard.json" >/dev/null

echo "every metric is in docs/raa/metrics.md"
# shellcheck disable=SC2016 # Markdown
documented=$(grep -oE '`(raa_gateway|passless)_[a-z_]+`' "$chart/../../docs/raa/metrics.md" | tr -d '`')
used=$(grep -ohE '\b(raa_gateway|passless)_[a-z_]+' "$work/rules.yaml" "$work/dashboard-queries.yaml" | sed 's/_bucket$//' | sort -u)
unknown=$(grep -vxF "$documented" <<<"$used" || true)
if [ -n "$unknown" ]; then
	echo "not documented: $unknown" >&2
	exit 1
fi

if [ -n "${PROMTOOL:-}" ]; then
	promtool() { (cd "$work" && "$PROMTOOL" "$@"); }
else
	promtool() { docker run --rm --entrypoint promtool -v "$work:/work:ro" -w /work "$prometheus_image" "$@"; }
fi
promtool check rules --lint=all --lint-fatal rules.yaml
promtool check rules --lint=none dashboard-queries.yaml
promtool test rules alerts.promtool.yaml
