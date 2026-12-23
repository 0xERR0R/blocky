#!/usr/bin/env bash
# Run independent packages concurrently, keeping specs in each suite serial.
set -euo pipefail

reports=$(mktemp -d)
trap 'rm -rf "$reports"' EXIT
ginkgo=$(go tool -n ginkgo)
export reports ginkgo

go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.Dir}}{{end}}' ./... |
  grep -vE '/e2e(/|$)' |
  xargs -d '\n' -P 4 -n 1 bash -ec '
    out=$(mktemp -d "$reports/XXXXXXXX")
    status=0
    "$ginkgo" --output-dir="$out" --json-report=specs.json "$@" >"$out/log" 2>&1 || status=$?
    cat "$out/log"
    exit "$status"
  ' _ "$@"

echo 'Slowest specs (seconds):'
jq -sr '[.[][] | .SpecReports[] | select(.LeafNodeType == "It")] |
  sort_by(.RunTime) | reverse | .[:10][] |
  "\(.RunTime / 1000000000) \(.ContainerHierarchyTexts + [.LeafNodeText] | join(" "))"' \
  "$reports"/*/specs.json

if [[ " $* " == *' --cover '* ]]; then
  # Each package instruments only itself, so coverage blocks are disjoint.
  echo 'mode: atomic' >coverage.txt
  sed '/^mode:/d' "$reports"/*/coverage.txt >>coverage.txt
fi
