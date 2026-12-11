#!/bin/sh
set -eu
dir="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 -format json ./... >"$tmp/out.json"
jq -r 'select(.finding.trace[0].function != null) | .finding.osv' "$tmp/out.json" | sort -u >"$tmp/appelees"
grep -v '^#' "$dir/ignorees.txt" | awk 'NF {print $1}' | sort -u >"$tmp/ignorees"
comm -23 "$tmp/appelees" "$tmp/ignorees" >"$tmp/restantes"
comm -13 "$tmp/appelees" "$tmp/ignorees" >"$tmp/perimees"
if [ -s "$tmp/perimees" ]; then
  echo "ignorées mais plus signalées, à retirer de ignorees.txt :" >&2
  cat "$tmp/perimees" >&2
  exit 1
fi
if [ -s "$tmp/restantes" ]; then
  echo "vulnérabilités appelées :" >&2
  cat "$tmp/restantes" >&2
  go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./... >&2 || true
  exit 1
fi
echo "govulncheck : rien d'appelé hors $(wc -l <"$tmp/ignorees" | tr -d ' ') ignorées"
