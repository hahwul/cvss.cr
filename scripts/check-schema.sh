#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

crystal run scripts/schema_examples.cr -- "$tmp"
for version in 2.0 3.0 3.1 4.0; do
  curl -fsSL --retry 3 "https://raw.githubusercontent.com/CVEProject/cve-schema/a1754407fbabbaa0478934fb0ec0685e03dfd3ec/schema/imports/cvss/cvss-v$version.json" -o "$tmp/schema.json"
  check-jsonschema --schemafile "$tmp/schema.json" "$tmp/$version-"*.json
done
