#!/bin/sh
# Unpacks the folders a scan may use and drops the templates that never belong in one.
set -eu
archive="$1"
out="$2"
mkdir -p /tmp/all "$out"
tar -xzf "$archive" -C /tmp/all --strip-components=1

# nuclei does not find its ignore list inside a container, so apply the file list here. The tag list
# is passed as -etags by the scan server.
sed -n '/^files:/,$ s/^ *- *//p' /tmp/all/.nuclei-ignore | while read -r file; do
  rm -f "/tmp/all/$file"
done

# These ask third parties, or try passwords and tokens that a person must supply.
rm -rf /tmp/all/http/osint /tmp/all/http/token-spray /tmp/all/http/credential-stuffing

mv /tmp/all/http /tmp/all/ssl /tmp/all/helpers "$out"/
chmod -R a+rX,go-w "$out"
test "$(find "$out/http" -name '*.yaml' | wc -l)" -gt 5000
