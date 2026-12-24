#!/bin/sh
# Keeps the gate open only while the scan server shows signs of life. It touches /run/alive after
# every good heartbeat. When that stops, the gate exits, and Docker removes the network that the
# scanner uses. So traffic also ends when the scan server itself was killed.
set -eu
touch /run/alive
while [ $(($(date +%s) - $(stat -c %Y /run/alive))) -lt 75 ]; do
  sleep 2
done
