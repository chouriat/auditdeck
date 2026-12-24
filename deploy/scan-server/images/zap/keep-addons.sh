#!/bin/sh
# Deletes every add-on in $1 that is not listed here, then starts ZAP to check that each one loads:
# ZAP drops an add-on with a missing dependency without an error, and a scan would then find nothing.
# ZAP refuses to start without callhome, and ascanrules needs oast. Both stay unused: `-silent` keeps
# the first one quiet, the second one has no server set, and the gate blocks them anyway.
set -eu
keep='ascanrules automation callhome commonlib database network oast pscan pscanrules replacer reports retire spider'
for file in "$1"/*.zap; do
  name=$(basename "$file")
  case " $keep " in
    *" ${name%%-*} "*) ;;
    *) rm "$file" ;;
  esac
done
home=$(mktemp -d)
/zap/zap.sh -cmd -silent -dir "$home" -addonlist >"$home/list" 2>&1
for name in $keep; do
  grep -q "	$name	v" "$home/list" || { echo "Add-on $name does not load" >&2; cat "$home/list" >&2; exit 1; }
done
rm -r "$home"
