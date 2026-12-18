#!/usr/bin/env bash

set -u
set +e;

if [[ $EUID -ne 0 ]]; then
    >&2 echo "Must be run as root"
    exit 1
fi

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null && pwd )"
BPFTRACE_EXECUTABLE=${BPFTRACE_EXECUTABLE:-$DIR/../src/bpftrace};
EXIT_STATUS=0;
TOOLDIR="$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../tools"
OLDTOOLS=${TOOLS_TEST_OLDVERSION:-}
IFS=',' read -ra SKIP_TOOLS <<< "${TOOLS_TEST_DISABLE:-"NONE"}"

function do_test() {
  local file="$1"
  local probes
  if ! probes="$(BPFTRACE_MISSING_PROBES=ignore "$BPFTRACE_EXECUTABLE" -l "$file")"; then
    echo "$file    failed, unable to list probes";
    EXIT_STATUS=1
    return
  fi
  if [[ -z "$probes" ]]; then
    echo "$file    skipped";
  elif $BPFTRACE_EXECUTABLE --unsafe -v --dry-run "$file" 2>/dev/null >/dev/null; then
    echo "$file    passed"
  else
    echo "$file    failed";
    $BPFTRACE_EXECUTABLE --unsafe -v --dry-run "$file";
    EXIT_STATUS=1;
  fi
}

function skip_test() {
  local name
  name="$(basename "$1")"
  for i in "${SKIP_TOOLS[@]}"; do
    if [[ "$i" == "$name" ]]; then
      return 0
    fi
  done
  return 1
}


function do_tests () {
  local f
  local tool
  for f in "$TOOLDIR"/*.bt; do
    if skip_test "$f"; then
      echo "Skipping $f"
    else
      if [[ $OLDTOOLS =~ $(basename "$f") ]]; then
        tool="$(dirname "$f")/old/$(basename "$f")"
        do_test "$tool"
      else
        do_test "$f"
      fi
    fi
  done
}


if [[ ! -d "$TOOLDIR" ]]; then
  >&2 echo "Tool dir not found: $TOOLDIR"
  exit 1
fi

do_tests

exit $EXIT_STATUS
