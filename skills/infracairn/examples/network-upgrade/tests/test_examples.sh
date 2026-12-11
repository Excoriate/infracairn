#!/bin/sh
set -eu
skill_root=$(cd "$(dirname "$0")/../../.." && pwd)
binary=${INFRACAIRN_TEST_BINARY:-"$skill_root/../../build/infracairn"}
if [ ! -x "$binary" ]; then
    printf '%s\n' 'Build the CLI with make build-go or set INFRACAIRN_TEST_BINARY.' >&2
    exit 1
fi
exec python3 "$skill_root/tests/test_workflow.py" "$binary"
