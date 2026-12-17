#!/usr/bin/env bash
# Stops the task-list MCP upstream started by start.sh.
set -euo pipefail
exec "$(cd "$(dirname "$0")" && pwd)/start.sh" stop "$@"
