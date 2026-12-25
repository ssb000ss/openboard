#!/bin/zsh
# Opens the installed app on a fresh sample store in /tmp, turns protection on and off as a person would,
# locks and unlocks, and prints LOCK lines. Pictures go to /tmp/OpenBoard-lock-shots. It stays behind
# other windows. APP_NAME="OpenBoard Dev" uses the app from build.sh --dev, APP_LANGUAGE=ru runs in Russian.
set -euo pipefail
app="$HOME/Applications/${APP_NAME:-OpenBoard}.app"
work=$(mktemp -d /tmp/OpenBoard-lock.XXXXXX)
trap 'rm -rf "$work"' EXIT
open -g -n -W --stdout "$work/log" --stderr "$work/log" \
  --env APP_STORE="$work/store.sqlite" --env APP_SEED=1 --env APP_SET="${APP_SET:-}" --env APP_LOCK_CHECK=/tmp/OpenBoard-lock-shots "$app" --args -AppleLanguages "(${APP_LANGUAGE:-en})" || true
cat "$work/log"
grep -q "LOCK done, 0 failures" "$work/log"
