#!/bin/zsh
# Opens the installed app on a fresh sample store in /tmp, sets up a project's secrets, and fills, locks, and
# opens them. Prints SECRETS lines and saves pictures to /tmp/OpenBoard-secrets-shots. It stays behind other
# windows. APP_NAME="treepiO Dev" uses the app from build.sh --dev, APP_LANGUAGE=ru runs in Russian.
set -euo pipefail
app="$HOME/Applications/${APP_NAME:-treepiO}.app"
work=$(mktemp -d /tmp/OpenBoard-secrets.XXXXXX)
trap 'rm -rf "$work"' EXIT
open -g -n -W --stdout "$work/log" --stderr "$work/log" \
  --env APP_STORE="$work/store.sqlite" --env APP_SEED=1 --env APP_SET="${APP_SET:-}" --env APP_SECRETS_CHECK=/tmp/OpenBoard-secrets-shots \
  --env APP_KEEPASS_SAMPLES="${0:A:h}/../../core/src/vault/samples" "$app" --args -AppleLanguages "(${APP_LANGUAGE:-en})" || true
cat "$work/log"
grep -q "SECRETS done, 0 failures" "$work/log"
