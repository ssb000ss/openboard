#!/bin/zsh
# Opens the installed app on a fresh sample store in /tmp, saves a light and a
# dark PNG of every page to /tmp/OpenBoard-shots, then quits.
# APP_NAME="OpenBoard Dev" uses the app from build.sh --dev. The checks compare English titles, so the run
# is in English whatever the Mac speaks; APP_LANGUAGE=ru takes the pictures in Russian.
# APP_SNAPSHOT_PICTURES=1 only takes the pages, two sheets, and Settings, behind other windows.
set -euo pipefail
name=OpenBoard
app="$HOME/Applications/${APP_NAME:-$name}.app"
bundle_id=$(defaults read "$app/Contents/Info" CFBundleIdentifier)
store_dir=/tmp/$name-snap
shots=/tmp/$name-shots

rm -rf "$store_dir" "$shots"
# A crashed run leaves saved window state, and the next launch then blocks on a "reopen windows?" alert.
rm -rf "$HOME/Library/Saved Application State/$bundle_id.savedState"

if [[ "${APP_SNAPSHOT_PICTURES:-}" == 1 ]]; then
  mkdir -p "$store_dir" "$shots"
  open -g -n -W --stdout "$shots/log" --stderr "$shots/log" \
    --env APP_STORE="$store_dir/store.sqlite" --env APP_SEED=1 --env APP_SNAPSHOT="$shots" \
    --env APP_SNAPSHOT_PICTURES=1 --env APP_SET="${APP_SET:-}" "$app" --args -AppleLanguages "(${APP_LANGUAGE:-en})" || true
  cat "$shots/log"
  grep -q "SNAPSHOT done" "$shots/log"
  exit
fi

APP_STORE="$store_dir/store.sqlite" APP_SEED=1 APP_SNAPSHOT="$shots" \
  APP_CONNECTOR_SAMPLES="${0:A:h:h:h}/samples/connector" \
  "$app/Contents/MacOS/$name" -AppleLanguages "(${APP_LANGUAGE:-en})"
