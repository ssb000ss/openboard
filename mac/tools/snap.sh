#!/bin/zsh
# Opens the installed app on a fresh sample store in /tmp, saves a light and a
# dark PNG of every page to /tmp/OpenBoard-shots, then quits.
# APP_NAME="OpenBoard Dev" uses the app from build.sh --dev.
set -euo pipefail
name=OpenBoard
app="$HOME/Applications/${APP_NAME:-$name}.app"
bundle_id=$(defaults read "$app/Contents/Info" CFBundleIdentifier)
store_dir=/tmp/$name-snap
shots=/tmp/$name-shots

rm -rf "$store_dir" "$shots"
# A crashed run leaves saved window state, and the next launch then blocks on a "reopen windows?" alert.
rm -rf "$HOME/Library/Saved Application State/$bundle_id.savedState"

APP_STORE="$store_dir/store.sqlite" APP_SEED=1 APP_SNAPSHOT="$shots" \
  APP_CONNECTOR_SAMPLES="${0:A:h:h:h}/samples/connector" \
  "$app/Contents/MacOS/$name"
