#!/usr/bin/env bash
# Lays the other PrivChat Messenger repositories over this one.
#
#   ./get-sources.sh android     the Android app
#   ./get-sources.sh desktop     the desktop app
#   ./get-sources.sh ios         the iPhone app (needs a Mac with Xcode)
#   ./get-sources.sh bot         the bot daemon
#   ./get-sources.sh all         everything
#
# Each repository has one snapshot per release. This script takes, from every
# one, the snapshot that matches SOURCES-VERSION. It clones them from the same
# place this repository came from; set SOURCES_URL to use another one, for
# example SOURCES_URL=https://codeberg.org/privchat-messenger
set -euo pipefail
cd "$(dirname "$0")"
WHAT="${1:-all}"
case "$WHAT" in
  android) REPOS="android native" ;;
  desktop) REPOS="desktop native" ;;
  ios)     REPOS="desktop ios native" ;;
  bot)     REPOS="bot native" ;;
  all)     REPOS="android desktop ios bot native" ;;
  *) echo "usage: $0 [android|desktop|ios|bot|all]"; exit 2 ;;
esac
ORIGIN="$(git remote get-url origin 2>/dev/null || true)"
ORIGIN="${ORIGIN%/}"; ORIGIN="${ORIGIN%.git}"
case "$ORIGIN" in */privchat-core) ORIGIN="${ORIGIN%/privchat-core}" ;; *) ORIGIN="" ;; esac
URL="${SOURCES_URL:-${ORIGIN:-https://codeberg.org/privchat-messenger}}"
VERSION="$(cat SOURCES-VERSION)"
echo "Version: $VERSION"
mkdir -p .sources
for NAME in $REPOS; do
  REPO="privchat-$NAME"
  if [ -d ".sources/$REPO/.git" ]; then
    git -C ".sources/$REPO" fetch -q origin main
  else
    git clone -q "$URL/$REPO" ".sources/$REPO"
  fi
  COMMIT="$(git -C ".sources/$REPO" log -1 --format=%H --fixed-strings --grep="$VERSION" origin/main)"
  [ -n "$COMMIT" ] || { echo "$REPO has no snapshot for: $VERSION"; exit 1; }
  git -C ".sources/$REPO" checkout -q "$COMMIT"
  # Everything but the files that every repository has at its root.
  (cd ".sources/$REPO" && git ls-files -z \
    | grep -zvxE 'README\.md|LICENSE|SECURITY\.md|CONTRIBUTING\.md|CHANGELOG\.md|\.gitattributes|\.gitignore|\.gitmodules|core|native|fastlane/.*' \
    | tar --null -T - -cf -) | tar xf -
  echo "$REPO $(git -C ".sources/$REPO" rev-parse --short HEAD)"
done
echo "Done. Next: BUILDING.md"
