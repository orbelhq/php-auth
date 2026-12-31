#!/bin/sh
# Each project of this folder works alone. It only holds what differs, so it receives the rest here.
set -eu
cd "$(dirname "$0")"

for project in pins mfa; do
    cp -rn src migrations ages public program "$project/"
done
