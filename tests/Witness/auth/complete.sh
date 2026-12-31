#!/bin/sh
# Each project of this folder works alone. It only holds what differs, so it receives the rest here.
set -eu
cd "$(dirname "$0")"

complete() {
    mkdir -p "$1"
    (cd "$2" && tar c src migrations ages public program vendor) | tar x -C "$1" --skip-old-files
}

for project in pins mfa sms; do
    complete "$project" .
done

complete new-accounts sms

for fault in method-written-twice no-user-provider two-user-providers no-user-creator \
    mfa-exemption-without-route; do
    complete "faults/$fault" .
done

for fault in sms-to-nowhere sms-to-unknown-country sms-without-company; do
    complete "faults/$fault" sms
done

rm "faults/no-user-provider/src/Users/Infrastructure/AuthUserProvider.php"
rm -r "faults/sms-without-company/src/Notifications"
