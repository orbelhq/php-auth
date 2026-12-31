#!/bin/sh
# Each project of this folder works alone. It only holds what differs, so it receives the rest here.
set -eu
cd "$(dirname "$0")"

complete() {
    mkdir -p "$1"
    (cd "$2" && tar c src migrations ages public program vendor) | tar x -C "$1" --skip-old-files
}

for project in pins mfa sms passkeys; do
    complete "$project" .
done

complete new-accounts sms
complete passkeys-with-mfa passkeys
complete passkeys-as-only-line passkeys

for fault in method-written-twice no-user-provider two-user-providers no-user-creator \
    mfa-exemption-without-route; do
    complete "faults/$fault" .
done

for fault in sms-to-nowhere sms-to-unknown-country sms-without-company; do
    complete "faults/$fault" sms
done

complete faults/passkey-alone passkeys-as-only-line
complete faults/passkey-and-pin faults/passkey-alone

rm "faults/no-user-provider/src/Users/Infrastructure/AuthUserProvider.php"
rm -r "faults/sms-without-company/src/Notifications"
rm "faults/passkey-alone/src/Users/Application/SignIn.php" "faults/passkey-and-pin/src/Users/Application/SignIn.php"
