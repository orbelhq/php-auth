#!/bin/sh
# Each project of this folder works alone. It only holds what differs, so it receives the rest here.
set -eu
cd "$(dirname "$0")"

complete() {
    mkdir -p "$1"
    (cd "$2" && tar c src migrations ages public program vendor) | tar x -C "$1" --skip-old-files
}

take() {
    mkdir -p "$(dirname "$1/$3")"
    cp -r "$2/$3" "$(dirname "$1/$3")"
}

take google-and-apple new-accounts src/Users/Infrastructure/AuthUserCreator.php
take google-and-devices sms src/Notifications
take google-and-devices sms migrations/20261231_000004_create_user_phones.sql
take google-and-devices mfa migrations/20261231_000001_create_pins.sql
take google-and-devices passkeys migrations/20261231_000005_create_passkeys.sql
take google-and-devices passkeys migrations/20261231_000006_create_passkey_challenges.sql

for project in pins mfa sms passkeys google-and-apple; do
    complete "$project" .
done

complete new-accounts sms
complete passkeys-with-mfa passkeys
complete passkeys-as-only-line passkeys

for project in google-for-known-users google-with-mfa google-and-devices without-google-and-apple; do
    complete "$project" google-and-apple
done

for fault in method-written-twice no-user-provider two-user-providers no-user-creator \
    mfa-exemption-without-route; do
    complete "faults/$fault" .
done

for fault in sms-to-nowhere sms-to-unknown-country sms-without-company; do
    complete "faults/$fault" sms
done

complete faults/passkey-alone passkeys-as-only-line
complete faults/passkey-and-pin faults/passkey-alone
complete faults/mfa-exemption-for-google google-with-mfa

for project in google-for-known-users without-google-and-apple; do
    rm "$project/src/Users/Infrastructure/AuthUserCreator.php"
done

rm "faults/no-user-provider/src/Users/Infrastructure/AuthUserProvider.php"
rm -r "faults/sms-without-company/src/Notifications"
rm "faults/passkey-alone/src/Users/Application/SignIn.php" "faults/passkey-and-pin/src/Users/Application/SignIn.php"
