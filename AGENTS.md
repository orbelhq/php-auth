# Write the package `auth` of Orbel for PHP

This package adds other ways to sign in to a project made with Orbel. The rules are the ones of the core, without
exception: read its [AGENTS.md](https://github.com/orbelhq/php-framework/blob/4.x/AGENTS.md) before you write anything.
When you cannot read it, stop and say so. This file only says what is different here.

## Never invent
- The page `22-connexion` of the rules of Orbel 4.0 decides what this package does, with its rules J20 to J52 and J64.
- What the core already does stays in the core: sessions, limits, hashes of passwords, the sign ins that wait for a second
  proof. This package only says whether a proof is right.

## Where things go
- `src/` holds what a project writes: `SignInMethod`, and the actions that its routes name. Each other subject has its
  folder, such as `Otps`, with its events in `Events`. Everything else is `@internal`.
- `stubs/` holds what `orbel add auth` copies: a model of each table, and in `project/`, with the paths of a project, the
  domain of the users with its tests. That one belongs to the project afterwards: it only uses what is not `@internal`.
- `AuthPackage` is what the core reads. `AuthObjects` builds the actions with what the core lends.
- The package never reads nor writes the table of the users: it goes through the `UserProvider` of the project.
- A library is only needed by the line that uses it, and the error gives the command that installs it.

## Security
- A refusal never says whether an account exists, neither in its text, nor in its time, nor in a log.
- A try is counted before the proof is compared, in one instruction of SQL and in its own transaction.
- A proof is burned in the transaction that does what it is for.
- No code, secret, email or phone reaches an event or a log.

## Tests
- `tests/Witness/auth` is the project that the common tests call. The tests of this folder use it too, with
  `AuthProject`, through the addresses that a client calls.
