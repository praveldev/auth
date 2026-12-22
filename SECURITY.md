# Security policy

## Supported versions

`pravel-auth` is in development and has no stable release. Only the latest state of the `main` branch gets security fixes.

## Report a vulnerability

Please do not open a public issue. Use [private vulnerability reporting](https://github.com/praveldev/auth/security/advisories/new) on GitHub, which only the maintainers can read. Include:

- what an attacker can do, and what they need for it
- the smallest program or request that shows it
- the commit, the features you use and the version of Rust

We confirm the report, tell you whether we can reproduce it, and agree with you on when to publish it. You are named in the advisory unless you prefer not to be.

## What counts

Examples: a token that is accepted although it is expired, signed with another key or algorithm, or meant for another audience; a guard or a role check that lets the wrong caller pass; a key, a token or a password that appears in an error, a log or `Debug` output.

The keys in `tests/keys` exist for the tests only. They protect nothing and are public on purpose.
