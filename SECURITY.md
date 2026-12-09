# Security

## Reporting a problem
Please report a vulnerability privately, not in a public issue. Use GitHub's "Report a vulnerability" button on this repository's Security tab, or email the address on the maintainer's GitHub profile. Include what you did and what you saw. You will get an answer within a few days.

## What it protects
It only makes ordinary web requests to the site you name, never to private addresses; the connection is pinned to the address it looked up and redirects are not followed blindly. Results are not stored.

## What the server can see
Whatever address someone enters, for as long as the check runs. Rate limiting keeps only a keyed hash of the visitor's address.

## Behind a proxy
Set `KIT_TRUSTED_PROXY` only to proxies you control or use. Anything else lets visitors fake their address. See the README.

## Honest limits
This is a small hobby project. It has had **no third-party security audit**, and there is no bug bounty. It is meant for small sites; run it on hosting you trust and keep PHP up to date.
