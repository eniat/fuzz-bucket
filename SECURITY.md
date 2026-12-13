# Security policy

FuzzBucket is an active security-testing tool for authorised use only. It sends real attack traffic, so run it only against systems you own or are permitted in writing to test. See [Authorisation and safe use](README.md#authorisation-and-safe-use) in the README.

This policy covers vulnerabilities in FuzzBucket itself, for example a flaw that lets a scanned target attack the machine running the scan, leaks credentials or scan data, or writes files outside the output folder. Findings FuzzBucket reports about your own targets are not in scope here.

## Supported versions

| Version | Receives fixes |
| ------- | -------------- |
| 0.2.x   | Yes            |
| < 0.2   | No             |

Fixes land on the latest 0.2.x release. Upgrade to it before reporting, in case the issue is already fixed.

## Reporting a vulnerability

Please do not open a public GitHub issue, discussion or pull request for a security bug in FuzzBucket.

Report it privately instead:

- **Preferred:** open a private security advisory from the repository's **Security** tab ("Report a vulnerability").
- **Email:** `SECURITY_CONTACT_EMAIL` <!-- maintainer: replace with a real address -->

Please include:

- the FuzzBucket version (`fuzzbucket --version`) and how you installed it
- the command or configuration used
- steps to reproduce, and what an attacker could achieve
- any proof of concept, kept minimal and run only against systems you are authorised to test

Please give the maintainer a reasonable chance to release a fix before disclosing publicly.
