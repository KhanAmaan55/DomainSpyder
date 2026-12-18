# Security Policy

## Supported versions

Security fixes go into the latest release only. Upgrade to the newest version
before reporting, in case the problem is already fixed.

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |
| < 1.0   | No        |

## Reporting a vulnerability

**Please don't report security vulnerabilities in public issues, pull requests
or discussions.**

Report them privately through GitHub instead:

1. Go to the [Security tab](https://github.com/KhanAmaan55/DomainSpyder/security)
   of this repository.
2. Click **Report a vulnerability**.
3. Fill in the form.

Please include:

- The DomainSpyder version (`domainspyder --version`) and how you installed it
  (pip, pipx, Homebrew, Docker or from source)
- Steps to reproduce, ideally with the exact command
- What an attacker could do with it
- A suggested fix, if you have one

## What to expect

- An acknowledgement within 7 days.
- An assessment, and a plan for a fix if the report is confirmed.
- Credit in the release notes and the GitHub security advisory, unless you'd
  rather stay anonymous.

Please give us a reasonable amount of time to release a fix before you disclose
the issue publicly.

## Scope

In scope: vulnerabilities in DomainSpyder itself, for example:

- Code execution, file overwrite or path traversal triggered by a scanned
  target's responses (DNS records, HTTP headers or bodies, banners, WHOIS data)
- Script injection in exported HTML reports
- Problems in the published Docker image, PyPI package or Homebrew formula
- Vulnerable dependencies that DomainSpyder actually exercises

Out of scope:

- Vulnerabilities in the domains or hosts you scanned. Report those to their
  owners.
- Problems in the third-party data sources (crt.sh, AlienVault OTX,
  HackerTarget, RapidDNS, the Wayback Machine). Report those to their operators.
- The fact that DomainSpyder can scan hosts you aren't authorised to test.
  That is how scanners work; see the
  [Disclaimer](https://github.com/KhanAmaan55/DomainSpyder#disclaimer).
