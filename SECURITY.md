# Security policy

Symbolon is **pre-release**: phases 0–4 are implemented and tested, but nothing has been externally reviewed or
audited and there is no signed release yet. Do not store real secrets in it.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/WayneNani/symbolon/security/advisories/new) for this repository.
Do not open public issues for security problems. You will get an acknowledgement within 7 days.

In scope: the specification in `spec/`, all code in this repository, the build and release pipeline.
The threat model is in [spec/00-threat-model.md](spec/00-threat-model.md) (a readable German version:
[docs/bedrohungsmodell.md](docs/bedrohungsmodell.md)); a report that a malicious server can break
any goal G1–G10 is in scope and especially welcome.

## Supported versions

None yet. Security fixes will apply to the latest release once releases exist.
