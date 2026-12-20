# Security policy

Symbolon is **pre-release**: phases 0–4 are implemented and tested, but nothing has been externally reviewed or
audited, and releases are early (v0.x). Do not store real secrets in it.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/WayneNani/symbolon/security/advisories/new) for this repository.
Do not open public issues for security problems. You will get an acknowledgement within 7 days.

In scope: the specification in `spec/`, all code in this repository, the build and release pipeline, and the update
channel (`spec/16-updates.md`: the signed update metadata, `SHA256SUMS` and its signatures, the signing keys).
The threat model is in [spec/00-threat-model.md](spec/00-threat-model.md) (a readable German version:
[docs/bedrohungsmodell.md](docs/bedrohungsmodell.md)); a report that a malicious server can break
any goal G1–G10 is in scope and especially welcome. So is a way to make a client install something the release
keys did not sign (`spec/16` U1–U7).

Please include what is needed to reproduce it (version or commit, platform, steps) and, if you can, which goal of
the threat model it breaks. Test only against your own installation, never against servers you do not run.

## How a report is handled

Symbolon has one maintainer, so these are targets, not guarantees.

1. **Acknowledgement** within 7 days, in the private advisory.
2. **Assessment** within 14 days: whether it is a vulnerability, which goals of the threat model it breaks, and a
   severity (CVSS 3.1 in the advisory). You see the assessment in the advisory and can disagree there.
3. **Fix** in the advisory's temporary private fork, with a test that fails without it. The usual gates (CI,
   coverage, MC/DC, mutation tests) apply to the fix as to any change; it is not merged to `main` before the
   advisory is published, unless the problem is already public.
4. **Release** through the normal signed channel (`docs/release.md`): the fix ships as a release signed offline
   with the hardware keys and listed in the update metadata, so every client with automatic updates receives it.
   The release notes name the advisory.
5. **Publication** of the GitHub Security Advisory with a CVE (requested through GitHub) together with the release,
   crediting you unless you ask not to be named.

**Disclosure deadline:** 90 days from the report, or earlier once a fixed release is published. If a fix needs
longer, we agree on a date with you in the advisory. If a vulnerability is exploited in the wild or published
elsewhere, the advisory is published as soon as there is a fix or a workaround, whichever comes first.

### When the release channel itself is affected

If the update channel or a signing key is compromised (`spec/16` §8, and §10.7 for the post-quantum keys), the
advisory also says which key, since when, and what users must check:

- **Online key** (the CI): a new root version with a new online key; clients recover by themselves once they reach
  the mirror (`spec/16` §8).
- **Targets or release key:** a new root version without that key, and a new release signed with its successor.
  The advisory lists the releases signed with the compromised key; operators check a release with
  `symbolon-tuf verify-release` against a root from an independent source (`docs/release.md`).
- **Root keys or the root password:** handled as in `spec/16` §8; if clients can no longer be reached through the
  channel, the advisory says how to reinstall and how to verify the new program before running it.

Advisories and fixed releases go out through GitHub and the signed channel, never through a channel that asks users
to install something only it vouches for.

## Supported versions

Only the latest release receives security fixes. Before 1.0 there are no backports: update to the newest version
(clients with automatic updates do so by themselves).
