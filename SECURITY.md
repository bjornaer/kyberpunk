# Security policy

Kyberpunk is **pre-audit**. Do not rely on the library to protect production data
until the external audit planned before v1.0 is complete and published.
What that audit covers: [docs/audit-scope.md](docs/audit-scope.md).

## Reporting a vulnerability

Report privately through GitHub:
[Report a vulnerability](https://github.com/bjornaer/kyberpunk/security/advisories/new)
(Security tab, "Report a vulnerability"). Please do not open a public issue.

Include what you found, how to reproduce it, and the affected version or commit.

## What happens next

- We acknowledge your report within 7 days.
- We aim to ship a fix within 90 days of the report.
- We disclose publicly 90 days after the report, or earlier once a fix is
  released, whichever comes first. If a fix needs longer, we agree a new date
  with you before the 90 days run out.
- We credit you in the advisory unless you ask us not to.

## Scope

In scope: the `kyberpunk` library (composition, encodings, key handling), its
Python bindings, and the `kyberpunk` scanner (parsers, anything that could
make it execute or exfiltrate data, or miss findings in a way an attacker can
force).

Bugs in the cryptographic primitives belong to the backend we use
([AWS-LC](https://github.com/aws/aws-lc/security/policy)); tell us too, so we
can pin a fixed version.
