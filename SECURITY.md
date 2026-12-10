# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 2.x     | Yes       |
| 1.x     | No        |

## Reporting a Vulnerability

Please report any vulnerability by email to **contact@ia-solution.fr**.
Do not open a public issue before the problem is fixed.

- Acknowledgement within **72 hours**.
- First assessment within **7 days**; a fix or action plan is
  communicated within **30 days** depending on severity.
- Coordinated disclosure: we publish an advisory once the fix is out
  and credit the reporter if desired.

## Scope

This package performs **no network access**: any network input or output
is a security defect to report. Also in scope are verification divergence
between implementations, acceptance of an invalid signature, improper
rejection of a valid signature, and any weakness in the publication chain
(provenance, trusted publishing).
