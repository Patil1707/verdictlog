# Security policy

## Supported versions

Verdictlog is pre-1.0. Security fixes go into the latest release on `main` only.

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please report vulnerabilities privately, not in public issues: use GitHub's
"Report a vulnerability" button on the Security tab of this repository.

Include what you found, how to reproduce it, and its impact. You'll get an
acknowledgement within 5 business days.

## Audit status

Verdictlog is version 0.1 and has not had an independent security audit yet.

In December 2026 the maintainer ran an internal review: attack testing against a running
server and a line-by-line code review. It found no way in, no cross-customer access and no
undetected tampering, and it found and fixed these issues:

- the browser verifier treated an unknown key as "can't check" instead of a failure;
- the command-line verifier didn't confirm which org and stream it was checking, and couldn't detect a shortened log;
- the v2 review rules could be satisfied by a signed "approve" on a case finalized as "deny";
- an ordinary write key could permanently break verification (a review signed by an unenrolled key) or the report (an impossible date);
- anyone could plant false fork or rollback evidence in a witness, and the ledger stored witness replies without checking them;
- personal data was refused only in reference fields;
- signing keys were readable by other users on Linux, and some malformed inputs caused server errors instead of 422s;
- validation errors echoed the submitted request back, including personal data sent by mistake;
- the in-console verifier described itself as independent of the server it was loaded from (it is now labelled a quick check, and the standalone verify page and command-line verifier do the independent check).

Each fix has a regression test in `tests/test_security.py`. This was not an independent audit.
