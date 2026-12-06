# Security policy

`sceau` is a prototype. It has not had an independent audit. Do not use it for data whose disclosure or loss would matter.

The private key is stored in the clear. That is a known gap, described in the [threat model](docs/threat-model.md). [Design](docs/design.md) lists, field by field, which modifications the container rejects and which attacks succeed without breaking a primitive.

To report a vulnerability, open a private security advisory on the repository. If private advisories are not enabled, open an issue.
