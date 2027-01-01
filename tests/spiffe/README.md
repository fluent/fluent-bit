# SPIFFE TLS end-to-end test

`run.sh` checks the `tls.spiffe.*` options against a real SPIFFE provider. It
is run by the `spiffe-tls-tests` GitHub workflow and refuses to run anywhere
else: it installs packages and system services on the machine.

What it sets up:

- SPIRE server, SPIRE controller manager, SPIRE agent and spiffefs from the
  deb packages of the spire-examples repository, with trust domain
  `example.org`.
- spiffefs mounted on `/run/spiffefs`. It serves each process the credential
  folder of its own identity, so every Fluent Bit below reads the same path.
- One systemd unit per workload. The SPIRE entries in `manifests/` select
  workloads by unit name:

| Unit | SPIFFE ID |
| --- | --- |
| `flb-receiver.service` | `spiffe://example.org/fluent-bit/receiver` |
| `flb-sender-a.service` | `spiffe://example.org/fluent-bit/sender/a` |
| `flb-sender-b.service` | `spiffe://example.org/fluent-bit/sender/b` |
| `flb-intruder.service` | `spiffe://example.org/fluent-bit/sender-evil` |

The receiver is a `forward` input which accepts the SPIFFE ID prefix
`spiffe://example.org/fluent-bit/sender`. Every sender is a `forward` output
which only accepts the SPIFFE ID of the receiver.

What it asserts:

1. Records of sender a and sender b reach the receiver.
2. The intruder is rejected and none of its records arrive.
3. The SVIDs are short lived. After a rotation the receiver and a sender have
   reloaded their credentials from the mount and records keep arriving.
