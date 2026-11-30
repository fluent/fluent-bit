# SPIFFE for TLS

Fluent Bit can take the certificate, private key and trust bundles of a TLS
connection from a SPIFFE credential folder, as defined by the SPIFFE
Filesystem Delivery specification, and it can restrict the SPIFFE IDs a peer
is allowed to present. These options are available wherever the common `tls.*`
options are: input plugins, output plugins and the nodes of an upstream file.

| Option | Description |
| --- | --- |
| `tls.spiffe.fd_path` | Path of the SPIFFE Filesystem Delivery credential folder. |
| `tls.spiffe.allowed_ids` | Comma separated list of SPIFFE IDs. The peer must present one of them. |
| `tls.spiffe.allowed_id_prefixes` | Comma separated list of SPIFFE ID prefixes. The peer must present an ID below one of them. |

## Credential folder

`tls.spiffe.fd_path` names a folder with this content:

- `credential-bundle.private-key.x509.pem`: a PKCS#8 `PRIVATE KEY` block
  followed by the X.509-SVID and its intermediate certificates.
- `<trust-domain>.spiffe-trust-bundle.x509.pem`: the trust anchors of one
  trust domain. There is one file for the trust domain of the workload and
  one for each federated trust domain.

Anything else in the folder is ignored. The folder replaces `tls.ca_file`,
`tls.ca_path`, `tls.crt_file`, `tls.key_file` and `tls.key_passwd`; setting
any of them together with `tls.spiffe.fd_path` is a configuration error.

A peer certificate is verified against the bundle of its own trust domain
only. The trust domain is taken from the SPIFFE ID in the URI SAN of the
certificate, which must be the only URI SAN. Bundles are never merged, so a
federated trust domain cannot issue an identity of another trust domain. A
peer whose trust domain has no bundle file, or an empty one, is rejected.

The peer certificate must be an X.509-SVID of a workload. A SPIFFE ID with no
path, such as `spiffe://example.org`, is rejected, and so is a signing
certificate: one with the CA flag or with the `keyCertSign` or `cRLSign` key
usage. The same applies when `tls.spiffe.allowed_ids` or
`tls.spiffe.allowed_id_prefixes` are used without `tls.spiffe.fd_path`.

None of the three options accepts an empty value. If one is set from a
variable which expands to nothing, Fluent Bit reports a configuration error
instead of starting without it.

`tls.verify_hostname` stays off by default, since an X.509-SVID usually has
no DNS name. Use `tls.spiffe.allowed_ids` and
`tls.spiffe.allowed_id_prefixes` to choose the peers to trust.

An input plugin with `tls.spiffe.fd_path` alone does not ask its clients for a
certificate, as with the regular certificate options. Set
`tls.verify_client_cert on` to require one. The two allowed ID options do
that by themselves.

## Rotation

Rotated credentials and trust bundles are picked up without a restart. The
folder is checked before a new TLS session is created, at most once every 5
seconds. Established connections keep the credentials they were created with.

- New, changed or removed trust bundle files take effect on the next check.
  Removing a bundle file or emptying it stops trusting that trust domain.
- A trust bundle which cannot be parsed stops trusting that trust domain
  until the file is fixed. The other trust domains are not affected.
- If the folder, the credential bundle or a trust bundle cannot be read, or
  the credential bundle cannot be parsed, the last loaded credentials and
  trust bundles stay in use and the folder is read again on the next check.
- An empty credential bundle is a redaction: new TLS sessions fail until a
  credential is delivered again.

The folder must hold a valid credential bundle when Fluent Bit starts.

## Allowed SPIFFE IDs

`tls.spiffe.allowed_ids` lists the SPIFFE IDs accepted from the peer. The
comparison is exact: there are no wildcards and a trust domain alone does not
match the identities under it.

`tls.spiffe.allowed_id_prefixes` accepts groups of identities, for example
every sender of one receiver. Each entry is written as a SPIFFE ID and matches
the IDs below it: the entry followed by `/` and one or more path segments.

| Prefix | Matches | Does not match |
| --- | --- | --- |
| `spiffe://example.org/logging/sender` | `spiffe://example.org/logging/sender/a`, `spiffe://example.org/logging/sender/a/b` | `spiffe://example.org/logging/sender`, `spiffe://example.org/logging/sender-2` |
| `spiffe://example.org` | every ID of the trust domain with a path | `spiffe://example.org`, `spiffe://example.org.evil/a` |

When both options are set, a peer is accepted if it matches either one.
Without them, any identity which verifies against its trust bundle is
accepted.

The options require `tls.verify on`. On an input plugin they also require the
client to send a certificate, as `tls.verify_client_cert on` does.

Each list is a single comma separated value. Setting one of these options
more than once, or writing it as a YAML sequence with more than one entry, is
a configuration error.

They can be used without `tls.spiffe.fd_path`. The peer certificate is then
verified with `tls.ca_file` or `tls.ca_path` as usual and its SPIFFE ID is
checked afterwards.

## Examples

A `forward` input which accepts every sender below one path:

```yaml
pipeline:
  inputs:
    - name: forward
      listen: 0.0.0.0
      port: 24224
      tls: on
      tls.spiffe.fd_path: /run/spiffe/credentials
      tls.spiffe.allowed_id_prefixes: spiffe://example.org/ns/logging/sender
```

A `forward` input which only accepts two workloads:

```yaml
pipeline:
  inputs:
    - name: forward
      listen: 0.0.0.0
      port: 24224
      tls: on
      tls.spiffe.fd_path: /run/spiffe/credentials
      tls.spiffe.allowed_ids: spiffe://example.org/ns/logging/sa/agent, spiffe://partner.example/collector
```

A `forward` output which presents its SVID and checks the identity of the
aggregator:

```yaml
pipeline:
  outputs:
    - name: forward
      match: '*'
      host: aggregator.example.org
      port: 24224
      tls: on
      tls.spiffe.fd_path: /run/spiffe/credentials
      tls.spiffe.allowed_ids: spiffe://example.org/ns/logging/sa/aggregator
```

A node of an upstream file:

```text
[NODE]
    name                   node-1
    host                   10.0.0.10
    port                   24224
    tls                    on
    tls.spiffe.fd_path     /run/spiffe/credentials
    tls.spiffe.allowed_ids spiffe://example.org/ns/logging/sa/aggregator
```

## Testing

The unit and runtime tests use static credential folders, see
`tests/runtime/data/tls/spiffe/generate.sh`. The `spiffe-tls-tests` GitHub
workflow runs `tests/spiffe/run.sh`, which sends records between Fluent Bit
instances whose identities are issued by SPIRE and delivered by spiffefs, and
waits for a credential rotation.

## Scope

Plugins which build their own TLS contexts do not use these options. That
covers the Kubernetes filter and events input, the Nightfall filter, the
Kafka plugins, HTTPS proxy connections (`tls.proxy.*`) and the internal
clients for cloud credentials and OAuth2.

The feature requires OpenSSL 1.1.0 or later.
