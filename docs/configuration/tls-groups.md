# TLS key exchange groups

Set `tls.groups` on an input or output to choose the groups its TLS listener accepts
or its TLS client offers. Omit the option to keep the linked library's defaults.
An empty value, including an empty environment variable expansion, fails configuration.

Fluent Bit passes the expanded string directly to OpenSSL's
[`SSL_CTX_set1_groups_list`](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/).
Separate group names with a colon, as in `P-256:P-384`. An unknown required name
anywhere in the list stops plugin initialization. The error includes the list and the library
version. OpenSSL interprets its own list syntax, including optional names prefixed
with `?` on versions that support them.

## Require post-quantum key exchange

For built-in ML-KEM support, use Fluent Bit linked against **OpenSSL 3.5 or later**.
Both peers must support the selected group. Installing a newer `openssl` command
alone does not change which groups Fluent Bit can use.

Set `tls.min_version` to `TLSv1.3` and list only the groups you want to require.
A TLS 1.2 client can otherwise connect with a static RSA cipher that uses no group.
The following listener requires the hybrid group `X25519MLKEM768`. To require pure
ML-KEM, replace it with `MLKEM1024`.

```yaml
pipeline:
  inputs:
    - name: http
      port: 9880
      tls: on
      tls.crt_file: /etc/fluent-bit/server.crt
      tls.key_file: /etc/fluent-bit/server.key
      tls.min_version: TLSv1.3
      tls.groups: X25519MLKEM768
```

For an output that can also send to classical peers, include `X25519` as a fallback.
This example uses the classic configuration format.

```ini
[OUTPUT]
    Name             http
    Match            *
    Host             collector.example.com
    Port             443
    tls              On
    tls.min_version  TLSv1.3
    tls.groups       X25519MLKEM768:X25519
```

On older OpenSSL versions, choose supported classical groups.
On OpenSSL 3.0 and later, set `log_level` to `debug` and look for `negotiated group`
after a handshake that selects a group. Certificate reloads retain the configured list.

## Which connections use the setting?

The option applies to the TLS context of each input or output instance. Examples include
HTTP, Forward, TCP, Syslog and OpenTelemetry. The Syslog output also applies the list
when it creates a context for `mode tls` or `mode dtls`. ML-KEM requires TLS 1.3.

Some plugins make several connections. The following paths use separate contexts
or another TLS implementation and **do not inherit** the instance's `tls.groups`.

- The HTTPS connection to a proxy has its own settings. The connection through the
  proxy to the destination can still use the instance's groups.
- Forward and Elasticsearch use separate contexts for upstream HA nodes. Their
  direct connections use the instance settings.
- Azure Kusto creates separate connections to the blob and queue URLs returned by
  resource discovery. Its initial ingestion connection uses the instance settings.
- Azure Blob uses a separate client for `configuration_endpoint_url`. Its ordinary
  data connections use the instance settings.
- OAuth 2.0 token and JWKS retrieval, AWS credentials and STS, Kafka MSK IAM, and
  Google and AWS token requests from BigQuery and GCS use their own clients.
  This includes AWS signing credentials for HTTP, OpenTelemetry, Prometheus remote
  write, Elasticsearch and OpenSearch. Their direct data connections can still use
  the instance settings.
- S3, Kinesis Streams, Firehose and CloudWatch Logs create their own data clients.
- The Kubernetes filter's API server, kubelet and AWS pod association connections,
  the Kubernetes Events input and the Nightfall filter create their own clients.
- Kafka broker connections use librdkafka for both input and output. The Kafka
  output's schema registry client uses the instance context. PostgreSQL uses libpq.
  In browser WebAssembly builds the browser controls HTTPS.
