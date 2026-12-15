# Upgrading OAuth2 JWT validation on HTTP and OpenTelemetry inputs

Before this change, an input could start with the following OAuth2 settings
and accept a token issued for another service.

```yaml
oauth2.validate: true
oauth2.issuer: https://issuer.example
oauth2.jwks_url: https://issuer.example/keys
```

After upgrading, that configuration fails at startup. Add the audience your
issuer assigns to this input. For example, if the identifier is
`telemetry-ingest`, add this setting to the same input.

```yaml
oauth2.allowed_audience: telemetry-ingest
```

The token's `aud` string or one of its array entries must match this value.
To explicitly retain the previous behavior, set `oauth2.allow_any_audience: true`
and omit `oauth2.allowed_audience`. This logs a startup warning and permits
tokens intended for other services if they pass the remaining JWT checks.

## OAuth2 settings without `oauth2.validate`

The `oauth2.*` settings of an input only apply when `oauth2.validate` is
enabled. Before this change, the following input started and accepted requests
without a token, because validation was never turned on.

```yaml
oauth2.issuer: https://issuer.example
oauth2.jwks_url: https://issuer.example/keys
oauth2.allowed_audience: telemetry-ingest
```

After upgrading, that configuration fails at startup and the error names the
first setting found. To validate tokens, enable the validation in the same
input.

```yaml
oauth2.validate: true
```

To keep accepting requests without a token, remove the `oauth2.*` settings, or
set `oauth2.validate: false` explicitly. With an explicit `false` the input
starts and logs a warning saying the other settings are not applied.

## Verifying the JWKS endpoint

Use HTTPS for `oauth2.jwks_url` on both inputs. For backward compatibility,
existing HTTP endpoints still work without any configuration changes.
With validation enabled, Fluent Bit warns during configuration checks
(including startup, dry-run and reload) and on every HTTP key fetch,
including retries. Cache hits do not produce additional warnings.

HTTP cannot authenticate the JWKS server. Someone who can modify the
response can replace the signing keys and cause the input to trust forged
tokens. TLS on the input listener does not protect the outbound key request.
Unsupported URL schemes fail configuration checks even with an explicit port.
An omitted or empty port uses the scheme default (443 for HTTPS, 80 for HTTP).
Use `--dry-run` to check the URL, CA settings, and thumbprint without
contacting the issuer. If these checks fail during a hot reload, the
current pipeline keeps running.

Replace an existing setting such as `oauth2.jwks_url: http://idp.example/keys`
with the issuer's HTTPS endpoint. For an issuer using a private CA, configure
the trust bundle on the input.

```yaml
oauth2.validate: true
oauth2.issuer: https://idp.example
oauth2.allowed_audience: telemetry-ingest
oauth2.jwks_url: https://idp.example/keys
oauth2.jwks_ca_file: /etc/fluent-bit/idp-ca.pem
```

For HTTPS, the client always verifies the certificate chain and the host
in the URL. It never falls back to HTTP if verification fails.
Use either `oauth2.jwks_ca_file` for a PEM bundle or `oauth2.jwks_ca_path`
for an OpenSSL hashed certificate directory. With neither setting, the
client uses the first nonempty value of `SSL_CERT_FILE` or `SSL_CERT_DIR`,
then defaults to the system trust store if both are unset. If the selected
CA directory is missing or points to a regular file, configuration checks
fail. The client reloads system roots on each fetch. A configured trust
source replaces the system defaults for this connection.

Optionally set `oauth2.jwks_key_thumbprint` to the unpadded base64url SHA-256
JWK thumbprint of one trusted RSA signing key (RFC 7638). Obtain it through
an independent trusted channel. Only that key can authenticate tokens, even
if another key has the same `kid`. Update the pin when the issuer rotates
the key. Omit it to follow key rotation at the verified endpoint.

### Refresh and availability

The first token requiring a key triggers a fetch. After
`oauth2.jwks_refresh_interval` seconds (default 300), the next such token
triggers a refresh. One HTTP worker per input fetches keys at a time.
Other workers that need keys wait up to `oauth2.jwks_response_timeout` for
that fetch unless they can use cached keys immediately. Other inputs
continue running.
Failed refreshes are retried at most once per second when requests arrive.

By default a request fails authentication if no fresh key set is available.
Set `oauth2.jwks_max_stale` to a duration such as `30s` to continue using
the previous set during a refresh or after a network or parsing failure.
Use a nonnegative whole number of seconds or an integer with a single
`s`, `m`, `h`, or `d` suffix. Fractional values, milliseconds such as
`500ms`, and durations over 2,147,483,647 seconds fail configuration checks.
The duration starts when the previous set expires. Retries never extend it.
This can delay enforcement of revocations, so leave the default of `0` when
immediate expiry is required. A successful refresh replaces the entire set,
including when the issuer returns an empty key list.
