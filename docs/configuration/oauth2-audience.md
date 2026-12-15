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
