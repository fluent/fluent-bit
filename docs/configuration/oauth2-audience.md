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
