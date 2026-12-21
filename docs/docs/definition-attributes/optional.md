# optional

The `optional` definition-attribute is a boolean (default `false`). When `true`, Env Alias logs a
warning to STDERR and skips the definition instead of aborting the entire run if resolution fails (for
example, a missing local file, absent key, unset `env:` reference, or failing `exec` command).

Security policy errors such as `--no-exec` are **never** bypassed by `optional: true`.

## Behaviour

* Accepts `true`/`yes` and `false`/`no`.
* If both `default` and `optional: true` are set, `default` is used first; if `default` is an unset
  `env:NAME` reference, the definition is skipped with a warning.
* When skipped, the variable is not exported and is not added to `values_generated` for later
  definitions.

## Example

```yaml
env-alias:
  SENTRY_DSN:
    source: "~/.config/app/secrets.enc.yaml"
    sops: true
    selector: "monitoring.sentry_dsn"
    optional: true
```
