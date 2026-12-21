# default

The `default` definition-attribute supplies a fallback value when resolving a definition fails with an
`EnvAliasException` (for example, a missing key in a JSON/YAML/TOML/dotenv/INI source, a missing local
file, an unset `env:` reference, or a failing `exec` command).

Security policy errors such as `--no-exec` are **never** bypassed by `default`.

## Behaviour

* Accepts a literal string, an unquoted YAML scalar (`int`, `float`, `bool`, coerced to `str`), or a
  whole-value `env:NAME` reference.
* When triggered, Env Alias logs a warning to STDERR and uses the fallback value (also making it
  available to later definitions via `env:` and `template`).
* Pair with `optional: true` if the `default: "env:NAME"` fallback itself may be unset.

## Example

```yaml
env-alias:
  LOG_LEVEL:
    source: "~/.config/app/config.yaml"
    selector: "logging.level"
    default: "info"

  API_PORT:
    source: ".env.local"
    selector: "API_PORT"
    default: 8080
```
