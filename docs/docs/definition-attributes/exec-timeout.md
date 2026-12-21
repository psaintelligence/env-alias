# exec_timeout

The `exec_timeout` definition-attribute sets a positive per-definition timeout (in seconds) for an
`exec` command, overriding the default 60-second limit.

## Constraints

* Must be a positive number (`> 0`).
* Can only be used alongside `exec` (string or argv-list form).

## Example

```yaml
env-alias:
  SHORT_LIVED_TOKEN:
    exec: ["vault", "read", "-field=token", "secret/data/app"]
    exec_timeout: 10
```
