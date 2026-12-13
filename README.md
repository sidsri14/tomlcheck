# tomlcheck

Audit TOML text for the shapes that silently override, leak, or
overexpose: duplicate keys (last-wins), real passwords in values,
wildcard dependency versions, path dependencies escaping the repo,
services bound to `0.0.0.0`, absolute Windows paths, unlicensed project
tables, and self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/tomlcheck.js check <file>
node bin/tomlcheck.js check <file> --json --fail-on-high
node bin/tomlcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| T001 | high | same `key =` twice (last one wins) |
| T002 | high | `password`/`secret`/`token`/`api_key` with a real-looking value |
| T003 | medium | dependency pinned to `"*"` |
| T004 | medium | `path = "../..."` escaping the repo |
| T005 | medium | `host = "0.0.0.0"` |
| T006 | low | `C:\...` absolute Windows path |
| T007 | low | `[project]` table with no `license` key |
| T008 | low | file declares itself an example |

`#` comments, `tomlcheck:ignore`, and placeholder values (`changeme`,
`<key>`, `xxxx`) exempt the matching rules. Table headers reset nothing —
duplicate detection is intentionally naive: same key twice anywhere is
worth a look.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/tomlcheck.js check examples/sloppy.toml
score=83 high=1 medium=1 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (tidy project
tables stay silent, commented lines stay silent, placeholders stay
silent), multi-finding aggregation, scoring and formatting.

## Limits

- Reads text with line-scoped regexes — no TOML is parsed into live
  objects, no dependency is resolved, nothing is executed.
- Cannot know what a schema validator, lockfile, or hardened loader
  already enforces upstream.
- A clean report means no obvious TOML hazard, not "safe to deploy".

## License

MIT
