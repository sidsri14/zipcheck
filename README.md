# zipcheck

Audit archive-extraction code for the shapes behind zip slip: blanket
`extractall()`, tar `extractall` without `filter=`, archive member names
joined into paths, archives taken from request input,
`shutil.unpack_archive`, symlink members, parent-directory payloads,
and self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/zipcheck.js check <file>
node bin/zipcheck.js check <file> --json --fail-on-high
node bin/zipcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| W001 | high | `.extractall(` in a file with no containment vocabulary (`startswith(`, `resolve(`, `commonpath`, `is_relative_to`, `realpath`) |
| W002 | high | tar file with `.extractall(` and no `filter=` |
| W003 | high | `join(`/`resolve(` on `.filename`, `namelist()`, `getnames()`, `getmembers()` |
| W004 | high | `ZipFile(`/`tarfile.open(`/`unzip(`/`extract(` on a line mentioning req/request/params/query/body/upload |
| W005 | medium | `shutil.unpack_archive(` |
| W006 | medium | `symlink(` with a member/info/filename argument |
| W007 | low | `"../../` payload string in the file |
| W008 | low | file declares itself an example |

`#`/`//`/`/*` comments and `zipcheck:ignore` exempt line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/zipcheck.js check examples/sloppy.js
score=88 high=1 medium=0 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (contained
per-entry extraction stays silent, commented lines stay silent),
multi-finding aggregation, scoring and formatting.

## Limits

- Reads text with line-scoped regexes — no archive is opened, nothing
  is extracted, nothing is written.
- Cannot track data flow across assignments, or what a hardened
  extractor or sandbox already applies upstream.
- A clean report means no obvious zip-slip shape, not "extraction is
  safe".

## License

MIT
