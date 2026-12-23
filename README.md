# jiset

Small JavaScript command that audits AI tool config files for leaked API keys, tokens and passwords.

jiset - audit AI tool configs for leaked secrets, in JavaScript

## Motivation

It is easy to assume this is solved. AI coding assistants and agent tools keep configuration in project files and hidden folders: server definitions, settings and instruction documents. Setting up an integration often means pasting an API key, access token or database address straight into one of them. Because these files look like harmless settings, they get committed, shared with teammates or left readable to other accounts on the machine. People rarely reopen them, and a general search for the word key misses tokens with their own formats or passwords embedded in connection strings. A leaked key may then be used by someone else before anyone notices.

## Running it

```sh
node aiaudit.mjs sample
```

It takes folders or files and lists suspected secrets by file and line, showing only a short redacted preview.

## What it catches

- Looks in MCP settings, agent instruction files and AI tool folders such as .claude and .cursor.
- Recognises known API key formats, private key blocks, bearer headers and passwords inside URLs.
- Matches are never printed in full; only the first few characters and length are shown.
- Only reads files, and notes when a file with findings is readable by other users.

## Getting it

```sh
git clone https://github.com/gomyx/jiset
```

Single file, standard library only. Works on Node 20 or newer.

## Flags

| Option | Effect |
|---|---|
| `--json` | JSON output |

## Known gaps

- Detection is pattern-based, so it can miss secrets or over-report.
- Git history is not searched, and files over 2 MB are skipped.

## Helping out

If it mis-reports something, attach the input; that is all I need.

## Sample output

```
.cursor/mcp.json:1  bearer-header  EXAM...(29 chars)  [readable by other users]
.mcp.json:5  assigned-secret  EXAM...(26 chars)  [readable by other users]
.mcp.json:6  url-password  nota...(12 chars)  [readable by other users]
3 finding(s) in 2 config file(s)
```

## Tests

The sample input is the fixture, with an expected report under tests/; the runner diffs them exactly. A fixed bug gets a new fixture.

## Choices made

Flags only, no config file. Output is ordered and reproducible.

## Questions

**Why one file?**
So it can be vendored into a repo and reviewed in a few minutes.

**Why not use a bigger library?**
Use one if you already depend on it. This is for scripts and CI jobs where a single file is easier to audit.

**Does it work in pipelines?**
That is the main use. Check the exit code, or parse the output.

## History

- v0.1.0: initial release.

## Scope

jiset only handles this one job. Anything outside that, such as converting formats or fixing unrelated problems, is left to other tools so the output stays small and predictable.
