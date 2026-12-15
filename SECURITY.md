# Security Policy

## Security Model

`keylineage` **reads no values, by default**. Its boundary:

1. **No secret values in anything it writes, and none read unless you ask.** Evidence snippets, graph JSON, audit reports, Mermaid diagrams, self-contained HTML pages, naming plans, and cleanup/rotation plans never read, store, log, or emit secret values. Values are read on three commands, and only with `--read-values`: `copies verify` and `copies find` pipe each value from its store's tool into a separate program that prints a keyed digest, and `classify` pipes each value into the same isolated program to emit only a closed-vocabulary shape label (never raw values, prefixes, lengths, or digests). `copies find --show-part` is the one place a part of a value reaches `keylineage` and your terminal: a vendor's public label inside its key, or the last four characters of a value of twenty or more. It is written to no file.
2. **Vendor CLIs hold credentials.** `keylineage` delegates all store and host access to the local vendor CLI you already authenticate with (`gh`, `glab`, `git`, `aws`, `az`, `gcloud`, `vault`, `databricks`, `pc`, `kubectl`). A vendor with no CLI (OpenAI, LangSmith, Datadog) is asked with `curl`, in one fixed request shape that reads no `.curlrc`; `curl` sends an admin key you put in an environment variable (`OPENAI_ADMIN_KEY`, `LANGSMITH_ADMIN_KEY`, Datadog's `DATADOG_ADMIN_API_KEY` and `DATADOG_ADMIN_APP_KEY`), reading it there itself. `keylineage`'s process inherits that variable from your shell but never reads it, and of every program it starts (a plan's, a probe's, a copy comparison's, a fetch's) it passes each only to a rotation plan's `curl` for that vendor. An exported variable reaches every other program your shell starts too, so the docs give it to the one command. During rotation, blind copy comparison (`copies verify`, `copies find`), and opt-in shape classification (`classify --read-values`), secret material flows only through OS pipes between vendor tools and the isolated helper program.
3. **Subprocess isolation invariant.** Only five audited modules (`api.py`, `fetch.py`, `probe.py`, `run.py`, `verify.py`) may invoke subprocesses, enforced by automated tests.
4. **Parser DoS protection.** Tree-sitter C parsers execute on dedicated threads with input-sized stacks and depth-bounded AST traversal; Python AST parsing catches stack/memory exhaustion; YAML and JSON loaders enforce size and nesting limits.
5. **Regular-file I/O hardening.** File reads and writes reject symlinks and special files via `open_regular` / `open_to_write`.

## Supported Versions

| Version | Supported |
|---|---|
| `0.2.x` / `main` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report security issues privately via GitHub Security Advisories on [keylineage/keylineage](https://github.com/keylineage/keylineage/security/advisories/new). Include:

- A description of the vulnerability and its impact (especially any potential secret-value disclosure, command injection, path traversal, or false-dead cleanup risk).
- Minimal reproduction steps or a synthetic test fixture (never real credentials).

We will acknowledge reports within 2 business days and coordinate a fix and disclosure timeline with you.
