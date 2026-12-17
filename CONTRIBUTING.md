# Contributing to keylineage

## Development Setup

`keylineage` uses Python **3.11 or later** and [`uv`](https://docs.astral.sh/uv/) for dependency management.

```sh
git clone https://github.com/keylineage/keylineage.git
cd keylineage
uv sync
uv run pre-commit install
```

## Contributor License Agreement

Before a pull request can be merged, its author must agree to the [Contributor License Agreement](CLA.md). The agreement lets Token Keep LLC distribute your contribution under the Project's license and under other terms. You keep the copyright in your work.
To sign, post this as a comment on your first pull request, with your full legal name:

```text
I have read the keylineage Contributor License Agreement (CLA.md, version 1.0) and I agree to it.
Name: YOUR FULL LEGAL NAME
```

If your employer or another company holds the rights in your work, someone with authority to bind it posts this instead:

```text
I have authority to bind COMPANY NAME. It has read the keylineage Contributor License Agreement
(CLA.md, version 1.0) and agrees to it, for contributions by these GitHub accounts: ACCOUNTS.
Name and title: YOUR FULL LEGAL NAME, TITLE
```

One signature covers your later pull requests. A maintainer checks for it before merging.

## Quality Gates

Every pull request must satisfy all of the following gates:

1. **Lint, formatting, static types & supply-chain hygiene** (`scripts/mutation_check.py` is intentionally omitted):
   ```sh
   uv run ruff check .
   uv run ruff format --check .
   uv run mypy
   uv run deptry src
   uv run pip-audit --skip-editable
   ```
2. **100.00% line and branch coverage** across `src/keylineage/`:
   ```sh
   uv run pytest --cov --cov-report=term-missing
   ```
3. **Mutation testing:** Every guarantee has a deliberate bug in `scripts/mutation_check.py`. Ensure all mutation targets match uniquely and new guarantees have caught mutations:
   ```sh
   uv run python scripts/mutation_check.py <keyword>
   ```
4. **Symbolic execution & runtime contracts:** Pure functions enforce preconditions, postconditions, and invariants at runtime via `icontract` (`@require`, `@ensure`, `@invariant`), verified symbolically with CrossHair (Z3) and paired with `hypothesis-crosshair` (`backend="crosshair"`):
   ```sh
   uv run python scripts/crosshair_check.py --report-all
   ```
5. **Zero secret values:** Never store, echo, or include literal secret values in graphs, evidence, diffs, HTML UI, plans, or error messages.
6. **5-subprocess-module boundary:** Only `api.py`, `fetch.py`, `probe.py`, `run.py`, and `verify.py` may reference `subprocess` (enforced by `tests/test_remote_api.py`).
7. **Determinism:** Identical repository trees must produce byte-identical graph JSON, audit text, HTML output, and naming plans, wherever the tree is checked out (`tests/test_properties_naming_plan.py` checks the plans).
8. **File I/O hardening:** Use `open_regular` and `open_to_write` from `keylineage.model` for user-supplied file paths.

## Documentation

The guides for users are in `docs/` and indexed by [`docs/README.md`](docs/README.md). The README is
the PyPI page, so it stays short and links with absolute URLs.

The documentation site is built with [Zensical](https://zensical.org/) from the same files. The
command reference is generated from the parser first, into `docs/cli/` (gitignored):

```sh
sh scripts/build_docs.sh                          # generate the reference, then build with no warning allowed
uv run --group docs zensical serve                # preview while you write
```

A change that alters a command, a flag, an output line or a reader updates, in the same pull request:

- the guide a user would look in for it (install, quick start, probes, CI, configuration, security,
  troubleshooting);
- `CHANGELOG.md`, under `[Unreleased]`.

Releasing is covered in [`docs/releasing.md`](docs/releasing.md).

## Packaging Verification

Build and inspect the wheel and source distribution locally before releasing:

```sh
uv build --out-dir ../keylineage-dist
```

Inspect the wheel and source distribution to verify no local caches or worktrees are packaged and that `keylineage --version` works from an isolated environment. The full checklist is in [`docs/releasing.md`](docs/releasing.md).
