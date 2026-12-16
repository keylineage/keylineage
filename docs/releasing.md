# Releasing to PyPI and Homebrew

For maintainers. A release is published by pushing a version tag: the release workflow builds and
tests, publishes to PyPI, and creates the GitHub Release with the distributions and the Homebrew
formula. Copying that formula into the tap is the one step done by hand.

## Once, before the first release

1. **The repository is public.** The README on PyPI, the guides, the CI examples and `uses:` all
   point at `github.com/keylineage/keylineage`.
2. **Private vulnerability reporting** is on (Settings, Advanced Security), since
   [SECURITY.md](https://github.com/keylineage/keylineage/blob/main/SECURITY.md) sends reports there.
3. **Environments.** Create `testpypi` and `pypi` under Settings, Environments. On `pypi`, add a
   required reviewer, so a tag alone does not publish.
4. **Trusted publishers.** On https://test.pypi.org and https://pypi.org, add a pending publisher for
   the project `keylineage`: owner `keylineage`, repository `keylineage`, workflow `release.yml`, and
   the environment of the same name (`testpypi` or `pypi`). No API token is needed. A pending
   publisher does not reserve the name: the first upload does.
5. **The tap.** Create the public repository `keylineage/homebrew-tap`, with a `Formula/` directory.
   `brew install keylineage/tap/keylineage` finds it by that name.

## Prepare a release

1. **Version.** Set `__version__` in `src/keylineage/__init__.py`, and run `uv lock`.
2. **Changelog.** Rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`, dated the day of the tag, and
   add an empty `## [Unreleased]` above it.
3. **Pins.** Set `KEYLINEAGE_REF` in `ci/gitlab/keylineage.gitlab-ci.yml` to `X.Y.Z` (the test suite
   refuses a mismatch), and update the `@vX.Y.Z` and `@X.Y.Z` examples in `ci/github/action.yml`
   and [ci.md](ci.md), and the default in ci.md's table.

## Check it locally

The same gates as the CI workflow's, with the mutation check, which CI does not run in full:

```sh
uv sync --frozen
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run deptry src
uv run pip-audit --skip-editable
uv run pytest --cov                     # must report 100% line and branch coverage
uv run pytest -m integration            # live git/CI integration tests (plus Vault/LocalStack/kind when configured)
uv run python scripts/mutation_check.py --diff origin/main --max-mutants 40
sh scripts/build_docs.sh
```

Then build the distributions outside the checkout, and check them:

```sh
uv build --out-dir ../keylineage-dist
uvx twine check --strict ../keylineage-dist/*
tar -tzf ../keylineage-dist/keylineage-*.tar.gz | sort       # no caches, worktrees, or .venv
unzip -l ../keylineage-dist/keylineage-*.whl                  # the package, its py.typed marker, and no tests
```

Try the formula against that build, in a throwaway tap:

```sh
brew tap-new --no-git local/keylineage-test
python3 scripts/homebrew_formula.py --sdist ../keylineage-dist/keylineage-X.Y.Z.tar.gz \
  --out "$(brew --repository local/keylineage-test)/Formula/keylineage.rb"
brew install --build-from-source local/keylineage-test/keylineage
brew test local/keylineage-test/keylineage
brew uninstall keylineage && brew untap local/keylineage-test
```

## Publish to TestPyPI first

1. Run the **Release** workflow by hand (`workflow_dispatch`) with `target: testpypi`.
2. In a new, empty directory, take only keylineage from TestPyPI, and its dependencies from PyPI.
   Never give TestPyPI to the install itself: anyone can upload a package there under a dependency's
   name.

   ```sh
   uvx --python '>=3.11' pip download --no-deps --only-binary=:all: \
     --index-url https://test.pypi.org/simple/ --dest . keylineage==X.Y.Z
   uv venv --python '>=3.11' env
   uv pip install --python env/bin/python ./keylineage-X.Y.Z-py3-none-any.whl
   env/bin/keylineage --version
   ```

## Publish

Publishing is outward-facing and cannot be undone for a given version. Confirm the version, the
changelog and the TestPyPI install first.

1. Tag the release commit, on `main`, and push the tag:

   ```sh
   git tag -a vX.Y.Z -m "keylineage X.Y.Z"
   git push origin vX.Y.Z
   ```

   The workflow publishes to PyPI, with attestations, then creates the GitHub Release with the
   distributions and `keylineage.rb` attached.
2. Check the project page on PyPI renders the README, and a clean install:
   `uv tool install keylineage==X.Y.Z` and `keylineage --version`.
3. Put the formula in the tap, from a checkout of `keylineage/homebrew-tap`:

   ```sh
   gh release download vX.Y.Z -R keylineage/keylineage -p keylineage.rb -O Formula/keylineage.rb --clobber
   git add Formula/keylineage.rb && git commit -m "keylineage X.Y.Z" && git push
   brew update && brew install keylineage/tap/keylineage && brew test keylineage/tap/keylineage
   ```

## After a release

- A fix that needs a new version gets a new version. A PyPI version cannot be replaced, only
  superseded, so a bad release is answered with `X.Y.(Z+1)`, not an edit.
- Keep [CHANGELOG.md](https://github.com/keylineage/keylineage/blob/main/CHANGELOG.md) current in each
  change, so the next release's notes write themselves.
