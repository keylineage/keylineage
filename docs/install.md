# Installing keylineage

keylineage is a command-line tool. It reads files, asks some services what they hold through the
vendor tools you already use, and writes its results to files and standard output. It needs no
server, no database and no account.

## Requirements

- **Python 3.11 or later**, with no upper limit. keylineage is tested on 3.11, 3.12, 3.13, 3.14 and
  3.15. It reads Python code with the parser of the Python it runs on: a file written in newer syntax
  (3.12's `type` statement, for example) is listed as not read in full, and the names it reads are left
  out. Run keylineage on a Python at least as new as the code it scans.
- **Homebrew, uv, pipx or pip**, for the install method you choose below. Homebrew brings its own Python.
- **Vendor tools**, optional. Each command that asks a service something needs that service's tool
  installed and logged in: `gh` (GitHub), `glab` (GitLab), `aws`, `az`, `gcloud`, `vault`,
  `databricks`, `pc` (Pinecone). `git` is needed for `repos fetch`, `naming apply --pr` and `pr-check`. Scanning a tree
  needs none of them.

## Install

With Homebrew, on macOS or Linux, from keylineage's tap:

```sh
brew install keylineage/tap/keylineage
```

From PyPI:

```sh
uv tool install keylineage          # its own environment, on your PATH
pipx install keylineage             # the same, with pipx
pip install keylineage              # into the active Python environment
```

To run it once without installing it:

```sh
uvx keylineage audit .
```

Check the install:

```sh
keylineage --version
keylineage tools                    # which vendor tools are installed and logged in
```

### Install from a checkout

To run changes that are not released yet, install the wheel built from a checkout of the repository:

```sh
git clone https://github.com/keylineage/keylineage.git
cd keylineage
uv build --out-dir ../keylineage-dist          # writes the wheel and sdist outside the checkout
uv tool install ../keylineage-dist/keylineage-*.whl
keylineage --version
```

Or run from the checkout without installing anything global:

```sh
uv sync
uv run keylineage --version
```

## Upgrade and remove

```sh
brew upgrade keylineage             # or: uv tool upgrade keylineage     |   pipx upgrade keylineage     |   pip install --upgrade keylineage
brew uninstall keylineage           # or: uv tool uninstall keylineage   |   pipx uninstall keylineage   |   pip uninstall keylineage
```

The [changelog](https://github.com/keylineage/keylineage/blob/main/CHANGELOG.md) lists what changed
between versions. A graph, probe record, plan or patch written by an older version may not be read
by a newer one: a plan's hash is checked before anything runs, and a graph's schema is named inside
the file. Make the file again when the version changes.

## Vendor tools

keylineage never installs a vendor tool and never runs an install command. `keylineage tools` prints the
command that installs a missing tool, and whether that tool's Homebrew tap is one it trusts. The main
commands that use each tool are:

| Tool | Used by |
|---|---|
| `gh` | `probe github-actions-secrets`, `repos list` and `fetch` for GitHub, `naming apply --pr` |
| `glab` | `repos list` and `fetch` for GitLab, `naming apply --pr` |
| `git` | `repos fetch`, `naming apply --pr`, `pr-check` |
| `aws` | `probe aws-secrets`, `probe aws-secret-reads`, `rotate aws-iam-key`, `clean` on Secrets Manager, `copies verify`, `copies find` |
| `az` | `probe azure-keyvault`, the Azure `rotate` recipes, `clean` on Key Vault, `copies verify`, `copies find` |
| `vault` | `probe vault-kv`, Vault as a `rotate` store, Vault's `clean`, `copies verify`, `copies find` |
| `databricks` | `probe databricks-secret-scopes`, `rotate databricks-token`, `copies verify`, `copies find` |
| `gcloud` | `probe gcp-secrets`, `rotate gcp-service-account-key` (checked against Cloud SDK 594.0.1's source, whose `keys create -` writes the key file to standard output), `copies verify`, `copies find` |
| `curl` | `rotate openai-api-key`, `rotate langsmith-api-key`, `rotate datadog-api-key`: curl 8.3 or later, which reads the vendor's admin key from the environment (`OPENAI_ADMIN_KEY`, `LANGSMITH_ADMIN_KEY`, Datadog's `DATADOG_ADMIN_API_KEY` and `DATADOG_ADMIN_APP_KEY`) itself, so it is on no command line and keylineage never reads it. Usually installed already. Homebrew's is keg-only, so a newer one is `brew install curl && export PATH="$(brew --prefix curl)/bin:$PATH"` (add the `export` line to your shell's profile to keep it); on Linux, your distribution's backports may have one |
| `kubectl` | `rotate kubernetes-sync`, with the login in your kubeconfig: every command names the context the plan was given (`--context`), never the one selected. Installed with `brew install kubectl` |
| `pc` | `rotate pinecone-api-key`, with a user login or a service account and a target organisation (`pc target -o ORG`): the plan is given that organisation's id, from `pc auth whoami --json`, and checks it. Installed with `brew tap pinecone-io/tap && brew install --cask pinecone-io/tap/pinecone` |

Each tool is run with the login it already holds. `curl` holds none: for a vendor with no tool of its own
(OpenAI, LangSmith, Datadog), it sends the admin key you give keylineage in an environment variable (`OPENAI_ADMIN_KEY`,
`LANGSMITH_ADMIN_KEY`; Datadog's two, `DATADOG_ADMIN_API_KEY` and `DATADOG_ADMIN_APP_KEY`), and only a plan's `curl` for that vendor is given that variable. keylineage does not read, ask for or store a credential. See [security and privacy](security.md).

## Next

- [Quick start](quickstart.md): your first audit, on the sample tree.
- [Probing secret stores](probes.md): connect the stores you use.
- [Configuration](configuration.md): workspace files and statements.
