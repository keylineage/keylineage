# Pull request checks

`keylineage pr-check` says what a change *adds*: the names nothing binds, the broken references and the
unused bindings the change introduces, and nothing the base already had. It scans the pull request's base and its head, compares
them, and writes a comment with each finding and where it is written. A GitHub Action and a GitLab CI
template run it for you.

```sh
keylineage pr-check --base origin/main                                    # from a checkout on the change's branch
keylineage pr-check --base "$BASE_SHA" --out comment.md                   # write the comment as well
keylineage pr-check --base "$BASE_SHA" --format sarif --out results.sarif # SARIF 2.1.0 for GitHub Code Scanning
keylineage pr-check --base "$BASE_SHA" --format json --out findings.json  # structured JSON
```

## What it reports

It reports three kinds of finding, and `--kind` narrows the list (it may be repeated):

| Kind | Meaning |
|---|---|
| `no-binding-read` | Code reads a name that nothing binds: no Kubernetes Secret, store entry, or workflow variable supplies it. |
| `not-in-store` | A reference names a store entry that the store, as a `--probe` record shows, does not hold. Needs a probe. |
| `bound-not-named` | A binding that nothing names: a variable a workload or workflow sets to a store entry, which no code reads. |

A finding is one the change *makes*. One that the base already had is not reported. The base is read at the point where the change left it (the merge-base of `--base` and `HEAD`), so what the base has changed since is not counted against the change; when no common ancestor is found, as in a shallow clone, `--base` itself is read. Each kind is
filed as the audit files it: `no-binding-read` under not known, `not-in-store` under broken
references, `bound-not-named` under dead candidates.
The comment also says when the change adds other broken references than these three kinds.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | The change makes no finding of the kinds asked. |
| `1` | It makes one or more. |
| `2` | The check could not be made (a bad base commit, a git error, an unreadable tree). |

### What it runs

Nothing in either tree is run. keylineage checks the base out beside the working tree with
`git worktree add`, reads both, and removes the base again. It runs git without hooks, symlinks,
fsmonitor, or submodules. It posts nothing itself: the GitHub Action and GitLab template post the
comment.

To include a probe, give the probe record that a job can read, for example one written by a
scheduled job that holds the store login. A probe record holds names and dates only.

```sh
keylineage pr-check --base "$BASE_SHA" --probe gh.json --out comment.md
```

With `--address DIR=HOST/OWNER/NAME`, the checkout is named as its repository, which a GitHub probe
needs to join its listing.

## GitHub Actions

The composite action in `ci/github` runs the check on each pull request:

```yaml
on: pull_request                  # not pull_request_target: the head is a stranger's code
permissions:
  contents: read
  pull-requests: write
jobs:
  keylineage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # the base commit must be present
      - uses: keylineage/keylineage/ci/github@v0.2.4
```

| Input | Default | Meaning |
|---|---|---|
| `kinds` | all three | The kinds to report, separated by spaces. |
| `comment` | `"true"` | Post the comment on the pull request. It is in the job summary either way. |
| `fail` | `"true"` | Fail the job when the change makes a finding. `"false"` keeps it green. |
| `github-token` | `github.token` | The token the comment is posted with. It needs `pull-requests: write`. |
| `comment-author` | `github-actions[bot]` | The login whose earlier comment is updated. |
| `sarif` | `"false"` | Also write a SARIF 2.1.0 report (`sarif-file` output) for GitHub Code Scanning. |

To surface findings directly inline in GitHub pull request diffs and the repository's **Security -> Code scanning** tab, enable `sarif: "true"` and upload the SARIF file with `github/codeql-action/upload-sarif`:

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write
jobs:
  keylineage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - id: keylineage
        uses: keylineage/keylineage/ci/github@v0.2.4
        with:
          sarif: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always() && steps.keylineage.outputs.sarif-file != ''
        with:
          sarif_file: ${{ steps.keylineage.outputs.sarif-file }}
```

The action installs keylineage from its own checkout using `uv.lock`, so dependencies are pinned and
hash-verified and nothing needs to be published. It keeps one
comment per pull request, updated on each push, and posts none when there is nothing to say. Only a
comment by `comment-author` is updated: anyone may write the first line of the comment, so no one
else's is overwritten. A pull request from a fork has a token that cannot write, and then the job
summary alone holds the comment.

**Status.** The composite action is exercised end-to-end on hosted `ubuntu-latest` runners in
`.github/workflows/integration.yml` (including SARIF output verification) alongside real git
repository tests in `tests/integration/test_ci_templates_live.py`.

## GitLab CI

Copy `ci/gitlab/keylineage.gitlab-ci.yml` into your project and include it:

```yaml
include:
  - local: ci/keylineage.gitlab-ci.yml
```

The job runs on merge request pipelines. It diffs against `CI_MERGE_REQUEST_DIFF_BASE_SHA`, and
installs keylineage from `KEYLINEAGE_SOURCE`.

| Variable | Default | Meaning |
|---|---|---|
| `KEYLINEAGE_REF` | `0.2.4` | The release of keylineage to install, pinned. |
| `KEYLINEAGE_SOURCE` | `keylineage==${KEYLINEAGE_REF}` | What pip installs. |
| `KEYLINEAGE_GITLAB_TOKEN` | unset | A project access token with the `api` scope, stored masked. It posts the note. Without it there is no note, and the comment is the job's artifact. |
| `KEYLINEAGE_KINDS` | all three | The kinds to report. |
| `KEYLINEAGE_FAIL` | `"true"` | Fail the job when the change makes a finding. |

keylineage is installed and run without the token: only the template's posting step sees it. The note
is updated only when its author is the token's own user, over every page of notes.

**Status.** The template's container workflow (`python:3.12-slim` + `keylineage pr-check` artifact
generation) is smoke-tested in `.github/workflows/integration.yml`. The GitLab notes API posting
step still requires a project access token on your own GitLab instance.

## Compliance and security exports

For full-repository Code Scanning, DefectDojo, SIEM / OpenTelemetry pipelines, and SOC2 / ISO 27001 evidence packages:

```sh
# Full repository audit as SARIF 2.1.0, structured JSON, spreadsheet-safe CSV, or OTLP/JSON
keylineage audit . --format sarif --min-risk medium --out keylineage.sarif
keylineage audit . --format json  --by-risk --out audit-evidence.json
keylineage audit . --format csv   --out audit-evidence.csv
keylineage audit . --format otel  --out audit-otel.json

# Baseline legacy findings so CI fails only on new or expired issues
keylineage audit . --write-baseline .keylineage-ignore.toml --baseline-expires 2027-06-01
keylineage pr-check --base origin/main --ignore .keylineage-ignore.toml

# Validate generated JSON/TOML artifacts against bundled Draft 2020-12 JSON Schemas
keylineage schema list
keylineage schema validate audit audit-evidence.json
keylineage schema validate ignore .keylineage-ignore.toml

# Rotation and dead-secret cleanup evidence from hash-verified plans and execution logs
keylineage rotate evidence ./plans/ --since 2026-01-01 --until 2026-03-31 --format csv --out q1-rotations.csv
keylineage clean  evidence ./plans/ --since 2026-01-01 --until 2026-03-31 --format json --out q1-cleanups.json
keylineage rotate evidence ./plans/ --format otel --out rotations-otel.json
```

## Security

- Use `pull_request` (GitHub) or merge request pipelines (GitLab), never a trigger that runs the head
  of a fork with the base's secrets. keylineage reads the head's files; it does not run them.
- The check reads names and locations. No secret value is read, so none can reach the comment, the
  job summary or the artifact.
- Give the job the smallest permissions that let it comment: `contents: read` and
  `pull-requests: write` on GitHub; a token with `api` on GitLab, only if you want the note.

See [security and privacy](security.md) for the full model.
