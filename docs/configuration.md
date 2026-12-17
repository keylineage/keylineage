# Configuration

keylineage needs no configuration to run. Three kinds of input make its answer complete. Each is
optional, and each says something the files alone cannot:

1. **Where things are**: which repository a directory is, which repository a deployment serves, which
   Helm render or Terraform variables file to use. A **workspace file** can hold all of them.
2. **Statements a person makes**: that two store entries hold the same credential, or that a read
   holds a key another repository's entry names.
3. **Policy**: the naming rules that secrets must follow, and which repositories to read.

`keylineage suggest DIR` lists the deployment statements that the files themselves imply (an image one
directory builds and another runs, an OpenAPI document's servers, an Ingress's host). It applies none.
Copy the ones you agree with into your workspace file.

## Settings

keylineage's own settings say what only the person who runs it may say, in a file no plan, graph or
workspace holds: `$XDG_CONFIG_HOME/keylineage/config.toml`, or `~/.config/keylineage/config.toml`
when `XDG_CONFIG_HOME` is not set or is not an absolute path. `~` is `$HOME` when that is an
absolute path, else your home folder in the password database; with neither, no settings are read.
The file is optional: without it, only github.com is asked. It holds one setting today, the GitHub Enterprise Server hosts a rotation may
write to ([Where a rotation writes](#where-a-rotation-writes-rotate-plan-store) below):

```toml
[github]
hosts = ["ghe.example.com"]
```

A host is lower case, with at least one dot and no port. The file is read only when it is a regular
file owned by you, writable by no one else (`chmod 600`), and at most 64 KB. It may be a link, as
stow, chezmoi and home-manager make one, to a file that keeps to the same rules and is yours or
root's (home-manager's, in `/nix/store`). A chain of links is resolved whole, to the file at its
end; that file is opened without following a link, and must be the file the link names when it is
read. A file another user owns is refused (copy it in as your own), as is one its group or others may
write (`chmod 600`). A
setting keylineage does not know is refused, naming it (`[github] host is not a setting keylineage
knows`), and so is a file it cannot read as these rules say: every `rotate check` and `rotate apply`
of a plan that runs `gh` then stops, naming the file. A plan that runs no `gh` does not read it.

## The workspace file

Every input of a scan can be named in one TOML file, so the same answer can be reproduced by anyone
from one place. Commands that read a tree take the file in the tree's place: `scan`, `audit`,
`who-uses`, `explain`, `diagram`, `ui`, `suggest` and `naming check`.

```toml
keylineage = "workspace"
version = 1
root = "."                                  # the directory to read
exclude = ["vendor/**"]
address = [".=github.com/acme/api"]
probe = ["probes/vault.json"]               # records written by `keylineage probe`
avp_backend = "vault"
deploys = ["deploy/prod=github.com/acme/api"]
serves = ["api.acme.com/v1=github.com/acme/api"]
copies = "statements/copies.toml"
same_key = "statements/same-key.toml"
ignore = ".keylineage-ignore.toml"          # baseline / suppression rules
non_secret = ["NODE_ENV"]
rendered = ["charts/api=renders/prod.yaml"]
```

```sh
keylineage init .                           # auto-discover workspace, renders, and var files
keylineage audit keylineage.toml --by-risk  # rank findings Critical -> Info
```

Rules:

- **Each key is a flag, by its name**, and takes what the flag takes, in the same form. A key keylineage
  does not know is refused, as a misspelt flag is.
- **A path is from the workspace file's folder.** So the file means the same wherever it is checked
  out, and wherever keylineage is run from.
- **Flags given beside it add to its lists.** A single-value key (`avp_backend`, `copies`,
  `same_key`, `ignore`) given both ways is refused: which was meant is not known.
- **The same answer.** A workspace gives the same bytes as its inputs given as flags. The graph keeps
  no path of either.

### Auto-discovering a workspace (`keylineage init`)

Rather than writing `keylineage.toml` by hand, run `keylineage init [ROOT]` to inspect a single
repository or a multi-repository tree and generate a ready-to-use workspace file:

```sh
keylineage init .                           # read-only discovery -> writes keylineage.toml
keylineage init . --dry-run                 # preview summary and TOML without writing files
keylineage init . --render-helm             # also run `helm template` locally for unrendered charts
keylineage init . --baseline                # also write .keylineage-ignore.toml capturing current findings
```

By default `keylineage init` makes no network requests, follows no symlinks, and executes no external
tools. It automatically discovers:

- Git repositories and origin remote addresses from `.git/config` (`address = [...]`).
- Helm charts (`Chart.yaml`), existing `helm template` renders matching `# Source:`, and opt-in
  local rendering (`--render-helm`, written to `.keylineage/renders/`).
- Terraform root modules and explicit `.tfvars` files (`var_file = [...]`, or commented choices when
  several environment `.tfvars` files exist in one module).
- Kustomize overlays (`overlays/<env>`, `envs/<env>`, `environments/<env>`) as commented
  `[environments.<env>]` skeletons.
- Existing probe records, `copies.toml`, `same-key.toml`, and `.keylineage-ignore.toml` files.
- Inferred `deploys` and `serves` statements from `suggest` (disable with `--no-suggestions`), plus
  copyable `keylineage probe` commands for unprobed stores referenced in the tree.

### Versioned JSON Schemas (`keylineage schema`)

`keylineage` bundles Draft 2020-12 JSON Schemas for all versioned JSON and TOML artifacts — the
6 core schemas (`graph`, `audit`, `pr-check`, `rotation-plan`, `workspace`, and `ignore`) and all
9 probe record schemas (`vault-kv`, `aws-secrets`, `aws-secret-reads`, `azure-keyvault`,
`azure-entra`, `gcp-secrets`, `github-actions-secrets`, `databricks-secret-scopes`, and
`vault-audit`) — and validates them locally with zero external dependencies:

```sh
keylineage schema list                             # list bundled schemas and canonical $ids
keylineage schema show graph --out graph.schema.json
keylineage schema show vault-kv --out vault-kv.schema.json
keylineage schema validate workspace keylineage.toml
keylineage schema validate ignore .keylineage-ignore.toml
keylineage schema validate audit audit.json
keylineage schema validate vault-kv probes/vault.json
```

### Several roots

A `[[roots]]` table reads several directories as one tree. Use it when a local checkout should sit
beside repositories that `keylineage repos fetch` wrote:

```toml
[[roots]]
path = "../work"                       # what `keylineage repos fetch` wrote
as = ""
exclude = ["github.com/acme/api"]      # read the local checkout instead
repositories = ["github.com/acme/api", "github.com/acme/web", "github.com/acme/deploy"]

[[roots]]
path = "../api"                        # a local checkout, with your changes
as = "github.com/acme/api"
```

- `as` is always stated. A root without it is refused, because a checkout's `origin` may be a fork.
- A root's `exclude` is from its own top; the workspace's `exclude` is from the whole tree.
- `repositories`, when given, names the only repositories of that root that are read. One the root
  does not hold is refused, so a typo never narrows what is read.
- Refused: a repository or file that two roots provide, and a root whose `as` lies inside another's.
  The error names both roots.

### Environments

An `[environments.NAME]` table declares a cluster a rotation reaches: its context, its namespaces,
and the manifests deployed to it. `rotate plan kubernetes-sync --env NAME --workspace FILE` reads
these tables; a scan does not, so they change no graph. See
[several environments](#several-environments-env).

`suggest` reads every root too, naming repositories as the graph does.

### Several probes of a kind

When you have several AWS accounts or Vault servers, list each probe record in `probe` and say which
one a directory reads with `probe_for`:

```toml
probe = ["probes/aws-prod.json", "probes/aws-staging.json"]
probe_for = ["deploy/prod=probes/aws-prod.json", "deploy/staging=probes/aws-staging.json"]
```

A probe named in `probe_for` must also be listed in `probe`. See [probing secret stores](probes.md).

## The inputs, one by one

| Flag (workspace key) | Use it when |
|---|---|
| `--exclude GLOB` (`exclude`) | Leave a path unread. `**` crosses directories. Use it for vendored code. |
| `--address DIR=HOST/OWNER/NAME` (`address`) | A directory's path does not say which repository it is. A CI checkout is `.=github.com/OWNER/REPO`. |
| `--deploys DIR=REPOSITORY` (`deploys`) | A directory of deployment files deploys another repository's code. Its code and its environment names are then joined. `.` is the whole tree, less what a statement of a directory inside it says. |
| `--serves HOST[/BASE]=REPOSITORY` (`serves`) | A repository serves an API that others call. Each call is joined to its routes, and the keys compared. |
| `--var-file DIR=FILE` (`var_file`) | A Terraform root module reads a variables file that is not auto-loaded, as `terraform -var-file` does. The file's path is not kept, only its hash. |
| `--rendered CHART=FILE` (`rendered`) | A Helm chart's templates are read through what `helm template` wrote. Render with the values the environment deploys with. |
| `--probe FILE` (`probe`) | A store's record from `keylineage probe`. |
| `--probe-for DIR=FILE` (`probe_for`) | Several probes of one kind, and which one a directory reads. |
| `--avp-backend vault` (`avp_backend`) | argocd-vault-plugin placeholders read from this Vault. Without it, a placeholder's secret is "backend not stated". |
| `--copies FILE` (`copies`) | Statements that store entries hold the same credential. |
| `--same-key FILE` (`same_key`) | Statements that a read holds an entry's key, or another. |
| `--ignore FILE` (`ignore`) | Baseline and suppression rules (`.keylineage-ignore.toml`) applied by `audit` and `pr-check`. |
| `--github-owner DIR=ORG` (`github_owner`) | A Terraform root module at DIR manages a GitHub organisation's secrets (`github_actions_organization_secret`). States which organisation, over what the provider block or the workflows say. |
| `--non-secret NAME` (`non_secret`) | A store entry or environment name that is configuration, not a credential. Such names are kept out of the key lists and hidden on the UI canvas by default. A whole Vault or Secrets Manager secret is named by a path, whose last part says what it is for and not what it holds (`prod/rds/app-user`): it is configuration only when that last part is named here. What is sent as a key, or is a copy of a credential, is never configuration, whatever is named. |

Example, for a Helm chart and a Terraform root module:

```sh
keylineage audit deploy \
  --rendered chart=renders/prod.yaml \
  --var-file terraform/prod=terraform/prod.tfvars
```

Render a chart as the environment deploys it, not with its defaults. A chart's defaults often leave a
Secret empty or a template switched off, and the result then says nothing about production.

## Statements a person makes

A statement records a fact the files cannot show. It is a question that is then not put twice.

### Baselines and suppressions (`.keylineage-ignore.toml`)

To adopt `keylineage audit` and `keylineage pr-check` incrementally without fixing every legacy
finding on day one, baseline existing findings or suppress known false positives in a
`.keylineage-ignore.toml` file:

```toml
keylineage = "ignore"
version = 1

[[suppress]]
kind = "no-binding-read"                    # finding kind, or "*" with a narrower selector
node = "env:.:SMOKE_*"                      # exact node id or glob (*, ?, **)
path = "ci/**"                              # optional source path glob
reason = "CI smoke settings, not a credential"
expires = "2027-06-01"                      # optional YYYY-MM-DD expiry date
owner = "platform-team"                     # optional owner or ticket reference
```

Generate a baseline for an existing repository in one command:

```sh
keylineage audit . --write-baseline .keylineage-ignore.toml --baseline-expires 2027-06-01
```

When `.keylineage-ignore.toml` sits at the scanned root (or is named by `ignore = "..."` in
`keylineage.toml`), `audit` and `pr-check` apply it automatically unless `--no-ignore` is passed.
Every rule requires a `reason` and a concrete selector (blanket `kind = "*"` rules without `node`,
`name`, `repository`, or `path` are refused). Expired rules (`expires < today`, or `< --as-of DATE`)
stop suppressing automatically and are surfaced explicitly. Pass `--show-suppressed` to list
suppressed findings in text output or emit OASIS SARIF `suppressions` metadata.

### Risk-ranked findings (`--by-risk` and `--min-risk`)

Every finding is deterministically scored (`0` to `100`) into five risk tiers (`critical`, `high`,
`medium`, `low`, `info`) from facts already in the graph (finding kind, credential proof rank,
active workload/route exposure, probe `never retrieved` confirmation, reference breadth, and
local/gitignored `.env` signals):

```sh
keylineage audit . --by-risk                # group and sort Critical -> Info with reasons
keylineage audit . --min-risk medium        # omit low/info config noise on first run
keylineage audit . --format sarif --min-risk high --out keylineage.sarif
```

### Copies of one credential (`--copies`)

Two store entries can hold one credential under two names. Keylineage reads no value, so it cannot see
that, and says so only if told:

```toml
[copies]
openai-prod = [
  "aws-sm:app/openai-api-key",
  "azure-kv:kv-prod/openai-api-key",
  "databricks:[dbc-1.cloud.databricks.com]ml/OPENAI_API_KEY",
  "vault:[secret]app/openai",
]
```

Each label is one credential, with two or more entries, named as the audit names them. An entry must
name its kind (`aws-sm:` alone is refused). Its copies are listed together in the audit, and rotated
together.

A store can also say so itself: tag a secret `keylineage-credential=LABEL` (Azure Key Vault, Secrets
Manager, or a Vault KV version 2 secret's custom metadata). Databricks scopes have no tags, so a copy
there must be stated in this file.

To check that copies still hold the same value, use `keylineage copies verify`. To find copies
nobody has stated yet, by what they hold, use `keylineage copies find`: it prints a `[copies]` table
to put in this file. Both read a value only with `--read-values`, into a keyed digest.

### Classifying remote value shapes (`classify --read-values`)

When non-secret configuration is stored under an ambiguous name inside a remote secret store (Vault
KV, AWS Secrets Manager, AWS SSM Parameter Store, Azure Key Vault, GCP Secret Manager, or Databricks
scopes), `keylineage classify` offers an explicit opt-in pass that classifies each value's shape
without bringing plaintext into `keylineage`:

```sh
keylineage classify graph.json                                          # dry-run plan; reads nothing
keylineage classify graph.json --read-values --json classified.json     # opt-in shape classification
keylineage audit classified.json                                        # audit using classified shapes
```

Without `--read-values`, `classify` prints the candidate entries and the exact vendor CLI commands
that would run, and executes nothing. With `--read-values`, each store's tool pipes its value
directly into the isolated classifier (`verify.HASHER`), which returns only a closed-vocabulary
shape label (plain configuration shapes `number`, `boolean`, `email`, `duration`, `log-level`,
`region`, `domain`, credential-free `origin`; known vendor credential formats; or `unknown`) and
never uses entropy heuristics to demote values. Reading remote values requires value-read
permissions and updates Secrets Manager's `LastAccessedDate` and Vault audit logs, so it is never
run during a default `scan` or `ui` build.

### Same key (`--same-key`)

A read that names no store (`env:.:OPENAI_API_KEY` in one service) may hold an entry's key, or another
key. Keylineage lists such a read as "possibly also" when `who-uses` is asked. A statement says which:

```toml
[same]
"aws-sm:prod/shared/stripe" = ["env:worker:STRIPE_SECRET_KEY"]

[other]
"aws-sm:prod/shared/stripe" = ["env:web:STRIPE_SECRET_KEY"]
```

`[same]` lists reads that hold the entry's key; `[other]` lists reads that hold another key, so the
question is closed for those. A statement is not a join: it creates no edge and changes no audit
group.

## The repository sources (`repos`)

`keylineage repos list` and `keylineage repos fetch` read a file of hosts, with no place for a token. They
use the login of each host's own tool (`gh`, `glab`, `git`):

```toml
[[source]]
kind = "github"                 # github.com or a GitHub Enterprise Server
host = "github.com"
owners = ["acme-corp"]          # optional: only these organisations

[[source]]
kind = "github"
host = "git.corp.example.com"

[[source]]
kind = "gitlab"                 # gitlab.com or self-managed
host = "gitlab.com"
owners = ["acme/platform"]      # optional: only these groups
select = "accessible"           # default is "contributed"
```

```sh
keylineage repos list sources.toml                  # which repositories would be read; fetches nothing
keylineage repos fetch sources.toml --into WORK     # clone or update each one under WORK/HOST/PATH
keylineage scan WORK                                # read them all, each clone as its own repository
```

## Naming policy (`naming.toml`)

`keylineage naming` checks that a secret's name says what it is for. A name follows a schema of
`UPPER_SNAKE_CASE` segments, by default `[provider, instance, role]`, joined by `__` (or `_`):

```toml
[naming]
separator = "__"
segments = ["provider", "instance", "role"]

[naming.providers]
databricks = "DATABRICKS"

[naming.schemas.databricks]
segments = ["provider", "workspace", "project", "role"]

[naming.instances.databricks]
"adb-111.1.azuredatabricks.net" = "A"

[naming.projects]
"github.com/acme/search" = "semantic-search"

[naming.keys."app:DBX_TOKEN"]
role = "admin"
```

- **Only secrets are checked.** A name is checked when the graph proves it holds a secret: a store or
  a Kubernetes Secret binds it, or a credential is sent with it. A name that only says it holds a key
  (`ADMIN_API_KEY`) is `not-proven` and is not renamed. `[naming.keys]` can state the rest.
- **Nothing is guessed.** The provider comes from where the graph proves the name is sent, or from
  this file. The rest comes from `[naming.keys]`. Four providers are known without being declared:
  Datadog, LangSmith, OpenAI and Pinecone, the ones whose rotation recipes name the keys they make
  (`rotate plan --name`, `--link-names`). Under the `__` separator, a name such a recipe gives, and
  the standardized twins `--link-names` writes, are compliant under any policy, the default included.
- **Plans are exact and checked.** `naming plan` writes the edits and their hash; `naming apply`
  checks the hash and the scan of the edited tree before writing anything.

```sh
keylineage naming check DIR [--policy naming.toml]
keylineage naming check keylineage.toml [--policy naming.toml]     # a workspace file, in the tree's place
keylineage naming plan DIR [--policy naming.toml] --out names.json
keylineage naming apply names.json --approve HASH --root DIR
```

`--policy` is optional on `naming check`, `naming plan`, and `naming purgeable`: when omitted,
keylineage uses the default naming policy (`PROVIDER__INSTANCE__ROLE`, optional `__SUB_CATEGORY`).
On `naming plan` (including `--end-state`), missing `instance` and `role` segments for keys with
a proven provider are derived deterministically from the scanned repository (`instance` from the
repository name or `DEFAULT`, `role` from the existing variable name) and embedded in the plan so
it can be previewed and applied without writing a `naming.toml`. Each derived rule is for its own
repository's key. `naming purgeable` without `--policy` takes the providers the scan proves the same
way, so a twin `plan --entries` moved references to is a twin to it too.
`naming check` always exits 0 once its policy is read; it reports and does not fail. A policy whose
`[naming.keys]` value is not a valid segment is refused when it is read, with the key named.
`naming check` reads a directory or a [workspace file](#the-workspace-file); `naming plan`,
`naming purgeable` and `naming apply` name the files of one repository, so they take its directory
and refuse a workspace file, saying what to give instead.

### When a step that makes a key fails

A step that makes a key and stores it has an undo: it finds the new key and deletes it, so that no key
is left that nobody holds. What it does hangs on two things.

**Was the key made?** If the program that makes the key ran and a later one failed (the store, say),
the key was made. If that program could not be started, or the step was refused before anything ran,
nothing ran and nothing was made: no undo step runs, not even a find, and the step says "nothing was
run, so nothing is undone". A key of the plan's name found then could only be another run's. If the
program that makes the key ran and failed, it is taken to have made nothing; if it gave no answer in
time, or was curl that sent its request and had no full answer, it may have. In those two cases the
vendor may have made the key with its answer lost, or another run of the same plan may have made one of
the same name at the same moment, and keylineage cannot tell which.

**How is the key found?**

- By the name the plan gave it (`databricks-token`'s comment, `openai-api-key`'s and
  `pinecone-api-key`'s name, `azure-app-secret`'s display name, `langsmith-api-key`'s description,
  `datadog-api-key`'s name). The plan shows this under the find:
  "found by its name, ...". Two keys of that name fail the find. After a key surely made, the find is
  asked again for up to 90 seconds, as a listing can lag, and the key is deleted. After a step that
  may have made nothing, the find is asked once, and nothing is deleted, since a key of that name could
  be the other run's. It reports "nothing to undo: no key of that name is listed now (a listing can
  lag); look again with ... in a minute", with the undo `ok`; or "a key named X exists (id Y): if this
  run made it, delete it with ...", with the undo `failed`, as a key may be left.
- A find that cannot answer (its tool fails, or prints what is not a list) fails, adding "what was
  made may still be there: look with ..." and the command that looks.
- Otherwise: `aws-iam-key` finds it as the user's other key, `gcp-service-account-key` as the one
  key made after the old one. Either could be someone else's after a step that may have made
  nothing: then the undo is not run, and the step's message gives the command that looks. After a key
  surely made, the key is deleted if found. `gcp-service-account-key`'s find is asked once, since a
  key someone makes meanwhile would be found too. `aws-iam-key`'s is asked again for up to 90 seconds,
  as IAM's list can lag: the plan checked the user had only the old key, and a user has two at most,
  so once this run's key is made the other key is it. The plan shows this under the find ("the user's
  key other than ...").

A plan with a find by name, or with AWS's find of the other key, has schema 1.1, as does one that
waits (`kubernetes-sync`); the others keep 1.0, and their hashes. A plan made by keylineage 0.1.0 is
read as before, but its finds are taken as not by name: after a step that may have made nothing, its
undo is not run, and the step's message gives the command that looks. A plan of schema 1.0 with a find
by name or AWS's find of the other key, which only an unreleased build made, is refused: plan again.

**What a step tells when it fails (`fails`, a plan-format addition).** A step may hold one line, at most
300 characters of plain text (no character a quoted line may not hold, as an input, and no two spaces in a
row), that says what its failure may mean and what to do: `datadog-api-key`'s say, for one, "if the create
was refused for its name, ... plan the next generation (--name ...__V3)". It is sealed under the plan's hash,
shown in the plan under its step ("if it fails: ..."), and shown after the step's own error in its report
line and its log line, at check and apply, only when that step fails, and only once its undo is decided. It
is kept apart from the error the undo is decided by, so it never changes what is undone. It is worded "if"
where it cannot know which failure it follows. The log bounds the step's own error at 200 characters, as it
always has, and logs this whole after it. A plan with one is schema 1.1. A build before this refuses it: a
Datadog plan at its select check ("select is a list key, a field, a value and the field to take"), another
plan holding one with "a step has an unknown field 'fails'", and keylineage 0.1.0 either by its schema. An
undo step holds none. A step's `says` may not hold two spaces in a row either. A read may wait for the key an
earlier step made, by the name the plan gives it (`datadog-api-key`'s `new-key-id`), as well as for a
refresh or a rollout.

### Where a rotation writes (`rotate plan --store`)

A store is named as the graph names it, so `--credential LABEL` takes the stores from a graph's copies:

| Store | `--store` | What the plan writes |
| --- | --- | --- |
| AWS Secrets Manager | `aws-sm:SECRET_ID`, or `aws-sm:[ACCOUNT/REGION]NAME` | a new secret value (the old one stays as `AWSPREVIOUS`) |
| AWS Systems Manager Parameter Store | `aws-ssm:NAME`, or `aws-ssm:[ACCOUNT/REGION]NAME` | a new version of a SecureString that is already there, with the KMS key and tier it has |
| Azure Key Vault | `azure-kv:VAULT/NAME` | a new version of the secret |
| Databricks secret scope | `databricks:SCOPE/KEY`, or `databricks:[HOST]SCOPE/KEY` | the key; a scope cannot be copied from |
| Google Cloud Secret Manager | `gcp-sm:PROJECT/NAME`, or `gcp-sm:PROJECT@LOCATION/NAME` | a new version of the secret (earlier versions stay) |
| GitHub Actions secret of a repository | `gh-secret:HOST/OWNER/REPO:NAME` | the secret, sealed by `gh` with the repository's public key; it cannot be copied from |
| HashiCorp Vault KV version 2 | `vault:[MOUNT]KEY#FIELD` | the one field, keeping the secret's others |

A GitHub secret is the graph's name for one in a repository cloned as `HOST/OWNER/REPO` (or given
that address with `--address`). Before it is written, the plan reads that the repository holds a
secret of that name (`gh api repos/OWNER/REPO/actions/secrets/NAME`, which gives its name and dates
and never its value), so a write never adds one. GitHub gives a job an environment's secret before
the repository's, and the graph's name does not say which a workflow reads: a copy a probe listed
in an environment is refused, to be replaced `--by-hand`, as is an organisation's secret, whose
write would name the repositories it is given to. So is a copy a workflow reads in a job of an
environment whose secrets no probe listed, and a copy a probe of the repository did not find in
the repository's own listing (an organisation's, or one the login could not list). Where no probe
listed all the repository's environments, the plan names the secret above its hash: check that no
environment holds the name.

The plan also keeps when the secret was last written (`updated_at`), and reads it again after the
write: a write GitHub does not say landed since the plan read it stops the plan there. Such plans
are schema 1.1. A write may land and still fail (`gh` exits 1 on a connection lost after the
request was sent), or give no answer in time, and GitHub keeps no history of the secret to go back
to. So after a write that failed, or one `gh` said was done and GitHub says was not, the run reads
`updated_at` again (for up to 30 seconds while it is unchanged; a read that fails otherwise is asked
once more) before it decides:

- **written**: the secret holds the new key, which is kept, and the run goes on;
- **not written, after GitHub answered with a 4xx**: the first line `gh` writes of its failure
  gives GitHub's status (`HTTP 422: …`), and a 4xx says GitHub refused the write, so the secret
  keeps the old key, and the new one is deleted. The run then reads `updated_at` once more: if it
  has now changed, the write landed after all, the secret holds the key just deleted, and the run
  says to run introduce again. Of what `gh` writes, only that status is kept;
- **not written, after a 5xx, a lost connection or no answer, or after `gh` said it wrote**: `gh`
  exits 1 on any failure, and a write cut off may still land, and `gh`'s own word is stronger than
  an unchanged read. Nothing is deleted;
- **the read fails** (its words are shown as `gh said: …`), or its `gh` cannot start: nothing is
  deleted.

Where nothing is deleted, the run says this run made the key (its name and id), and to look with
the `gh api ... --jq .updated_at` read: if it still prints the value the plan kept, delete the key
with the command it gives and run the plan again; if not, keep it: introduce is then done, and the
old key is retired once what reads the store uses the new one. A plan made before that read was
added still loads and runs: its run says to look with the same read, and to compare the time it
prints with the time the step began.

A later store (one copied from the first) is read again the same way. Written, the run goes on;
otherwise the first store holds the new key, and the run gives the command that copies it again,
the step's own (`vault kv get ... | gh secret set ...`, which holds no value).

A Databricks scope as the first store has no such read: after a write that failed or gave no
answer, nothing is deleted, the run names the new key and its delete command, and says to look with
`databricks secrets list-secrets SCOPE -o json`: if the key's `last_updated_timestamp`
(milliseconds since the epoch) is earlier than the time the run gives, when the step began by the
machine's clock, the store was not written. As a later store, its failed write leaves the new key in
the first store, and the run gives the command that copies it again.

A credential whose writable copies are only Databricks scopes and GitHub secrets cannot be planned
whole, since neither gives its value back to copy from: name all but one `--by-hand`, or rotate with
`--store`, naming first a store that gives its value back.

`gh` takes the value from standard input and takes newlines and carriage returns off its end. A
secret holds at most 48 KB. A run that Dependabot starts is given Dependabot's secrets, not Actions
secrets, under the same names: a plan writes the Actions secret alone, so replace a Dependabot
secret of that name another way. A workflow run queued before the write is given the old value in
all its jobs: retire the old key once the runs queued before it have finished.

If the check fails, the repository holds no secret of that name, or the login, or its token, may not
read it (GitHub answers 404 to all three, a token missing a scope included). A check that passes
shows the login may read the repository's secrets, not that it may write them. The user behind the
login needs collaborator access to the repository, whatever the token's scope, and the token needs:

| Token | To read and write a repository's secrets |
| --- | --- |
| classic personal access token | `repo` |
| fine-grained personal access token, or a GitHub App | repository permission "Secrets: Read and write" (a fine-grained token, scoped to the repositories rotated, is the safer) |
| GitHub Enterprise Server | either of the above, for that host, through `GH_ENTERPRISE_TOKEN` or `gh auth login --hostname HOST` |
| GitHub Enterprise Cloud with data residency (`*.ghe.com`) | either of the above, through `GH_TOKEN` or `gh auth login --hostname HOST`; the host must still be listed in the settings |

The host is github.com, or a host listed in keylineage's [settings](#settings) (`[github] hosts`).
A plan, a graph or a probe (`probe github-actions-secrets --host`) that names another host is
refused, before any step runs and in a check too: `gh` sends `GH_ENTERPRISE_TOKEN` to every host but github.com and its subdomains, `*.ghe.com`
and `github.localhost`, and seals the value with the public key whatever host it asks gives back.
keylineage does not read `gh`'s own `hosts.yml`. Every `gh` command of a plan, a write or a read,
in a step or an undo, must be the one keylineage writes for its store, whole, or the plan is refused
before any step: an option added to it (`-R`, `--repo=`, a URL given to `gh api`) would send the
token and the value elsewhere.

Only `gh` is given `GH_TOKEN`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN` and `GITHUB_ENTERPRISE_TOKEN`,
and the enterprise ones only for a listed host, in a plan and a probe alike. `repos` gives them to
`gh` alone, not `glab`, and to `git` only for a GitHub host, whose credential helper is `gh`. `gh` is not given `GH_HOST` or `GH_REPO`, nor
`SSL_CERT_FILE` or `SSL_CERT_DIR`, which would let another CA answer for the host: on Linux, a
GitHub Enterprise Server host's CA, or a proxy's, must be in the system trust store. A proxy in
`HTTPS_PROXY` is still used: the proxy sees the host, and the sealed value only inside TLS.

A store named with an account and region is written in that region, and the plan first checks that
it runs in that account. One named without them (`aws-sm:NAME`, `aws-ssm:NAME`) is written in the
profile's region, in whatever account the profile reaches.

Before any step runs, in `rotate check` too, the plan asks the aws tool whether each profile a value
passes through keeps the tool's history (`aws configure get cli_history`). With `cli_history =
enabled` the tool keeps every request and answer, the new key's value in them, in
`~/.aws/cli/history/history.db`, so the plan stops: turn it off with `aws configure set cli_history
disabled`. `copies verify` and `copies find --read-values` read no AWS copy under such a profile.
Every `aws` command keylineage runs is also given `AWS_CLI_HISTORY_FILE=/dev/null`, so it keeps no
history whatever the profile says.

**Nothing is run against a stand-in for AWS.** Every `aws` command keylineage runs goes to AWS's
own endpoint: `AWS_ENDPOINT_URL*` and `AWS_DATA_PATH` (whose endpoint rule sets may name any host)
are not given to the tool, nor `AWS_CA_BUNDLE` but to a probe (below), and an `endpoint_url` or `services` section in the
profile is ignored (`AWS_IGNORE_CONFIGURED_ENDPOINT_URLS`). So where `AWS_ENDPOINT_URL` is set,
or `AWS_ENDPOINT_URL_<SERVICE>` of a service the commands call (`IAM`, `SECRETS_MANAGER`, `SSM`
and `STS`; a probe's `EC2` and `CLOUDTRAIL` too; and always `STS`, `SSO`, `SSO_OIDC` and `SIGNIN`,
which the tool may ask for a profile's credentials; another service's, such as `_S3`, stops nothing),
or a profile the `aws` commands run under names an `endpoint_url`, a `services` section (whatever
services it names), a `data_path`, or, for a command that sends or reads a value, a `ca_bundle`
(`aws configure get endpoint_url`, `services`, `data_path`, `ca_bundle`),
as for LocalStack or moto, nothing is run: `rotate check` and `rotate
apply` stop before the first step, `copies verify` and `copies find --read-values` read no AWS
copy (each is "not compared", with the reason), and `probe aws-secrets` and `probe
aws-secret-reads` stop before their first `aws` command. Run them where none is set, against the
account you mean. A question that ends with 0 or 1 and prints nothing is a setting not set, whatever
the tool writes to stderr; it is asked with `AWS_EC2_METADATA_DISABLED=true`, so the tool asks no
instance metadata service for a region. The same holds where `~/.aws/cli/alias` names an alias for
a command keylineage runs (a top-level one, such as `ssm`, or a `[command ssm]` section, or one of
`configure`), which the tool would run in its place, or is not a regular file, cannot be read or
is longer than 1 MiB (the tool reads all of it, so keylineage never reads it in part);
and where `~/.aws/models` is there at all: a service's model there, or `partitions.json` at its root,
may name any host. Both are under
`$HOME`, whatever `AWS_CONFIG_FILE` says. A plugin the config's `[plugins]` section loads is not
looked at: it runs inside the tool. A proxy in `HTTPS_PROXY` is still used; with no CA given to the
tool, one that intercepts TLS is not trusted.

**Behind a proxy that intercepts TLS** (Zscaler, Netskope), the aws tool trusts the proxy's CA only
through `AWS_CA_BUNDLE` or the profile's `ca_bundle`: it does not read the system's store. A
command that sends or reads a value (`rotate check` and `apply`, `copies verify`, `copies find
--read-values`) is still refused under a profile's `ca_bundle` and given no `AWS_CA_BUNDLE`, as the
proxy could read the value. `probe aws-secrets` and `probe aws-secret-reads` send and read none
(names, ARNs, dates, and who read what), and the tool never sends the secret key, which only signs
each request. They go on under either, and the summary ends with a line that says aws trusted that
CA: whoever holds it could read what the probe lists, and change it. An endpoint, a `services`
section, a data path, an alias or `~/.aws/models` stops a probe as before.

A plan's `aws` command gives the tool none of its own options but `--profile`, `--region`,
`--output` and `--query`, each spelled whole: one that gives `--endpoint-url`, `--ca-bundle`,
`--no-verify-ssl`, `--debug` or any other, in either form, abbreviated (`--prof` included), or
before the service, is refused when the
plan is read, and again once filled in, before the step runs. Each `aws` command is not yet
compared whole with the one keylineage writes, as a `gh` or `curl` command is.

#### A Parameter Store parameter

A parameter is named by its name, never its ARN or a version (`NAME:3`). A shared parameter is
written in the account that owns it. Before it is written, the plan reads its type, KMS key and
tier, and none of its value (`aws ssm describe-parameters`, filtered to its exact name): a parameter
that is not there, or is not a SecureString, stops the plan before any key is made, and the write
names the key and tier it read, so that neither changes. What `put-parameter --overwrite` keeps,
and what can make it fail once the key is made (the undo then deletes the key when the parameter
is the first store; as a later store, the stores before it keep the new key):

- **Its policies.** "All existing policies are preserved until you send new policies" (PutParameter),
  and the plan sends none: an `Expiration` policy deletes the parameter, the new key in it, on its date.
- **A policy that denies `ssm:Overwrite`.** The read before cannot see it: the write is refused
  after the key is made.
- **Its history.** The old value stays as an earlier version until 100 newer versions push it out.
  If 100 versions are there and the oldest has a label, the write fails instead
  (`ParameterMaxVersionLimitExceeded`): move the label to a newer version first.
- **Its allowed pattern.** A parameter with an `AllowedPattern` the new key does not match refuses the write.
- **Its size.** A standard parameter holds 4 KB and an advanced one 8 KB, and the write keeps the tier.
  A Google Cloud key file is about 2.3 KB.

A reader of a label (`NAME:LABEL`) or of a version (`NAME:3`, `{{resolve:ssm-secure:NAME:3}}`) keeps
the old value: a write makes a new version, and moves no label. Move the label
(`aws ssm label-parameter-version`) or change the reference by hand. With `--graph`, the plan lists
over its hash each reader of one version the graph has.

What the login needs, beyond what the recipe asks of it:

| When | Permission |
| --- | --- |
| Every plan with a parameter | `ssm:DescribeParameters` (on `*`: it takes no resource) |
| The parameter is written | `ssm:PutParameter` on it; under a customer managed key, `kms:Encrypt` (standard tier) or `kms:GenerateDataKey` (advanced tier) on that key |
| It is the first store, so other stores are copied from it | `ssm:GetParameter` on it, and `kms:Decrypt` on its key |
| It is named with an account | `sts:GetCallerIdentity`, which needs no permission |

The AWS managed key (`alias/aws/ssm`) takes no access policy of yours ("you cannot establish access
control policies for the default `aws/ssm` KMS key", Parameter Store's KMS page): the KMS permissions
above are for a customer managed key.

#### A Google Cloud Secret Manager secret

A secret is named by its project id and secret name (`gcp-sm:PROJECT/NAME`), or with its location
for a regional secret (`gcp-sm:PROJECT@LOCATION/NAME`). A secret named without its project or by its
project number is refused: probe the project so the graph resolves it to its project id, or name it
with its project id directly. A secret name starting with `-` is refused so it is never taken for an
option by `gcloud`.

`gcloud secrets versions add NAME --project=PROJECT --data-file=-` reads the value from standard
input and adds a new version to an existing secret, keeping its replication policy, customer-managed
encryption key, labels, IAM bindings and earlier versions (it never creates a secret if none is
there). When it is the first store, later stores are copied from it with
`gcloud secrets versions access latest`. Every `gcloud` command runs with
`CLOUDSDK_CORE_LOG_HTTP=false`, in rotation plans and `copies verify` / `copies find` alike.

A reader of `latest` picks up the new version automatically; a reader of a numbered version or a
pinned alias keeps the old value until the reference is changed by hand. With `--graph`, the plan
lists each such pinned reader over its hash.

What the login needs, beyond what the recipe asks of it:

| When | Permission |
| --- | --- |
| The secret is written | `secretmanager.versions.add` on it (for example `roles/secretmanager.secretVersionAdder`); with a customer-managed encryption key, `cloudkms.cryptoKeyVersions.useToEncrypt` on that key |
| It is the first store, so other stores are copied from it | `secretmanager.versions.access` on it (for example `roles/secretmanager.secretAccessor`); with a customer-managed encryption key, `cloudkms.cryptoKeyVersions.useToDecrypt` on that key |

### An OpenAI API key (`rotate plan openai-api-key`)

OpenAI has no command-line tool for its Administration API, so the recipe asks it with `curl`, which
holds no login of its own: it sends an admin key (made in the dashboard's admin keys) that you give
keylineage's process as `OPENAI_ADMIN_KEY`. `curl` reads it there itself, so it is on no command line and
in no plan. keylineage's process inherits it, as any program started with it does, but never reads it,
and of every program keylineage starts (a plan's, a probe's, a fetch's), only a plan's `curl` is given it.
A plan holds a `curl` command only in the one shape keylineage writes, to `api.openai.com` over HTTPS,
reading no `.curlrc` of yours, and a check runs only its `GET`s.

The new key is made for one of the project's service accounts, the only kind of key the API can make,
and named by the policy then its generation, as Pinecone's is. A key keylineage did not make (any other
name) is replaced by `__V1`; after that, each rotation is the next generation, and the old key must be
named the generation before:

```sh
read -rs OPENAI_ADMIN_KEY   # typed, not shown, not in the history; a shell variable, not exported
keylineage rotate plan openai-api-key --project proj_... --service-account svc_acct_... \
  --old-key key_... --name OPENAI__PROD__SEARCH__V1 --store 'vault:[secret]ml/openai#api_key' --out openai.json
OPENAI_ADMIN_KEY="$OPENAI_ADMIN_KEY" keylineage rotate check openai.json
OPENAI_ADMIN_KEY="$OPENAI_ADMIN_KEY" keylineage rotate apply openai.json --approve HASH
keylineage rotate plan openai-api-key --phase retire --project proj_... --old-key key_... --new-key key_... --out retire.json
```

The key is given to the one keylineage command that needs it (`check`, `apply`, `tools --for`), never
exported: an exported variable reaches every program the shell starts after it.

- **What the new key may do.** It is made with its name alone: no scopes, no spend limit and no expiry.
  OpenAI's description of a key shows no scopes, so the old key's cannot be carried over, and its
  reference does not say what a key made without scopes may do. `introduce` stores the key and copies it
  to every store in the same run, so restrict it in the dashboard right after `introduce`, before anything
  reads the stores again (an ExternalSecret's refresh, a restart).
- **A project of 100 keys or more is refused** before anything is made: the plan finds keys by name in
  one listing of 100, and the new key must be in it. Keys someone else makes between that check and the
  create can still push the new key past the listing; then `new-key-id` finds nothing, as below.
- **A listing just after the create may not show the new key yet.** OpenAI says a listing filtered by
  status may take time to show a change, and nothing of the unfiltered listing the plan reads, so
  `new-key-id` asks it again for a minute while it finds no key of the new name. `not-already-made` cannot
  wait: after a run that failed, wait a minute before running the plan again, or a second key of the name
  may be made (OpenAI does not keep names unique).
- **If `new-key-id` still finds nothing**, the key was made and stored in the first store only: the run stops
  before the copies, and the step says so, with the listing to look at again in a minute. Copy it to the other stores (or make and apply a plan with `--store` for each), and
  give its id, from the dashboard, to retire. Retire before that would leave the other stores' readers
  with a deleted key.
- **`curl` is not given** `CURL_HOME`, `SSLKEYLOGFILE`, `CURL_CA_BUNDLE`, `SSL_CERT_FILE` or `SSL_CERT_DIR`,
  so it checks the vendor's certificate against its default CA store only (on macOS's own curl, the
  system keychain). A CA given only through one of those variables is not trusted by a plan's curl: put
  it in the system store. So a TLS-intercepting proxy whose CA you gave that way stops the request; one
  whose CA is in the system store does not, and sees the request. A proxy named in `HTTPS_PROXY` is still
  used. A curl whose own CA store is empty or elsewhere (Nix, a minimal container) fails the same way.
- **`check` and `apply` refuse at once** when `OPENAI_ADMIN_KEY` is not set, or is empty, in their
  environment: nothing runs.
- **Retire** deletes the old key even if it was revoked. Run again after a retire that deleted it, it stops
  at the old key's read with a 404: the key is already gone.

### A Google Cloud service account key (`rotate plan gcp-service-account-key`)

The recipe asks through `gcloud`, with the login it holds, in three phases, as `aws-iam-key` does:
`introduce` makes a new key and stores it, `retire` disables the old key (`gcloud iam service-accounts
keys enable` switches it back on), and `remove` deletes it once it is disabled. A service account may
have up to 10 keys, so the plan first checks the account has 9 user-managed keys or fewer.

`rotate check` and `rotate apply` run gcloud as it is set up: its active configuration, with its
account, any service account it impersonates, its proxy and any API endpoint it overrides, and any
credential file or access token file that takes the account's place (`auth/credential_file_override`
and `auth/access_token_file`, or `CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE` and
`CLOUDSDK_AUTH_ACCESS_TOKEN_FILE`). The plan shows the account (`who`) and the service account gcloud
acts as instead, if it impersonates one (`acting-as`, empty when it does not): read both before you
approve. Neither shows a credential file or token file: check that none is set.

The value stored is the whole JSON key file, what `GOOGLE_APPLICATION_CREDENTIALS` names. It goes from
gcloud through a pipe into the first store, with the newlines between its lines taken out: it is the
same JSON.

A key has no name, so the plan goes by when keys were made. It reads when the old key was made, and
checks that no user-managed key was made after it. After the create, the new key is the one key made
after the old one. If another key was made in between, the step that shows the new key's id fails;
see below.

So `--old-key` must be the account's newest user-managed key: `introduce` stops before it makes
anything while a newer one exists, and so does a plan run a second time. If the account holds a newer
key, rotate that one first, or, if it is no longer needed, retire and remove it (`gcloud iam
service-accounts keys disable`, then `delete`), and plan again.

```sh
keylineage rotate plan gcp-service-account-key --service-account deploy@my-project.iam.gserviceaccount.com \
  --project my-project --old-key KEY_ID --store 'vault:[secret]ml/gcp#key_file' --out gcp.json
keylineage rotate apply gcp.json --approve HASH
# later, once every consumer is confirmed to use the new key:
keylineage rotate plan gcp-service-account-key --phase retire --service-account deploy@my-project.iam.gserviceaccount.com \
  --project my-project --old-key KEY_ID --new-key NEW_KEY_ID --out retire.json
# later still, once nothing has broken with the old key disabled:
keylineage rotate plan gcp-service-account-key --phase remove --service-account deploy@my-project.iam.gserviceaccount.com \
  --project my-project --old-key KEY_ID --new-key NEW_KEY_ID --out remove.json
```

`retire` and `remove` check that `--new-key` is enabled and was made after the old key.

**How the key leaves gcloud.** The plan runs `gcloud iam service-accounts keys create -`. Google's
reference documents the output file only as a path, and does not mention `-`; the plan relies on what
the source of Cloud SDK 594.0.1 does. Its check of the output file takes `-` as standard output
(`lib/googlecloudsdk/command_lib/iam/iam_util.py`, lines 1476-1478); `keys create`
(`lib/surface/iam/service_accounts/keys/create.py`, line 85) writes the key file there
(`lib/googlecloudsdk/core/log.py`, lines 902-919); and its "created key" line goes to standard error
(`log.py`, line 880), so the store holds the key file alone. A gcloud that did not take `-` so would
write the key to a file named `-` in the directory keylineage runs in.

**If the new key's id is not shown.** When `new-key-id` fails, the key file is in the first store
and the copies were not made. Google says a new key may need 60 seconds or more before another
operation with it, and keylineage takes listing to be one; or someone made another key meanwhile.
List the keys:

```sh
gcloud iam service-accounts keys list --iam-account=deploy@my-project.iam.gserviceaccount.com \
  --managed-by=user --project=my-project --format='table(name.scope(keys),validAfterTime)'
```

The new key is the newest one made after the old key, made when the plan ran. The safe way on is to
copy the key file from the first store to the other stores by hand. If you delete the new key instead
(`gcloud iam service-accounts keys delete NEW_KEY_ID --iam-account=... --project=...`), the first
store still holds its key file, a key that no longer works: put the store's previous value back first
(a Vault KV secret's previous version, `vault kv rollback`; Secrets Manager's `AWSPREVIOUS`; a Key
Vault secret's previous version), then plan again.

**If the key could not be stored.** The plan deletes the key it made, which it finds the same way. It
looks once: looked for again, the one key made after the old one could be someone else's. If it
cannot find exactly one, it fails, saying the key may still be there and giving the `keys list`
command that looks. If gcloud itself failed, could not be started, or gave no answer in time, nothing is
deleted: see [when a step that makes a key
fails](#when-a-step-that-makes-a-key-fails).

A key id is what follows `keys/` in `gcloud iam service-accounts keys list`, and a key file's
`private_key_id`. Google documents no form for it; its examples have 40 and 21 hexadecimal digits,
and the plan takes 16 to 64.

Only user-managed keys are counted against the limit of 10, since Google does not say whether its own
keys count. If they do, the create step fails and nothing is made.

An organisation policy may forbid new keys: `iam.disableServiceAccountKeyCreation` is enforced by
default in an organisation made on or after 3 May 2024. The create step then fails with
FAILED_PRECONDITION, the plan stops there, and nothing was made.

Every command that asks the IAM API names the project. gcloud runs with `CLOUDSDK_CORE_LOG_HTTP=false`,
which overrides `core/log_http` in its configuration: with that set, gcloud writes each HTTP answer,
the new key's included, to its log files.

Never run `retire` straight after `introduce`: wait until every consumer is confirmed to use the new
key, since retire disables the old one.

### A LangSmith service key (`rotate plan langsmith-api-key`)

LangSmith has no command-line tool for its API, so the recipe asks it with `curl`, as OpenAI's does. The
admin key (a service key or token with the Organization Admin role) stays in the environment as
`LANGSMITH_ADMIN_KEY`: `curl` reads it there and sends it as `X-API-Key`, so it is on no command line and in
no plan, and keylineage never reads it. Every request also names the organization's id in
`X-Organization-Id`, so an admin key that reaches several organizations acts on the one named.
`--langsmith-region` names the region whose API is asked: `us` (the default, `api.smith.langchain.com`),
`eu`, `apac`, `aws-us` or `azure-us`.

The recipe rotates a service key of the whole organization, and gives the new key the old key's roles.
Name them with `--langsmith-role-id` and `--langsmith-org-role-id`, as the key listing gives them; the plan
checks that the old key has exactly those, and is the whole organization's, before anything is made, and
retire checks the same of the new key before it deletes the old one. The listing is one request, the one
keylineage sends (each id is a lower-case UUID; `role_id` and `org_role_id` are the key's):

```sh
read -rs LANGSMITH_ADMIN_KEY   # typed, not shown, not in the history; a shell variable, not exported
LANGSMITH_ADMIN_KEY="$LANGSMITH_ADMIN_KEY" curl --disable --silent --show-error --fail --proto =https \
  --max-time 60 --variable %LANGSMITH_ADMIN_KEY --expand-header 'X-API-Key: {{LANGSMITH_ADMIN_KEY}}' \
  --header 'X-Organization-Id: ORG_ID' --request GET https://api.smith.langchain.com/api/v1/orgs/current/service-keys
```

The new key's description is its name, by the policy then its generation. A key keylineage did not make
(any other description) is replaced by `__V1`; after that, each rotation is the next generation, and the old
key must be described as the generation before. Retire is given the same `--name`: it checks the new key
is described by it and the old key by the generation before, so a `--new-key` naming any other key, even
one with the same roles, deletes nothing:

```sh
keylineage rotate plan langsmith-api-key --organization ORG_ID --old-key OLD_KEY_ID \
  --langsmith-role-id ROLE_ID --langsmith-org-role-id ORG_ROLE_ID \
  --name LANGSMITH__PROD__TRACING__V1 --store 'vault:[secret]ml/langsmith#api_key' --out langsmith.json
LANGSMITH_ADMIN_KEY="$LANGSMITH_ADMIN_KEY" keylineage rotate check langsmith.json
LANGSMITH_ADMIN_KEY="$LANGSMITH_ADMIN_KEY" keylineage rotate apply langsmith.json --approve HASH
keylineage rotate plan langsmith-api-key --phase retire --organization ORG_ID --old-key OLD_KEY_ID \
  --new-key NEW_KEY_ID --langsmith-role-id ROLE_ID --langsmith-org-role-id ORG_ROLE_ID \
  --name LANGSMITH__PROD__TRACING__V1 --out retire.json
```

What to know before you run it:

- **Whole-organization keys only.** A key of some workspaces is not rotated by this recipe: the plan stops
  at `old-key-scope` before anything is made.
- **An organization that does not let API keys make keys** stops introduce at `keys-may-make-keys`,
  before anything is made: the plan reads `api_key_creation_from_api_keys_enabled` from the organization,
  and goes on only if it is `true`.
- **A create LangSmith refuses** makes nothing and stores nothing. LangSmith names two reasons: the admin
  key lacks the permission (the Organization Admin role), or the organization does not let API keys make
  keys (read first, above). A third is likely outside an Enterprise plan: LangSmith says only Enterprise
  plans assign workspace roles to service keys, and the plan always sends the old key's role.
- **The overlap is assumed.** LangSmith does not say that the old key keeps working once a new one is made,
  though nothing it documents revokes it.
- **A deleted key may work a little longer.** LangSmith caches keys for a short while: it says a deleted
  personal token stops working within a minute, and for service keys how long is not documented.
- **The new key has no expiry date**, whatever the old one had.
- **Only LangSmith's cloud regions** are asked; a self-hosted LangSmith is not.
- **Not yet run against LangSmith itself.** Every request was checked against LangSmith's API reference
  and a stand-in, not against a live organization.

The listing of keys has no pages, so every key is read.

### A Datadog API key (`rotate plan datadog-api-key`)

Datadog's API is asked with `curl`, as OpenAI's and LangSmith's are. Every Datadog request sends two keys,
and `curl` reads each from the environment itself: an API key of the organization, `DATADOG_ADMIN_API_KEY`,
sent as `DD-API-KEY`, and an application key, `DATADOG_ADMIN_APP_KEY`, sent as `DD-APPLICATION-KEY`. Neither
is on a command line or in a plan, and keylineage never reads them. `--dd-site` names the site whose API is
asked, as `DD_SITE` does: `datadoghq.com` (US1, the default), `us3.datadoghq.com`, `us5.datadoghq.com`,
`datadoghq.eu`, `ap1.datadoghq.com`, `ap2.datadoghq.com`, `uk1.datadoghq.com`, `ddog-gov.com` (US1-FED) or
`us2.ddog-gov.com` (US2-FED); the host is `api.` and the site.

Which keys to give it:

- **The application key holds the permissions.** Use one of a service account whose role holds only
  `api_keys_read`, `api_keys_write` and `api_keys_delete`, or an application key scoped to them, if Datadog
  lets you scope one so (not confirmed: its list of scopes does not name them). `api_keys_read` alone lets its
  holder read every API key's value: keylineage asks only for the listing, which holds none, but the key can.
- **The API key must not be the one being rotated:** retire deletes that one, and every request after it
  would fail. Use a low-value key of the same organization. keylineage cannot tell which key it is sent, since
  it never reads it; retire's delete step says so.
- **An access token, and why not `Authorization: Bearer`.** Datadog's documentation says a Personal or
  Service Access Token (`ddpat_…`, `ddsat_…`) is taken in `DD-APPLICATION-KEY`, and that the API key is then
  not checked: any value that is not empty does, though `DATADOG_ADMIN_API_KEY` must still be set. Such a
  token must be given scopes, and whether any scope reaches the API-key endpoints is not confirmed: Datadog's
  own curl examples for listing, making and deleting API keys send a token as `Authorization: Bearer`, but its
  API reference lists no Bearer scheme on those requests and no `api_keys_*` scope. Not run here; keylineage
  sends the key pair until the scopes are confirmed.

Nothing of an API key is carried over but two settings, each given as the key listing gives it for the old
key: whether it serves Remote Configuration, `--dd-remote-config true` or `false`
(`remote_config_read_enabled`), and, if you give it, its category, `--dd-category` (`category`; without it
the new key is made in Datadog's default). The plan checks the old key has each before anything is made,
makes the new key so, and retire checks the new key has them. The old key's Remote Configuration is not
checked again at retire: it is about to be deleted. The listing is the request keylineage sends:

```sh
read -rs DATADOG_ADMIN_API_KEY   # typed, not shown, not in the history; a shell variable, not exported
read -rs DATADOG_ADMIN_APP_KEY
DATADOG_ADMIN_API_KEY="$DATADOG_ADMIN_API_KEY" DATADOG_ADMIN_APP_KEY="$DATADOG_ADMIN_APP_KEY" curl --disable \
  --silent --show-error --fail --proto =https --max-time 60 \
  --variable %DATADOG_ADMIN_API_KEY --expand-header 'DD-API-KEY: {{DATADOG_ADMIN_API_KEY}}' \
  --variable %DATADOG_ADMIN_APP_KEY --expand-header 'DD-APPLICATION-KEY: {{DATADOG_ADMIN_APP_KEY}}' \
  --request GET 'https://api.datadoghq.com/api/v2/api_keys?page%5Bsize%5D=100&sort=name'
```

Each key is listed with its `id` and, in `attributes`, its `name`, `last4`, `category` and
`remote_config_read_enabled`, never its value. The new key's name is its name by the policy, then its
generation, as for LangSmith: a key keylineage did not make is replaced by `__V1`, then each rotation is a later
generation. Retire is given the same `--name`, and deletes nothing unless the new key has it:

```sh
keylineage rotate plan datadog-api-key --old-key OLD_KEY_ID --dd-remote-config true \
  --name DATADOG__PROD__AGENT__V1 --store 'vault:[secret]ml/datadog#api_key' --out datadog.json
DATADOG_ADMIN_API_KEY="$DATADOG_ADMIN_API_KEY" DATADOG_ADMIN_APP_KEY="$DATADOG_ADMIN_APP_KEY" \
  keylineage rotate apply datadog.json --approve HASH
keylineage rotate plan datadog-api-key --phase retire --old-key OLD_KEY_ID --new-key NEW_KEY_ID \
  --dd-remote-config true --name DATADOG__PROD__AGENT__V1 --out retire.json
```

`--dd-site`, `--dd-remote-config` and `--dd-category` are this recipe's: another recipe refuses them.

What to know before you run it:

- **Every read is of the listing**, one page of 100 keys by name: never of one key, which Datadog answers
  with its value (a plan that asks for one is refused, at apply as at check). The plan's first Datadog reads
  stop it when one page would not hold every key: the count Datadog gives (`meta.page.total_filtered_count`)
  and the page after, which must be empty. Introduce needs room for the key it makes, so 99 keys at most.
  Either failing says so: delete unused keys first.
  An organization holds as many keys as the listing's `meta.max_allowed` says, 50 unless Datadog has raised it.
- **Names are unique** in an organization, Datadog says, so a run that already made its key stops at
  `not-already-made`, and a key made but not stored is found by its name and deleted.
- **A deleted key's name may be held.** Datadog's UI keeps a revoked key, listed, for 7 days. If the name of
  a key that was deleted is still taken (the plan stops at `not-already-made`, or Datadog refuses the create),
  plan the next generation: `--name DATADOG__PROD__AGENT__V3` follows `V1` when `V2` was deleted. The old key
  may be any earlier generation of the name. If `not-already-made` stops a plan that already ran to its end,
  its key is the one listed: plan retire with `--new-key` and that id. The run's report says so where it
  applies, and a refused create shows the status Datadog answered (`api.datadoghq.com answered 409`), so a
  name refused can be told from a permission missing (403).
- **A new or deleted key takes a few seconds** to reach all of Datadog: until then a new key may be refused
  with a 401 or 403, and a deleted one may still be taken. `new-key-id` asks the listing again for a minute (no other recipe's find waits).
  If it still does not show the key, the report says the key was made and stored in the first store, and not
  copied: find its id by its name in the listing. Run retire only once every consumer uses the new key.
- **Not carried over:** whether a key may enroll a Private Action Runner (Datadog does not take it when it
  makes a key).
- **A deleted key**: keylineage cannot undo a delete. Datadog's UI can restore a revoked key for 7 days;
  whether a key deleted through the API is one it keeps is not documented. A retire whose delete answers 404
  says the old key is no longer there.
- **An application key is not rotated** by this recipe.
- **Not yet run against Datadog itself.** Every request was checked against Datadog's API reference (its
  OpenAPI document) and a stand-in, not against a live organization. Not known until then: that key ids are
  lower-case UUIDs (from the reference's examples; a plan given another id is refused before it is made),
  which categories Datadog uses, whether an API delete revokes or removes a key, and whether a revoked key's
  name may be used again before its 7 days.

### An Azure Entra ID application secret (`rotate plan azure-app-secret`)

Entra ID application secrets and Azure Storage / AI account keys are rotated through `az` using the
signed-in Azure CLI session. For `azure-app-secret`, `introduce` appends a new client secret beside
the old one (`az ad app credential reset --append`) and stores it; `retire` deletes the old secret
once consumers have switched.

Required permissions for the signed-in principal:

| Recipe | Phase | Minimum Entra ID / Azure RBAC permissions |
|---|---|---|
| `azure-app-secret` | `check` (`--check-permissions`) | Microsoft Graph `Application.Read.All` (or app owner) to read the app and service principal |
| `azure-app-secret` | `introduce` / `retire` | Microsoft Graph `Application.ReadWrite.OwnedBy` (as app owner) or `Application.ReadWrite.All`, or Entra **Application Administrator** / **Cloud Application Administrator** role |
| `azure-storage-key` | `introduce` / `retire` | `Microsoft.Storage/storageAccounts/listKeys/action` and `Microsoft.Storage/storageAccounts/regenerateKey/action` (e.g. **Storage Account Key Operator Service Role**) |
| `azure-ai-key` | `introduce` / `retire` | `Microsoft.CognitiveServices/accounts/listKeys/action` and `Microsoft.CognitiveServices/accounts/regenerateKey/action` (e.g. **Cognitive Services Contributor**) |
| Any recipe writing to `azure-kv:` | `introduce` | Key Vault **Secrets Officer** (RBAC) or Key Vault access policy `Secrets: Set` (and `Get` when copying across stores) |

Endpoint pinning and preflight checks (`azure-app-secret` only):

- `--azure-cloud NAME` pins the Azure CLI cloud (`AzureCloud`, `AzureUSGovernment`,
  `AzureChinaCloud`, `AzureGermanCloud`) via `az cloud show`, verifying which authority and
  Microsoft Graph endpoints `az` targets (`graph.microsoft.com`, `graph.microsoft.us`,
  `microsoftgraph.chinacloudapi.cn`, `graph.microsoft.de`).
- `--azure-tenant GUID` pins the Entra tenant via `az account show --query tenantId`.
- `--check-permissions` adds read-only `az ad app show` and `az ad sp show` preflight steps so
  `rotate check` verifies the login can reach the application and service principal in Microsoft
  Graph before any secret is created.
- At `rotate check` and `rotate apply`, `AZURE_AUTHORITY_HOST` and `AZURE_IDENTITY_AUTHORITY_HOST`
  are checked: any non-HTTPS value or host outside Microsoft Entra authority hosts is refused.

```sh
keylineage rotate plan azure-app-secret --app-id APP_GUID --old-key OLD_KEY_GUID \
  --azure-cloud AzureCloud --azure-tenant TENANT_GUID --check-permissions \
  --store azure-kv:kv-prod/billing-client-secret --out entra.json
keylineage rotate check entra.json
keylineage rotate apply entra.json --approve HASH
```

`--azure-cloud`, `--azure-tenant`, and `--check-permissions` are `azure-app-secret`'s: other recipes
refuse them.

### Between introduce and retire: Kubernetes (`rotate plan kubernetes-sync`)

Once `introduce` has written the new key to Vault or AWS Secrets Manager, a cluster still holds the old
one. The External Secrets Operator copies it into a Kubernetes Secret only at its next refresh, and a pod
that read the Secret into its environment keeps the old value until it restarts. `kubernetes-sync` is the
step between `introduce` and `retire`: it makes no key and writes no store, so its one phase is `sync`.

```sh
keylineage rotate apply introduce.json --approve HASH
keylineage rotate plan kubernetes-sync --context prod-eu --namespace ml \
  --credential pinecone-prod --graph graph.json --out sync.json
keylineage rotate check sync.json
keylineage rotate apply sync.json --approve HASH
keylineage rotate plan pinecone-api-key --phase retire ...   # only once sync has run to its end
```

- **What it changes.** Each ExternalSecret gets a `force-sync` annotation, which makes the operator
  refresh it at once. The plan waits until the ExternalSecret's synced version
  (`status.syncedResourceVersion`) or its `Ready` condition is no longer what it noted first, then
  checks that the version is new and `Ready` is `True` with the reason `SecretSynced`. Only then does it
  restart each workload (`kubectl rollout restart`), one at a time, and wait for `kubectl rollout status`.
- **What it proves, and what it does not.** A plan that runs to its end shows that each ExternalSecret
  was refreshed from its store and wrote its Secret, and that each workload's new pods are running. It
  does not show that the value is the new one: no Secret is read. That holds only if `introduce`
  succeeded against the same store, server, namespace and region that the ExternalSecret's SecretStore
  reads. Run `kubernetes-sync` only after that.
- **Why the synced version, not `refreshTime`.** The operator writes both in one status update when a
  refresh succeeds. But a periodic refresh already under way when the annotation is set also writes a
  new `refreshTime`, from a fetch that may have been made before the new key was written. The synced
  version is made from the ExternalSecret's annotations, so it changes only on a refresh that saw the
  plan's own `force-sync` value.
- **Where the targets come from.** Name them (`--external-secret NAME`, `--workload deployment/NAME`,
  each repeatable), or give `--credential LABEL` with a graph. It finds the ExternalSecrets whose
  `remoteRef` names a stated copy of the credential, and the Deployments, StatefulSets and DaemonSets
  that read the Secret they make, by `env`, `envFrom` or a volume. A Secret is one object in a
  namespace, so a workload is matched to it by namespace and name, wherever in the scanned trees its
  manifest is. A plan with `--workload` and no ExternalSecret only restarts: after a rollout that
  failed and was mended, it restarts the workloads the first plan did not reach.
- **The cluster is always named.** A manifest does not say which cluster it is deployed to, so
  `--context` is required. Every command that asks the cluster names it and `--namespace`; the plan's
  first read, which reads only your kubeconfig, checks that it has that context. The context your shell
  has selected is never used, and a plan whose commands name more than one context is refused. A
  manifest that states no namespace is taken to be in `--namespace`, and the plan's reads find out if
  it is not.
- **Your kubeconfig decides where kubectl connects.** `--context` picks an entry of your kubeconfig;
  the server, its certificates and the login behind it (a token, or a credential plugin such as
  `aws eks get-token` or `gke-gcloud-auth-plugin`, which runs when the context is asked) are its own,
  as they are for `gcloud`. A context pointed at another cluster between plan and apply is not
  noticed: the plan names the context, not its server.
- **Before anything changes**, `rotate check` runs these reads, each once:
  - may this login patch each object, and list and watch each workload, as `rollout status` does
    (`kubectl auth can-i`)?
  - is each ExternalSecret `Ready`, and does it refresh when asked? With `refreshPolicy: OnChange`, or
    `Periodic` with a `refreshInterval` above 0, it does; with `CreatedOnce`, or `refreshInterval: 0`,
    it does not, and the check stops there;
  - does it write its Secret? With `target.creationPolicy: None` the operator writes nothing yet says
    `SecretSynced`, so the check stops;
  - does any of its `remoteRef`s pin a `version`?
  - is each Deployment unpaused, does each StatefulSet and DaemonSet use `RollingUpdate`, and has each
    StatefulSet no `partition` above 0? `rollout status` calls a partitioned rollout complete while
    the pods below the partition keep the old key.

  The graph does not keep an ExternalSecret's refresh or creation policy, so these are found by the
  check, not listed in the plan as not handled.
- **No Secret is ever read.** A read takes one fixed field of an ExternalSecret's status or spec, or of
  a workload's spec. A plan holds a `kubectl` command only in the shapes keylineage writes, so a plan file
  edited to read a Secret, run `exec`, use another `--kubeconfig`, `--server`, `--token` or `--as`, or
  call a plugin is refused. Your kuberc is left unread (`KUBERC=off`), so a command runs as written.
  The Secret's `reconcile.external-secrets.io/data-hash` annotation, made from its value, is not read
  either, nor the `message` of an ExternalSecret's condition, which a provider's error could fill.
- **The resource is named in full**, `externalsecrets.external-secrets.io`, so that another CRD of the
  kind `ExternalSecret` installed in the same cluster is never the one asked.
- **Only a refresh or a rollout is waited for.** A plan read back is refused if any other read is to be
  run again; a check runs every read once. A wait ends early on an answer that asking again cannot
  change: the object not found, the login refused, a rollout past its progress deadline, a rollout
  "only available for RollingUpdate" (an `OnDelete` strategy), or "no status viewer" for the kind.
- **If a refresh fails or never comes**, the plan stops before any restart. When `Ready` turns
  `False`, the wait ends and the operator's next tries are given up to 30 seconds (or `--sync-timeout`,
  if shorter); then the plan stops, showing the condition's reason (`SecretSyncedError`,
  `SecretImmutable`, ...). A refresh that never comes stops it when `--sync-timeout` is over. Pods keep
  the old key, which still works.
- **If a rollout fails or runs out of time**, the plan stops. Do not retire the old key. Past its
  progress deadline, its new pods are failing on the new key. Refused (`Forbidden`), it was not
  watched, and its pods may be fine or not: check it by hand. The reads before any change ask for
  `list` and `watch` on each workload, so a refusal here means the login's access changed since. Nothing is rolled back: the Secret already holds the new value, so
  pods rolled back would read it too. The workloads after it are not restarted: once the rollout is
  mended, a plan of `--workload` alone restarts them.
- **A rerun of the same plan** sets the same `force-sync` value, which changes nothing, so the plan
  sees no refresh and stops before any restart. Make a new plan: its value is the time it is made.
- **keylineage does not stop a retire plan.** It is made and runs whether or not sync ran, or
  succeeded: running it only after sync has run to its end is yours to do.
- **What the graph shows reading the credential another way** is listed in the plan as `not_handled`,
  each with why:
  - a Secret filled by the Vault Secrets Operator or the Secrets Store CSI driver;
  - a file the Vault Agent injector writes;
  - a Job, CronJob, bare Pod, ReplicaSet or Argo Rollout, and an object of a kind keylineage does not
    read (a Knative Service, say) whose containers read the Secret;
  - an ExternalSecret in another namespace, or one that pins a `version`. A pinned one fetches that
    version again on every refresh;
  - another ExternalSecret that writes the same Secret key from what is not a stated copy: its next
    refresh may write the old value back;
  - an ExternalSecret whose store the scan did not find, reading a key like the credential's;
  - what the scan could not read in the manifests it read: a templated name, a `dataFrom.find` or a
    generator, a kustomize transform not applied, a `ClusterExternalSecret`, a manifest (YAML, JSON or
    a Helm `.tpl`) that was not read in full. A kind, name or Secret a template writes is shown as
    `(templated)`. Only what may be in the plan's namespace is listed. An entry that names a Secret is
    judged by that Secret's namespace, which its own document gives, whatever else its file holds. Any
    other entry is judged by its file: a file whose objects the graph shows only in another namespace
    is not listed, and a file the graph shows nothing of is. So an ExternalSecret the scan could not
    read, in a file of its own that states another namespace, is still listed as one that may bear on
    this plan. An object of a kind not read that reads only other Secrets is not listed. At most 20
    are listed, and each line is at most 1,000 characters. What is left out is counted, on a line of
    its own; `keylineage scan` shows each.

  What the scan could not see is not listed: manifests outside the trees you scanned, objects made by
  hand or by another tool, and charts rendered elsewhere. Reloader's annotations are not read: a
  workload Reloader watches is restarted by both, which does no harm.
- **What a rollout does not wait for.** A Deployment's old pods, once terminating, are not counted by
  `rollout status`: one may still hold the old key for its `terminationGracePeriodSeconds`. A GitOps
  tool that heals drift (Argo CD's self-heal, Flux) may remove the `force-sync` annotation or revert
  `restartedAt`; that makes the operator refresh again, or a workload roll out again, which does no harm.
- **Not yet run against a real cluster.** What kubectl and the operator do is from their documentation
  and source, and every command has been tested against a stand-in only.

`--sync-timeout` (1 to 3600 seconds, default 120) and `--rollout-timeout` (1 to 3600, default 600) bound
each wait. A plan holds at most 64 steps: one, then seven for each ExternalSecret and six for each
workload. That is seven ExternalSecrets and two workloads, eight and one, one and nine, or none and
ten. Make several plans for more, each for some of them.

### Several environments (`--env`)

Most keys reach more than one cluster: dev, stage and prod. Each is declared once, in the workspace
file, and `--env` makes one plan for each, in the order given. Each plan is approved and applied on its
own, and a later one is not applied until the one before it has been.

A tree with a base and three overlays, each deployed to a cluster of its own:

```text
deploy/
  base/            kustomization.yaml, external-secret.yaml, search.yaml
  overlays/dev/    kustomization.yaml (resources: [../../base])
  overlays/stage/  kustomization.yaml (resources: [../../base])
  overlays/prod/   kustomization.yaml (resources: [../../base, index.yaml]), index.yaml
```

```toml
keylineage = "workspace"
version = 1
root = "."
copies = "statements/copies.toml"

[environments.dev]
context = "kind-dev"
namespaces = ["ml"]
paths = ["deploy/overlays/dev/**"]

[environments.stage]
context = "stage-eu"
namespaces = ["ml"]
paths = ["deploy/overlays/stage/**"]

[environments.prod]
context = "prod-eu"
namespaces = ["ml"]
paths = ["deploy/overlays/prod/**"]
```

```sh
keylineage scan keylineage.toml --json graph.json
keylineage rotate plan kubernetes-sync --env dev,stage,prod --workspace keylineage.toml \
  --credential pinecone-prod --graph graph.json --out sync.json
# writes sync.dev.json, sync.stage.json and sync.prod.json, each with its own hash
keylineage rotate apply sync.dev.json --approve DEV_HASH
keylineage rotate apply sync.stage.json --approve STAGE_HASH   # refused until dev has run
keylineage rotate apply sync.prod.json --approve PROD_HASH     # refused until stage has run
keylineage rotate plan pinecone-api-key --phase retire ...     # only once sync.prod.json has run to its end
```

Retire the old key only after the last plan, `sync.prod.json`, has run to its end: until then, stage
and prod may still hold it. Every plan before the last says so, naming the last.

- **An environment.** `context` is one context of your kubeconfig. `namespaces` are one or more, one
  plan each; `--namespace` narrows that to one. `paths` are globs over the tree's files as the graph
  names them (`*` inside one name, `**` across directories). A glob of every file (`**`, `*/**`), or
  of every name at one depth (`*`, `*/*`), is refused: it would take in every other environment's
  manifests. Two environments may share a context
  only with no namespace in common. A table keylineage cannot take is refused, saying why.
- **An environment of several namespaces.** A manifest that states its namespace is in that
  namespace's plan. One that states none is in no plan of the environment, and is listed: which
  namespace it is deployed to is not known. Say which, as a table of each namespace's own globs:

  ```toml
  [environments.prod]
  context = "prod-eu"
  [environments.prod.namespaces]
  ml = ["deploy/overlays/prod-ml/**"]
  web = ["deploy/overlays/prod-web/**"]
  ```

  `paths` may stand beside the table, for manifests that state their namespace.
- **Overlapping environments.** Two environments that take in one object only by different globs
  are refused: `deploy/**` or `**/*.yaml` in prod takes in dev's overlay too, and so does a glob naming
  one of dev's files. Two that name a folder by the same glob deploy it to two clusters, and each plan
  has its objects: one overlay both declare, or plain `shared/**` manifests beside each one's own
  overlay, or a file both name. The same glob counts so only when:
  - It takes in at most one unit: a folder the graph's objects were read in (a plain folder, or an
    overlay with the bases it takes in), each as it is; or one the scan recorded as holding a
    kustomization file (by another name, where that folder gives it for one of kustomize's own, a link to one included, and a linked folder that leads
    out of the root or to nothing) that no object was read in and that holds no unit. A base the
    glob deploys with the one kustomization taking it in is that one's: `deploy/**` over
    `deploy/base` and the one overlay `deploy/overlays/prod` that takes it in is one unit. Whether a
    base is deployed on its own too, the tree cannot say, so a kustomization another takes in counts
    on its own unless it takes in no other (an overlay of a base always counts, as one chained on
    another, `resources: [../stage]`, may be deployed itself), and each kustomization taking it in
    is taken in by the glob too, takes in nothing else, and is in another folder (`overlays/stage`
    taking in `../prod` takes in a sibling, not a base). So a kustomization that only one other
    takes in, and that takes in nothing itself, is taken as that one's base: if it is also deployed
    on its own, name it by a glob of its own in each environment. No path tells such a base from an
    overlay one folder down taking in another (`envs/stage/eu` taking in `../../prod`), so each base
    taken so is said over each plan, and sealed in it as a `folded_NN` input, said again at check and
    apply: "envs/prod is taken as a base of envs/stage/eu, deployed with it by environments prod and
    stage (the glob 'envs/**'): if envs/prod is deployed on its own, name it by a glob of its own in
    each". Read it before approving. A kustomization that takes in several (an
    aggregator listing each overlay for CI or an app of apps, or an overlay of two bases) is never
    one with them: if only it is deployed, name its folder alone in both (`deploy/all/**`);
    otherwise plan each environment on its own, as what it takes in is read in its unit alone. So
    with an aggregator, each environment naming only its own overlay is taken, but neither plan
    holds the base's ExternalSecret, and each says so in a not-handled line. Where each overlay is
    one environment's own (two overlays over the same two bases), narrow the glob in each to that
    environment's own overlay. A
    kustomization file above two overlays never makes them one, whether it takes them in, is taken
    in by them (`k8s/` a base, `k8s/stage` and `k8s/prod` each taking `..`), or neither (an empty
    one, a link to nothing). `overlays/**`
    in both takes in each one's own overlay, and `**/common.yaml` each one's own `common.yaml`. If
    both do deploy each of several folders (`shared/app1`, `shared/app2`), name each by a glob of its
    own in each. Chained overlays (prod's `resources: [../stage]`) are kept apart by no glob, as
    stage's objects are read only in prod's unit: plan stage on its own, a workspace that declares
    only stage, with the paths it deploys (`overlays/stage/**` and `base/**`), and prod on its own
    too; retire the old key only once both plans have run.
  - Or the two name the same `paths`, one set of manifests deployed to two clusters, and the glob
    takes in at most one kustomization: `*.yaml` in a flat repo, or `k8s/**` over plain folders.
  - And neither environment takes the object in by another glob of its own too: with `shared/**` in
    both and `shared/es.yaml` in prod as well, prod claims that file as its own. Drop the extra glob,
    or name it in the other environment too.

  Which folders hold a kustomization, and which kustomizations each takes in, is what the scan
  recorded in the graph (`kustomizations` and `kustomization_resources`, graph schema 1.9), never the tree as it
  is when the plan is made, so a workspace of several roots, a linked overlay folder and a graph
  scanned elsewhere are judged alike. Where the workspace declares two or more environments, a graph
  without that record, or of schema 1.9 with it missing or not of folders, is refused by
  `--credential`: scan again. A render both declare is the same bytes deployed to both.
  Each such plan lists what it shares in its inputs as `shared`, naming the other environment, sealed
  with its hash.
- **Which objects are an environment's.** An ExternalSecret or a workload is an environment's when
  its file matches one of its `paths`, or when it is read in a unit that does. Kustomize: the scan
  follows an overlay's `resources` and `bases` inside the tree, and reads a base once in the unit
  of each overlay that takes it in. So `deploy/overlays/prod/**` takes in the base as prod deploys
  it, and the same base is dev's too, as dev deploys it. An object two environments take in is in both
  plans.
- **An overlay's namespace.** The scan applies a kustomization's `namespace:` as Kustomize does: to
  every object the overlay takes in, its bases' included, the outermost first. So an overlay with
  `namespace: ml-prod` deploys the base to `ml-prod`, and prod declares `namespaces = ["ml-prod"]`. A
  file taken in under two namespaces is given neither, and listed.
- **What the scan cannot place.** `namePrefix` and `nameSuffix` are not applied. A plan does not
  refresh or restart an object read in a unit they rename: it lists it, "read in overlays/stage, whose
  namePrefix keylineage does not apply: its name in the cluster is not pinecone; name it with
  --external-secret". Name it by its name in the cluster, in a plan of that environment alone. A graph
  scanned by a keylineage before graph schema 1.8 does not list them, and `--credential` refuses it:
  scan again. One before 1.9 does not record the kustomizations, and is refused where the workspace
  declares two or more environments. A Secret of the same name made by an overlay no environment declares (a `qa` or `preview`
  overlay of the same base) is that overlay's, never the environment's own; nor is one a renamed
  ExternalSecret writes the same as one of that name an unrenamed ExternalSecret of the environment
  writes, so the renamed one is still listed. A remote base (`git::`, `github.com/...`) is not followed, and is
  listed. A transform the scan does not apply (`patches`, `components`, `replacements` and the rest)
  is listed, as before.
- **A chart.** A chart's templates are the same files in every environment, so a chart is told apart
  by its render: name the render an environment deploys under `renders` (a file down from the
  workspace file's folder; a link is not followed, and a linked folder may not lead out of it). A plan of an environment is refused unless its
  graph was scanned with that render ("environment dev deploys renders/dev.yaml, which graph.json was
  not scanned with"). One scan reads one render of a chart, so scan each environment's render on its
  own and give each plan its graph: `--graph dev=graph.dev.json --graph prod=graph.prod.json`. A plain
  `--graph G` is the graph of every environment not named. The chain holds across them:

  ```sh
  keylineage scan keylineage.toml --rendered charts/api=renders/dev.yaml --json graph.dev.json
  keylineage scan keylineage.toml --rendered charts/api=renders/prod.yaml --json graph.prod.json
  keylineage rotate plan kubernetes-sync --env dev,prod --workspace keylineage.toml \
    --credential pinecone-prod --graph dev=graph.dev.json --graph prod=graph.prod.json --out sync.json
  ```
- **What no environment takes in** is never guessed into one. Each such object the plan would have
  taken is listed as not handled, with its file and line and the unit it was read in. Add its path
  to the environment it is deployed to, or plan it with `--context`. What another environment takes in
  is that environment's cluster, and left out of this plan. So is what the scan could not read in a
  file only another environment takes in: an entry is judged by the units its file is read in, or by
  the file alone, and counted on one line. What the scan could not read in a file no environment
  takes in is in every plan. A plan lists at most 20 lines of each kind, then a count of the rest,
  and names at most 5 ExternalSecrets in one line.
- **Files.** `--out sync.json` writes `sync.ENV.json`, or `sync.ENV.NAMESPACE.json` for an environment
  of several namespaces. A chain never leaves out an environment `--env` names: one that gets no plan
  at all refuses the chain, with what it lists: "environment prod gets no plan: the graph shows no
  ExternalSecret that copies pinecone-prod in namespace ml (what it does not plan is listed above):
  check that its paths take in its manifests; or refresh it by hand and leave prod out with --env
  dev,stage". A typo in its `paths` is the usual cause. Refreshing by hand does not unblock the chain:
  it goes with leaving the environment out. A namespace of an environment that has another plan is
  left out, with a line that says so, only when nothing of the credential is there at all. A
  namespace that holds objects of the credential keylineage lists rather than plans (renamed, or
  written another way), and nothing it plans, refuses the chain with them: "environment stage holds
  objects of pinecone-prod keylineage does not plan in namespace ml2 (listed above): refresh them by
  hand and leave stage out with --env dev,prod (its namespace ml can be planned with --env stage
  --namespace ml)". When those objects state no namespace in an environment of several, the refusal
  names the mapping: "map their manifests under [environments.prod.namespaces], or state their
  namespace". The lines a refusal lists are each said once, at most 20 and a count.
- **What a chain leaves out.** When `--env` names some of the environments the workspace declares,
  each plan of the chain lists the others as not handled ("environment stage, which the workspace
  declares, is not in this chain: refresh what holds the credential there before the old key is
  retired"), sealed with its hash, and its retire line names them. `--namespace` in a chain plans that
  namespace of each environment; each other namespace that holds anything of the credential is said,
  with its lines ("environment stage, namespace ml2, is left out by --namespace ml, and holds objects
  of pinecone-prod: plan it too before the old key is retired"). Every plan is made, and
  every place it goes checked, before any is written: if one cannot be made, or a link or anything
  but a file is where one goes, none is. Each is written beside its place and then renamed into it.
- **The plan says which environment.** Its inputs record `env`, and each after the first records
  `after`, the hash of the plan before it. The text above the hash names the environment, its
  context and namespace, and the plan it runs after.
- **`--context` with `--env`** is refused unless it is that environment's context. `--context`
  without `--env` works as before, and its plans keep their hash.

**The order, and what it rests on.** `rotate apply` writes a log beside each plan it runs
(`sync.dev.json.log`), a line for each step, each with the run's id. The log is opened before
anything runs: a link, a FIFO or a folder where it goes is refused, not written through, and nothing
is run. A plan that records `after` is refused unless, in its own folder, the
log beside the plan of that hash shows a run with an `ok` line for every one of that plan's steps:
every read, every change, and every wait passed. A run that failed, or was cut short, does not
count; a later run that succeeded does. A check changes nothing and is not held back. The refusal
says which logs it could not read, and why.

It is a guard against applying plans out of order by mistake, not a control. What it proves is what
the log says, and no more:

- the log is a file: anyone who can write that folder can write one, and a log copied from elsewhere
  counts;
- the cluster may have changed since: by hand, by another tool, or by a GitOps controller;
- the context's name is what was checked, not the server it points to;
- only plans made together, by one `--env A,B,C`, are ordered. A plan made alone with `--env prod`
  records no `after`, and runs whenever it is approved;
- only logs named `PLAN.json.log` beside a plan of that hash are read, no link followed: at most 256
  of them, each at most 16 MiB. Keep each plan beside its log: when logs are there and no plan beside
  one has the hash, as when a plan was moved, renamed or remade after it ran, the refusal says so.

**One key for every environment, or one each.** When dev, stage and prod read the same store entry, it
is one credential, and `--env dev,stage,prod` orders its refresh across the three. When each reads its
own entry (`ml/pinecone-dev`, `ml/pinecone-prod`), each entry is a credential of its own in the
statement of copies, rotated by its own `introduce`, and synced by its own plan:

```sh
keylineage rotate plan kubernetes-sync --env dev --credential pinecone-dev \
  --workspace keylineage.toml --graph graph.json --out dev.json
keylineage rotate plan kubernetes-sync --env prod --credential pinecone-prod \
  --workspace keylineage.toml --graph graph.json --out prod.json
```

Each plan finds only what reads its own credential in its own environment's manifests: prod's plan
never refreshes dev's ExternalSecret. One `--env` list takes one credential, so plans of different
keys are not ordered by keylineage: apply them in the order you choose.

### A Pinecone key's first generation (`rotate plan --phase create`)

A key that has never been rotated by keylineage, or that does not exist yet, starts with `create`.
It makes the name's first key, `__V1`, with the role the name gives, and stores it. The key goes
from `pc` to the first store through a pipe; keylineage reads and prints none of it. Each further
store gets a copy, and `--link-names` adds the standardized twins, as `introduce` does:

```sh
keylineage rotate plan pinecone-api-key --phase create --organization=ORG_ID --project PROJECT_ID \
  --name PINECONE__DEFAULT__PROJECT_EDITOR__V1 --store 'vault:[secret]ml/pinecone#api_key' --out first.json
keylineage rotate apply first.json --approve HASH
```

It replaces no key, so it takes no `--old-key` and has no `retire`. The Vault secret must already
exist: a field is written alone, and the secret's other fields are kept. The next rotation is an
`introduce` of `__V2`, with the id `create` printed as `--old-key`.

### Standardized store entries (`naming plan --entries`)

A rotation with `--link-names` writes the new key under its standardized name beside the old one,
in every store, as the store spells the name:

| Store | Twin of the old entry | Its name |
|---|---|---|
| Vault | a field of the same secret | `PINECONE__PROD__PROJECT_EDITOR` |
| Databricks | a key of the same scope | `PINECONE__PROD__PROJECT_EDITOR` |
| Azure Key Vault | a secret of the same vault | `PINECONE--PROD--PROJECT-EDITOR` |
| AWS Secrets Manager | a secret on the same path, account and region | `ml/PINECONE__PROD__PROJECT_EDITOR` |
| AWS Parameter Store | a parameter on the same path, account and region | `/ml/PINECONE__PROD__PROJECT_EDITOR` |
| GitHub Actions | a secret of the same repository | `PINECONE__PROD__PROJECT_EDITOR` |

Key Vault takes no `_` in a name, so each is a `-` there; a policy's name holds no `-`, so the
spelling is undone exactly. A Secrets Manager twin is a new secret: before anything is made, the
plan reads the KMS key the old secret is under, and that no secret of the twin's name is there yet
(one that is stops the plan; one scheduled for deletion is not listed, and stops the write after
the key is made instead, so restore or delete it first). The twin is made under that key; its resource policy, tags and
replicas are not copied. A parameter twin is a SecureString with the old parameter's KMS key and
tier. A GitHub twin is read back by its name once written. An entry has no twin where the store
would not take the name: a Secrets Manager secret named by its ARN, a Key Vault name over 127
characters, a parameter led by `aws` or `ssm`, a GitHub name led by `GITHUB_`; the plan lists those
as `not_linked`.

A twin is a new place the key is read from, so whoever reads the old entry must be able to read
it: a Vault field or a Databricks key is under the same policy as its secret or scope, but an IAM
policy, a Key Vault role or a resource policy may name secrets one by one. Writing twins changes
nothing that reads a key. `naming plan --entries` moves references to Vault and Databricks twins;
for the other stores, move them by hand once the readers can read the twin.

Once those twins are stated
as copies of the credential, `naming plan --entries` moves every reference the files make to an old
entry so it names the twin instead:

```sh
keylineage naming plan DIR --policy naming.toml --entries --credential pinecone-prod \
  --copies copies.toml --probe databricks.json --out entries.json
keylineage naming apply entries.json --approve HASH --root DIR --probe databricks.json --copies copies.toml
```

- **The twin.** For each old entry, the twin is the one entry of the same secret or scope, stated as a
  copy of the same credential, whose name follows the policy. If there is none, or more than one, the
  old entry is listed with why. A Databricks twin must also be one a probe listed. A Vault probe
  cannot list a secret's fields without reading their values, so a Vault twin is taken as stated:
  apply the plan once the rotation that wrote it has run.
- **What moves.** `dbutils.secrets.get(SCOPE, KEY)`, `databricks secrets get-secret SCOPE KEY` and
  `{{secrets/SCOPE/KEY}}`; an ESO `remoteRef.property`, a CSI `secretKey` and argocd-vault-plugin's
  `<path:PATH#FIELD>`; hvac's `["data"]["data"]["FIELD"]` on a `read_secret_version` result, directly
  or through one local name; and a Vault Agent template's `.Data.data.FIELD` inside
  `{{ with secret "PATH" }}`. Each edit changes the name's own text and nothing else. The plan lists
  every edit by file and line, since the diff hides values.
- **What does not.** A reference written any other way: a computed name, a field read through `index`
  or kept in a variable, a read of the whole secret. Each one is listed for review, and its entry is
  not planned until it is handled.
- **One step.** Both entries hold the same value, so no fallback is written, and the old entry is
  left in place. `naming apply` checks, in a scan of the edited tree, that nothing refers to an old
  entry, that its twin gained exactly the references moved, and that nothing else in the graph changed.

### What may be purged (`naming purgeable`)

Once references have moved, `naming purgeable` lists each old entry that has a standardized twin,
as **eligible** (nothing in the files scanned refers to it) or **held**, with the file and line of
each thing that holds it. Nothing is deleted. For an eligible entry it shows the command a person
would run to remove it, as text to read before running:

```sh
keylineage naming purgeable DIR --policy naming.toml --copies copies.toml --probe databricks.json
keylineage naming purgeable DIR ... --format json --out purgeable.json   # a log to keep
```

- **What it cannot see.** Only the files scanned and the probes given are read: a reader in another
  repository, or one that computes the entry's name, is not seen.
- **No read log names an entry.** Vault's audit log records a read of a secret, never of one field,
  so a runtime read of the secret it shows is listed as a note to check, not a hold. No read log of
  Databricks is read.
- **Vault keeps versions.** The command removes the field from the latest version of the secret;
  earlier versions keep it until they are destroyed.

### Previewing the end state (`naming plan --end-state`)

Before starting any rename, `--end-state` runs a read-only projection of the whole result: every
environment variable that would be renamed (after both `introduce` and `retire`, plus finishing any
in-progress `retire`), every old Vault field or Databricks key and its standardized twin from the
policy, what would not change and why, and the ordered commands that plan each step:

```sh
keylineage naming plan DIR --policy naming.toml --end-state
keylineage naming plan DIR --policy naming.toml --end-state --format json --graph-out projected.json
keylineage diff current.json projected.json
keylineage ui projected.json --out projected.html
```

- **Changes nothing, writes no plan.** No file in the tree is modified, no vendor tool is run, no
  secret value is read, and no `plan_hash` or plan file is emitted. Each step still needs its own
  plan made against the tree as it is then.
- **Projected twins.** Each Databricks twin is marked `exists` (listed by a `--probe`) or
  `projected`; each Vault twin is marked `stated` (in `--copies`) or `projected`, since a Vault
  probe cannot list a secret's fields without reading their values. Entries whose standardized name
  or Vault mount cannot be determined without guessing are listed as not moved, with the reason.
- **Projected graphs are refused by write commands.** `--graph-out FILE` writes the scanned graph
  of an edited temporary copy marked `"projected": true`. Read-only views (`ui`, `diff`, `audit`,
  `naming check`) accept it; `clean plan`, `rotate plan --graph`, `rotate plan kubernetes-sync --graph`,
  `copies find`, and `classify` refuse it so nothing is removed, rotated, or probed on the strength
  of a projection.
- **Combining flags.** `--name`, `--rewrite-default-reads`, and `--rename-globals` apply to the
  projection; `--mode`, `--scope`, `--out`, `--entries`, and `--credential` are refused with
  `--end-state`.

## The known-key catalog

keylineage ships a catalog of the environment variables that vendors' own SDKs read as a key: names such
as `OPENAI_API_KEY` or `GITHUB_TOKEN`, reviewed by hand. The audit uses it to say a read is "in use as
a key". A name the review cleared (a public key, a count, an identifier, a path) is not listed as
spelled like a key. The catalog ships inside the package. If you find a name it judges wrongly, open an
issue.
