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

## The workspace file

Every input of a scan can be named in one TOML file, so the same answer can be reproduced by anyone
from one place. Commands that read a tree take the file in the tree's place: `scan`, `audit`,
`who-uses`, `explain`, `diagram`, `ui` and `suggest`.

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
non_secret = ["NODE_ENV"]
rendered = ["charts/api=renders/prod.yaml"]
```

```sh
keylineage audit keylineage.toml
```

Rules:

- **Each key is a flag, by its name**, and takes what the flag takes, in the same form. A key keylineage
  does not know is refused, as a misspelt flag is.
- **A path is from the workspace file's folder.** So the file means the same wherever it is checked
  out, and wherever keylineage is run from.
- **Flags given beside it add to its lists.** A single-value key (`avp_backend`, `copies`,
  `same_key`) given both ways is refused: which was meant is not known.
- **The same answer.** A workspace gives the same bytes as its inputs given as flags. The graph keeps
  no path of either.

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
| `--deploys DIR=REPOSITORY` (`deploys`) | A directory of deployment files deploys another repository's code. Its code and its environment names are then joined. |
| `--serves HOST[/BASE]=REPOSITORY` (`serves`) | A repository serves an API that others call. Each call is joined to its routes, and the keys compared. |
| `--var-file DIR=FILE` (`var_file`) | A Terraform root module reads a variables file that is not auto-loaded, as `terraform -var-file` does. The file's path is not kept, only its hash. |
| `--rendered CHART=FILE` (`rendered`) | A Helm chart's templates are read through what `helm template` wrote. Render with the values the environment deploys with. |
| `--probe FILE` (`probe`) | A store's record from `keylineage probe`. |
| `--probe-for DIR=FILE` (`probe_for`) | Several probes of one kind, and which one a directory reads. |
| `--avp-backend vault` (`avp_backend`) | argocd-vault-plugin placeholders read from this Vault. Without it, a placeholder's secret is "backend not stated". |
| `--copies FILE` (`copies`) | Statements that store entries hold the same credential. |
| `--same-key FILE` (`same_key`) | Statements that a read holds an entry's key, or another. |
| `--github-owner DIR=ORG` (`github_owner`) | A Terraform root module at DIR manages a GitHub organisation's secrets (`github_actions_organization_secret`). States which organisation, over what the provider block or the workflows say. |
| `--non-secret NAME` (`non_secret`) | A GitHub Actions secret that is configuration, not a credential. Such names are kept out of the key lists. |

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
  this file. The rest comes from `[naming.keys]`. The one provider known without being declared is
  Pinecone, which `rotate plan pinecone-api-key` names its keys after: a name it gives, and the
  standardized twins `--link-names` writes, are compliant under any policy, the default included.
- **Plans are exact and checked.** `naming plan` writes the edits and their hash; `naming apply`
  checks the hash and the scan of the edited tree before writing anything.

```sh
keylineage naming check DIR --policy naming.toml
keylineage naming plan DIR --policy naming.toml --out names.json
keylineage naming apply names.json --approve HASH --root DIR
```

`naming check` always exits 0; it reports and does not fail.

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
- **If `new-key-id` finds nothing**, the key was made and stored in the first store only: the run stops
  before the copies. Copy it to the other stores (or make and apply a plan with `--store` for each), and
  give its id, from the dashboard, to retire. Retire before that would leave the other stores' readers
  with a deleted key.
- **`curl` is not given** `CURL_HOME`, `SSLKEYLOGFILE`, `CURL_CA_BUNDLE`, `SSL_CERT_FILE` or `SSL_CERT_DIR`,
  so it checks the vendor's certificate against its default CA store only (on macOS's own curl, the
  system keychain). A TLS-intercepting proxy whose CA you gave through one of those variables stops the
  request; one whose CA is in the system store does not, and sees the request. A proxy named in
  `HTTPS_PROXY` is still used.
- **Retire** deletes the old key even if it was revoked. Run again after a retire that deleted it, it stops
  at the old key's read with a 404: the key is already gone.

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

A rotation with `--link-names` writes the new key under its standardized name beside the old one:
a field of the same Vault secret, or a key of the same Databricks scope. Once those twins are stated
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

## The known-key catalog

keylineage ships a catalog of the environment variables that vendors' own SDKs read as a key: names such
as `OPENAI_API_KEY` or `GITHUB_TOKEN`, reviewed by hand. The audit uses it to say a read is "in use as
a key". A name the review cleared (a public key, a count, an identifier, a path) is not listed as
spelled like a key. The catalog ships inside the package. If you find a name it judges wrongly, open an
issue.
