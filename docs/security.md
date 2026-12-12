# Security and privacy

keylineage is built on one rule: **it reads no values, by default, and never stores, logs, or transmits one.** It maps
where secrets are named, stored, and used. It does not look for values, so it is not a leak detector,
and nothing it writes can contain one.

This page says what keylineage reads, writes and asks, and what you have to trust. The short form of the
rules is in [SECURITY.md](https://github.com/keylineage/keylineage/blob/main/SECURITY.md), which also says
how to report a vulnerability.

## What it reads

- **Source files and configuration** in the trees you give it: code, deployment files, CI workflows,
  Terraform, Helm renders, and the like. Files are read as text. It skips directories that hold tools
  or installed packages (`.venv`, `node_modules`, `.terraform`), and its own worktrees (`.worktrees`,
  `.claude/worktrees`). It never reads `.git`.
- **Files you name**: probe records, statements, workspace files, Helm renders, Terraform variables
  files. A variables file's path is not kept in the graph, only its SHA-256.
- **Output of vendor tools**, when you run a probe or a remote walk. Each command is asked for names,
  identifiers and dates, and for nothing else: list commands are given a query for named fields, so
  free-text tags and descriptions are not printed.

File reads refuse symbolic links and special files, so a link in a checked-out repository cannot send
the reader to another file.

## What it writes

Every output is names, locations, and hashes:

- the graph (`--json`), the audit, the `explain` and `who-uses` views, the `ui` page and the `diagram`
  page;
- probe records;
- naming, cleanup and rotation plans, and the YAML patches of `clean bindings`;
- the pull request comment.

Locations are repository-relative paths and line numbers. A graph keeps no absolute path: the same
tree checked out in two places gives the same bytes. A naming plan keeps no tree path either, so a
reviewer can make the same plan and approve the same hash.

An endpoint a key is sent to is named by the host and path written in the code (`endpoint:GET:api.example.com/v1/users/{}`).
The query string and any `user:password@` are left out, and a path segment shaped like a key (a
vendor token, a Telegram bot token, a Slack webhook's secret, a long random-looking run) is put as
`{}`, the same as a part the code computes.
Text the code keeps in a constant or a variable is put into an endpoint only where it starts the
URL (a base URL kept in a constant), or is a path that starts with `/`; anywhere else, and anywhere
in the query string, it is `{}`. The Python, Go, Rust and Java readers also take a host a name holds
right after `https://`, and never take the text of a name that says it holds a key (`API_TOKEN`).

A rotation plan holds the commands that rotate a credential, and the store identifiers they use. It
never holds the new value: that moves between the vendor tools through an operating-system pipe.
The value is written only to the stores the plan names: AWS Secrets Manager, Parameter Store (a
SecureString already there, under the KMS key and tier it has), Azure Key Vault, Databricks scopes,
Google Cloud Secret Manager, Vault KV version 2 and a repository's GitHub Actions secrets. Every
writer takes it on standard input, never as an argument; `gcloud` runs with
`CLOUDSDK_CORE_LOG_HTTP=false`; `gh` seals it with the repository's public key before it sends it.

A plan is a file anyone may hand over, so keylineage checks what it would do, not only its hash:

- A step that carries a value starts with a create as keylineage writes it, option for option
  (`aws iam create-access-key`, `az ... credential reset`, `pc api-key create`, a `curl` POST to the
  path that makes a key, ...), or with the read of one of the plan's own stores. It passes the value
  only through filters keylineage writes, to the write to one of the stores the plan names, rebuilt
  from that store and compared word for word.
- A step that carries no value runs only a command keylineage writes that prints none: a `curl` GET
  only of a path keylineage reads, or a DELETE of a key; a `gh` read only of a store the plan names;
  an Azure command only with the options and `--query` keylineage gives it. It gives no tool a file
  or a URL to read (az `@FILE`, aws `file://`, `fileb://`, a URL), which a failed command could say back.
- A plan that writes to a Databricks workspace it names first checks that its profile asks that
  workspace.
- Before any step runs, in a check too, a `vault` command goes only to the server and namespace this
  shell asks (`VAULT_ADDR`, `VAULT_NAMESPACE`). An AWS secret named by its ARN is written only in the
  account this shell's `aws` reaches. `rotate check` and `rotate apply` say where each value goes.

A plan edited to leave the writer out, to give it another option, or to run a create or a store's
read on its own is refused even when its hash fits, naming the step and what broke the rule. Were a
step that may print a value ever run, what it printed would be neither shown nor logged: "(output not
shown)" stands in its place. The
aws tool writes it nowhere else: before any step runs, the plan asks whether the profile keeps the
tool's history (`cli_history`, which would keep every request and answer in
`~/.aws/cli/history/history.db`) and stops if it does; every aws command is given
`AWS_CLI_HISTORY_FILE=/dev/null` besides, and `copies find --read-values` asks the same question
as `copies verify` before it reads an AWS value. The tool is sent to AWS's own endpoint, and given
no `AWS_ENDPOINT_URL*` or `AWS_DATA_PATH`, nor `AWS_CA_BUNDLE` but to a probe; no plan, `copies` read or aws probe
is run at all where one of the endpoint variables is set or the profile names an `endpoint_url`, a
`services` section or a `data_path`, so what is meant for a stand-in such as LocalStack never acts
on, or reads, AWS. A proxy that intercepts TLS, with its CA given to the tool through the profile's
`ca_bundle`, could read a value sent or read, so a plan or `copies` read under a profile that names
one is refused too. The aws probes send and read no value, and the tool never sends the secret key,
so they run under one (or `AWS_CA_BUNDLE`), and their summary says that aws trusted that CA. Nor is any run where
`~/.aws/cli/alias` names an alias for a command keylineage runs, or where `~/.aws/models` is there
at all, as a model there may name any host. A plan's `aws` command may give the tool only `--profile`, `--region`, `--output`
and `--query` of its own options, so an edited plan cannot add `--endpoint-url`, `--ca-bundle`,
`--no-verify-ssl` or `--debug`.

`gh` asks only github.com, or a GitHub Enterprise Server host you list in keylineage's own settings
(`$XDG_CONFIG_HOME/keylineage/config.toml`, or `~/.config/keylineage/config.toml`; `[github]
hosts`): a plan or graph that names another host is refused before any step runs, since `gh` would
send `GH_ENTERPRISE_TOKEN` there (it does to every host but github.com, `*.ghe.com` and
`github.localhost`) and seal the value with whatever key that host gave. Every `gh` command of a
plan must be the one keylineage writes for its store, whole, so no option or URL added to it reaches
another host. The settings file is read only when it is a regular file, yours, and written by no one
else (or a link to such a file, or to one of root's), and is looked for only under an absolute
home folder. Only `gh` is given a GitHub token, the
enterprise ones only for a listed host, in a plan and in a probe alike (a probe of an unlisted host
is refused), and `gh` is given no `GH_HOST`, `GH_REPO` or CA of the shell's (`SSL_CERT_FILE`,
`SSL_CERT_DIR`). `repos` gives a GitHub token to `gh` and to `git` with `gh` as its credential
helper, and to no `glab`.

`rotate check` and `rotate apply` add a line for each step to a log beside the plan
(`PLAN.json.log`). The log is opened before any step runs. A link or anything but a regular file where
it goes is refused, not written through, and the run changes nothing; so is one where a plan goes.

## What it asks

- **Vendor tools, and `curl` for a vendor with none.** `keylineage` has no network code of its own. Remote
  requests are made by `gh`, `glab`, `aws`, `az`, `gcloud`, `vault`, `databricks`, `pc`, `kubectl` or `git`, each
  with the login its owner already set up. A vendor with no tool of its own (OpenAI, LangSmith, Datadog) is asked with `curl`, in one
  fixed shape that keylineage writes and checks, reading no `.curlrc`: `curl` sends that vendor's admin key,
  which you give keylineage's process in an environment variable (`OPENAI_ADMIN_KEY`, `LANGSMITH_ADMIN_KEY`, Datadog's `DATADOG_ADMIN_API_KEY` and `DATADOG_ADMIN_APP_KEY`), and reads it there
  itself. keylineage's process inherits it from your shell, as any program does, never reads it, and
  passes it to no program it starts but a plan's `curl` for that vendor. A plan's `GET` is only to a path that
  vendor's recipe reads, at apply as at check, and a `GET` whose answer holds a key's value (Datadog's read of one
  API key) is never written or run. Export it, and every other program your shell
  starts gets it too: give it to the one command instead (configuration). It never holds a token, never reads a credential
  file, and never asks for a scope.
- **No shell.** Each tool is run with an argument list, never through a shell, and only five modules
  start a process. The test suite checks both.
- **Each tool runs in `/`.** Not in the folder keylineage was started in, where a Databricks bundle
  (`databricks.yml`) or a Python module could change what a tool does. Each is given no `PYTHONPATH`
  (or Python's other start-up variables) and none of the Databricks CLI's bundle variables, and a
  path variable given relative to your folder is made absolute first. Nothing runs while `/` holds a
  bundle. `git` and `gh`, acting on a repository, run in it, without those variables too.
- **Read-only, unless you approve a change.** Probes and scans only read. A cleanup or rotation runs
  only when you approve its hash, and `check` runs a plan's read steps without changing anything.
- **Copies are compared by keyed digests, and only when you ask.** With `--read-values`, `copies
  verify` and `copies find` hash each value under a key made for that one run, in a separate program
  the store's tool is piped into, and the digests are compared. No value passes through keylineage.
- **Remote value shapes are classified only when you ask.** `classify` prints its dry-run plan first
  and reads nothing until `--read-values` is passed (never enabled during a default `scan` or `ui`
  build). With `--read-values`, each store's tool pipes the value directly into the same isolated
  program (`verify.HASHER`), which emits only a closed-vocabulary shape label (plain configuration
  shapes such as `number`, `boolean`, `email`, `duration`, `log-level`, `region`, `domain`, or
  credential-free `origin`; known vendor credential formats; or `unknown`) and never raw values,
  prefixes, lengths, or digests. Unmatched values are never demoted by entropy heuristics. Because
  reading values requires value-read permissions and records access in `LastAccessedDate` and Vault
  audit logs, `classify --read-values` prints an audit-trail warning before running any store tool
  and enforces the same AWS `cli_history` / endpoint / account and Vault server guards as `copies`.
- **A part of a value is shown only on a second word.** `copies find --show-part` prints a vendor's
  public label inside its key, or the last four characters of a value of twenty or more, at your
  terminal. It is in no graph, plan, log or file. Nothing else shows any part of a value.

## What you have to trust

- **The vendor tools and their logins.** keylineage takes the names and dates they print as true. It
  reads what the tool says, not what the store holds beyond that.
- **Your repositories.** Parsing is defensive: the tree-sitter parsers run on threads with stacks sized
  to their input, and YAML and JSON loaders enforce size and nesting limits. But keylineage reads what you
  point it at.
- **Pull requests from forks.** The PR check reads the head of the change and never runs it. Use
  `pull_request` (not `pull_request_target`) on GitHub so the head of a fork is never given your
  secrets. See [pull request checks](ci.md).

## Least privilege

- **Probes need list and metadata access, never read-value access.** Give each probe a login that
  can list names, and nothing that reads values. Each probe's access is in [probing secret
  stores](probes.md#the-probes).
- **Cleanup and rotation need write access.** Run `clean plan` or `rotate plan` first, read the steps,
  check the read steps with `check`, then approve the hash it printed.
- **`rotate plan kubernetes-sync` needs `get` and `patch` on the ExternalSecrets; `get`, `patch`,
  `list` and `watch` on the Deployments, StatefulSets and DaemonSets; and nothing on Secrets.** That
  is the ExternalSecrets it refreshes (`externalsecrets.external-secrets.io`) and the workloads it
  restarts, in the one namespace it names: `rollout status` lists and watches the workload it waits
  on. Before it changes anything, the plan asks the cluster for `patch`, `list` and `watch`
  (`auth can-i`), and its reads (`get`) need the rest. It never
  reads a Secret, so a Role without `secrets` in it is enough.
- **Probe records are sensitive.** They list your secrets' names, their identifiers and their dates.
  Keep them with your internal configuration, not in a public repository.
- **Reports are names too.** A graph, audit or page shows which code uses which name. Treat them as
  internal, even though they hold no value.

## What it cannot tell you

- **That something is safe to delete.** A dead candidate is a lead: a read it cannot see, a
  workload outside the tree, or a consumer in another language may still use it. The audit says what
  it could not see.
- **Who read a secret.** keylineage learns this only from AWS CloudTrail and Vault's audit log, and only
  when you run the matching probe. Other stores keep such logs too, and keylineage does not read them.
- **That the plans of several environments ran in order.** A plan of `--env` that runs after another
  is applied only when the other's log shows it applied with every step ok. That is a guard against
  applying them out of order by mistake, not a control: anyone who can write the plans' folder can
  write a log that satisfies it, and the cluster may have changed since.
- **Anything outside the trees and probes you gave it.** An image built elsewhere, a repository it was
  not given, or a store it was not asked about is not in the graph.

## Reporting a problem

Report a security issue privately, as [SECURITY.md](https://github.com/keylineage/keylineage/blob/main/SECURITY.md)
describes. Describe the class of problem and a minimal, synthetic reproduction. Never put a real secret
value in a report, an issue, or a test fixture, and redact store identifiers that you would not share.
