# Troubleshooting

Start with the two questions that most results raise: *what does this line mean*, and *what does
the exit code say*.

## Exit codes

Each command states its own result in its exit code. The codes below are the ones keylineage uses.

| Code | Meaning | Which commands |
|---|---|---|
| `0` | Done, and nothing to report beyond the output. | all |
| `1` | An error (a path that is not a directory, a missing file, an ambiguous name), **or** a finding. | errors: most commands. Findings: `pr-check` (a change adds one). Differences: `copies verify` (one copy holds another value). Not ready: `tools --for` |
| `2` | A usage error (an unknown flag), or the check could not be made. | argument errors: all. `pr-check`, `copies verify`, `copies find` and `classify` when the check cannot run (for these, an error is `2`, never `1`) |
| `3` | Incomplete: a probe or a fetch was stopped before it finished, so part of the answer is missing. | `probe`, `repos`, `copies verify` and `copies find` (one copy could not be compared), `classify` (one entry could not be classified) |

Two things to remember:

- `1` is not always "something is wrong". For `pr-check` it means the change adds a finding, which
  is what a CI job should fail on. For `copies verify` it means two copies differ.
- `3` is a partial answer, not a failure. Rerun the probe with more room (see below) before you
  trust what is missing from it.

## Reading the audit

The audit's groups, and what each means for what you do next:

| Group | What it says | What to do |
|---|---|---|
| **Dead candidates** | A store entry or Kubernetes Secret nothing read references. | Check the caveat printed beside it, then confirm with a probe. Do not delete on the audit alone. |
| **Broken references** | Code or config names an entry that does not exist. | Fix the name or create the entry. |
| **Not known** | A read that nothing binds, or that more than one binding fills. | Say which binding is meant (a statement, a workspace file), or add the missing input below. |
| **In use** | Something read references the entry. | Nothing; the listing says where. |

The audit prints short reasons in its lines. The ones you will meet most often:

| Reason | Meaning | Fix |
|---|---|---|
| `not probed` | No probe of this store was given. | Run `keylineage probe` for it and add `--probe FILE`. |
| `not-visible` | The probe's login cannot read that vault, scope, or secret. | Give the login the right, or accept that the entry is unseen. |
| `not-in-store` | A reference names an entry the probe, asked, does not hold. | Create the entry, or fix the reference. |
| `template-not-parsed` | A Helm chart's template is not YAML until rendered. | Pass `--rendered CHART=FILE`, from `helm template` with the environment's values. |
| `backend-not-stated` | An argocd-vault-plugin placeholder does not say which Vault. | Pass `--avp-backend vault`. |
| `probe-not-joined` | A probe's listing joins no repository that was scanned. | Give `--address DIR=HOST/OWNER/NAME`, or scan the repository it describes. |
| `kustomization-not-applied` | A Kustomize transform keylineage does not apply, so the unit's joins are uncertain. | Nothing in the tree to fix. Check that unit by hand; its names stay not known rather than dead. |
| `scheduled-deletion`, `not-usable` | A referenced secret is scheduled for deletion, or disabled or expired. | This is a broken reference. Fix the reference or restore the secret. |
| `read-at-runtime` | CloudTrail or Vault's audit log shows a program reading the entry at run time. | Nothing: the entry is in use, though no file names it. |

### Every kind, by group

Each heading the audit prints stands for one kind of finding. `keylineage diff` and `pr-check` name
the kind itself.

**Dead candidates.** A lead to check, never a verdict: each heading ends with what may still use
the entry.

| Kind | The audit says | What to do |
|---|---|---|
| `bound-not-named` | Bound to a name that the code it is bound for never names. | Look for code in a language keylineage does not read, or an image built elsewhere. With none, remove the binding: `keylineage clean bindings` writes the patch. |
| `workflow-env-unused` | Set in a workflow's `env`, and referenced by no step or code read. | Remove the workflow line, then scan again. An action may still read it. |
| `read-not-used` | Read by code, and never used. | Remove the dead code first and scan again, before any store entry is deleted. |
| `no-consumer-read` | Filled, and read by no workload in its unit. | Look for a workload defined outside the files read. With none, stop filling the key. |
| `no-reference-read` | Stored, and referenced by nothing read. | Only the repositories read were looked at. Scan the others that may use it, ask who reads it (`probe aws-secret-reads`, `probe vault-audit`), then `keylineage clean plan`. |

**Broken references.** Something is wrong as written.

| Kind | The audit says | What to do |
|---|---|---|
| `not-in-store` | Referenced, and the store has no such entry. | Create the entry, or fix the reference. |
| `scope-not-listed` | Referenced, and the Databricks workspace has no such scope. | Create the scope, or fix its name. |
| `version-gone` | Referenced, and the latest version of the secret is deleted or destroyed. | Write a new version or undelete it, or fix the reference. |
| `scheduled-deletion` | Referenced, and the secret is deleted or scheduled for deletion. | Restore the secret, or fix the reference. |
| `not-usable` | Referenced, and the store holds it disabled or past its expiry. | Enable or renew it, or fix the reference. |
| `retired-credential` | Sent to an endpoint of a credential kind its provider has retired. | Move to the kind of credential the provider issues now. |
| `copies-disagree` | Stated as a copy of one credential, and tagged in its store as a copy of another. | Correct the `--copies` statement, or the tag in the store. |
| `key-in-file` | A key written out in a file, not taken from a store. | Put the value in a store and reference it. Whoever read the file has the key, so replace it. |
| `key-mismatch` | Called with one key, and served by a route that reads another (`--serves`). | Bind both sides to one entry, or state that the two entries are copies (`--copies`). |

**Not known.** keylineage could not tell, and says what is missing rather than guess.

| Kind | The audit says | What to do |
|---|---|---|
| `no-binding-read` | Read by code, and bound by nothing read. | Scan the deployment files with the code, and state `--deploys DIR=REPOSITORY` where they are apart. `keylineage suggest` lists candidates. |
| `no-source-read` | Read by a workload, and filled by nothing read. | Find what fills the Secret (an operator, another repository, a chart to render with `--rendered`) and scan it too. |
| `multiple-bindings` | Read by code, and bound in more than one place. | Each binding is listed. Nothing to fix where each is one environment's; the audit does not pick one. |
| `bound-not-read` | Bound to a name that code holds, in no form read as a read. | Check the code by hand: a helper of its own may read the environment. |
| `set-in-file` | Read by code, and set in a file that names no store. | Look at the file: where its value comes from is not written. |
| `entra-broad-permission` | Entra ID identity holds broad or privileged permissions (RBAC or Graph). | Scope down the Entra app's Microsoft Graph app roles or Azure RBAC role assignments before relying on or rotating the credential. |
| `file-not-read` | Stored or bound, and a file that may reference it was not read. | Fix or render the file and scan again. `clean plan` refuses such an entry until then, or until `--accept-unread` names it. |
| `not-probed` | Referenced, and not asked by the probe. | Run the probe for that store, region or scope, or again with more room if it stopped (exit 3). |
| `not-visible` | Referenced, and not visible to this login. | Give the probe's login the right to list it, or accept that it is unseen. |
| `backend-not-stated` | Named by an argocd-vault-plugin placeholder whose backend was not stated. | Pass `--avp-backend vault`. |
| `mount-not-written` | Stored, and possibly meant by a reference that does not write its mount. | Check which mount the reference reads. The entry is not called dead while it may be meant. |
| `vault-not-written` | Stored, and possibly meant by a reference that does not write its Key Vault. | Check which vault the deployment gives the reference. |
| `name-not-written` | Stored, and possibly read by a workflow read that does not write the secret's name. | A workflow reads `toJSON(secrets)`, `secrets[...]` with a computed name, or passes `secrets: inherit` to another repository's workflow. Check what it reads; the entry is not called dead while it may be read. |
| `version-not-known` | Stored, and possibly meant by a path under a mount whose KV version is not known. | Probe again with a login that can read the mount's version. |
| `account-not-stated` | Held in some of the AWS accounts probed and not in others, and nothing says which it reads. | State which probe the directory reads: `--probe-for DIR=FILE`. |
| `server-not-stated` | Held in some of the Vault servers probed and not in others, and nothing says which it reads. | State which probe the directory reads: `--probe-for DIR=FILE`. |
| `workspace-not-stated` | Held in some of the Databricks workspaces probed and not in others, and nothing says which it runs in. | Check where the job runs. It is called neither dead nor broken meanwhile. |
| `kustomization-not-applied` | Read or filled under a kustomization with unfollowed resources or unapplied transforms. | Check that unit by hand; its names stay not known rather than dead. |
| `key-not-traced` | Called with a key, served by a route that reads one, and one side is bound to no entry read (`--serves`). | Scan what binds that side, so both keys lead to an entry. |
| `served-unchecked` | Called with a key, and served by a route that reads none here (`--serves`). | A check in middleware is not read. Check it by hand. |
| `organisation-not-named` | Stored for a GitHub organisation, and named by no workflow read. | Repositories that were not read may use it. Scan them (`repos fetch`) before calling it unused. |

## Common messages

**`keylineage: 'aws-sm' is in the id of 2 store entries; name one in full`**

The name you gave `who-uses` or `explain` matches more than one entry. Pass the full id it lists:

```sh
keylineage who-uses WORK 'aws-sm:prod/rag-api/db#password'
```

**`keylineage: no store entry's id contains 'x'`** and **`keylineage: no node id contains 'x'`**

Nothing in the graph matches. Use a shorter part of the id, or run `keylineage scan WORK --json graph.json`
and search that file.

**`keylineage: /path is not a directory`** and **`[Errno 2] No such file or directory`**

The path is wrong, or it is relative to a different folder. A workspace file's paths are from the
file's own folder, not from where you run keylineage.

**`keylineage: the base origin/main could not be checked out: ... invalid reference`**

`pr-check` needs the base commit. In CI, check out with full history (`fetch-depth: 0` on GitHub,
`GIT_DEPTH: "0"` on GitLab). Locally, run `git fetch origin main` first.

**`keylineage: naming policy '...' ... No such file or directory`**

The `--policy` path is wrong. It is read from where you run the command, not from the tree.

**A workspace key is refused.**

A key keylineage does not know is refused, as a misspelt flag is. Keys are the flag names without the
dashes, with `_` for `-`: `same_key`, `avp_backend`, `probe_for`. A single-value key given both in
the file and on the command line is refused too, because which was meant is not known.

**`usage: keylineage ...`** with `error: ...`

An argument is wrong. The usage shows the flags; `keylineage COMMAND --help` lists them all.

**`keylineage tools --for "probe vault-kv"` exits 1**

The tools that command needs are not ready. `keylineage tools` says why for each: not installed, not
logged in, the session has expired, or too old (curl before 8.3, or one whose version cannot be read). For `rotate openai-api-key`, it also
says whether `OPENAI_ADMIN_KEY` is set and not empty, never its value: give it to that command as
`OPENAI_ADMIN_KEY="$OPENAI_ADMIN_KEY" keylineage tools --for "rotate openai-api-key"`. Run the tool's own login command yourself. keylineage never runs
a login.

**`a Databricks bundle (/databricks.yml) is in /, where keylineage runs its tools: remove it first`**

keylineage runs every tool in `/`, and runs none while a Databricks bundle is there: the Databricks
CLI would act on the bundle's workspace, not the one you named. Only root can put a file in `/`.
Remove it (as root), then run the command again. A step or a copy says "could not be run:" before
it; `keylineage tools` and each probe say "not run:" for each tool, rather than "not installed".

**`the folder keylineage was started in is gone, and AWS_CONFIG_FILE is relative to it: start keylineage in an existing folder, or make the path absolute`**

A path variable (here `AWS_CONFIG_FILE`) is relative, so keylineage makes it absolute against the
folder it was started in before running a tool, and that folder has been deleted. `cd` to an
existing folder, or set the variable to an absolute path. Nothing was run.

## A probe is incomplete (exit 3)

A probe stops at a limit or a failure, and records what it did not ask. Each probe's limits are in
[probing secret stores](probes.md#the-probes). To finish it:

- **Vault**: raise `--max-requests`, or name the mounts with `--mount`.
- **GitHub**: raise `--max-requests`, or give the repositories with `--repository` instead of the
  whole inventory.
- **AWS CloudTrail**: raise `--max-events` or narrow `--days`. Each `aws` call reads one page of up to 50 events with its
  own 60-second timeout, so if a later page times out, the events already read are kept and the probe reports what was not
  read.
- **Databricks**: raise `--max-scopes`, or lengthen `--pause` if the workspace is rate limiting you.
- **Google**: the probe stops on a quota message. Wait, then rerun.

## Progress lines

On a terminal, a long command draws one line on standard error: what it is doing, the elapsed time, and
a bar. That line is not printed when standard error is not a terminal, so in CI logs it does not
appear. To hide it on a terminal, redirect standard error: `keylineage audit . 2>/dev/null`.

## Reporting a bug

Open an issue on [the repository](https://github.com/keylineage/keylineage/issues) with:

- the command, the version (`keylineage --version`) and the exit code;
- a minimal synthetic tree or record that shows the problem. Never include a real secret value, a
  real store identifier you would not share, or a real repository's private names;
- what you expected, and what keylineage printed.

For a security problem, use [SECURITY.md](https://github.com/keylineage/keylineage/blob/main/SECURITY.md)
instead.
