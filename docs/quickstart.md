# Quick start

This walks through keylineage on the sample tree that ships with the source (`examples/sample`). It
is a small app that uses most of the forms keylineage reads: Python, TypeScript, a Helm chart,
Kubernetes manifests, GitHub Actions, Terraform, and Azure and AWS deployment files. Nothing in it is
a real secret. The commands are the same on your own repository.

You need keylineage installed ([install](install.md)) and a checkout of the repository, which contains
`examples/`.

## 1. Audit the tree

```sh
keylineage audit examples/sample
```

The audit prints four groups. The first lines look like this (trimmed):

```text
keylineage audit: 1 repository; 15 store entries in use, 6 dead candidates, 0 broken references, 10 not known
  not probed: vault, aws-secretsmanager, aws-ssm, azure-keyvault, databricks, github-actions-secret. What is stored there and referenced by nothing cannot be seen from files.

Dead candidates (6)
  Bound to a name that the code it is bound for never names (1): code in a language that is not read, a name put together in a way that was not seen, or an image built elsewhere, may still read it
    aws-sm:prod/rag-api/db#password   as DB_PASSWORD   aws/template.yaml:7
  Filled, and read by no workload in its unit (2): a workload defined outside the files read may still read it
    k8s-secret:argo:_/batch-providers#langsmith   argo/secret.yaml:9
  ...

Not known (10)
  Read by code, and bound by nothing read (2)
  ...

In use (15): something that was read references it
  ...
```

Read the groups in this order:

- **Dead candidates**: a store entry or a Kubernetes Secret that nothing read in the tree
  references. Each line says why it is only a candidate: a name bound to code that never reads it,
  a Secret that no workload in its unit mounts, or something that only a dead candidate references.
  A dead candidate is a lead to check, not a verdict.
- **Broken references**: code or config that names a store entry which does not exist. Empty here.
- **Not known**: names code reads that nothing read binds, or that more than one binding fills. The
  audit does not guess which one is right.
- **In use**: store entries that something read references, with where.

The "not probed" line matters. Files alone cannot say what a store holds. Add a probe to settle it,
and [probing secret stores](probes.md) explains how. Without a probe, "unused" means "nothing that
was read uses it".

## 2. Trace one name

```sh
keylineage explain examples/sample pinecone
```

`explain` prints every node whose id contains the text, and the links on each. A slice of the
output:

```text
azure-kv:example-kv/pinecone-api-key  (azure-keyvault)
    bound-to  <-  env:.:PINECONE_API_KEY [one of several: azure/functionapp.bicep]   azure/functionapp.bicep:10
    mentions PINECONE_API_KEY  <-  file:azure/functionapp.bicep   azure/functionapp.bicep:10
provider:pinecone  (provider)
    sent-to  <-  env:.:PINECONE_API_KEY   app/rag.py:9
vault:[secret]ml/pinecone#api_key  (vault)
    synced-from  <-  k8s-secret:chart:_/rag-api-providers#pinecone   chart/templates/externalsecret.yaml:12
```

Each line names a relation, an arrow (`<-` or `->`) and the node it connects to, with the file and
line of the fact. Here:
the name `PINECONE_API_KEY` is read in `app/rag.py` and sent to the Pinecone provider; in the
deployment it is bound to three stores, one of them through a Kubernetes Secret that a Vault
external secret fills.

## 3. Open the page

```sh
keylineage ui examples/sample --out sample.html
```

Open `sample.html` in a browser. It loads nothing from the network. The panel on the right starts
on the audit; click a box to light up everything it leads to and everything that leads to it, and
type in the search box to find a name.

With a box selected, **Path from here** and **Path to here** narrow the page to the paths between
two nodes, and **Simulate delete** or **Simulate rotate** shows what that change would reach.

To try the page without installing anything, [keylineage.io/demo/](https://keylineage.io/demo/)
serves it for a made-up organization: five repositories, their Entra ID applications, External
Secrets, Key Vault, AWS, Vault and GitHub Actions secrets, and a few keys nothing uses. Its
[second page](https://keylineage.io/demo/diff) overlays one pull request with `ui --diff`. Both
are built from `examples/showcase` by `scripts/build_showcase.sh`, at the release the site documents.

## 4. Save the graph and compare

```sh
keylineage scan examples/sample --json before.json
# ...change the tree, then:
keylineage scan examples/sample --json after.json
keylineage diff before.json after.json
```

A graph is deterministic: the same tree gives the same bytes wherever it is checked out, so
`diff` shows only what changed in the code or the deployment. To see the same change on the page:

```sh
keylineage ui --diff before.json after.json --out changes.html
```

## 5. Use your own repository

```sh
keylineage init ~/src/my-service             # auto-discover keylineage.toml
keylineage audit ~/src/my-service/keylineage.toml --by-risk --min-risk medium
keylineage ui ~/src/my-service/keylineage.toml --out my-service.html
```

On an existing codebase with legacy findings, generate a `.keylineage-ignore.toml` baseline with
`keylineage init . --baseline` (or `keylineage audit . --write-baseline .keylineage-ignore.toml`) so
subsequent `audit` and `pr-check` runs focus strictly on new issues.

Some directories are never read: `.venv`, `node_modules`, `.terraform`, `.worktrees` and the like.
Code in a language keylineage does not read, and an image built elsewhere, are invisible to it. The
audit says so beside each group it could affect: a dead candidate carries the caveat that such code
may still use it. [Configuration](configuration.md) covers the inputs that tell keylineage
what it cannot see from one directory: which repositories a deployment serves, Helm renders, and
Terraform variables files.

## Next

- [Probing secret stores](probes.md): ask the stores what they hold, metadata only.
- [Pull request checks](ci.md): run keylineage on every change.
- [Troubleshooting](troubleshooting.md): what the exit codes and messages mean.
