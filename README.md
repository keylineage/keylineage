# keylineage

**Zero-custody secret lineage, dead-secret cleanup, naming standardization, and safe rotation — built from what one person can read.**

`keylineage` reads the repositories you already have access to, joins what code reads to where each value is deployed and to the secret store that holds it, and writes one deterministic graph. From that graph it reports what is in use, what is broken, what nothing uses, and what it could not tell. By default it reads no secret value, and it never writes one to any file.

**Not a secret scanner, and not a secret manager.** Leak detectors look for committed secret values, and secret managers store them; `keylineage` maps where secret *names* are read, deployed, and stored so you can see what is dead, what is broken, and what a rotation will reach — locally, with no server, database, or agent.

> **Work in progress.** keylineage is early software, and it probably has many bugs nobody has caught yet. Check what it reports before you act on it, and take particular care with the commands that change things (`rotate`, `clean`, `naming apply`).

![keylineage UI showing secret lineage across five repositories, from secret stores and Kubernetes secrets to code and endpoints](https://raw.githubusercontent.com/keylineage/keylineage/main/docs/images/ui-sample.jpg)

Try the page itself on a made-up organization: [keylineage.io/demo/](https://keylineage.io/demo/), and [one pull request overlaid](https://keylineage.io/demo/diff) with `ui --diff`.

---

## Install

```sh
brew install keylineage/tap/keylineage    # Homebrew, on macOS and Linux
uv tool install keylineage                # or: pipx install keylineage   |   pip install keylineage
keylineage --version
```

Run it once without installing: `uvx keylineage audit .`. Requires **Python 3.11 or later**.

The vendor command-line tools (`gh`, `glab`, `aws`, `az`, `gcloud`, `vault`, `databricks`, `pc`, `kubectl`) are needed only by the commands that ask a service something; `curl` asks a vendor with no tool of its own (OpenAI, LangSmith, Datadog), with an admin key you give it in an environment variable; only `curl` is given it. `keylineage tools` says which are installed and logged in.

## Quick start

```sh
keylineage audit .                        # what nothing uses, what is broken, what is in use
keylineage ui . --out keylineage.html     # the same graph as one page; open it in a browser
keylineage explain . OPENAI_API_KEY       # trace one name from the code to the store
keylineage pr-check --base origin/main    # what this branch adds: broken references, unused bindings
```

Sample `keylineage audit examples/sample` output (trimmed):

```text
keylineage audit: 1 repository; 15 store entries in use, 6 dead candidates, 0 broken references, 10 not known

Dead candidates (6)
  Bound to a name that the code it is bound for never names (1): ...
    aws-sm:prod/rag-api/db#password   as DB_PASSWORD   aws/template.yaml:7
  Filled, and read by no workload in its unit (2): ...
    k8s-secret:argo:_/batch-providers#langsmith   argo/secret.yaml:9
    k8s-secret:argo:_/batch-providers#pinecone   argo/secret.yaml:8

Not known (10)
  Read by code, and bound by nothing read (2)
    env:.:OPENAI_API_KEY   web/server.ts:7, web/server.ts:23
  Read by code, and bound in more than one place (3)
    env:.:PINECONE_API_KEY   targets: azure-kv:example-kv/pinecone-api-key, databricks:ml-scope/pinecone-api-key, k8s-secret:chart:_/rag-api-providers#pinecone
```

A walk-through on a sample tree is in [docs/quickstart.md](https://github.com/keylineage/keylineage/blob/main/docs/quickstart.md).

---

## Design principles

- **Reads no values, by default.** No secret value appears in the graph, evidence, audit output, HTML page, naming plan, or rotation plan. Rotation pipes new values straight between vendor tools. A value is read only when you ask for it: `copies verify`, `copies find`, and `classify` with `--read-values` pipe each value from its store's tool into an isolated helper (emitting only a keyed digest or a closed-vocabulary shape label), so no plaintext reaches `keylineage`; `copies find --show-part` also prints a short part of each at your terminal, and writes it nowhere.
- **No new access.** `keylineage` uses the vendor tools you already log in with. It opens no network connection and holds no token: every remote request is made by a vendor tool you run.
- **Exact joins, nothing guessed.** Anything dynamic, unreadable, or ambiguous is listed as *not known* or *unresolved*. It is never reported as dead.
- **Deterministic and tested.** The same tree gives byte-identical output wherever it is checked out. The suite holds 100% line and branch coverage, and a mutation check plants deliberate bugs to see that the tests notice them. Neither shows that there are no others.

---

## What it reads

| Layer | Supported |
|---|---|
| **Application code** | Python (AST, Pydantic `BaseSettings`, FastAPI, Flask); JavaScript, TypeScript and TSX (Zod, envalid, t3-env, Express, Fastify, Hono, Koa, NestJS, Next.js; keys sent with `fetch`, axios, got, ky, superagent and Node's `http`/`https`); Rust (keys sent with `reqwest`); Go (keys sent with `net/http` and go-resty); Java and Spring (`@Value`, `Environment`; keys sent with `java.net.http`, OkHttp, `WebClient`, `RestClient`, `RestTemplate`); C and C++ (`getenv`, the AWS and Azure SDKs, libcurl); Bash and `sh` (`curl`, `wget`, HTTPie) |
| **Kubernetes & operators** | Plain manifests; External Secrets Operator; Vault Secrets Operator; Sealed Secrets; Secrets Store CSI Driver; Helm charts (through a `helm template` render you provide); Kustomize bases and overlays |
| **Infrastructure as code** | Terraform and OpenTofu (modules, `count`, `for_each`, variables files); Amazon ECS task definitions; Azure App Service settings and Bicep or ARM Key Vault references; Google Secret Manager references |
| **CI, containers & config** | GitHub Actions workflows and composite actions; Buildkite pipelines and hooks; Dockerfiles; Docker Compose; `.env` files; MCP server configs (`.mcp.json`, Cursor, VS Code, Gemini); Vault Agent HCL & Consul Template; Nomad jobspecs (`.nomad`, `.nomad.hcl`); Teller (`.teller.yml`); Summon (`secrets.yml`); SOPS (`.sops.yaml` and encrypted YAML/JSON/dotenv/K8s Secrets) |
| **Stores & runtime logs (metadata only)** | AWS Secrets Manager and SSM Parameter Store; Azure Key Vault; Microsoft Entra ID applications, with their API permissions and Azure role assignments; Google Secret Manager; HashiCorp Vault KV and its audit log; Databricks secret scopes (several workspaces); GitHub Actions secrets (repository, environment, organization); AWS CloudTrail reads |

Each probe asks the store for names, dates and counts. None asks for a value. See [docs/probes.md](https://github.com/keylineage/keylineage/blob/main/docs/probes.md).

---

## What it does with that

- **Scan, probe, fetch** (`scan`, `probe`, `repos`, `tools`): read a tree into a graph, ask a store what it holds, and list or clone the repositories to read. `tools` says which vendor tools are ready.
- **Audit** (`audit`): dead candidates, broken references, what is not known, and what is in use, with the file and line of each fact. `--format` writes the same findings as JSON, SARIF 2.1.0, CSV or OpenTelemetry (OTLP/JSON).
- **Explain, who-uses, diff** (`explain`, `who-uses`, `diff`): trace one name end to end, list everything that reaches one store entry and its copies, or compare two graphs.
- **Suggest** (`suggest`): the deployment statements the files imply, such as which repository's image another repository's deployment runs, for you to confirm.
- **Pull request check** (`pr-check`): says what a change adds (a read with no binding, a reference to an entry the store lacks, a binding nothing names), as a comment, SARIF or JSON. A [GitHub Action and a GitLab CI template](https://github.com/keylineage/keylineage/blob/main/docs/ci.md) run it on every pull request.
- **Naming** (`naming check`, `plan`, `apply`, `purgeable`): checks secret names against a policy, or a built-in default when you give none, and plans and applies two-step renames as exact edits. `plan --end-state` previews the whole result and writes nothing. `plan --entries` moves references to the standardized twin of a store entry, and `purgeable` lists the old entries nothing refers to any more.
- **Cleanup** (`clean plan`, `check`, `apply`, `bindings`, `evidence`): recoverable removal of dead store entries, and parse-checked YAML patches for unused bindings. Nothing runs until its hash is approved.
- **Rotation** (`rotate plan`, `check`, `apply`, `evidence`): replaces a credential and its copies. Ten recipes: AWS IAM access keys, Azure Storage keys, Azure AI and Azure OpenAI keys, Microsoft Entra application secrets, Databricks tokens, Pinecone API keys, OpenAI API keys, Google Cloud service account keys, LangSmith service keys, and Datadog API keys. A plan writes to Secrets Manager, Parameter Store, Key Vault, Databricks scopes, Google Cloud Secret Manager, Vault (KV version 2) and a repository's GitHub Actions secrets, and `--credential LABEL` writes to every copy the graph knows of one credential. Between `introduce` and `retire`, `kubernetes-sync` brings the new key into the Kubernetes clusters that read it: it refreshes their ExternalSecrets, then restarts the workloads that read their Secrets.
- **Evidence** (`rotate evidence`, `clean evidence`): what was planned and what ran, read from the plans and their logs, as JSON, CSV or OpenTelemetry, for a date range.
- **Copies** (`copies verify`, `copies find`): checks whether the stated copies of one credential hold the same value, and finds the copies nobody stated, by keyed digests. No value passes through `keylineage`.
- **Classify** (`classify`): says whether an ambiguous store entry holds plain configuration or a known kind of credential, through the same isolated pipe. It reads nothing unless you give `--read-values`.
- **Views** (`ui`, `diagram`): a self-contained HTML page that opens from disk, and a Mermaid chart for a Markdown file. On the page, tick two or more repositories to see what they share: store entries, copies of one credential, a name bound differently, and calls between them. Filter to the paths between two nodes, simulate deleting or rotating an entry to see what it reaches, and give `--diff BASE` to overlay what changed since an earlier graph.

---

## Documentation

- **[Documentation index](https://github.com/keylineage/keylineage/blob/main/docs/README.md)**: where to start, by task.
- **[Install](https://github.com/keylineage/keylineage/blob/main/docs/install.md)** and **[Quick start](https://github.com/keylineage/keylineage/blob/main/docs/quickstart.md)**
- **[Probing secret stores](https://github.com/keylineage/keylineage/blob/main/docs/probes.md)**, with the access each one needs
- **[Pull request checks](https://github.com/keylineage/keylineage/blob/main/docs/ci.md)**: GitHub Actions and GitLab CI
- **[Configuration](https://github.com/keylineage/keylineage/blob/main/docs/configuration.md)**: workspace files (several roots, several probes of a kind), statements, naming policy
- **[Security and privacy](https://github.com/keylineage/keylineage/blob/main/docs/security.md)** and **[reporting a vulnerability](https://github.com/keylineage/keylineage/blob/main/SECURITY.md)**
- **[Troubleshooting](https://github.com/keylineage/keylineage/blob/main/docs/troubleshooting.md)**: exit codes, what each audit section means
- **[Changelog](https://github.com/keylineage/keylineage/blob/main/CHANGELOG.md)** and **[contributing](https://github.com/keylineage/keylineage/blob/main/CONTRIBUTING.md)**

---

## Requirements

- **Python 3.11 or later**, with no upper limit (tested on every version from 3.11 to 3.15)
- No server, no database, no account. Scanning reads files only.
- Vendor tools only for the probes, remote walks, and rotation or cleanup commands you run. `keylineage tools` shows which are ready.

## For teams

Coordinating secret sprawl across two or more people? Email <tokenkeep@tokenkeep.io>.

## License

keylineage is licensed under the [Apache License 2.0](https://github.com/keylineage/keylineage/blob/main/LICENSE). See [NOTICE](https://github.com/keylineage/keylineage/blob/main/NOTICE) for attribution. Copyright 2026 Token Keep LLC. Contributions are accepted under the [Contributor License Agreement](https://github.com/keylineage/keylineage/blob/main/CLA.md).
