# Changelog

All notable changes to `keylineage` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- `rotate check` and `rotate apply` run their tools without the variables that make them trace their HTTP traffic (`DATABRICKS_DEBUG_HEADERS`, `AZURE_CORE_ENABLE_HTTP_LOGGER` and their kin), as `copies verify` does: a trace of a step that makes a key would hold the key.
- Under a policy that declares no provider, the default included, `naming plan --entries` and `naming purgeable` found no standardized twin of a Pinecone key, though `rotate plan --link-names` had named and written them under that policy. A provider a rotation recipe names its keys after (Pinecone, OpenAI) is now known without being declared.

### Changed
- `rotate apply`: what a step that makes a key does when it fails now hangs on whether the key was made and how its undo finds it (see "When a step that makes a key fails" in the configuration docs). When the program that makes the key fails, the step is taken to have made nothing; when it gives no answer in time, or is curl with no full answer, it may have made it. `databricks-token`, `openai-api-key`, `pinecone-api-key` and `azure-app-secret` find the new key by the name the plan gave it, which the plan now shows: after a key surely made, the find is asked again for up to 90 seconds and the key deleted; after a step that may have made nothing, the find is asked once and nothing deleted, as the key could be another run's of the same plan: it reports "nothing to undo", or the key it found and the command that deletes it. `aws-iam-key` (the user's other key) and `gcp-service-account-key` (the key made after the old one) find it in ways that could pick another's key after a step that may have made nothing: then their undo is not run and the step's message gives the command that looks. After a key surely made, `gcp-service-account-key`'s find is asked once, and `aws-iam-key`'s is asked again for up to 90 seconds (`retry`, shown in the plan): a user has two keys at most, so the other key is then this run's. A plan marks a find by name (`by_name`, accepted only on a find by the plan's own name) and AWS's find of the other key (`retry`, accepted only on that find of the plan's old key), so the `introduce` plans of those four recipes and `aws-iam-key`, and Pinecone's `create` plan, have new hashes, and keylineage 0.1.0 refuses them; `azure-app-secret`'s find now prints every secret of the plan's name, so two fail it, where it took the first. A plan made before is read as before, its finds taken as not by name.

### Added
- `rotate plan --store gh-secret:HOST/OWNER/REPO:NAME`: a rotation writes a new key to a repository's GitHub Actions secret, as the graph names one, with `gh secret set`, which reads the value from standard input and seals it before it is sent. GitHub never gives a value back, so such a secret is written last and never copied from. Before any key is made, the plan reads that the repository holds a secret of that name. `--credential LABEL` now writes to a credential's repository secrets; one a probe listed in an environment too, and an organisation's, are still replaced `--by-hand`.
- `rotate plan gcp-service-account-key`: rotates a Google Cloud service account's key through `gcloud`, in three phases as `aws-iam-key` does: `introduce` makes a new key and pipes its JSON key file from `gcloud iam service-accounts keys create -` into the first store, `retire` disables the old key, and `remove` deletes it. The plan shows the service account gcloud impersonates, if any; checks the account has room for a key (10 at most) and that no key was made after the old one, so a plan run twice stops before it makes a second key; finds the new key as the one made after the old one; and deletes a key it made but could not store. A check runs a `gcloud` read only in the shape the recipe writes it, and gcloud runs with `CLOUDSDK_CORE_LOG_HTTP=false`, so it writes no HTTP answer to its log files. keylineage 0.1.0 refuses these plans: it runs no `gcloud` in a plan.
- `rotate plan openai-api-key`: rotates an OpenAI API key through OpenAI's Administration API, making the new key for a project's service account and deleting the old one at retire. OpenAI has no command-line tool for it, so the plan asks with `curl` (8.3 or later), which reads the admin key from `OPENAI_ADMIN_KEY` itself. A plan holds a `curl` command only in the one shape keylineage writes, to the vendor's own host over HTTPS; a check runs only its `GET`s.
- `keylineage tools` says when a tool is older than keylineage can use (`curl` before 8.3).
- `rotate plan pinecone-api-key --phase create`: makes a name's first key (`__V1`), which replaces none, and stores it, with `--link-names` too. The key goes from `pc` to the store through a pipe, as in `introduce`, and the plan is checked and approved by its hash the same way.

## [0.1.0] - 2026-12-04

The first public release.

### Added
- **Readers** for application code (Python, JavaScript, TypeScript and TSX, Rust, Go, Java and Spring, C and C++, Bash and `sh`), Kubernetes manifests and operators (External Secrets, Vault Secrets Operator, Sealed Secrets, Secrets Store CSI Driver, Helm renders, Kustomize), infrastructure as code (Terraform and OpenTofu, Amazon ECS, Azure Bicep and ARM, Google Secret Manager references), CI and configuration (GitHub Actions, Buildkite, Dockerfiles, Docker Compose, `.env`, MCP server configs).
- **Metadata-only probes** of AWS Secrets Manager and SSM Parameter Store, AWS CloudTrail, Azure Key Vault, Google Secret Manager, HashiCorp Vault KV and its audit log, Databricks secret scopes and GitHub Actions secrets.
- **Analysis:** `scan`, `audit`, `explain`, `who-uses`, `diff`, `suggest`, and workspace files that join several roots and several probes.
- **Views:** a self-contained HTML page (`ui`), including what repositories share, and a Mermaid chart (`diagram`).
- **Pull request checks** (`pr-check`), with a GitHub Action and a GitLab CI template.
- **Naming** (`naming check`, `plan`, `apply`): a naming policy, and two-step renames as exact edits that can keep reading the old name during the overlap.
- **Cleanup** (`clean plan`, `check`, `apply`, `bindings`): recoverable removal of dead store entries and patches for unused bindings, each run only once its hash is approved.
- **Rotation** (`rotate plan`, `check`, `apply`): recipes for AWS IAM access keys, Azure Storage keys, Azure AI and OpenAI keys, Microsoft Entra application secrets, Databricks tokens and Pinecone API keys, including one key kept in several stores, and written under its standardized name too (`--link-names`).
- **Copies** (`copies verify`, `copies find`): whether stored values are the same key, by keyed digests. No value is read unless you ask with `--read-values`.
- **Remote repositories** (`repos list`, `repos fetch`) and a check of the vendor tools a command needs (`tools`).
- Runs on Python 3.11 or later (tested through 3.15). Install with Homebrew, uv, pipx or pip.
- `naming plan --entries --credential LABEL`: moves what refers to a credential's old Vault fields and Databricks keys to their standardized twins, the entries `rotate plan --link-names` writes. It changes no value and removes no entry. The plan's schema is 2.2; plans of names keep schema 2.1 and their hashes.
- `naming purgeable`: a log of the old entries that have a standardized twin, each eligible to be removed (nothing refers to it any more) or held, with the file and line of what holds it. It deletes nothing; for an eligible entry it shows the command a person would run. As text, or `--format json` and `--out FILE`.
