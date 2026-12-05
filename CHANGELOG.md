# Changelog

All notable changes to `keylineage` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- `rotate plan openai-api-key`: `curl` read the user's `.curlrc` (in `$CURL_HOME`, `$XDG_CONFIG_HOME` or `$HOME`), whose options apply to every request: one could send the request elsewhere, or trace the admin key and the new key to a file, though the plan's command was checked. The command now starts with `--disable`, the one place curl honours it, and a plan read back without it is refused. `curl` is also not given `CURL_HOME`, `SSLKEYLOGFILE`, `CURL_CA_BUNDLE`, `SSL_CERT_FILE` or `SSL_CERT_DIR`.
- A value a step took from a vendor's answer and filled into a later command was not checked again: a key's name holding `../` could have made a `DELETE` reach another path (curl sends `/a/b/../../c` as `/c`), and a tool that reads a full resource name over its options could act elsewhere. In every step that changes something, and in every `curl` command, such a value must now be a plain id (letters, digits, `_` and `-`), and every `curl` command is checked again once filled in, at `check` and at `apply`. A read of another tool given such a value keeps its own shape checks, and now runs them at `apply` too, not only at `check`: an `aws` read given `file://.env` would have sent the file.
- `OPENAI_ADMIN_KEY` was in the environment of every program keylineage starts (a plan's `vault`, `aws` and `sed`, a probe's tool, `copies verify`'s, a fetch's `git` and `gh`). Only a plan's `curl` command that names it is given it now. The docs give it to the one command that needs it rather than exporting it, which would give it to every program the shell starts.
- `rotate plan` quoted a `--name` it refused, so a key pasted there by mistake (`sk-...`, `pcsk_...`) was printed. A name with more than upper-case letters, digits and `_` is no longer quoted.
- No program a rotation runs is given `SSLKEYLOGFILE`, which the Python tools (`aws`, `az`) also honour.

### Fixed
- Under a policy that declares no provider, the default included, `naming plan --entries` and `naming purgeable` found no standardized twin of a Pinecone key, though `rotate plan --link-names` had named and written them under that policy. A provider a rotation recipe names its keys after (Pinecone, OpenAI) is now known without being declared, under a policy whose separator is `__`, the only one the recipes take. So `naming check` reads a name led by `OPENAI` or `PINECONE` as that provider's under such a policy: `OPENAI__PROD__SEARCH` is compliant, and one proven to go to Azure OpenAI is `wrong-provider`. Under `separator = "_"` nothing changes: `OPENAI_API_KEY` is still `not-proven`, and a name proven to go to another provider still `needs-metadata`.
- `rotate plan openai-api-key`, from the reviews of its first version:
  - A project of 100 keys or more is refused before anything is made (`fewer-than-100-keys`). Before, the plan read only the first 100, so a run could make a key it then could not find, and a second run another.
  - The new key's value is the first `value` field of OpenAI's answer that holds a key (`sk-...`), whatever the order of the answer's fields; a value holding an escaped quote is not stored at all. The `sed` script is the same on macOS (BSD) and Linux (GNU).
  - `--old-key` and `--new-key` must be a key's id (`key_...`) and `--project` a project's (`proj_...`); `--service-account` may not start `sk-`. A secret key given by mistake is refused and printed nowhere.
  - Retire reads the old key with `include_disabled=true`, so a revoked one is still deleted, and checks the new key by its id as well as that it is active. Run again after it deleted the old key, it stops at a 404: the key is already gone.
  - The create step says the new key is made with no scopes, spend limit or expiry. OpenAI's description of a key shows no scopes, so the old key's cannot be carried over: restrict the new key in the dashboard.
  - A name as long as the policy allows (128 characters, then its generation) is taken; before, one over 102 characters was refused with "says must be one short line". A longer name is refused plainly.
  - `keylineage tools --for "rotate openai-api-key"` is NOT ready while `OPENAI_ADMIN_KEY` is unset or empty (it only asks whether it is set, never its value), nor when curl's version cannot be read. The curl install hint, shown on a too-old line too, puts Homebrew's keg-only curl on `PATH`.
  - The `--link-names` refusal and the `--policy` and `--name` help name openai-api-key where they apply to it.
  - A plan of `openai-api-key` made before these fixes is refused; make it again. keylineage 0.1.0 refuses every `openai-api-key` plan, since it does not run `curl`.
- A read that chooses an item from a vendor's listing fails when the answer has other fields but not the list (an error, or another object), where it read as "no item"; an empty `{}` is still an empty listing.
- `rotate plan pinecone-api-key` checks the policy before the name again, in the words of 0.1.0: a separator other than `__` ("a key's role and generation are read from its name, ..."), then a schema with no role.

### Added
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
