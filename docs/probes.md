# Probing secret stores

Files show what code and deployment files *reference*. They cannot show what a store *holds*, so
an entry that nothing references is invisible to a scan alone. A **probe** closes that gap: it asks
a store's own command-line tool for the names it holds and writes what it learned to a record file.
That record is then joined to the scan.

```sh
keylineage probe aws-secrets --out aws.json
keylineage audit WORK --probe aws.json        # a store entry nothing references is now a dead candidate
```

## What a probe reads, and what it never does

- **Names, identifiers, dates and counts only.** A probe never asks for a secret's value. Where the
  tool has a command that returns values, keylineage does not run it (AWS `get-secret-value` is never
  run), and the list commands are called with a query for named fields alone, so free-text tags and
  descriptions are not printed.
- **The tool's login, never keylineage's.** Each probe runs the vendor tool with the login that tool
  already holds. keylineage does not read the tool's credentials, ask for one, or hold a token.
- **Read-only.** A probe changes nothing in the store.
- **Metadata that is kept.** Each record says when it was made, the tool and command used, and each
  store entry's name, identifier, and the dates the store gives. Nothing else.

Use a login that can *list* and *read metadata* and nothing more. The access each probe needs is
below.

## The probes

| Probe | Store | Asks through | Access it needs | Limits |
|---|---|---|---|---|
| `aws-secrets` | AWS Secrets Manager and SSM Parameter Store | `aws` | `secretsmanager:ListSecrets`, `ssm:DescribeParameters`; `ec2:DescribeRegions` with `--all-regions` | one request a second; `--region` or the profile's region |
| `aws-secret-reads` | AWS CloudTrail (which secrets were read, and by whom) | `aws` | `cloudtrail:LookupEvents`, `sts:GetCallerIdentity` | at most 90 days; `--max-events` per region |
| `azure-keyvault` | Azure Key Vault | `az` | list on each vault's secrets, for the vaults you want listed; a vault it cannot list is "not visible" | one request a second; `--max-vaults` (200 by default) |
| `azure-entra` | Microsoft Entra ID applications, API permissions, and Azure RBAC assignments | `az` | `Application.Read.All` (Graph) and `Reader` on the subscription's RBAC assignments | one request a second; `--max-apps` (100 by default); reads metadata and expiry only, never secret hints or values |
| `gcp-secrets` | Google Secret Manager | `gcloud` | `secretmanager.secrets.list`; `resourcemanager.projects.get` is optional | one request a second; `--location` for regional secrets |
| `vault-kv` | HashiCorp Vault KV | `vault` | list on the KV paths; read on metadata with `--metadata` | 2,000 requests (default); 32 folders deep |
| `vault-audit` | Vault's file audit log | a file you give it | none: Vault is not asked | reads `--log FILE` only |
| `github-actions-secrets` | GitHub Actions secrets: repository, environment, organization | `gh` | read on a repository's Actions and environment secrets | 1,000 requests (default); 1 a second |
| `databricks-secret-scopes` | Databricks secret scopes, one workspace each | `databricks` | the scopes' read permission for the login | a 2-second pause between requests; `--max-scopes` |

A few specifics:

- **AWS.** The probe asks `sts get-caller-identity` first, so the record says whom it asked as. It
  takes secrets scheduled for deletion too, so a reference to one is a broken reference. AWS
  records "the date that the secret was last accessed" and omits it if the secret was never
  retrieved; the audit shows that beside each dead candidate. Behind a proxy that intercepts TLS,
  give aws the proxy's CA as usual (`AWS_CA_BUNDLE` or the profile's `ca_bundle`): the probe runs
  under it, and its summary says so. A rotation does not: see "Behind a proxy that intercepts TLS"
  in [Configuration](configuration.md).
- **Google.** A secret's name may carry the project's number where a reference writes its id. A
  project number is learned from the listing when it can be; when it cannot, a reference the
  listing may hold is "not probed", never "not in store".
- **Vault.** The probe lists KV mounts, then each one folder by folder. It never reads a token: the
  token lookup asks for one field, the display name. Set `--server` to a short label so records from
  two servers are told apart.
- **GitHub.** The login must be allowed to read the repository's Actions secrets (and each
  environment's). An organization's secrets need an organization administrator or the `admin:org`
  scope. Without it, the refusal is recorded as GitHub said it, and a secret the repository does
  not store is "not visible", never "missing". `keylineage` never asks for more scopes; if you want
  the organization's secrets, run `gh auth refresh -s admin:org` yourself.
- **Databricks.** Each workspace is a profile in `~/.databrickscfg`; pick one with `--profile`. A
  scope the login cannot read is recorded as "not visible". Databricks does not tell scope names or
  key names apart by case, so neither does the join: `ML-Scope/API-Key` in the code is the
  `ml-scope/api-key` the workspace lists. Databricks scopes have no tags, so no copy of a credential
  can be recorded there automatically.

## Examples

An option that belongs to another kind of probe is refused, not ignored: `--region` on `gcp-secrets` (which takes `--location`) is an error, and so is `--region` together with `--all-regions`.

```sh
# AWS: the profile in AWS_PROFILE, else none (the tool's own credentials, those in the environment too); its region, or several
keylineage probe aws-secrets --profile prod --region us-east-1 --region eu-west-1 --out aws.json
keylineage probe aws-secrets --all-regions --out aws.json

# Who read each AWS secret, over the last 30 days
keylineage probe aws-secret-reads --all-regions --days 30 --out reads.json

# Azure: the subscription `az` is set to
keylineage probe azure-keyvault --out az.json

# Google: the project gcloud is set to, plus one region
keylineage probe gcp-secrets --project my-project --location us-east1 --out gcp.json

# Vault: every KV mount the login can see, with each secret's last write
keylineage probe vault-kv --server prod-vault --metadata --out vault.json
keylineage probe vault-kv --mount secret --mount team-kv --out vault.json

# Vault's audit log, read from the file audit device; Vault is not asked
keylineage probe vault-audit --log /var/log/vault_audit.log --out va.json

# GitHub: one repository, or every repository of a fetched inventory
keylineage probe github-actions-secrets --repository acme/api --repository acme/web --out gh.json
keylineage probe github-actions-secrets --inventory WORK/keylineage-inventory.json --out gh.json

# Databricks: the default profile, or a named one
keylineage probe databricks-secret-scopes --out dev.json
keylineage probe databricks-secret-scopes --profile prod --pause 10 --out prod.json
```

Then join the records to a scan:

```sh
keylineage audit WORK --probe aws.json --probe gh.json
keylineage who-uses WORK aws-sm:prod/app/openai-api-key
```

## Several accounts, servers or workspaces

A reference in a file does not say which account, server, or workspace it means. Give one probe for
each, and say which one a directory reads with `--probe-for`:

```sh
keylineage probe aws-secrets --profile prod --out aws-prod.json
keylineage probe aws-secrets --profile staging --out aws-staging.json
keylineage audit WORK --probe aws-prod.json --probe aws-staging.json \
  --probe-for deploy/prod=aws-prod.json --probe-for deploy/staging=aws-staging.json
```

When two probes of a kind are joined, each entry's id names where it came from (for example
`aws-sm:[ACCOUNT/REGION]NAME`), so the same name in two places is two entries. Keep a probe's
record next to the workspace file that uses it, and name it there; see
[configuration](configuration.md).

## What a probe cannot tell you

- **Who read a secret.** Most stores do not show reads to a login like this one. AWS
  (CloudTrail) and Vault (its audit log) do: use `aws-secret-reads` or `vault-audit` for that. Key
  Vault's read history sits in diagnostic logs, which keylineage does not read.
- **Whether a reference is for this store.** A name without an account, region, or server is
  matched only against what the probes asked; if none holds it, the audit says "not looked for
  everywhere", not "absent".
- **Anything outside the probe's reach.** A store you did not probe, a region you did not list, or
  a vault the subscription does not have is reported as not probed.

## When a probe is incomplete

A probe stops at its limits (a rate limit, a request cap, or a folder too deep). What it did not ask is
recorded as not asked, and the probe exits with status **3**. The record says what was left out.
Rerun the probe with a higher `--max-requests` or a narrower `--mount`, `--region` or `--repository`
to complete it. See [troubleshooting](troubleshooting.md).
