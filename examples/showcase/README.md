# The showcase

What keylineage.io serves at `/demo/`: the `ui` page of a made-up organization, `acme`. Every name,
login, account and id here is illustrative, and an id looks it: a GUID is `deadbeef-0000-4000-8000-…`,
an ARN's suffix is `FAKE01`, and the AWS account is the documentation one, `111122223333`. The only
real GUIDs are Microsoft's, the same in every tenant: Microsoft Graph's application id and the ids
of two of its permissions, which keylineage resolves to their names. No file holds a secret value.
The commands that build it are the ones a user runs.

```sh
scripts/build_showcase.sh OUT_DIR     # from the top of the repository
```

- `repos/`: five repositories, each read as `github.com/acme/NAME` by `showcase.workspace.toml`.
  `payments-api` (Python, a Helm chart, External Secrets from Key Vault, an Entra ID app calling
  Microsoft Graph), `storefront` (TypeScript), `billing-worker` (Go, an ECS task reading AWS
  Secrets Manager), `ml-search` (Python, External Secrets from Vault) and `platform` (Terraform: an
  Entra ID app and its secret, Secrets Manager entries).
- `probes/`: what each store answered, as `keylineage probe` records it: Entra ID applications
  with their Graph and Azure RBAC permissions, Key Vault, Secrets Manager and Parameter Store,
  Vault KV, and GitHub Actions secrets. They were made by the probes themselves, answered by the
  test suite's stand-in tools; to change what a store holds, edit them.
- `before/payments-api/`: that repository before one pull request moved its receipts from SendGrid
  to Postmark. `base.workspace.toml` reads it in place of `repos/payments-api`, and the second page
  is `ui --diff` of the two. Only the pull request's three files differ; a test holds them to that.
- `naming.toml`: a naming policy, so the page offers its naming filters.

`tests/test_showcase.py` checks that the pages are the same bytes wherever and by whomever they are
built, and that they still show each thing they are there to show. If a change to keylineage
makes one of those checks fail, change the showcase so it shows that thing again.
