r"""Where a rotation writes a new secret: one command that reads the value from its input, per kind of store.

A store is named as the graph names it: `aws-sm:SECRET_ID`, `aws-ssm:NAME`, `azure-kv:VAULT/NAME`,
`databricks:SCOPE/KEY`, `gcp-sm:PROJECT/NAME` (or `gcp-sm:PROJECT@LOCATION/NAME` for a regional
secret), or `vault:[MOUNT]KEY#FIELD`; a key a probe listed is `databricks:[HOST]SCOPE/KEY`, of the
workspace at that host, and the plan then names the profile that asks it (`recipes.build`). An AWS
secret or parameter one of several probes listed is `aws-sm:[ACCOUNT/REGION]NAME` or
`aws-ssm:[ACCOUNT/REGION]NAME`, and is written in that region. A repository's GitHub Actions
secret is `gh-secret:HOST/OWNER/REPO:NAME`, as the graph names one in a repository cloned as
`HOST/OWNER/REPO`. A Vault secret is written one field at a time, so its field is named, and the
plan pins every `vault` command to the server and namespace this shell asks (`recipes.build`). Every
writer takes the value on standard input, so it is never an argument. Between the program that
makes a value and the one that stores it sit two filters:

- `grep .` stops the step when nothing came through, so an empty value is never stored;
- `tr -d '\n'` removes the newline the tools end their output with. `az keyvault secret set
  --file` keeps whatever it reads, and a key with a newline on the end does not work.

Commands and options are as the tools' own help gives them (AWS CLI 2.42, Azure CLI 2.93, Vault
2.2.2, Databricks CLI 1.28.0, whose `put-secret` help says it takes a value "via standard input").
A Databricks scope gives a value back only encoded, so it can be written to and not copied from.
Vault's `kv patch FIELD=-` reads the one field from standard input and leaves the secret's other
fields as they are; it is KV version 2's alone, and the plan checks the mount is one before
anything is made. `kv get -field` prints the one field with no newline of its own.

A GitHub Actions secret is written with `gh secret set NAME --repo HOST/OWNER/REPO --app actions`
(gh 2.105.0). With no `--body`, gh reads the value from standard input when it cannot prompt, which
it can only with a terminal on both standard input and output (`pkg/cmd/secret/set/set.go`
`getBody`, `iostreams.CanPrompt`), and takes the newlines and carriage returns off its end
(`bytes.TrimRight(body, "\r\n")`). It seals the value with the
repository's public key before it sends it, so the request carries only the sealed box; `GH_DEBUG`
logs requests to standard error, which a secret step throws away, and is not passed on anyway
(`run._environment`). GitHub never gives a secret's value back, so a GitHub secret can be written to
and not copied from. Only a repository's own secret is written: an organisation's is written with
the repositories it is given to (`--visibility`, which gh sets to `private` when it is not named),
and an environment's is not told apart from the repository's in the graph's name. GitHub gives a job
the secret at the lowest level, an environment's before the repository's ("Secrets reference",
docs.github.com), so the plan first reads that the repository holds a secret of that name
(`gh api repos/OWNER/REPO/actions/secrets/NAME`: its name and dates, never its value), and a copy
the graph says an environment holds too is refused (`fanout.stores_of`). That read shows the login
may read the repository's secrets, not that it may write them: a classic token needs `repo` for
both, but a fine-grained token or a GitHub App reads them with "Secrets: Read" and writes them only
with "Secrets: Read and write". A login that may only read fails at the write, after the key is
made. A read that fails may also be a repository the login cannot see, which GitHub answers as one
that is not there.

The host is github.com, or one the person running keylineage listed in its settings (`settings.py`):
never one only a plan or a graph names, since `gh` sends `GH_ENTERPRISE_TOKEN` to every host but
github.com (its subdomains, `*.ghe.com` and `github.localhost` take `GH_TOKEN`), and seals the value with whatever public key the host it asks gives back. `gh` alone is
given the GitHub tokens, and the enterprise ones only for a listed host (`run._environment`).

A Parameter Store parameter is written with `put-parameter --overwrite --value file:///dev/stdin`.
The aws tool loads a `file://` value itself, for every parameter but a few its source sets aside,
and `ssm put-parameter --value` is not one of them: in AWS CLI 2.42 `awscli/paramfile.py` loads
`file://` and `fileb://` with no setting to turn it off, and in 1.46 `cli_follow_urlparam` turns
off only `http://` and `https://` (its `PARAMFILE_DISABLED` does not name this parameter). So the value is never the
literal text `file:///dev/stdin`. A parameter is written only where it is already a SecureString,
and with the KMS key and tier it has: the plan reads both first (`describe-parameters`, which
gives no value; `recipes.build`), since a write that names no key is encrypted under the account's
`aws/ssm` key ("If you don't specify a key ID, the system uses the default key", PutParameter,
SSM API reference), and one that names no tier takes the account's default tier. Its policies are
kept ("All existing policies are preserved until you send new policies"). The old value stays in
the parameter's history, as Secrets Manager keeps the old one as `AWSPREVIOUS`, until 100 newer
versions push it out; with 100 there and a label on the oldest, the write fails
(`ParameterMaxVersionLimitExceeded`, "Parameter Store versions"). A standard parameter holds 4 KB,
an advanced one 8 KB. A parameter is never named by its ARN, and a shared one is written in the
account that owns it. A reader of a label or a version keeps the old value: a write moves neither
(`guard.pinned` lists such readers).

A Google Cloud Secret Manager secret is written with `gcloud secrets versions add NAME --data-file=-`
(Cloud SDK 594.0.1), naming `--project=PROJECT` (and `--location=LOCATION` for a regional secret).
`--data-file=-` reads the value from standard input, never from a file or command line; it adds a
new version to an existing secret, keeping its replication policy, encryption key, labels, IAM
bindings and earlier versions (`latest` moves to the new version, while readers of a numbered
version keep the old one; `guard.pinned` lists those). It is named by its project id (never its
project number, which gcloud's project check refuses), and can be copied from with
`gcloud secrets versions access latest`.
"""

from __future__ import annotations

import hashlib
import itertools
import re
from collections.abc import Sequence
from dataclasses import dataclass

from .. import settings
from ..gcp_probe import PROJECT_ID as _GCP_PROJECT
from ..readers.written import GCP_LOCATION as _GCP_LOCATION
from ..vault_probe import MOUNT
from .base import NOT_EMPTY as NOT_EMPTY
from .base import STRIP_NEWLINES as STRIP_NEWLINES
from .base import PlanError
from .http import ENTERPRISE_TOKENS as ENTERPRISE_TOKENS
from .http import GITHUB_TOKENS as GITHUB_TOKENS

_AWS_ID = re.compile(r"[A-Za-z0-9/_+=.@:][A-Za-z0-9/_+=.@:-]{0,2047}")
# A secret one of several AWS probes listed, named by its account and region (`aws-sm:[ACCOUNT/REGION]NAME`).
_AWS_PLACE = r"\[(?P<account>[0-9]{12})/(?P<region>[a-z]{2}(?:-[a-z]{1,12}){1,3}-[0-9])\]"
_AWS_SCOPED = re.compile(_AWS_PLACE + r"(?P<name>[A-Za-z0-9/_+=.@-]{1,512})")
# A parameter's name, as AWS allows one (`a-zA-Z0-9_.-` and `/`, at most 1011 characters). It is never an option to the
# tool, and has no colon, so it is never a file or a URL the tool would follow. A parameter is never named by its ARN.
_SSM_NAME = r"(?P<name>(?!-)[A-Za-z0-9_./-]{1,1011})"
_SSM = re.compile(_SSM_NAME)
_SSM_SCOPED = re.compile(_AWS_PLACE + _SSM_NAME)
# One parameter, by its exact name: unfiltered, `describe-parameters` lists them all.
SSM_FILTER = re.compile("Key=Name,Option=Equals,Values=" + _SSM_NAME)
# A KMS key as a parameter names it (`^([a-zA-Z0-9:/_-]+)$`, PutParameter): a key id, a key ARN, an alias or an alias
# ARN. An alias is at most 256 characters, `alias/` included; its ARN adds about 40, so at most 300 are taken (the
# logic re-check of #24, 3). Never an option, a file or a URL.
SSM_KEY = r"(?!.*://)[A-Za-z0-9:/_][A-Za-z0-9:/_-]{0,299}"
SSM_TIERS = r"Standard|Advanced"
_KV = re.compile(
    r"(?P<vault>[A-Za-z0-9][A-Za-z0-9-]{2,23})/(?P<name>[0-9A-Za-z][0-9A-Za-z-]{0,126})"
)
_DATABRICKS = re.compile(
    r"(?:\[(?P<host>[a-z0-9.-]{1,253})\])?(?P<scope>[A-Za-z0-9_.@][A-Za-z0-9_.@-]{0,127})/(?P<key>[A-Za-z0-9_.@][A-Za-z0-9_.@-]{0,127})"
)
# A field of a Vault secret, as the graph names it: the mount, the secret's path, and the field. No part of the path is
# `.` or `..`, and a field is not a file (`@`) or an option (`-`) to the tool.
_VAULT = re.compile(
    r"\[(?P<mount>" + MOUNT.pattern + r")\]"
    r"(?P<key>(?:(?!\.\.?/)[A-Za-z0-9_.@][A-Za-z0-9_.@-]*/)*(?!\.\.?(?:#|\Z))[A-Za-z0-9_@][A-Za-z0-9_.@-]*)"
    r"#(?P<field>[A-Za-z0-9_.][A-Za-z0-9_.-]{0,127})"
)
# A repository's GitHub Actions secret: the host, owner and repository as `gh --repo` takes them, then the name as
# GitHub stores it, in capitals (`[A-Z0-9_]`, never starting with a digit or `GITHUB_`). The owner may hold `_`: an
# Enterprise Managed User's login is `name_shortcode`, and never begins with one (`github_probe.OWNER` allows the same).
_GH_SECRET = re.compile(
    r"(?P<repo>(?P<host>[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+)/(?P<owner>[A-Za-z0-9][A-Za-z0-9_-]{0,38})"
    r"/(?P<name>(?!\.\.?:)[A-Za-z0-9_.][A-Za-z0-9_.-]{0,99})):(?P<secret>(?!GITHUB_)[A-Z_][A-Z0-9_]{0,254})"
)
# A Google Secret Manager secret, global (`gcp-sm:PROJECT/NAME`) or regional (`gcp-sm:PROJECT@LOCATION/NAME`).
# `NAME` cannot start with `-` so it is never taken for an option by `gcloud`.
_GCP = re.compile(
    r"(?P<project>"
    + _GCP_PROJECT.pattern
    + r")(?:@(?P<location>"
    + _GCP_LOCATION.pattern
    + r"))?/(?P<name>[A-Za-z0-9_][A-Za-z0-9_-]{0,254})"
)
# The most of a store's spec or name a step's text gives: two in one line, and the rest of the line, fit `MAX_TEXT`.
SHOWN = 60
KINDS = ("aws-sm", "aws-ssm", "azure-kv", "databricks", "gcp-sm", "gh-secret", "vault")
# What a read of a GitHub secret prints: its name, or when it was last written (`updated_at`), never more.
GITHUB_FIELDS = (".name", ".updated_at")
# When a GitHub secret was last written, as GitHub's REST API gives it.
GITHUB_WRITTEN = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
# The kinds of store that keep no old value to go back to, and the command each is written with: a write of one that
# timed out may have landed, so the key it was given is not deleted (`run.execute`). Neither can be copied from.
NO_HISTORY = {
    "databricks": ("databricks", "secrets", "put-secret"),
    "gh-secret": ("gh", "secret", "set"),
}
# The version of a Secrets Manager secret that `AWSCURRENT` names: read before a write and after it, so that a write
# that gave no answer is told from one that landed (`versions`). Version ids are 32 to 64 characters; `None` is printed
# for a secret with no current version, which no id matches.
SM_VERSION_QUERY = "Versions[?contains(VersionStages, 'AWSCURRENT')].VersionId | [0]"
SM_VERSION = r"[A-Za-z0-9-]{32,64}"
SM_PUT = ("aws", "secretsmanager", "put-secret-value")
# The KMS key a Secrets Manager secret is under: `describe-secret` leaves `KmsKeyId` out for one under Secrets Manager's
# own key, `aws/secretsmanager` ("If the secret is encrypted with the Amazon Web Services managed key
# aws/secretsmanager, this field is omitted", DescribeSecret), which `create-secret` then takes by its alias.
SM_KEY_QUERY = "KmsKeyId || 'alias/aws/secretsmanager'"
# A Secrets Manager twin's name: what `list-secrets --filters` takes as one value (no `,` or `=`, which its shorthand
# would split on) and a query takes between quotes.
_SM_TWIN = re.compile(r"[A-Za-z0-9/_.@-]{1,512}")
# One secret, by its name: what a read of whether it is listed filters by (`absent`).
SM_NAME_FILTER = re.compile(r"Key=name,Values=(?P<name>" + _SM_TWIN.pattern + ")")


@dataclass(frozen=True)
class Store:
    """Validated target secret store descriptor (`aws-sm`, `aws-ssm`, `azure-kv`, `databricks`, `gcp-sm`, `gh-secret` or `vault`).

    Attributes:
        kind: Store kind identifier.
        address: Store-specific secret path or identifier.
    """

    kind: str
    address: str
    # A twin's (`standardized`): the address of the entry it stands beside, whose KMS key (and a parameter's tier) the
    # plan reads before anything is made and writes the twin with. Empty for any other store.
    like: str = ""

    @property
    def scope(self) -> tuple[str, str]:
        """An AWS secret's or parameter's account and region where its name says them; empty for any other.

        Returns:
            The account and region, or ("", "").
        """
        pattern = {"aws-sm": _AWS_SCOPED, "aws-ssm": _SSM_SCOPED}.get(self.kind)
        found = pattern.fullmatch(self.address) if pattern else None
        return (found["account"], found["region"]) if found else ("", "")

    @property
    def secret(self) -> tuple[str, str, str]:
        """A Vault secret's mount, path and field; empty for any other store.

        Returns:
            The mount, the secret's path and its field, or three empty strings.
        """
        found = _VAULT.fullmatch(self.address) if self.kind == "vault" else None
        return (found["mount"], found["key"], found["field"]) if found else ("", "", "")

    def _aws(self) -> tuple[str, ...]:
        """The secret's id and, where its name says it, the region it is asked in."""
        found = _AWS_SCOPED.fullmatch(self.address)
        return (
            ("--region", found["region"], "--secret-id", found["name"])
            if found
            else ("--secret-id", self.address)
        )

    @property
    def github(self) -> tuple[str, str, str, str]:
        """A GitHub secret's host, owner, repository and name; empty for any other store.

        Returns:
            The host, the owner, the repository and the secret's name, or four empty strings.
        """
        found = _GH_SECRET.fullmatch(self.address) if self.kind == "gh-secret" else None
        return (
            (found["host"], found["owner"], found["name"], found["secret"])
            if found
            else ("", "", "", "")
        )

    @property
    def gcp(self) -> tuple[str, str, str]:
        """A Google Secret Manager secret's project, location (empty when global) and name; empty for any other store.

        Returns:
            The project id, the location (empty for a global secret) and the secret's name, or three empty strings.
        """
        found = _GCP.fullmatch(self.address) if self.kind == "gcp-sm" else None
        return (found["project"], found["location"] or "", found["name"]) if found else ("", "", "")

    @property
    def parameter(self) -> tuple[str, str]:
        """A parameter's region, where its name says it, and its name; empty for any other store.

        Returns:
            The region (empty when the name does not say it) and the parameter's name, or two empty strings.
        """
        if self.kind != "aws-ssm":
            return ("", "")
        found = _SSM_SCOPED.fullmatch(self.address)
        return (found["region"], found["name"]) if found else ("", self.address)

    @property
    def held_as(self) -> tuple[str, str]:
        """The names a plan keeps a parameter's KMS key and tier under, read before it is written; one pair per parameter.

        Returns:
            The names of the KMS key and of the tier, as `<<name>>` placeholders take them.
        """
        tag = self._tag()
        return (f"ssm_key_{tag}", f"ssm_tier_{tag}")

    @property
    def kms_as(self) -> str:
        """The name a plan keeps the KMS key of the Secrets Manager secret a twin stands beside under (`like`).

        Returns:
            The name, as a `<<name>>` placeholder takes it.
        """
        return f"sm_key_{self._tag()}"

    def _tag(self) -> str:
        """Twelve hex digits of the address whose KMS key and tier are kept: a twin's are its entry's (`like`)."""
        return hashlib.sha256((self.like or self.address).encode()).hexdigest()[:12]

    @property
    def aws_name(self) -> tuple[tuple[str, ...], str]:
        """A Secrets Manager secret's region option, where its name says it, and its name; empty for any other store.

        Returns:
            `("--region", REGION)` or nothing, and the secret's name (or ARN, as it is written).
        """
        if self.kind != "aws-sm":
            return ((), "")
        found = _AWS_SCOPED.fullmatch(self.address)
        return (("--region", found["region"]), found["name"]) if found else ((), self.address)

    def made(self) -> tuple[str, ...]:
        """The command that makes a Secrets Manager twin of what it reads from standard input.

        Under the KMS key of the secret it stands beside, read before anything is made (`kms_read`). A twin is a new
        secret: `put-secret-value` writes only one that is there, and `create-secret` only one that is not, which the
        plan checks first (`absent`). Its answer is the new secret's ARN, name and version, never its value.

        Returns:
            The command.
        """
        where, name = self.aws_name
        return (
            "aws", "secretsmanager", "create-secret", *where, "--name", name,
            "--kms-key-id", f"<<{self.kms_as}>>", "--secret-string", "file:///dev/stdin",
        )  # fmt: skip

    def kms_read(self) -> tuple[str, ...]:
        """The read of the KMS key a Secrets Manager secret is under: Secrets Manager's own when it names none.

        `describe-secret` gives a secret's name, dates, tags and key, never its value; the query keeps the key alone.

        Returns:
            The command, which prints the key's id, ARN or alias.
        """
        where, name = self.aws_name
        return (
            "aws", "secretsmanager", "describe-secret", *where, "--secret-id", name,
            "--query", SM_KEY_QUERY, "--output", "text",
        )  # fmt: skip

    def absent(self) -> tuple[str, ...]:
        """The read of whether a Secrets Manager secret of this name is listed: `null` when none is.

        `list-secrets` gives names, dates and tags, never a value; its filter matches the name's start, and the query
        keeps the one of the exact name. As JSON, which the tool makes of every page (`ssm_query`).

        Returns:
            The command.
        """
        where, name = self.aws_name
        return (
            "aws", "secretsmanager", "list-secrets", *where, "--filters", f"Key=name,Values={name}",
            "--query", sm_query(name), "--output", "json",
        )  # fmt: skip

    def _ssm(self) -> tuple[str, ...]:
        """The parameter's name and, where its name says it, the region it is asked in."""
        region, name = self.parameter
        return (*(("--region", region) if region else ()), "--name", name)

    def described(self, field: str = ".name") -> tuple[str, ...]:
        """The read of a parameter's KMS key and tier, or of whether a GitHub repository holds a secret; never a value.

        Args:
            field: Of a GitHub secret, what is printed: its name, or when it was last written (`GITHUB_FIELDS`).

        Returns:
            The command that prints a parameter's KMS key and tier as JSON, or a GitHub secret's name or time.
        """
        if self.kind == "gh-secret":
            host, owner, repository, name = self.github
            return (
                "gh", "api", "--hostname", host, "--method", "GET",
                f"repos/{owner}/{repository}/actions/secrets/{name}", "--jq", field,
            )  # fmt: skip
        region, name = self.parameter
        return (
            "aws", "ssm", "describe-parameters", *(("--region", region) if region else ()),
            "--parameter-filters", f"Key=Name,Option=Equals,Values={name}",
            "--query", ssm_query(name), "--output", "json",
        )  # fmt: skip

    @property
    def spec(self) -> str:
        """Return canonical `kind:address` store specification string.

        Returns:
            The store's canonical `kind:address` text.
        """
        return f"{self.kind}:{self.address}"

    @property
    def shown(self) -> str:
        """The store's spec as a step's text names it: its start and its end, where it is too long for one line.

        Returns:
            The spec, or its first and last `SHOWN // 2` characters about an ellipsis: the command names it in full.
        """
        return shown(self.spec)

    def versions(self) -> tuple[str, ...]:
        """The read of the id of the version of a Secrets Manager secret that `AWSCURRENT` names: never its value.

        Returns:
            The command, which prints the id.
        """
        where, name = self.aws_name
        return sm_versions(
            ("aws", "secretsmanager", "put-secret-value", *where, "--secret-id", name)
        )

    def put(self) -> tuple[str, ...]:
        """The command that stores what it reads from standard input, and prints nothing of it.

        Returns:
            The command that stores a value read from standard input, and prints none of it.
        """
        if self.kind == "aws-sm":
            return (
                "aws",
                "secretsmanager",
                "put-secret-value",
                *self._aws(),
                "--secret-string",
                "file:///dev/stdin",
            )
        if self.kind == "aws-ssm":
            # Its type, KMS key and tier, as read before (`described`): so the write keeps them.
            key, tier = self.held_as
            return (
                "aws", "ssm", "put-parameter", *self._ssm(), "--type", "SecureString",
                "--key-id", f"<<{key}>>", "--tier", f"<<{tier}>>", "--overwrite",
                "--value", "file:///dev/stdin",
            )  # fmt: skip
        if self.kind == "databricks":
            scope, key = self.address.split("]")[-1].split("/")
            return ("databricks", "secrets", "put-secret", scope, key)
        if self.kind == "gcp-sm":
            project, location, name = self.gcp
            return (
                "gcloud",
                "secrets",
                "versions",
                "add",
                name,
                f"--project={project}",
                *((f"--location={location}",) if location else ()),
                "--data-file=-",
            )
        if self.kind == "gh-secret":
            host, owner, repository, name = self.github
            return (
                "gh",
                "secret",
                "set",
                name,
                "--repo",
                f"{host}/{owner}/{repository}",
                "--app",
                "actions",
            )
        if self.kind == "vault":
            # `--` ends the options: what follows is the secret's path and `FIELD=-`, the one field, from standard input.
            mount, key, field = self.secret
            return ("vault", "kv", "patch", f"-mount={mount}", "--", key, f"{field}=-")
        vault, name = self.address.split("/")
        return (
            "az", "keyvault", "secret", "set", "--vault-name", vault, "--name", name,
            "--file", "/dev/stdin", "--encoding", "utf-8", "--output", "none",
        )  # fmt: skip

    def writers(self) -> tuple[tuple[str, ...], ...]:
        """Every command keylineage writes a value to this store with: what a step that carries one may end in.

        A plan read back is held to these (`plan.value_refusal`), compared whole: a writer built anywhere but here is
        refused when its plan is loaded, so one added to a recipe is added here, where that check finds it.

        Returns:
            The commands, each as `put` gives it (and `made`, for a Secrets Manager twin), before a plan pins it to its
            Vault server or Databricks profile.
        """
        return (self.made(),) if self.kind == "aws-sm" and self.like else (self.put(),)

    def get(self) -> tuple[str, ...]:
        """The command that prints the stored value. Only ever run with its output joined to a writer.

        Returns:
            The command that prints the stored value. It is only run with its output going to a writer.
        """
        if self.kind == "aws-sm":
            # A binary secret has no SecretString, which `--output text` prints as `None`: the four letters would be copied as
            # its value. `|| ''` prints nothing for it, and the step's `grep .` stops the copy (L3's kin, the second audit).
            return (
                "aws",
                "secretsmanager",
                "get-secret-value",
                *self._aws(),
                "--query",
                "SecretString || ''",
                "--output",
                "text",
            )
        if self.kind == "aws-ssm":
            # `--output text` prints the value and a newline, which the step's `tr` takes off (as `copies verify` reads it).
            return (
                "aws", "ssm", "get-parameter", *self._ssm(), "--with-decryption",
                "--query", "Parameter.Value", "--output", "text",
            )  # fmt: skip
        if self.kind == "databricks":
            raise PlanError("a Databricks scope cannot be copied from: name another store first")
        if self.kind == "gcp-sm":
            project, location, name = self.gcp
            return (
                "gcloud",
                "secrets",
                "versions",
                "access",
                "latest",
                f"--secret={name}",
                f"--project={project}",
                *((f"--location={location}",) if location else ()),
            )
        if self.kind == "gh-secret":
            raise PlanError(
                "GitHub never gives a secret's value back, so it cannot be copied from: name another store first"
            )
        if self.kind == "vault":
            mount, key, field = self.secret
            return ("vault", "kv", "get", f"-mount={mount}", f"-field={field}", "--", key)
        vault, name = self.address.split("/")
        return (
            "az",
            "keyvault",
            "secret",
            "show",
            "--vault-name",
            vault,
            "--name",
            name,
            "--query",
            "value",
            "--output",
            "tsv",
        )


def ssm_query(name: str) -> str:
    """The query of the one read of a parameter a plan makes: its KMS key and tier, if it is a SecureString of that name.

    No value is in what `describe-parameters` gives back. The item kept is the one of the name asked, whatever else the
    filter let through, and the name holds no quote. As JSON, which the tool makes of every page: as text, each page
    would be printed on its own, and a page may hold nothing ("between zero and the value of MaxResults",
    DescribeParameters).

    Args:
        name: The parameter's name.

    Returns:
        The query, for `--query`.
    """
    return f"Parameters[?Name=='{name}' && Type=='SecureString'].{{KeyId: KeyId, Tier: Tier}} | [0]"


def sm_query(name: str) -> str:
    """The query of a read of whether a Secrets Manager secret of this exact name is listed.

    Args:
        name: The secret's name.

    Returns:
        The query, for `--query`: the name, or `null` when none of that name is listed.
    """
    return f"SecretList[?Name=='{name}'].Name | [0]"


def shown(text: str, of: str = "") -> str:
    """A name as a step's text gives it: whole, or its start and end about its length and a short hash.

    A step's text is one short line (`plan.Step`); a parameter's name may be 1011 characters. Its command names it whole;
    the length and the hash tell two long names apart that differ only in their middle (the contract re-check of #24).

    Args:
        text: A store's spec, or a name.
        of: The spec of the store the name is of: what is measured and hashed, so that a store shows one length and
            hash in every step, by name or by spec (the logic re-check of #24, 2). The text itself when empty.

    Returns:
        The text whole, when at most `SHOWN` characters; else `START…(LENGTH, #HASH)…END`, of the spec.
    """
    if len(text) <= SHOWN:
        return text
    spec = of or text
    digest = hashlib.sha256(spec.encode("utf-8")).hexdigest()[:6]
    return f"{text[:24]}…({len(spec)}, #{digest})…{text[-23:]}"


def parse(spec: str, default_kind: str = "") -> Store:
    """A store from its name. A name with no kind in front takes `default_kind`, if the recipe has one.

    Args:
        spec: The store's name, such as `aws-sm:prod/app`.
        default_kind: The kind to assume when the name has none; empty for none.

    Returns:
        The store.
    """
    kind, separator, address = spec.partition(":")
    if not separator or kind not in KINDS:
        kind, address = default_kind, spec
    # A colon in a secret id is an ARN's: `file://...` is a file the aws tool would read and send as the id, and
    # `vault:x` names a kind no recipe writes, and is no secret id.
    if kind == "aws-sm" and (
        _AWS_SCOPED.fullmatch(address)
        or (_AWS_ID.fullmatch(address) and (":" not in address or address.startswith("arn:aws")))
    ):
        return Store(kind, address)
    if kind == "aws-ssm" and (_SSM.fullmatch(address) or _SSM_SCOPED.fullmatch(address)):
        return Store(kind, address)
    if kind == "azure-kv" and _KV.fullmatch(address):
        return Store(kind, address)
    if kind == "databricks" and _DATABRICKS.fullmatch(address):
        return Store(kind, address)
    if kind == "gcp-sm" and _GCP.fullmatch(address):
        return Store(kind, address)
    if kind == "vault" and _VAULT.fullmatch(address):
        return Store(kind, address)
    if kind == "gh-secret" and (found := _GH_SECRET.fullmatch(address)):
        # github.com is always allowed: the settings are read only for another host (the contract re-check of #25).
        if found["host"] != settings.GITHUB and found["host"] not in github_hosts():
            raise PlanError(
                f"gh-secret:{address}: {found['host']} is not github.com, nor a host listed in keylineage's settings "
                f"([github] hosts in {settings.shown()}): a GitHub Enterprise Server host is written to only once listed there"
            )
        return Store(kind, address)
    raise PlanError(
        "a store is aws-sm:SECRET_ID, aws-ssm:NAME, azure-kv:VAULT/NAME, databricks:SCOPE/KEY, gcp-sm:PROJECT/NAME, gh-secret:HOST/OWNER/REPO:NAME or vault:[MOUNT]KEY#FIELD, written plainly; an AWS secret may name its account and region, aws-sm:[ACCOUNT/REGION]NAME, a Google secret its location, gcp-sm:PROJECT@LOCATION/NAME, and a Databricks key its workspace's host, databricks:[HOST]SCOPE/KEY"
        + (
            "; a Vault secret is written one field at a time, vault:[MOUNT]KEY#FIELD"
            if kind == "vault"
            else "; a GitHub Actions secret is a repository's, named as GitHub stores it (A-Z, 0-9 and _, not starting with a digit or GITHUB_)"
            if kind == "gh-secret"
            else "; a Google Secret Manager secret is gcp-sm:PROJECT/NAME, or gcp-sm:PROJECT@LOCATION/NAME for a regional secret (PROJECT is a project id, never a number; NAME does not start with -)"
            if kind == "gcp-sm"
            else ""
        )
        if kind != "aws-ssm"
        else "a parameter is aws-ssm:NAME, or aws-ssm:[ACCOUNT/REGION]NAME where several accounts are probed: by its name (letters, digits and _ . / -, not starting with -), never its ARN or a version; a shared parameter is written in the account that owns it"
    )


class SettingsError(PlanError):
    """keylineage's settings are there and could not be read: said as they are, wherever a store is judged."""


def github_hosts() -> frozenset[str]:
    """The GitHub hosts keylineage's settings allow (`settings.github_hosts`), or why they could not be read.

    Returns:
        github.com, and each host the settings list.

    Raises:
        PlanError: The settings are there and could not be read as keylineage reads them.
    """
    try:
        return settings.github_hosts()
    except ValueError as err:
        raise SettingsError(str(err)) from None


def github_host(command: tuple[str, ...]) -> str:
    """The host a `gh` command asks, as a plan writes one: its `--hostname`, or the host of its `--repo`; else empty.

    Empty, too, where the command names a host any other way gh takes one (`-R`, `--repo=`, `--hostname=`, a URL),
    or names one twice: gh takes the last, which a check of the first would not see (the security re-check of #20).

    Args:
        command: A command starting with `gh`.

    Returns:
        The host, or an empty string when the command names none, names it twice, or names it otherwise.
    """
    if any(
        word.startswith(("-R", "--repo=", "--hostname=", "https:", "http:")) for word in command
    ):
        return ""
    named = [
        value if option == "--hostname" else value.split("/", 1)[0]
        for option, value in itertools.pairwise(command)
        if option in ("--hostname", "--repo")
    ]
    return named[0] if len(named) == 1 else ""


def _github_store(repository: str, name: str) -> Store | None:
    """A GitHub secret's store as its commands name it, by its shape alone: the host is checked once, apart."""
    found = _GH_SECRET.fullmatch(f"{repository}:{name}")
    return Store("gh-secret", found.group(0)) if found else None


def github_store(command: tuple[str, ...]) -> Store | None:
    """The store a `gh` command a plan makes writes or reads, when it is one of them, whole; else None.

    Every `gh` command is compared whole with what its store makes (`Store.put`, `Store.described`), the writes too:
    an option a plan adds (`-R evil.example/o/r`, a URL for `api`) would send the token, and the value sealed with
    another host's key, elsewhere (the security and logic re-checks of #20).

    Args:
        command: A command starting with `gh`.

    Returns:
        The store, or None.
    """
    if len(command) == 8 and command[1:3] == ("secret", "set"):
        store = _github_store(command[5], command[3])
        return store if store is not None and store.put() == tuple(command) else None
    if len(command) == 9 and command[6].count("/") == 5:
        _, owner, repository, _, _, name = command[6].split("/")
        store = _github_store(f"{command[3]}/{owner}/{repository}", name)
        if store is not None and any(store.described(f) == tuple(command) for f in GITHUB_FIELDS):
            return store
    return None


def github_read_refusal(command: tuple[str, ...]) -> str:
    """Why a `gh` read is not the one a plan makes (`Store.described`); empty when it is.

    Args:
        command: A read step's command, starting with `gh`.

    Returns:
        Why a check may not run it unapproved; empty when it may.
    """
    if command[1:2] == ("api",) and github_store(command) is not None:
        return ""
    return "a gh read is only of whether a repository holds one secret, by its name or when it was written, as a plan writes it"


def parse_all(specs: Sequence[str], default_kind: str = "") -> tuple[Store, ...]:
    """Parse one or more store specs and reject empty or duplicate targets.

    Args:
        specs: The stores' names.
        default_kind: The kind to assume when a name has none; empty for none.

    Returns:
        The stores, in the order given.
    """
    stores = tuple(parse(spec, default_kind) for spec in specs)
    if not stores or len({same(store) for store in stores}) != len(stores):
        raise PlanError("give one or more distinct stores")
    return stores


def same(store: Store) -> str:
    """What two names of one store have in common: its name, but in lower case for Key Vault.

    Key Vault tells no names apart by case: `kv/Api-Key` and `KV/api-key` are one secret, written once (contracts).

    Args:
        store: The store.

    Returns:
        The text two names of the store share.
    """
    return store.spec.lower() if store.kind == "azure-kv" else store.spec


def spelled(kind: str, name: str) -> str:
    """The naming policy's name as a store of this kind holds it: Key Vault takes no `_`, so each is a `-` there.

    A policy's name is `UPPER_SNAKE_CASE` segments and holds no `-` (`naming/policy.py`), so the spelling is undone
    exactly: `PINECONE__PROD__PROJECT_EDITOR` is `PINECONE--PROD--PROJECT-EDITOR` in Key Vault, and only that. A secret
    name there is letters, digits and `-` ("Object identifiers", Key Vault). Every other store holds the name as it is.

    Args:
        kind: The kind of store.
        name: The name, as the naming policy gives it.

    Returns:
        The name as the store holds it.
    """
    return name.replace("_", "-") if kind == "azure-kv" else name


def _twin(spec: str, like: str = "") -> Store | None:
    """The store a twin's name makes, or None where the store would not take the name."""
    try:
        store = parse(spec)
    except PlanError:
        return None
    return Store(store.kind, store.address, like)


def standardized(store: Store, name: str) -> Store | None:
    """Where the entry's standardized twin is: beside it, under the naming policy's name for the key.

    The twin holds the same key under the naming policy's name for it, so one name is written in every place the key
    is kept (`rotate plan --link-names`), as each store spells it (`spelled`):

    - Vault: the same secret's field `name`; Databricks: the same scope's key `name`.
    - Key Vault: the secret `name`, spelled with `-`, in the same vault.
    - Secrets Manager and Parameter Store: the secret or parameter `name` on the same path (`prod/ml/NAME` beside
      `prod/ml/pinecone`), in the same account and region. A secret named by its ARN has none: the ARN of a secret
      not yet made is not known.
    - GitHub: the secret `name` of the same repository.
    - Google Secret Manager: none.

    A name the store would not take gives no twin: a Key Vault name of 128 characters, a parameter's leading `aws` or
    `ssm`, a GitHub name starting with `GITHUB_`.

    Args:
        store: A store a plan writes to.
        name: The key's standardized name, as the naming policy gives it.

    Returns:
        The twin, which is the store itself when it already has the name; None for a store with no twin here.
    """
    if store.kind == "vault":
        mount, key, _ = store.secret
        return parse(f"vault:[{mount}]{key}#{name}")
    if store.kind == "databricks":
        place, _, _ = store.address.rpartition("/")
        return parse(f"databricks:{place}/{name}")
    if store.kind == "azure-kv":
        vault, _ = store.address.split("/")
        return _twin(f"azure-kv:{vault}/{spelled(store.kind, name)}")
    if store.kind == "gh-secret":
        repository, _ = store.address.split(":")
        return _twin(f"gh-secret:{repository}:{name}")
    if store.kind == "aws-ssm":
        _, held = store.parameter
        scope = store.address[: len(store.address) - len(held)]
        path, separator, _ = held.rpartition("/")
        twin = f"{path}{separator}{name}"
        # A name is not led by `aws` or `ssm`, of any case, nor is a path's first level ("Parameter naming", AWS).
        if twin.lstrip("/").lower().startswith(("aws", "ssm")):
            return None
        return _twin(f"aws-ssm:{scope}{twin}", store.address)
    if store.kind == "gcp-sm":
        # Google Secret Manager has no twin here: `--link-names` leaves its secrets under the names they have.
        return None
    _, held = store.aws_name
    scope = store.address[: len(store.address) - len(held)]
    path, separator, _ = held.rpartition("/")
    twin = f"{path}{separator}{name}"
    # An ARN holds `:`, which no twin's name does: the ARN of a secret not yet made is not known.
    return _twin(f"aws-sm:{scope}{twin}", store.address) if _SM_TWIN.fullmatch(twin) else None


def write_from(
    producer: tuple[str, ...], store: Store, *filters: tuple[str, ...]
) -> tuple[tuple[str, ...], ...]:
    """Build a secret-carrying pipeline from `producer` through `filters` into `store`.

    Args:
        producer: The command that produces the value.
        store: The store that receives it.
        *filters: Commands the value passes through on its way.

    Returns:
        The pipeline: each command, as a tuple.
    """
    return (producer, *filters, NOT_EMPTY, STRIP_NEWLINES, store.put())


def copy(source: Store, destination: Store) -> tuple[tuple[str, ...], ...]:
    """Build a secret-carrying pipeline that copies a secret from `source` to `destination`.

    Args:
        source: The store the secret is read from.
        destination: The store the secret is written to.

    Returns:
        The pipeline, as a tuple of commands.
    """
    return (source.get(), NOT_EMPTY, STRIP_NEWLINES, destination.put())


def sm_versions(put: tuple[str, ...]) -> tuple[str, ...]:
    """The read of the current version's id of the secret a `put-secret-value` command writes (`Store.versions`).

    Args:
        put: The write: `aws secretsmanager put-secret-value [--region R] --secret-id NAME ...`.

    Returns:
        The read, in the region and of the secret the write names.
    """
    at = put.index("--secret-id", 3)
    return (
        "aws", "secretsmanager", "list-secret-version-ids", *put[3:at], "--secret-id", put[at + 1],
        "--query", SM_VERSION_QUERY, "--output", "text",
    )  # fmt: skip
