"""Whether the copies of one credential hold the same value, told without keylineage seeing any of them.

For each copy a statement names, the store's own tool prints the value into a pipe, and the program at
the other end prints only an HMAC of it: a keyed digest, under a key made for this run and forgotten
when it ends. keylineage reads the digests and nothing else, and compares them. Two copies with the same
digest hold the same value. One that differs holds another, and a rotation that missed it is what
breaks production.

- **The value never passes through keylineage.** The two programs are joined by the operating system.
  keylineage starts them, closes its own end of the pipe between them, and reads only what the second
  prints: 64 hexadecimal characters.
- **The key is in no command line.** It goes to the second program in its environment, and to that
  program only. The store's tool is not given it, and `ps` shows no one it. A digest without the key
  says nothing of the value, and the key is not kept.
- **A value is the same however a store prints it.** One newline the tool ends its output with is not
  part of it, as the rotation's filters take it. Copies whose values differ only in white space at
  their ends (a newline stored with one of them) are said to differ, and in that alone: the far end
  prints a second digest, of the value trimmed, and those agree. A Databricks value comes back encoded, and is decoded.
  A Vault secret's field is the value: the one the entry names, or its only field.
- **Nothing is read unless it is asked for** (`--read-values`). Without it, the commands are printed,
  and nothing runs. A read is recorded by the store: Secrets Manager's last-retrieved date becomes
  today, so a copy that was a dead candidate for not being read is no longer one.
- **What cannot be compared is said so.** GitHub gives no secret's value back. An entry whose tool
  failed, printed nothing, or printed more than a value holds, is "not compared", with why.
- **An AWS copy named by where is read there.** One of several probes names what it lists by its
  account and region (`aws-sm:[ACCOUNT/REGION]NAME`): the copy is read in that region, and only once
  `aws sts get-caller-identity` says the profile reaches that account. In another account the same
  name is another secret, and comparing that one would say nothing of this copy.
- **No AWS copy is read where the aws tool keeps its history.** With `cli_history = enabled` in the
  profile, the tool keeps each answer, the value in it, in `~/.aws/cli/history/history.db`: it is
  asked once (`aws configure get cli_history`), and AWS copies are then not compared. Every `aws`
  command goes to AWS's own endpoint, whatever the environment or the profile name as another.
"""

from __future__ import annotations

import os
import re
import secrets
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from .model import _CREDENTIAL_SHAPES, _SHAPES, bounded, scrubbed
from .readers.written import _SSM_NAME, GCP_PROJECT, GCP_SECRET
from .rotate import stores
from .rotate.http import asked_environment, aws_place_refusal, unset, unshared
from .rotate.http import aws_environment as aws_environment
from .rotate.http import aws_setting as _aws_setting
from .rotate.plan import PlanError
from .vault_probe import MOUNT
from .workdir import anchored, root

history_command = _aws_setting

TIMEOUT_SECONDS = 60
MAX_VALUE_BYTES = 1024 * 1024
# A part of a value is shown only when asked (`copies find --show-part`), and only of one this long: four characters
# of a shorter one are too much of it.
SHOWN_FROM = 20
# Two digests: of the value, and of the value with white space trimmed from its ends.
_TRACES = re.compile(r"(?i)DEBUG|TRACE|LOG_HTTP|HTTP_LOGGER")
# Where the aws tool sends a request, and whom it trusts to answer: AWS's own endpoint, as the command says. An endpoint
# the profile or the environment sets (`endpoint_url`, `AWS_ENDPOINT_URL_SSM`) is sent the value a write carries, and a
# CA bundle given in the environment lets another host answer for AWS. The variable sets botocore's
# `ignore_configured_endpoint_urls` over the profile's (AWS CLI 2.42, `botocore/configprovider.py` and `args.py`).
# What says whether the aws tool keeps a history of what it sends and what it is answered, bodies and all, in
# `~/.aws/cli/history/history.db`: the profile's `cli_history`, which turns it on when it is `enabled`, exactly
# (`awscli/customizations/history`, AWS CLI 2.42; no variable turns it off). `configure get` reads the same setting
# of the same profile, and prints nothing and ends with 1 when it is not set.
HISTORY_ENABLED = "enabled"
# The services a copy is read from, and its account asked of: their endpoint variables refuse a read (`history_kept`).
COPY_SERVICES = ("SECRETS_MANAGER", "SSM", "STS")
DIGEST = re.compile(r"[0-9a-f]{64} [0-9a-f]{64}")
PROFILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,127}")  # never an option
HOST = re.compile(r"[a-z0-9][a-z0-9.-]{0,252}")
# An AWS entry one of several probes listed, named by its account and region (`link.in_scope`).
_AWS_PLACED = re.compile(
    r"\[(?P<account>[0-9]{12})/(?P<region>[a-z]{2}(?:-[a-z]{1,12}){1,3}-[0-9])\](?P<name>.+)"
)
ACCOUNT = re.compile(r"[0-9]{12}")
_VAULT = re.compile(
    # A mount as the probe lists one: nested (`team/kv`) and dotted (`kv.v2`) mounts are mounts (the second audit, L8).
    r"\[(?P<mount>" + MOUNT.pattern + r")\]"
    r"(?P<key>(?:(?!\.\.?/)[A-Za-z0-9_.@][A-Za-z0-9_.@-]*/)*(?!\.\.?(?:#|\Z))[A-Za-z0-9_@][A-Za-z0-9_.@-]*)"
    r"(?:#(?P<field>[A-Za-z0-9_.-]{1,128}))?"
)

_CONFIG_PATTERNS = repr([(word, pattern.pattern) for word, pattern in _SHAPES])
_CREDENTIAL_PATTERNS = repr([(word, pattern.pattern) for word, pattern in _CREDENTIAL_SHAPES])

# The program at the far end of each pipe: it reads the value, and prints its HMAC under the key in its environment,
# or (when asked with `classify`) only its shape label from a closed vocabulary.
HASHER = (
    r"""
import base64, hashlib, hmac, json, os, re, sys
mode, field, asked = sys.argv[1], sys.argv[2], sys.argv[3:]
key = bytes.fromhex(os.environ.pop("KEYLINEAGE_HMAC_KEY"))
classify_mode = "classify" in asked
CONFIG_PATTERNS = __CONFIG_PATTERNS__
CRED_PATTERNS = __CREDENTIAL_PATTERNS__
def shape(data):
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return "-", "-"
    made = re.fullmatch(r"(pcsk|pckey)_([A-Za-z0-9]{1,24})_[A-Za-z0-9]{8,}", text)
    if made:
        return "pinecone", made[1] + "_" + made[2]
    if len(text) >= SHOWN_FROM and re.fullmatch(r"[A-Za-z0-9_-]{4}", text[-4:]):
        return "-", text[-4:]
    return "-", "-"
def cred_shape(text):
    if "-----BEGIN " in text and "PRIVATE KEY-----" in text:
        return "private-key"
    for word, pattern in CRED_PATTERNS:
        if re.fullmatch(pattern, text):
            return word
    return ""
def nested_cred(obj, depth=0):
    if depth > 8:
        return ""
    if isinstance(obj, str):
        return cred_shape(obj.strip())
    if isinstance(obj, dict):
        for val in obj.values():
            found = nested_cred(val, depth + 1)
            if found:
                return found
    elif isinstance(obj, list):
        for val in obj:
            found = nested_cred(val, depth + 1)
            if found:
                return found
    return ""
def classify_text(text):
    text = text.strip()
    if not text:
        return "unknown:-"
    cred = cred_shape(text)
    if cred:
        return "credential:" + cred
    if text.startswith("{") and text.endswith("}"):
        try:
            inner = json.loads(text)
        except (ValueError, RecursionError):
            inner = None
        if isinstance(inner, dict):
            found = nested_cred(inner)
            if found:
                return "credential:" + found
        return "unknown:-"
    for word, pattern in CONFIG_PATTERNS:
        if re.fullmatch(pattern, text):
            return "config:" + word
    return "unknown:-"
def classify_json_value(value):
    if isinstance(value, bool):
        return "config:boolean"
    if isinstance(value, (int, float)):
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            return "unknown:-"
        return "config:number"
    if isinstance(value, str):
        return classify_text(value)
    found = nested_cred(value)
    return ("credential:" + found) if found else "unknown:-"
def emit_fields(mapping):
    for name, val in sorted(mapping.items()):
        safe = (
            name
            if isinstance(name, str)
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name)
            and not cred_shape(name)
            else "-"
        )
        print("field", safe, classify_json_value(val))
def said(data):
    told = [hmac.new(key, data, hashlib.sha256).hexdigest(), hmac.new(key, data.strip(), hashlib.sha256).hexdigest()]
    if "shape" in asked:
        told.append(shape(data)[0])
    if "part" in asked:
        told.append(shape(data)[1])
    return " ".join(told)
data = sys.stdin.buffer.read(LIMIT + 1)
if len(data) > LIMIT:
    sys.exit(3)
try:
    if mode == "json-string":
        value = json.loads(data)
        if value is None:
            sys.exit(7)
        data = value.encode("utf-8")
    elif mode == "databricks":
        data = base64.b64decode(json.loads(data)["value"], validate=True)
    elif mode in ("vault", "vault-each"):
        found = json.loads(data)["data"]
        if "metadata" in found and found.get("data") is None:
            sys.exit(8)
        if isinstance(found.get("data"), dict) and "metadata" in found:
            found = found["data"]
        if not isinstance(found, dict) or not found:
            sys.exit(5)
        if mode == "vault-each":
            if classify_mode:
                emit_fields(found)
                sys.exit(0)
            each = [
                (name, value.encode("utf-8")) for name, value in sorted(found.items())
                if isinstance(value, str) and value and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name)
            ]
            if not each:
                sys.exit(6)
            for name, value in each:
                print(name, said(value))
            sys.exit(0)
        if field:
            value = found[field]
        elif len(found) == 1:
            (value,) = found.values()
        else:
            sys.exit(4)
        if classify_mode:
            print("value", classify_json_value(value))
            sys.exit(0)
        if not isinstance(value, str):
            sys.exit(6)
        data = value.encode("utf-8")
except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
    sys.exit(6)
if mode == "raw":
    data = data[:-2] if data.endswith(b"\r\n") else data[:-1] if data.endswith(b"\n") else data
if not data:
    sys.exit(5)
if classify_mode:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        print("value unknown:-")
        sys.exit(0)
    stripped = text.strip()
    if not stripped:
        sys.exit(5)
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            parsed = json.loads(stripped)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, dict) and parsed:
            emit_fields(parsed)
            sys.exit(0)
    print("value", classify_text(stripped))
    sys.exit(0)
print(said(data))
""".replace("LIMIT", str(MAX_VALUE_BYTES))
    .replace("SHOWN_FROM", str(SHOWN_FROM))
    .replace("__CONFIG_PATTERNS__", _CONFIG_PATTERNS)
    .replace("__CREDENTIAL_PATTERNS__", _CREDENTIAL_PATTERNS)
)

# What the program's exit code says, when it is not 0.
HASHER_SAYS = {
    3: f"printed more than {MAX_VALUE_BYTES} bytes, more than a value holds",
    4: "a Vault secret of several fields: name the field (vault:[MOUNT]KEY#FIELD)",
    5: "the value is empty",
    6: "the tool's reply is not as expected",
    7: "a binary secret (SecretBinary): not compared",
    8: "the latest version is deleted or destroyed: not compared",  # KV v2's `data: null` (the second audit, L8)
}


@dataclass(frozen=True)
class Read:
    """How one copy is read: the store's command, and how the far end takes what it prints."""

    entry: str
    command: tuple[str, ...]
    mode: str  # raw, databricks or vault
    field: str = ""
    account: str = ""  # the AWS account the copy is in, where its name says it: read only if the profile reaches it


@dataclass(frozen=True)
class Options:
    """CLI targeting options used when verifying secret copy equality across stores.

    Attributes:
        aws_profile: AWS CLI profile name for AWS store reads.
        aws_region: AWS region override for AWS store reads.
        databricks_profiles: Mapping of Databricks workspace hosts to CLI profiles.
    """

    aws_profile: str = ""
    aws_region: str = ""
    databricks_profiles: Mapping[str, str] = ()  # type: ignore[assignment]


def how_to_read(entry: str, options: Options) -> Read | str:
    """The command that prints one copy's value, or why it is not compared.

    Args:
        entry: A store entry's id.
        options: The options of the comparison.

    Returns:
        The command that prints one copy's value, or the reason the copy is not compared.
    """
    kind, _, address = entry.partition(":")
    if kind in ("gh-secret", "gh-org-secret"):
        return "GitHub never gives a secret's value back"
    if kind in ("aws-sm", "aws-ssm"):
        # Named by where (one of several probes listed it): read in its own region, whatever --aws-region says of the rest.
        placed = _AWS_PLACED.fullmatch(address)
        account, region, name = (
            (placed["account"], placed["region"], placed["name"])
            if placed
            else ("", options.aws_region, address)
        )
        where = (
            *(("--profile", options.aws_profile) if options.aws_profile else ()),
            *(("--region", region) if region else ()),
        )
        if kind == "aws-ssm":
            if not _SSM_NAME.fullmatch(name) or name.startswith("-"):
                return "not a parameter's plain name"
            return Read(
                entry,
                (
                    "aws",
                    "ssm",
                    "get-parameter",
                    "--name",
                    name,
                    "--with-decryption",
                    "--query",
                    "Parameter.Value",
                    "--output",
                    "text",
                    *where,
                ),
                "raw",
                account=account,
            )
        try:
            stores.parse(entry)
        except PlanError:
            return "not a secret's plain id"
        # As JSON: a binary secret's SecretString is null, which `--output text` prints as `None` (the second audit, L3).
        return Read(
            entry,
            (
                "aws",
                "secretsmanager",
                "get-secret-value",
                "--secret-id",
                name,
                "--query",
                "SecretString",
                "--output",
                "json",
                *where,
            ),
            "json-string",
            account=account,
        )
    if kind == "azure-kv":
        try:
            return Read(entry, stores.parse(entry).get(), "raw")
        except PlanError:
            return "not a vault and a secret named plainly"
    if kind == "databricks":
        try:
            store = stores.parse(entry)
        except PlanError:
            return "not a scope and a key named plainly"
        host, _, rest = store.address.rpartition("]")
        scope, key = rest.split("/")
        profile = dict(options.databricks_profiles).get(host.lstrip("[")) if host else ""
        if host and not profile:
            return (
                f"name the profile that asks {host.lstrip('[')}: --databricks-profile HOST=PROFILE"
            )
        return Read(
            entry,
            (
                "databricks",
                "secrets",
                "get-secret",
                scope,
                key,
                "--output",
                "json",
                *(("--profile", profile) if profile else ()),
            ),
            "databricks",
        )
    if kind == "vault":
        found = _VAULT.fullmatch(address)
        if found is None:
            return (
                "not a mount and a key named plainly (vault:[MOUNT]KEY or vault:[MOUNT]KEY#FIELD)"
            )
        return Read(
            entry,
            ("vault", "kv", "get", f"-mount={found['mount']}", "-format=json", "--", found["key"]),
            "vault",
            found["field"] or "",
        )
    if kind == "gcp-sm":
        project, _, name = address.rpartition("/")
        if not GCP_SECRET.fullmatch(name) or (project and not GCP_PROJECT.fullmatch(project)):
            return "not a project and a secret named plainly (gcp-sm:PROJECT/NAME; a regional secret is not compared)"
        # gcloud prints the payload's bytes as they are, with no newline of its own: none is taken off.
        return Read(
            entry,
            (
                "gcloud",
                "secrets",
                "versions",
                "access",
                "latest",
                f"--secret={name}",
                *((f"--project={project}",) if project else ()),
            ),
            "exact",
        )
    return "a store keylineage does not read values from"


Runner = Callable[[Read, bytes], tuple[str, str]]
Reaches = Callable[[Options], str]
Kept = Callable[[Options], str]


def account_command(options: Options) -> tuple[str, ...]:
    """The command that says which AWS account the profile reaches: an id, and no secret.

    Args:
        options: The options of the comparison.

    Returns:
        The command, for the `aws` tool.
    """
    profile = ("--profile", options.aws_profile) if options.aws_profile else ()
    return ("aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text", *profile)


def account_reached(options: Options) -> str:
    """The AWS account the profile reaches, as `aws sts get-caller-identity` says it; empty when it cannot be told.

    Args:
        options: The options of the comparison.

    Returns:
        The account's twelve digits, or an empty string.
    """
    try:
        done = subprocess.run(
            account_command(options),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
            env=_aws_plain(),
            cwd=root(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    said = done.stdout.decode("ascii", "replace").strip()
    return said if done.returncode == 0 and ACCOUNT.fullmatch(said) else ""


def _aws_plain() -> dict[str, str]:
    """The environment of an `aws` command `copies verify` runs: no trace of its traffic, and AWS's own endpoint."""
    return anchored(
        aws_environment(
            {
                name: value
                for name, value in unshared(os.environ).items()
                if not _TRACES.search(name) and name not in stores.GITHUB_TOKENS
            }
        )
    )


def ask_aws(command: Sequence[str], environ: Mapping[str, str]) -> tuple[int | None, str, str]:
    """Run an `aws configure get`, and give its exit code, what it printed, and the first line it wrote to stderr.

    Args:
        command: The command (`http.aws_setting`).
        environ: The environment the aws commands it asks for run in.

    Returns:
        The exit code (None when it did not end, or could not be run), what it printed, and what went wrong.
    """
    try:
        done = subprocess.run(
            list(command), stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT_SECONDS,
            check=False, env=anchored(asked_environment(command, environ)), cwd=root(),
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        return None, "", f"no answer in {TIMEOUT_SECONDS} seconds"
    except OSError as err:
        return None, "", f"aws could not be run: {err.strerror or err}"
    error = next(iter(done.stderr.decode("utf-8", "replace").strip().splitlines()), "")
    said = done.stdout[:4096].decode("utf-8", "replace").strip()
    return done.returncode, said, bounded(error) or f"exit code {done.returncode}"


def history_kept(options: Options) -> str:
    """Why no AWS copy is read: an endpoint is named, the profile keeps the tool's history, or that could not be asked.

    Asked before the first aws command: where this shell or the profile names an endpoint, the tool would read AWS
    itself, not the stand-in its user means (`aws_place_refusal`). The history would keep each value read
    (`get-secret-value`, `get-parameter --with-decryption`), in its answer.

    Args:
        options: The options of the comparison.

    Returns:
        Why AWS copies are not read, or an empty string.
    """

    def ask(profile: str, setting: str) -> tuple[int | None, str, str]:
        # Its environment is made where a failure to make it is answered: a gone start folder says so (`anchored`).
        try:
            environ = _aws_plain()
        except OSError as err:
            return None, "", f"aws could not be run: {err.strerror or err}"
        return ask_aws(history_command(profile, setting), environ)

    # A copy is read with secretsmanager or ssm, and its account asked of sts.
    elsewhere = aws_place_refusal([options.aws_profile], ask, os.environ, COPY_SERVICES)
    if elsewhere:
        return elsewhere
    command = history_command(options.aws_profile)
    code, said, detail = ask(options.aws_profile, "cli_history")
    if code == 0 and said == HISTORY_ENABLED:
        return "the aws profile keeps a history of what the tool is answered (cli_history = enabled), which would keep the value in ~/.aws/cli/history: turn it off to compare it"
    if code == 0 or unset(code, said):
        return ""
    return f"whether the aws profile keeps the tool's history could not be asked ({' '.join(command)}): {detail}"


def _elsewhere(read: Read, reached: str) -> str:
    """Why a copy named by its account is not read: the profile reaches another, or which it reaches could not be asked."""
    if not reached:
        return f"which account the aws profile reaches could not be asked (aws sts get-caller-identity), and this copy is in {read.account}"
    return f"the aws profile reaches account {reached}, and this copy is in {read.account}: compare it under a profile of that account (--aws-profile)"


def piped(read: Read, key: bytes, *asked: str) -> tuple[str, int, str]:
    """What the far end of one copy's pipe printed, its exit code, and why the store's tool gave it nothing to read.

    The value goes from one program to the other, and nowhere else: this process holds neither end of the pipe.

    Args:
        read: The command that prints a copy's value.
        key: The key the digest is made with.
        *asked: What more the far end is asked for, after the mode and the field.

    Returns:
        What the far end printed, its exit code, and the reason nothing reached it, or an empty string.
    """
    # No trace of a tool's HTTP traffic, which would hold the value it reads: `DATABRICKS_DEBUG_HEADERS`,
    # `AZURE_CORE_ENABLE_HTTP_LOGGER`, `CLOUDSDK_CORE_LOG_HTTP` and their kin (the audit of 2026-11-29, SL2).
    plain = {
        name: value
        for name, value in unshared(os.environ).items()
        # No GitHub token either: no tool that reads a copy is `gh`, since GitHub gives no value back.
        if name != "KEYLINEAGE_HMAC_KEY"
        and name not in stores.GITHUB_TOKENS
        and not _TRACES.search(name)
    }
    if read.command[0] == "databricks" and "--profile" in read.command:
        # The tool takes DATABRICKS_HOST and DATABRICKS_TOKEN over a profile's own: the profile named is the one asked.
        plain = {
            name: value
            for name, value in plain.items()
            if not name.startswith("DATABRICKS_") or name == "DATABRICKS_CONFIG_FILE"
        }
    if read.command[0] == "gcloud":
        plain["CLOUDSDK_CORE_LOG_HTTP"] = "false"
    with tempfile.TemporaryFile() as said:
        try:
            # Inside the try: a relative path is made absolute against keylineage's folder, which may have been deleted.
            plain = anchored(plain)
            folder = root()  # `/`, where every program keylineage starts runs
            tool = subprocess.Popen(
                read.command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=said,
                cwd=folder,
                env={
                    **(aws_environment(plain) if read.command[0] == "aws" else plain),
                    "NO_COLOR": "1",
                },
            )
        except OSError as err:
            return (
                "",
                0,
                f"{read.command[0]} could not be run: {bounded(err.strerror or str(err))}",
            )
        hasher = subprocess.Popen(
            [sys.executable, "-I", "-c", HASHER, read.mode, read.field, *asked],
            stdin=tool.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=folder,
            env={**plain, "KEYLINEAGE_HMAC_KEY": key.hex()},
        )
        tool.stdout.close()  # type: ignore[union-attr]  # keylineage's own end: the value is never read here
        try:
            printed, _ = hasher.communicate(timeout=TIMEOUT_SECONDS)
            code = tool.wait(timeout=TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            tool.kill()
            hasher.kill()
            tool.wait()
            hasher.wait()
            return "", 0, f"no answer in {TIMEOUT_SECONDS} seconds"
        # A value too large stops the digest, and so breaks the tool's pipe: that is what is said, not the tool's failure.
        if hasher.returncode == 3:
            return "", 3, HASHER_SAYS[3]
        if code != 0:
            said.seek(0)
            first = next(
                (
                    line
                    for line in said.read(4096).decode("utf-8", "replace").splitlines()
                    if line.strip()
                ),
                "",
            )
            text = " ".join(
                first.split()
            )  # the first line only: what a tool says after it is no business of this
            return (
                "",
                0,
                f"{read.command[0]} failed ({scrubbed(bounded(text)) if text else f'exit code {code}'})",
            )
        return printed.decode("ascii", "replace").strip(), hasher.returncode, ""


def run_pair(read: Read, key: bytes) -> tuple[str, str]:
    """The digest of one copy's value, or why there is none. The value goes from one program to the other, and nowhere else.

    Args:
        read: The command that prints a copy's value.
        key: The key the digest is made with.

    Returns:
        The digest of the value, or an empty string, and the reason there is no digest, or an empty string.
    """
    digest, code, why = piped(read, key)
    if why:
        return "", why
    if code != 0 or not DIGEST.fullmatch(digest):
        return "", HASHER_SAYS.get(code, "the digest could not be made")
    return digest, ""


def verify(
    stated: Sequence[tuple[str, str, int]],
    options: Options,
    run: Runner = run_pair,
    key: bytes | None = None,
    reaches: Reaches = account_reached,
    kept: Kept | None = None,
) -> tuple[str, int]:
    """Each credential's copies compared, as text, and the exit code: 0 all agree, 1 one differs, 3 one could not be compared.

    Args:
        stated: The copies stated, as (label, entry, line).
        options: The options of the comparison.
        run: Compares one copy: runs its command and digests the value.
        key: The key the digests are made with; one is made when None.
        reaches: Says which AWS account the profile reaches; asked once, and only when a copy names its account.
        kept: Says why the aws tool may not read a value, its history being kept (`history_kept` when None); asked once,
            and only when an AWS copy is read.

    Returns:
        The report as text, and the exit code: 0 when all copies agree, 1 when one differs, 3 when one could not be compared.
    """
    key = secrets.token_bytes(32) if key is None else key
    reached: str | None = None  # the account the profile reaches, once it was asked
    history: str | None = (
        None  # why the aws tool reads no value, once it was asked; empty when it may
    )
    by_label: dict[str, list[str]] = {}
    for label, entry, _ in stated:
        by_label.setdefault(label, []).append(entry)
    lines: list[str] = []
    differs = incomplete = False
    for label, entries in by_label.items():
        digests: dict[str, list[str]] = {}
        ends: dict[str, str] = {}  # each value's digest with white space trimmed from its ends
        missing: list[tuple[str, str]] = []
        for entry in entries:
            how = how_to_read(entry, options)
            # Before the first aws command: an endpoint named, or a history kept, and no aws command is run.
            if not isinstance(how, str) and how.command[0] == "aws":
                history = (kept or history_kept)(options) if history is None else history
                how = history or how
            if not isinstance(how, str) and how.account:
                # In another account the same name is another secret: its value says nothing of this copy.
                reached = reaches(options) if reached is None else reached
                how = how if reached == how.account else _elsewhere(how, reached)
            digest, why = ("", how) if isinstance(how, str) else run(how, key)
            if digest:
                exact, trimmed = digest.split()
                digests.setdefault(exact, []).append(entry)
                ends[exact] = trimmed
            else:
                missing.append((entry, why))
        compared = sum(len(group) for group in digests.values())
        groups = sorted(digests.values(), key=lambda group: (-len(group), group))
        if len(groups) == 1 and compared >= 2:
            lines.append(
                f"{label}: {compared} {'copies hold' if compared != 1 else 'copy holds'} the same value"
                + (f"; {len(missing)} not compared" if missing else "")
            )
        elif len(groups) > 1:
            differs = True
            lines.append(f"{label}: the copies hold {len(groups)} different values")
            for number, group in enumerate(groups, 1):
                lines.append(f"  value {number}: {', '.join(group)}")
            if len(set(ends.values())) == 1:
                lines.append(
                    "  they differ only in white space at their ends: a newline stored with the value, most often, which a consumer then sends"
                )
        else:
            lines.append(f"{label}: fewer than two copies could be compared")
        for entry, why in missing:
            incomplete = True
            lines.append(f"  not compared: {entry}: {why}")
    return "\n".join(lines) + "\n", 1 if differs else 3 if incomplete else 0


def plan(stated: Sequence[tuple[str, str, int]], options: Options) -> str:
    """What `verify` would run, as text: each copy's command, and nothing run.

    Args:
        stated: The copies stated, as (label, entry, line).
        options: The options of the comparison.

    Returns:
        What the comparison would run, as text: each copy's command. Nothing is run.
    """
    lines = []
    for label, entry, _ in stated:
        how = how_to_read(entry, options)
        lines.append(
            f"{label}  {entry}\n    "
            + (
                f"not compared: {how}"
                if isinstance(how, str)
                else " ".join(how.command)
                + f"  | digest ({how.mode}{', field ' + how.field if how.field else ''})"
                + (
                    f"\n    only where the profile reaches account {how.account}: {' '.join(account_command(options))}"
                    if how.account
                    else ""
                )
                + (
                    f"\n    only where the profile keeps no history of the tool's answers: {' '.join(history_command(options.aws_profile))}"
                    if how.command[0] == "aws"
                    else ""
                )
            )
        )
    return "\n".join(lines) + "\n"
