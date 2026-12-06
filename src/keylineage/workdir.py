"""Where every program keylineage starts runs: `/`, never the folder keylineage was started in.

A tool reads more of the folder it runs in than its command line says:

- The Databricks CLI looks for a bundle (`databricks.yml`) there and in every folder above it, and takes the bundle's
  workspace over `DATABRICKS_HOST`: a command without `--profile` sends its token, and a `put-secret` the value, there.
- Homebrew's `az` runs `python -sm azure.cli`, which puts the folder first on Python's path: a `knack.py` in it runs
  as az, with the login and a value on its standard input.

`/` has no folder above it, and only root can write a bundle or a module there. A fresh temporary folder would not do:
`TMPDIR` can be a link whose target is in a bundle, which the CLI finds and a check of the path's parents does not; and
where `TMPDIR` is unset (Linux), its parent is `/tmp`, where any user can put a `databricks.yml` (the reviews of #30).
So every program runs in `/`, and none runs while a bundle is there.

A path the shell gives a tool relative to where keylineage was started would then be read from `/`, so each variable
that names a file or a folder is made absolute first (`anchored`); and the variables that point Python, or the
Databricks CLI, at other code or another bundle are not passed on (`unsteered`) (the argv audit of 2026-12-05).
"""

from __future__ import annotations

import errno
import os
from collections.abc import Mapping
from pathlib import Path

ROOT = "/"
# The files the Databricks CLI takes for a bundle's root, as its binary (v1.28.0) names them.
BUNDLES = ("databricks.yml", "databricks.yaml", "bundle.yml", "bundle.yaml")
# What Python reads from the environment to run other code first, or from elsewhere.
PYTHON = frozenset({"PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONUSERBASE"})
# What points the Databricks CLI at a bundle wherever it runs (`DATABRICKS_BUNDLE_ROOT`, the older `BUNDLE_ROOT`), or
# picks its target and variables.
_BUNDLE_VARIABLES = ("DATABRICKS_BUNDLE_", "BUNDLE_")
# The variables a tool reads a file or a folder from: its configuration, its credentials, the certificates it trusts.
# The XDG folders name where gh, pc and others keep their configuration and login.
PATHS = frozenset({
    "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CA_BUNDLE", "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "DATABRICKS_CONFIG_FILE", "DATABRICKS_OIDC_TOKEN_FILEPATH", "DATABRICKS_CACHE_DIR", "DATABRICKS_LOG_FILE",
    "GH_CONFIG_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME",
    "VAULT_CACERT", "VAULT_CAPATH", "VAULT_CLIENT_CERT", "VAULT_CLIENT_KEY", "VAULT_CONFIG_PATH",
    "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE",
    "CLOUDSDK_CONFIG", "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE", "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE",
    "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE", "CLOUDSDK_PYTHON", "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CONFIG_DIR", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_CLIENT_CERTIFICATE_PATH",
})  # fmt: skip
# The ones that name several, joined as `PATH` is (OpenSSL's `SSL_CERT_DIR` too).
PATH_LISTS = frozenset({"KUBECONFIG", "SSL_CERT_DIR"})
# The ones that name a program: a bare name (`python3`) is looked for on `PATH`, so only one with a `/` is a path.
COMMANDS = frozenset({"CLOUDSDK_PYTHON"})


class NotRun(OSError):
    """keylineage did not start a program, for the reason its text (`strerror`) gives, and says what to do."""


class BundleAbove(NotRun):
    """A Databricks bundle is in the folder programs would run in: none is run."""


class StartFolderGone(NotRun):
    """The folder keylineage was started in is gone, and a path a program would be given is relative to it."""


def unsteered(environ: Mapping[str, str]) -> dict[str, str]:
    """An environment without the variables that make a program run other code, or read a bundle, first.

    Args:
        environ: The environment the program would be given.

    Returns:
        It without `PYTHON` and the Databricks CLI's bundle variables.
    """
    return {
        name: value
        for name, value in environ.items()
        if name not in PYTHON and not name.startswith(_BUNDLE_VARIABLES)
    }


def _absolute(path: str, name: str) -> str:
    """A path made absolute against the folder keylineage runs in; one the tool expands itself (`~`), or none, as it is.

    Raises:
        StartFolderGone: When that folder is gone, so the path names nothing: no program is run.
    """
    if not path or path.startswith(("/", "~")):
        return path
    try:
        here = os.getcwd()
    except FileNotFoundError:
        raise StartFolderGone(
            errno.ENOENT,
            f"the folder keylineage was started in is gone, and {name} is relative to it: start keylineage in an "
            "existing folder, or make the path absolute",
        ) from None
    return os.path.join(here, path)


def anchored(environ: Mapping[str, str]) -> dict[str, str]:
    """An environment for a program run in `ROOT`: each path the shell gave it made absolute, and `PWD` the folder.

    A Go program (databricks, vault, gh) takes `PWD` for its folder when it names the same one, so it says `ROOT` too.

    Args:
        environ: The environment the program would be given.

    Returns:
        It with each of `PATHS` and `PATH_LISTS` absolute, against the folder keylineage was started in.

    Raises:
        StartFolderGone: When that folder is gone and one of them is relative to it, naming the first by name.
    """
    made = dict(environ)
    for name in sorted((PATHS | PATH_LISTS) & made.keys()):
        if name in COMMANDS and "/" not in made[name]:
            continue
        parts = made[name].split(os.pathsep) if name in PATH_LISTS else [made[name]]
        made[name] = os.pathsep.join(_absolute(part, name) for part in parts)
    return made | {"PWD": ROOT}


def root() -> str:
    """The folder to run a program in: `ROOT`, when no Databricks bundle is there.

    Returns:
        `ROOT`.

    Raises:
        BundleAbove: When a bundle file is in it, which only root could have put there: no program is run.
    """
    found = next((Path(ROOT, name) for name in BUNDLES if Path(ROOT, name).exists()), None)
    if found is not None:
        raise BundleAbove(
            errno.EEXIST,
            f"a Databricks bundle ({found}) is in {ROOT}, where keylineage runs its tools: remove it first",
        )
    return ROOT
