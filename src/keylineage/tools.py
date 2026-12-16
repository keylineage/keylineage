"""The vendor tools keylineage asks through: whether each is installed, at what version, and as whom it is logged in.

Every store and host with a command-line tool of its own is asked through it, and that tool holds the
login; keylineage holds none. A vendor with no tool of its own (OpenAI, LangSmith, Datadog) is asked with `curl`, which
holds no login: it sends an admin key the operator gives keylineage in an environment variable
(`rotate/http.py`), and of the programs keylineage starts only a plan's `curl` is given it
(`http.unshared`). This says, for each tool, what is ready: its version, and who it is logged in as,
asked by a command that prints no secret (a name, an ARN, an email; never a token), and, for a command
that needs an admin key, whether its variable is set (never its value). It says how to install a
missing one, and never installs it: an install that needs a Homebrew tap of the vendor's says so,
since trusting a tap is the operator's to decide.

What each probe, recipe and remote walk needs is listed, so `keylineage tools --for "probe vault-kv"`
can say whether that command can run, and exit non-zero when it cannot.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .model import bounded
from .probe import REFUSED, Runner
from .rotate import http

_VERSION = re.compile(r"\d+\.\d+(?:\.\d+)?")


# what a keylineage command asks through
NEEDS = {
    "repos list": ("gh", "glab"),
    "repos fetch": ("git", "gh", "glab"),
    "probe vault-kv": ("vault",),
    "probe databricks-secret-scopes": ("databricks",),
    "probe github-actions-secrets": ("gh",),
    "probe aws-secrets": ("aws",),
    "probe aws-secret-reads": ("aws",),
    "probe azure-keyvault": ("az",),
    "probe azure-entra": ("az",),
    "probe gcp-secrets": ("gcloud",),
    "rotate aws-iam-key": ("aws",),
    "rotate azure-storage-key": ("az",),
    "rotate azure-ai-key": ("az",),
    "rotate azure-app-secret": ("az",),
    "rotate databricks-token": ("databricks",),
    "rotate pinecone-api-key": ("pc",),
    "rotate openai-api-key": ("curl",),
    "rotate gcp-service-account-key": ("gcloud",),
    "rotate langsmith-api-key": ("curl",),
    "rotate datadog-api-key": ("curl",),
    "rotate kubernetes-sync": ("kubectl",),
    "naming apply --pr": ("git", "gh", "glab"),
    "pr-check": ("git",),
}
# What a command needs set in the environment beside its tools: the admin key `curl` sends (`rotate/http.py`).
# Only whether it is set is asked; its value is never read.
VARIABLES = {
    "rotate openai-api-key": (http.VENDORS["openai"].variable,),
    # One variable for every region: each region's vendor sends the same admin key.
    "rotate langsmith-api-key": (http.VENDORS["langsmith-us"].variable,),
    # An API key and an application key, the same two for every site.
    "rotate datadog-api-key": tuple(variable for variable, _ in http.VENDORS["datadog-us1"].keys),
}
# commands that need only one of the source hosts' tools they list, each host asked through its own; and of the rest, all
EITHER = {
    "repos list": frozenset({"gh", "glab"}),
    "repos fetch": frozenset({"gh", "glab"}),
    "naming apply --pr": frozenset({"gh", "glab"}),
}


@dataclass(frozen=True)
class Tool:
    name: str
    version: tuple[str, ...]  # prints the version somewhere in its first line
    who: tuple[
        str, ...
    ]  # prints who the tool is logged in as, and no secret; empty for a tool with no login
    who_field: str  # a JSON field to take that from, when the command prints JSON
    install: str
    tap: str  # the Homebrew tap the install trusts, if any
    minimum: str = ""  # the oldest version keylineage can use, if it cannot use every one


TOOLS = (
    Tool("git", ("git", "--version"), (), "", "brew install git", ""),
    Tool(
        "gh",
        ("gh", "--version"),
        ("gh", "api", "user", "--jq", ".login"),
        "",
        "brew install gh",
        "",
    ),
    Tool(
        "glab", ("glab", "--version"), ("glab", "api", "user"), "username", "brew install glab", ""
    ),
    Tool(
        "aws",
        ("aws", "--version"),
        ("aws", "sts", "get-caller-identity", "--query", "Arn", "--output", "text"),
        "",
        "brew install awscli",
        "",
    ),
    Tool(
        "az",
        ("az", "version", "--query", '"azure-cli"', "--output", "tsv"),
        ("az", "account", "show", "--query", "user.name", "--output", "tsv"),
        "",
        "brew install azure-cli",
        "",
    ),
    Tool(
        "vault",
        ("vault", "version"),
        ("vault", "read", "-field=display_name", "auth/token/lookup-self"),
        "",
        "brew tap hashicorp/tap && brew install hashicorp/tap/vault",
        "hashicorp/tap",
    ),
    Tool(
        "databricks",
        ("databricks", "--version"),
        ("databricks", "current-user", "me", "--output", "json"),
        "userName",
        "brew tap databricks/tap && brew install databricks/tap/databricks",
        "databricks/tap",
    ),
    Tool(
        "pc",
        ("pc", "version"),
        ("pc", "auth", "whoami", "--json"),
        "email",
        "brew tap pinecone-io/tap && brew install --cask pinecone-io/tap/pinecone",
        "pinecone-io/tap",
    ),
    # The vendors with no tool of their own are asked over HTTPS (`rotate/http.py`): curl 8.3 or later, for `--variable`.
    # Homebrew's curl is keg-only: it is put on PATH by hand, ahead of the system's.
    Tool(
        "curl",
        ("curl", "--version"),
        (),
        "",
        'brew install curl && export PATH="$(brew --prefix curl)/bin:$PATH"',
        "",
        minimum="8.3",
    ),
    # No login is asked: a plan names its own context, and its first step checks the kubeconfig has it. The
    # context selected now is not the one a plan uses, and none selected does not stop a plan.
    Tool("kubectl", ("kubectl", "version", "--client"), (), "", "brew install kubectl", ""),
    Tool(
        "gcloud",
        ("gcloud", "--version"),
        ("gcloud", "config", "get-value", "account"),
        "",
        "brew install --cask google-cloud-sdk",
        "",
    ),
)
BY_NAME = {tool.name: tool for tool in TOOLS}


def _first_line(output: bytes) -> str:
    lines = output.decode("utf-8", "replace").strip().splitlines()
    return bounded(lines[0]) if lines else ""


def check(tool: Tool, run: Runner) -> dict[str, Any]:
    """One tool's state: installed or not, its version, and who it is logged in as.

    Args:
        tool: The vendor tool to check.
        run: Runs one command and returns its exit code, standard output and standard error.

    Returns:
        The tool's state: whether it is installed, its version, and whom it is logged in as.
    """
    code, output, error = run(tool.version)
    if code in (127, REFUSED):
        # Not started at all: not found, or keylineage did not start it (a bundle in `/`, a folder gone), and why.
        return {
            "tool": tool.name,
            "installed": False,
            "version": "",
            "logged_in": False,
            "as": "",
            "said": "not installed" if code == 127 else f"not run: {bounded(error)}",
            "too_old": False,
        }
    found = _VERSION.search(_first_line(output))
    state = {
        "tool": tool.name,
        "installed": code == 0,
        "version": found[0] if found else "",
        "logged_in": not tool.who,
        "as": "",
        "said": "",
        "too_old": False,
    }
    version = tuple(int(part) for part in str(state["version"]).split(".") if part)
    if code == 0 and tool.minimum and not version:
        # A version that cannot be read is not known to be new enough: not ready, as an older one is not.
        return state | {
            "logged_in": False,
            "too_old": True,
            "said": f"its version could not be read: {tool.minimum} or later is needed",
        }
    if code == 0 and tool.minimum and version < tuple(int(p) for p in tool.minimum.split(".")):
        # An older one fails at its first use: not ready, and said why, before anything is asked of it.
        return state | {
            "logged_in": False,
            "too_old": True,
            "said": f"too old: {tool.minimum} or later is needed",
        }
    if code != 0 or not tool.who:
        state["said"] = "" if code == 0 else f"the version could not be asked (exit code {code})"
        return state
    code, output, error = run(tool.who)
    shown = _first_line(output)
    if tool.who_field and code == 0:
        try:
            answer = json.loads(output)
        except (ValueError, RecursionError):
            answer = None
        value = answer.get(tool.who_field) if isinstance(answer, dict) else None
        shown = bounded(value) if isinstance(value, str) else ""
    state["logged_in"] = code == 0 and bool(shown)
    state["as"] = shown if state["logged_in"] else ""
    state["said"] = (
        ""
        if state["logged_in"]
        else bounded(" ".join(error.split())[:160]) or f"not logged in (exit code {code})"
    )
    return state


def report(
    run: Runner, wanted: str = "", environ: Mapping[str, str] | None = None
) -> tuple[str, bool]:
    """Every tool's state, or only those one keylineage command needs; and whether that command can run.

    Args:
        run: Runs one command and returns its exit code, standard output and standard error.
        wanted: A keylineage command, such as `probe vault-kv`; empty for every tool.
        environ: The environment whose variables are asked to be set (`VARIABLES`); this process's when None.

    Returns:
        The report as text, and whether the command can run: True when every tool it needs is ready, or none is named.
    """
    if wanted and wanted not in NEEDS:
        raise ValueError(
            f"{bounded(wanted)!r} is not a command that asks through a tool; they are: {', '.join(sorted(NEEDS))}"
        )
    names = NEEDS[wanted] if wanted else tuple(tool.name for tool in TOOLS)
    states = [check(BY_NAME[name], run) for name in names]
    lines = []
    for state in states:
        tool = BY_NAME[state["tool"]]
        used = sorted(command for command, needed in NEEDS.items() if tool.name in needed)
        if not state["installed"] and state["said"] != "not installed":
            # Installed or not, keylineage did not start it: what to do is what the reason says, not to install it.
            lines.append(f"  {tool.name:10} {state['said']}")
        elif not state["installed"]:
            trust = f" (trusts the Homebrew tap {tool.tap})" if tool.tap else ""
            lines.append(f"  {tool.name:10} not installed: {tool.install}{trust}")
        elif state["too_old"]:
            lines.append(
                f"  {tool.name:10} {state['version'] or '?':10} {state['said']}: {tool.install}"
            )
        elif not state["logged_in"]:
            lines.append(
                f"  {tool.name:10} {state['version'] or '?':10} not logged in: {state['said']}"
            )
        else:
            lines.append(
                f"  {tool.name:10} {state['version'] or '?':10} "
                + (f"logged in as {state['as']}" if state["as"] else "ready")
            )
        lines.append(f"  {'':10} for: {', '.join(used) or 'nothing yet'}")
    ready = [state["installed"] and state["logged_in"] for state in states]
    either = EITHER.get(wanted, frozenset())
    # `repos fetch` clones with git whichever host it asks: git is needed, and one host's tool.
    needed = [yes for state, yes in zip(states, ready, strict=True) if state["tool"] not in either]
    one_of = [yes for state, yes in zip(states, ready, strict=True) if state["tool"] in either]
    found = os.environ if environ is None else environ
    # Set and empty is not set: curl then sends an empty key, and the vendor refuses it. Only that it is empty is asked.
    unset = [name for name in VARIABLES.get(wanted, ()) if not found.get(name)]
    lines += [
        f"  {name} "
        + (
            f'not set: read -rs {name}, then run {name}="${name}" keylineage ...'
            if name in unset
            else "set"
        )
        for name in VARIABLES.get(wanted, ())
    ]
    able = all(needed) and (any(one_of) or not either) and not unset
    head = (
        f"keylineage tools: {wanted}: " + ("ready" if able else "NOT ready")
        if wanted
        else f"keylineage tools: {sum(ready)} of {len(states)} ready"
    )
    return "\n".join([head, *lines]) + "\n", able


__all__: Sequence[str] = ("NEEDS", "TOOLS", "check", "report")
