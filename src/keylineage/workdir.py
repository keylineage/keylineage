"""The folder every program keylineage starts runs in: a fresh, empty one, made for that run and removed after.

A tool reads more of the folder it runs in than its command line says:

- The Databricks CLI looks for a bundle (`databricks.yml`) there and in every folder above it, and takes the bundle's
  workspace over `DATABRICKS_HOST`: a command without `--profile` sends its token, and a `put-secret` the value, there.
- Homebrew's `az` runs `python -sm azure.cli`, which puts the folder first on Python's path: a `knack.py` in it runs
  as az, with the login and a value on its standard input.

So a program runs in an empty folder of its own, never in the one keylineage was started in, and the variables that
point Python, or the Databricks CLI, at other code or another bundle are not passed on (the audit of 2026-12-05).
"""

from __future__ import annotations

import contextlib
import errno
import shutil
import tempfile
from collections.abc import Iterator, Mapping
from pathlib import Path

# The files the Databricks CLI takes for a bundle's root, as its binary (v1.28.0) names them.
BUNDLES = ("databricks.yml", "databricks.yaml", "bundle.yml", "bundle.yaml")
# What Python reads from the environment to run other code first, or from elsewhere.
PYTHON = frozenset({"PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONUSERBASE"})
# What points the Databricks CLI at a bundle wherever it runs (`DATABRICKS_BUNDLE_ROOT`, the older `BUNDLE_ROOT`), or
# picks its target and variables.
_BUNDLE_VARIABLES = ("DATABRICKS_BUNDLE_", "BUNDLE_")


class BundleAbove(OSError):
    """A Databricks bundle is above the folder programs would run in: none is run."""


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


def bundle_above(folder: Path) -> Path | None:
    """The first bundle file the Databricks CLI would find from this folder: in it, or in a folder above it.

    Args:
        folder: Where a program would run.

    Returns:
        The bundle file's path, or None.
    """
    for place in (folder, *folder.parents):
        for name in BUNDLES:
            if (place / name).exists():
                return place / name
    return None


@contextlib.contextmanager
def empty() -> Iterator[str]:
    """A fresh, empty folder to run programs in, removed when they are done.

    Yields:
        The folder's path.

    Raises:
        BundleAbove: When a Databricks bundle is above it (`TMPDIR` set inside a bundle): no program is run.
    """
    folder = tempfile.mkdtemp(prefix="keylineage-run-")
    try:
        found = bundle_above(Path(folder))
        if found is not None:
            raise BundleAbove(
                errno.EEXIST,
                f"a Databricks bundle ({found}) is above the folder its tools would run in: unset TMPDIR, or set it "
                "outside the bundle",
            )
        yield folder
    finally:
        shutil.rmtree(folder, ignore_errors=True)
