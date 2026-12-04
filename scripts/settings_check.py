"""Compare what keylineage says a settings class reads with what pydantic itself reads, over generated classes.

    uv run --with pydantic-settings python scripts/settings_check.py

The reader's rule for settings classes was read from pydantic-settings' source. This runs the
library instead: it writes a few thousand classes (every combination of the settings that
change a name, over fields with and without aliases), and for each one

- asks pydantic for the names each field is read under, and compares them with the names and the
  letter-case mark keylineage's reader gives for the same text;
- sets each name keylineage gives, nested ones included, as the only variable there is, and checks
  that the class then holds its value. A class that refuses the value instead has read it too.

pydantic 1's rule is checked through `pydantic.v1`, which pydantic 2 ships. Run it again when
pydantic-settings changes: a difference is printed with the settings it occurred under, and the
run exits 1. Nothing here is part of the test suite, which never imports pydantic.
"""

import itertools
import os
import sys
import tempfile
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import pydantic
import pydantic_settings
from pydantic_settings import EnvSettingsSource

from keylineage.scan import scan

V2_HEAD = "from pydantic import AliasChoices, AliasPath, BaseModel, Field\nfrom pydantic_settings import BaseSettings, SettingsConfigDict\n"
V2_FIELDS = (
    'plain: str = "d"',
    'aliased: str = Field(default="d", alias="ALIAS_NAME")',
    'validated: str = Field(default="d", validation_alias="VALIDATION_NAME")',
    'both: str = Field(default="d", alias="NOT_THIS", validation_alias="BOTH_NAME")',
    'choices: str = Field(default="d", validation_alias=AliasChoices("FIRST_CHOICE", "second_choice"))',
    'headed: str = Field(default="d", validation_alias=AliasChoices("HEAD_ONE", AliasPath("HEAD_TWO", 0)))',
    'Mixed_Case: str = "d"',
)
V2_SETTINGS = {
    "env_prefix": ["", "APP_", "app_"],
    "env_prefix_target": [None, "variable", "alias", "all"],
    "case_sensitive": [None, True, False],
    "validate_by_alias": [None, True, False],
    "validate_by_name": [None, True, False],
    "populate_by_name": [None, True, False],
    "env_nested_delimiter": [None, "__"],
}
V1_FIELDS = (
    'plain: str = "d"',
    'named: str = Field("d", env="MY_NAME")',
    'several: str = Field("d", env=["ONE_NAME", "two_name"])',
    'aliased: str = Field("d", alias="ignored")',
    'bare = "d"',
    'Mixed: str = "d"',
)


def said_by_keylineage(source: str) -> tuple[dict[str, list[tuple[str, str]]], list[dict]]:
    """By field (`Settings.db.password`): each name keylineage says it is read under, with its letter-case mark; and what it left unresolved."""
    with tempfile.TemporaryDirectory() as root:
        Path(root, "app.py").write_text(source, encoding="utf-8")
        document = scan(root)
    found: dict[str, list[tuple[str, str]]] = {}
    for edge in document["edges"]:
        for evidence in edge["evidence"] if edge["kind"] == "reads" else ():
            if evidence["reader"] == "python.settings-read":
                found.setdefault(evidence["text"], []).append(
                    (edge["dst"].removeprefix("env:.:"), edge["attrs"].get("case", ""))
                )
    return found, document["unresolved"]


def made(source: str) -> type:
    namespace: dict = {}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        exec(compile(source, "<settings>", "exec", dont_inherit=True), namespace)  # noqa: S102 - text written above, nothing else
    return namespace["Settings"]


def holds(value: object, wanted: str) -> bool:
    if isinstance(value, dict | list):
        return any(
            holds(inner, wanted) for inner in (value.values() if isinstance(value, dict) else value)
        )
    return value == wanted


def check_2(settings: dict) -> tuple[int, int, list[str]]:
    """One pydantic-settings class: the comparisons made, how many were a value read and then refused, and the differences."""

    stated = ", ".join(f"{key}={value!r}" for key, value in settings.items())
    source = (
        V2_HEAD + 'class Inner(BaseModel):\n    password: str = "d"\n    Host_Name: str = "d"\n\n'
    )
    source += (
        f"class Settings(BaseSettings):\n    model_config = SettingsConfigDict({stated})\n"
        + "".join(f"    {line}\n" for line in V2_FIELDS)
    )
    if "env_nested_delimiter" in settings:
        source += "    db: Inner = Inner()\n    maybe: Inner | None = None\n"
    try:
        cls = made(source)
        cls()
    except Exception as error:
        return (
            0,
            0,
            []
            if "validate_by" in str(error)
            else [f"pydantic would not make the class: {error!r} under {settings}"],
        )
    reads, unresolved = said_by_keylineage(source)
    differences = (
        [f"keylineage left unresolved {unresolved} under {settings}"] if unresolved else []
    )
    exact = bool(settings.get("case_sensitive", False))
    listed = EnvSettingsSource(cls)
    compared = refused = 0
    for name, field in cls.model_fields.items():
        theirs = sorted(env_name for _, env_name, _ in listed._extract_field_info(field, name))
        said = reads.get(f"Settings.{name}", [])
        if theirs != sorted(found if exact else found.lower() for found, _ in said) or any(
            (case == "any") == exact for _, case in said
        ):
            differences.append(
                f"{name}: pydantic reads {theirs}, keylineage says {said}, under {settings}"
            )
        compared += 1
    kept = dict(os.environ)
    try:
        for path, said in reads.items():
            for name, _ in said:
                os.environ.clear()
                # A model read as one name is JSON, and so is what a path leads into.
                os.environ[name] = (
                    '{"password": "SENTINEL"}'
                    if path in ("Settings.db", "Settings.maybe")
                    else '["SENTINEL"]'
                    if name.upper().endswith("HEAD_TWO")
                    else "SENTINEL"
                )
                compared += 1
                try:
                    held = cls().model_dump()
                except Exception:
                    refused += 1
                    continue
                if not holds(held, "SENTINEL"):
                    differences.append(
                        f"{path} as {name}: set alone, it changed nothing, under {settings}"
                    )
    finally:
        os.environ.clear()
        os.environ.update(kept)
    return compared, refused, differences


def check_1(prefix: str, exact: bool) -> tuple[int, list[str]]:
    source = (
        "from pydantic.v1 import BaseSettings, Field\nclass Settings(BaseSettings):\n"
        + "".join(f"    {line}\n" for line in V1_FIELDS)
    )
    source += (
        f"    class Config:\n        env_prefix = {prefix!r}\n        case_sensitive = {exact!r}\n"
    )
    cls = made(source)
    reads, unresolved = said_by_keylineage(source)
    differences = [f"keylineage left unresolved {unresolved}"] if unresolved else []
    for name, field in cls.__fields__.items():
        theirs = sorted(field.field_info.extra["env_names"])
        said = reads.get(f"Settings.{name}", [])
        if theirs != sorted(found if exact else found.lower() for found, _ in said):
            differences.append(
                f"pydantic 1 {name}: pydantic reads {theirs}, keylineage says {said}, prefix {prefix!r}, exact {exact}"
            )
    return len(cls.__fields__), differences


def main() -> int:

    classes = compared = refused = 0
    differences: list[str] = []
    for values in itertools.product(*V2_SETTINGS.values()):
        made_one, refused_one, found = check_2(
            {
                key: value
                for key, value in zip(V2_SETTINGS, values, strict=True)
                if value is not None
            }
        )
        classes, compared, refused, differences = (
            classes + bool(made_one),
            compared + made_one,
            refused + refused_one,
            differences + found,
        )
    for prefix, exact in itertools.product(["", "APP_", "app_"], [True, False]):
        made_one, found = check_1(prefix, exact)
        classes, compared, differences = classes + 1, compared + made_one, differences + found
    print(
        f"pydantic {pydantic.VERSION}, pydantic-settings {pydantic_settings.__version__}: {classes} classes, {compared} comparisons ({refused} of them a value read and then refused), {len(differences)} differences"
    )
    for line in differences[:40]:
        print("  " + line)
    return 1 if differences else 0


if __name__ == "__main__":
    sys.exit(main())
