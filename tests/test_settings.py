"""Python settings classes and a client's own default: names that code reads without ever writing them out."""

from __future__ import annotations

from itertools import product
from pathlib import Path

import pytest
from conftest import edges, node_ids, write_tree

from keylineage.audit import audit
from keylineage.providers import vendor_product_key
from keylineage.readers.python import CLIENTS, DEFAULTS, MAX_NESTED, SETTINGS_BASES
from keylineage.scan import scan, to_json

V2 = "from pydantic import AliasChoices, AliasPath, BaseModel, Field\nfrom pydantic_settings import BaseSettings, SettingsConfigDict\n"
V1 = "from pydantic import BaseSettings, Field\n"
NOT_WRITTEN = "the names this settings class reads are not written out"
NESTED_NOT_WRITTEN = "the names it is read under below the nested delimiter are not written out"


def scanned(tmp_path: Path, code: str, **others: str) -> dict:
    return scan(
        write_tree(
            tmp_path,
            {
                "app.py": code,
                **{
                    name.replace("__", "/").replace("_", ".", 1): text
                    for name, text in others.items()
                },
            },
        )
    )


def read(document: dict, reader: str = "python.settings-read") -> list[tuple[str, str, int, str]]:
    """Each name read, with how its letter case counts, the line and what the evidence says."""
    return sorted(
        (e["dst"], e["attrs"].get("case", ""), ev["line"], ev["text"])
        for e in edges(document, "reads")
        for ev in e["evidence"]
        if ev["reader"] == reader
    )


def names(document: dict) -> list[str]:
    return [node_id.removeprefix("env:.:") for node_id in node_ids(document, "env")]


def unresolved(document: dict) -> list[tuple[int, str, str]]:
    return [(u["line"], u["reason"], u["text"]) for u in document["unresolved"]]


def sent(document: dict) -> list[tuple[str, str]]:
    return sorted((e["src"], e["dst"]) for e in edges(document, "sent-to"))


def gaps(document: dict, start: str = "") -> list[tuple[str, str]]:
    return [
        (g["kind"], g.get("name") or g["node"])
        for g in document["gaps"]
        if g["kind"].startswith(start)
    ]


def job(**bound: str) -> str:
    """A Databricks job that binds each name to a secret of its own."""
    return (
        '{"env": {\n'
        + ",\n".join(f'  "{name}": "{{{{secrets/scope/{key}}}}}"' for name, key in bound.items())
        + "\n}}\n"
    )


def pod(**bound: str) -> str:
    """A workload that binds each name to a key of one Secret. A manifest may write a name in any letter case."""
    entries = "".join(
        f"        - name: {name}\n          valueFrom:\n            secretKeyRef: {{name: app, key: {key}}}\n"
        for name, key in bound.items()
    )
    return (
        "apiVersion: v1\nkind: Pod\nmetadata: {name: api}\nspec:\n  containers:\n    - name: api\n      env:\n"
        + entries
    )


# --- A settings class reads each of its fields ------------------------------------------------------------


def test_a_settings_class_reads_each_field_under_its_own_name_in_any_letter_case(tmp_path):
    document = scanned(
        tmp_path,
        V2
        + """
class Settings(BaseSettings):
    pinecone_api_key: str
    debug: bool = False
    timeout: float = Field(default=3.0, gt=0)
""",
    )

    # Read in any letter case, a name is shown as such names are written: in upper case.
    assert read(document) == [
        ("env:.:DEBUG", "any", 6, "Settings.debug"),
        ("env:.:PINECONE_API_KEY", "any", 5, "Settings.pinecone_api_key"),
        ("env:.:TIMEOUT", "any", 7, "Settings.timeout"),
    ]
    assert {e["src"] for e in edges(document, "reads")} == {"file:app.py"}
    assert document["unresolved"] == []


@pytest.mark.parametrize("base", sorted(SETTINGS_BASES))
def test_a_class_is_a_settings_class_by_what_it_inherits_from_however_that_is_imported(
    tmp_path, base
):
    module, name = base.rsplit(".", 1)
    for code in (
        f"from {module} import {name}\nclass S({name}):\n    api_key: str\n",
        f"import {module} as lib\nclass S(lib.{name}):\n    api_key: str\n",
        f"from {module} import {name} as Base\nclass S(Base):\n    api_key: str\n",
    ):
        assert names(scanned(tmp_path, code)) == ["API_KEY"], code


@pytest.mark.parametrize(
    "code",
    [
        "from other_library import BaseSettings\nclass S(BaseSettings):\n    api_key: str\n",
        "class S(BaseSettings):\n    api_key: str\n",
        "from pydantic import BaseModel\nclass S(BaseModel):\n    api_key: str\n",
        "from pydantic_settings import BaseSettings\nclass S:\n    api_key: str\n",
        "from pydantic_settings import BaseSettings\nclass S(make(BaseSettings)):\n    api_key: str\n",
        # A class is looked for at the top of the file, under a name given once.
        "from pydantic_settings import BaseSettings\ndef make():\n    class S(BaseSettings):\n        api_key: str\n",
        "from pydantic_settings import BaseSettings\nclass S(BaseSettings):\n    api_key: str\nS = other\n",
        "from pydantic_settings import BaseSettings\nclass S(BaseSettings):\n    api_key: str\nclass S(BaseSettings):\n    other_key: str\n",
    ],
)
def test_a_class_that_is_not_known_to_be_a_settings_class_reads_nothing(tmp_path, code):
    document = scanned(tmp_path, code)

    assert edges(document, "reads") == [] and document["unresolved"] == []


@pytest.mark.parametrize(
    "configured",
    [
        '    model_config = SettingsConfigDict(env_prefix="APP_")\n',
        '    model_config = {"env_prefix": "APP_"}\n',
        '    model_config = dict(env_prefix="APP_", extra="ignore")\n',
        '    model_config: ClassVar[SettingsConfigDict] = SettingsConfigDict(env_prefix="APP_", env_file=PATH)\n',
        '    class Config:\n        env_prefix = "APP_"\n        env_file = find()\n        extra: str = "ignore"\n        a, b = 1, 2\n',
    ],
)
def test_a_prefix_goes_in_front_of_each_name_however_the_class_states_it(tmp_path, configured):
    document = scanned(
        tmp_path, V2 + "class Settings(BaseSettings):\n" + configured + "    api_key: str\n"
    )

    assert names(document) == ["APP_API_KEY"] and document["unresolved"] == []


def test_a_setting_given_where_the_class_is_declared_comes_last(tmp_path):
    document = scanned(
        tmp_path,
        V2
        + 'class Settings(BaseSettings, env_prefix="KW_", metaclass=Meta):\n    model_config = SettingsConfigDict(env_prefix="APP_")\n    api_key: str\n',
    )

    assert names(document) == ["KW_API_KEY"] and document["unresolved"] == []


def test_a_class_that_says_letter_case_counts_reads_the_name_exactly_as_it_gives_it(tmp_path):
    document = scanned(
        tmp_path,
        V2
        + 'class Settings(BaseSettings):\n    model_config = SettingsConfigDict(case_sensitive=True, env_prefix="App_")\n    api_Key: str\n',
    )

    assert read(document) == [("env:.:App_api_Key", "", 5, "Settings.api_Key")]


@pytest.mark.parametrize(
    ("configured", "declared", "expected"),
    [
        # An alias is read in place of the field's name, and the prefix does not go in front of it.
        ('env_prefix="APP_"', 'Field(validation_alias="OPENAI_KEY")', ["OPENAI_KEY"]),
        ('env_prefix="APP_"', 'Field(alias="OPENAI_KEY")', ["OPENAI_KEY"]),
        ('env_prefix="APP_"', 'Field(validation_alias=None, alias="OPENAI_KEY")', ["OPENAI_KEY"]),
        (
            'env_prefix="APP_"',
            'Field(alias="NOT_THIS", validation_alias="OPENAI_KEY")',
            ["OPENAI_KEY"],
        ),
        ('env_prefix="APP_"', "Field(validation_alias=None)", ["APP_KEY"]),
        ('env_prefix="APP_"', 'Field(default="x", description="alias")', ["APP_KEY"]),
        # Each choice is a name that is tried; of a path into a value, only its head is a name.
        (
            'env_prefix="APP_"',
            'Field(validation_alias=AliasChoices("FIRST", "SECOND", AliasPath("THIRD", 0)))',
            ["FIRST", "SECOND", "THIRD"],
        ),
        ('env_prefix="APP_"', 'Field(validation_alias=AliasPath("HEAD", "inner", 2))', ["HEAD"]),
        # What the prefix goes in front of is the class's to say.
        (
            'env_prefix="APP_", env_prefix_target="variable"',
            'Field(alias="OPENAI_KEY")',
            ["OPENAI_KEY"],
        ),
        (
            'env_prefix="APP_", env_prefix_target="alias"',
            'Field(alias="OPENAI_KEY")',
            ["APP_OPENAI_KEY"],
        ),
        ('env_prefix="APP_", env_prefix_target="alias"', "Field()", ["KEY"]),
        (
            'env_prefix="APP_", env_prefix_target="all"',
            'Field(alias="OPENAI_KEY")',
            ["APP_OPENAI_KEY"],
        ),
        ('env_prefix="APP_", env_prefix_target="all"', "Field()", ["APP_KEY"]),
        # A class that validates by name reads the field's own name as well; one that turns aliases off reads only that.
        (
            'env_prefix="APP_", populate_by_name=True',
            'Field(alias="OPENAI_KEY")',
            ["APP_KEY", "OPENAI_KEY"],
        ),
        (
            'env_prefix="APP_", validate_by_name=True',
            'Field(alias="OPENAI_KEY")',
            ["APP_KEY", "OPENAI_KEY"],
        ),
        (
            'env_prefix="APP_", validate_by_name=False, populate_by_name=True',
            'Field(alias="OPENAI_KEY")',
            ["OPENAI_KEY"],
        ),
        (
            'env_prefix="APP_", populate_by_name=False, validate_by_alias=False',
            'Field(alias="OPENAI_KEY")',
            ["APP_KEY"],
        ),
        ('env_prefix="APP_", validate_by_alias=False', 'Field(alias="OPENAI_KEY")', ["APP_KEY"]),
        (
            'env_prefix="APP_", validate_by_alias=True, validate_by_name=None, populate_by_name=None',
            'Field(alias="OPENAI_KEY")',
            ["OPENAI_KEY"],
        ),
    ],
)
def test_an_alias_is_read_as_pydantic_settings_reads_it(tmp_path, configured, declared, expected):
    code = (
        V2
        + f"class Settings(BaseSettings):\n    model_config = SettingsConfigDict({configured})\n    key: str = {declared}\n"
    )
    document = scanned(tmp_path, code)

    assert names(document) == expected and document["unresolved"] == []
    annotated = scanned(
        tmp_path,
        V2
        + f"from typing import Annotated\nclass Settings(BaseSettings):\n    model_config = SettingsConfigDict({configured})\n    key: Annotated[str, object(), {declared}] = 'x'\n",
    )
    assert names(annotated) == expected and annotated["unresolved"] == []


@pytest.mark.parametrize(
    "declared",
    [
        "Field(validation_alias=NAME)",
        "Field(alias=prefix + 'KEY')",
        "Field(**options)",
        "Field(validation_alias=AliasChoices())",
        "Field(validation_alias=AliasChoices(*names))",
        "Field(validation_alias=AliasChoices('ONE', other))",
        "Field(validation_alias=AliasPath(*parts))",
        "Field(validation_alias=AliasPath())",
    ],
)
def test_a_field_whose_name_is_not_written_out_is_unresolved_and_the_rest_are_read(
    tmp_path, declared
):
    document = scanned(
        tmp_path, V2 + f"class Settings(BaseSettings):\n    key: str = {declared}\n    other: str\n"
    )

    assert names(document) == ["OTHER"]
    assert unresolved(document) == [(4, "the name is computed", "Settings.key")]


def test_a_name_that_no_environment_variable_can_have_here_is_unresolved(tmp_path):
    document = scanned(
        tmp_path,
        V2
        + 'class Settings(BaseSettings):\n    key: str = Field(alias="my-key")\n    fine: str = Field(validation_alias=AliasChoices("FINE", "not fine"))\n',
    )

    assert names(document) == ["FINE"]
    assert unresolved(document) == [
        (4, "the name it is given is not a plain environment name", "Settings.key"),
        (5, "the name it is given is not a plain environment name", "Settings.fine"),
    ]


@pytest.mark.parametrize(
    "body",
    [
        "    model_config = CONFIG\n",
        "    model_config = make_config()\n",
        '    model_config = make_config(env_prefix="APP_")\n',
        "    model_config = SettingsConfigDict(**shared)\n",
        '    model_config = SettingsConfigDict(shared, env_prefix="APP_")\n',
        '    model_config = {**shared, "env_prefix": "APP_"}\n',
        '    model_config = {KEY: "APP_"}\n',
        "    model_config = SettingsConfigDict(env_prefix=PREFIX)\n",
        "    model_config = SettingsConfigDict(env_prefix=None)\n",
        '    model_config = SettingsConfigDict(env_prefix_target="other")\n',
        '    model_config = SettingsConfigDict(case_sensitive="yes")\n',
        "    model_config = SettingsConfigDict(case_sensitive=SENSITIVE)\n",
        "    model_config = SettingsConfigDict(validate_by_name=1)\n",
        "    model_config = SettingsConfigDict(populate_by_name=FLAG)\n",
        "    model_config = SettingsConfigDict(validate_by_alias=FLAG)\n",
        "    model_config = SettingsConfigDict(env_nested_delimiter=2)\n",
        '    model_config = SettingsConfigDict(env_nested_max_split="2")\n',
        "    model_config = SettingsConfigDict(alias_generator=to_camel)\n",
        '    class Config:\n        env_prefix = "A" + "_"\n',
        '    class Config:\n        fields = {"key": {"env": "OTHER"}}\n',
        "    class Config:\n        @classmethod\n        def customise_sources(cls, init_settings, env_settings, file_secret_settings):\n            return (init_settings,)\n",
        "    @classmethod\n    def settings_customise_sources(cls, settings_cls, **sources):\n        return ()\n",
        "    @classmethod\n    async def settings_customise_sources(cls, settings_cls, **sources):\n        return ()\n",
    ],
)
def test_a_class_whose_rule_is_not_written_out_is_unresolved_and_reads_nothing(tmp_path, body):
    document = scanned(tmp_path, V2 + "class Settings(BaseSettings):\n" + body + "    key: str\n")

    assert edges(document, "reads") == []
    assert unresolved(document) == [(3, NOT_WRITTEN, "class Settings")]


def test_settings_spread_in_where_the_class_is_declared_are_not_written_out_either(tmp_path):
    document = scanned(tmp_path, V2 + "class Settings(BaseSettings, **options):\n    key: str\n")

    assert edges(document, "reads") == [] and unresolved(document) == [
        (3, NOT_WRITTEN, "class Settings")
    ]


def test_a_setting_that_names_nothing_may_be_anything(tmp_path):
    document = scanned(
        tmp_path,
        V2
        + "class Settings(BaseSettings):\n    model_config = SettingsConfigDict(env_file=find(), extra=EXTRA, alias_generator=None)\n    def helper(self):\n        return 1\n    class Other:\n        fields = 1\n    key: str\n",
    )

    assert names(document) == ["KEY"] and document["unresolved"] == []


def test_only_what_pydantic_takes_as_a_field_is_read(tmp_path):
    document = scanned(
        tmp_path,
        V2
        + """
from typing import ClassVar, Final
import typing

class Settings(BaseSettings):
    api_key: str
    _private: str = "x"
    shared: ClassVar[int] = 3
    bare: ClassVar
    also_shared: typing.ClassVar[dict] = {}
    constant: Final[int] = 3
    required_final: Final[str]
    plain = 1
    a, b = 1, 2
    c = d = 3
    values["k"]: int = 1
    self.attribute: int = 1

    @property
    def derived(self) -> str:
        return "x"
""",
    )

    assert names(document) == ["API_KEY", "REQUIRED_FINAL"] and document["unresolved"] == []


# --- What a class takes over from another ------------------------------------------------------------------


def test_a_class_reads_what_it_inherits_under_its_own_rule_and_says_so_where_it_is_declared(
    tmp_path,
):
    document = scanned(
        tmp_path,
        V2
        + """
class Base(BaseSettings):
    api_key: str

class Same(Base):
    extra: str

class Prod(Same):
    model_config = SettingsConfigDict(env_prefix="PROD_")
    region: str
""",
    )

    assert read(document) == [
        ("env:.:API_KEY", "any", 5, "Base.api_key"),
        ("env:.:EXTRA", "any", 8, "Same.extra"),
        # Under another prefix the inherited fields are other names, read where the class that changes the rule is.
        ("env:.:PROD_API_KEY", "any", 10, "Prod.api_key"),
        ("env:.:PROD_EXTRA", "any", 10, "Prod.extra"),
        ("env:.:PROD_REGION", "any", 12, "Prod.region"),
    ]


def test_a_class_takes_its_fields_from_a_model_above_it_and_its_rule_from_the_settings_class(
    tmp_path,
):
    document = scanned(
        tmp_path,
        V2
        + """
class Common(BaseModel):
    region: str
    model_config = {"env_prefix": "COMMON_"}

class Settings(Common, BaseSettings):
    api_key: str

class Stricter(Settings):
    model_config = SettingsConfigDict(env_prefix="S_")
    api_key: str = Field(alias="OVERRIDDEN")

class Late(Below):
    late_key: str

class Below(BaseSettings):
    below_key: str
""",
    )

    assert read(document) == [
        ("env:.:BELOW_KEY", "any", 19, "Below.below_key"),
        ("env:.:COMMON_API_KEY", "any", 9, "Settings.api_key"),
        ("env:.:COMMON_REGION", "any", 8, "Settings.region"),
        ("env:.:OVERRIDDEN", "any", 13, "Stricter.api_key"),
        ("env:.:S_REGION", "any", 11, "Stricter.region"),
    ]
    assert document["unresolved"] == []


def test_a_class_may_write_out_what_the_one_above_it_left_computed_and_not_what_it_left_to_code(
    tmp_path,
):
    document = scanned(
        tmp_path,
        V2
        + """
class Base(BaseSettings):
    model_config = SettingsConfigDict(env_prefix=PREFIX)
    api_key: str

class Known(Base):
    model_config = SettingsConfigDict(env_prefix="K_")

class Own(BaseSettings):
    api_key: str
    @classmethod
    def settings_customise_sources(cls, settings_cls, **sources):
        return ()

class StillOwn(Own):
    model_config = SettingsConfigDict(env_prefix="S_")
""",
    )

    assert read(document) == [("env:.:K_API_KEY", "any", 8, "Known.api_key")]
    assert unresolved(document) == [
        (4, NOT_WRITTEN, "class Base"),
        (11, NOT_WRITTEN, "class Own"),
        (17, NOT_WRITTEN, "class StillOwn"),
    ]


# --- pydantic 1 --------------------------------------------------------------------------------------------


def test_pydantic_1_reads_what_env_names_and_otherwise_the_prefix_and_the_field(tmp_path):
    document = scanned(
        tmp_path,
        V1
        + """
class Settings(BaseSettings):
    api_key: str = Field(..., env="MY_KEY")
    either: str = Field(None, env=["FIRST", "SECOND"])
    aliased: str = Field("x", alias="ignored_by_pydantic_1")
    region: str
    debug = False
    hosts = ["a"]
    token = Field("x", env="TOKEN")
    helper = staticmethod(compute)
    other = compute()

    class Config:
        env_prefix = "APP_"
        env_nested_delimiter = "__"
""",
    )

    # An alias changes nothing there, a plain value with no annotation is a field, and what `env` names takes no prefix.
    assert names(document) == [
        "APP_ALIASED",
        "APP_DEBUG",
        "APP_HOSTS",
        "APP_REGION",
        "FIRST",
        "MY_KEY",
        "SECOND",
        "TOKEN",
    ]
    assert {case for _, case, _, _ in read(document)} == {"any"}
    assert document["unresolved"] == []


def test_pydantic_1_reads_a_name_exactly_when_the_class_says_letter_case_counts(tmp_path):
    document = scanned(
        tmp_path,
        "from pydantic.v1 import BaseSettings, Field\nclass S(BaseSettings):\n    Key: str\n    other: str = Field(env=NAMES)\n    class Config:\n        case_sensitive = True\n",
    )

    assert read(document) == [("env:.:Key", "", 3, "S.Key")]
    assert unresolved(document) == [(4, "the name is computed", "S.other")]


# --- Names under a nested delimiter ------------------------------------------------------------------------

NESTED = (
    V2
    + """
from typing import Annotated, Optional

class Tls(BaseModel):
    key: str

class Db(BaseModel):
    password: str
    host: str = "localhost"
    tls: Tls

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", env_prefix="APP_"{more})
    db: Db
    cache: Optional[Db] = None
    queue: Db | None = None
    bus: None | Db = None
    store: Annotated[Db, Field()]
    elsewhere: Imported
    either: Db | Tls
    names: list[Db]
    plain: str
"""
)


def test_a_field_that_is_a_model_of_the_file_is_read_field_by_field_under_the_delimiter(tmp_path):
    document = scanned(tmp_path, NESTED.format(more=""))

    under = [
        f"APP_{top}{rest}"
        for top in ("BUS", "CACHE", "DB", "QUEUE", "STORE")
        for rest in ("", "__HOST", "__PASSWORD", "__TLS", "__TLS__KEY")
    ]
    # Each model a union may hold is read under it, as pydantic-settings looks for a key in each; a list is not.
    either = [f"APP_EITHER__{rest}" for rest in ("HOST", "KEY", "PASSWORD", "TLS", "TLS__KEY")]
    assert names(document) == sorted(
        [*under, *either, "APP_EITHER", "APP_ELSEWHERE", "APP_NAMES", "APP_PLAIN"]
    )
    assert [
        (text, line) for name, _, line, text in read(document) if name == "env:.:APP_DB__TLS__KEY"
    ] == [("Settings.db.tls.key", 16)]
    # A name the file does not say is a builtin may be a model, whose names under the delimiter are not known.
    assert unresolved(document) == [(21, NESTED_NOT_WRITTEN, "Settings.elsewhere")]


@pytest.mark.parametrize(
    ("more", "deepest"),
    [
        (", env_nested_max_split=1", "APP_DB__TLS"),
        (", env_nested_max_split=2", "APP_DB__TLS__KEY"),
        (", env_nested_max_split=0", "APP_DB__TLS__KEY"),
        (", env_nested_max_split=None", "APP_DB__TLS__KEY"),
    ],
)
def test_names_are_split_no_deeper_than_the_class_says(tmp_path, more, deepest):
    found = names(scanned(tmp_path, NESTED.format(more=more)))

    assert deepest in found and ("APP_DB__TLS__KEY" in found) == (deepest == "APP_DB__TLS__KEY")


def test_nested_names_stop_at_a_fixed_depth_and_at_a_field_with_a_name_of_its_own(tmp_path):
    document = scanned(
        tmp_path,
        V2
        + """
class Node(BaseModel):
    value: str = Field(alias="VALUE")
    child: "Node"
    next: Node | None = None

class Settings(BaseSettings, env_nested_delimiter="_", case_sensitive=True):
    root: Node
""",
    )

    # `"Node"`, written as text, is the model as much as `Node` is.
    paths = [path for depth in range(4) for path in product(("child", "next"), repeat=depth)]
    assert MAX_NESTED == 3
    assert names(document) == sorted("_".join(["root", *path]) for path in paths)
    assert {(reason, text) for _, reason, text in unresolved(document)} == {
        ("the name is computed", ".".join(["Settings.root", *path, "value"]))
        for path in paths
        if len(path) < 3
    }


def test_a_model_wrapped_more_deeply_than_is_followed_is_one_name_and_unresolved(tmp_path):
    wrapped = "Optional[" * 5 + "Db" + "]" * 5
    code = (
        V2
        + f"from typing import Optional\nclass Db(BaseModel):\n    password: str\nclass Settings(BaseSettings, env_nested_delimiter='__'):\n    deep: {wrapped}\n    near: Optional[Optional[Db]]\n"
    )

    document = scanned(tmp_path, code)

    assert names(document) == ["DEEP", "NEAR", "NEAR__PASSWORD"]
    assert unresolved(document) == [(7, NESTED_NOT_WRITTEN, "Settings.deep")]


WRITTEN_AS = (
    V2
    + """
import typing as t
from typing import Annotated, Final, Optional, Union
{head}
class Db(BaseModel):
    password: str

Alias = Optional[Db]

class Settings(BaseSettings, env_nested_delimiter="__", env_prefix="B_"):
    one: {annotation}
"""
)


@pytest.mark.parametrize(
    "annotation",
    [
        '"Db"',
        '" Db "',
        'Optional["Db"]',
        't.Optional["Db"]',
        "Union[Db, None]",
        "Union[None, Db]",
        "Union[Db]",
        "Db | None",
        '"Db | None"',
        'Annotated["Db", Field()]',
        "Final[Db]",
        "Alias",
    ],
)
def test_a_model_of_the_file_written_as_text_or_inside_a_union_is_read_field_by_field(
    tmp_path, annotation
):
    document = scanned(
        tmp_path,
        WRITTEN_AS.format(head="", annotation=annotation),
        k8s_yaml=pod(B_ONE__PASSWORD="db-password"),
    )

    assert names(document) == ["B_ONE", "B_ONE__PASSWORD"]
    assert document["unresolved"] == []
    # What the workload binds is read, and so not dead.
    assert "store entries in use, 0 dead candidates" in audit(document)


@pytest.mark.parametrize(
    ("head", "annotation"),
    [
        ("from shared import Other", "Other"),
        ("from .shared import Other", "Optional[Other]"),
        ("from shared import Other", 'Union["Other", None]'),
        ("import shared", "shared.Other"),
        ("import shared.models", "shared.models.Other | None"),
        (
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from shared import Other",
            '"Other"',
        ),
        ("from shared import *", "Other"),
        ("from shared import Base\nclass Other(Base):\n    password: str", "Other"),
        (
            "from pydantic.dataclasses import dataclass\n@dataclass\nclass Other:\n    key: str",
            "Other",
        ),
        ("from shared import make\nOther = make()", "Other"),
        ("def Other(): ...", "Other"),
        ("", "Db.Inner"),
        ("", '"Db["'),
    ],
)
def test_a_field_that_may_hold_a_model_the_file_does_not_write_out_is_unresolved(
    tmp_path, head, annotation
):
    document = scanned(
        tmp_path,
        WRITTEN_AS.format(head=head, annotation=annotation),
        shared_py="from pydantic import BaseModel\nclass Other(BaseModel):\n    password: str\n",
    )

    # The names below the delimiter are not known here, and a binding of one may be read: it is not passed over.
    assert names(document) == ["B_ONE"]
    assert [(reason, text) for _, reason, text in unresolved(document)] == [
        (NESTED_NOT_WRITTEN, "Settings.one")
    ]


def test_a_union_reads_the_models_of_the_file_and_is_unresolved_for_what_else_it_may_hold(tmp_path):
    document = scanned(
        tmp_path,
        V2
        + """
from shared import Other

class Db(BaseModel):
    password: str

class Settings(BaseSettings, env_nested_delimiter="__"):
    class Inner(BaseModel):
        key: str

    one: Db | Other
    two: Inner
""",
    )

    assert names(document) == ["ONE", "ONE__PASSWORD", "TWO"]
    assert unresolved(document) == [
        (13, NESTED_NOT_WRITTEN, "Settings.one"),
        (14, NESTED_NOT_WRITTEN, "Settings.two"),
    ]


@pytest.mark.parametrize(
    "annotation",
    [
        "str",
        "int | None",
        '"str"',
        "None",
        "SecretStr",
        "Optional[SecretStr]",
        "Path",
        "datetime.timedelta",
        "list[Db]",
        "dict[str, str]",
        'Literal["a", "b"]',
        "Json[list[int]]",
        "Mode",
        "Optional[Mode]",
        "Text",
        "Annotated[str, ...]",
    ],
)
def test_a_field_that_cannot_hold_a_model_is_neither_read_below_the_delimiter_nor_unresolved(
    tmp_path, annotation
):
    head = "import datetime\nfrom enum import Enum\nfrom pathlib import Path\nfrom typing import Literal\nfrom pydantic import Json, SecretStr\nclass Mode(str, Enum):\n    A = 'a'\nText = str"
    document = scanned(tmp_path, WRITTEN_AS.format(head=head, annotation=annotation))

    assert names(document) == ["B_ONE"]
    assert document["unresolved"] == []


def test_without_a_delimiter_and_under_pydantic_1_a_model_is_one_name(tmp_path):
    document = scanned(
        tmp_path,
        V2 + "class Db(BaseModel):\n    password: str\nclass Settings(BaseSettings):\n    db: Db\n",
    )
    assert names(document) == ["DB"]

    older = scanned(
        tmp_path,
        "from pydantic import BaseModel, BaseSettings\nclass Db(BaseModel):\n    password: str\nclass Settings(BaseSettings):\n    db: Db\n    class Config:\n        env_nested_delimiter = '__'\n",
    )
    assert names(older) == ["DB"]


# --- A field followed as a key -----------------------------------------------------------------------------

FOLLOWED = (
    V2
    + """
from functools import lru_cache
from typing import Annotated
from fastapi import Depends, FastAPI
from openai import OpenAI
from pinecone import Pinecone

app = FastAPI()

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_")
    openai_api_key: str
    pinecone_key: SecretStr
    either: str = Field(validation_alias=AliasChoices("ONE", "TWO"))
    computed: str = Field(validation_alias=NAME)

@lru_cache
def get_settings() -> Settings:
    return Settings()

def untyped():
    return Settings()

settings = Settings()
"""
)


@pytest.mark.parametrize(
    ("use", "key"),
    [
        ("OpenAI(api_key=settings.openai_api_key)", "APP_OPENAI_API_KEY"),
        ("OpenAI(api_key=Settings().openai_api_key)", "APP_OPENAI_API_KEY"),
        ("OpenAI(api_key=get_settings().openai_api_key)", "APP_OPENAI_API_KEY"),
        ("OpenAI(api_key=settings.pinecone_key.get_secret_value())", "APP_PINECONE_KEY"),
        ("OpenAI(api_key=str(settings.openai_api_key).strip() or None)", "APP_OPENAI_API_KEY"),
        ("again = settings\nOpenAI(api_key=again.openai_api_key)", "APP_OPENAI_API_KEY"),
        (
            "fetched = get_settings()\nkey = fetched.openai_api_key\nOpenAI(api_key=key)",
            "APP_OPENAI_API_KEY",
        ),
        (
            "def make(config: Settings):\n    return OpenAI(api_key=config.openai_api_key)",
            "APP_OPENAI_API_KEY",
        ),
        (
            "def make(config: Annotated[Settings, Depends(get_settings)]):\n    return OpenAI(api_key=config.openai_api_key)",
            "APP_OPENAI_API_KEY",
        ),
        (
            "def make(config: Settings | None = None):\n    return OpenAI(api_key=config.openai_api_key)",
            "APP_OPENAI_API_KEY",
        ),
        (
            "def make(*, config: Settings):\n    local = config\n    return OpenAI(api_key=local.openai_api_key)",
            "APP_OPENAI_API_KEY",
        ),
    ],
)
def test_a_field_of_a_settings_class_is_followed_to_the_name_it_is_read_from(tmp_path, use, key):
    document = scanned(tmp_path, FOLLOWED + use + "\n")

    assert sent(document) == [(f"env:.:{key}", "provider:openai")]
    assert [u for u in document["unresolved"] if u["reader"] == "python.key-sent"] == []
    (edge,) = edges(document, "sent-to")
    assert (
        edge["evidence"][0]["text"]
        == f"OpenAI(api_key=<Settings.{key.removeprefix('APP_').lower()}>)"
    )


@pytest.mark.parametrize(
    "use",
    [
        # More than one name, a name that is not written out, and no such field: none is one read.
        "OpenAI(api_key=settings.either)",
        "OpenAI(api_key=settings.computed)",
        "OpenAI(api_key=settings.missing)",
        "OpenAI(api_key=settings.nested.openai_api_key)",
        "OpenAI(api_key=untyped().openai_api_key)",
        "OpenAI(api_key=unknown().openai_api_key)",
        "OpenAI(api_key=module.Settings().openai_api_key)",
        "OpenAI(api_key=imported.openai_api_key)",
        "OpenAI(api_key=(settings or other).openai_api_key)",
        "def make(config):\n    return OpenAI(api_key=config.openai_api_key)",
        "def make(config: Other):\n    return OpenAI(api_key=config.openai_api_key)",
        "def make(config: Settings):\n    config = load()\n    return OpenAI(api_key=config.openai_api_key)",
        "def make(Settings):\n    return OpenAI(api_key=Settings().openai_api_key)",
        "def make():\n    get_settings = other\n    return OpenAI(api_key=get_settings().openai_api_key)",
        "def make(config: Settings):\n    def inner():\n        return OpenAI(api_key=config.openai_api_key)",
        "def make():\n    global settings\n    settings = other()\nOpenAI(api_key=settings.openai_api_key)",
        "a = settings\nb = a\nc = b\nd = c\ne = d\nOpenAI(api_key=e.openai_api_key)",
    ],
)
def test_a_field_that_cannot_be_followed_to_one_name_is_unresolved_never_guessed(tmp_path, use):
    document = scanned(tmp_path, FOLLOWED + use + "\n")

    assert sent(document) == []
    assert [
        (u["reason"], u["text"]) for u in document["unresolved"] if u["reader"] == "python.key-sent"
    ] == [("the key passed here is computed or comes from further away", "OpenAI(api_key=...)")]


def test_a_function_or_a_class_bound_twice_says_nothing_about_what_it_returns(tmp_path):
    twice = (
        FOLLOWED
        + "def get_settings() -> Settings:\n    return Settings()\nOpenAI(api_key=get_settings().openai_api_key)\n"
    )
    assert sent(scanned(tmp_path, twice)) == []

    rebound = FOLLOWED + "Settings = other\nOpenAI(api_key=Settings().openai_api_key)\n"
    assert sent(scanned(tmp_path, rebound)) == []


def test_a_route_that_uses_a_settings_field_reads_that_name(tmp_path):
    document = scanned(
        tmp_path,
        FOLLOWED
        + """
@app.get("/items")
def items(config: Annotated[Settings, Depends(get_settings)]):
    check(config.openai_api_key, config.missing, other.openai_api_key)
    return Pinecone(api_key=settings.pinecone_key.get_secret_value()).list_indexes()
""",
    )

    from_route = sorted(
        (e["dst"], e["attrs"], ev["line"], ev["text"])
        for e in edges(document, "reads")
        if e["src"] == "route:.:GET:/items"
        for ev in e["evidence"]
    )
    assert from_route == [
        ("env:.:APP_OPENAI_API_KEY", {"how": "handler"}, 30, "<Settings.openai_api_key>"),
        ("env:.:APP_PINECONE_KEY", {"how": "handler"}, 31, "<Settings.pinecone_key>"),
    ]
    assert [(e["dst"], e["attrs"]["key"]) for e in edges(document, "calls")] == [
        ("operation:pinecone:list_indexes", "env:.:APP_PINECONE_KEY")
    ]


# --- Joined to what binds the name -------------------------------------------------------------------------

SETTINGS = (
    V2
    + 'class Settings(BaseSettings):\n    model_config = SettingsConfigDict(env_prefix="APP_"{more})\n    api_key: str\n'
)


@pytest.mark.parametrize("bound", ["APP_API_KEY", "app_api_key", "App_Api_Key"])
def test_a_name_read_in_any_letter_case_joins_its_binding_however_that_is_capitalised(
    tmp_path, bound
):
    document = scanned(tmp_path, SETTINGS.format(more=""), pod_yaml=pod(**{bound: "k"}))

    assert [(e["src"], e["dst"]) for e in edges(document, "bound-to")] == [
        ("env:.:APP_API_KEY", "k8s-secret:.:_/app#k")
    ]
    assert gaps(document, "bound-") == [] and gaps(document, "no-binding") == []


def test_a_name_read_exactly_joins_only_a_binding_written_the_same(tmp_path):
    sensitive = SETTINGS.format(more=", case_sensitive=True")
    document = scanned(tmp_path, sensitive, pod_yaml=pod(APP_API_KEY="k"))

    assert edges(document, "bound-to") == []
    assert [found for found in gaps(document) if found[0] != "no-source-read"] == [
        ("no-binding-read", "env:.:APP_api_key"),
        ("bound-not-read", "APP_API_KEY"),
    ]

    exact = scanned(tmp_path, sensitive, pod_yaml=pod(APP_api_key="k"))
    assert [(e["src"], e["dst"]) for e in edges(exact, "bound-to")] == [
        ("env:.:APP_api_key", "k8s-secret:.:_/app#k")
    ]
    assert gaps(exact, "bound-") == [] and gaps(exact, "no-binding") == []


def test_two_spellings_of_one_name_bound_to_two_places_keep_each_link_and_mark_both(tmp_path):
    document = scanned(
        tmp_path, SETTINGS.format(more=""), pod_yaml=pod(APP_API_KEY="one", app_api_key="two")
    )

    assert [(e["src"], e["dst"], e["attrs"]) for e in edges(document, "bound-to")] == [
        (
            "env:.:APP_API_KEY",
            "k8s-secret:.:_/app#one",
            {"binding": "one-of-several", "where": "workload:.:Pod/_/api"},
        ),
        (
            "env:.:APP_API_KEY",
            "k8s-secret:.:_/app#two",
            {"binding": "one-of-several", "where": "workload:.:Pod/_/api"},
        ),
    ]
    assert [(u["reason"], u["text"], u["candidates"]) for u in document["unresolved"]] == [
        (
            "the name is bound to more than one place in this repository",
            "APP_API_KEY",
            ["k8s-secret:.:_/app#one", "k8s-secret:.:_/app#two"],
        )
    ]
    assert gaps(document, "bound-") == []
    assert [g["targets"] for g in document["gaps"] if g["kind"] == "multiple-bindings"] == [
        ["k8s-secret:.:_/app#one", "k8s-secret:.:_/app#two"]
    ]

    same = scanned(
        tmp_path, SETTINGS.format(more=""), pod_yaml=pod(APP_API_KEY="one", app_api_key="one")
    )
    assert [
        (e["src"], e["dst"], e["attrs"], len(e["evidence"])) for e in edges(same, "bound-to")
    ] == [("env:.:APP_API_KEY", "k8s-secret:.:_/app#one", {}, 2)]
    assert gaps(same, "multiple-") == []


def test_a_name_bound_for_a_settings_class_is_in_use_and_no_longer_only_held(tmp_path):
    files = {
        "job.json": job(PINECONE_API_KEY="pinecone", OLD_KEY="old"),
        "app.py": V2 + "class Settings(BaseSettings):\n    pinecone_api_key: str\n",
    }
    text = audit(scan(write_tree(tmp_path, files)))

    assert "1 store entry in use, 2 dead candidates, 0 broken references, 0 not known" in text
    assert "  databricks:scope/pinecone   1 repository (.), 2 places\n" in text
    assert "    databricks:scope/old   as OLD_KEY   job.json:3\n" in text


# --- A client's own default --------------------------------------------------------------------------------


@pytest.mark.parametrize("called", sorted(DEFAULTS))
def test_a_client_made_with_no_key_reads_the_name_its_library_fixes(tmp_path, called):
    module, name = called.rsplit(".", 1)
    provider = CLIENTS[called][0]
    first = DEFAULTS[called][0][0]
    document = scanned(tmp_path, f"from {module} import {name}\nclient = {name}()\n")

    # Of the names a library tries, the one it documents is kept, and another only where something binds it.
    assert names(document) == [first]
    assert [(e["src"], e["dst"], e["attrs"], e["evidence"]) for e in edges(document, "reads")] == [
        (
            "file:app.py",
            f"env:.:{first}",
            {"default": "first"},
            [
                {
                    "file": "app.py",
                    "line": 2,
                    "reader": "python.default-read",
                    "text": f"{name}() reads {first}",
                }
            ],
        )
    ]
    assert [
        (e["src"], e["dst"], e["attrs"], e["evidence"][0]["text"])
        for e in edges(document, "sent-to")
    ] == [
        (
            f"env:.:{first}",
            f"provider:{provider}",
            {"through": f"{name}() by its own default"},
            f"{name}() by its own default",
        )
    ]
    catalog_entry = vendor_product_key(first)
    expected_gap = {
        "kind": "no-binding-read",
        "node": f"env:.:{first}",
        "detail": (
            f"a client reads it by its own default when it is given no key; default key name for {catalog_entry.provider}; nothing read in this repository binds that name"
            if catalog_entry is not None
            else "a client reads it by its own default when it is given no key; nothing read in this repository binds that name"
        ),
    }
    if catalog_entry is not None:
        expected_gap["vendor_default"] = catalog_entry.provider
    assert document["gaps"] == [expected_gap]
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    "called", sorted(path for path, found in DEFAULTS.items() if len(found) > 1)
)
def test_a_further_name_a_library_tries_is_kept_where_something_binds_it(tmp_path, called):
    module, name = called.rsplit(".", 1)
    first, *others = [variable for variable, _ in DEFAULTS[called]]
    document = scanned(
        tmp_path,
        f"from {module} import {name}\nclient = {name}()\n",
        job_json=job(**{others[-1]: "k"}),
    )

    assert names(document) == sorted([first, others[-1]])
    assert [(e["src"], e["dst"]) for e in edges(document, "bound-to")] == [
        (f"env:.:{others[-1]}", "databricks:scope/k")
    ]
    assert sent(document) == sorted(
        (f"env:.:{variable}", f"provider:{CLIENTS[called][0]}") for variable in (first, others[-1])
    )
    assert {e["dst"]: e["attrs"] for e in edges(document, "reads")} == {
        f"env:.:{first}": {"default": "first"},
        f"env:.:{others[-1]}": {"default": "also"},
    }
    assert gaps(document) == [("no-binding-read", f"env:.:{first}")]


def test_the_table_of_defaults_names_only_known_clients_and_plain_names():
    assert set(DEFAULTS) <= set(CLIENTS)
    for called, found in DEFAULTS.items():
        assert found and all(
            variable.isupper() and variable.replace("_", "").isalnum() for variable, _ in found
        ), called
        assert len({variable for variable, _ in found}) == len(found), called
        # An argument that is itself the key is not one that only keeps the default from being read.
        assert not {parameter for _, unless in found for parameter in unless} & set(
            CLIENTS[called][1]
        ), called


@pytest.mark.parametrize(
    "made",
    [
        "from openai import OpenAI\nc = OpenAI(workload_identity=identity)",
        "from openai import OpenAI\nc = OpenAI(provider=provider)",
        "from openai import OpenAI\nc = OpenAI(**options)",
        "from openai import AzureOpenAI\nc = AzureOpenAI(azure_ad_token_provider=provider, azure_endpoint=URL)",
        "from anthropic import Anthropic\nc = Anthropic(profile='work')",
        "from twilio.rest import Client\nc = Client(*credentials)",
        "from twilio.rest import Client\nc = Client(credential_provider=provider)",
        "from databricks.sdk import WorkspaceClient\nc = WorkspaceClient(config=config)",
        # No default is known for these: nothing is said.
        "from slack_sdk import WebClient\nc = WebClient()",
        "from stripe import StripeClient\nc = StripeClient()",
        "import snowflake.connector\nc = snowflake.connector.connect(user='u')",
    ],
)
def test_no_default_is_read_where_an_argument_gives_the_credential_or_may(tmp_path, made):
    document = scanned(tmp_path, made + "\n")

    assert document["nodes"] == [] and document["edges"] == [] and document["unresolved"] == []


def test_an_argument_turns_off_only_the_names_it_stands_in_for(tmp_path):
    bound = job(DATABRICKS_TOKEN="t", DATABRICKS_PASSWORD="p", DATABRICKS_CLIENT_SECRET="s")
    document = scanned(
        tmp_path,
        "from databricks.sdk import WorkspaceClient\nw = WorkspaceClient(host=HOST, password=load())\n",
        job_json=bound,
    )

    assert names(document) == ["DATABRICKS_CLIENT_SECRET", "DATABRICKS_TOKEN"]
    assert gaps(document) == [("bound-not-named", "DATABRICKS_PASSWORD")]


def test_a_key_given_is_followed_and_no_default_is_read_beside_it(tmp_path):
    document = scanned(
        tmp_path,
        'import os\nfrom anthropic import Anthropic\na = Anthropic(auth_token=os.environ["GATEWAY_TOKEN"])\nb = Anthropic(api_key=None)\n',
    )

    assert sent(document) == [("env:.:GATEWAY_TOKEN", "provider:anthropic")]
    assert [(u["line"], u["text"]) for u in document["unresolved"]] == [
        (4, "Anthropic(api_key=...)")
    ]


def test_a_default_key_goes_to_each_call_made_on_the_client_and_a_route_that_makes_them_reads_it(
    tmp_path,
):
    document = scanned(
        tmp_path,
        """
        from anthropic import Anthropic
        from fastapi import FastAPI
        from openai import OpenAI

        app = FastAPI()
        client = OpenAI()


        @app.post("/ask")
        def ask():
            claude = Anthropic()
            claude.messages.create(model="m")
            return client.chat.completions.create(model="m")
        """,
        job_json=job(ANTHROPIC_API_KEY="a"),
    )

    assert sent(document) == [
        ("env:.:ANTHROPIC_API_KEY", "operation:anthropic:messages.create"),
        ("env:.:OPENAI_API_KEY", "operation:openai:chat.completions.create"),
    ]
    assert [
        (e["evidence"][0]["line"], e["evidence"][0]["text"]) for e in edges(document, "sent-to")
    ] == [
        (12, "Anthropic() by its own default.messages.create"),
        (13, "OpenAI() by its own default.chat.completions.create"),
    ]
    assert sorted((e["dst"], e["attrs"]["key"]) for e in edges(document, "calls")) == [
        ("operation:anthropic:messages.create", "env:.:ANTHROPIC_API_KEY"),
        ("operation:openai:chat.completions.create", "env:.:OPENAI_API_KEY"),
    ]
    # The client made inside the handler is read by the route; the further name nothing binds is in neither.
    assert [
        (e["dst"], e["attrs"]) for e in edges(document, "reads") if e["src"].startswith("route:")
    ] == [("env:.:ANTHROPIC_API_KEY", {"default": "first", "how": "handler"})]
    assert "ANTHROPIC_AUTH_TOKEN" not in to_json(document)


def test_a_further_name_nothing_binds_leaves_no_trace_even_from_a_route(tmp_path):
    code = """
        from anthropic import Anthropic
        from fastapi import FastAPI

        app = FastAPI()


        @app.post("/ask")
        def ask():
            return Anthropic().messages.create(model="m")
        """
    document = scanned(tmp_path, code)
    assert "ANTHROPIC_AUTH_TOKEN" not in to_json(document) and names(document) == [
        "ANTHROPIC_API_KEY"
    ]

    bound = scanned(tmp_path, code, job_json=job(ANTHROPIC_AUTH_TOKEN="t"))
    assert sorted((e["src"], e["dst"], e["attrs"]["key"]) for e in edges(bound, "calls")) == [
        ("route:.:POST:/ask", "operation:anthropic:messages.create", "env:.:ANTHROPIC_API_KEY"),
        ("route:.:POST:/ask", "operation:anthropic:messages.create", "env:.:ANTHROPIC_AUTH_TOKEN"),
    ]


def test_a_name_code_also_reads_itself_is_said_to_be_read_by_code(tmp_path):
    document = scanned(
        tmp_path,
        'import os\nfrom openai import OpenAI\nc = OpenAI()\nif not os.environ.get("OPENAI_API_KEY"):\n    raise SystemExit\n',
    )

    assert document["gaps"] == [
        {
            "kind": "no-binding-read",
            "node": "env:.:OPENAI_API_KEY",
            "vendor_default": "openai",
            "detail": "code reads it; default key name for openai; nothing read in this repository binds that name",
        }
    ]


def test_a_name_bound_for_a_client_that_reads_it_by_default_is_in_use_and_not_dead(tmp_path):
    files = {
        "job.json": job(OPENAI_API_KEY="openai", OLD_KEY="old"),
        "app.py": "from openai import OpenAI\nclient = OpenAI()\n",
    }
    document = scan(write_tree(tmp_path, files))

    assert [(e["src"], e["dst"]) for e in edges(document, "bound-to")] == [
        ("env:.:OPENAI_API_KEY", "databricks:scope/openai")
    ]
    text = audit(document)
    assert "1 store entry in use, 2 dead candidates" in text
    assert (
        "  databricks:scope/openai   1 repository (.), 2 places\n" in text
        and "    databricks:scope/old   as OLD_KEY" in text
    )


def test_a_module_attribute_a_library_does_not_have_is_not_a_key(tmp_path):
    # sendgrid has no `sendgrid.api_key` (sendgrid 6.12.5): assigning to it sends nothing anywhere.
    document = scanned(
        tmp_path, 'import os\nimport sendgrid\nsendgrid.api_key = os.environ["SENDGRID_KEY"]\n'
    )

    assert sent(document) == [] and names(document) == ["SENDGRID_KEY"]
