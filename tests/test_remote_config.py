"""The sources file: strict about every field, and with no place for a token."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from keylineage.remote.config import (
    DEFAULT_MAX_REPOSITORIES,
    MAX_CONFIG_BYTES,
    ConfigError,
    Source,
    load,
    parse,
)

MINIMAL = '[[source]]\nkind = "github"\nhost = "github.com"\n'


def source(**fields: object) -> str:
    table = {"kind": "github", "host": "github.com"} | fields
    lines = ["[[source]]"]
    for key, value in table.items():
        if value is None:
            continue
        rendered = (
            value
            if isinstance(value, str) and value.startswith("RAW:")
            else repr(value).replace("'", '"')
        )
        lines.append(f"{key} = {str(rendered).removeprefix('RAW:')}")
    return "\n".join(lines) + "\n"


def test_a_minimal_source_takes_the_defaults():
    (found,) = parse(MINIMAL)

    assert found == Source(kind="github", host="github.com")
    assert found.tool == "gh"
    assert found.select == "contributed"
    assert found.owners == ()
    assert found.max_repositories == DEFAULT_MAX_REPOSITORIES
    assert found.api_version == "2022-11-28"


def test_every_field_is_read():
    (found,) = parse(
        source(
            kind="gitlab",
            host="gitlab.corp.example.com:8443",
            owners=["zeta", "Acme/platform", "acme/platform", "zeta"],
            select="accessible",
            max_repositories=5,
            api_version="2026-03-10",
        )
    )

    assert found.kind == "gitlab" and found.host == "gitlab.corp.example.com:8443"
    assert found.tool == "glab" and found.select == "accessible"
    # Sorted without regard to case, exact duplicates removed.
    assert found.owners == ("Acme/platform", "acme/platform", "zeta")
    assert found.max_repositories == 5 and found.api_version == "2026-03-10"


@pytest.mark.parametrize(
    ("kind", "host", "base"),
    [
        ("github", "github.com", "https://api.github.com"),
        ("github", "GitHub.com", "https://api.github.com"),
        ("github", "git.corp.example.com", "https://git.corp.example.com/api/v3"),
        ("gitlab", "gitlab.com", "https://gitlab.com/api/v4"),
        ("gitlab", "gitlab.corp.example.com:8443", "https://gitlab.corp.example.com:8443/api/v4"),
    ],
)
def test_the_api_base_is_https_and_follows_the_kind(kind, host, base):
    assert Source(kind=kind, host=host).api_base == base


def test_several_sources_keep_their_order():
    text = MINIMAL + source(host="git.corp.example.com") + source(kind="gitlab", host="gitlab.com")

    assert [s.host for s in parse(text)] == ["github.com", "git.corp.example.com", "gitlab.com"]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("not = [toml", "not valid TOML"),
        ("", "expected at least one [[source]]"),
        ('source = "github"\n', "expected at least one [[source]]"),
        ("source = []\n", "expected at least one [[source]]"),
        ("source = [1]\n", "source 1: expected a table"),
        (MINIMAL + 'other = "x"\n[[extra]]\n', "unknown key"),
        (source(token="abc"), "source 1: unknown key 'token'"),
        (source(kind="bitbucket"), "kind must be one of github, gitlab"),
        (source(kind=None), "kind must be one of github, gitlab"),
        (source(kind=1), "kind must be one of"),
        (source(host=None), "host must be a host name"),
        (source(host=""), "host must be a host name"),
        (source(host="https://github.com"), "host must be a host name"),
        (source(host="github.com/acme"), "host must be a host name"),
        (source(host="user@github.com"), "host must be a host name"),
        (source(host="git hub.com"), "host must be a host name"),
        (source(host="-github.com"), "host must be a host name"),
        (source(host="github..com"), "host must be a host name"),
        (source(host="github.com:"), "host must be a host name"),
        (source(host="github.com:123456"), "host must be a host name"),
        (source(host="a" * 254), "host must be a host name"),
        (source(host=7), "host must be a host name"),
        # There is no field for a token or for where to find one.
        (source(token_env="GH_TOKEN"), "source 1: unknown key 'token_env'"),
        (source(password="x"), "source 1: unknown key 'password'"),
        (source(owners="acme"), "owners must be a list"),
        (source(owners=[1]), "owners must be a list"),
        (source(owners=[".."]), "owners must be a list"),
        (source(owners=["acme/../x"]), "owners must be a list"),
        (source(owners=["-acme"]), "owners must be a list"),
        (source(owners=["acme/"]), "owners must be a list"),
        (source(select="everything"), "select must be one of contributed, accessible"),
        (source(select=1), "select must be one of"),
        (source(max_repositories=0), "max_repositories must be between"),
        (source(max_repositories=100_001), "max_repositories must be between"),
        (source(max_repositories="RAW:true"), "max_repositories must be between"),
        (source(max_repositories="10"), "max_repositories must be between"),
        (source(max_repositories="RAW:1.5"), "max_repositories must be between"),
        (source(api_version="latest"), "api_version must be a date"),
        (source(api_version="RAW:2022"), "api_version must be a date"),
        (MINIMAL + source(host="GITHUB.COM"), "host GITHUB.COM is listed twice"),
        (
            source(author_emails="a@example.com"),
            "author_emails must be a list of up to 10 email addresses",
        ),
        (source(author_emails=[1]), "author_emails must be a list"),
        (source(author_emails=["not-an-email"]), "author_emails must be a list"),
        (source(author_emails=["a@b@example.com"]), "author_emails must be a list"),
        (source(author_emails=["a b@example.com"]), "author_emails must be a list"),
        (source(author_emails=["a@example.com\nX"]), "author_emails must be a list"),
        (source(author_emails=["a@-example.com"]), "author_emails must be a list"),
        (source(author_emails=["@example.com"]), "author_emails must be a list"),
        (source(author_emails=["a@"]), "author_emails must be a list"),
        (
            source(author_emails=[f"a{i}@example.com" for i in range(11)]),
            "author_emails must be a list",
        ),
        (
            source(kind="gitlab", host="gitlab.com", author_emails=["a@example.com"]),
            "author_emails applies to github sources only",
        ),
    ],
)
def test_anything_else_is_refused(text, message):
    with pytest.raises(ConfigError) as caught:
        parse(text)

    assert message in str(caught.value)


def test_the_second_source_is_named_in_its_error():
    with pytest.raises(ConfigError, match="source 2: kind"):
        parse(MINIMAL + source(kind="svn", host="svn.example.com"))


def test_the_limits_at_their_edges_are_accepted():
    assert parse(source(max_repositories=1))[0].max_repositories == 1
    assert parse(source(max_repositories=100_000))[0].max_repositories == 100_000
    assert parse(source(host="a" * 63 + ".example.com:65535"))[0].host.endswith(":65535")


def test_the_file_is_loaded_and_bounded(tmp_path: Path):
    path = tmp_path / "sources.toml"
    path.write_text(MINIMAL, encoding="utf-8")
    assert load(str(path)) == parse(MINIMAL)

    with pytest.raises(ConfigError, match="cannot read"):
        load(str(tmp_path / "missing.toml"))

    path.write_bytes(b"\xff\xfe not utf-8")
    with pytest.raises(ConfigError, match="cannot read"):
        load(str(path))

    path.write_text(MINIMAL + "#" * MAX_CONFIG_BYTES, encoding="utf-8")
    with pytest.raises(ConfigError, match="too large"):
        load(str(path))


def test_author_emails_are_read_sorted_and_without_repeats():
    (found,) = parse(
        source(author_emails=["z@example.com", "Jane.Doe+work@corp.example.co.uk", "z@example.com"])
    )

    assert found.author_emails == ("Jane.Doe+work@corp.example.co.uk", "z@example.com")
    assert parse(MINIMAL)[0].author_emails == ()
    assert (
        len(parse(source(author_emails=[f"a{i}@example.com" for i in range(10)]))[0].author_emails)
        == 10
    )
    assert parse(source(kind="gitlab", host="gitlab.com", author_emails=[]))[0].author_emails == ()


def test_a_fifo_is_refused_as_a_sources_file_not_waited_on(tmp_path: Path):
    fifo = tmp_path / "fifo.toml"
    os.mkfifo(fifo)

    with pytest.raises(ConfigError, match="not a regular file"):
        load(str(fifo))
