"""Shell scripts: the environment variables a script reads, the names it makes, the keys curl sends, and what it sets for others."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import edges, write_tree

from keylineage.model import Facts
from keylineage.readers import shell
from keylineage.scan import scan


def read(text: str, **where) -> Facts:
    facts = Facts()
    shell.read("run.sh", text, ".", facts, **where)
    return facts


def names(facts: Facts) -> list[str]:
    return sorted({edge.dst.removeprefix("env:.:") for edge in facts.edges if edge.kind == "reads"})


def lines(facts: Facts, name: str) -> list[int]:
    return sorted(
        e.line
        for edge, found in facts.edges.items()
        if edge.kind == "reads" and edge.dst == f"env:.:{name}"
        for e in found
    )


def sent(facts: Facts) -> list[tuple[str, str, str]]:
    return sorted(
        (edge.src.removeprefix("env:.:"), edge.dst, dict(edge.attrs)["through"])
        for edge in facts.edges
        if edge.kind == "sent-to"
    )


def places(facts: Facts) -> list[tuple[str, str, int]]:
    return sorted((place.name, place.how, place.evidence.line) for place in facts.places)


def unresolved(facts: Facts) -> list[tuple[int, str, str]]:
    return sorted((u.line, u.reason, u.text) for u in facts.unresolved)


def test_every_form_of_expansion_is_a_read_and_quoting_that_stops_expansion_is_not():
    script = """\
echo $PLAIN ${BRACED} "${QUOTED}" "text $IN_TEXT" ${#LENGTH}
echo ${WITH_DEFAULT:-x} ${UNSET_DEFAULT-x} ${ASSIGN_DEFAULT:=x} ${REQUIRED:?missing} ${ALTERNATE:+y} ${TRIMMED%%.*}
x=$(cat "$IN_SUBSTITUTION") y=`echo $IN_BACKTICKS`
cat <<EOT
$IN_HEREDOC
EOT
cat <<'EOT'
$IN_QUOTED_HEREDOC
EOT
echo '$IN_SINGLE_QUOTES' $1 $@ $? ${ARRAY[0]} $((ARITHMETIC + 1))
"""
    facts = read(script)
    assert names(facts) == [
        "ALTERNATE", "ASSIGN_DEFAULT", "BRACED", "IN_BACKTICKS", "IN_HEREDOC", "IN_SUBSTITUTION", "IN_TEXT",
        "LENGTH", "PLAIN", "QUOTED", "REQUIRED", "TRIMMED", "UNSET_DEFAULT", "WITH_DEFAULT",
    ]  # fmt: skip
    fallback = sorted(
        edge.dst.removeprefix("env:.:")
        for edge in facts.edges
        if dict(edge.attrs).get("fallback") == "yes"
    )
    assert fallback == ["ASSIGN_DEFAULT", "UNSET_DEFAULT", "WITH_DEFAULT"]
    both = read('echo "${X:-1}"\necho "$X"\necho "${Y:-1}" "${Y-2}"\n')
    assert sorted(
        (edge.dst, dict(edge.attrs).get("fallback", ""), len(found))
        for edge, found in both.edges.items()
        if edge.kind == "reads"
    ) == [("env:.:X", "", 2), ("env:.:Y", "yes", 1)]
    assert lines(facts, "IN_HEREDOC") == [5] and lines(facts, "PLAIN") == [1]
    assert all(
        e.reader == shell.READER and e.text == "$PLAIN"
        for edge, found in facts.edges.items()
        if edge.dst == "env:.:PLAIN"
        for e in found
    )
    assert facts.nodes["file:run.sh"].kind == "file"


def test_a_name_the_script_makes_anywhere_is_not_a_read_and_one_that_defaults_itself_still_is():
    script = """\
echo $ASSIGNED $EXPORTED $LOCAL $DECLARED $TYPESET $LOOPED $SELECTED $READ_IN $READ_ARRAY $NOT_A_PROMPT
echo $MAPPED $READ_ARRAY_TOO $GETOPTS_VAR $PRINTED $PREFIXED $DEFAULTS_ITSELF $ONLY_EXPORTED $AFTER_P $AFTER_D $PROMPT_WORD $TIMEOUT_WORD
ASSIGNED=1
export EXPORTED=2
f() { local LOCAL; declare DECLARED=3; typeset TYPESET; }
for LOOPED in a b; do :; done
select SELECTED in a b; do break; done
read -r READ_IN
read -p "$NOT_A_PROMPT" -d , AFTER_D -a READ_ARRAY
read -p PROMPT_WORD AFTER_P
read -t TIMEOUT_WORD -r
mapfile -t MAPPED < f
readarray -n 3 READ_ARRAY_TOO
getopts "ab:" GETOPTS_VAR
printf -v PRINTED '%s' "$FORMAT_ARG"
PREFIXED=1 command
DEFAULTS_ITSELF=${DEFAULTS_ITSELF:-default}
export ONLY_EXPORTED
getopts
read
"""
    assert names(read(script)) == [
        "DEFAULTS_ITSELF",
        "FORMAT_ARG",
        "NOT_A_PROMPT",
        "ONLY_EXPORTED",
        "PROMPT_WORD",
        "TIMEOUT_WORD",
    ]


def test_the_shells_own_variables_and_the_runners_are_not_reads():
    script = "echo $HOME $PATH $PWD $IFS $RANDOM $BASH_SOURCE $LANG $TZ $LOGNAME $GITHUB_SHA $RUNNER_TEMP $CI $GITHUB_TOKEN\n"
    assert names(read(script)) == ["GITHUB_TOKEN"]
    assert {
        "BASH_REMATCH",
        "auto_resume",
        "_",
    } <= shell.BASH_VARIABLES and "GITHUB_TOKEN" not in shell.RUNNER_VARIABLES


def test_a_computed_name_is_listed_and_not_read():
    facts = read("echo ${!INDIRECT} ${!PREFIX*} ${!WITH:-hunter2} ${!ARRAY[@]}\n")
    assert names(facts) == [] and unresolved(facts) == [
        (1, "the name is computed", "${!INDIRECT}"),
        (1, "the name is computed", "${!PREFIX}"),
        (1, "the name is computed", "${!WITH}"),
    ]


def test_a_script_given_from_a_line_of_a_file_puts_each_read_on_its_line_or_on_its_first_when_folded():
    assert lines(read("echo\necho $SECOND\n", first_line=10), "SECOND") == [11]
    assert lines(read("echo\necho $SECOND\n", first_line=10, one_line=True), "SECOND") == [10]


def test_a_script_the_parser_does_not_accept_is_read_where_it_recovered_and_noted():
    facts = read("echo $BEFORE\nif then fi (((\necho $AFTER\n")
    assert "BEFORE" in names(facts) and [(n.kind) for n in facts.notes] == ["shell-partly-parsed"]


def test_a_script_is_not_read_when_no_thread_with_its_stack_can_be_started(monkeypatch):
    monkeypatch.setattr(shell, "_on_own_stack", lambda size, work: False)
    facts = read("echo $X\n")
    assert names(facts) == [] and [(n.file, n.kind) for n in facts.notes] == [
        ("run.sh", "shell-not-parsed")
    ]


def test_nesting_deeper_than_the_bound_is_not_looked_at(monkeypatch):
    monkeypatch.setattr(shell, "MAX_DEPTH", 3)
    facts = read(
        'x() { y() { z() { echo "$DEEP"; DEEP_MADE=1; curl -H "Authorization: $DEEP" https://h.example.com/; }; }; }\nexport TOP=1\necho $SHALLOW $DEEP_MADE\n'
    )
    assert (
        names(facts) == ["DEEP_MADE", "SHALLOW"]
        and sent(facts) == []
        and places(facts) == [("TOP", "literal", 2)]
    )


# --- Keys curl sends --------------------------------------------------------------------------------


def test_curl_sends_a_key_in_a_key_header_or_a_login_to_the_url_it_writes_out():
    script = """\
curl -s -H "Authorization: Bearer $TOKEN" https://api.example.com/v1/items?page=1
curl --header "X-Api-Key: ${API_KEY}" -X post --data '{}' 'https://api.example.com/v1/items'
curl -H"Authorization: Bearer $JOINED" --url https://api.example.com/joined
curl -u "user:$PASSWORD" -d x https://api.example.com/login
curl --user "$USER_NAME:$USER_PASS" -G -d q=1 https://api.example.com/search
curl -I -H "Authorization: $HEAD_TOKEN" https://api.example.com/
curl -X DELETE -H "Authorization: $DELETER" https://api.example.com/items/1
curl -H "Accept: $NOT_A_KEY" https://api.example.com/
curl -H "Authorization: Bearer $LATER" \\
  https://api.example.com/continued
"""
    facts = read(script)
    assert sent(facts) == [
        ("API_KEY", "endpoint:POST:api.example.com/v1/items", "curl --header x-api-key"),
        ("DELETER", "endpoint:DELETE:api.example.com/items/1", "curl -H authorization"),
        ("HEAD_TOKEN", "endpoint:HEAD:api.example.com/", "curl -H authorization"),
        ("JOINED", "endpoint:GET:api.example.com/joined", "curl -H authorization"),
        ("LATER", "endpoint:GET:api.example.com/continued", "curl -H authorization"),
        ("PASSWORD", "endpoint:POST:api.example.com/login", "curl -u"),
        ("TOKEN", "endpoint:GET:api.example.com/v1/items", "curl -H authorization"),
        ("USER_NAME", "endpoint:GET:api.example.com/search", "curl --user"),
        ("USER_PASS", "endpoint:GET:api.example.com/search", "curl --user"),
    ]
    evidence = {
        e.text: e.line
        for edge, found in facts.edges.items()
        if edge.kind == "sent-to"
        for e in found
    }
    assert evidence["curl -H authorization <$LATER> GET api.example.com/continued"] == 9
    assert all(
        e.reader == shell.READER_KEY
        for edge, found in facts.edges.items()
        if edge.kind == "sent-to"
        for e in found
    )
    assert "page=1" not in str(facts.edges) and "NOT_A_KEY" in names(facts)


def test_every_option_of_curl_that_takes_a_value_takes_it_in_each_of_its_forms():
    # A value written as a URL is no URL, and `--option=value` is the option (the review of 2026-11-29).
    script = """\
curl -H "Authorization: Bearer $KEY_A" -d "https://cb.example.com" https://api.example.com/v1
curl --header="Authorization: Bearer $KEY_C" https://api.example.com/v2
curl -H"X-Api-Key: $KEY_D" --url=https://api.example.com/v3 -XPUT
curl --oauth2-bearer "$KEY_E" -x http://proxy.example.com:8080 -o out.json https://api.example.com/v4
curl -H "Authorization: Bearer $KEY_F" -X "$M" --url="$U"
curl -u "user:$KEY_G" --data-raw=x --request=patch https://api.example.com/v5
curl --header=X-Api-Key:literal https://api.example.com/v6
curl -H "Authorization: $KEY_H" -X "$M" https://api.example.com/v7
"""
    facts = read(script)
    assert sent(facts) == [
        ("KEY_A", "endpoint:POST:api.example.com/v1", "curl -H authorization"),
        ("KEY_C", "endpoint:GET:api.example.com/v2", "curl --header authorization"),
        ("KEY_D", "endpoint:PUT:api.example.com/v3", "curl -H x-api-key"),
        ("KEY_E", "endpoint:GET:api.example.com/v4", "curl --oauth2-bearer"),
        ("KEY_G", "endpoint:PATCH:api.example.com/v5", "curl -u"),
        (
            "KEY_H",
            "endpoint:GET:api.example.com/v7",
            "curl -H authorization",
        ),  # a method that is computed is not known
    ]
    assert unresolved(facts) == [(5, "the URL is computed", "curl -H authorization ...")]
    assert [edge.dst for edge in facts.edges if edge.kind == "value-in-code"] == [
        "endpoint:GET:api.example.com/v6"
    ]


def test_a_key_written_out_in_a_header_is_recorded_where_it_is_and_never_what_it_is():
    facts = read('curl -H "Authorization: Bearer s3cr3t" https://api.example.com/\n')
    (edge,) = facts.edges
    assert (edge.src, edge.dst, edge.kind) == (
        "file:run.sh",
        "endpoint:GET:api.example.com/",
        "value-in-code",
    )
    assert "s3cr3t" not in str(facts.edges) and [e.text for e in facts.edges[edge]] == [
        "curl -H authorization <a literal> GET api.example.com/"
    ]


def test_a_url_or_a_key_curl_cannot_be_followed_to_is_listed():
    script = """\
curl -H "Authorization: Bearer $A" "$URL"
curl -H "Authorization: Bearer $B" "https://$HOST/x"
curl -H "Authorization: Bearer $C"
curl -H "Authorization: Bearer $D" https://one.example.com/ https://two.example.com/
TOKEN=$(cat token)
curl -H "Authorization: Bearer $TOKEN" https://api.example.com/
curl -H "Authorization: Bearer ${!E}" https://api.example.com/
curl -H "Authorization: Bearer $HOME" https://api.example.com/
curl -H "Authorization: Bearer $F" https://not-a-host/
curl https://api.example.com/ -H
curl -s https://api.example.com/
"""
    facts = read(script)
    assert sent(facts) == []
    assert unresolved(facts) == [
        (1, "the URL is computed", "curl -H authorization ..."),
        (2, "the URL is computed", "curl -H authorization ..."),
        (3, "no URL is written", "curl -H authorization ..."),
        (4, "more than one URL is written", "curl -H authorization ..."),
        (6, "the key is held in a variable the script makes", "curl -H authorization $TOKEN"),
        (7, "the key is held in a variable the script makes", "curl -H authorization $E"),
        (7, "the name is computed", "${!E}"),
        (8, "the key is held in a variable the script makes", "curl -H authorization $HOME"),
        (9, "the URL is computed", "curl -H authorization ..."),
    ]


# --- What a script sets for others ----------------------------------------------------------------


def test_an_exported_name_is_a_place_with_how_it_is_set_and_an_assignment_that_is_not_exported_is_none():
    script = """\
export LITERAL=1 HANDED=$OTHER COMPUTED="$(date)" EMPTY= QUOTED_EMPTY=""
declare -x DECLARED=d
typeset -rx TYPESET=t
declare -r NOT_EXPORTED=n
export BARE
NOT_EXPORTED_EITHER=1
export 9BAD=1
RUSTFLAGS="-D warnings" CARGO_HOME=$HOME/.cargo cargo build
ONLY_ASSIGNED=1
"""
    facts = read(script)
    assert places(facts) == [
        ("CARGO_HOME", "handed-in", 8), ("COMPUTED", "computed", 1), ("DECLARED", "literal", 2), ("EMPTY", "empty", 1),
        ("HANDED", "handed-in", 1), ("LITERAL", "literal", 1), ("QUOTED_EMPTY", "empty", 1), ("RUSTFLAGS", "literal", 8),
        ("TYPESET", "literal", 3),
    ]  # fmt: skip
    assert {p.evidence.text for p in facts.places if p.name == "RUSTFLAGS"} == {
        "for one command: RUSTFLAGS=<literal>"
    }
    assert {place.evidence.text for place in facts.places} >= {
        "export LITERAL=<literal>",
        "export HANDED=<handed-in>",
    }
    assert all(place.evidence.reader == shell.READER_EXPORT for place in facts.places)
    assert {p.evidence.text for p in facts.places if p.name == "LITERAL"} == {
        "export LITERAL=<literal>"
    }


def test_a_name_written_to_github_env_is_set_for_later_steps():
    script = """\
echo "VERSION=$version" >> "$GITHUB_ENV"
printf 'A=%s\\n' x >> $GITHUB_ENV
{ echo "B=1"; echo -n "C=2"; } >> "${GITHUB_ENV}"
echo "MULTI<<EOF" >> "$GITHUB_ENV"
echo "NOT=1" >> "$GITHUB_OUTPUT"
echo "not a name" >> "$GITHUB_ENV"
cat file >> "$GITHUB_ENV"
env NOT_WRITTEN=1 tool >> "$GITHUB_ENV"
echo >> "$GITHUB_ENV"
"""
    facts = read(script)
    assert places(facts) == [
        ("A", "for-later-steps", 2),
        ("B", "for-later-steps", 3),
        ("C", "for-later-steps", 3),
        ("MULTI", "for-later-steps", 4),
        ("VERSION", "for-later-steps", 1),
    ]
    assert all(
        place.evidence.reader == shell.READER_PLACE
        and place.evidence.text.endswith("=<for later steps>")
        for place in facts.places
    )


# --- In a scan ------------------------------------------------------------------------------------


def test_a_scan_reads_sh_and_bash_files_and_their_words(tmp_path: Path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "a.sh": "echo $FROM_SH\n",
                "b.bash": "echo $FROM_BASH\n",
                "c.zsh": "echo $NOT_READ\n",
                "d.SH": "echo $UPPER\n",
            },
        )
    )
    assert sorted(e["dst"] for e in edges(document, "reads")) == [
        "env:.:FROM_BASH",
        "env:.:FROM_SH",
    ]


def test_a_name_bound_for_a_repository_whose_only_code_is_a_script_is_compared_with_it(
    tmp_path: Path,
):
    files = {
        "deploy/app.yaml": """\
            apiVersion: apps/v1
            kind: Deployment
            metadata: {name: app}
            spec:
              template:
                spec:
                  containers:
                    - name: app
                      env:
                        - name: USED_BY_THE_SCRIPT
                          valueFrom: {secretKeyRef: {name: s, key: a}}
                        - name: NAMED_NOWHERE
                          valueFrom: {secretKeyRef: {name: s, key: b}}
            """,
        "start.sh": 'exec app --token "$USED_BY_THE_SCRIPT"\n',
    }
    document = scan(write_tree(tmp_path, files))
    assert [g["name"] for g in document["gaps"] if g["kind"] == "bound-not-named"] == [
        "NAMED_NOWHERE"
    ]
    assert [e["src"] for e in edges(document, "bound-to")] == ["env:.:USED_BY_THE_SCRIPT"]


@pytest.mark.parametrize(
    "header", sorted(__import__("keylineage.readers.python", fromlist=["KEY_HEADERS"]).KEY_HEADERS)
)
def test_every_header_the_python_reader_takes_for_a_key_is_one_for_curl(header):
    assert sent(read(f'curl -H "{header}: $K" https://api.example.com/\n')) == [
        ("K", "endpoint:GET:api.example.com/", f"curl -H {header}")
    ]
