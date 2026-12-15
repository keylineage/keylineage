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
    edge, on = sorted(facts.edges, key=lambda e: e.kind, reverse=True)
    assert (on.src, on.dst, on.kind) == (
        "endpoint:GET:api.example.com/",
        "host:api.example.com",
        "on",
    )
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


# --- Outbound CLI sinks: docker login, registry logins, CLI auth, wget, HTTPie, URL creds ----------


def test_docker_and_registry_logins_via_pipe_redirect_and_flags():
    script = """\
echo "$GHCR_TOKEN" | docker login ghcr.io -u "$DOCKER_USER" --password-stdin
echo -n "$HUB_TOKEN" | docker login --username bot --password-stdin
printf '%s' "$PRIV_TOKEN" | docker login https://registry.example.com:5000 -u bot --password-stdin
docker login gcr.io -u _json_key --password-stdin <<< "$GCR_TOKEN"
docker login quay.io -u bot --password-stdin <<EOF
$QUAY_TOKEN
EOF
cat <<< "$CAT_TOKEN" | docker --config /tmp/d login ghcr.io --password-stdin
echo "$TRIM_TOKEN" | tr -d '\\n' | podman login registry.internal.com --password-stdin
printenv HELM_TOKEN | helm registry login oci.example.com -u bot --password-stdin
docker login -u bot -p "$FLAG_TOKEN" mcr.microsoft.com
docker login -u bot --password="$EQ_TOKEN" docker.pkg.github.com
echo "$CRANE_TOKEN" | crane auth login ghcr.io -u bot --password-stdin
echo "$ORAS_TOKEN" | oras login ghcr.io -u bot --password-stdin
aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin 123456789012.dkr.ecr.us-east-1.amazonaws.com
echo "   " | docker login ghcr.io --password-stdin
"""
    facts = read(script)
    assert sent(facts) == [
        ("CAT_TOKEN", "host:ghcr.io", "docker login (--password-stdin)"),
        ("CRANE_TOKEN", "host:ghcr.io", "crane auth login (--password-stdin)"),
        ("EQ_TOKEN", "host:docker.pkg.github.com", "docker login (--password)"),
        ("FLAG_TOKEN", "host:mcr.microsoft.com", "docker login (-p)"),
        ("GCR_TOKEN", "host:gcr.io", "docker login (--password-stdin)"),
        ("GHCR_TOKEN", "host:ghcr.io", "docker login (--password-stdin)"),
        ("HELM_TOKEN", "host:oci.example.com", "helm registry login (--password-stdin)"),
        ("HUB_TOKEN", "provider:docker", "docker login (--password-stdin)"),
        ("ORAS_TOKEN", "host:ghcr.io", "oras login (--password-stdin)"),
        ("PRIV_TOKEN", "host:registry.example.com:5000", "docker login (--password-stdin)"),
        ("QUAY_TOKEN", "host:quay.io", "docker login (--password-stdin)"),
        ("TRIM_TOKEN", "host:registry.internal.com", "podman login (--password-stdin)"),
    ]
    assert [e for e in facts.edges if e.kind == "value-in-code"] == []
    assert unresolved(facts) == []


def test_docker_login_literal_password_is_value_in_code_and_never_leaks_value():
    facts = read('echo "hunter2" | docker login ghcr.io -u bot --password-stdin\n')
    in_code = [e for e in facts.edges if e.kind == "value-in-code"]
    assert [(e.src, e.dst) for e in in_code] == [("file:run.sh", "host:ghcr.io")]
    assert "hunter2" not in str(facts.edges)


def test_local_variable_aliases_constant_hosts_and_store_reads_trace_to_sinks():
    script = """\
REGISTRY="ghcr.io"
TOKEN="$DOCKER_TOKEN"
echo "$TOKEN" | docker login "$REGISTRY" -u bot --password-stdin

STORE_TOK=$(aws secretsmanager get-secret-value --secret-id prod/ghcr --query SecretString --output text)
echo "$STORE_TOK" | docker login ghcr.io -u bot --password-stdin

aws secretsmanager get-secret-value --secret-id prod/direct --query SecretString --output text | docker login quay.io -u bot --password-stdin

API_URL="https://api.example.com/v1/deploy"
AUTH="Bearer $DEPLOY_TOKEN"
curl -H "Authorization: $AUTH" -X POST "$API_URL"

OPAQUE=$(cat "$SECRET_FILE")
echo "$OPAQUE" | docker login ghcr.io -u bot --password-stdin
"""
    facts = read(script)
    assert sent(facts) == [
        ("DEPLOY_TOKEN", "endpoint:POST:api.example.com/v1/deploy", "curl -H authorization"),
        ("DOCKER_TOKEN", "host:ghcr.io", "docker login (--password-stdin)"),
        ("aws-sm:prod/direct", "host:quay.io", "docker login (--password-stdin)"),
        ("aws-sm:prod/ghcr", "host:ghcr.io", "docker login (--password-stdin)"),
    ]
    assert unresolved(facts) == [
        (
            15,
            "the key is held in a variable the script makes",
            "docker login (--password-stdin) $OPAQUE",
        )
    ]


def test_cli_auth_sinks_send_tokens_to_expected_hosts_and_providers():
    script = """\
echo "$GH_TOKEN" | gh auth login --with-token
echo "$GHE_TOKEN" | gh auth login --hostname github.acme.com --with-token
echo "$GL_TOKEN" | glab auth login --stdin --hostname gitlab.acme.com
glab auth login -t "$GL_FLAG_TOKEN"
echo "$VAULT_TOK" | vault login -
vault login -address=https://vault.acme.com "$VAULT_POS_TOK"
echo "$CARGO_TOK" | cargo login
twine upload -u __token__ -p "$PYPI_TOKEN" dist/*
npm config set //registry.npmjs.org/:_authToken "$NPM_TOKEN"
az login --service-principal -u "$APP_ID" -p "$AZ_SECRET" --tenant "$TENANT"
az acr login --name MyRegistry -u "$USER" -p "$ACR_PASS"
kubectl --server https://k8s.acme.com --token "$KUBE_TOKEN" get pods
redis-cli -h redis.acme.com -a "$REDIS_PASS" ping
mysql -h db.acme.com -u root -p"$DB_PASS" -e "SELECT 1"
"""
    facts = read(script)
    assert sent(facts) == [
        ("ACR_PASS", "host:myregistry.azurecr.io", "az acr login (-p)"),
        ("AZ_SECRET", "provider:azure-entra", "az login (-p)"),
        ("CARGO_TOK", "provider:crates-io", "cargo login (stdin)"),
        ("DB_PASS", "host:db.acme.com", "mysql (-p)"),
        ("GHE_TOKEN", "host:github.acme.com", "gh auth login (--with-token)"),
        ("GH_TOKEN", "provider:github", "gh auth login (--with-token)"),
        ("GL_FLAG_TOKEN", "provider:gitlab", "glab auth login (-t)"),
        ("GL_TOKEN", "host:gitlab.acme.com", "glab auth login (--stdin)"),
        ("KUBE_TOKEN", "host:k8s.acme.com", "kubectl (--token)"),
        ("NPM_TOKEN", "host:registry.npmjs.org", "npm config set (_authToken)"),
        ("PYPI_TOKEN", "provider:pypi", "twine upload (-p)"),
        ("REDIS_PASS", "host:redis.acme.com", "redis-cli (-a)"),
        ("VAULT_POS_TOK", "host:vault.acme.com", "vault login (token)"),
        ("VAULT_TOK", "provider:hashicorp-vault", "vault login (stdin)"),
    ]


def test_wget_and_httpie_send_keys_to_endpoints():
    script = """\
wget --header="Authorization: Bearer $WGET_TOK" https://api.example.com/v1/data
wget --http-password="$WGET_PASS" --post-data="a=1" https://api.example.com/v1/submit
http POST https://api.example.com/v1/items "Authorization:Bearer $HTTP_TOK" name=foo
https -a "user:$HTTPIE_PASS" https://api.example.com/v1/auth
"""
    facts = read(script)
    assert sent(facts) == [
        ("HTTPIE_PASS", "endpoint:GET:api.example.com/v1/auth", "https -a"),
        ("HTTP_TOK", "endpoint:POST:api.example.com/v1/items", "http header authorization"),
        ("WGET_PASS", "endpoint:POST:api.example.com/v1/submit", "wget --http-password"),
        ("WGET_TOK", "endpoint:GET:api.example.com/v1/data", "wget --header authorization"),
    ]


def test_wget_user_name_is_not_a_key():
    script = """\
wget --user=u --password="$WP" https://dl.example.com/f
wget --http-user=u --http-password="$WHP" https://dl.example.com/g
wget --user="$WGET_USER" https://dl.example.com/h
"""
    facts = read(script)
    assert sent(facts) == [
        ("WHP", "endpoint:GET:dl.example.com/g", "wget --http-password"),
        ("WP", "endpoint:GET:dl.example.com/f", "wget --password"),
    ]
    assert not facts.unresolved


def test_url_embedded_credentials_in_git_and_db_commands():
    script = """\
git clone "https://x-access-token:${GITHUB_TOKEN}@github.com/org/repo.git"
git push "https://${GIT_USER}:${GIT_PASS}@gitlab.acme.com/org/repo.git"
psql "postgres://app:${DB_PASS}@db.acme.com:5432/prod"
git clone "https://user:supersecret@github.com/org/private.git"
"""
    facts = read(script)
    assert sent(facts) == [
        ("DB_PASS", "host:db.acme.com:5432", "psql (url)"),
        ("GITHUB_TOKEN", "host:github.com", "git clone (url)"),
        ("GIT_PASS", "host:gitlab.acme.com", "git push (url)"),
    ]
    in_code = [e for e in facts.edges if e.kind == "value-in-code"]
    assert [(e.src, e.dst) for e in in_code] == [("file:run.sh", "host:github.com")]
    assert "supersecret" not in str(facts.edges)


def test_workflow_step_piping_token_to_docker_links_full_lineage_and_secret_classification(
    tmp_path: Path,
):
    workflow = """\
on: push
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - env:
          GHCR_TOKEN: ${{ secrets.GHCR_TOKEN }}
          DOCKER_USER: ${{ vars.DOCKER_USER }}
        run: echo "$GHCR_TOKEN" | docker login ghcr.io -u "$DOCKER_USER" --password-stdin
"""
    document = scan(write_tree(tmp_path, {".github/workflows/publish.yml": workflow}))
    sent_edges = [
        (e["src"], e["dst"], (e.get("attrs") or {}).get("through"))
        for e in edges(document, "sent-to")
    ]
    assert ("env:.:GHCR_TOKEN", "host:ghcr.io", "docker login (--password-stdin)") in sent_edges
    nodes = {n["id"]: n for n in document["nodes"]}
    assert (nodes["env:.:GHCR_TOKEN"].get("attrs") or {}).get("non_secret") != "yes"
    assert (nodes["env:.:DOCKER_USER"].get("attrs") or {}).get("non_secret") == "yes"


def test_secret_ingested_transformed_and_assigned_to_variables_traces_to_sinks():
    script = """\
RAW_SM=$(aws secretsmanager get-secret-value --secret-id prod/api --query SecretString --output text 2>/dev/null | jq -r .token)
echo "$RAW_SM" | docker login ghcr.io -u bot --password-stdin

SECRET_JSON=$(aws secretsmanager get-secret-value --secret-id prod/db --query SecretString --output text)
DB_PASS=$(echo "$SECRET_JSON" | jq -r .password)
DB_PASS_2=$(jq -r .password <<< "$SECRET_JSON")
PGPASSWORD="$DB_PASS" psql -h pg.acme.com
MYSQL_PWD="$DB_PASS_2" mysql -h mysql.acme.com

DECODED=$(echo "$B64_TOKEN" | base64 -d)
echo "$DECODED" | docker login quay.io -u bot --password-stdin

FROM_PE=$(printenv PE_TOKEN)
echo "$FROM_PE" | gh auth login --with-token

printf -v PRINTF_TOK '%s' "$PF_SECRET"
echo "$PRINTF_TOK" | docker login gcr.io -u bot --password-stdin

read -r READ_TOK <<< "$READ_SECRET"
echo "$READ_TOK" | docker login registry.acme.com -u bot --password-stdin

AUTH_HEADER="Authorization: Bearer $API_TOKEN"
curl -H "$AUTH_HEADER" https://api.example.com/v1/items
wget --header="$AUTH_HEADER" https://api.example.com/v1/wget
http GET https://api.example.com/v1/httpie "$AUTH_HEADER"

REPO_URL="https://x-access-token:${GIT_TOKEN}@github.com/org/repo.git"
git clone "$REPO_URL"

GH_TOKEN="$MY_GH_TOK" gh release create v1.0
REDISCLI_AUTH="$R_PASS" redis-cli -h redis.acme.com ping
"""
    facts = read(script)
    assert sent(facts) == [
        ("API_TOKEN", "endpoint:GET:api.example.com/v1/httpie", "http header authorization"),
        ("API_TOKEN", "endpoint:GET:api.example.com/v1/items", "curl -H authorization"),
        ("API_TOKEN", "endpoint:GET:api.example.com/v1/wget", "wget --header authorization"),
        ("B64_TOKEN", "host:quay.io", "docker login (--password-stdin)"),
        ("GIT_TOKEN", "host:github.com", "git clone (url)"),
        ("MY_GH_TOK", "provider:github", "gh (GH_TOKEN)"),
        ("PE_TOKEN", "provider:github", "gh auth login (--with-token)"),
        ("PF_SECRET", "host:gcr.io", "docker login (--password-stdin)"),
        ("READ_SECRET", "host:registry.acme.com", "docker login (--password-stdin)"),
        ("R_PASS", "host:redis.acme.com", "redis-cli (REDISCLI_AUTH)"),
        ("aws-sm:prod/api", "host:ghcr.io", "docker login (--password-stdin)"),
        ("aws-sm:prod/db", "host:mysql.acme.com", "mysql (MYSQL_PWD)"),
        ("aws-sm:prod/db", "host:pg.acme.com", "psql (PGPASSWORD)"),
    ]


def test_store_read_assigned_to_variable_propagates_through_export_and_github_env(tmp_path: Path):
    files = {
        "bootstrap.sh": """\
SECRET_JSON=$(aws secretsmanager get-secret-value --secret-id prod/openai --query SecretString --output text)
PARSED=$(echo "$SECRET_JSON" | jq -r .api_key)
export OPENAI_API_KEY="$PARSED"

STRIPE_KEY=$(vault kv get -mount=secret -field=key app/stripe)
export STRIPE_KEY

GH_TOK=$(gcloud secrets versions access latest --secret=gh-tok --project=my-proj)
echo "GITHUB_API_TOKEN=$GH_TOK" >> "$GITHUB_ENV"
""",
        "app.py": """\
import os
os.environ["OPENAI_API_KEY"]
os.environ["STRIPE_KEY"]
os.environ["GITHUB_API_TOKEN"]
""",
    }
    document = scan(write_tree(tmp_path, files))
    assert sorted((e["src"], e["dst"]) for e in edges(document, "bound-to")) == [
        ("env:.:GITHUB_API_TOKEN", "gcp-sm:my-proj/gh-tok"),
        ("env:.:OPENAI_API_KEY", "aws-sm:prod/openai"),
        ("env:.:STRIPE_KEY", "vault:[secret]app/stripe#key"),
    ]
