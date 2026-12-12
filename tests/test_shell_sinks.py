"""Outbound credential sinks in shell scripts: the branches of each CLI's argument reading that decide whether a key is sent."""

from __future__ import annotations

from test_shell import read, sent, unresolved

from keylineage.readers import shell


def mentions(facts):
    return sorted((edge.dst, edge.name) for edge in facts.edges if edge.kind == "mentions")


def test_curl_header_or_login_built_from_a_command_substitution_sends_only_a_store_read():
    script = 'curl -H "Authorization: Bearer $(cat /run/tok)" https://api.example.com/a\ncurl -H "Authorization: Bearer $(aws secretsmanager get-secret-value --secret-id prod/k --query SecretString --output text)" https://api.example.com/b\ncurl -u "x:$(vault kv get -mount=secret -field=key app/k)" https://api.example.com/c\n'
    facts = read(script)
    assert sent(facts) == [
        ("aws-sm:prod/k", "endpoint:GET:api.example.com/b", "curl -H authorization"),
        ("vault:[secret]app/k#key", "endpoint:GET:api.example.com/c", "curl -u"),
    ]
    assert unresolved(facts) == []


def test_registry_and_twine_logins_with_store_reads_computed_names_and_literals():
    script = 'printenv HOME | docker login ghcr.io -u bot --password-stdin\ndocker login ghcr.io -u bot -p "$(aws secretsmanager get-secret-value --secret-id prod/k --query SecretString --output text)"\ndocker login ghcr.io -u bot -p "$(cat /run/tok)"\ndocker login ghcr.io -u bot -p "${!INDIRECT}"\ndocker login ghcr.io -u bot -p "$MADE_OPAQUE"\nMADE_OPAQUE=$(cat "$F")\ntwine upload -u bot -p hunter2 dist/*\ntwine upload -u bot -p "   " dist/*\ntwine upload --repository-url https://up.example.com/legacy/ -p "$UP_TOK" dist/*\ntwine check dist/*\n'
    facts = read(script)
    assert sent(facts) == [
        ("UP_TOK", "host:up.example.com", "twine upload (-p)"),
        ("aws-sm:prod/k", "host:ghcr.io", "docker login (-p)"),
    ]
    assert unresolved(facts) == [
        (
            1,
            "the key is held in a variable the script makes",
            "docker login (--password-stdin) $HOME",
        ),
        (4, "the key is held in a variable the script makes", "docker login (-p) $INDIRECT"),
        (4, "the name is computed", "${!INDIRECT}"),
        (5, "the key is held in a variable the script makes", "docker login (-p) $MADE_OPAQUE"),
    ]


def test_inline_flag_values_and_cli_subcommands_that_send_nothing():
    script = 'docker login ghcr.io -u bot -p"$INL_TOK"\ndocker login ghcr.io -ubot -p$INL2\nGH_HOST=gh.acme.com\necho "$A" | gh auth login --hostname=$GH_HOST --with-token\necho "$B" | gh auth login --hostname=gh2.acme.com --with-token\ngh auth login --web\nglab auth login --web\nglab mr list\ndocker build .\ndocker login "$UNKNOWN_REG" --password-stdin <<< "$C"\n'
    facts = read(script)
    assert sent(facts) == [
        ("A", "host:gh.acme.com", "gh auth login (--with-token)"),
        ("B", "host:gh2.acme.com", "gh auth login (--with-token)"),
        ("C", "provider:docker", "docker login (--password-stdin)"),
        ("INL2", "host:ghcr.io", "docker login (-p)"),
        ("INL_TOK", "host:ghcr.io", "docker login (-p)"),
    ]
    assert unresolved(facts) == []


def test_vault_cargo_and_npm_logins_send_only_for_the_forms_that_carry_a_key():
    script = 'vault login -method=userpass username=bob\nvault login -method=aws\necho "$VT" | vault login\nvault login role=x\nvault status\nvault login\ncargo login "$CT"\ncargo login --quiet\ncargo build --release\ncargo publish\necho "$CT2" | cargo login\nnpm config set "//registry.npmjs.org/:_authToken=$NT"\nnpm config set "//registry.npmjs.org/:_authToken=literal123"\nnpm config set foo bar baz\nnpm config set foo=bar\nnpm config set //reg.acme.com/:_authToken "$NT2"\nnpm install\nnpm config set\nnpm config set //reg.acme.com/:_authToken\n'
    facts = read(script)
    assert sent(facts) == [
        ("CT", "provider:crates-io", "cargo login (token)"),
        ("CT2", "provider:crates-io", "cargo login (stdin)"),
        ("NT", "host:registry.npmjs.org", "npm config set (_authToken)"),
        ("NT2", "host:reg.acme.com", "npm config set (_authToken)"),
        ("VT", "provider:hashicorp-vault", "vault login (stdin)"),
    ]
    assert unresolved(facts) == []


def test_kubectl_and_mysql_send_a_key_only_when_one_is_given():
    script = 'kubectl get pods\nkubectl --server https://k.acme.com get pods\nmysql -p"$MP" -h db.acme.com\nmysql -p$MP2 -h db.acme.com\nmysql -h db.acme.com --password="$MP3"\nmysql --password "$MP4" --host=db2.acme.com\nmysql -pliteral -h db.acme.com\nmysql -p\n'
    facts = read(script)
    assert sent(facts) == [
        ("MP", "host:db.acme.com", "mysql (-p)"),
        ("MP2", "host:db.acme.com", "mysql (-p)"),
        ("MP3", "host:db.acme.com", "mysql (--password)"),
        ("MP4", "host:db2.acme.com", "mysql (--password)"),
    ]
    assert unresolved(facts) == []


def test_wget_keys_methods_and_urls_it_cannot_follow():
    script = 'wget --header="Authorization: Bearer $W1" --method=PUT https://a.example.com/1\nwget --header="Authorization: Bearer $W2" --post-file=x https://a.example.com/2\nwget --header="Authorization: Bearer $W3" -O- https://a.example.com/3\nwget --header="Authorization: Bearer $W4" "$URL"\nwget --header="Authorization: Bearer $W5" https://a.example.com/5 https://a.example.com/6\nwget --header="Authorization: Bearer $W6"\nwget --header="Authorization: Bearer $W7" https://a.example.com/7 \nwget --header="$HDR" https://a.example.com/8\nwget --header="X-Plain: 1" https://a.example.com/9\nwget --user=bob https://a.example.com/10\nwget --header "Authorization: Bearer $W11" --method POST ftp://x\nwget --header="Authorization: Bearer" https://a.example.com/12\nHDR="Authorization: Bearer $HDRTOK"\n'
    facts = read(script)
    assert sent(facts) == [
        ("HDRTOK", "endpoint:GET:a.example.com/8", "wget --header authorization"),
        ("W1", "endpoint:PUT:a.example.com/1", "wget --header authorization"),
        ("W2", "endpoint:POST:a.example.com/2", "wget --header authorization"),
        ("W3", "endpoint:GET:a.example.com/3", "wget --header authorization"),
        ("W7", "endpoint:GET:a.example.com/7", "wget --header authorization"),
    ]
    assert unresolved(facts) == [
        (4, "the URL is computed", "wget --header authorization ..."),
        (5, "more than one URL is written", "wget --header authorization ..."),
        (6, "no URL is written", "wget --header authorization ..."),
        (11, "no URL is written", "wget --header authorization ..."),
    ]


def test_httpie_keys_methods_and_urls_it_cannot_follow():
    script = 'http --auth "u:$H1" https://a.example.com/1\nhttp POST "$URL" "Authorization:Bearer $H2"\nhttp POST https://a.example.com/3 https://a.example.com/4 "Authorization:Bearer $H3"\nhttp https://a.example.com/5 x-api-key:$H4\nhttp https://a.example.com/6 "Authorization:Bearer $H5" k:=1 q==2 f=3\nhttp https://a.example.com/7 -v "Authorization:Bearer $H6" X-Other:foo\nhttp https://a.example.com/8 "$HDRV" \nhttp -a "u:$H7"\nhttp https://a.example.com/9 name=foo -a "u:$H8"\nhttp https://a.example.com/10 "Authorization:=" "A=b:c" -a "u:$H9"\nhttp GET -a "u:$H10"\nHDRV="Authorization: Bearer $HDRTOK"\n'
    facts = read(script)
    assert sent(facts) == [
        ("H1", "endpoint:GET:a.example.com/1", "http --auth"),
        ("H3", "endpoint:POST:a.example.com/3", "http header authorization"),
        ("H4", "endpoint:GET:a.example.com/5", "http header x-api-key"),
        ("H5", "endpoint:POST:a.example.com/6", "http header authorization"),
        ("H6", "endpoint:GET:a.example.com/7", "http header authorization"),
        ("H8", "endpoint:POST:a.example.com/9", "http -a"),
        ("H9", "endpoint:POST:a.example.com/10", "http -a"),
        ("HDRTOK", "endpoint:GET:a.example.com/8", "http header authorization"),
    ]
    assert unresolved(facts) == [
        (2, "the URL is computed", "http header authorization ..."),
        (8, "no URL is written", "http -a ..."),
        (11, "no URL is written", "http -a ..."),
    ]


def test_credentials_in_url_userinfo_resolve_hosts_and_skip_what_is_not_one():
    script = 'U1="gopher://u:p@h"\ngit clone "$U1"\ngit clone "gopher://u:$G1@h/x"\ngit -C dir clone "https://u:$P1@github.com/o/r.git"\ngit clone "ftp://u:$P2@github.com/o/r.git"\ngit clone "https://github.com/o/r.git?x=@y"\ngit clone "https://@github.com/o/r"\nHOST=github.com\ngit clone "https://u:$P3@$HOST/o/r"\ngit clone "https://u:$P4@$NOHOST/o/r"\ngit clone "https://u:$P5@/o/r"\ngit clone "https://u:${!P6}@github.com/o/r"\ngit clone "https://u:$(cat tok)@github.com/o/r"\ngit clone "https://user:@github.com/o/r"\ngit clone "https://:$P7@github.com/o/r"\nOPAQUE=$(cat "$F")\ngit clone "https://u:$OPAQUE@github.com/o/r"\ngit clone "https://u:literal@github.com/o/r"\ngit clone "https://$P8@github.com/o/r"\n'
    facts = read(script)
    assert sent(facts) == [
        ("P1", "host:github.com", "git (url)"),
        ("P2", "host:github.com", "git clone (url)"),
        ("P3", "host:github.com", "git clone (url)"),
        ("P7", "host:github.com", "git clone (url)"),
        ("P8", "host:github.com", "git clone (url)"),
    ]
    assert unresolved(facts) == [
        (12, "the key is held in a variable the script makes", "git clone (url) $P6"),
        (12, "the name is computed", "${!P6}"),
        (17, "the key is held in a variable the script makes", "git clone (url) $OPAQUE"),
    ]


def test_a_substitution_of_echo_or_printf_passes_on_the_variables_it_prints_whatever_its_flags():
    script = 'A=$(echo -n "$S1")\nB=$(echo -- "$S2")\nC=$(echo -x "$S3")\nD=$(printf \'%s\' "$S4")\nE=$(printf "$S5")\nF=$(printf -- \'%s\' "$S5B")\ncurl -H "Authorization: $A" https://api.example.com/a\ncurl -H "Authorization: $B" https://api.example.com/b\ncurl -H "Authorization: $C" https://api.example.com/c\ncurl -H "Authorization: $D" https://api.example.com/d\ncurl -H "Authorization: $E" https://api.example.com/e\ncurl -H "Authorization: $F" https://api.example.com/f\n'
    facts = read(script)
    assert sent(facts) == [
        ("S1", "endpoint:GET:api.example.com/a", "curl -H authorization"),
        ("S2", "endpoint:GET:api.example.com/b", "curl -H authorization"),
        ("S3", "endpoint:GET:api.example.com/c", "curl -H authorization"),
        ("S4", "endpoint:GET:api.example.com/d", "curl -H authorization"),
        ("S5", "endpoint:GET:api.example.com/e", "curl -H authorization"),
        ("S5B", "endpoint:GET:api.example.com/f", "curl -H authorization"),
    ]
    assert unresolved(facts) == []


def test_a_substitution_passes_on_a_variable_only_when_it_copies_one():
    script = 'P=$(printenv HOME)\nQ=$(printenv A B)\nR=$(printenv 1bad)\nS=$(cat <<< "$S_IN")\nT=$(cat < "$T_FILE")\nU=$(tr a b <<< "$U_IN")\nV=$(date)\nW=$(a && b)\nX=$(aws secretsmanager get-secret-value --secret-id "$ID")\nY=$(jq -r .x <<< "$HOME")\nZ=$(echo "$Z")\nZ2=1\nZ2=$(echo "$Z2" "$HOME" "${!ZI}" "$ZE" "$ZE")\nG=$(>out >x)\ncurl -H "Authorization: $P" https://api.example.com/p\ncurl -H "Authorization: $Q" https://api.example.com/q\ncurl -H "Authorization: $R" https://api.example.com/r\ncurl -H "Authorization: $S" https://api.example.com/s\ncurl -H "Authorization: $T" https://api.example.com/t\ncurl -H "Authorization: $U" https://api.example.com/u\ncurl -H "Authorization: $V" https://api.example.com/v\ncurl -H "Authorization: $W" https://api.example.com/w\ncurl -H "Authorization: $X" https://api.example.com/x\ncurl -H "Authorization: $Y" https://api.example.com/y\ncurl -H "Authorization: $Z" https://api.example.com/z\n'
    facts = read(script)
    assert sent(facts) == [
        ("S_IN", "endpoint:GET:api.example.com/s", "curl -H authorization"),
        ("U_IN", "endpoint:GET:api.example.com/u", "curl -H authorization"),
        ("Z", "endpoint:GET:api.example.com/z", "curl -H authorization"),
    ]
    assert unresolved(facts) == [
        (9, "the secret id is computed", 'aws secretsmanager get-secret-value --secret-id "$ID"'),
        (13, "the name is computed", "${!ZI}"),
        (15, "the key is held in a variable the script makes", "curl -H authorization $P"),
        (16, "the key is held in a variable the script makes", "curl -H authorization $Q"),
        (17, "the key is held in a variable the script makes", "curl -H authorization $R"),
        (19, "the key is held in a variable the script makes", "curl -H authorization $T"),
        (21, "the key is held in a variable the script makes", "curl -H authorization $V"),
        (22, "the key is held in a variable the script makes", "curl -H authorization $W"),
        (23, "the key is held in a variable the script makes", "curl -H authorization $X"),
        (24, "the key is held in a variable the script makes", "curl -H authorization $Y"),
    ]


def test_a_key_is_followed_through_copies_to_a_bounded_depth_and_each_source_is_sent_once():
    script = 'V0="$ROOT"\nV1="$V0"\nV2="$V1"\nV3="$V2"\nV4="$V3"\nV5="$V4"\nV6="$V5"\nV7="$V6"\nV8="$V7"\ncurl -H "Authorization: $V8" https://api.example.com/deep\nD1="$ROOT2"\nA="$D1"\nB="$D1"\nDX="$A$B"\ncurl -H "Authorization: $DX" https://api.example.com/diamond\nS1=$(aws secretsmanager get-secret-value --secret-id same)\nS2=$(aws secretsmanager get-secret-value --secret-id same)\nSX="$S1$S2"\ncurl -H "Authorization: $SX" https://api.example.com/dupstore\nC1="$ROOT3"\nC2="$ROOT3"\nCX="$C1$C2"\ncurl -H "Authorization: $CX" https://api.example.com/dupenv\n'
    facts = read(script)
    assert sent(facts) == [
        ("ROOT2", "endpoint:GET:api.example.com/diamond", "curl -H authorization"),
        ("ROOT3", "endpoint:GET:api.example.com/dupenv", "curl -H authorization"),
        ("aws-sm:same", "endpoint:GET:api.example.com/dupstore", "curl -H authorization"),
    ]
    assert unresolved(facts) == [
        (10, "the key is held in a variable the script makes", "curl -H authorization $V8")
    ]


def test_an_export_mentions_each_store_entry_behind_it_once_and_through_a_bounded_chain():
    script = 'W0=$(aws secretsmanager get-secret-value --secret-id deep)\nW1="$W0"\nW2="$W1"\nW3="$W2"\nW4="$W3"\nW5="$W4"\nW6="$W5"\nW7="$W6"\nW8="$W7"\nexport W8\nexport W7\nT1=$(aws secretsmanager get-secret-value --secret-id same)\nT2=$(aws secretsmanager get-secret-value --secret-id same)\nT3="$T1"\nexport TT="$T1$T2"\nexport TU="$T3$T1"\nexport TV="${!T1}"\nexport TW="$(aws secretsmanager get-secret-value --secret-id same)$(aws secretsmanager get-secret-value --secret-id same)"\nexport TX="$(aws secretsmanager get-secret-value --secret-id a; echo b)"\nexport TY=$(aws secretsmanager get-secret-value --secret-id y 2>/dev/null)\nexport TZ=$(aws secretsmanager get-secret-value --secret-id z | jq -r .x)\nT4="$T1$T2"\nT5="$T1$T3"\nT6="$ROOT9$T1"\nexport TT4="$T4"\nexport TT5="$T5"\nexport TT6="$T6"\nexport T4\nexport AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nexport TQ=$(aws secretsmanager get-secret-value --secret-id q && echo)\nexport tr_lower\nexport TNOVAL\nexport TPLAIN\nexport XR=$(>out >x)\n'
    facts = read(script)
    assert sent(facts) == []
    assert unresolved(facts) == [(17, "the name is computed", "${!T1}")]
    assert mentions(facts) == [
        ("aws-sm:same", "T4"),
        ("aws-sm:same", "TT"),
        ("aws-sm:same", "TT4"),
        ("aws-sm:same", "TT5"),
        ("aws-sm:same", "TT6"),
        ("aws-sm:same", "TU"),
        ("aws-sm:same", "TW"),
        ("aws-sm:y", "TY"),
        ("aws-sm:z", "TZ"),
    ]


def test_printf_v_and_read_bind_what_they_are_given_and_a_name_set_twice_is_not_a_literal():
    script = 'U1="ssh://u:p@h"\nU2="https://u:p@h"\nA=$(echo "$A")\nprintf -v 1bad \'%s\' "$X1"\nprintf -v PV \'%s\' "$PV"\nprintf -v PW \'%s\' "$HOME"\nprintf -v PX \'%s\' "$(aws secretsmanager get-secret-value --secret-id pvx)"\naws secretsmanager get-secret-value --secret-id rd | read -r RD\nprintenv PE_TOK | read -r RE\nread -r RF <<< "$RF_IN"\nread -r RG <<< "$RG"\nread -r RH <<< "$HOME"\nL=a\nL=b\nM=a\nM=a\nN=$X\nN=a\ncurl -H "Authorization: $PV$PW$PX$RD$RE$RF$RG$RH$L$M$N" https://api.example.com/z\n'
    facts = read(script)
    assert sent(facts) == [
        ("PE_TOK", "endpoint:GET:api.example.com/z", "curl -H authorization"),
        ("RF_IN", "endpoint:GET:api.example.com/z", "curl -H authorization"),
        ("X", "endpoint:GET:api.example.com/z", "curl -H authorization"),
        ("aws-sm:pvx", "endpoint:GET:api.example.com/z", "curl -H authorization"),
        ("aws-sm:rd", "endpoint:GET:api.example.com/z", "curl -H authorization"),
    ]
    assert unresolved(facts) == [
        (19, "the key is held in a variable the script makes", "curl -H authorization $L"),
        (19, "the key is held in a variable the script makes", "curl -H authorization $M"),
        (19, "the key is held in a variable the script makes", "curl -H authorization $PV"),
        (19, "the key is held in a variable the script makes", "curl -H authorization $PW"),
        (19, "the key is held in a variable the script makes", "curl -H authorization $RG"),
        (19, "the key is held in a variable the script makes", "curl -H authorization $RH"),
    ]


def test_stdin_of_a_login_is_followed_back_through_the_pipe_that_feeds_it():
    script = 'docker login a.example.com --password-stdin < tok.txt\necho "$T1" 2>/dev/null | docker login b.example.com --password-stdin\n(echo "$T2") | docker login c.example.com --password-stdin\necho -- "$T3" | docker login d.example.com --password-stdin\necho -x "$T4" | docker login e.example.com --password-stdin\ncat <<< "$T5" | docker login f.example.com --password-stdin\ncat | cat | docker login g.example.com --password-stdin\ncat tok.txt | docker login h.example.com --password-stdin\nprintenv | docker login i.example.com --password-stdin\nprintenv HOME | docker login j.example.com --password-stdin\nfrobnicate | docker login k.example.com --password-stdin\nbase64 -d | docker login l.example.com --password-stdin\ncat <<< "$T6" 2>/dev/null | docker login m.example.com --password-stdin\naws secretsmanager list-secrets | docker login n.example.com --password-stdin\necho "$T7" | base64 | docker login o.example.com --password-stdin\n'
    facts = read(script)
    assert sent(facts) == [
        ("T1", "host:b.example.com", "docker login (--password-stdin)"),
        ("T3", "host:d.example.com", "docker login (--password-stdin)"),
        ("T4", "host:e.example.com", "docker login (--password-stdin)"),
        ("T5", "host:f.example.com", "docker login (--password-stdin)"),
        ("T7", "host:o.example.com", "docker login (--password-stdin)"),
    ]
    assert unresolved(facts) == [
        (
            10,
            "the key is held in a variable the script makes",
            "docker login (--password-stdin) $HOME",
        )
    ]


def test_url_userinfo_and_httpie_items_that_hold_no_key_send_nothing():
    script = 'git clone "https://u:$1@github.com/o/r"\ngit clone "https://u:$*@github.com/o/r"\ngit clone "https://user:@github.com/o/r"\ngit clone "https://u:p$(cat t)@github.com/o/r"\nhttp https://a.example.com/10 "Authorization:=" "A=b:c"\nhttp -a "u:literal" https://a.example.com/11\nhttp -a "u:literal" -a "$X" https://a.example.com/11\nhttp https://a.example.com/12 "Authorization:"\nhttp https://a.example.com/13 x-trace:abc\n'
    facts = read(script)
    assert sent(facts) == [("X", "endpoint:GET:a.example.com/11", "http -a")]
    assert unresolved(facts) == []


def test_an_expansion_nested_deeper_than_the_bound_is_followed_only_to_the_bound(monkeypatch):
    monkeypatch.setattr(shell, "MAX_DEPTH", 3)
    script = """\
NESTED="${A:-${B:-${C:-${D:-${E:-$(cat t)}}}}}"
curl -H "Authorization: ${A:-${B:-${C:-${D:-${E:-$(cat t)}}}}}" https://api.example.com/a
docker login ghcr.io -u bot -p "${F:-${G:-${H:-${I:-${J:-$(cat t)}}}}}"
"""
    facts = read(script)
    assert sent(facts) == [
        ("A", "endpoint:GET:api.example.com/a", "curl -H authorization"),
        ("B", "endpoint:GET:api.example.com/a", "curl -H authorization"),
        ("C", "endpoint:GET:api.example.com/a", "curl -H authorization"),
        ("F", "host:ghcr.io", "docker login (-p)"),
        ("G", "host:ghcr.io", "docker login (-p)"),
        ("H", "host:ghcr.io", "docker login (-p)"),
    ]
    assert unresolved(facts) == []


def test_a_positional_or_array_parameter_in_a_credential_position_is_unresolved_not_a_literal():
    script = (
        'curl -H "Authorization: Bearer $1" https://api.example.com/fn\n'
        'docker login ghcr.io -u x -p "$1"\n'
        'mysql -p"$2" -h db.example.com\n'
        'curl -u "admin:${PASSWORDS[0]}" https://api.example.com/arr\n'
        'curl -H "X-Api-Key: $*" https://api.example.com/star\n'
    )
    facts = read(script)
    assert not [edge for edge in facts.edges if edge.kind == "value-in-code"]
    assert sent(facts) == []
    assert unresolved(facts) == [
        (1, "the key is held in a variable the script makes", "curl -H authorization $1"),
        (2, "the key is held in a variable the script makes", "docker login (-p) $1"),
        (3, "the key is held in a variable the script makes", "mysql (-p) $2"),
        (4, "the key is held in a variable the script makes", "curl -u ${PASSWORDS[0]}"),
        (5, "the key is held in a variable the script makes", "curl -H x-api-key $*"),
    ]


def test_a_credential_written_into_a_url_path_never_reaches_an_endpoint_id():
    # Planted, fake values shaped as keys, sent by curl, wget and httpie: the endpoint keeps its
    # shape and each value is put as `{}`, in its id and in the evidence alike.
    script = (
        'curl -H "Authorization: Bearer $C_TOK" "https://api.example.com/hooks/PLANTEDa1B2c3D4e5F6g7H8/xoxb-0000PLANTED-0000PLANTED?key=abc"\n'
        'wget --header "Authorization: Bearer $W_TOK" https://api.telegram.org/bot123456789:AAPLANTEDPLANTEDPLANTEDPLANTED0000/sendMessage\n'
        # Split, so that the file holds no whole webhook URL for a secret scanner to stop.
        + "http POST https://hooks.slack."
        + "com/services/T0PLANTED0/B0PLANTED0/"
        + 'PLANTEDslackhooksecretxx "Authorization:Bearer $H_TOK"\n'
    )
    facts = read(script)
    assert sent(facts) == [
        ("C_TOK", "endpoint:GET:api.example.com/hooks/{}/{}", "curl -H authorization"),
        (
            "H_TOK",
            "endpoint:POST:hooks.slack.com/services/T0PLANTED0/B0PLANTED0/{}",
            "http header authorization",
        ),
        ("W_TOK", "endpoint:GET:api.telegram.org/{}/sendMessage", "wget --header authorization"),
    ]
    told = repr(facts.edges) + repr(facts.nodes) + repr(facts.unresolved)
    assert "PLANTEDa1B2" not in told and "AAPLANTED" not in told and "PLANTEDslack" not in told
