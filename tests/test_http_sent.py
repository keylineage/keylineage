"""Where a key an HTTP call carries goes, as the Go, Rust and Java readers record it (`readers/http_sent.py`)."""

from __future__ import annotations

from conftest import edges, write_tree
from test_invariants import check

from keylineage.model import Facts
from keylineage.readers.http_sent import OTHER, held, send, url_of
from keylineage.scan import scan

WHERE = ("app/main.go", ".", 7, "test.key-sent")
SECRET = "sk_live_0123456789abcdef"


def recorded(facts: Facts) -> list[tuple[str, str, str, dict, list[str]]]:
    return sorted(
        (
            edge.kind,
            edge.src,
            edge.dst,
            dict(edge.attrs),
            sorted(f"{e.line}:{e.text}" for e in evidence),
        )
        for edge, evidence in facts.edges.items()
    )


def gaps(facts: Facts) -> list[tuple[int, str, str]]:
    return sorted((u.line, u.reason, u.text) for u in facts.unresolved)


def test_a_url_is_its_text_with_each_computed_part_marked_and_its_query_keys_listed():
    assert url_of(None) == (None, [], "")
    assert url_of([]) == (None, [], "")
    assert url_of([("text", "https://api.example.com/v1/items/"), OTHER]) == (
        "https://api.example.com/v1/items/{}",
        [],
        "",
    )
    assert url_of(
        [
            ("read", "BASE"),
            ("text", "/v1?api_key="),
            ("read", "API_KEY"),
            ("text", "&page="),
            OTHER,
        ]
    ) == ("{}/v1?api_key={}&page={}", [("query[api_key]", [("read", "API_KEY")])], "BASE")
    # A parameter not named as a key's is no key; one before any `?` is no query.
    assert url_of([("text", "https://h.example.com/x?page="), ("read", "P")])[1] == []
    assert url_of([("text", "https://h.example.com/a&token="), ("read", "P")])[1] == []
    # Nothing written: no text.
    assert url_of([("read", "URL")]) == (None, [], "URL")


def test_a_key_read_from_the_environment_is_sent_to_the_endpoint_on_its_host():
    facts = Facts()
    send(
        facts,
        WHERE,
        "http.NewRequest",
        "post",
        ([("text", "https://api.example.com/v1/items")], None),
        [("header Authorization", [("text", "Bearer "), ("read", "API_KEY")])],
    )

    assert recorded(facts) == [
        (
            "on",
            "endpoint:POST:api.example.com/v1/items",
            "host:api.example.com",
            {},
            ["7:POST api.example.com/v1/items"],
        ),
        (
            "sent-to",
            "env:.:API_KEY",
            "endpoint:POST:api.example.com/v1/items",
            {"through": "http.NewRequest(header Authorization)"},
            ["7:http.NewRequest(header Authorization) <API_KEY> POST api.example.com/v1/items"],
        ),
    ]
    assert gaps(facts) == []


def test_a_path_is_put_under_a_base_written_out_and_a_method_not_known_is_any():
    facts = Facts()
    send(
        facts,
        WHERE,
        "client.Execute",
        "FETCH",
        ([("text", "/v1/items")], "https://api.example.com/base/"),
        [("bearer", [("read", "API_KEY")])],
    )

    assert [e[2] for e in recorded(facts)] == [
        "host:api.example.com",
        "endpoint:*:api.example.com/base/v1/items",
    ]


def test_a_key_written_out_is_a_value_in_the_code_by_its_place_only():
    facts = Facts()
    send(
        facts,
        WHERE,
        "req.Header.Set",
        "GET",
        ([("text", "https://api.example.com/v1")], None),
        [("header Authorization", [("text", f"Bearer {SECRET}")])],
    )

    assert recorded(facts)[1] == (
        "value-in-code",
        "file:app/main.go",
        "endpoint:GET:api.example.com/v1",
        {},
        ["7:req.Header.Set(header Authorization) <a literal> GET api.example.com/v1"],
    )
    assert SECRET not in repr(recorded(facts))


def test_a_scheme_word_alone_or_nothing_is_no_key():
    facts = Facts()
    send(
        facts,
        WHERE,
        "req.Header.Set",
        "GET",
        ([("text", "https://api.example.com/v1")], None),
        [("header Authorization", [("text", "Bearer ")]), ("header X-Api-Key", [])],
    )

    assert recorded(facts) == []
    assert gaps(facts) == []


def test_a_key_that_cannot_be_followed_is_unresolved_and_sent_nowhere():
    facts = Facts()
    send(
        facts,
        WHERE,
        "req.Header.Set",
        "GET",
        ([("text", "https://api.example.com/v1")], None),
        [
            ("header Authorization", [("text", "Bearer "), OTHER]),
            # A name no environment variable can have is not a read.
            ("header X-Api-Key", [("read", "not a name")]),
        ],
    )

    assert recorded(facts) == []
    assert gaps(facts) == [
        (
            7,
            "the key passed here is computed or comes from further away",
            "req.Header.Set(header Authorization)",
        ),
        (
            7,
            "the key passed here is computed or comes from further away",
            "req.Header.Set(header X-Api-Key)",
        ),
    ]


def test_a_key_sent_to_a_url_not_written_out_is_unresolved_and_goes_to_the_http_operation():
    facts = Facts()
    send(
        facts,
        WHERE,
        "http.Get",
        "GET",
        ([("read", "BASE_URL"), ("text", "/v1?token="), ("read", "API_TOKEN")], None),
        [],
    )
    send(
        facts,
        WHERE,
        "http.Get",
        "GET",
        ([OTHER, ("text", "/v1")], None),
        [("header Authorization", [("text", SECRET)])],
    )

    assert recorded(facts) == [
        (
            "on",
            "operation:http:GET",
            "provider:http",
            {},
            ["7:http GET"],
        ),
        (
            "on",
            "operation:http:GET($BASE_URL)",
            "provider:http",
            {},
            ["7:http GET($BASE_URL)"],
        ),
        (
            "sent-to",
            "env:.:API_TOKEN",
            "operation:http:GET($BASE_URL)",
            {"through": "http.Get(query[token])"},
            ["7:http.Get(query[token]) <API_TOKEN> http GET($BASE_URL)"],
        ),
        (
            "value-in-code",
            "file:app/main.go",
            "operation:http:GET",
            {},
            ["7:http.Get(header Authorization) <a literal> http GET"],
        ),
    ]
    assert gaps(facts) == [
        (7, "a key is sent to a URL that is not written out", "http.Get(header Authorization)"),
        (7, "a key is sent to a URL that is not written out", "http.Get(query[token])"),
    ]
    assert SECRET not in repr(recorded(facts)) + repr(gaps(facts))


def test_shell_and_cpp_endpoints_are_on_their_host(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "run.sh": (
                    "#!/bin/sh\n"
                    'wget --header="Authorization: Bearer $API_KEY" https://a.example.com/v1\n'
                    'http PUT https://b.example.com/v1 "Authorization:Bearer $API_KEY"\n'
                    'curl -H "Authorization: Bearer $API_KEY" https://c.example.com/v1\n'
                    # No key reaches it: no endpoint, and no host.
                    'curl -H "Authorization: Bearer $(cat token)" https://d.example.com/v1\n'
                ),
                "a.cpp": (
                    "#include <curl/curl.h>\n"
                    "void f(CURL* c) {\n"
                    '  const char* k = getenv("API_KEY");\n'
                    '  std::string h = std::string("Authorization: Bearer ") + k;\n'
                    "  curl_slist_append(nullptr, h.c_str());\n"
                    '  curl_easy_setopt(c, CURLOPT_URL, "https://e.example.com/v1");\n'
                    "}\n"
                ),
            },
        )
    )

    assert sorted(
        (edge["src"], edge["dst"], [(p["file"], p["line"]) for p in edge["evidence"]])
        for edge in edges(document, "on")
    ) == [
        ("endpoint:GET:a.example.com/v1", "host:a.example.com", [("run.sh", 2)]),
        ("endpoint:GET:c.example.com/v1", "host:c.example.com", [("run.sh", 4)]),
        ("endpoint:GET:e.example.com/v1", "host:e.example.com", [("a.cpp", 5)]),
        ("endpoint:PUT:b.example.com/v1", "host:b.example.com", [("run.sh", 3)]),
    ]


def test_text_found_through_a_name_starts_a_url_but_is_never_part_of_its_path():
    base = ("named", "https://api.example.com/v1")
    secret = ("named", SECRET)
    assert url_of([base, ("text", "/items")]) == ("https://api.example.com/v1/items", [], "")
    assert url_of([("text", "https://api.example.com/v1/"), secret, ("text", "/x")]) == (
        "https://api.example.com/v1/{}/x",
        [],
        "",
    )
    assert url_of([base]) == ("https://api.example.com/v1", [], "")
    assert url_of([("text", "https://h.example.com/x?api_key="), secret])[1] == [
        ("query[api_key]", [secret])
    ]

    facts = Facts()
    send(
        facts,
        WHERE,
        "http.Get",
        "GET",
        ([("text", "https://api.example.com/v1/"), secret, ("text", "?token="), secret], None),
        [("header X-Api-Key", [secret])],
    )

    assert [(kind, dst) for kind, _, dst, _, _ in recorded(facts)] == [
        ("on", "host:api.example.com"),
        ("value-in-code", "endpoint:GET:api.example.com/v1/{}"),
    ]
    assert SECRET not in repr(recorded(facts)) + repr(gaps(facts))


def test_a_named_piece_stays_in_a_url_by_the_python_readers_rule():
    path = ("named", "/v1/items")
    # A path a constant holds, written after the host.
    assert url_of([("text", "https://h.example.com"), path])[0] == "https://h.example.com/v1/items"
    # A host a constant holds, right after the scheme; not one that is no plain host.
    assert url_of([("text", "https://"), ("named", "h.example.com"), ("text", "/x")])[0] == (
        "https://h.example.com/x"
    )
    assert url_of([("text", "https://"), ("named", "h.example.com@x"), ("text", "/x")])[0] == (
        "https://{}/x"
    )
    # A base that starts the URL; a base anywhere else is computed.
    assert url_of([("named", "https://h.example.com"), ("text", "/x")])[0] == (
        "https://h.example.com/x"
    )
    assert url_of([("text", "x"), ("named", "https://h.example.com")])[0] == "x{}"
    # A path segment with no leading `/`, or holding `:` or `?`, is computed; so is anything in the query.
    for odd in ("orders", "/a:b", "/a?b"):
        assert url_of([("text", "https://h.example.com/v1/"), ("named", odd)])[0] == (
            "https://h.example.com/v1/{}"
        )
    assert (
        url_of([("text", "https://h.example.com/x?a="), path])[0] == "https://h.example.com/x?a={}"
    )
    # A name that says it holds a key is never part of the URL.
    assert held("API_TOKEN", "/v1/items") == ("named-key", "/v1/items")
    assert held("ITEMS_PATH", "/v1/items") == ("named", "/v1/items")
    assert url_of([("text", "https://h.example.com"), held("API_TOKEN", "/v1/x")])[0] == (
        "https://h.example.com{}"
    )
    # A named key piece is still a key written out.
    facts = Facts()
    send(
        facts,
        WHERE,
        "req.Header.Set",
        "GET",
        ([("text", "https://api.example.com/v1")], None),
        [("header Authorization", [held("API_TOKEN", SECRET)])],
    )
    assert [kind for kind, *_ in recorded(facts)] == ["on", "value-in-code"]


def test_empty_text_is_left_out_so_a_url_still_starts_with_its_variable():
    assert url_of([("text", ""), ("read", "API_BASE"), ("text", "/v1/chat")]) == (
        "{}/v1/chat",
        [],
        "API_BASE",
    )
    assert url_of([("text", ""), ("named", "")]) == (None, [], "")


# Calls of each kind the Go, Rust and Java readers know, to endpoints and to computed URLs
# (`operation:http:*`, `METHOD($NAME)`), so the graph they give is held to every invariant.
INVARIANT_TREE = {
    "go/main.go": """
        package main

        import (
            "fmt"
            "net/http"
            "os"

            "github.com/go-resty/resty/v2"
        )

        const path = "/v1/items"

        func main() {
            req, _ := http.NewRequest("POST", "https://g.example.com"+path, nil)
            req.Header.Set("Authorization", "Bearer "+os.Getenv("GO_TOKEN"))
            other, _ := http.NewRequest(method(), fmt.Sprintf("%s/v1/chat", os.Getenv("GO_BASE")), nil)
            other.Header.Set("X-Api-Key", os.Getenv("GO_KEY"))
            resty.New().R().SetAuthToken(os.Getenv("GO_RESTY")).Get("https://g.example.com/v2/x")
            basic, _ := http.NewRequest("GET", "https://g.example.com/v3/x", nil)
            basic.SetBasicAuth("sk_live_GOWRITTEN0123456789", "")
        }
    """,
    "rs/src/main.rs": """
        const PATH: &str = "/v1/items";

        async fn run() {
            let c = reqwest::Client::new();
            c.get(format!("https://r.example.com{}", PATH))
                .bearer_auth(std::env::var("RS_TOKEN").unwrap())
                .send()
                .await;
            c.request(method(), std::env::var("RS_URL").unwrap())
                .header("X-Api-Key", std::env::var("RS_KEY").unwrap())
                .send()
                .await;
        }
    """,
    "java/src/A.java": """
        import java.net.URI;
        import java.net.http.HttpRequest;

        class A {
            static final String BASE = "https://j.example.com";

            void f() {
                HttpRequest.newBuilder(URI.create(BASE + "/v1/chat"))
                    .header("Authorization", "Bearer " + System.getenv("JAVA_TOKEN"))
                    .build();
                HttpRequest.newBuilder(URI.create(System.getenv("JAVA_URL")))
                    .header("X-Api-Key", System.getenv("JAVA_KEY"))
                    .method(verb(), null)
                    .build();
            }
        }
    """,
}


def test_the_graph_the_go_rust_and_java_readers_give_keeps_every_invariant(tmp_path):
    root = write_tree(tmp_path, INVARIANT_TREE)
    document = scan(root)
    check(document, root)
    sent = {(e["src"], e["dst"]) for e in edges(document, "sent-to")}
    # Not vacuous: each reader sends a key to an endpoint and one to a computed URL.
    assert {
        ("env:.:GO_TOKEN", "endpoint:POST:g.example.com/v1/items"),
        ("env:.:GO_KEY", "operation:http:*($GO_BASE)"),
        ("env:.:RS_TOKEN", "endpoint:GET:r.example.com/v1/items"),
        ("env:.:RS_KEY", "operation:http:*($RS_URL)"),
        ("env:.:JAVA_TOKEN", "endpoint:GET:j.example.com/v1/chat"),
        ("env:.:JAVA_KEY", "operation:http:*($JAVA_URL)"),
    } <= sent, sorted(sent)
    assert ("file:go/main.go", "endpoint:GET:g.example.com/v3/x") in {
        (e["src"], e["dst"]) for e in edges(document, "value-in-code")
    }
