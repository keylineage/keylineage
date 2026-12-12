"""Go: the keys an HTTP call carries (`net/http`, go-resty), and where each one goes."""

from __future__ import annotations

from pathlib import Path

from conftest import edges, write_tree

from keylineage.readers import go
from keylineage.readers.go import _package_name
from keylineage.scan import scan, to_json

SECRET = "sk_live_0123456789abcdefghij"


def scanned(tmp_path: Path, text: str, name: str = "main.go") -> dict:
    return scan(write_tree(tmp_path, {name: text}))


def sent(document: dict) -> list[tuple[str, str, int, str]]:
    """Each key sent, as (key, target, line, how)."""
    return sorted(
        (edge["src"].removeprefix("env:.:"), edge["dst"], place["line"], edge["attrs"]["through"])
        for edge in edges(document, "sent-to")
        for place in edge["evidence"]
    )


def literal(document: dict) -> list[tuple[str, int, str]]:
    return sorted(
        (edge["dst"], place["line"], place["text"])
        for edge in edges(document, "value-in-code")
        for place in edge["evidence"]
    )


def gaps(document: dict) -> list[tuple[int, str, str]]:
    return sorted(
        (u["line"], u["reason"], u["text"])
        for u in document["unresolved"]
        if u["reader"] == "go.key-sent"
    )


def hosts(document: dict) -> list[tuple[str, str]]:
    return sorted((edge["src"], edge["dst"]) for edge in edges(document, "on"))


NET_HTTP = """package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
)

const Base = "https://api.example.com"
const KeyHeader = "X-Api-Key"

var token = os.Getenv("API_TOKEN")

func main() {
	key := strings.TrimSpace(os.Getenv("API_KEY"))
	req, _ := http.NewRequest(http.MethodPost, Base+"/v1/items", nil)
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", key))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Add(KeyHeader, token)
	req.Header["X-Auth-Token"] = []string{string(token)}
	req.Header["Accept"] = []string{"json"}
	req.SetBasicAuth("svc", os.Getenv("BASIC_PASS"))
	var other, _ = http.NewRequestWithContext(context.Background(), "put", "https://api.example.com/v1/other", nil)
	other.Header.Set("Authorization", "Bearer "+(key))
	pass, _ := os.LookupEnv("LOGIN_PASS")
	login, err := http.NewRequest("GET", "https://api.example.com/login", nil)
	login.SetBasicAuth(os.Getenv("LOGIN_USER"), pass)
	_ = err
}
"""


def test_a_request_net_http_makes_carries_the_headers_and_login_put_on_it(tmp_path):
    document = scanned(tmp_path, NET_HTTP)

    assert sent(document) == [
        # `SetBasicAuth` sets `Authorization` after it: the header set before is not sent.
        ("API_KEY", "endpoint:PUT:api.example.com/v1/other", 25, "http.NewRequestWithContext(header Authorization)"),
        ("API_TOKEN", "endpoint:POST:api.example.com/v1/items", 18, "http.NewRequest(header X-Api-Key)"),
        ("API_TOKEN", "endpoint:POST:api.example.com/v1/items", 18, "http.NewRequest(header X-Auth-Token)"),
        ("BASIC_PASS", "endpoint:POST:api.example.com/v1/items", 18, "http.NewRequest(basic auth(password))"),
        ("LOGIN_PASS", "endpoint:GET:api.example.com/login", 28, "http.NewRequest(basic auth(password))"),
        ("LOGIN_USER", "endpoint:GET:api.example.com/login", 28, "http.NewRequest(basic auth(user))"),
    ]  # fmt: skip
    assert hosts(document) == [
        ("endpoint:GET:api.example.com/login", "host:api.example.com"),
        ("endpoint:POST:api.example.com/v1/items", "host:api.example.com"),
        ("endpoint:PUT:api.example.com/v1/other", "host:api.example.com"),
    ]
    # A user written out with a password is a name, not a key.
    assert literal(document) == []
    assert gaps(document) == []
    # The reads themselves are still recorded.
    assert {e["dst"] for e in edges(document, "reads")} >= {"env:.:API_KEY", "env:.:LOGIN_PASS"}


def test_a_key_written_out_is_recorded_by_its_place_and_never_its_text(tmp_path):
    document = scanned(
        tmp_path,
        "package main\n"
        'import "net/http"\n'
        "func main() {\n"
        '\treq, _ := http.NewRequest("GET", "https://api.example.com/v1", nil)\n'
        f'\treq.Header.Set("Authorization", "Bearer {SECRET}")\n'
        '\treq.Header.Set("X-Api-Key", "Bearer ")\n'
        '\tlogin, _ := http.NewRequest("GET", "https://api.example.com/login", nil)\n'
        f'\tlogin.SetBasicAuth("{SECRET}", "")\n'
        "}\n",
    )

    assert literal(document) == [
        (
            "endpoint:GET:api.example.com/login",
            7,
            "http.NewRequest(basic auth(user)) <a literal> GET api.example.com/login",
        ),
        (
            "endpoint:GET:api.example.com/v1",
            4,
            "http.NewRequest(header Authorization) <a literal> GET api.example.com/v1",
        ),
    ]
    assert SECRET not in to_json(document)


def test_a_key_or_a_url_that_cannot_be_followed_is_listed(tmp_path):
    document = scanned(
        tmp_path,
        "package main\n"
        'import ("fmt"; "net/http"; "os")\n'
        "func main() {\n"
        '\tkey := os.Getenv("API_KEY")\n'
        '\tif key == "" { key = "x" }\n'
        '\treq, _ := http.NewRequest("GET", "https://api.example.com/v1", nil)\n'
        '\treq.Header.Set("Authorization", key)\n'  # given twice: not followed
        '\treq.Header.Set("X-Api-Key", fmt.Sprintf("%x", os.Getenv("HEX_KEY")))\n'  # a verb that changes it
        '\treq.Header.Set("X-Auth-Token", fmt.Sprintf(form, 1))\n'  # a format not written out
        '\treq.Header.Set("Api-Key", fmt.Sprintf("%s"))\n'  # an argument missing
        '\treq.Header.Set("X-Secret", fmt.Sprintf("%*s", 3, os.Getenv("A")))\n'
        '\treq.Header.Set("X-Token", "\\x41"+os.Getenv(name))\n'  # an escape; a name not written
        '\treq.Header.Set("X-Client-Secret", os.Getenv("not a name"))\n'
        '\turl := os.Getenv("BASE_URL") + "/v2"\n'
        "\tdyn, _ := http.NewRequest(method(), url, nil)\n"
        '\tdyn.Header.Set("Authorization", "Bearer "+os.Getenv("DYN_KEY"))\n'
        "\twhat, _ := http.NewRequest(method(), where(), nil)\n"
        '\twhat.Header.Set("Authorization", os.Getenv("WHAT_KEY"))\n'
        "}\n",
    )

    computed = "the key passed here is computed or comes from further away"
    assert gaps(document) == [
        (6, computed, "http.NewRequest(header Api-Key)"),
        (6, computed, "http.NewRequest(header Authorization)"),
        (6, computed, "http.NewRequest(header X-Api-Key)"),
        (6, computed, "http.NewRequest(header X-Auth-Token)"),
        (6, computed, "http.NewRequest(header X-Client-Secret)"),
        (6, computed, "http.NewRequest(header X-Secret)"),
        (6, computed, "http.NewRequest(header X-Token)"),
        (15, "a key is sent to a URL that is not written out", "http.NewRequest(header Authorization)"),
        (17, "a key is sent to a URL that is not written out", "http.NewRequest(header Authorization)"),
    ]  # fmt: skip
    assert sent(document) == [
        ("DYN_KEY", "operation:http:*($BASE_URL)", 15, "http.NewRequest(header Authorization)"),
        ("WHAT_KEY", "operation:http:*", 17, "http.NewRequest(header Authorization)"),
    ]
    assert ("operation:http:*($BASE_URL)", "provider:http") in hosts(document)


def test_a_key_header_set_on_a_request_not_made_here_is_listed(tmp_path):
    document = scanned(
        tmp_path,
        "package main\n"
        'import ("net/http"; "os")\n'
        "func direct(r *http.Request) {\n"
        '\tr.Header.Set("Authorization", "Bearer "+os.Getenv("K"))\n'
        '\tr.Header.Set("Content-Type", "json")\n'
        '\tr.Header["X-Api-Key"] = []string{os.Getenv("K")}\n'
        '\tr.Header["Accept"] = []string{"json"}\n'
        '\tr.Header.Get("Authorization")\n'
        "\tr.Header.Set(name, v)\n"
        "\tr.Header.Set()\n"
        "}\n"
        "func twice() {\n"
        '\treq, _ := http.NewRequest("GET", "https://a.example.com/x", nil)\n'
        '\treq, _ = http.NewRequest("GET", "https://b.example.com/x", nil)\n'
        '\treq.Header.Set("Authorization", os.Getenv("K"))\n'
        "}\n"
        "func returned() (*http.Request, error) {\n"
        '\treturn http.NewRequest("GET", "https://c.example.com/x", nil)\n'
        "}\n"
        "func headers(w http.ResponseWriter) {\n"
        '\tw.Header().Set("Authorization", "x")\n'
        "\tm := map[string]string{}\n"
        '\tm["Authorization"] = "x"\n'
        '\tm.Header.x["Authorization"] = []string{"x"}\n'
        "}\n",
    )

    reason = "a key header is set on a request that is not made here"
    assert gaps(document) == [
        (4, reason, "Header.Set(Authorization)"),
        (6, reason, "Header[X-Api-Key]"),
        (15, reason, "Header.Set(Authorization)"),
    ]
    assert sent(document) == []


def test_net_http_sends_of_its_own_carry_a_key_only_in_their_query(tmp_path):
    document = scanned(
        tmp_path,
        "package main\n"
        'import (nh "net/http"; "os")\n'
        'var key = os.Getenv("API_KEY")\n'
        "var shared = &nh.Client{}\n"
        "func main() {\n"
        '\tnh.Get("https://api.example.com/v1?api_key=" + key)\n'
        '\tnh.Post("https://api.example.com/v2?page=1&token="+key, "json", nil)\n'
        '\tnh.PostForm("https://api.example.com/v3?apikey=" + key, nil)\n'
        "\tc := nh.Client{}\n"
        '\tc.Head("https://api.example.com/v4?access_token=" + key)\n'
        '\tshared.Get("https://api.example.com/v5?api_key=" + key)\n'
        '\tnh.DefaultClient.Get("https://api.example.com/v6?api_key=" + key)\n'
        '\t(&nh.Client{}).Get("https://api.example.com/v7?api_key=" + key)\n'
        '\tnh.Get("https://api.example.com/v8?page=" + key)\n'  # not a key's parameter
        '\tcache.Get("https://api.example.com/v9?api_key=" + key)\n'  # not a client
        '\tnh.Other.Get("https://api.example.com/v10?api_key=" + key)\n'
        '\t(bogus).Get("https://api.example.com/v11?api_key=" + key)\n'
        '\t(nh.Thing{}).Get("https://api.example.com/v12?api_key=" + key)\n'
        '\t(other.Client{}).Get("https://api.example.com/v13?api_key=" + key)\n'
        '\t(&x).Get("https://api.example.com/v14?api_key=" + key)\n'
        "\t().Get(1)\n"
        "}\n",
    )

    assert sent(document) == [
        ("API_KEY", "endpoint:GET:api.example.com/v1", 6, "http.Get(query[api_key])"),
        ("API_KEY", "endpoint:GET:api.example.com/v5", 11, "http.Client.Get(query[api_key])"),
        ("API_KEY", "endpoint:GET:api.example.com/v6", 12, "http.Client.Get(query[api_key])"),
        ("API_KEY", "endpoint:GET:api.example.com/v7", 13, "http.Client.Get(query[api_key])"),
        ("API_KEY", "endpoint:HEAD:api.example.com/v4", 10, "http.Client.Head(query[access_token])"),
        ("API_KEY", "endpoint:POST:api.example.com/v2", 7, "http.Post(query[token])"),
        ("API_KEY", "endpoint:POST:api.example.com/v3", 8, "http.PostForm(query[apikey])"),
    ]  # fmt: skip


RESTY = """package main

import (
	"os"

	"github.com/go-resty/resty/v2"
)

var client = resty.New().
	SetBaseURL("https://api.example.com/").
	SetAuthToken(os.Getenv("API_TOKEN")).
	SetHeaders(map[string]string{"X-Api-Key": os.Getenv("API_KEY"), "Accept": "json"})

func init() {
	client.SetHeader("X-Tenant-Key", os.Getenv("TENANT_KEY")).SetTimeout(5)
}

func main() {
	client.R().SetHeader("X-Api-Key", os.Getenv("OWN_KEY")).Get("/v1/items")
	req := client.R().SetQueryParam("api_key", os.Getenv("QUERY_KEY")).SetQueryParam("page", "1")
	req.SetBasicAuth("svc", os.Getenv("BASIC_PASS"))
	req.Execute(resty.MethodPatch, "v1/items")
	params := map[string]string{"access_token": os.Getenv("PARAM_KEY"), "page": "1"}
	client.R().SetQueryParams(params).Post("https://other.example.com/v2")
	client.R().SetHeaders(headers).Delete("/v1/x")
	client.R().Get("/v1/plain")
}
"""


def test_a_resty_client_and_request_carry_what_is_set_on_them(tmp_path):
    document = scanned(tmp_path, RESTY)

    assert sent(document) == [
        ("API_KEY", "endpoint:DELETE:api.example.com/v1/x", 25, "resty Delete(header X-Api-Key)"),
        ("API_KEY", "endpoint:GET:api.example.com/v1/plain", 26, "resty Get(header X-Api-Key)"),
        ("API_KEY", "endpoint:PATCH:api.example.com/v1/items", 22, "resty Execute(header X-Api-Key)"),
        ("API_KEY", "endpoint:POST:other.example.com/v2", 24, "resty Post(header X-Api-Key)"),
        ("API_TOKEN", "endpoint:DELETE:api.example.com/v1/x", 25, "resty Delete(auth token)"),
        ("API_TOKEN", "endpoint:GET:api.example.com/v1/items", 19, "resty Get(auth token)"),
        ("API_TOKEN", "endpoint:GET:api.example.com/v1/plain", 26, "resty Get(auth token)"),
        ("API_TOKEN", "endpoint:PATCH:api.example.com/v1/items", 22, "resty Execute(auth token)"),
        ("API_TOKEN", "endpoint:POST:other.example.com/v2", 24, "resty Post(auth token)"),
        ("BASIC_PASS", "endpoint:PATCH:api.example.com/v1/items", 22, "resty Execute(basic auth(password))"),
        # The request's own X-Api-Key replaces the client's.
        ("OWN_KEY", "endpoint:GET:api.example.com/v1/items", 19, "resty Get(header X-Api-Key)"),
        ("PARAM_KEY", "endpoint:POST:other.example.com/v2", 24, "resty Post(query[access_token])"),
        ("QUERY_KEY", "endpoint:PATCH:api.example.com/v1/items", 22, "resty Execute(query[api_key])"),
        ("TENANT_KEY", "endpoint:DELETE:api.example.com/v1/x", 25, "resty Delete(header X-Tenant-Key)"),
        ("TENANT_KEY", "endpoint:GET:api.example.com/v1/items", 19, "resty Get(header X-Tenant-Key)"),
        ("TENANT_KEY", "endpoint:GET:api.example.com/v1/plain", 26, "resty Get(header X-Tenant-Key)"),
        ("TENANT_KEY", "endpoint:PATCH:api.example.com/v1/items", 22, "resty Execute(header X-Tenant-Key)"),
        ("TENANT_KEY", "endpoint:POST:other.example.com/v2", 24, "resty Post(header X-Tenant-Key)"),
    ]  # fmt: skip
    assert gaps(document) == []
    # A header or parameter that is no key's is not read: nothing written out is recorded.
    assert literal(document) == []


def test_resty_under_v3_an_alias_a_computed_base_and_what_is_not_a_client(tmp_path):
    document = scanned(
        tmp_path,
        "package main\n"
        "import (\n"
        '\tr3 "resty.dev/v3"\n'
        '\t"os"\n'
        ")\n"
        "func main() {\n"
        '\tbase := os.Getenv("API_BASE")\n'
        '\tc := r3.New().SetBaseURL(base).SetAuthToken(os.Getenv("TOKEN"))\n'
        '\tc.R().Get("/v1/items")\n'
        '\tc.R().Get("https://fixed.example.com/v1")\n'
        '\t(c.R()).Put("/v1/put")\n'
        '\tw := r3.NewWithClient(nil).SetHostURL("https://w.example.com")\n'
        '\tw.SetAuthToken(os.Getenv("W_TOKEN"))\n'
        '\tw.R().Execute("POST", "/v1/w")\n'
        "\tw.R().Execute()\n"
        "\t// Not a request: a client, a response, another package's call, a value not known.\n"
        '\tr3.New().Get("/x")\n'
        '\tc.R().Get("/a").Get("/b")\n'
        '\tc.GetClient().R().Get("/c")\n'
        '\tr3.Other().SetAuthToken(os.Getenv("NOT_CLIENT")).R().Get("https://d.example.com/")\n'
        '\tunknown.R().Get("/e")\n'
        '\tfoo().R().Get("/f")\n'
        '\tc.R().SetAuthToken().SetBasicAuth().SetHeader().SetQueryParam().SetHeaders().Get("/g")\n'
        '\tc.SetBaseURL().R().Get("https://h.example.com")\n'
        "}\n",
    )

    assert sent(document) == [
        ("TOKEN", "endpoint:GET:fixed.example.com/v1", 10, "resty Get(auth token)"),
        ("TOKEN", "endpoint:GET:h.example.com/", 24, "resty Get(auth token)"),
        ("TOKEN", "operation:http:GET($API_BASE)", 9, "resty Get(auth token)"),
        # `Get("/a")` is a request's; the `Get("/b")` on what it returns is not.
        ("TOKEN", "operation:http:GET($API_BASE)", 18, "resty Get(auth token)"),
        ("TOKEN", "operation:http:GET($API_BASE)", 23, "resty Get(auth token)"),
        ("TOKEN", "operation:http:PUT($API_BASE)", 11, "resty Put(auth token)"),
        # A call given no URL is no call that is read.
        ("W_TOKEN", "endpoint:POST:w.example.com/v1/w", 14, "resty Execute(auth token)"),
    ]
    assert (
        23,
        "the key passed here is computed or comes from further away",
        "resty Get(basic auth(password))",
    ) in gaps(document)


def test_a_chain_or_a_value_too_long_to_follow_is_not_followed(tmp_path):
    chain = ".SetTimeout(1)" * 70
    names = "".join(f"\tv{n} := v{n - 1}\n" for n in range(1, 9))
    nested = "(" * 70 + '"x"' + ")" * 70
    document = scanned(
        tmp_path,
        "package main\n"
        'import ("os"; "net/http"; "github.com/go-resty/resty")\n'
        "func main() {\n"
        f'\tresty.New(){chain}.SetAuthToken(os.Getenv("LONG")).R().Get("https://a.example.com/x")\n'
        '\tv0 := os.Getenv("FAR")\n'
        f"{names}"
        '\treq, _ := http.NewRequest("GET", "https://b.example.com/x", nil)\n'
        '\treq.Header.Set("Authorization", v8)\n'
        f'\treq.Header.Set("X-Api-Key", {nested})\n'
        "\tc := c.R()\n"
        '\tc.Get("https://c.example.com/x")\n'
        "}\n"
        "func f(p string, rest ...string) {\n"
        '\tfor _, k := range rest { req, _ := http.NewRequest("GET", "https://d.example.com/x", nil); req.Header.Set("Authorization", k) }\n'
        "\tx := 1\n"
        "\tx += 2\n"
        "}\n",
    )

    assert sent(document) == []
    computed = "the key passed here is computed or comes from further away"
    assert gaps(document) == [
        (14, computed, "http.NewRequest(header Authorization)"),
        (14, computed, "http.NewRequest(header X-Api-Key)"),
        (21, computed, "http.NewRequest(header Authorization)"),
    ]


def test_a_go_endpoint_joins_the_route_another_repository_serves(tmp_path):
    root = write_tree(
        tmp_path,
        {
            "main.go": (
                "package main\n"
                'import ("net/http"; "os")\n'
                "func main() {\n"
                '\treq, _ := http.NewRequest("POST", "https://billing.internal/v1/charges", nil)\n'
                '\treq.Header.Set("X-Api-Key", os.Getenv("BILLING_KEY"))\n'
                "}\n"
            ),
            "billing/.git/HEAD": "",
            "billing/server.py": (
                "import os\n"
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                '@app.post("/v1/charges")\n'
                "def create_charge():\n"
                '    return os.environ["CHARGE_KEY"]\n'
            ),
        },
    )
    document = scan(root, serves=["billing.internal=billing"])

    assert [
        (edge["src"], edge["dst"])
        for edge in edges(document, "served-by", "route:billing:POST:/v1/charges")
    ] == [("endpoint:POST:billing.internal/v1/charges", "route:billing:POST:/v1/charges")]


def test_the_name_a_package_is_imported_under_leaves_out_its_major_version():
    assert _package_name("net/http") == "http"
    assert _package_name("github.com/go-resty/resty/v2") == "resty"
    assert _package_name("resty.dev/v3") == "resty"
    assert _package_name("gopkg.in/yaml.v3") == "yaml"
    assert _package_name("v2") == "v2"


def test_the_same_tree_gives_the_same_graph(tmp_path):
    root = write_tree(tmp_path, {"a/main.go": NET_HTTP, "b/main.go": RESTY})
    assert to_json(scan(root)) == to_json(scan(root))


def test_edges_of_what_is_followed(tmp_path):
    chain = ".SetTimeout(1)" * 70
    document = scanned(
        tmp_path,
        "package main\n"
        'import (. "os"; "fmt"; "net/http"; "github.com/go-resty/resty/v2")\n'
        "func main() {\n"
        "\ta, b := 1, 2, 3\n"  # more values than names: neither is followed
        '\tkey := Getenv("API_KEY")\n'  # `os` imported with `.`
        "\tf := func() { key := 1; _ = key }\n"  # a closure's own names are its own
        "\t_ = f\n"
        "\tfunc() {}()\n"
        '\treq, _ := http.NewRequest(cfg.Method, "https://api.example.com/v1", nil)\n'
        '\treq.Header.Set("Authorization", fmt.Sprintf("Bearer %s 100%%", key))\n'
        '\treq.Header.Set("X-Api-Key", fmt.Sprintf("%v", a))\n'
        "\tc := resty.New()\n"
        '\tc.SetHeaders([]string{"a"})\n'
        "\tc.SetHeaders(map[string]string{name: key})\n"
        '\tc.SetHeader("X-Api-Key", key).R().Get("https://api.example.com/v2")\n'
        '\tcfg.c.SetHeader("X-Other-Key", key)\n'
        f"\tc{chain}\n"
        "\t_ = b\n"
        "}\n",
    )

    assert sent(document) == [
        ("API_KEY", "endpoint:*:api.example.com/v1", 9, "http.NewRequest(header Authorization)"),
        ("API_KEY", "endpoint:GET:api.example.com/v2", 15, "resty Get(header X-Api-Key)"),
    ]
    assert gaps(document) == [
        (
            9,
            "the key passed here is computed or comes from further away",
            "http.NewRequest(header X-Api-Key)",
        )
    ]


def test_a_name_given_in_the_function_hides_the_file_constant_of_that_name(tmp_path):
    document = scanned(
        tmp_path,
        "package main\n"
        'import ("net/http"; "os")\n'
        'const Key = "not-it"\n'
        "func main() {\n"
        '\tKey := os.Getenv("LOCAL_KEY")\n'
        '\treq, _ := http.NewRequest("GET", "https://api.example.com/v1", nil)\n'
        '\treq.Header.Set("X-Api-Key", Key)\n'
        "}\n",
    )

    assert sent(document) == [
        ("LOCAL_KEY", "endpoint:GET:api.example.com/v1", 6, "http.NewRequest(header X-Api-Key)")
    ]
    assert literal(document) == []


def test_a_string_reached_through_a_name_is_never_part_of_an_endpoint(tmp_path):
    """A constant's text starts a URL (a base), and is `{}` anywhere after: what it holds is never recorded."""
    document = scanned(
        tmp_path,
        "package main\n"
        'import ("fmt"; "net/http"; "os")\n'
        f'const tok = "{SECRET}"\n'
        'const split = "sk_live_" + "SPLITSECRET0123"\n'
        'const base = "https://api.example.com/v1"\n'
        'const form = "https://api.example.com/%s/f"\n'
        "func main() {\n"
        '\tk := os.Getenv("API_KEY")\n'
        '\ta, _ := http.NewRequest("GET", "https://api.example.com/a/"+tok+"/items", nil)\n'
        '\ta.Header.Set("X-Api-Key", k)\n'
        '\tb, _ := http.NewRequest("GET", base+"/items", nil)\n'
        '\tb.Header.Set("X-Api-Key", k)\n'
        '\tc, _ := http.NewRequest("GET", fmt.Sprintf("https://api.example.com/%s/c", "sk_live_ARGSECRET01"), nil)\n'
        '\tc.Header.Set("X-Api-Key", k)\n'
        '\td, _ := http.NewRequest("GET", fmt.Sprintf(form, split), nil)\n'
        '\td.Header.Set("X-Api-Key", k)\n'
        '\tu := "https://api.example.com" + "/v2/items"\n'
        '\te, _ := http.NewRequest("GET", u, nil)\n'
        '\te.Header.Set("X-Api-Key", k)\n'
        '\tv := "https://api.example.com/v3/" + tok\n'
        '\tg, _ := http.NewRequest("GET", v, nil)\n'
        '\tg.Header.Set("Authorization", "Bearer "+tok)\n'
        '\tg.Header.Set("X-Api-Key", fmt.Sprintf("%s", split))\n'
        "}\n",
    )

    assert sent(document) == [
        ("API_KEY", "endpoint:GET:api.example.com/a/{}/items", 9, "http.NewRequest(header X-Api-Key)"),
        ("API_KEY", "endpoint:GET:api.example.com/v1/items", 11, "http.NewRequest(header X-Api-Key)"),
        ("API_KEY", "endpoint:GET:api.example.com/v2/items", 18, "http.NewRequest(header X-Api-Key)"),
        ("API_KEY", "endpoint:GET:api.example.com/{}/c", 13, "http.NewRequest(header X-Api-Key)"),
        # A format kept in a constant is a name's text: only its start is the URL's own.
        ("API_KEY", "endpoint:GET:api.example.com/{}{}", 15, "http.NewRequest(header X-Api-Key)"),
    ]  # fmt: skip
    # A key a constant holds is a key written out, recorded by its place.
    assert literal(document) == [
        ("endpoint:GET:api.example.com/v3/{}", 21, "http.NewRequest(header Authorization) <a literal> GET api.example.com/v3/{}"),
        ("endpoint:GET:api.example.com/v3/{}", 21, "http.NewRequest(header X-Api-Key) <a literal> GET api.example.com/v3/{}"),
    ]  # fmt: skip
    shown = to_json(document)
    assert SECRET not in shown and "SPLITSECRET" not in shown and "ARGSECRET" not in shown


def test_a_value_put_together_from_too_many_pieces_is_not_followed_and_each_is_taken_apart_once(
    tmp_path, monkeypatch
):
    """Each name used k times in the next, n deep, is k**n pieces: taken apart once per way reached, and capped."""
    taken = []
    original = go._Http._pieces

    def counted(self, node, hops, nesting):
        taken.append(node.id)
        assert len(taken) < 200_000, "a value is taken apart over and over"
        return original(self, node, hops, nesting)

    monkeypatch.setattr(go._Http, "_pieces", counted)
    longest = []
    capped = go._Http.pieces

    def measured(self, node, hops=0, nesting=0):
        found = capped(self, node, hops, nesting)
        longest.append(len(found))
        return found

    monkeypatch.setattr(go._Http, "pieces", measured)
    lines = ['\ta0 := os.Getenv("K")']
    lines += [f"\ta{i} := " + " + ".join([f"a{i - 1}"] * 16) for i in range(1, 7)]
    document = scanned(
        tmp_path,
        "package main\n"
        'import ("net/http"; "os")\n'
        "func f() {\n" + "\n".join(lines) + "\n"
        '\treq, _ := http.NewRequest("GET", "https://api.example.com/x", nil)\n'
        '\treq.Header.Set("Authorization", a6)\n'
        '\treq.Header.Set("X-Api-Key", a2)\n'
        "}\n",
    )

    # No value is held in more than MAX_PIECES pieces: a6 would be 16**6 of them.
    assert max(longest) <= go.MAX_PIECES
    # What part of a2 is held still reaches K. a6 holds nothing that can be followed.
    assert sent(document) == [
        ("K", "endpoint:GET:api.example.com/x", 11, "http.NewRequest(header X-Api-Key)")
    ]
    assert gaps(document) == [
        (
            11,
            "the key passed here is computed or comes from further away",
            "http.NewRequest(header Authorization)",
        )
    ]


SHADOWED = """package main

import (
	"net/http"
	"os"

	"github.com/go-resty/resty/v2"
)

var shared = resty.New()

func init() {
	shared.SetHeader("X-Api-Key", os.Getenv("INIT_KEY"))
}

func a() {
	c := resty.New()
	c.R().Get("https://public.example.com/a")
	go func() {
		c := resty.New()
		c.SetAuthToken(os.Getenv("INNER_TOKEN"))
		c.R().Get("https://private.example.com/b")
	}()
}

func b() {
	req, _ := http.NewRequest("GET", "https://public.example.com/c", nil)
	http.DefaultClient.Do(req)
	func(req *http.Request) {
		req.Header.Set("X-Api-Key", os.Getenv("PARAM_KEY"))
	}(nil)
	func() {
		req, _ := http.NewRequest("GET", "https://private.example.com/d", nil)
		req.Header.Set("X-Api-Key", os.Getenv("INNER_KEY"))
		http.DefaultClient.Do(req)
	}()
}

func c(flag bool) {
	cl := resty.New()
	cl.SetHeader("X-Api-Key", os.Getenv("FIRST"))
	cl.SetHeader("X-Api-Key", os.Getenv("SECOND"))
	cl.SetAuthToken(os.Getenv("TOKEN_A")).SetAuthToken(os.Getenv("TOKEN_B"))
	cl.R().Get("https://api.example.com/e")
	cl.SetHeader("X-Api-Key", os.Getenv("AFTER"))
	if flag {
		cl.SetAuthToken(os.Getenv("MAYBE_TOKEN"))
	}
	shared.SetHeader("X-Api-Key", os.Getenv("LOCAL_KEY"))
	shared.R().Get("https://api.example.com/s")
	req, _ := http.NewRequest("GET", "https://api.example.com/f", nil)
	req.Header.Set("X-Api-Key", os.Getenv("REPLACED"))
	req.Header.Set("X-Api-Key", os.Getenv("FINAL"))
	req.Header.Add("X-Api-Key", os.Getenv("ADDED"))
	req.Header.Set("Authorization", os.Getenv("DROPPED"))
	req.Header.Del("Authorization")
	req.Header["X-Auth-Token"] = []string{os.Getenv("INDEXED")}
	if flag {
		req.Header.Set("X-Auth-Token", os.Getenv("BRANCH"))
		req.Header.Del("X-Api-Key")
	}
	http.DefaultClient.Do(req)
}

func d() {
	req.Header.Set("Authorization", os.Getenv("ELSEWHERE"))
}
"""


def test_a_name_a_closure_gives_again_is_its_own_and_later_settings_replace_earlier(tmp_path):
    document = scanned(tmp_path, SHADOWED)

    assert sent(document) == [
        ("ADDED", "endpoint:GET:api.example.com/f", 51, "http.NewRequest(header X-Api-Key)"),
        # A branch may run or not: its header adds to the one set before, and its `Del` removes nothing.
        ("BRANCH", "endpoint:GET:api.example.com/f", 51, "http.NewRequest(header X-Auth-Token)"),
        ("FINAL", "endpoint:GET:api.example.com/f", 51, "http.NewRequest(header X-Api-Key)"),
        ("INDEXED", "endpoint:GET:api.example.com/f", 51, "http.NewRequest(header X-Auth-Token)"),
        # A client of the file is set in other functions: what each sets may or may not run before.
        ("INIT_KEY", "endpoint:GET:api.example.com/s", 50, "resty Get(header X-Api-Key)"),
        ("INNER_KEY", "endpoint:GET:private.example.com/d", 33, "http.NewRequest(header X-Api-Key)"),
        ("INNER_TOKEN", "endpoint:GET:private.example.com/b", 22, "resty Get(auth token)"),
        ("LOCAL_KEY", "endpoint:GET:api.example.com/s", 50, "resty Get(header X-Api-Key)"),
        ("MAYBE_TOKEN", "endpoint:GET:api.example.com/e", 44, "resty Get(auth token)"),
        ("SECOND", "endpoint:GET:api.example.com/e", 44, "resty Get(header X-Api-Key)"),
        ("TOKEN_B", "endpoint:GET:api.example.com/e", 44, "resty Get(auth token)"),
    ]  # fmt: skip
    # The closure's parameter is another request: its header is listed, not put on `req`.
    assert gaps(document) == [
        (30, "a key header is set on a request that is not made here", "Header.Set(X-Api-Key)"),
        # A request another file gives this name is no request made here.
        (66, "a key header is set on a request that is not made here", "Header.Set(Authorization)"),
    ]
