"""Rust: where a key a reqwest call carries goes (issue #54)."""

from __future__ import annotations

from pathlib import Path

from conftest import edges, write_tree

from keylineage.readers import rust
from keylineage.scan import scan, to_json

SECRET = "sk_live_0123456789abcdefXYZ"
ITEMS = "endpoint:GET:api.example.com/v1/items"


def scanned(tmp_path: Path, body: str, head: str = "") -> dict:
    """Scan one `src/main.rs` whose `run` function has `body`."""
    source = (
        "use std::env;\n"
        "use reqwest::Client;\n"
        f"{head}"
        "async fn run() -> Result<(), reqwest::Error> {\n"
        f"{body}"
        "    Ok(())\n"
        "}\n"
    )
    return scan(write_tree(tmp_path, {"src/main.rs": source}))


def sent(document: dict) -> list[tuple[str, str, str, int]]:
    """Each `sent-to` and `value-in-code` edge: (source, target, how, line)."""
    return sorted(
        (edge["src"], edge["dst"], edge["attrs"].get("through", edge["kind"]), place["line"])
        for edge in document["edges"]
        if edge["kind"] in ("sent-to", "value-in-code")
        for place in edge["evidence"]
    )


def gaps(document: dict) -> list[tuple[int, str, str]]:
    return sorted(
        (u["line"], u["reason"], u["text"])
        for u in document["unresolved"]
        if u["reader"] == "rust.key-sent"
    )


def test_a_bearer_token_read_from_the_environment_goes_to_the_endpoint_on_its_host(tmp_path):
    document = scanned(
        tmp_path,
        '    let key = env::var("API_KEY").unwrap();\n'
        "    let client = Client::new();\n"
        "    client\n"
        '        .get("https://api.example.com/v1/items")\n'
        "        .bearer_auth(&key)\n"
        "        .send()\n"
        "        .await?;\n",
    )

    assert sent(document) == [("env:.:API_KEY", ITEMS, "reqwest get(bearer_auth)", 7)]
    assert [(e["src"], e["dst"]) for e in edges(document, "on")] == [
        (ITEMS, "host:api.example.com")
    ]
    assert gaps(document) == []


def test_each_verb_and_request_with_a_method_name_its_endpoint(tmp_path):
    document = scanned(
        tmp_path,
        '    let key = std::env::var("API_KEY")?;\n'
        "    let c = reqwest::blocking::Client::new();\n"
        '    c.post("https://api.example.com/v1/a").bearer_auth(&key).send()?;\n'
        '    c.put("https://api.example.com/v1/a").bearer_auth(&key).send()?;\n'
        '    c.patch("https://api.example.com/v1/a").bearer_auth(&key).send()?;\n'
        '    c.delete("https://api.example.com/v1/a").bearer_auth(&key).send()?;\n'
        '    c.head("https://api.example.com/v1/a").bearer_auth(&key).send()?;\n'
        '    c.request(reqwest::Method::OPTIONS, "https://api.example.com/v1/b").bearer_auth(&key).send()?;\n'
        '    c.request(method, "https://api.example.com/v1/c").bearer_auth(&key).send()?;\n'
        '    c.request(Method::from_bytes(b"X").unwrap()).bearer_auth(&key).send()?;\n',
    )

    assert [dst for _, dst, _, _ in sent(document)] == [
        "endpoint:*:api.example.com/v1/c",
        "endpoint:DELETE:api.example.com/v1/a",
        "endpoint:HEAD:api.example.com/v1/a",
        "endpoint:OPTIONS:api.example.com/v1/b",
        "endpoint:PATCH:api.example.com/v1/a",
        "endpoint:POST:api.example.com/v1/a",
        "endpoint:PUT:api.example.com/v1/a",
        "operation:http:*",
    ]
    # A request whose URL is not given at all has no endpoint.
    assert gaps(document) == [
        (13, "a key is sent to a URL that is not written out", "reqwest request(bearer_auth)")
    ]


def test_a_header_named_as_a_keys_carries_one_and_any_other_header_does_not(tmp_path):
    document = scanned(
        tmp_path,
        '    let key = env::var("API_KEY").unwrap();\n'
        "    Client::new()\n"
        '        .get("https://api.example.com/v1/items")\n'
        '        .header("X-Api-Key", key.trim())\n'
        '        .header("X-Request-Id", env::var("REQUEST_ID").unwrap())\n'
        '        .header(reqwest::header::AUTHORIZATION, format!("Bearer {}", key))\n'
        "        .header(header_name, key.clone())\n"
        '        .header("Proxy-Authorization")\n'
        "        .header(PROXY_AUTHORIZATION, key.clone())\n"
        "        .send()\n"
        "        .await?;\n",
    )

    assert sent(document) == [
        ("env:.:API_KEY", ITEMS, "reqwest get(header authorization)", 6),
        ("env:.:API_KEY", ITEMS, "reqwest get(header proxy-authorization)", 6),
        ("env:.:API_KEY", ITEMS, "reqwest get(header x-api-key)", 6),
    ]


def test_basic_auth_carries_its_password_and_a_user_read_from_the_environment(tmp_path):
    document = scanned(
        tmp_path,
        "    let c = Client::new();\n"
        '    c.get("https://api.example.com/v1/a").basic_auth(env::var("USER_NAME")?, Some(env::var("PASS")?)).send().await?;\n'
        '    c.get("https://api.example.com/v1/b").basic_auth("admin", Some(env::var("PASS")?)).send().await?;\n'
        '    c.get("https://api.example.com/v1/c").basic_auth(env::var("TOKEN")?, None::<&str>).send().await?;\n'
        '    c.get("https://api.example.com/v1/d").basic_auth("token", None).send().await?;\n'
        '    c.get("https://api.example.com/v1/e").basic_auth("user", password).send().await?;\n'
        '    c.get("https://api.example.com/v1/f").basic_auth("user", Some()).send().await?;\n'
        '    c.get("https://api.example.com/v1/g").basic_auth().send().await?;\n',
    )

    assert sent(document) == [
        ("env:.:PASS", "endpoint:GET:api.example.com/v1/a", "reqwest get(basic_auth(password))", 5),
        ("env:.:PASS", "endpoint:GET:api.example.com/v1/b", "reqwest get(basic_auth(password))", 6),
        ("env:.:TOKEN", "endpoint:GET:api.example.com/v1/c", "reqwest get(basic_auth(user))", 7),
        (
            "env:.:USER_NAME",
            "endpoint:GET:api.example.com/v1/a",
            "reqwest get(basic_auth(user))",
            5,
        ),
    ]
    assert gaps(document) == [
        (
            9,
            "the key passed here is computed or comes from further away",
            "reqwest get(basic_auth(password))",
        ),
        (
            10,
            "the key passed here is computed or comes from further away",
            "reqwest get(basic_auth(password))",
        ),
    ]


def test_a_query_pair_named_as_a_keys_carries_one(tmp_path):
    document = scanned(
        tmp_path,
        '    let key = env::var("API_KEY").unwrap();\n'
        "    let c = Client::new();\n"
        '    c.get("https://api.example.com/v1/items").query(&[("api_key", key), ("page", page)]).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").query(&[(name, key)]).query(&params).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").query(&[("token", key, 1)]).send().await?;\n',
    )

    assert sent(document) == [("env:.:API_KEY", ITEMS, "reqwest get(query[api_key])", 6)]
    assert gaps(document) == []


def test_reqwest_get_carries_a_key_only_in_its_query(tmp_path):
    document = scanned(
        tmp_path,
        '    let token = env::var("TOKEN").unwrap();\n'
        '    reqwest::get(format!("https://api.example.com/v1/items?token={}", token)).await?;\n'
        '    reqwest::blocking::get(format!("https://api.example.com/v1/items?page={}", token))?;\n'
        '    reqwest::blocking::get(format!("https://api.example.com/v1/b?api_key={}", token))?;\n'
        '    reqwest::get("https://api.example.com/v1/items").await?;\n'
        "    reqwest::get().await?;\n"
        "    let c = reqwest::blocking::Client::new();\n"
        '    c.get("https://api.example.com/v1/sent").send().bearer_auth(&token);\n',
    )

    assert sent(document) == [
        (
            "env:.:TOKEN",
            "endpoint:GET:api.example.com/v1/b",
            "reqwest::blocking::get(query[api_key])",
            7,
        ),
        ("env:.:TOKEN", ITEMS, "reqwest::get(query[token])", 5),
    ]
    assert gaps(document) == []


def test_default_headers_of_a_built_client_go_with_each_request_unless_it_sets_its_own(tmp_path):
    document = scanned(
        tmp_path,
        '    let key = env::var("API_KEY").unwrap();\n'
        "    let mut headers = HeaderMap::new();\n"
        '    headers.insert(AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {key}")).unwrap());\n'
        '    headers.append(header::HeaderName::from_static("x-api-key"), env::var(KEY_NAME).unwrap().parse().unwrap());\n'
        '    headers.insert("x-trace", HeaderValue::from_static("trace"));\n'
        '    headers.insert(HeaderName::from_str(name).unwrap(), HeaderValue::from_static("x"));\n'
        '    headers.insert(HeaderName::from_static(a, b), HeaderValue::from_static("x"));\n'
        "    headers.insert(PROXY_AUTHORIZATION, key.parse::<HeaderValue>().unwrap());\n"
        "    headers.insert(KEY_HEADER, HeaderValue::from_str(&key).unwrap());\n"
        "    headers.insert(CONTENT_TYPE, ct);\n"
        '    headers.insert("X-Session-Token", ct);\n'
        "    headers.insert(header::USER_AGENT);\n"
        '    other_map.insert("X-Leak-Token", key.clone());\n'
        "    let client = Client::builder()\n"
        "        .timeout(t)\n"
        "        .default_headers(headers)\n"
        "        .build()\n"
        '        .expect("a client");\n'
        '    client.get("https://api.example.com/v1/items").send().await?;\n'
        '    client.get("https://api.example.com/v1/own").header("X-Api-Key", key.as_str()).send().await?;\n'
        '    client.get("https://api.example.com/v1/bearer").bearer_auth(&key).send().await?;\n',
        head=(
            "use reqwest::header::{self, HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, PROXY_AUTHORIZATION};\n"
            'const KEY_NAME: &str = "NAMED_KEY";\n'
            'const KEY_HEADER: &str = "X-Other-Token";\n'
        ),
    )

    own, bearer = "endpoint:GET:api.example.com/v1/own", "endpoint:GET:api.example.com/v1/bearer"
    shared = [
        ("env:.:API_KEY", "header proxy-authorization"),
        ("env:.:API_KEY", "header x-other-token"),
        ("env:.:NAMED_KEY", "header x-api-key"),
    ]
    assert sent(document) == sorted(
        [
            *((key, bearer, f"reqwest get({how})", 27) for key, how in shared),
            ("env:.:API_KEY", bearer, "reqwest get(bearer_auth)", 27),
            *((key, ITEMS, f"reqwest get({how})", 25) for key, how in shared),
            ("env:.:API_KEY", ITEMS, "reqwest get(header authorization)", 25),
            *(
                (key, own, f"reqwest get({how})", 26)
                for key, how in shared
                if key != "env:.:NAMED_KEY"
            ),
            ("env:.:API_KEY", own, "reqwest get(header authorization)", 26),
            ("env:.:API_KEY", own, "reqwest get(header x-api-key)", 26),
        ]
    )
    # `ct` is followed nowhere: a gap on each call the client makes.
    assert [text for _, _, text in gaps(document)] == ["reqwest get(header x-session-token)"] * 3


def test_default_headers_that_cannot_be_read_are_listed(tmp_path):
    document = scanned(
        tmp_path,
        '    let key = env::var("API_KEY").unwrap();\n'
        "    let made = Client::builder().default_headers(make_headers()).build().unwrap();\n"
        '    made.get("https://api.example.com/v1/items").bearer_auth(&key).send().await?;\n'
        "    let twice = HeaderMap::new();\n"
        "    let twice = HeaderMap::new();\n"
        "    let other = Vec::new();\n"
        "    let b = reqwest::ClientBuilder::new().default_headers(&twice).default_headers().build()?;\n"
        '    b.get("https://api.example.com/v1/b").send().await?;\n'
        "    let v = reqwest::ClientBuilder::new().default_headers(other).build()?;\n"
        '    v.get("https://api.example.com/v1/v").send().await?;\n'
        # A builder that is not reqwest's makes no client.
        "    let n = Other::builder().default_headers(&twice).build()?;\n"
        '    n.get("https://api.example.com/v1/n").bearer_auth(&key).send().await?;\n',
    )

    assert sent(document) == [("env:.:API_KEY", ITEMS, "reqwest get(bearer_auth)", 6)]
    # Line 6 carries a key in its Authorization header: headers not read there are no gap of their own.
    assert gaps(document) == [
        (
            11,
            "an HTTP call passes headers that cannot be read statically",
            "reqwest default_headers(...)",
        ),
        (
            13,
            "an HTTP call passes headers that cannot be read statically",
            "reqwest default_headers(...)",
        ),
    ]


def test_a_client_is_made_given_or_held_and_anything_else_is_no_client(tmp_path):
    document = scanned(
        tmp_path,
        '    let key = env::var("API_KEY").unwrap();\n'
        "    let a = (reqwest::Client::default());\n"
        '    a.get("https://api.example.com/v1/a").bearer_auth(&key).send().await?;\n'
        '    (&shared).get("https://api.example.com/v1/b").bearer_auth(&key).send().await?;\n'
        '    owned.clone().get("https://api.example.com/v1/c").bearer_auth(&key).send().await?;\n'
        '    plain.get("https://api.example.com/v1/d").bearer_auth(&key).send().await?;\n'
        '    map.get("https://api.example.com/v1/e").bearer_auth(&key).send().await?;\n'
        '    self.client.get("https://api.example.com/v1/f").bearer_auth(&key).send().await?;\n'
        '    make().get("https://api.example.com/v1/g").bearer_auth(&key).send().await?;\n'
        '    Client::builder().get("https://api.example.com/v1/h").bearer_auth(&key).send().await?;\n'
        '    a.json("https://api.example.com/v1/i").bearer_auth(&key).send().await?;\n'
        "    a.get.bearer_auth(&key);\n"
        "    let b = ();\n"
        '    b.get("https://api.example.com/v1/j").bearer_auth(&key).send().await?;\n',
        head="fn other(shared: &Client, owned: reqwest::blocking::Client, plain: u32, (x, y): (u8, u8), map: HashMap) {}\n",
    )
    # The parameters are of another function: only the made client is one here.
    assert [dst for _, dst, _, _ in sent(document)] == ["endpoint:GET:api.example.com/v1/a"]


def test_a_client_given_as_a_parameter_is_one(tmp_path):
    source = (
        "use reqwest::Client;\n"
        "async fn run(shared: &Client, owned: &mut reqwest::blocking::Client, plain: u32, (x, y): (u8, u8), &self) {\n"
        '    let key = std::env::var("API_KEY").unwrap();\n'
        "    let (x2, y2) = (1, 2);\n"
        '    shared.get("https://api.example.com/v1/a").bearer_auth(&key).send().await;\n'
        '    owned.get("https://api.example.com/v1/b").bearer_auth(&key).send();\n'
        '    plain.get("https://api.example.com/v1/c").bearer_auth(&key).send();\n'
        '    missing.get("https://api.example.com/v1/d").bearer_auth(&key).send();\n'
        "}\n"
        'static S: () = (|| { other.get("https://api.example.com/v1/e").bearer_auth(&k).send(); })();\n'
    )
    source += (
        'static T: () = Client::new().get("https://api.example.com/v1/t").bearer_auth(K).send();\n'
    )
    document = scan(write_tree(tmp_path, {"src/lib.rs": source}))

    assert [dst for _, dst, _, _ in sent(document)] == [
        "endpoint:GET:api.example.com/v1/a",
        "endpoint:GET:api.example.com/v1/b",
    ]
    # A key named outside any function is followed nowhere.
    assert [(line, text) for line, _, text in gaps(document)] == [(11, "reqwest get(bearer_auth)")]


def test_a_key_written_out_is_recorded_by_its_place_and_never_its_text(tmp_path):
    document = scanned(
        tmp_path,
        f'    let token = "{SECRET}";\n'
        "    Client::new()\n"
        '        .get("https://api.example.com/v1/items")\n'
        '        .header("Authorization", format!("Bearer {}", token))\n'
        f'        .header("X-Api-Key", r"{SECRET}")\n'
        f'        .header("X-Auth-Token", "line\\n{SECRET}")\n'
        "        .send()\n"
        "        .await?;\n",
    )

    assert sent(document) == [("file:src/main.rs", ITEMS, "value-in-code", 6)] * 3
    assert SECRET not in to_json(document)


def test_a_url_that_is_computed_is_unresolved_and_goes_to_the_http_operation(tmp_path):
    document = scanned(
        tmp_path,
        '    let base = env::var("BASE_URL").unwrap();\n'
        '    let key = env::var("API_KEY").unwrap();\n'
        "    let c = Client::new();\n"
        '    c.get(format!("{base}/v1")).bearer_auth(&key).send().await?;\n'
        "    c.get(url).bearer_auth(&key).send().await?;\n"
        '    c.get(reqwest::Url::parse("https://api.example.com/v1/items").unwrap()).bearer_auth(&key).send().await?;\n',
    )

    assert sent(document) == [
        ("env:.:API_KEY", ITEMS, "reqwest get(bearer_auth)", 9),
        ("env:.:API_KEY", "operation:http:GET", "reqwest get(bearer_auth)", 8),
        ("env:.:API_KEY", "operation:http:GET($BASE_URL)", "reqwest get(bearer_auth)", 7),
    ]
    assert gaps(document) == [
        (7, "a key is sent to a URL that is not written out", "reqwest get(bearer_auth)"),
        (8, "a key is sent to a URL that is not written out", "reqwest get(bearer_auth)"),
    ]


def test_a_key_that_cannot_be_followed_is_unresolved(tmp_path):
    document = scanned(
        tmp_path,
        '    let twice = env::var("A_KEY").unwrap();\n'
        '    let twice = env::var("B_KEY").unwrap();\n'
        '    let assigned = env::var("C_KEY").unwrap();\n'
        "    assigned = other;\n"
        '    let added = env::var("D_KEY").unwrap();\n'
        '    added += "x";\n'
        "    let c = Client::new();\n"
        '    c.get("https://api.example.com/v1/items").bearer_auth(&twice).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(&assigned).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(&added).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(lookup("K")).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(env::var(name).unwrap()).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(env::var("not a name").unwrap()).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(key.len()).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(a - b).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(String::from(a, b)).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(&mut ()).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(println!("{}", k)).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(c.get("x")).send().await?;\n',
    )

    assert sent(document) == []
    assert [line for line, _, _ in gaps(document)] == list(range(11, 23))


def test_a_key_is_followed_through_lets_wrappers_and_concatenation(tmp_path):
    document = scanned(
        tmp_path,
        '    let a = String::from(dotenvy::var("A_KEY").unwrap());\n'
        '    let b = a.to_owned() + &(env::var_os("B_KEY").unwrap().into_string().unwrap());\n'
        '    let c = format!("{0}:{1}:{name:?}:{{}}:{2}", b, &a, name = &a);\n'
        '    let d = format!("{}{}", env::var("X").unwrap(), b);\n'
        '    let e = format!(r"{x}", x = a);\n'
        "    let f = format!(TEMPLATE, a);\n"
        '    let g = format!("{unclosed", a);\n'
        "    let h = format!();\n"
        '    let i = format!("{} {}", a);\n'
        '    let j = format!("{5}", a);\n'
        '    let k = format!("{}", CONST_KEY);\n'
        "    let l = Client::new();\n"
        '    l.get("https://api.example.com/v1/items")\n'
        '        .header("X-A-Token", c)\n'
        '        .header("X-B-Token", d)\n'
        '        .header("X-C-Token", e)\n'
        '        .header("X-D-Token", f)\n'
        '        .header("X-E-Token", g)\n'
        '        .header("X-F-Token", i)\n'
        '        .header("X-G-Token", j)\n'
        '        .header("X-H-Token", h)\n'
        '        .header("X-I-Token", k)\n'
        '        .header("X-J-Token", format!("{{abc}}"))\n'
        '        .header("X-K-Token", format!("{}", &a))\n'
        "        .send()\n"
        "        .await?;\n",
        head='const CONST_KEY: &str = "not-a-secret-but-written";\n',
    )

    assert sent(document) == [
        ("env:.:A_KEY", ITEMS, "reqwest get(header x-a-token)", 17),
        ("env:.:A_KEY", ITEMS, "reqwest get(header x-b-token)", 17),
        ("env:.:A_KEY", ITEMS, "reqwest get(header x-c-token)", 17),
        ("env:.:A_KEY", ITEMS, "reqwest get(header x-f-token)", 17),
        ("env:.:A_KEY", ITEMS, "reqwest get(header x-k-token)", 17),
        ("env:.:B_KEY", ITEMS, "reqwest get(header x-a-token)", 17),
        ("env:.:B_KEY", ITEMS, "reqwest get(header x-b-token)", 17),
        ("env:.:X", ITEMS, "reqwest get(header x-b-token)", 17),
        ("file:src/main.rs", ITEMS, "value-in-code", 17),
        ("file:src/main.rs", ITEMS, "value-in-code", 17),
    ]
    assert [text for _, _, text in gaps(document)] == [
        "reqwest get(header x-d-token)",
        "reqwest get(header x-e-token)",
        "reqwest get(header x-g-token)",
        "reqwest get(header x-h-token)",
    ]


def test_a_chain_of_lets_longer_than_the_bound_is_not_followed(tmp_path):
    lets = '    let k0 = env::var("API_KEY").unwrap();\n' + "".join(
        f"    let k{n} = k{n - 1};\n" for n in range(1, 10)
    )
    document = scanned(
        tmp_path,
        lets
        + "    let c = Client::new();\n"
        + '    c.get("https://api.example.com/v1/a").bearer_auth(&k5).send().await?;\n'
        + '    c.get("https://api.example.com/v1/b").bearer_auth(&k9).send().await?;\n',
    )

    assert [dst for _, dst, _, _ in sent(document)] == ["endpoint:GET:api.example.com/v1/a"]
    assert [text for _, _, text in gaps(document)] == ["reqwest get(bearer_auth)"]


def test_a_deep_expression_is_cut_off_not_overflowed(tmp_path):
    deep = " + ".join(["a"] * 3000)
    document = scanned(
        tmp_path,
        '    let a = env::var("API_KEY").unwrap();\n'
        f"    let deep = {deep};\n"
        '    Client::new().get("https://api.example.com/v1/items").bearer_auth(deep).send().await?;\n',
    )

    assert [dst for _, dst, _, _ in sent(document)] == [ITEMS]


def test_a_client_a_request_and_a_builder_are_followed_only_so_far(tmp_path):
    parens = "(" * 70 + "Client::new()" + ")" * 70
    lets = "    let c0 = Client::new();\n" + "".join(
        f"    let c{n} = c{n - 1};\n" for n in range(1, 9)
    )
    long_builder = "Client::builder()" + ".timeout(t)" * 70 + ".build()?"
    long_request = '.get("https://api.example.com/v1/long")' + ".timeout(t)" * 70
    document = scanned(
        tmp_path,
        '    let key = env::var("API_KEY").unwrap();\n'
        + lets
        + f"    let built = {long_builder};\n"
        + f'    {parens}.get("https://api.example.com/v1/parens").bearer_auth(&key).send().await?;\n'
        + '    c5.get("https://api.example.com/v1/near").bearer_auth(&key).send().await?;\n'
        + '    c8.get("https://api.example.com/v1/far").bearer_auth(&key).send().await?;\n'
        + '    built.get("https://api.example.com/v1/built").bearer_auth(&key).send().await?;\n'
        + f"    c0{long_request}.bearer_auth(&key).send().await?;\n",
    )

    assert [dst for _, dst, _, _ in sent(document)] == ["endpoint:GET:api.example.com/v1/near"]


def test_text_found_through_a_name_is_never_part_of_an_endpoint(tmp_path):
    """A string a `let`, a `const` or a format argument holds is no text of the URL it is put in, but where it starts it."""
    document = scanned(
        tmp_path,
        f'    let key = "{SECRET}";\n'
        '    let url = format!("https://api.example.com/v1/{}/items", key);\n'
        '    let written = "https://api.example.com/v1/written";\n'
        "    let c = Client::new();\n"
        '    c.get(&url).bearer_auth(env::var("API_KEY").unwrap()).send().await?;\n'
        '    c.get(format!("https://api.example.com/v2/{TOK}/x")).bearer_auth(env::var("API_KEY").unwrap()).send().await?;\n'
        '    c.get(format!("{BASE}/items")).bearer_auth(env::var("API_KEY").unwrap()).send().await?;\n'
        '    c.get(BASE.to_string() + "/plus").bearer_auth(env::var("API_KEY").unwrap()).send().await?;\n'
        '    c.get(written).bearer_auth(env::var("API_KEY").unwrap()).send().await?;\n'
        '    let plus = BASE.to_string() + "/let";\n'
        '    c.get(&plus).bearer_auth(env::var("API_KEY").unwrap()).send().await?;\n'
        '    c.get("https://api.example.com/v1/k").header("X-Api-Key", key).send().await?;\n'
        # Text that looks like no key is kept out of the path all the same: by where it came from, not by its look.
        '    let seg = "orders";\n'
        '    c.get(format!("https://api.example.com/v4/{}/x", seg)).bearer_auth(env::var("API_KEY").unwrap()).send().await?;\n'
        '    c.get(format!("https://api.example.com/v3/{SEG}/x")).bearer_auth(env::var("API_KEY").unwrap()).send().await?;\n',
        head=(
            'const SEG: &str = "accounts";\n'
            'const TOK: &str = "sk_live_RSCONSTSECRET123456";\n'
            'const BASE: &str = "https://api.example.com/v1";\n'
        ),
    )

    assert sorted(dst for _, dst, _, _ in sent(document)) == [
        "endpoint:GET:api.example.com/v1/items",
        "endpoint:GET:api.example.com/v1/k",
        "endpoint:GET:api.example.com/v1/let",
        "endpoint:GET:api.example.com/v1/plus",
        "endpoint:GET:api.example.com/v1/written",
        "endpoint:GET:api.example.com/v1/{}/items",
        "endpoint:GET:api.example.com/v2/{}/x",
        "endpoint:GET:api.example.com/v3/{}/x",
        "endpoint:GET:api.example.com/v4/{}/x",
    ]
    # A key held in a name is a key written out: its place, never its text.
    assert ("file:src/main.rs", "endpoint:GET:api.example.com/v1/k", "value-in-code", 18) in sent(
        document
    )
    assert SECRET not in to_json(document)
    assert "RSCONSTSECRET" not in to_json(document)


def test_a_format_index_that_is_no_ascii_number_is_no_index(tmp_path):
    document = scanned(
        tmp_path,
        '    let key = env::var("API_KEY").unwrap();\n'
        "    let c = Client::new();\n"
        '    c.get("https://api.example.com/v1/items").header("Authorization", format!("Bearer {²}", key)).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").header("X-Api-Key", format!("{99999}", key)).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").header("X-Auth-Token", format!("{0}", key)).send().await?;\n',
    )

    assert sent(document) == [("env:.:API_KEY", ITEMS, "reqwest get(header x-auth-token)", 8)]
    assert [line for line, _, _ in gaps(document)] == [6, 7]


def test_a_name_used_many_times_in_many_lets_is_followed_once_each(tmp_path, monkeypatch):
    calls = []
    followed = rust._Http.followed

    def counted(self, *given):
        calls.append(1)
        return followed(self, *given)

    monkeypatch.setattr(rust._Http, "followed", counted)
    lets = '    let a0 = env::var("API_KEY").unwrap();\n' + "".join(
        f"    let a{n} = {' + '.join([f'a{n - 1}'] * 60)};\n" for n in range(1, 6)
    )
    document = scanned(
        tmp_path,
        lets
        + '    Client::new().get("https://api.example.com/v1/items").bearer_auth(a5).send().await?;\n',
    )

    assert [dst for _, dst, _, _ in sent(document)] == [ITEMS]
    assert len(calls) < 1_000  # 60 ** 5 without each name followed once


def test_a_value_too_long_to_follow_is_computed(tmp_path):
    """Past MAX_STEPS expressions a value's later parts are not followed; past MAX_PIECES its text is not kept."""
    late = " + ".join(['"x"'] * 2100) + " + a"
    long_url = "BASE.to_string()" + ' + "/a"' * 70
    document = scanned(
        tmp_path,
        '    let a = env::var("API_KEY").unwrap();\n'
        f"    let late = String::new() + {late};\n"
        "    let c = Client::new();\n"
        '    c.get("https://api.example.com/v1/items").bearer_auth(late).send().await?;\n'
        f"    c.get({long_url}).bearer_auth(a).send().await?;\n",
        head='const BASE: &str = "https://api.example.com/v1";\n',
    )

    assert [dst for _, dst, _, _ in sent(document)] == ["operation:http:GET"]
    assert [text for _, _, text in gaps(document)] == [
        "reqwest get(bearer_auth)",
        "reqwest get(bearer_auth)",
    ]


def test_a_deeply_nested_expression_is_cut_off_not_overflowed(tmp_path):
    nested = "(" * 3000 + "a" + ")" * 3000
    document = scanned(
        tmp_path,
        '    let a = env::var("API_KEY").unwrap();\n'
        '    Client::new().get("https://api.example.com/v1/items")'
        f".bearer_auth({nested}).send().await?;\n",
    )

    assert sent(document) == []
    assert [text for _, _, text in gaps(document)] == ["reqwest get(bearer_auth)"]


def test_a_name_s_text_stays_in_a_url_by_the_python_reader_s_rule(tmp_path):
    """A base URL, a safe host after `https://` or a `/`-path a name holds stays; a name that says it holds a key never."""
    document = scanned(
        tmp_path,
        "    let c = Client::new();\n"
        '    let host = "h2.example.com";\n'
        '    let mixed = String::from("https://h3.example.com") + "/v1/" + &env::var("SEG").unwrap();\n'
        '    c.get(format!("https://h.example.com{}", PATH)).bearer_auth(env::var("A_KEY").unwrap()).send().await?;\n'
        '    c.get(format!("https://{}/v1", host)).bearer_auth(env::var("A_KEY").unwrap()).send().await?;\n'
        '    c.get(format!("https://h.example.com{}", API_TOKEN)).bearer_auth(env::var("A_KEY").unwrap()).send().await?;\n'
        '    c.get(format!("https://h.example.com/v1?q={}", PATH)).bearer_auth(env::var("A_KEY").unwrap()).send().await?;\n'
        '    c.get(&mixed).bearer_auth(env::var("A_KEY").unwrap()).send().await?;\n'
        '    let api_token = "/v9/items";\n'
        '    c.get(format!("https://h.example.com{}", api_token)).bearer_auth(env::var("A_KEY").unwrap()).send().await?;\n'
        '    let batch = String::from("https://h4.example.com") + "/v1:batch";\n'
        '    c.get(&batch).bearer_auth(env::var("A_KEY").unwrap()).send().await?;\n',
        head=(
            'const PATH: &str = "/v1/items";\nconst API_TOKEN: &str = "/sk_live_RSPATHTOKEN0123";\n'
        ),
    )

    # A name that says it holds a key is never part of a URL: the URL is not written out.
    assert sorted((dst, line) for _, dst, _, line in sent(document)) == [
        ("endpoint:GET:h.example.com/v1", 12),
        ("endpoint:GET:h.example.com/v1/items", 9),
        ("endpoint:GET:h2.example.com/v1", 10),
        ("endpoint:GET:h3.example.com/v1/{}", 13),
        ("endpoint:GET:h4.example.com/v1:batch", 17),
        ("operation:http:GET", 11),
        ("operation:http:GET", 15),
    ]
    assert "RSPATHTOKEN" not in to_json(document)


def test_a_header_or_query_name_that_is_no_token_is_never_recorded(tmp_path):
    """A constant used as a header's name may hold anything: only a header token is ever recorded."""
    document = scanned(
        tmp_path,
        '    let key = env::var("API_KEY").unwrap();\n'
        "    let c = Client::new();\n"
        '    c.get("https://api.example.com/v1/items").header(HDR, &key).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").header("x token", &key).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").header(HeaderName::from_static("x:token"), &key).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").query(&[("x=sk_live_RSQUERY0123&api_key", &key)]).send().await?;\n'
        "    let mut h = HeaderMap::new();\n"
        "    h.insert(HDR, key.parse().unwrap());\n"
        "    let d = Client::builder().default_headers(h).build()?;\n"
        '    d.get("https://api.example.com/v1/items").send().await?;\n',
        head='use reqwest::header::{HeaderMap, HeaderName};\nconst HDR: &str = "x-token-sk_live_RSHEADER0123";\n',
    )

    assert sent(document) == []
    assert [(line, why) for line, why, _ in gaps(document)] == [
        (8, "an HTTP call passes headers that cannot be read statically"),
        (9, "an HTTP call passes headers that cannot be read statically"),
        (10, "an HTTP call passes headers that cannot be read statically"),
        (15, "an HTTP call passes headers that cannot be read statically"),
    ]
    assert "RSHEADER" not in to_json(document)
    assert "RSQUERY" not in to_json(document)


def test_a_name_bound_by_a_pattern_or_a_parameter_is_not_followed_to_a_let_of_it(tmp_path):
    """`for token in ...`, a `match` arm, `if let`, `while let`, a closure's or function's parameter: not the `let`."""
    lines = [
        "for token in tokens.iter() {{ {call} }}",
        "match t {{ Some(token) => {{ {call} }} _ => {{}} }}",
        "if let Some(token) = t {{ {call} }}",
        "if let Pair {{ token, .. }} = t {{ {call} }}",
        "while let Some(token) = t.next() {{ {call} }}",
        "let (token, _) = pair; {call}",
        # a closure is a function of its own: its parameter is a binding there, as a `let` after it is
        'let f = |token, x: u8| {{ let c = Client::new(); {call} let token = env::var("ADMIN_TOKEN").unwrap(); }};',
    ]
    call = 'c.get("https://api.example.com/v1/items").bearer_auth(token).send();'
    for line in lines:
        document = scanned(
            tmp_path,
            '    let token = env::var("ADMIN_TOKEN").unwrap();\n'
            "    let c = Client::new();\n"
            f"    {line.format(call=call)}\n",
        )
        assert sent(document) == [], line
        assert [why for _, why, _ in gaps(document)] == [
            "the key passed here is computed or comes from further away"
        ], line


def test_a_parameter_is_one_more_binding_of_its_name(tmp_path):
    source = (
        "use std::env;\nuse reqwest::Client;\n"
        "async fn run(token: String, c: Client) {\n"
        '    let token = env::var("ADMIN_TOKEN").unwrap();\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(&token).send().await;\n'
        "}\n"
        "async fn other((token, _): (String, u8), c: &Client) {\n"
        '    let token = env::var("ADMIN_TOKEN").unwrap();\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(&token).send().await;\n'
        "}\n"
    )
    document = scan(write_tree(tmp_path, {"src/main.rs": source}))

    assert sent(document) == []
    assert [line for line, _, _ in gaps(document)] == [5, 9]


def test_request_headers_are_read_and_those_that_cannot_be_read_are_listed(tmp_path):
    document = scanned(
        tmp_path,
        "    let mut defaults = HeaderMap::new();\n"
        '    defaults.insert("x-api-key", env::var("OLD_KEY").unwrap().parse().unwrap());\n'
        '    defaults.insert("x-other-key", env::var("KEPT_KEY").unwrap().parse().unwrap());\n'
        "    let c = Client::builder().default_headers(defaults).build()?;\n"
        "    let mut own = HeaderMap::with_capacity(2);\n"
        '    own.insert("x-api-key", env::var("NEW_KEY").unwrap().parse().unwrap());\n'
        "    let n = own.len();\n"
        '    c.get("https://api.example.com/v1/own").headers(own).send().await?;\n'
        "    let plain = Client::new();\n"
        '    plain.get("https://api.example.com/v1/made").headers(make()).send().await?;\n'
        '    plain.get("https://api.example.com/v1/named").header(name, "v").send().await?;\n'
        "    let mut more = HeaderMap::new();\n"
        "    more.extend(other);\n"
        '    plain.get("https://api.example.com/v1/extended").headers(more).send().await?;\n'
        "    let mut lent = HeaderMap::new();\n"
        "    fill(&mut lent);\n"
        '    plain.get("https://api.example.com/v1/lent").headers(lent).send().await?;\n'
        "    let mut computed = HeaderMap::new();\n"
        '    computed.insert(name, "v".parse().unwrap());\n'
        "    let mut read = HeaderMap::new();\n"
        '    read.insert("x-trace", "1".parse().unwrap());\n'
        '    let _ = read.get("x-trace");\n'
        '    plain.get("https://api.example.com/v1/read").headers(read).send().await?;\n'
        '    plain.get("https://api.example.com/v1/computed").headers(computed).send().await?;\n'
        "    let mut twice = HeaderMap::new();\n"
        '    twice.insert("x-api-key", env::var("FIRST_KEY").unwrap().parse().unwrap());\n'
        '    plain.get("https://api.example.com/v1/twice").header("X-Api-Key", env::var("LAST_KEY").unwrap()).headers(twice).bearer_auth(env::var("B_KEY").unwrap()).bearer_auth(env::var("C_KEY").unwrap()).send().await?;\n',
        head="use reqwest::header::HeaderMap;\n",
    )

    # `.header` and `bearer_auth` append (both bearer tokens go); `.headers(map)` replaces its names.
    assert [(src, dst, how) for src, dst, how, _ in sent(document)] == [
        ("env:.:B_KEY", "endpoint:GET:api.example.com/v1/twice", "reqwest get(bearer_auth)"),
        ("env:.:C_KEY", "endpoint:GET:api.example.com/v1/twice", "reqwest get(bearer_auth)"),
        (
            "env:.:FIRST_KEY",
            "endpoint:GET:api.example.com/v1/twice",
            "reqwest get(header x-api-key)",
        ),
        (
            "env:.:KEPT_KEY",
            "endpoint:GET:api.example.com/v1/own",
            "reqwest get(header x-other-key)",
        ),
        ("env:.:NEW_KEY", "endpoint:GET:api.example.com/v1/own", "reqwest get(header x-api-key)"),
    ]
    assert gaps(document) == [
        (line, "an HTTP call passes headers that cannot be read statically", text)
        for line, text in [
            (14, "reqwest headers(...)"),
            (15, "reqwest header(...)"),
            (18, "reqwest headers(...)"),
            (21, "reqwest headers(...)"),
            (28, "reqwest headers(...)"),
        ]
    ]


def test_a_format_argument_that_is_an_expression_is_followed(tmp_path):
    document = scanned(
        tmp_path,
        "    let c = Client::new();\n"
        '    c.post(format!("{}/v1/b", env::var("BASE_URL").unwrap())).bearer_auth(env::var("A_KEY").unwrap()).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(format!("Bearer {}", String::from(env::var("B_KEY").unwrap()))).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(format!("{}", format!("{}", env::var("C_KEY").unwrap()))).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(format!("{}", env::var("E_KEY").unwrap() junk)).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(format!("{t}", t = env::var("D_KEY").unwrap())).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").bearer_auth(format!("{t}", t = )).send().await?;\n',
    )

    assert sent(document) == [
        ("env:.:A_KEY", "operation:http:POST($BASE_URL)", "reqwest post(bearer_auth)", 5),
        ("env:.:B_KEY", ITEMS, "reqwest get(bearer_auth)", 6),
        ("env:.:C_KEY", ITEMS, "reqwest get(bearer_auth)", 7),
        ("env:.:D_KEY", ITEMS, "reqwest get(bearer_auth)", 9),
    ]
    assert [line for line, _, _ in gaps(document)] == [5, 8, 10]


def test_a_basic_auth_user_with_no_password_is_the_key(tmp_path):
    document = scanned(
        tmp_path,
        "    let c = Client::new();\n"
        f'    c.get("https://api.example.com/v1/items").basic_auth("{SECRET}", None::<&str>).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").basic_auth(USER, None::<&str>).send().await?;\n'
        f'    c.get("https://api.example.com/v1/items").basic_auth("{SECRET}", Some("")).send().await?;\n'
        f'    c.get("https://api.example.com/v1/items").basic_auth("{SECRET}", Some(env::var("PW").unwrap())).send().await?;\n'
        '    c.get("https://api.example.com/v1/items").basic_auth(env::var("U_KEY").unwrap(), Some("x")).send().await?;\n',
        head=f'const USER: &str = "{SECRET}";\n',
    )

    assert sent(document) == [
        ("env:.:PW", ITEMS, "reqwest get(basic_auth(password))", 9),
        ("env:.:U_KEY", ITEMS, "reqwest get(basic_auth(user))", 10),
        ("file:src/main.rs", ITEMS, "value-in-code", 6),
        ("file:src/main.rs", ITEMS, "value-in-code", 7),
        ("file:src/main.rs", ITEMS, "value-in-code", 8),
        ("file:src/main.rs", ITEMS, "value-in-code", 10),
    ]
    assert SECRET not in to_json(document)


def test_a_format_argument_with_a_comment_in_it_is_no_expression(tmp_path):
    document = scanned(
        tmp_path,
        "    let c = Client::new();\n"
        '    c.get("https://api.example.com/v1/items").bearer_auth(format!("{}", env::var("E_KEY").unwrap() // a note\n'
        "    )).send().await?;\n",
    )

    assert sent(document) == []
    assert [line for line, _, _ in gaps(document)] == [5]
