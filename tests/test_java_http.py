"""Java: where a key an HTTP call carries goes (`readers/java_http.py`): the JDK's HttpRequest, OkHttp, and Spring's clients."""

from __future__ import annotations

from pathlib import Path

from conftest import edges, write_tree

from keylineage.readers import java_http
from keylineage.scan import scan, to_json

SECRET = "sk_live_0123456789abcdefghij"


def scanned(tmp_path: Path, files: dict[str, str]) -> dict:
    return scan(write_tree(tmp_path, files))


def sent(document: dict) -> list[tuple[str, str, int, str]]:
    """Each key sent: (what is sent, where to, the line, through what)."""
    return sorted(
        (edge["src"].removeprefix("env:.:"), edge["dst"], place["line"], edge["attrs"]["through"])
        for edge in edges(document, "sent-to")
        for place in edge["evidence"]
    )


def literals(document: dict) -> list[tuple[str, str, int, str]]:
    return sorted(
        (edge["src"], edge["dst"], place["line"], place["text"])
        for edge in edges(document, "value-in-code")
        for place in edge["evidence"]
    )


def hosts(document: dict) -> list[tuple[str, str]]:
    return sorted((edge["src"], edge["dst"]) for edge in edges(document, "on"))


def gaps(document: dict) -> list[tuple[int, str, str]]:
    return sorted(
        (u["line"], u["reason"], u["text"])
        for u in document["unresolved"]
        if u["reader"] == "java.key-sent"
    )


COMPUTED = "the key passed here is computed or comes from further away"
NOT_WRITTEN = "a key is sent to a URL that is not written out"
OPAQUE = "an HTTP call passes headers that cannot be read statically"

JDK = """\
import java.net.URI;
import java.net.http.HttpRequest;
import static java.lang.System.getenv;

class Jdk {
    static final String NAME = "API_KEY";

    void f() throws Exception {
        String key = System.getenv(NAME);
        HttpRequest a = HttpRequest.newBuilder(URI.create("https://api.example.com/v1/a"))
            .header("Authorization", "Bearer " + key)
            .header("Accept", "application/json")
            .POST(body).build();
        HttpRequest.Builder b = HttpRequest.newBuilder().uri(new URI("https://api.example.com/v1/b"));
        b.setHeader("X-Api-Key", getenv("OTHER_KEY").trim());
        b.method("PATCH", body);
        HttpRequest r = b.build();
        HttpRequest c = HttpRequest.newBuilder().uri(URI.create(System.getenv("BASE") + "/v1/c"))
            .headers("Authorization", String.format("Bearer %s", key), "Accept", "x").GET().build();
        HttpRequest d = HttpRequest.newBuilder()
            .uri(URI.create("https://api.example.com/v1/d?api_key=" + key)).build();
        HttpRequest g = java.net.http.HttpRequest.newBuilder()
            .uri(URI.create("https://api.example.com/v1/g"))
            .header("Authorization", compute()).HEAD().build();
    }
}
"""


def test_the_jdk_request_builder_sends_its_keys_to_its_endpoint(tmp_path):
    document = scanned(tmp_path, {"src/Jdk.java": JDK})

    assert sent(document) == [
        ("API_KEY", "endpoint:GET:api.example.com/v1/d", 20, "HttpRequest(query[api_key])"),
        ("API_KEY", "endpoint:POST:api.example.com/v1/a", 10, "HttpRequest(header Authorization)"),
        ("API_KEY", "operation:http:GET($BASE)", 18, "HttpRequest(header Authorization)"),
        ("OTHER_KEY", "endpoint:PATCH:api.example.com/v1/b", 17, "HttpRequest(header X-Api-Key)"),
    ]
    assert hosts(document) == [
        ("endpoint:GET:api.example.com/v1/d", "host:api.example.com"),
        ("endpoint:PATCH:api.example.com/v1/b", "host:api.example.com"),
        ("endpoint:POST:api.example.com/v1/a", "host:api.example.com"),
        ("operation:http:GET($BASE)", "provider:http"),
    ]
    assert gaps(document) == [
        (18, NOT_WRITTEN, "HttpRequest(header Authorization)"),
        (22, COMPUTED, "HttpRequest(header Authorization)"),
    ]


def test_a_key_written_out_is_recorded_by_its_place_only(tmp_path):
    java = f"""\
import java.net.URI;
import java.net.http.HttpRequest;
class Lit {{
    private static final String TOKEN = "{SECRET}";
    void f() {{
        HttpRequest.newBuilder().uri(URI.create("https://api.example.com/v1/e"))
            .header("Authorization", "Bearer {SECRET}").DELETE().build();
        HttpRequest.newBuilder().uri(URI.create("https://api.example.com/v1/f"))
            .header("X-Api-Key", TOKEN).build();
        HttpRequest.newBuilder().uri(URI.create("https://api.example.com/v1/g"))
            .header("Authorization", "Bearer ").build();
    }}
}}
"""
    document = scanned(tmp_path, {"src/Lit.java": java})

    assert literals(document) == [
        (
            "file:src/Lit.java",
            "endpoint:DELETE:api.example.com/v1/e",
            6,
            "HttpRequest(header Authorization) <a literal> DELETE api.example.com/v1/e",
        ),
        (
            "file:src/Lit.java",
            "endpoint:GET:api.example.com/v1/f",
            8,
            "HttpRequest(header X-Api-Key) <a literal> GET api.example.com/v1/f",
        ),
    ]
    assert sent(document) == [] and gaps(document) == []
    assert SECRET not in to_json(document)


OKHTTP = """\
import okhttp3.*;

class Ok {
    void f(String pw) {
        String cred = Credentials.basic(System.getenv("OK_USER"), System.getenv("OK_PASS"));
        Request a = new Request.Builder().url("https://ok.example.com/v1/a")
            .header("Authorization", cred).post(body).build();
        Request b = new Request.Builder().url(HttpUrl.parse("https://ok.example.com/v1/b"))
            .addHeader("Authorization", Credentials.basic("user", System.getenv("OK_PASS")))
            .put(body).build();
        String twice = System.getenv("T1");
        twice = System.getenv("T2");
        Request c = new Request.Builder().url("https://ok.example.com/v1/c")
            .header("X-Api-Key", twice).build();
        Request d = new Request.Builder().url("https://ok.example.com/v1/d")
            .header("X-Api-Key", System.getenv("D1")).header("X-Api-Key", System.getenv("D2"))
            .method("PATCH", body).build();
        Request e = new Request.Builder().url("https://ok.example.com/v1/e")
            .header("X-Api-Key", System.getenv("E1")).headers(Headers.of(map)).delete().build();
    }
}
"""


def test_okhttp_sends_its_headers_and_a_basic_login_by_its_password(tmp_path):
    document = scanned(tmp_path, {"src/Ok.java": OKHTTP})

    assert sent(document) == [
        ("D2", "endpoint:PATCH:ok.example.com/v1/d", 15, "OkHttp Request(header X-Api-Key)"),
        ("OK_PASS", "endpoint:POST:ok.example.com/v1/a", 6, "OkHttp Request(basic auth(password))"),
        ("OK_PASS", "endpoint:PUT:ok.example.com/v1/b", 8, "OkHttp Request(basic auth(password))"),
        ("OK_USER", "endpoint:POST:ok.example.com/v1/a", 6, "OkHttp Request(basic auth(user))"),
    ]
    # A user written out is no key: only a user read from the environment is.
    assert literals(document) == []
    # A variable given twice is not followed; headers replaced by an object of their own are not known.
    assert gaps(document) == [
        (13, COMPUTED, "OkHttp Request(header X-Api-Key)"),
        (18, OPAQUE, "OkHttp Request(headers)"),
    ]


def test_a_request_builder_is_okhttp_only_where_the_file_imports_it(tmp_path):
    document = scanned(
        tmp_path,
        {
            "src/NotOk.java": OKHTTP.replace("import okhttp3.*;", "import com.example.Request;"),
            "src/Named.java": OKHTTP.replace("import okhttp3.*;", "import okhttp3.Request;"),
        },
    )

    assert {
        file
        for file in (place["file"] for e in edges(document, "sent-to") for place in e["evidence"])
    } == {"src/Named.java"}


SPRING = """\
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.web.client.*;
import org.springframework.web.reactive.function.client.WebClient;

class Svc {
    @Value("${app.api-key}") private String apiKey;
    private final String token;
    private final WebClient web = WebClient.builder()
        .baseUrl("https://spring.example.com/api")
        .defaultHeader("X-Api-Key", apiKey)
        .defaultHeaders(h -> h.setBearerAuth(System.getenv("DEFAULT_TOKEN")))
        .build();
    private final RestClient rc;
    private final RestTemplate rest;

    Svc(@Value("${TOKEN}") String t, RestTemplate rest) {
        this.token = t;
        this.rest = rest;
        this.rc = RestClient.create("https://rc.example.com");
    }

    void f(String id) {
        web.get().uri("/v1/items/{id}", id).retrieve();
        web.post().uri("/v1/items").headers(h -> { h.setBearerAuth(token); h.set("Accept", "x"); }).retrieve();
        this.rc.method(HttpMethod.PUT).uri("/v1/rc").header(HttpHeaders.AUTHORIZATION, "Bearer " + this.token).retrieve();
        HttpHeaders headers = new HttpHeaders();
        headers.setBasicAuth("svc", System.getenv("REST_PASS"));
        headers.add("X-Api-Key", apiKey);
        HttpEntity<String> entity = new HttpEntity<>("body", headers);
        rest.exchange("https://rest.example.com/v1/x/{id}", HttpMethod.POST, entity, String.class, id);
        rest.postForObject("https://rest.example.com/v1/y", entity, String.class);
        rest.getForObject("https://rest.example.com/v1/z?token=" + token, String.class);
        rest.exchange("https://rest.example.com/v1/w", HttpMethod.GET, given, String.class);
        WebClient other = WebClient.create();
        other.get().uri(System.getenv("OTHER_BASE") + "/v1").header("Authorization", token).retrieve();
    }
}
"""


def test_spring_clients_send_their_defaults_and_each_request_its_own_headers(tmp_path):
    document = scanned(tmp_path, {"src/Svc.java": SPRING})

    assert sent(document) == [
        (
            "APP_API_KEY",
            "endpoint:GET:spring.example.com/api/v1/items/{}",
            24,
            "WebClient get(header X-Api-Key)",
        ),
        (
            "APP_API_KEY",
            "endpoint:POST:rest.example.com/v1/x/{}",
            31,
            "RestTemplate exchange(header X-Api-Key)",
        ),
        (
            "APP_API_KEY",
            "endpoint:POST:rest.example.com/v1/y",
            32,
            "RestTemplate postForObject(header X-Api-Key)",
        ),
        (
            "APP_API_KEY",
            "endpoint:POST:spring.example.com/api/v1/items",
            25,
            "WebClient post(header X-Api-Key)",
        ),
        (
            "DEFAULT_TOKEN",
            "endpoint:GET:spring.example.com/api/v1/items/{}",
            24,
            "WebClient get(bearer auth)",
        ),
        (
            "REST_PASS",
            "endpoint:POST:rest.example.com/v1/x/{}",
            31,
            "RestTemplate exchange(basic auth(password))",
        ),
        (
            "REST_PASS",
            "endpoint:POST:rest.example.com/v1/y",
            32,
            "RestTemplate postForObject(basic auth(password))",
        ),
        (
            "TOKEN",
            "endpoint:GET:rest.example.com/v1/z",
            33,
            "RestTemplate getForObject(query[token])",
        ),
        # The request's own Authorization replaces the client's default bearer token.
        (
            "TOKEN",
            "endpoint:POST:spring.example.com/api/v1/items",
            25,
            "WebClient post(bearer auth)",
        ),
        ("TOKEN", "endpoint:PUT:rc.example.com/v1/rc", 26, "RestClient put(header Authorization)"),
        ("TOKEN", "operation:http:GET($OTHER_BASE)", 36, "WebClient get(header Authorization)"),
    ]
    assert gaps(document) == [
        (34, OPAQUE, "RestTemplate exchange(headers)"),
        (36, NOT_WRITTEN, "WebClient get(header Authorization)"),
    ]
    # The reads of the placeholders are the Java reader's, as before.
    assert ("APP_API_KEY", 7) in [
        (e["dst"].removeprefix("env:.:"), p["line"])
        for e in edges(document, "reads")
        for p in e["evidence"]
    ]


def test_a_value_that_names_itself_or_another_in_a_circle_ends(tmp_path):
    java = """\
import org.springframework.http.*;
import org.springframework.web.client.RestTemplate;
class Loop {
    void f() {
        RestTemplate rest = new RestTemplate();
        HttpEntity<String> x = new HttpEntity<>("b", x);
        rest.exchange("https://loop.example.com/v1", HttpMethod.POST, x, String.class);
        String a = b;
        String b = a;
        HttpHeaders h = new HttpHeaders();
        h.setBearerAuth(a);
        rest.postForObject("https://loop.example.com/v2", new HttpEntity<>(h), String.class);
    }
}
"""
    document = scanned(tmp_path, {"src/Loop.java": java})

    assert sent(document) == []
    assert gaps(document) == [
        (7, OPAQUE, "RestTemplate exchange(headers)"),
        (12, COMPUTED, "RestTemplate postForObject(bearer auth)"),
    ]


def _jdk_requests(values: list[str]) -> str:
    """A class that sends each value, in a header of its own request, to `/v{n}`."""
    lines = [
        "import java.net.URI;",
        "import java.net.http.HttpRequest;",
        "import java.util.Locale;",
        "import java.util.Objects;",
        "class Values {",
        '    static final String CONSTANT = "A0";',
        "    void f(String computed, boolean flag, int n) {",
    ]
    for at, value in enumerate(values):
        lines.append(
            f'        HttpRequest.newBuilder().uri(URI.create("https://v.example.com/v{at}"))'
            f'.header("X-Api-Key", {value}).build();'
        )
    return "\n".join([*lines, "    }", "}", ""])


def test_a_key_is_followed_through_each_way_java_puts_a_string_together(tmp_path):
    values = [
        "System.getenv(CONSTANT)",
        'System.getenv().get("A1")',
        '"Bearer ".concat(System.getenv("A2"))',
        'Objects.requireNonNull(System.getenv("A3"), "missing")',
        'String.format(Locale.ROOT, "Bearer %s", System.getenv("A4"))',
        '"Bearer %s".formatted(System.getenv("A5"))',
        'String.format("%d %s", n, System.getenv("A6"))',
        'String.format("100%% %n%s", System.getenv("A7").strip())',
        '((String) (System.getenv("A8")))',
        'java.lang.System.getenv("A9").toString()',
        '(String) System.getenv("A10")',
    ]
    document = scanned(tmp_path, {"src/Values.java": _jdk_requests(values)})

    assert sorted((read, dst.rsplit("/", 1)[-1]) for read, dst, _, _ in sent(document)) == sorted(
        (f"A{at}", f"v{at}") for at in range(11)
    )
    assert gaps(document) == []


def test_what_cannot_be_followed_is_unresolved_never_guessed(tmp_path):
    chained = " + ".join(['System.getenv("DEEP")'] + ['"a"'] * 70)
    values = [
        "System.getenv(computed)",  # a name that is computed
        'String.format(computed, System.getenv("B1"))',  # a form that is computed
        'String.format("%1$s %s", "x", System.getenv("B2"))',  # `%s` after `%1$s` is the first again
        'String.format("%-8s", System.getenv("B3"))',  # a width
        "Config.KEY",  # a constant of another class
        'flag ? System.getenv("B4") : ""',
        chained,  # too deep to take apart
        "String.format(Locale.ROOT)",
        "URI.create()",
        'getenv("B5")',  # no static import of System.getenv
        'System.getenv("not a name")',
    ]
    document = scanned(tmp_path, {"src/Values.java": _jdk_requests(values)})

    assert sent(document) == []
    assert gaps(document) == [
        (8 + at, COMPUTED, "HttpRequest(header X-Api-Key)") for at in range(len(values))
    ]


NAMES = """\
import java.net.URI;
import java.net.http.HttpRequest;
import okhttp3.Credentials;
import org.springframework.beans.factory.annotation.Value;

class Names {
    @Deprecated private String plain = System.getenv("C0");
    @SuppressWarnings("unused") @Value("${C1}") private String annotated;
    private String shadowed = System.getenv("C2");

    void local() {
        String shadowed = "x";
        shadowed = "y";
    }

    void f(java.util.List<String> items) {
        String key = System.getenv("C3");
        Runnable r = new Runnable() {
            public void run() { String key = "inner"; }
        };
        for (String each : items) {}
        try {} catch (RuntimeException failed) {}
        java.util.function.BiFunction<String, String, String> pick = (a, b) -> a;
        java.util.function.Function<String, String> typed = (String s) -> s;
        HttpRequest.newBuilder().uri(URI.create("https://n.example.com/v0")).header("X-Api-Key", this.plain).build();
        HttpRequest.newBuilder().uri(URI.create("https://n.example.com/v1")).header("X-Api-Key", annotated).build();
        HttpRequest.newBuilder().uri(URI.create("https://n.example.com/v2")).header("X-Api-Key", this.shadowed).build();
        HttpRequest.newBuilder().uri(URI.create("https://n.example.com/v3")).header("X-Api-Key", key).build();
        items.forEach(k -> HttpRequest.newBuilder().uri(URI.create("https://n.example.com/v4"))
            .header("X-Api-Key", k).build());
        String c0 = Credentials.basic("u", System.getenv("C5"));
        String c1 = c0; String c2 = c1; String c3 = c2; String c4 = c3; String c5 = c4; String c6 = c5;
        HttpRequest.newBuilder().uri(URI.create("https://n.example.com/v5"))
            .header("Authorization", c6).build();
        HttpRequest.newBuilder().uri(URI.create("https://n.example.com/v6"))
            .header("Authorization", c1).build();
        HttpRequest.Builder b1 = HttpRequest.newBuilder().uri(URI.create("https://n.example.com/v7"));
        HttpRequest.Builder b2 = b1; HttpRequest.Builder b3 = b2; HttpRequest.Builder b4 = b3;
        HttpRequest.Builder b5 = b4; HttpRequest.Builder b6 = b5; HttpRequest.Builder b7 = b6;
        b7.header("X-Api-Key", key).build();
        b6.header("X-Api-Key", key).build();
        send("https://n.example.com/v8", key);
        String d0 = System.getenv("C7"); String d1 = d0; String d2 = d1; String d3 = d2;
        String d4 = d3; String d5 = d4; String d6 = d5;
        HttpRequest.newBuilder().uri(URI.create("https://n.example.com/v9")).header("X-Api-Key", d5).build();
        HttpRequest.newBuilder().uri(URI.create("https://n.example.com/v10")).header("X-Api-Key", d6).build();
    }

    void send(String url, String value) {
        HttpRequest.newBuilder().uri(URI.create(url)).header("X-Api-Key", value).build();
    }
}

enum Keys {
    ONE;
    private final String held = System.getenv("C6");

    void f() {
        HttpRequest.newBuilder().uri(URI.create("https://n.example.com/enum"))
            .header("X-Api-Key", this.held).build();
    }
}
"""


def test_names_are_followed_by_where_java_declares_them(tmp_path):
    document = scanned(tmp_path, {"src/Names.java": NAMES})

    assert sent(document) == [
        ("C0", "endpoint:GET:n.example.com/v0", 25, "HttpRequest(header X-Api-Key)"),
        ("C1", "endpoint:GET:n.example.com/v1", 26, "HttpRequest(header X-Api-Key)"),
        # A local of the same name, given twice in another method, is not the field.
        ("C2", "endpoint:GET:n.example.com/v2", 27, "HttpRequest(header X-Api-Key)"),
        # A local of the same name in an anonymous class is not this method's.
        ("C3", "endpoint:GET:n.example.com/v3", 28, "HttpRequest(header X-Api-Key)"),
        ("C3", "endpoint:GET:n.example.com/v7", 41, "HttpRequest(header X-Api-Key)"),
        ("C5", "endpoint:GET:n.example.com/v6", 35, "HttpRequest(basic auth(password))"),
        ("C6", "endpoint:GET:n.example.com/enum", 59, "HttpRequest(header X-Api-Key)"),
        ("C7", "endpoint:GET:n.example.com/v9", 45, "HttpRequest(header X-Api-Key)"),
    ]
    # A builder six names away (`b7`) is too far, and nothing is said of it; a key six names away is a gap.
    assert gaps(document) == [
        (29, COMPUTED, "HttpRequest(header X-Api-Key)"),  # a lambda's parameter
        (33, COMPUTED, "HttpRequest(header Authorization)"),
        (46, COMPUTED, "HttpRequest(header X-Api-Key)"),  # `d6`
        (50, COMPUTED, "HttpRequest(header X-Api-Key)"),  # `send`'s parameter: callers not followed
    ]


EDGES = """\
import java.net.URI;
import java.net.http.HttpRequest;
import org.springframework.http.*;
import org.springframework.web.client.*;
import org.springframework.web.reactive.function.client.WebClient;

class Edges {
    void f(WebClient.Builder builder, RestClient typed, HttpHeaders given, HttpMethod verb, String name) {
        String key = System.getenv("E0");
        HttpRequest.Builder[] builders = {};
        builder.baseUrl("https://typed.example.com").build().get().uri("/v1").header("X-Api-Key", key).retrieve();
        typed.mutate().baseUrl("https://mutated.example.com").build().delete().uri("/v2").header("X-Api-Key", key).retrieve();
        typed.options().header("X-Api-Key", key).retrieve();
        typed.method(verb).uri("https://any.example.com/v3").header("X-Api-Key", key).retrieve();
        WebClient.create(System.getenv("E_BASE")).get().uri("/v4").header("X-Api-Key", key).retrieve();
        WebClient.create("https://base.example.com/root").patch().header("X-Api-Key", key).retrieve();
        typed.post().uri("https://h.example.com/v5").headers(this::fill).retrieve();
        typed.post().uri("https://h.example.com/v6").headers(h -> other.setBearerAuth(key)).retrieve();
        typed.post().uri("https://h.example.com/v7").headers(h -> { h.setBasicAuth(key); h.setContentType(null); }).retrieve();
        typed.get().uri("https://h.example.com/v8").header(name, key).retrieve();
        typed.unknown().get().header("X-Api-Key", key).retrieve();
        WebClient.builder().defaultHeaders(this::fill).build().get().uri("https://h.example.com/v9").retrieve();
        var spec = typed.put().uri("https://h.example.com/v10");
        spec.retrieve();
        spec.header("X-Api-Key", key);
        spec.retrieve();
        RestTemplate rest = new RestTemplate();
        rest.setInterceptors(null);
        rest.exchange(new RequestEntity<>(HttpMethod.GET, null), String.class);
        rest.postForObject("https://r.example.com/v11", "body", String.class);
        rest.put("https://r.example.com/v12", new HttpEntity<>("body", null));
        rest.patchForObject("https://r.example.com/v13", new HttpEntity<>(given), String.class);
        rest.delete("https://r.example.com/v14?api_key=" + key);
        rest.exchange("https://r.example.com/v15", verb, new HttpEntity<>(key), String.class);
        HttpRequest.newBuilder().uri(URI.create("https://j.example.com/v16")).timeout(null).header("X-Api-Key", key).build();
        HttpRequest.newBuilder().uri(URI.create("https://j.example.com/v17")).method(name, null).header("X-Api-Key", key).build();
        (HttpRequest.newBuilder().uri(URI.create("https://j.example.com/v18"))).header("X-Api-Key", key).build();
        builders[0].header("X-Api-Key", key).build();
        newBuilder().header("X-Api-Key", key).build();
        HttpRequest.Builder again = HttpRequest.newBuilder().uri(URI.create("https://j.example.com/v19"));
        again.build();
        again.header("X-Api-Key", key).build();
    }
}
"""


def test_spring_and_builder_edges(tmp_path):
    document = scanned(tmp_path, {"src/Edges.java": EDGES})

    assert sent(document) == [
        ("E0", "endpoint:*:any.example.com/v3", 14, "RestClient method(header X-Api-Key)"),
        ("E0", "endpoint:*:j.example.com/v17", 36, "HttpRequest(header X-Api-Key)"),
        ("E0", "endpoint:DELETE:mutated.example.com/v2", 12, "RestClient delete(header X-Api-Key)"),
        ("E0", "endpoint:DELETE:r.example.com/v14", 33, "RestTemplate delete(query[api_key])"),
        ("E0", "endpoint:GET:j.example.com/v16", 35, "HttpRequest(header X-Api-Key)"),
        ("E0", "endpoint:GET:j.example.com/v18", 37, "HttpRequest(header X-Api-Key)"),
        # A builder built once and given more after: what is sent the second time.
        ("E0", "endpoint:GET:j.example.com/v19", 42, "HttpRequest(header X-Api-Key)"),
        ("E0", "endpoint:GET:typed.example.com/v1", 11, "WebClient get(header X-Api-Key)"),
        ("E0", "endpoint:PATCH:base.example.com/root", 16, "WebClient patch(header X-Api-Key)"),
        ("E0", "endpoint:POST:h.example.com/v7", 19, "RestClient post(basic auth)"),
        # A request kept in a variable: the header a statement gives it before it is sent.
        ("E0", "endpoint:PUT:h.example.com/v10", 26, "RestClient put(header X-Api-Key)"),
        ("E0", "operation:http:GET($E_BASE)", 15, "WebClient get(header X-Api-Key)"),
        ("E0", "operation:http:OPTIONS", 13, "RestClient options(header X-Api-Key)"),
    ]
    assert gaps(document) == [
        (13, NOT_WRITTEN, "RestClient options(header X-Api-Key)"),
        (15, NOT_WRITTEN, "WebClient get(header X-Api-Key)"),
        (17, OPAQUE, "RestClient post(headers)"),
        (22, OPAQUE, "WebClient get(headers)"),
        (32, OPAQUE, "RestTemplate patchForObject(headers)"),
    ]


CUSTODY = f"""\
import java.net.URI;
import java.net.http.HttpRequest;
import org.springframework.web.reactive.function.client.WebClient;

class Custody {{
    static final String TOK = "{SECRET}";
    static final String BASE = "https://api.example.com";
    static final String FORM = "https://api.example.com/v3/%s";
    static final String METHOD = "{SECRET}";
    static final String HEADER = "X-Token-{SECRET}";

    void f(String id) {{
        String key = System.getenv("K");
        String u = String.format("https://api.example.com/v1/%s/items", "{SECRET}");
        HttpRequest.newBuilder(URI.create(u)).header("X-Api-Key", key).build();
        HttpRequest.newBuilder().uri(URI.create("https://api.example.com/v2/" + TOK)).header("X-Api-Key", key).build();
        HttpRequest.newBuilder().uri(URI.create("https://api.example.com/v4/".concat(TOK))).header("X-Api-Key", key).build();
        HttpRequest.newBuilder().uri(URI.create(String.format(FORM, TOK))).header("X-Api-Key", key).build();
        HttpRequest.newBuilder().uri(URI.create(BASE + "/items")).header("X-Api-Key", key).build();
        HttpRequest.newBuilder().uri(URI.create("" + TOK + "/x")).header("X-Api-Key", key).build();
        WebClient.builder().baseUrl(BASE).build().get().uri("/v5").header("X-Api-Key", key).retrieve();
        WebClient.builder().baseUrl(BASE + TOK).build().get().uri("/v6").header("X-Api-Key", key).retrieve();
        WebClient.builder().baseUrl(BASE + id).build().get().uri("/v7").header("X-Api-Key", key).retrieve();
        WebClient.builder().baseUrl("").build().get().uri("").header("X-Api-Key", key).retrieve();
        WebClient.create(BASE).get().uri(BASE + "/v8").header("X-Api-Key", key).retrieve();
        WebClient.create(BASE).method(METHOD).uri("/v9").header("X-Api-Key", key).retrieve();
        WebClient.create(BASE).get().uri("/v10").header(HEADER, key).retrieve();
        HttpRequest.newBuilder().uri(URI.create(String.format("https://api.example.com/v11/%s", "{SECRET}"))).header("X-Api-Key", key).build();
        HttpRequest.newBuilder().uri(URI.create("https://api.example.com/v12/".concat("{SECRET}"))).header("X-Api-Key", key).build();
        HttpRequest.newBuilder().uri(URI.create(String.format("https://api.example.com/v13/%s", "orders"))).header("X-Api-Key", key).build();
        HttpRequest.newBuilder().uri(URI.create("https://api.example.com/v14/".concat("orders"))).header("X-Api-Key", key).build();
    }}
}}
"""


def test_what_a_name_or_a_format_holds_is_never_part_of_an_endpoint_or_its_evidence(tmp_path):
    document = scanned(tmp_path, {"src/Custody.java": CUSTODY})

    assert [(dst, line, how) for _, dst, line, how in sent(document)] == [
        # A method a constant holds that is no method is any method, and its text is not shown.
        ("endpoint:*:api.example.com/v9", 26, "WebClient method(header X-Api-Key)"),
        # A base URL kept in a constant starts the URL: the path after it is written.
        ("endpoint:GET:api.example.com/items", 19, "HttpRequest(header X-Api-Key)"),
        # What a local, a constant, a format's argument or a `concat`'s holds is a computed part.
        ("endpoint:GET:api.example.com/v1/{}{}", 15, "HttpRequest(header X-Api-Key)"),
        ("endpoint:GET:api.example.com/v11/{}", 28, "HttpRequest(header X-Api-Key)"),
        ("endpoint:GET:api.example.com/v12/{}", 29, "HttpRequest(header X-Api-Key)"),
        # Text that looks like no key is kept out all the same: by where it came from, not by its look.
        ("endpoint:GET:api.example.com/v13/{}", 30, "HttpRequest(header X-Api-Key)"),
        ("endpoint:GET:api.example.com/v14/{}", 31, "HttpRequest(header X-Api-Key)"),
        ("endpoint:GET:api.example.com/v2/{}", 16, "HttpRequest(header X-Api-Key)"),
        ("endpoint:GET:api.example.com/v3/{}", 18, "HttpRequest(header X-Api-Key)"),
        ("endpoint:GET:api.example.com/v4/{}", 17, "HttpRequest(header X-Api-Key)"),
        ("endpoint:GET:api.example.com/v5", 21, "WebClient get(header X-Api-Key)"),
        ("endpoint:GET:api.example.com/v8", 25, "WebClient get(header X-Api-Key)"),
        # An empty string before a constant does not make the constant the URL's start.
        ("operation:http:GET", 20, "HttpRequest(header X-Api-Key)"),
        # A base with a name or a computed part after its start is no base written out.
        ("operation:http:GET", 22, "WebClient get(header X-Api-Key)"),
        ("operation:http:GET", 23, "WebClient get(header X-Api-Key)"),
        ("operation:http:GET", 24, "WebClient get(header X-Api-Key)"),
    ]
    # A header name a constant holds that is no header's name (line 27) names no header.
    assert SECRET not in to_json(document)


def test_a_value_nested_deeper_than_the_reader_goes_is_left_without_failing(tmp_path):
    deep = (
        "(" * 500 + 'HttpRequest.newBuilder().header("X-Api-Key", System.getenv("K"))' + ")" * 500
    )
    java = f"import java.net.http.HttpRequest;\nclass A {{ void f() {{ HttpRequest r = {deep}.build(); }} }}\n"
    document = scanned(tmp_path, {"src/A.java": java})

    assert sent(document) == [] and gaps(document) == []


def test_a_key_nested_deeper_than_the_reader_goes_is_computed(tmp_path):
    deep = "(" * (java_http.MAX_NEST + 8) + 'System.getenv("K")' + ")" * (java_http.MAX_NEST + 8)
    java = (
        "import java.net.http.HttpRequest;\nclass A { void f() {\n"
        f'HttpRequest.newBuilder().header("X-Api-Key", {deep}).build();\n}}}}\n'
    )
    document = scanned(tmp_path, {"src/A.java": java})

    assert sent(document) == [] and gaps(document) == [
        (3, COMPUTED, "HttpRequest(header X-Api-Key)")
    ]


def _doubling(levels: int, copies: int) -> str:
    """`a{i}` is `a{i-1}` joined to itself `copies` times, `levels` deep: a value of copies**levels pieces."""
    lines = [
        "import java.net.http.HttpRequest;",
        "class A { void f() {",
        'String a0 = System.getenv("K");',
    ]
    lines += [
        f"String a{at} = {' + '.join([f'a{at - 1}'] * copies)};" for at in range(1, levels + 1)
    ]
    lines.append(
        'HttpRequest.newBuilder().uri(java.net.URI.create("https://api.example.com/x"))'
        f'.header("Authorization", a{levels}).build();'
    )
    return "\n".join([*lines, "}}", ""])


def test_a_value_built_from_another_many_times_over_is_taken_apart_once_per_way_it_is_reached(
    tmp_path, monkeypatch
):
    calls = []
    taken_apart = java_http.Source._pieces_of
    monkeypatch.setattr(
        java_http.Source,
        "_pieces_of",
        lambda self, node, hops, depth: (
            calls.append(node.id) or taken_apart(self, node, hops, depth)
        ),
    )
    # 6**4 pieces, taken apart in far fewer steps than the 5,000 and more a walk of every way would take.
    document = scanned(tmp_path / "some", {"src/A.java": _doubling(4, 6)})
    assert len(calls) < 1_000
    # More than MAX_PIECES pieces: no one key, though every piece is the same read.
    assert sent(document) == [] and gaps(document) == [
        (8, COMPUTED, "HttpRequest(header Authorization)")
    ]
    # 12**5 pieces, within the hops a name is followed: read in a few thousand steps, not in 12**5.
    calls.clear()
    document = scanned(tmp_path / "big", {"src/A.java": _doubling(5, 12)})

    assert len(calls) < 5_000
    assert sent(document) == [] and gaps(document) == [
        (9, COMPUTED, "HttpRequest(header Authorization)")
    ]
    # 2**5 pieces: within MAX_PIECES, so the read is still followed.
    document = scanned(tmp_path / "small", {"src/A.java": _doubling(5, 2)})
    assert sent(document) == [
        ("K", "endpoint:GET:api.example.com/x", 9, "HttpRequest(header Authorization)")
    ]
