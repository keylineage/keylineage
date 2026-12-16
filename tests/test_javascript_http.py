"""JavaScript and TypeScript HTTP calls (issue #54): `Headers` filled by `.set` and `.append`, superagent, Node's own
`http`/`https`, helpers of the file that return headers, and axios's `auth`."""

from __future__ import annotations

from pathlib import Path

from conftest import edges, write_tree

from keylineage.readers import javascript
from keylineage.scan import scan, to_json

SECRET = "sk_live_0123456789abcdefABCDEF"


def scanned(tmp_path: Path, code: str, name: str = "app.js") -> dict:
    return scan(write_tree(tmp_path, {name: code}))


def sent(document: dict) -> list[tuple[str, str, int, str]]:
    """Each key sent: its read, where it goes, the line, and how."""
    return sorted(
        (edge["src"], edge["dst"], place["line"], edge["attrs"]["through"])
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
        if u["reader"] == "javascript.key-sent"
    )


def on(document: dict) -> list[tuple[str, str]]:
    return sorted((edge["src"], edge["dst"]) for edge in edges(document, "on"))


OPAQUE = "an HTTP call passes headers that cannot be read statically"
COMPUTED = "the key passed here is computed or comes from further away"
NOT_WRITTEN = "a key is sent to a URL that is not written out"


# --- axios's auth ---------------------------------------------------------------------------------


def test_axios_auth_sends_a_password_and_a_user_read_from_the_environment(tmp_path):
    document = scanned(
        tmp_path,
        """
        import axios from "axios";
        await axios.get("https://api.example.com/v1/me", {
          auth: { username: process.env.API_USER, password: process.env.API_PASS },
        });
        """,
    )
    assert sent(document) == [
        ("env:.:API_PASS", "endpoint:GET:api.example.com/v1/me", 2, "axios.get(auth[password]"),
        ("env:.:API_USER", "endpoint:GET:api.example.com/v1/me", 2, "axios.get(auth[user]"),
    ]
    assert on(document) == [("endpoint:GET:api.example.com/v1/me", "host:api.example.com")]


# --- Headers, .set and .append --------------------------------------------------------------------


def test_what_set_and_append_put_on_a_headers_is_sent_wherever_they_stand(tmp_path):
    document = scanned(
        tmp_path,
        """
        import axios from "axios";
        import got from "got";
        import ky from "ky";
        import nodeFetch, { Headers as NodeHeaders } from "node-fetch";
        const KEY = process.env.API_KEY;
        const h = new Headers({ Accept: "application/json", "X-Auth-Token": process.env.TENANT_KEY });
        h.set("Authorization", `Bearer ${KEY}`);
        h.append("Accept-Language", "en");
        fetch("https://a.example.com/v1", { headers: h });
        const alias = h;
        fetch("https://b.example.com/v1", { headers: alias });
        const later = new Headers();
        fetch("https://c.example.com/v1", { method: "POST", headers: later });
        later.append("X-Api-Key", process.env.LATER_KEY);
        const n = new NodeHeaders();
        n.set("Authorization", process.env.NODE_KEY);
        nodeFetch("https://d.example.com/v1", { headers: n });
        axios.get("https://e.example.com/v1", { headers: n });
        got("https://f.example.com/v1", { headers: n });
        ky.get("https://g.example.com/v1", { headers: n });
        class Api {
          constructor() {
            this.headers = new Headers();
            this.headers.set("Authorization", process.env.FIELD_KEY);
          }
          call() {
            return fetch("https://h.example.com/v1", { headers: this.headers });
          }
        }
        const plain = new Headers();
        plain.set("Accept", "text/plain");
        fetch("https://i.example.com/v1", { headers: plain });
        """,
    )
    assert sent(document) == [
        ("env:.:API_KEY", "endpoint:GET:a.example.com/v1", 9, "fetch(headers[Authorization]"),
        ("env:.:API_KEY", "endpoint:GET:b.example.com/v1", 11, "fetch(headers[Authorization]"),
        ("env:.:FIELD_KEY", "endpoint:GET:h.example.com/v1", 27, "fetch(headers[Authorization]"),
        ("env:.:LATER_KEY", "endpoint:POST:c.example.com/v1", 13, "fetch(headers[X-Api-Key]"),
        ("env:.:NODE_KEY", "endpoint:GET:d.example.com/v1", 17, "fetch(headers[Authorization]"),
        ("env:.:NODE_KEY", "endpoint:GET:e.example.com/v1", 18, "axios.get(headers[Authorization]"),
        ("env:.:NODE_KEY", "endpoint:GET:f.example.com/v1", 19, "got(headers[Authorization]"),
        ("env:.:NODE_KEY", "endpoint:GET:g.example.com/v1", 20, "ky.get(headers[Authorization]"),
        ("env:.:TENANT_KEY", "endpoint:GET:a.example.com/v1", 9, "fetch(headers[X-Auth-Token]"),
        ("env:.:TENANT_KEY", "endpoint:GET:b.example.com/v1", 11, "fetch(headers[X-Auth-Token]"),
    ]
    assert gaps(document) == []


def test_a_headers_with_a_name_not_written_or_handed_on_cannot_be_read(tmp_path):
    document = scanned(
        tmp_path,
        """
        const KEY = process.env.API_KEY;
        const computed = new Headers();
        computed.set(headerName, KEY);
        fetch("https://a.example.com/v1", { headers: computed });
        const handed = new Headers();
        decorate(handed);
        fetch("https://b.example.com/v1", { headers: handed });
        const halfSet = new Headers();
        halfSet.set("Authorization");
        fetch("https://c.example.com/v1", { headers: halfSet });
        const both = new Headers();
        both.set("Authorization", KEY);
        both.set(other, "x");
        fetch("https://d.example.com/v1", { headers: both });
        const copied = new Headers(someHeaders);
        fetch("https://e.example.com/v1", { headers: copied });
        const empty = new Headers();
        fetch("https://f.example.com/v1", { headers: empty });
        """,
    )
    # A header set under a name not written out may be any of them: nothing set by name is taken to be there.
    assert sent(document) == []
    assert gaps(document) == [
        (4, OPAQUE, "fetch(headers)"),
        (7, OPAQUE, "fetch(headers)"),
        (10, OPAQUE, "fetch(headers)"),
        (14, OPAQUE, "fetch(headers)"),
        (16, OPAQUE, "fetch(headers)"),
    ]


def test_a_headers_changed_other_than_by_set_or_append_carries_nothing_it_was_given(tmp_path):
    document = scanned(
        tmp_path,
        """
        const deleted = new Headers({ "X-Api-Key": process.env.GIVEN_KEY });
        deleted.set("Authorization", process.env.SET_KEY);
        deleted.delete("Authorization");
        fetch("https://a.example.com/v1", { headers: deleted });
        const asked = new Headers();
        asked.set("Authorization", process.env.ASKED_KEY);
        if (asked.has("Authorization") && asked.get("Accept") === null) {
          asked.forEach(() => 1);
        }
        fetch("https://b.example.com/v1", { headers: asked });
        const other = new Headers();
        other.merge("Authorization", process.env.OTHER_KEY);
        fetch("https://c.example.com/v1", { headers: other });
        """,
    )
    assert sent(document) == [
        ("env:.:ASKED_KEY", "endpoint:GET:b.example.com/v1", 10, "fetch(headers[Authorization]")
    ]
    assert gaps(document) == [(4, OPAQUE, "fetch(headers)"), (13, OPAQUE, "fetch(headers)")]


def test_fetch_of_a_request_sends_what_the_request_was_given(tmp_path):
    document = scanned(
        tmp_path,
        """
        import { Request as UndiciRequest, fetch as undiciFetch } from "undici";
        const h = new Headers();
        h.set("Authorization", process.env.API_KEY);
        fetch(new Request("https://a.example.com/v1", { method: "PUT", headers: h }));
        const req = new UndiciRequest("https://b.example.com/v1", { headers: { "X-Api-Key": process.env.API_KEY } });
        undiciFetch(req);
        fetch(new Request("https://c.example.com/v1"));
        fetch(new Other("https://d.example.com/v1", { headers: { Authorization: process.env.API_KEY } }));
        fetch(new Request("https://e.example.com/v1", { headers: h }), { method: "POST" });
        """,
    )
    assert sent(document) == [
        ("env:.:API_KEY", "endpoint:GET:b.example.com/v1", 6, "fetch(headers[X-Api-Key]"),
        ("env:.:API_KEY", "endpoint:PUT:a.example.com/v1", 4, "fetch(headers[Authorization]"),
    ]


# --- helpers of the file --------------------------------------------------------------------------


def test_a_helper_that_takes_nothing_and_returns_headers_once_is_followed(tmp_path):
    document = scanned(
        tmp_path,
        """
        function authHeaders() {
          const token = process.env.DECL_KEY;
          if (!token) {
            const nested = () => { return { other: 1 }; };
          }
          return { Authorization: `Bearer ${token}` };
        }
        const arrow = (): Record<string, string> => ({ "X-Api-Key": process.env.ARROW_KEY! });
        const expression = function () {
          const built = { Authorization: process.env.EXPR_KEY };
          return built;
        };
        const options = () => ({ method: "POST", headers: { Authorization: process.env.OPTS_KEY } });
        const later = () => ({ Authorization: process.env.LATE_KEY });
        const base = { Authorization: process.env.BASE_KEY, "X-Access-Token": process.env.KEEP_KEY };
        fetch("https://a.example.com/v1", { headers: authHeaders() });
        fetch("https://b.example.com/v1", { headers: { ...arrow(), Accept: "json" } });
        fetch("https://c.example.com/v1", { headers: await expression() });
        fetch("https://d.example.com/v1", options());
        fetch("https://e.example.com/v1", { headers: { ...base, Authorization: process.env.OVER_KEY } });
        fetch("https://f.example.com/v1", { headers: { Authorization: process.env.UNDER_KEY, ...later() } });
        """,
        name="app.ts",
    )
    assert sent(document) == [
        ("env:.:ARROW_KEY", "endpoint:GET:b.example.com/v1", 17, "fetch(headers[X-Api-Key]"),
        ("env:.:DECL_KEY", "endpoint:GET:a.example.com/v1", 16, "fetch(headers[Authorization]"),
        ("env:.:EXPR_KEY", "endpoint:GET:c.example.com/v1", 18, "fetch(headers[Authorization]"),
        ("env:.:KEEP_KEY", "endpoint:GET:e.example.com/v1", 20, "fetch(headers[X-Access-Token]"),
        ("env:.:LATE_KEY", "endpoint:GET:f.example.com/v1", 21, "fetch(headers[Authorization]"),
        ("env:.:OPTS_KEY", "endpoint:POST:d.example.com/v1", 19, "fetch(headers[Authorization]"),
        ("env:.:OVER_KEY", "endpoint:GET:e.example.com/v1", 20, "fetch(headers[Authorization]"),
    ]
    assert gaps(document) == []


def test_a_helper_that_takes_something_or_returns_twice_is_not_followed(tmp_path):
    document = scanned(
        tmp_path,
        """
        function withParam(token) { return { Authorization: token }; }
        const oneParam = token => ({ Authorization: token });
        function twice() {
          if (flag) { return { Authorization: process.env.A_KEY }; }
          return { Authorization: process.env.B_KEY };
        }
        function* generated() { return { Authorization: process.env.C_KEY }; }
        function bare() { return; }
        function loop() { return loop(); }
        function ok() { return { Authorization: process.env.D_KEY }; }
        const holder = { ok };
        function unused(token) { return { Authorization: process.env.F_KEY }; }
        fetch("https://a.example.com/v1", { headers: withParam(process.env.E_KEY) });
        fetch("https://b.example.com/v1", { headers: oneParam(process.env.E_KEY) });
        fetch("https://c.example.com/v1", { headers: twice() });
        fetch("https://d.example.com/v1", { headers: generated() });
        fetch("https://e.example.com/v1", { headers: bare() });
        fetch("https://f.example.com/v1", { headers: loop() });
        fetch("https://g.example.com/v1", { headers: ok(1) });
        fetch("https://h.example.com/v1", { headers: holder.ok() });
        fetch("https://i.example.com/v1", { headers: ok`x` });
        fetch("https://j.example.com/v1", { headers: undefinedHelper() });
        fetch("https://k.example.com/v1", { headers: unused() });
        """,
    )
    assert sent(document) == []
    assert gaps(document) == [(line, OPAQUE, "fetch(headers)") for line in range(13, 24)]


# --- superagent -----------------------------------------------------------------------------------


def test_superagent_sends_what_is_set_on_a_request(tmp_path):
    document = scanned(
        tmp_path,
        f"""
        const superagent = require("superagent");
        const KEY = process.env.API_KEY;
        await superagent.get("https://a.example.com/v1").set("Authorization", `Bearer ${{KEY}}`).query({{ api_key: process.env.Q_KEY, page: 2 }}).then(r => r.body);
        superagent.post("https://a.example.com/v1").type("json").set({{ "X-Api-Key": KEY, Accept: "json" }}).send({{ a: 1 }}).end(() => 1);
        superagent.del("https://a.example.com/v1").auth(process.env.SA_USER, process.env.SA_PASS);
        superagent.head("https://a.example.com/v1").auth(process.env.SA_TOKEN, {{ type: "bearer" }});
        superagent.patch("https://a.example.com/v1").auth("admin", "");
        superagent.put("https://a.example.com/v1").auth("admin", process.env.ONLY_PASS);
        superagent.options("https://a.example.com/v1").auth(process.env.BASIC_USER, {{ type: "basic" }});
        superagent.get("https://b.example.com/v1").auth().set().query("api_key=1").set("Accept", "x");
        superagent("PUT", "https://c.example.com/v1").set("Authorization", "Bearer {SECRET}");
        superagent("https://c.example.com/v2").set("Authorization", KEY);
        superagent("https://c.example.com/v3", () => 1).set("Authorization", KEY);
        superagent(method, "https://c.example.com/v4").set("Authorization", KEY);
        superagent.get("https://d.example.com/v1").auth(" ", {{ type: "bearer" }}).auth(undefined, {{}});
        const req = superagent.post("https://e.example.com/v1").set("Accept", "json");
        req.set("Authorization", process.env.NAMED_KEY);
        superagent.agent().get("https://f.example.com/v1").set("Authorization", KEY);
        """,
    )
    assert sent(document) == [
        ("env:.:API_KEY", "endpoint:*:c.example.com/v4", 14, "superagent(headers[Authorization]"),
        (
            "env:.:API_KEY",
            "endpoint:GET:a.example.com/v1",
            3,
            "superagent.get(headers[Authorization]",
        ),
        ("env:.:API_KEY", "endpoint:GET:c.example.com/v2", 12, "superagent(headers[Authorization]"),
        ("env:.:API_KEY", "endpoint:GET:c.example.com/v3", 13, "superagent(headers[Authorization]"),
        (
            "env:.:API_KEY",
            "endpoint:POST:a.example.com/v1",
            4,
            "superagent.post(headers[X-Api-Key]",
        ),
        (
            "env:.:BASIC_USER",
            "endpoint:OPTIONS:a.example.com/v1",
            9,
            "superagent.options(auth[user]",
        ),
        (
            "env:.:NAMED_KEY",
            "endpoint:POST:e.example.com/v1",
            16,
            "superagent.post(headers[Authorization]",
        ),
        ("env:.:ONLY_PASS", "endpoint:PUT:a.example.com/v1", 8, "superagent.put(auth[password]"),
        ("env:.:Q_KEY", "endpoint:GET:a.example.com/v1", 3, "superagent.get(query[api_key]"),
        ("env:.:SA_PASS", "endpoint:DELETE:a.example.com/v1", 5, "superagent.del(auth[password]"),
        ("env:.:SA_TOKEN", "endpoint:HEAD:a.example.com/v1", 6, "superagent.head(auth[bearer]"),
        ("env:.:SA_USER", "endpoint:DELETE:a.example.com/v1", 5, "superagent.del(auth[user]"),
    ]
    # A user written out with no password is a key written out; a literal is recorded by its place only.
    assert literal(document) == [
        (
            "endpoint:GET:d.example.com/v1",
            15,
            "superagent.get(auth[bearer]=<a literal>)",
        ),
        (
            "endpoint:PATCH:a.example.com/v1",
            7,
            "superagent.patch(auth[user]=<a literal>)",
        ),
        (
            "endpoint:PUT:c.example.com/v1",
            11,
            "superagent(headers[Authorization]=<a literal>)",
        ),
    ]
    assert SECRET not in to_json(document)
    assert gaps(document) == []


def test_superagent_headers_that_cannot_be_read_and_a_url_not_written(tmp_path):
    document = scanned(
        tmp_path,
        """
        import request from "superagent";
        request.get("https://a.example.com/v1").set(name, value);
        request.get("https://b.example.com/v1").set(headersFromElsewhere);
        request.get("https://c.example.com/v1").set({ ...headersFromElsewhere });
        request.get(process.env.API_BASE + "/v1").set("Authorization", process.env.API_KEY);
        request.get("https://d.example.com/v1").set("Authorization", sign());
        """,
        name="client.ts",
    )
    assert sent(document) == [
        (
            "env:.:API_KEY",
            "operation:http:GET($API_BASE)",
            5,
            "superagent.get(headers[Authorization]",
        )
    ]
    assert on(document) == [("operation:http:GET($API_BASE)", "provider:http")]
    assert gaps(document) == [
        (2, OPAQUE, "superagent.get(headers)"),
        (3, OPAQUE, "superagent.get(headers)"),
        (4, OPAQUE, "superagent.get(headers)"),
        (5, NOT_WRITTEN, "superagent.get(headers[Authorization])"),
        (6, COMPUTED, "superagent.get(headers[Authorization]=...)"),
    ]


def test_a_call_of_superagent_inside_a_route_is_a_call_the_route_makes(tmp_path):
    document = scanned(
        tmp_path,
        """
        const express = require("express");
        const superagent = require("superagent");
        const app = express();
        app.get("/items", async (req, res) => {
          const r = await superagent.get("https://api.example.com/v1/items").set("X-Api-Key", process.env.API_KEY);
          res.json(r.body);
        });
        """,
    )
    calls = [(e["src"], e["dst"], e["attrs"]) for e in edges(document, "calls")]
    assert calls == [
        (
            "route:.:GET:/items",
            "endpoint:GET:api.example.com/v1/items",
            {"how": "handler", "key": "env:.:API_KEY"},
        )
    ]
    assert on(document) == [("endpoint:GET:api.example.com/v1/items", "host:api.example.com")]


# --- Node's http and https ------------------------------------------------------------------------


def test_node_http_and_https_send_what_their_options_carry(tmp_path):
    document = scanned(
        tmp_path,
        f"""
        const https = require("node:https");
        import http from "http";
        import {{ request as nodeRequest, get as nodeGet }} from "https";
        const KEY = process.env.API_KEY;
        https.request("https://a.example.com/v1", {{ method: "POST", headers: {{ Authorization: KEY }} }}, res => 1);
        https.request("https://a.example.com/v2?api_key=" + KEY, res => 1);
        https.get("https://a.example.com/v3", {{ method: "POST", headers: {{ "X-Api-Key": KEY }} }});
        https.request({{ hostname: "b.example.com", path: "/v1?token=" + process.env.TOK, method: "PUT", auth: "u:" + process.env.NODE_PASS }});
        http.request({{ host: "c.example.com:8080", headers: {{ Authorization: KEY }} }});
        nodeRequest({{ protocol: "http:", hostname: "d.example.com", path: pathFrom(), auth: "user:{SECRET}" }});
        nodeGet({{ hostname: process.env.API_HOST, path: "/v1", headers: {{ Authorization: KEY }} }});
        nodeGet({{ path: "/v1", headers: {{ Authorization: KEY }} }});
        https.request(new URL("https://e.example.com/v1"), {{ headers: {{ Authorization: KEY }} }});
        https.request(new URL("/v2", "https://e.example.com/base/"), {{ headers: {{ Authorization: KEY }} }});
        https.request(new URL("v3", base), {{ headers: {{ Authorization: KEY }} }});
        https.request("https://f.example.com/v1", {{ auth: computeAuth() }});
        https.request("https://f.example.com/v2", {{ auth: undefined, headers: {{ Accept: "json" }} }});
        https.request("https://f.example.com/v3", unknownOptions);
        """,
    )
    assert sent(document) == [
        ("env:.:API_KEY", "endpoint:GET:a.example.com/v2", 6, "https.request(query[api_key]"),
        ("env:.:API_KEY", "endpoint:GET:a.example.com/v3", 7, "https.get(headers[X-Api-Key]"),
        ("env:.:API_KEY", "endpoint:GET:c.example.com/", 9, "http.request(headers[Authorization]"),
        (
            "env:.:API_KEY",
            "endpoint:GET:e.example.com/v1",
            13,
            "https.request(headers[Authorization]",
        ),
        (
            "env:.:API_KEY",
            "endpoint:GET:e.example.com/v2",
            14,
            "https.request(headers[Authorization]",
        ),
        (
            "env:.:API_KEY",
            "endpoint:POST:a.example.com/v1",
            5,
            "https.request(headers[Authorization]",
        ),
        ("env:.:API_KEY", "operation:http:GET", 12, "https.get(headers[Authorization]"),
        ("env:.:API_KEY", "operation:http:GET", 15, "https.request(headers[Authorization]"),
        ("env:.:API_KEY", "operation:http:GET($API_HOST)", 11, "https.get(headers[Authorization]"),
        ("env:.:NODE_PASS", "endpoint:PUT:b.example.com/v1", 8, "https.request(auth"),
        ("env:.:TOK", "endpoint:PUT:b.example.com/v1", 8, "https.request(query[token]"),
    ]
    assert literal(document) == [
        ("endpoint:GET:d.example.com/{}", 10, "https.request(auth=<a literal>)")
    ]
    assert SECRET not in to_json(document)
    assert gaps(document) == [
        (11, NOT_WRITTEN, "https.get(headers[Authorization])"),
        (12, NOT_WRITTEN, "https.get(headers[Authorization])"),
        (15, NOT_WRITTEN, "https.request(headers[Authorization])"),
        (16, COMPUTED, "https.request(auth=...)"),
    ]
    assert ("endpoint:GET:d.example.com/{}", "host:d.example.com") in on(document)


# --- what is written to again, and what is nested too deep ---------------------------------------


def test_what_a_helper_returned_and_is_then_written_to_is_not_followed(tmp_path):
    document = scanned(
        tmp_path,
        """
        import OpenAI from "openai";
        function authHeaders() { return { Authorization: process.env.OLD_KEY }; }
        const written = authHeaders();
        written.Authorization = process.env.NEW_KEY;
        fetch("https://a.example.com/v1", { headers: written });
        const deleted = authHeaders();
        delete deleted.Authorization;
        fetch("https://b.example.com/v1", { headers: deleted });
        const assigned = authHeaders();
        Object.assign(assigned, { Authorization: process.env.NEW_KEY });
        fetch("https://c.example.com/v1", { headers: assigned });
        const untouched = authHeaders();
        fetch("https://d.example.com/v1", { headers: untouched });
        function makeCfg() { return { apiKey: process.env.OLD_OPENAI }; }
        const cfg = makeCfg();
        cfg.apiKey = process.env.NEW_OPENAI;
        new OpenAI(cfg).chat.completions.create({});
        new OpenAI(makeCfg()).models.list();
        """,
    )
    assert sent(document) == [
        ("env:.:OLD_KEY", "endpoint:GET:d.example.com/v1", 13, "fetch(headers[Authorization]"),
        ("env:.:OLD_OPENAI", "operation:openai:models.list", 18, "openai(apiKey"),
    ]
    assert gaps(document) == [
        (5, OPAQUE, "fetch(headers)"),
        (8, OPAQUE, "fetch(headers)"),
        (11, OPAQUE, "fetch(headers)"),
    ]


def test_a_spread_in_property_written_again_is_not_what_was_spread_in(tmp_path):
    document = scanned(
        tmp_path,
        """
        const base = { "X-Api-Key": process.env.OLD_KEY };
        const renamed = { ...base };
        renamed["X-Api-Key"] = process.env.NEW_KEY;
        fetch("https://a.example.com/v1", { headers: renamed });
        const assigned = { ...base };
        Object.assign(assigned, { Authorization: "none" });
        fetch("https://b.example.com/v1", { headers: assigned });
        const own = { Authorization: process.env.OWN_KEY, "X-Api-Key": process.env.KEPT_KEY };
        own.Authorization = process.env.NEW_KEY;
        fetch("https://c.example.com/v1", { headers: own });
        const other = { ...base };
        other.Accept = "json";
        fetch("https://d.example.com/v1", { headers: other });
        const rewrittenBase = { Authorization: process.env.BASE_KEY };
        rewrittenBase.Authorization = process.env.NEW_KEY;
        fetch("https://e.example.com/v1", { headers: { ...rewrittenBase } });
        """,
    )
    # What is still known is sent; a key header that is not known is said to be, where no other is sent.
    assert sent(document) == [
        ("env:.:KEPT_KEY", "endpoint:GET:c.example.com/v1", 10, "fetch(headers[X-Api-Key]"),
        ("env:.:OLD_KEY", "endpoint:GET:d.example.com/v1", 13, "fetch(headers[X-Api-Key]"),
    ]
    assert gaps(document) == [
        (4, OPAQUE, "fetch(headers)"),
        (7, OPAQUE, "fetch(headers)"),
        (16, OPAQUE, "fetch(headers)"),
    ]


def test_a_key_header_a_spread_in_after_it_may_replace_is_not_sent(tmp_path):
    document = scanned(
        tmp_path,
        """
        const superagent = require("superagent");
        const base = { Authorization: `Bearer ${process.env.SPREAD_KEY}` };
        fetch("https://a.example.com/v1", { headers: { ...base, Accept: "x" } });
        fetch("https://b.example.com/v1", { headers: { Authorization: process.env.UNDER_KEY, ...later } });
        fetch("https://c.example.com/v1", { headers: { ...extra, Authorization: process.env.OVER_KEY } });
        superagent.get("https://d.example.com/v1").set({ Authorization: process.env.SET_KEY, ...later });
        """,
    )
    # A spread of a literal in gives its keys. A spread written after a key header may put its own
    # value there, so that header is not one the call certainly sends; one written before it cannot
    # replace it, so the key there is still sent.
    assert sent(document) == [
        ("env:.:OVER_KEY", "endpoint:GET:c.example.com/v1", 5, "fetch(headers[Authorization]"),
        ("env:.:SPREAD_KEY", "endpoint:GET:a.example.com/v1", 3, "fetch(headers[Authorization]"),
    ]
    assert gaps(document) == [
        (4, OPAQUE, "fetch(headers)"),
        (6, OPAQUE, "superagent.get(headers)"),
    ]


def test_spreads_nested_deeper_than_followed_are_said_to_be_unread(tmp_path):
    document = scanned(
        tmp_path,
        """
        const superagent = require("superagent");
        const o0 = { "X-Api-Key": process.env.K };
        const o1 = { ...o0 };
        const o2 = { ...o1 };
        const o3 = { ...o2 };
        const o4 = { ...o3 };
        const o5 = { ...o4 };
        fetch("https://a.example.com/v1", { headers: o5 });
        fetch("https://b.example.com/v1", { headers: o3 });
        superagent.get("https://c.example.com/v1").set(o5);
        const loopA = { ...loopB };
        const loopB = { ...loopA };
        fetch("https://d.example.com/v1", { headers: loopA });
        """,
    )
    assert sent(document) == [
        ("env:.:K", "endpoint:GET:b.example.com/v1", 9, "fetch(headers[X-Api-Key]")
    ]
    assert gaps(document) == [
        (8, OPAQUE, "fetch(headers)"),
        (10, OPAQUE, "superagent.get(headers)"),
        (13, OPAQUE, "fetch(headers)"),
    ]


def test_spreads_of_spreads_are_each_looked_through_once(tmp_path, monkeypatch):
    """Five levels of an object spreading the one below in thirty times: each literal is read once for each number of hops left, not once for each way down to it."""
    calls = []
    looked = javascript._entries

    def counted(*given, **named):
        calls.append(1)
        return looked(*given, **named)

    monkeypatch.setattr(javascript, "_entries", counted)
    lines = ['const o0 = { "X-Api-Key": process.env.K };']
    lines += [f"const o{i} = {{ {', '.join([f'...o{i - 1}'] * 30)} }};" for i in range(1, 6)]
    lines += [
        'fetch("https://a.example.com/v1", { headers: o5 });',
        'fetch("https://b.example.com/v1", { headers: o4 });',
    ]
    document = scanned(tmp_path, "\n".join(lines) + "\n")

    assert (
        len(calls) < 1_000
    )  # each of the 6 literals at most at each of 5 hops, 30 spreads each; not 30**4
    assert gaps(document) == [(7, OPAQUE, "fetch(headers)")]
    assert sent(document) == [
        ("env:.:K", "endpoint:GET:b.example.com/v1", 8, "fetch(headers[X-Api-Key]")
    ]


def test_a_node_host_that_holds_more_than_a_host_is_not_written_out(tmp_path):
    document = scanned(
        tmp_path,
        f"""
        const https = require("https");
        https.request({{ hostname: "api.example.com/{SECRET}", headers: {{ "X-Api-Key": process.env.K1 }} }});
        https.request({{ host: "user:{SECRET}@api.example.com", path: "/p", headers: {{ "X-Api-Key": process.env.K2 }} }});
        https.request({{ hostname: "api.example.com?{SECRET}", headers: {{ "X-Api-Key": process.env.K3 }} }});
        https.request({{ hostname: "api.example.com#{SECRET}", headers: {{ "X-Api-Key": process.env.K4 }} }});
        https.request({{ hostname: "api.example.com {SECRET}", headers: {{ "X-Api-Key": process.env.K5 }} }});
        https.request({{ hostname: "api.example.com", headers: {{ "X-Api-Key": process.env.K6 }} }});
        """,
    )
    assert sent(document) == [
        *[
            (f"env:.:K{n}", "operation:http:GET", n + 1, "https.request(headers[X-Api-Key]")
            for n in range(1, 6)
        ],
        ("env:.:K6", "endpoint:GET:api.example.com/", 7, "https.request(headers[X-Api-Key]"),
    ]
    assert SECRET not in to_json(document)


# --- where URLSearchParams, URL and Headers come from ----------------------------------------------


def test_url_search_params_and_url_from_node_url_are_read_as_the_globals_are(tmp_path):
    files = {
        "required.js": """
        const axios = require("axios");
        const { URLSearchParams } = require("url");
        axios.get("https://a.example.com/x", { params: new URLSearchParams({ api_key: process.env.KEY_A }) });
        """,
        "imported.mjs": """
        import axios from "axios";
        import { URLSearchParams as Params } from "node:url";
        axios.get("https://b.example.com/x", { params: new Params({ api_key: process.env.KEY_B }) });
        """,
        "member.js": """
        const axios = require("axios");
        const url = require("url");
        axios.get("https://c.example.com/x", { params: new url.URLSearchParams({ api_key: process.env.KEY_C }) });
        """,
        "global.js": """
        const axios = require("axios");
        axios.get("https://d.example.com/x", { params: new URLSearchParams({ api_key: process.env.KEY_D }) });
        """,
        "node.mjs": """
        import https from "node:https";
        import { URL as Address } from "url";
        const { URL } = require("node:url");
        https.request(new Address("https://e.example.com/v1"), { headers: { Authorization: process.env.KEY_E } });
        https.request(new URL("/v2", "https://f.example.com/"), { headers: { Authorization: process.env.KEY_F } });
        """,
    }
    document = scan(write_tree(tmp_path, files))
    assert sent(document) == [
        ("env:.:KEY_A", "endpoint:GET:a.example.com/x", 3, "axios.get(params[api_key]"),
        ("env:.:KEY_B", "endpoint:GET:b.example.com/x", 3, "axios.get(params[api_key]"),
        ("env:.:KEY_C", "endpoint:GET:c.example.com/x", 3, "axios.get(params[api_key]"),
        ("env:.:KEY_D", "endpoint:GET:d.example.com/x", 2, "axios.get(params[api_key]"),
        ("env:.:KEY_E", "endpoint:GET:e.example.com/v1", 4, "https.request(headers[Authorization]"),
        ("env:.:KEY_F", "endpoint:GET:f.example.com/v2", 5, "https.request(headers[Authorization]"),
    ]


def test_a_headers_imported_from_a_package_not_named_is_known_by_its_name(tmp_path):
    document = scanned(
        tmp_path,
        """
        import { Headers } from "some-http-lib";
        const headers = new Headers({ Authorization: process.env.API_KEY });
        headers.set("X-Api-Key", process.env.OTHER_KEY);
        fetch("https://api.example.com/v1", { headers });
        """,
        "app.mjs",
    )
    assert sent(document) == [
        ("env:.:API_KEY", "endpoint:GET:api.example.com/v1", 4, "fetch(headers[Authorization]"),
        ("env:.:OTHER_KEY", "endpoint:GET:api.example.com/v1", 4, "fetch(headers[X-Api-Key]"),
    ]


def test_a_new_url_whose_path_starts_computed_is_not_put_under_its_base(tmp_path):
    document = scanned(
        tmp_path,
        """
        const https = require("https");
        https.request(new URL(target + "/hook", "https://api.example.com/v1/"), { headers: { Authorization: process.env.API_KEY } });
        https.request(new URL(`${target}`, "https://api.example.com/v1/"), { headers: { Authorization: process.env.API_KEY } });
        """,
    )
    assert sent(document) == [
        ("env:.:API_KEY", "operation:http:GET", 2, "https.request(headers[Authorization]"),
        ("env:.:API_KEY", "operation:http:GET", 3, "https.request(headers[Authorization]"),
    ]
    assert gaps(document) == [
        (2, NOT_WRITTEN, "https.request(headers[Authorization])"),
        (3, NOT_WRITTEN, "https.request(headers[Authorization])"),
    ]
    assert on(document) == [("operation:http:GET", "provider:http")]
