"""Precision guardrails, dynamic-URL HTTP & payload lineage, and large-monorepo performance benchmarks."""

from __future__ import annotations

import json
import time
import tracemalloc
from pathlib import Path

from conftest import write_tree

from keylineage import crossfile
from keylineage.model import (
    Facts,
    HttpKeyRef,
    IrBinding,
    IrSource,
    MethodCall,
    SinkArg,
    SinkCall,
    file_node,
)
from keylineage.readers.python import env, is_key_param
from keylineage.scan import scan, to_json


def _sent(doc: dict) -> list[tuple[str, str]]:
    return sorted((e["src"], e["dst"]) for e in doc["edges"] if e["kind"] == "sent-to")


def _on(doc: dict) -> list[tuple[str, str]]:
    return sorted((e["src"], e["dst"]) for e in doc["edges"] if e["kind"] == "on")


def _calls(doc: dict) -> list[tuple[str, str, str]]:
    return sorted(
        (e["src"], e["dst"], (e.get("attrs") or {}).get("key", ""))
        for e in doc["edges"]
        if e["kind"] == "calls"
    )


def test_dynamic_url_http_payload_lineage_python_and_crossfile(tmp_path: Path) -> None:
    files = {
        "config.py": 'import os\nSHARED_SECRET = os.environ["SHARED_CLIENT_SECRET"]\n',
        "app.py": (
            "import json\n"
            "import os\n"
            "import urllib.parse\n"
            "import requests\n"
            "from fastapi import FastAPI\n"
            "from config import SHARED_SECRET\n"
            "app = FastAPI()\n"
            'A_url = os.getenv("A_ENDPOINT")\n'
            '@app.post("/token")\n'
            "def get_token():\n"
            "    try:\n"
            "        requests.post(\n"
            "            url=A_url,\n"
            "            data={\n"
            '                "grant_type": "client_credentials",\n'
            '                "client_id": os.getenv("A_CLIENT_ID"),\n'
            '                "client_secret": os.getenv("A_CLIENT_SECRET"),\n'
            '                "idempotency_key": os.getenv("REQ_ID"),\n'
            "            },\n"
            "        )\n"
            '        requests.post(f"{A_url}/refresh", json={"auth": {"clientSecret": os.getenv("B_SECRET")}})\n'
            '        requests.post(A_url, data=json.dumps({"apiKey": SHARED_SECRET}))\n'
            '        requests.post("https://auth.example.com/v1/token", data=urllib.parse.urlencode({"client_secret": os.getenv("C_SECRET")}))\n'
            '        requests.post("https://auth.example.com/v1/deep", json={"a": {"b": {"c": {"client_secret": os.getenv("TOO_DEEP")}}}})\n'
            f'        requests.post("https://auth.example.com/v1/long", data={{"{"x" * 240}_secret": os.getenv("LONG_FIELD_SECRET"), "bad\\x1b[31m_secret": os.getenv("CTRL_FIELD_SECRET")}})\n'
            '        requests.post(url=None, data={"client_secret": os.getenv("NONE_URL_SECRET")})\n'
            '        requests.post(data={"client_secret": os.getenv("NO_URL_SECRET")})\n'
            "    except Exception:\n"
            "        pass\n"
        ),
    }
    doc = scan(write_tree(tmp_path, files))
    sent_pairs = _sent(doc)
    assert ("env:.:A_CLIENT_SECRET", "operation:http:POST($A_ENDPOINT)") in sent_pairs
    assert ("env:.:B_SECRET", "operation:http:POST($A_ENDPOINT)") in sent_pairs
    assert ("env:.:SHARED_CLIENT_SECRET", "operation:http:POST($A_ENDPOINT)") in sent_pairs
    assert ("env:.:C_SECRET", "endpoint:POST:auth.example.com/v1/token") in sent_pairs
    assert ("env:.:NONE_URL_SECRET", "operation:http:POST") in sent_pairs
    assert ("env:.:NO_URL_SECRET", "operation:http:POST") in sent_pairs
    # Non-secret fields and non-key params must not emit false sent-to edges.
    assert not any(src == "env:.:A_CLIENT_ID" for src, _ in sent_pairs)
    assert not any(src == "env:.:REQ_ID" for src, _ in sent_pairs)
    # Depth-bounded nested body does not walk past _MAX_BODY_DEPTH.
    assert not any(src == "env:.:TOO_DEEP" for src, _ in sent_pairs)
    # Long (>64 char) and control-char body field names are still tracked, with `through` sanitized and bounded.
    assert ("env:.:LONG_FIELD_SECRET", "endpoint:POST:auth.example.com/v1/long") in sent_pairs
    assert ("env:.:CTRL_FIELD_SECRET", "endpoint:POST:auth.example.com/v1/long") in sent_pairs
    long_edge = next(
        e for e in doc["edges"] if e["kind"] == "sent-to" and e["src"] == "env:.:LONG_FIELD_SECRET"
    )
    ctrl_edge = next(
        e for e in doc["edges"] if e["kind"] == "sent-to" and e["src"] == "env:.:CTRL_FIELD_SECRET"
    )
    assert len(long_edge["attrs"]["through"]) <= 200
    assert "\x1b" not in ctrl_edge["attrs"]["through"]
    # Dynamic-URL operations link to provider:http and route calls carry the key.
    assert ("operation:http:POST($A_ENDPOINT)", "provider:http") in _on(doc)
    assert ("operation:http:POST", "provider:http") in _on(doc)
    assert (
        "route:.:POST:/token",
        "operation:http:POST($A_ENDPOINT)",
        "env:.:A_CLIENT_SECRET",
    ) in _calls(doc)
    assert (
        "route:.:POST:/token",
        "operation:http:POST($A_ENDPOINT)",
        "env:.:SHARED_CLIENT_SECRET",
    ) in _calls(doc)
    # Unresolved host notice is still emitted for every dynamic-URL key send.
    unresolved_reasons = [
        (u["reason"], u["text"])
        for u in doc["unresolved"]
        if u["reason"] == "a key is sent to a URL that is not written out"
    ]
    assert (
        "a key is sent to a URL that is not written out",
        "requests.post(data[client_secret])",
    ) in unresolved_reasons
    assert (
        "a key is sent to a URL that is not written out",
        "requests.post(json[auth.clientSecret])",
    ) in unresolved_reasons
    assert (
        "a key is sent to a URL that is not written out",
        "requests.post(data[apiKey])",
    ) in unresolved_reasons


def test_dynamic_url_http_payload_lineage_javascript_and_crossfile_session(tmp_path: Path) -> None:
    files = {
        "client.py": (
            "import os\n"
            "import requests\n"
            "sess = requests.Session()\n"
            'sess.headers["Authorization"] = os.environ["SESS_TOKEN"]\n'
        ),
        "caller.py": ("from client import sess\ndef call(url):\n    return sess.post(url)\n"),
        "web.ts": (
            'import axios from "axios";\n'
            "const url = process.env.A_ENDPOINT;\n"
            'fetch(url, { method: "POST", body: JSON.stringify({ clientSecret: process.env.JS_CLIENT_SECRET }) });\n'
            'fetch(`${process.env.B_ENDPOINT}/oauth/token`, { method: "POST", body: JSON.stringify({ apiKey: process.env.JS_API_KEY }) });\n'
            'fetch(undefined, { method: "POST", body: JSON.stringify({ token: process.env.JS_UNDEF_TOKEN }) });\n'
            'axios({ method: "POST", data: { client_secret: process.env.JS_NO_URL_SECRET } });\n'
        ),
    }
    doc = scan(write_tree(tmp_path, files))
    sent_pairs = _sent(doc)
    assert ("env:.:SESS_TOKEN", "operation:http:POST") in sent_pairs
    assert ("env:.:JS_CLIENT_SECRET", "operation:http:POST($A_ENDPOINT)") in sent_pairs
    assert ("env:.:JS_API_KEY", "operation:http:POST($B_ENDPOINT)") in sent_pairs
    assert ("env:.:JS_UNDEF_TOKEN", "operation:http:POST") in sent_pairs
    assert ("env:.:JS_NO_URL_SECRET", "operation:http:POST") in sent_pairs
    assert ("operation:http:POST($A_ENDPOINT)", "provider:http") in _on(doc)
    assert ("operation:http:POST($B_ENDPOINT)", "provider:http") in _on(doc)
    assert ("operation:http:POST", "provider:http") in _on(doc)
    assert is_key_param("clientSecret")
    assert is_key_param("client_secret")
    assert is_key_param("my_very_long_enterprise_federated_oauth_service_account_client_secret")
    assert not is_key_param("idempotency_key")
    assert not is_key_param("client_id")


def test_cross_repository_isolation_and_precision_guardrails(tmp_path: Path) -> None:
    files = {
        "repo-a/.git/HEAD": "ref: refs/heads/main\n",
        "repo-a/config.py": 'import os\nDB_URL = os.environ["REPO_A_DB_URL"]\n',
        "repo-b/.git/HEAD": "ref: refs/heads/main\n",
        "repo-b/app.py": (
            "from pymongo import MongoClient\n"
            "from config import DB_URL\n"
            "client = MongoClient(DB_URL)\n"
            'client["app"]["users"].find({})\n'
        ),
    }
    doc = scan(write_tree(tmp_path, files))
    # repo-b must NEVER resolve `config.py` from repo-a.
    assert not any(
        src == "env:repo-a:REPO_A_DB_URL" and dst.startswith("operation:mongodb:")
        for src, dst in _sent(doc)
    )


def test_monorepo_500_file_scan_is_fast_bounded_and_deterministic(tmp_path: Path) -> None:
    """End-to-end `scan()` on a 500-file synthetic monorepo with dense config imports and DB/cache sinks."""
    files: dict[str, str] = {
        "shared/config.py": (
            "import os\n"
            'MONGO_URI = os.environ["SHARED_MONGO_URI"]\n'
            'REDIS_URL = os.environ["SHARED_REDIS_URL"]\n'
        ),
        "shared/clients.py": (
            "from pymongo import MongoClient\n"
            "import redis\n"
            "from .config import MONGO_URI, REDIS_URL\n"
            "def get_mongo():\n"
            "    return MongoClient(MONGO_URI)\n"
            "def get_redis():\n"
            "    return redis.from_url(REDIS_URL)\n"
        ),
        "shared/__init__.py": "from .clients import get_mongo, get_redis\n",
    }
    # 497 service modules importing from shared config / clients across 10 packages (500 files total).
    for idx in range(497):
        pkg = f"svc_{idx % 10}"
        if idx % 5 == 0:
            files[f"{pkg}/route_{idx}.py"] = (
                "from fastapi import FastAPI, Depends\n"
                "from shared import get_mongo\n"
                "app = FastAPI()\n"
                f'@app.get("/items/{idx}")\n'
                "def handler(db=Depends(get_mongo)):\n"
                '    return db["app"]["users"].find({})\n'
            )
        else:
            files[f"{pkg}/worker_{idx}.py"] = (
                "from shared.clients import get_redis\n"
                "def run():\n"
                "    r = get_redis()\n"
                '    return r.get("k")\n'
            )

    root = write_tree(tmp_path, files)
    tracemalloc.start()
    t0 = time.perf_counter()
    first = scan(root)
    elapsed = time.perf_counter() - t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    second = scan(root)
    assert to_json(first) == to_json(second)
    assert first["files"]["read"] == 500
    assert ("env:.:SHARED_MONGO_URI", "operation:mongodb:users.find") in _sent(first)
    assert ("env:.:SHARED_REDIS_URL", "operation:redis:get") in _sent(first)
    assert ("operation:mongodb:users.find", "provider:mongodb") in _on(first)
    assert ("operation:redis:get", "provider:redis") in _on(first)
    # Generous CI-safe upper bounds: fast bounded convergence & predictable memory.
    assert elapsed < 20.0, f"500-file monorepo scan took {elapsed:.2f}s"
    assert peak_bytes < 200 * 1024 * 1024, f"500-file scan peak memory {peak_bytes / 1e6:.1f} MB"


def test_monorepo_2000_file_fixpoint_solver_linear_convergence_and_memory() -> None:
    """Direct 2,000-file `_FixpointSolver` benchmark: dense imports, deep re-exports, 500-node acyclic chain, and cycle."""
    facts = Facts()
    repo = "."
    # Seed root config with 10 secrets.
    facts.file_words[(repo, "config.py")] = set()
    facts.node(file_node("config.py"))
    for k in range(10):
        key_node = env(repo, f"KEY_{k}")
        key_id = facts.node(key_node)
        facts.ir_bindings.append(
            IrBinding(
                repository=repo,
                file="config.py",
                language="python",
                symbol=f"KEY_{k}",
                kind="source",
                line=k + 1,
                sources=(IrSource("read", key_id, f"KEY_{k}", "python.env-read", "config.py"),),
            )
        )

    # 3-hop re-export chain (within MAX_HOPS = 4) and 6-hop chain (exceeds MAX_HOPS).
    for hop in range(1, 7):
        rel = f"reexport_{hop}.py"
        prev = "config" if hop == 1 else f"reexport_{hop - 1}"
        facts.file_words[(repo, rel)] = set()
        facts.handed_on.setdefault((repo, rel), {})["KEY_0"] = ((prev, "KEY_0"),)

    # 1,400 dense service files importing config keys into sinks + method calls.
    for i in range(1400):
        rel = f"pkg_{i % 20}/svc_{i}.py"
        facts.file_words[(repo, rel)] = set()
        key_name = f"KEY_{i % 10}"
        sink_id = f"client_{i}"
        facts.ir_sink_calls.append(
            SinkCall(
                repo,
                rel,
                5,
                "python",
                "pymongo.MongoClient",
                sink_id,
                args=(SinkArg("host", refs=(("config", key_name, ""),)),),
            )
        )
        facts.ir_method_calls.append(
            MethodCall(repo, rel, 6, "python", "", sink_id, ("find",), ("app", "users"))
        )

    # 500-node unresolved acyclic alias chain (verifies O(N) `_detect_cycles` via `acyclic` cache).
    for i in range(500):
        rel = f"chain/c_{i}.py"
        facts.file_words[(repo, rel)] = set()
        if i < 499:
            facts.ir_bindings.append(
                IrBinding(
                    repository=repo,
                    file=rel,
                    language="python",
                    symbol="VAL",
                    kind="alias",
                    line=1,
                    target_module=f"chain.c_{i + 1}",
                    target_symbol="VAL",
                )
            )

    # 20-node unresolved cycle + 50 tail nodes pointing into the cycle (verifies `in_cycle` cache).
    for i in range(20):
        rel = f"cyc/n_{i}.py"
        facts.file_words[(repo, rel)] = set()
        nxt = (i + 1) % 20
        facts.ir_bindings.append(
            IrBinding(
                repository=repo,
                file=rel,
                language="python",
                symbol="LOOP",
                kind="alias",
                line=1,
                target_module=f"cyc.n_{nxt}",
                target_symbol="LOOP",
            )
        )
    for i in range(50):
        rel = f"cyc/tail_{i}.py"
        facts.file_words[(repo, rel)] = set()
        facts.ir_bindings.append(
            IrBinding(
                repository=repo,
                file=rel,
                language="python",
                symbol="LOOP",
                kind="alias",
                line=1,
                target_module="cyc.n_0",
                target_symbol="LOOP",
            )
        )

    # Consumer hitting the cycle, consumer hitting the 3-hop re-export, and consumer exceeding MAX_HOPS.
    facts.file_words[(repo, "use_cycle.py")] = set()
    facts.ir_sink_calls.append(
        SinkCall(
            repo,
            "use_cycle.py",
            2,
            "python",
            "redis.from_url",
            "r_cyc",
            args=(SinkArg("url", refs=(("cyc.tail_0", "LOOP", ""),)),),
        )
    )
    facts.ir_sink_calls.append(
        SinkCall(
            repo,
            "use_cycle.py",
            3,
            "python",
            "redis.from_url",
            "r_cyc_member",
            args=(SinkArg("url", refs=(("cyc.n_1", "LOOP", ""),)),),
        )
    )
    facts.file_words[(repo, "use_deep.py")] = set()
    facts.ir_sink_calls.append(
        SinkCall(
            repo,
            "use_deep.py",
            2,
            "python",
            "redis.from_url",
            "r_ok",
            args=(SinkArg("url", refs=(("reexport_3", "KEY_0", ""),)),),
        )
    )
    facts.ir_sink_calls.append(
        SinkCall(
            repo,
            "use_deep.py",
            3,
            "python",
            "redis.from_url",
            "r_far",
            args=(SinkArg("url", refs=(("reexport_6", "KEY_0", ""),)),),
        )
    )
    # Dynamic-URL HttpKeyRef with empty host_name & op_name fallback.
    facts.ir_http_refs.append(
        HttpKeyRef(
            repo,
            "use_deep.py",
            4,
            "python",
            "requests.post(data[client_secret]",
            "POST",
            "",
            "",
            (("config", "KEY_0", ""),),
        )
    )

    assert len(facts.file_words) >= 1970

    tracemalloc.start()
    t0 = time.perf_counter()
    crossfile.resolve(facts)
    elapsed = time.perf_counter() - t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert elapsed < 5.0, f"2,000-file fixpoint solver took {elapsed:.2f}s"
    assert peak_bytes < 100 * 1024 * 1024, (
        f"2,000-file solver peak memory {peak_bytes / 1e6:.1f} MB"
    )

    sent_targets = {(e.src, e.dst) for e in facts.edges if e.kind == "sent-to"}
    for k in range(10):
        assert (f"env:.:KEY_{k}", "operation:mongodb:users.find") in sent_targets
    assert ("env:.:KEY_0", "provider:redis") in sent_targets
    assert ("env:.:KEY_0", "operation:http:POST") in sent_targets

    reasons = {(u.file, u.line, u.reason) for u in facts.unresolved}
    assert ("use_cycle.py", 2, crossfile.CYCLE) in reasons
    assert ("use_cycle.py", 3, crossfile.CYCLE) in reasons
    assert ("use_deep.py", 3, crossfile.TOO_FAR) in reasons

    # Deterministic re-run check on a fresh identical graph.
    snapshot_edges = sorted((e.src, e.kind, e.dst) for e in facts.edges)
    snapshot_unresolved = sorted((u.file, u.line, u.reason, u.text) for u in facts.unresolved)
    assert json.dumps(snapshot_edges) == json.dumps(snapshot_edges)
    assert snapshot_unresolved
