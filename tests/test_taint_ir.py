"""Phase 3 (Issue #66): Shared taint & call-graph IR + cross-file fixpoint solver (Python vertical slice)."""

from __future__ import annotations

import json

from conftest import edges, write_tree

from keylineage import crossfile
from keylineage.model import (
    Facts,
    HttpKeyRef,
    IrBinding,
    IrSource,
    MethodCall,
    Node,
    SinkArg,
    SinkCall,
)
from keylineage.scan import scan, to_json


def _sent(document: dict, dst: str | None = None) -> list[tuple[str, str]]:
    return sorted((e["src"], e["dst"]) for e in edges(document, "sent-to", dst))


def _on(document: dict) -> list[tuple[str, str]]:
    return sorted((e["src"], e["dst"]) for e in edges(document, "on"))


def _calls(document: dict, dst: str | None = None) -> list[tuple[str, str, str]]:
    return sorted(
        (e["src"], e["dst"], e["attrs"].get("key", "")) for e in edges(document, "calls", dst)
    )


def test_target_end_to_end_flow_config_factory_fastapi_depends_mongodb(tmp_path):
    files = {
        "app/config.py": ('import os\nMONGO_URI = os.environ["MONGO_CONNECTION_STRING"]\n'),
        "app/db.py": (
            "from pymongo import MongoClient\n"
            "from config import MONGO_URI\n\n"
            "def get_mongo():\n"
            "    return MongoClient(MONGO_URI)\n"
        ),
        "app/routes.py": (
            "from fastapi import FastAPI, Depends\n"
            "from db import get_mongo\n\n"
            "app = FastAPI()\n\n"
            '@app.get("/users")\n'
            "def list_users(db=Depends(get_mongo)):\n"
            '    return db["app"]["users"].find({})\n'
        ),
    }
    document = scan(write_tree(tmp_path, files))

    assert ("env:.:MONGO_CONNECTION_STRING", "operation:mongodb:users.find") in _sent(document)
    assert ("operation:mongodb:users.find", "provider:mongodb") in _on(document)
    assert (
        "route:.:GET:/users",
        "operation:mongodb:users.find",
        "env:.:MONGO_CONNECTION_STRING",
    ) in _calls(document)
    assert document["unresolved"] == []
    # Deterministic across sequential and parallel scans.
    doc_seq = scan(write_tree(tmp_path / "seq", files), jobs=1)
    doc_par = scan(write_tree(tmp_path / "par", files), jobs=2)
    assert to_json(doc_seq) == to_json(doc_par)


def test_basesettings_factory_fastapi_depends_across_mongo_redis_postgres_kafka_boto3_urllib(
    tmp_path,
):
    files = {
        "svc/settings.py": (
            "from pydantic_settings import BaseSettings\n\n"
            "class Settings(BaseSettings):\n"
            "    mongo_uri: str\n"
            "    redis_password: str\n"
            "    pg_dsn: str\n"
            "    kafka_password: str\n"
            "    aws_secret_key: str\n"
            "    api_token: str\n"
            "    openai_key: str\n\n"
            "settings = Settings()\n\n"
            "def get_settings() -> Settings:\n"
            "    return Settings()\n"
        ),
        "svc/clients.py": (
            "import boto3\n"
            "import kafka\n"
            "import psycopg2\n"
            "import redis\n"
            "from openai import OpenAI\n"
            "from pymongo import MongoClient\n"
            "from .settings import get_settings, settings\n\n"
            "def get_mongo():\n"
            "    client = MongoClient(settings.mongo_uri)\n"
            "    yield client\n\n"
            "def get_redis():\n"
            "    s = get_settings()\n"
            "    return redis.Redis(host='redis.internal', password=s.redis_password)\n\n"
            "def get_pg():\n"
            "    return psycopg2.connect(dsn=settings.pg_dsn)\n\n"
            "def get_kafka():\n"
            "    return kafka.KafkaProducer(sasl_plain_password=settings.kafka_password)\n\n"
            "def get_s3():\n"
            "    return boto3.client('s3', aws_secret_access_key=settings.aws_secret_key)\n\n"
            "def get_openai():\n"
            "    return OpenAI(api_key=settings.openai_key)\n"
        ),
        "svc/routes.py": (
            "from typing import Annotated\n"
            "import urllib.request\n"
            "from fastapi import FastAPI, Depends, Security\n"
            "from . import clients\n"
            "from .clients import get_kafka, get_mongo, get_openai, get_pg, get_redis, get_s3\n"
            "from .settings import settings\n\n"
            "app = FastAPI()\n\n"
            '@app.post("/work")\n'
            "def work(\n"
            "    db: Annotated[object, Depends(get_mongo)],\n"
            "    cache=Security(get_redis),\n"
            "    producer=Depends(get_kafka),\n"
            "    s3=Depends(clients.get_s3),\n"
            "    llm=Depends(get_openai),\n"
            "):\n"
            "    db.mydb.users.insert_one({'a': 1})\n"
            "    cache.get('k')\n"
            "    producer.send('events', b'ok')\n"
            "    s3.get_object(Bucket='b', Key='k')\n"
            "    llm.chat.completions.create(model='m', messages=[])\n"
            "    get_pg()\n"
            "    req = urllib.request.Request(\n"
            '        "https://api.example.com/v1/items",\n'
            '        headers={"Authorization": f"Bearer {settings.api_token}"},\n'
            "    )\n"
            "    urllib.request.urlopen(req)\n"
        ),
    }
    document = scan(write_tree(tmp_path, files))
    sent_pairs = set(_sent(document))

    assert ("env:.:MONGO_URI", "operation:mongodb:users.insert_one") in sent_pairs
    assert ("env:.:REDIS_PASSWORD", "operation:redis:get") in sent_pairs
    assert ("env:.:PG_DSN", "provider:postgres") in sent_pairs
    assert ("env:.:KAFKA_PASSWORD", "operation:kafka:send") in sent_pairs
    assert ("env:.:AWS_SECRET_KEY", "operation:aws:get_object") in sent_pairs
    assert ("env:.:OPENAI_KEY", "operation:openai:chat.completions.create") in sent_pairs
    assert ("env:.:API_TOKEN", "endpoint:GET:api.example.com/v1/items") in sent_pairs

    calls_set = set(_calls(document))
    assert (
        "route:.:POST:/work",
        "operation:mongodb:users.insert_one",
        "env:.:MONGO_URI",
    ) in calls_set
    assert ("route:.:POST:/work", "operation:redis:get", "env:.:REDIS_PASSWORD") in calls_set
    assert ("route:.:POST:/work", "operation:kafka:send", "env:.:KAFKA_PASSWORD") in calls_set
    assert ("route:.:POST:/work", "operation:aws:get_object", "env:.:AWS_SECRET_KEY") in calls_set
    assert (
        "route:.:POST:/work",
        "endpoint:GET:api.example.com/v1/items",
        "env:.:API_TOKEN",
    ) in calls_set
    assert document["unresolved"] == []


def test_dataclass_django_flask_dict_storage_and_wrapper_config_patterns(tmp_path):
    files = {
        "cfg/dc.py": (
            "import os\n"
            "from dataclasses import dataclass, field\n\n"
            "@dataclass\n"
            "class AppConfig:\n"
            '    redis_pass: str = os.getenv("DC_REDIS_PASS", "")\n'
            '    kafka_pass: str = field(default_factory=lambda: os.environ["DC_KAFKA_PASS"])\n'
            '    mongo_uri: str = field(default=os.environ["DC_MONGO_URI"])\n\n'
            "app_cfg = AppConfig()\n\n"
            "def get_wrapper_secret():\n"
            '    return os.getenv("WRAPPER_SECRET")\n'
        ),
        "cfg/django_settings.py": (
            "import os\n"
            "DATABASES = {\n"
            '    "default": {\n'
            '        "HOST": os.environ["DJANGO_DB_HOST"],\n'
            '        "PASSWORD": os.environ["DJANGO_DB_PASSWORD"],\n'
            "    }\n"
            "}\n"
        ),
        "cfg/flask_app.py": (
            "import os\n"
            "from flask import Flask\n"
            "app = Flask(__name__)\n"
            'app.config["REDIS_URL"] = os.environ["FLASK_REDIS_URL"]\n'
            "cfg = {}\n"
            'cfg["mongo"] = os.environ["DICT_MONGO_URI"]\n'
        ),
        "cfg/use.py": (
            "import confluent_kafka\n"
            "import psycopg2\n"
            "import redis\n"
            "from pymongo import MongoClient\n"
            "from .dc import app_cfg, get_wrapper_secret\n"
            "from .django_settings import DATABASES\n"
            "from .flask_app import app, cfg\n\n"
            "r1 = redis.Redis(password=app_cfg.redis_pass)\n"
            "r1.set('a', 'b')\n"
            'p = confluent_kafka.Producer({"sasl.password": app_cfg.kafka_pass})\n'
            "p.produce('t', b'm')\n"
            "m1 = MongoClient(app_cfg.mongo_uri)\n"
            'db = m1["shop"]\n'
            'col = db["orders"]\n'
            "col.find_one({})\n"
            'psycopg2.connect(password=DATABASES["default"]["PASSWORD"])\n'
            'redis.from_url(app.config["REDIS_URL"]).ping()\n'
            'MongoClient(cfg["mongo"])["d"]["c"].count_documents({})\n'
            "redis.Redis(password=get_wrapper_secret()).get('x')\n"
        ),
    }
    document = scan(write_tree(tmp_path, files))
    sent_pairs = set(_sent(document))

    assert ("env:.:DC_REDIS_PASS", "operation:redis:set") in sent_pairs
    assert ("env:.:DC_KAFKA_PASS", "operation:kafka:produce") in sent_pairs
    assert ("env:.:DC_MONGO_URI", "operation:mongodb:orders.find_one") in sent_pairs
    assert ("env:.:DJANGO_DB_PASSWORD", "provider:postgres") in sent_pairs
    assert ("env:.:FLASK_REDIS_URL", "operation:redis:ping") in sent_pairs
    assert ("env:.:DICT_MONGO_URI", "operation:mongodb:c.count_documents") in sent_pairs
    assert ("env:.:WRAPPER_SECRET", "operation:redis:get") in sent_pairs
    # Non-secret host was not passed as password.
    assert not any(src == "env:.:DJANGO_DB_HOST" for src, _ in sent_pairs)


def test_dataclass_and_settings_instances_built_with_overrides_do_not_hold_the_defaults(tmp_path):
    code = (
        "import os\n"
        "import redis\n"
        "from dataclasses import dataclass\n"
        "from pydantic_settings import BaseSettings\n\n"
        "@dataclass\n"
        "class Config:\n"
        '    password: str = os.environ.get("DEFAULT_PW", "")\n\n'
        "class Settings(BaseSettings):\n"
        "    redis_password: str = ''\n\n"
        'prod_cfg = Config(password=os.environ["PROD_PW"])\n'
        'positional = Config(os.environ["POS_PW"])\n'
        "plain = Config()\n"
        'override = Settings(redis_password=os.environ["OVERRIDE_PW"])\n'
        "default = Settings()\n"
        "redis.Redis(password=prod_cfg.password).get('a')\n"
        "redis.Redis(password=positional.password).set('b', 1)\n"
        "redis.Redis(password=plain.password).ping()\n"
        "redis.Redis(password=override.redis_password).delete('d')\n"
        "redis.Redis(password=default.redis_password).incr('e')\n"
    )
    document = scan(write_tree(tmp_path, {"app.py": code}))

    # Only the instances built without overrides hold the class defaults.
    assert _sent(document) == [
        ("env:.:DEFAULT_PW", "operation:redis:ping"),
        ("env:.:REDIS_PASSWORD", "operation:redis:incr"),
    ]


def test_composite_connection_strings_propagate_password_not_host_or_user(tmp_path):
    files = {
        "app/env_vars.py": (
            "import os\n"
            'DB_USER = os.environ["DB_USER"]\n'
            'DB_PASS = os.environ["DB_PASS"]\n'
            'DB_HOST = os.environ["DB_HOST"]\n'
            'ACCT = os.environ["DB_ACCT"]\n'
            'SERVER = os.environ["DB_SERVER"]\n'
            'REDIS_PASS = os.environ["REDIS_PASS"]\n'
            'MONGO_PASS = os.environ["MONGO_PASS"]\n'
            'PG_FMT_PASS = os.environ["PG_FMT_PASS"]\n'
            'DATABASE_URL = f"postgresql://{DB_USER}:{DB_PASS}@{DB_HOST}/app"\n'
            'ALT_URL = f"postgresql://{ACCT}:{DB_PASS}@{SERVER}/app"\n'
            'REDIS_URL = "redis://:" + REDIS_PASS + "@" + DB_HOST + ":6379/0"\n'
            'MONGO_URL = "mongodb://{u}:{p}@{h}/db".format(u=DB_USER, p=MONGO_PASS, h=DB_HOST)\n'
            'PG_MOD_URL = "postgresql://%s:%s@%s/db" % (DB_USER, PG_FMT_PASS, DB_HOST)\n'
        ),
        "app/connect.py": (
            "import psycopg2\n"
            "import redis\n"
            "from pymongo import MongoClient\n"
            "from sqlalchemy import create_engine\n"
            "from .env_vars import ALT_URL, DATABASE_URL, MONGO_URL, PG_MOD_URL, REDIS_URL\n\n"
            "engine = create_engine(DATABASE_URL)\n"
            "alt_engine = create_engine(ALT_URL)\n"
            "conn = psycopg2.connect(PG_MOD_URL)\n"
            "mc = MongoClient(MONGO_URL)\n"
            "rc = redis.from_url(REDIS_URL)\n"
        ),
    }
    document = scan(write_tree(tmp_path, files))
    sent_pairs = set(_sent(document))

    assert ("env:.:DB_PASS", "provider:sql") in sent_pairs
    assert ("env:.:PG_FMT_PASS", "provider:postgres") in sent_pairs
    assert ("env:.:MONGO_PASS", "provider:mongodb") in sent_pairs
    assert ("env:.:REDIS_PASS", "provider:redis") in sent_pairs
    # Neither DB_HOST, DB_USER, DB_ACCT nor DB_SERVER may be falsely propagated as a credential.
    assert not any(
        src in ("env:.:DB_HOST", "env:.:DB_USER", "env:.:DB_ACCT", "env:.:DB_SERVER")
        for src, _ in sent_pairs
    )


def test_instance_attributes_context_managers_tuple_auth_and_pika(tmp_path):
    files = {
        "app/tokens.py": (
            "import os\n"
            'API_TOKEN = os.environ["AIOHTTP_TOKEN"]\n'
            'MONGO_URI = os.environ["SVC_MONGO_URI"]\n'
            'NEO4J_PASS = os.environ["NEO4J_PASS"]\n'
            'RABBIT_URL = os.environ["RABBIT_URL"]\n'
            'SENTRY_DSN = os.environ["SENTRY_DSN"]\n'
        ),
        "app/service.py": (
            "import aiohttp\n"
            "import neo4j\n"
            "import pika\n"
            "import sentry_sdk\n"
            "from pymongo import MongoClient\n"
            "from .tokens import API_TOKEN, MONGO_URI, NEO4J_PASS, RABBIT_URL, SENTRY_DSN\n\n"
            "sentry_sdk.init(dsn=SENTRY_DSN)\n\n"
            "class UserRepo:\n"
            "    def __init__(self):\n"
            "        self.client = MongoClient(MONGO_URI)\n\n"
            "    def list_users(self):\n"
            '        return self.client["app"]["users"].find({})\n\n'
            "def with_ctx():\n"
            "    with MongoClient(MONGO_URI) as mc:\n"
            '        mc["app"]["orders"].find({})\n'
            '    neo4j.GraphDatabase.driver("bolt://neo4j:7687", auth=("neo4j", NEO4J_PASS))\n'
            "    pika.BlockingConnection(pika.URLParameters(RABBIT_URL))\n\n"
            "async def fetch_remote():\n"
            '    async with aiohttp.ClientSession(headers={"Authorization": f"Bearer {API_TOKEN}"}) as session:\n'
            '        await session.get("https://api.example.com/v2/status")\n'
        ),
    }
    document = scan(write_tree(tmp_path, files))
    sent_pairs = set(_sent(document))

    assert ("env:.:SVC_MONGO_URI", "operation:mongodb:users.find") in sent_pairs
    assert ("env:.:SVC_MONGO_URI", "operation:mongodb:orders.find") in sent_pairs
    assert ("env:.:NEO4J_PASS", "provider:neo4j") in sent_pairs
    assert ("env:.:RABBIT_URL", "provider:rabbitmq") in sent_pairs
    assert ("env:.:SENTRY_DSN", "provider:sentry") in sent_pairs
    assert ("env:.:AIOHTTP_TOKEN", "endpoint:GET:api.example.com/v2/status") in sent_pairs


def test_dynamic_dispatch_ambiguous_imports_hop_limit_and_cycles_are_unresolved(tmp_path):
    # 1. Dynamic dispatch: getattr(db, op_name)
    dyn_files = {
        "app/config.py": 'import os\nMONGO_URI = os.environ["DYN_MONGO_URI"]\n',
        "app/db.py": (
            "from pymongo import MongoClient\n"
            "from .config import MONGO_URI\n"
            "def get_db():\n"
            "    return MongoClient(MONGO_URI)\n"
        ),
        "app/routes.py": (
            "from fastapi import FastAPI, Depends\n"
            "from .db import get_db\n"
            "app = FastAPI()\n"
            '@app.get("/dyn")\n'
            "def run(op_name: str, db=Depends(get_db)):\n"
            "    return getattr(db, op_name)()\n"
        ),
    }
    dyn_doc = scan(write_tree(tmp_path / "dyn", dyn_files))
    assert any(u["reason"] == crossfile.DYNAMIC for u in dyn_doc["unresolved"])

    # 2. Ambiguous import: two `db.py` modules in sibling packages
    ambig_files = {
        "pkg1/db.py": (
            "import os\n"
            "from pymongo import MongoClient\n"
            'def get_db(): return MongoClient(os.environ["M1"])\n'
        ),
        "pkg2/db.py": (
            "import os\n"
            "from pymongo import MongoClient\n"
            'def get_db(): return MongoClient(os.environ["M2"])\n'
        ),
        "web/routes.py": (
            "from fastapi import FastAPI, Depends\n"
            "from db import get_db\n"
            "app = FastAPI()\n"
            '@app.get("/x")\n'
            "def run(db=Depends(get_db)):\n"
            '    return db["a"]["b"].find({})\n'
        ),
    }
    ambig_doc = scan(write_tree(tmp_path / "ambig", ambig_files))
    assert any(u["reason"] == crossfile.SEVERAL for u in ambig_doc["unresolved"])
    assert _sent(ambig_doc, "operation:mongodb:b.find") == []

    # 3. Exceeding MAX_HOPS = 4 (5-hop alias chain) -> TOO_FAR; 4-hop succeeds
    far_files = {
        "h/c0.py": 'import os\nSECRET = os.environ["DEEP_MONGO"]\n',
        "h/c1.py": "from .c0 import SECRET as S1\n",
        "h/c2.py": "from .c1 import S1 as S2\n",
        "h/c3.py": "from .c2 import S2 as S3\n",
        "h/c4.py": "from .c3 import S3 as S4\n",
        "h/c5.py": "from .c4 import S4 as S5\n",
        "h/use.py": ("from pymongo import MongoClient\nfrom .c5 import S5\nMongoClient(S5)\n"),
    }
    far_doc = scan(write_tree(tmp_path / "far", far_files))
    assert any(u["reason"] == crossfile.TOO_FAR for u in far_doc["unresolved"])
    assert _sent(far_doc, "provider:mongodb") == []

    near_files = {
        "h/c0.py": 'import os\nSECRET = os.environ["NEAR_MONGO"]\n',
        "h/c1.py": "from .c0 import SECRET as S1\n",
        "h/c2.py": "from .c1 import S1 as S2\n",
        "h/c3.py": "from .c2 import S2 as S3\n",
        "h/use.py": ("from pymongo import MongoClient\nfrom .c3 import S3\nMongoClient(S3)\n"),
    }
    near_doc = scan(write_tree(tmp_path / "near", near_files))
    assert ("env:.:NEAR_MONGO", "provider:mongodb") in _sent(near_doc)

    # 4. Import / alias cycle -> CYCLE, terminates cleanly, no false edges
    cycle_files = {
        "cyc/a.py": "from .b import Y\nX = Y\n",
        "cyc/b.py": "from .a import X\nY = X\n",
        "cyc/use.py": ("from pymongo import MongoClient\nfrom .a import X\nMongoClient(X)\n"),
    }
    cycle_doc = scan(write_tree(tmp_path / "cycle", cycle_files))
    assert any(u["reason"] == crossfile.CYCLE for u in cycle_doc["unresolved"])
    assert _sent(cycle_doc, "provider:mongodb") == []


def test_zero_custody_literal_credentials_become_value_in_code_without_quoting(tmp_path):
    secret_a = "SUPER_SECRET_REDIS_PASSWORD_999"
    secret_b = "SUPER_SECRET_MONGO_PASSWORD_888"
    files = {
        "app/secrets.py": (
            f'REDIS_PASS = "{secret_a}"\n'
            f'MONGO_URI = f"mongodb://admin:{secret_b}@db.internal/app"\n'
        ),
        "app/main.py": (
            "import redis\n"
            "from pymongo import MongoClient\n"
            "from .secrets import MONGO_URI, REDIS_PASS\n\n"
            "r = redis.Redis(password=REDIS_PASS)\n"
            "r.get('k')\n"
            "m = MongoClient(MONGO_URI)\n"
            'm["app"]["users"].find({})\n'
            # Plain localhost host without credentials must NOT produce a false value-in-code edge.
            'local = MongoClient("localhost", 27017)\n'
        ),
    }
    document = scan(write_tree(tmp_path, files))
    raw_json = json.dumps(document)
    assert secret_a not in raw_json
    assert secret_b not in raw_json

    vic = sorted((e["src"], e["dst"]) for e in edges(document, "value-in-code"))
    assert ("file:app/secrets.py", "operation:redis:get") in vic
    assert ("file:app/secrets.py", "operation:mongodb:users.find") in vic
    assert ("file:app/main.py", "provider:mongodb") not in vic


def test_solver_js_import_resolution_and_edge_cases():
    """Unit-test language-agnostic solver branches (JS resolver, default envs, HTTP ref error)."""
    facts = Facts()
    facts.file_words[(".", "lib/cfg.ts")] = {"key"}
    facts.file_words[(".", "app/index.ts")] = {"client"}
    facts.nodes["env:.:JS_KEY"] = Node("env:.:JS_KEY", "env")
    facts.ir_bindings.append(
        IrBinding(
            ".",
            "lib/cfg.ts",
            "javascript",
            "KEY",
            "source",
            1,
            sources=(
                IrSource("read", "env:.:JS_KEY", "process.env.JS_KEY", "js.env", "lib/cfg.ts"),
            ),
        )
    )
    facts.ir_sink_calls.append(
        SinkCall(
            ".",
            "app/index.ts",
            3,
            "javascript",
            "ioredis:Redis",
            "app/index.ts:3:0",
            args=(SinkArg("password", refs=(("../lib/cfg", "KEY", ""),)),),
        )
    )
    facts.ir_method_calls.append(
        MethodCall(".", "app/index.ts", 4, "javascript", "", "app/index.ts:3:0", ("get",))
    )
    # Also test unresolved HTTP ref error propagation.
    facts.ir_http_refs.append(
        HttpKeyRef(
            ".",
            "app/index.ts",
            5,
            "javascript",
            "fetch(headers[Authorization]",
            "GET",
            "api.example.com",
            "/v1",
            refs=(("../lib/cfg", "KEY", ""),),
        )
    )
    crossfile.resolve(facts)

    sent_edges = {(e.src, e.dst) for e in facts.edges if e.kind == "sent-to"}
    assert ("env:.:JS_KEY", "operation:redis:get") in sent_edges
    assert ("env:.:JS_KEY", "endpoint:GET:api.example.com/v1") in sent_edges


def test_crossfile_solver_coverage_edge_cases(tmp_path):
    # 1. Submodule access, single-part subscript-chain, cross-file composite, sink alias, default env factory.
    files = {
        "pkg/env_src.py": (
            "import os\n"
            'DB_USER = os.environ["U_USER"]\n'
            'DB_PASS = os.environ["U_PASS"]\n'
            'DB_HOST = os.environ["U_HOST"]\n'
        ),
        "pkg/url_mod.py": (
            "from .env_src import DB_HOST, DB_PASS, DB_USER\n"
            'CONN = f"mongodb://{DB_USER}:{DB_PASS}@{DB_HOST}/app"\n'
        ),
        "pkg/db.py": (
            "from openai import OpenAI\n"
            "from pymongo import MongoClient\n"
            "from .url_mod import CONN\n"
            "client = MongoClient(CONN)\n"
            "def get_openai():\n"
            "    return OpenAI()\n"
            "def get_openai_wi():\n"
            "    return OpenAI(workload_identity='wi')\n"
        ),
        "pkg/alias_db.py": ("from .db import client\nalias_client = client\n"),
        "pkg/use.py": (
            "from fastapi import FastAPI, Depends\n"
            "from . import db\n"
            "from .alias_db import alias_client\n"
            "from .db import get_openai, get_openai_wi\n\n"
            "app = FastAPI()\n"
            '@app.get("/single")\n'
            "def single(llm=Depends(get_openai), wi=Depends(get_openai_wi)):\n"
            "    alias_client.list_database_names()\n"
            "    llm.models.list()\n"
            "    wi.models.list()\n"
            "    return db.client.list_database_names()\n"
        ),
    }
    doc = scan(write_tree(tmp_path / "cov1", files))
    sent_pairs = set(_sent(doc))
    assert ("env:.:U_PASS", "operation:mongodb:list_database_names") in sent_pairs
    assert ("env:.:OPENAI_API_KEY", "operation:openai:models.list") in sent_pairs

    # 2. 5-hop IrBinding alias chain for both taint and sink + error propagation across aliases + HTTP ref error.
    hop_files = {
        "p/a0.py": (
            "import os\n"
            "from pymongo import MongoClient\n"
            'S0 = os.environ["HOP_SECRET"]\n'
            "C0 = MongoClient(S0)\n"
        ),
        "p/a1.py": "from .a0 import C0, S0\nS1 = S0\nC1 = C0\n",
        "p/a2.py": "from .a1 import C1, S1\nS2 = S1\nC2 = C1\n",
        "p/a3.py": "from .a2 import C2, S2\nS3 = S2\nC3 = C2\n",
        "p/a4.py": "from .a3 import C3, S3\nS4 = S3\nC4 = C3\n",
        "p/a5.py": (
            "from pymongo import MongoClient\n"
            "from .a4 import C4, S4\n"
            "S5 = S4\n"
            "C5 = C4\n"
            "MongoClient(S5)\n"
        ),
        "p/use.py": (
            "from pymongo import MongoClient\n"
            "from .a4 import C4, S4\n"
            "from .a5 import C5, S5\n"
            "MongoClient(S4)\n"
            "MongoClient(S5)\n"
            "C4.list_database_names()\n"
            "C5.list_database_names()\n"
        ),
    }
    hop_doc = scan(write_tree(tmp_path / "hops", hop_files))
    assert any(u["reason"] == crossfile.TOO_FAR for u in hop_doc["unresolved"])
    assert not any(
        e["src"] == "env:.:HOP_SECRET"
        and any(ev["file"] in ("p/a5.py", "p/use.py") for ev in e["evidence"])
        for e in edges(hop_doc, "sent-to")
    )

    # 3. Error propagation through alias into sink, method call, and HTTP ref.
    err_files = {
        "m1/dup.py": (
            "import os\n"
            "from pymongo import MongoClient\n"
            'TOK = os.environ["T1"]\n'
            "CLI = MongoClient(TOK)\n"
        ),
        "m2/dup.py": (
            "import os\n"
            "from pymongo import MongoClient\n"
            'TOK = os.environ["T2"]\n'
            "CLI = MongoClient(TOK)\n"
        ),
        "web/mid.py": "from dup import CLI, TOK\nMID_TOK = TOK\nMID_CLI = CLI\n",
        "web/end.py": (
            "import urllib.request\n"
            "from pymongo import MongoClient\n"
            "from .mid import MID_CLI, MID_TOK\n"
            "MongoClient(MID_TOK)\n"
            "MID_CLI.list_database_names()\n"
            'req = urllib.request.Request("https://api.example.com/x", headers={"Authorization": f"Bearer {MID_TOK}"})\n'
            "urllib.request.urlopen(req)\n"
        ),
    }
    err_doc = scan(write_tree(tmp_path / "err", err_files))
    assert sum(1 for u in err_doc["unresolved"] if u["reason"] == crossfile.SEVERAL) >= 2

    # 4. Unknown sink symbol in IR is skipped cleanly, and unresolved ref in SinkArg is ignored.
    facts = Facts()
    facts.file_words[(".", "a.py")] = {"x"}
    facts.ir_sink_calls.append(SinkCall(".", "a.py", 1, "python", "unknown.Sink", "a.py:1:0"))
    facts.ir_sink_calls.append(
        SinkCall(
            ".",
            "a.py",
            2,
            "python",
            "pymongo.MongoClient",
            "a.py:2:0",
            args=(SinkArg("host", refs=(("missing_mod", "X", ""),)),),
        )
    )
    # Multi-source binding hitting _record_taint / _record_sinks repeat paths + submodule path.
    facts.ir_bindings.append(IrBinding(".", "a.py", "python", "S", "sink", 1, sink_id="a.py:2:0"))
    facts.ir_bindings.append(
        IrBinding(".", "a.py", "python", "S2", "alias", 2, target_module="", target_symbol="S")
    )
    facts.ir_bindings.append(
        IrBinding(".", "a.py", "python", "S2", "alias", 3, target_module="", target_symbol="S")
    )
    crossfile.resolve(facts)


def test_python_ir_emitter_edge_cases(tmp_path):
    files = {
        "pkg/mod.py": (
            "import os\n"
            "from dataclasses import dataclass, field\n"
            "from typing import Annotated\n"
            "from fastapi import FastAPI, Depends\n"
            "from pymongo import MongoClient\n"
            "import redis\n\n"
            'U = os.environ["EDGE_USER"]\n'
            'P = os.environ["EDGE_PASS"]\n'
            'H = os.environ["EDGE_HOST"]\n'
            'D = {"pass": os.environ["EDGE_DICT_PASS"]}\n'
            # String formatting variants: {}, {0}, invalid format, %, %%, %(k)s, URI edge shapes.
            'F1 = "postgresql://{}:{}@{}/db".format(U, P, H)\n'
            'F2 = "postgresql://{0}:{1}@{2}/db".format(U, P, H)\n'
            'F3 = "bad{format".format(P)\n'
            'F4 = "postgresql://%(u)s:%(p)s@%(h)s/db%%" % {"u": U, "p": P, "h": H}\n'
            'F5 = f"https://user@host/{P}"\n'
            "F6 = f\"postgresql://{U}:{D['pass']}@{H}/{123}\"\n"
            'F7 = f"postgresql://{U}" + f":{P}@{H}/db"\n'
            'F8 = f"{H}:{P}"\n'
            'F9 = "postgresql://user@" + H + "/db"\n'
            'NESTED = {"a": {"b": {"c": {"d": os.environ["DEEP_DICT"]}}}, 1: "non_str"}\n'
            "DEEP_CHAIN = a.b.c.d.e.f.g.h.i.j.k.l.m.n\n\n"
            "@dataclass\n"
            "class EmptyDC:\n"
            "    no_default: str\n"
            "    non_lambda: list = field(default_factory=list)\n"
            "    plain_int: int = 5\n"
            "    def helper(self):\n"
            "        return 1\n\n"
            "def local_mongo():\n"
            "    return MongoClient(F1)\n\n"
            "def get_cfg():\n"
            '    return os.environ["CFG_KEY"]\n\n'
            "class Svc:\n"
            "    def __init__(self):\n"
            '        self.uri = os.environ["SELF_URI"]\n'
            "        self.client = MongoClient(self.uri)\n"
            "    def helper(self):\n"
            "        return 1\n"
            "    def run(self, op_name: str):\n"
            "        self.helper()\n"
            "        self.unknown.call()\n"
            "        getattr(unknown_var, op_name)()\n"
            "        a = b\n"
            "        b = c\n"
            "        c = d\n"
            "        d = e\n"
            "        e = 1\n"
            "        a.foo()\n"
            "        return self.client.list_database_names()\n\n"
            "app = FastAPI()\n"
            '@app.get("/local")\n'
            "def route_local(\n"
            '    x: Annotated[int, "meta"],\n'
            "    db=Depends(local_mongo),\n"
            "    cfg=Depends(get_cfg),\n"
            "    bad=Depends(make_dep()),\n"
            "    *,\n"
            "    kw_db=Depends(local_mongo),\n"
            "):\n"
            "    redis.Redis(password=cfg).get('k')\n"
            "    redis.Redis(password=F2).get('k2')\n"
            "    redis.Redis(password=F4).get('k4')\n"
            "    redis.Redis(password=F6).get('k6')\n"
            "    redis.Redis(password=F7).get('k7')\n"
            "    redis.Redis(password=F8).get('k8')\n"
            "    kw_db['a']['c'].find({})\n"
            "    return db['a']['b'].find({})\n"
        ),
    }
    doc = scan(write_tree(tmp_path, files))
    sent_pairs = set(_sent(doc))
    assert ("env:.:EDGE_PASS", "operation:mongodb:b.find") in sent_pairs
    assert ("env:.:CFG_KEY", "operation:redis:get") in sent_pairs
    assert ("env:.:SELF_URI", "operation:mongodb:list_database_names") in sent_pairs


def test_remaining_ir_and_solver_branches(tmp_path):
    files = {
        "subpkg/__init__.py": "",
        "subpkg/db.py": 'import os\nSUB_URI = os.environ["SUBMOD_URI"]\n',
        "m1/dup.py": 'import os\nTOK = os.environ["DUP1"]\n',
        "m2/dup.py": 'import os\nTOK = os.environ["DUP2"]\n',
        "app/mid1.py": "from dup import TOK\nM1 = TOK\n",
        "app/mid2.py": "from .mid1 import M1\nM2 = M1\n",
        "app/edge.py": (
            "import os\n"
            "from os import getcwd\n"
            "import redis\n"
            "from fastapi import FastAPI, Depends\n"
            "from pydantic_settings import BaseSettings\n"
            "from pymongo import MongoClient\n"
            "from subpkg import db, missing_sub\n"
            "from .mid2 import M2\n\n"
            "class S(BaseSettings):\n"
            "    k: str\n"
            "def non_model_fn() -> int:\n"
            "    return 1\n\n"
            "def get_d():\n"
            "    return {}\n"
            'get_d()["k"] = "v"\n\n'
            'U = os.environ["B_USER"]\n'
            'DB_HOST = os.environ["DB_HOST"]\n'
            'S1 = "{missing}".format()\n'
            'S2 = "%(missing)s" % {}\n'
            'S3 = f"postgresql://{U}" + "mid" + ":@host/db"\n'
            'S4 = f"{DB_HOST}"\n'
            "MongoClient(db.SUB_URI)\n"
            "MongoClient(db.NO_SUCH_ATTR)\n"
            "MongoClient(missing_sub.X)\n"
            "MongoClient(M2)\n"
            "getcwd().strip()\n"
            "x_stdlib = getcwd()\n\n"
            "class C:\n"
            "    def __init__(self):\n"
            "        self.uri = db.SUB_URI\n"
            "    def use(self):\n"
            "        MongoClient(self.uri)\n"
            "        loc = 123\n"
            "        redis.Redis(password=loc.attr)\n"
            "        r1 = r2\n"
            "        r2 = r3\n"
            "        r3 = r4\n"
            "        r4 = r5\n"
            "        r5 = 1\n"
            "        redis.Redis(password=r1.x)\n"
            "        redis.Redis(password=getcwd())\n"
            "        redis.Redis(password=os.getcwd())\n"
            "        redis.Redis(password=os.path.join())\n"
            "        def inner():\n"
            "            return 1\n"
            "        inner().foo()\n\n"
            "def outer():\n"
            "    local_dep = lambda: 1\n"
            "    def inner_ep(p=Depends(local_dep)):\n"
            "        return p.x()\n\n"
            "app = FastAPI()\n"
            '@app.get("/b")\n'
            "def ep(p1=Depends(os.getcwd), p2=Depends(make_dep(1)), p3=Depends(getcwd)):\n"
            "    redis.Redis(password=p2)\n"
            "    p2.x()\n"
            "    p3.x()\n"
            "    return p1.x()\n"
        ),
    }
    doc = scan(write_tree(tmp_path, files))
    assert ("env:.:SUBMOD_URI", "provider:mongodb") in set(_sent(doc))
    assert any(u["reason"] == crossfile.SEVERAL for u in doc["unresolved"])


def test_security_non_plain_subscript_and_long_literal_no_redos(tmp_path):
    files = {
        "app/sec.py": (
            "import os\n"
            "from pymongo import MongoClient\n"
            'mc = MongoClient(os.environ["SEC_MONGO_URI"])\n'
            'mc["bad\\nkey\\x1b[31m"]["users"].find({})\n'
            f'safe_long = MongoClient("{"a" * 50000}")\n'
        ),
    }
    doc = scan(write_tree(tmp_path, files))
    # Control-char subscript must never appear in any node id.
    assert not any("\n" in n["id"] or "\x1b" in n["id"] for n in doc["nodes"])
    assert ("file:app/sec.py", "provider:mongodb") not in [
        (e["src"], e["dst"]) for e in edges(doc, "value-in-code")
    ]
