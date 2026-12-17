"""Dead-code secret read detection (`read-not-used`) across Python, JS/TS, Rust, Go, Java, and Shell."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import write_tree

from keylineage import deadcode
from keylineage.audit import audit
from keylineage.clean import PlanError, plan
from keylineage.model import Facts
from keylineage.scan import scan


def _dead_reads(document: dict) -> list[dict]:
    return [g for g in document["gaps"] if g["kind"] == "read-not-used"]


# --- Python ----------------------------------------------------------------------------------


def test_python_dead_local_and_private_module_vars_are_flagged_while_used_and_public_are_not(
    tmp_path: Path,
):
    code = """
import os

PUBLIC_API_KEY = os.environ["PUBLIC_API_KEY"]
_DEAD_TOKEN = os.environ.get("DEAD_TOKEN")
_USED_TOKEN: str = os.getenv("USED_TOKEN") or ""
_ = os.environ["DISCARDED_KEY"]

def run(dyn):
    unused_secret = os.environ["UNUSED_LOCAL_KEY"]
    used_secret = os.environ["USED_LOCAL_KEY"]
    _ = os.getenv("DISCARDED_LOCAL_TOKEN")
    unused_port = os.environ["PORT"]
    dyn1 = os.environ[dyn]
    dyn2 = os.getenv(dyn)
    return used_secret + _USED_TOKEN
"""
    document = scan(write_tree(tmp_path, {"app.py": code}))
    flagged = {g["name"] for g in _dead_reads(document)}
    assert flagged == {"DEAD_TOKEN", "DISCARDED_KEY", "UNUSED_LOCAL_KEY", "DISCARDED_LOCAL_TOKEN"}
    assert "PUBLIC_API_KEY" not in flagged
    assert "USED_TOKEN" not in flagged
    assert "USED_LOCAL_KEY" not in flagged
    assert "PORT" not in flagged
    deadcode.analyze_file("notes.md", "plain text", ".", Facts())


def test_python_dead_store_read_and_all_export_guard(tmp_path: Path):
    code = """
import os
__all__ = ["_EXPORTED_KEY", "_exported_helper"]

_EXPORTED_KEY = os.environ["EXPORTED_KEY"]

def _exported_helper():
    return os.environ["EXPORTED_HELPER_KEY"]

def run(client, dbutils):
    dead_aws = client.get_secret_value(SecretId="prod/dead")
    dead_db = dbutils.secrets.get(scope="s", key="dead")
    return "ok"
"""
    document = scan(write_tree(tmp_path, {"app.py": code}))
    dead = _dead_reads(document)
    assert len(dead) == 2
    assert all(g["node"] == "file:app.py" for g in dead)
    assert all(g["name"] == "" for g in dead)


def test_python_private_helper_uncalled_vs_called_decorated_and_dunder(tmp_path: Path):
    code = """
import os

def _unused_helper():
    dead_inside = os.environ["DEAD_HELPER_TOKEN"]
    return "noop"

def _called_helper():
    return os.environ["CALLED_HELPER_TOKEN"]

@route("/hook")
def _decorated_helper():
    return os.environ["DECORATED_TOKEN"]

def __dunder__():
    return os.environ["DUNDER_TOKEN"]

def public_fn():
    return _called_helper()
"""
    document = scan(write_tree(tmp_path, {"app.py": code}))
    flagged = {g["name"] for g in _dead_reads(document)}
    assert flagged == {"DEAD_HELPER_TOKEN"}


def test_python_private_helper_referenced_from_another_file_or_config_is_not_flagged(
    tmp_path: Path,
):
    files = {
        "a.py": 'import os\ndef _cross_file():\n    return os.environ["CROSS_TOKEN"]\ndef _in_config():\n    return os.environ["CONFIG_TOKEN"]\n',
        "b.py": "from a import _cross_file\n_cross_file()\n",
        "deploy.yaml": "entrypoint: a:_in_config\n",
    }
    document = scan(write_tree(tmp_path, files))
    assert _dead_reads(document) == []


def test_python_pydantic_basesettings_unused_field_detected_and_fails_closed_on_dynamic_access(
    tmp_path: Path,
):
    settings_py = """
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_")
    active_api_key: str
    old_api_key: str
    aliased_key: str = Field(alias="LEGACY_SECRET_TOKEN")
    port: int = 8080

settings = Settings()
print(settings.active_api_key)
"""
    document = scan(write_tree(tmp_path, {"settings.py": settings_py}))
    flagged = {g["name"] for g in _dead_reads(document)}
    assert flagged == {"APP_OLD_API_KEY", "LEGACY_SECRET_TOKEN"}

    # Dynamic model_dump() / .dict() / getattr() fails closed across the repository
    for dynamic in ("settings.model_dump()", "settings.dict()", 'getattr(settings, "old_api_key")'):
        dyn_doc = scan(
            write_tree(tmp_path / dynamic[:6], {"settings.py": settings_py + f"\n{dynamic}\n"})
        )
        assert _dead_reads(dyn_doc) == []


def test_python_basesettings_class_keyword_prefix_and_case_sensitive_and_cross_file_use(
    tmp_path: Path,
):
    files = {
        "cfg.py": (
            "from pydantic_settings import BaseSettings\n"
            'class AppSettings(BaseSettings, env_prefix="SVC_", case_sensitive=True):\n'
            "    live_token: str\n"
            "    dead_token: str\n"
        ),
        "main.py": "from cfg import AppSettings\ns = AppSettings()\nprint(s.live_token)\n",
    }
    document = scan(write_tree(tmp_path, files))
    assert [g["name"] for g in _dead_reads(document)] == ["SVC_dead_token"]


def test_python_test_files_and_config_literals_are_never_flagged(tmp_path: Path):
    files = {
        "tests/test_auth.py": 'import os\ndef f():\n    x = os.environ["TEST_API_KEY"]\n',
        "app_test.py": 'import os\ndef f():\n    x = os.environ["TEST_API_KEY_2"]\n',
        "app.py": 'import os\ndef f():\n    x = os.environ["RETRY_KEY_COUNT"]\n',
        ".env.example": "RETRY_KEY_COUNT=3\n",
    }
    document = scan(write_tree(tmp_path, files))
    assert _dead_reads(document) == []


# --- JS / TS / TSX ---------------------------------------------------------------------------


def test_js_ts_tsx_dead_local_non_exported_const_and_uncalled_helper(tmp_path: Path):
    files = {
        "app.ts": """
const deadModuleKey = process.env.DEAD_MODULE_KEY;
export const exportedKey = process.env["EXPORTED_KEY"];
const usedModuleKey = import.meta.env.USED_MODULE_KEY;

function unusedHelper() {
  return Deno.env.get("DEAD_HELPER_SECRET");
}

function usedHelper() {
  return Bun.env.USED_HELPER_TOKEN;
}

export function handler() {
  const deadLocal = process.env.DEAD_LOCAL_TOKEN;
  const usedLocal = process.env["USED_LOCAL_TOKEN"];
  return usedLocal + usedModuleKey + usedHelper();
}
""",
        "view.tsx": """
export function View() {
  const deadTsx = process.env.DEAD_TSX_API_KEY;
  return <div />;
}
""",
        "app.test.ts": "function f() { const deadTest = process.env.TEST_SECRET_KEY; }\n",
        "types.d.ts": "const declKey = process.env.DECL_SECRET_KEY;\n",
        "bundle.min.js": "const minKey = process.env.MIN_SECRET_KEY;\n",
        "deep.js": "function d() { "
        + "if (x) { " * 270
        + "const y = process.env.DEEP_SECRET_KEY;"
        + " }" * 270
        + " }\n",
    }
    document = scan(write_tree(tmp_path, files))
    flagged = {g["name"] for g in _dead_reads(document)}
    assert flagged == {
        "DEAD_MODULE_KEY",
        "DEAD_HELPER_SECRET",
        "DEAD_LOCAL_TOKEN",
        "DEAD_TSX_API_KEY",
    }


# --- Rust ------------------------------------------------------------------------------------


def test_rust_dead_local_private_helper_and_attr_guard(tmp_path: Path):
    code = """
const DEAD_CONST: &str = env!("RUST_CONST_KEY");
const USED_CONST: &str = env!("RUST_USED_CONST_KEY");
const PLAIN_CONST: usize = 42;

fn main() {
    let unused_key = std::env::var("RUST_DEAD_LOCAL_KEY").unwrap();
    let _ = env::var("RUST_DISCARDED_TOKEN");
    let (a, b) = (1, 2);
    let _ = env!(NON_LITERAL);
    let used_key = std::env::var("RUST_USED_KEY").unwrap();
    println!("{} {} {} {}", used_key, USED_CONST, a, b);
    called_helper();
}

fn uncalled_helper() -> String {
    std::env::var("RUST_DEAD_HELPER_KEY").unwrap()
}

fn called_helper() -> String {
    std::env::var("RUST_CALLED_HELPER_KEY").unwrap()
}

#[get("/health")]
fn attributed_route() -> String {
    std::env::var("RUST_ROUTE_KEY").unwrap()
}

pub fn exported_fn() -> String {
    std::env::var("RUST_PUB_KEY").unwrap()
}
"""
    document = scan(write_tree(tmp_path, {"src/main.rs": code}))
    flagged = {g["name"] for g in _dead_reads(document)}
    assert flagged == {
        "RUST_CONST_KEY",
        "RUST_DEAD_LOCAL_KEY",
        "RUST_DISCARDED_TOKEN",
        "RUST_DEAD_HELPER_KEY",
    }


# --- Go --------------------------------------------------------------------------------------


def test_go_dead_local_unexported_helper_and_entrypoint_guard(tmp_path: Path):
    code = """
package main

import "os"

var deadPkg = os.Getenv("GO_PKG_KEY")
var ExportedPkg = os.Getenv("GO_EXPORTED_PKG_KEY")

type Svc struct{}

func (s *Svc) Run() {
    methodDead := os.Getenv("GO_METHOD_DEAD_KEY")
}

func main() {
    deadKey := os.Getenv("GO_DEAD_LOCAL_KEY")
    _ = os.Getenv("GO_DISCARDED_TOKEN")
    usedKey, _ := os.LookupEnv("GO_USED_KEY")
    println(usedKey)
    usedHelper()
}

func init() {
    _ = os.Getenv("GO_INIT_KEY")
}

func deadHelper() string {
    return os.Getenv("GO_DEAD_HELPER_KEY")
}

func usedHelper() string {
    return os.Getenv("GO_USED_HELPER_KEY")
}

func ExportedFunc() string {
    return os.Getenv("GO_EXPORTED_KEY")
}
"""
    document = scan(write_tree(tmp_path, {"main.go": code}))
    flagged = {g["name"] for g in _dead_reads(document)}
    assert flagged == {
        "GO_PKG_KEY",
        "GO_METHOD_DEAD_KEY",
        "GO_DEAD_LOCAL_KEY",
        "GO_DISCARDED_TOKEN",
        "GO_INIT_KEY",
        "GO_DEAD_HELPER_KEY",
    }


def test_go_read_is_live_when_any_name_it_is_assigned_to_is_used(tmp_path: Path):
    # Found in a real repository: `_, hasToken := os.LookupEnv("DOCKER_TOKEN")` checks that the
    # variable is set, and the code goes on to use `hasToken`. The read is live.
    code = """
package main

import "os"

func main() {
    _, hasToken := os.LookupEnv("GO_PRESENCE_TOKEN")
    if hasToken {
        println("set")
    }
    _, unusedOk := os.LookupEnv("GO_NOTHING_USED_KEY")
    _, _ = os.LookupEnv("GO_ALL_DISCARDED_KEY")
}
"""
    document = scan(write_tree(tmp_path, {"main.go": code}))
    flagged = {g["name"] for g in _dead_reads(document)}
    assert flagged == {"GO_NOTHING_USED_KEY", "GO_ALL_DISCARDED_KEY"}


# --- Java ------------------------------------------------------------------------------------


def test_java_dead_local_private_method_and_lombok_guard(tmp_path: Path):
    files = {
        "Service.java": """
public class Service {
    @Value("${JAVA_DEAD_FIELD_KEY}")
    private String deadField;

    @Value("plain_literal")
    private String plainValue;

    private String deadPropField = System.getProperty("JAVA_DEAD_PROP_KEY");
    private String deadPropsField = props.getProperty("db.password");
    private String usedField = System.getenv("JAVA_USED_FIELD_KEY");

    public String run() {
        String empty;
        String deadKey = System.getenv("JAVA_DEAD_LOCAL_KEY");
        String usedKey = System.getenv("JAVA_USED_KEY");
        return usedKey + usedField + calledPrivate();
    }

    private String deadPrivate() {
        return System.getenv("JAVA_DEAD_PRIVATE_KEY");
    }

    private String calledPrivate() {
        return System.getenv("JAVA_CALLED_PRIVATE_KEY");
    }

    @Scheduled(fixedRate = 5000)
    private String annotatedPrivate() {
        return System.getenv("JAVA_ANNOTATED_KEY");
    }
}
""",
        "Dto.java": """
@Data
public class Dto {
    @Value("${JAVA_LOMBOK_KEY}")
    private String lombokKey;
}
""",
    }
    document = scan(write_tree(tmp_path, files))
    flagged = {g["name"] for g in _dead_reads(document)}
    assert flagged == {
        "JAVA_DEAD_LOCAL_KEY",
        "JAVA_DEAD_PRIVATE_KEY",
        "JAVA_DEAD_FIELD_KEY",
    }


# --- Shell -----------------------------------------------------------------------------------


def test_shell_dead_var_uncalled_function_and_export_guard(tmp_path: Path):
    code = """#!/usr/bin/env bash
DEAD_LOCAL="$SHELL_DEAD_API_KEY"
USED_LOCAL="${SHELL_USED_API_KEY}"
export EXPORTED_LOCAL="$SHELL_EXPORTED_KEY"
EXPORTED_LATER="$SHELL_EXPORTED_LATER_KEY"
export -n EXPORTED_LATER
echo "$?" "$USED_LOCAL"

uncalled_helper() {
    echo "$?" "$SHELL_DEAD_HELPER_TOKEN"
}

called_helper() {
    echo "$SHELL_CALLED_HELPER_TOKEN"
}

main() {
    echo "$SHELL_MAIN_KEY"
}

called_helper
"""
    document = scan(write_tree(tmp_path, {"deploy.sh": code}))
    flagged = {g["name"] for g in _dead_reads(document)}
    assert flagged == {"SHELL_DEAD_API_KEY", "SHELL_DEAD_HELPER_TOKEN"}


def test_shell_an_assignment_with_no_value_reads_nothing(tmp_path: Path):
    # `NAME=` (and `NAME= cmd`) assigns nothing, so it holds no read that could be dead.
    code = """#!/usr/bin/env bash
CLEARED=
PROXY= curl https://example.com
DEAD_LOCAL="$SHELL_DEAD_API_KEY"
"""
    document = scan(write_tree(tmp_path, {"deploy.sh": code}))
    assert {g["name"] for g in _dead_reads(document)} == {"SHELL_DEAD_API_KEY"}


def test_shell_function_named_anywhere_else_is_called_and_own_variables_are_not_reads(
    tmp_path: Path,
):
    # Found in a real repository: `cleanup_keys() { rm -rf "$key_tmp"; }` then
    # `trap cleanup_keys EXIT`. The function runs, and `key_tmp` is a directory the script made,
    # not something read from the environment.
    code = """#!/usr/bin/env bash
key_tmp="$(mktemp -d)"
cleanup_keys() { rm -rf "$key_tmp"; echo "$SHELL_TRAPPED_TOKEN"; }
trap cleanup_keys EXIT

quoted_trap() { echo "$SHELL_QUOTED_TRAP_TOKEN"; }
trap 'quoted_trap' INT

handed_on() { echo "$SHELL_HANDED_ON_TOKEN"; }
retry 3 handed_on

for loop_token in a b; do echo "$loop_token"; done
read -r -s typed_api_key
uncalled() {
    echo "$key_tmp" "$loop_token" "$typed_api_key" "$SHELL_UNCALLED_TOKEN"
}

COPY_KEY="$key_tmp"
DEAD_COPY="$SHELL_DEAD_COPY_KEY"
"""
    document = scan(write_tree(tmp_path, {"release.sh": code}))
    flagged = {g["name"] for g in _dead_reads(document)}
    assert flagged == {"SHELL_UNCALLED_TOKEN", "SHELL_DEAD_COPY_KEY"}


def test_dead_read_bound_to_non_secret_actions_config_is_not_flagged(tmp_path: Path):
    files = {
        ".github/workflows/ci.yml": (
            "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
            "    env:\n      DOCKER_USERNAME: ${{ secrets.DOCKER_USERNAME }}\n"
            '    steps:\n      - run: echo "$DOCKER_USERNAME"\n'
        ),
        "app.py": 'import os\ndef f():\n    u = os.environ["DOCKER_USERNAME"]\n',
    }
    document = scan(write_tree(tmp_path, files))
    assert _dead_reads(document) == []


# --- Audit & two-step clean.plan safety ------------------------------------------------------


def test_audit_reports_read_not_used_under_dead_candidates_and_clean_plan_refuses_store_delete(
    tmp_path: Path,
):
    files = {
        "app.py": 'import os\ndef f():\n    dead = os.environ["OLD_API_KEY"]\n',
        "deploy.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: api\n      env:\n        - name: OLD_API_KEY\n          value: '{{resolve:secretsmanager:prod/old}}'\n",
    }
    document = scan(write_tree(tmp_path, files))
    # Inject a dead AWS secret node with a probe store so clean.plan checks two-step safety
    document["nodes"].append(
        {
            "id": "aws-secret:prod/old",
            "kind": "aws-secretsmanager",
            "attrs": {"secret_id": "prod/old"},
        }
    )
    document["nodes"].append(
        {
            "id": "aws-store:123456789012:us-east-1",
            "kind": "aws-store",
            "attrs": {"profile": "p", "region": "us-east-1", "account": "123456789012"},
        }
    )
    document["edges"].append(
        {
            "src": "aws-secret:prod/old",
            "dst": "aws-store:123456789012:us-east-1",
            "kind": "in-store",
            "name": "",
            "attrs": {},
            "evidence": [],
        }
    )
    document["edges"].append(
        {
            "src": "env:.:OLD_API_KEY",
            "dst": "aws-secret:prod/old",
            "kind": "bound-to",
            "name": "OLD_API_KEY",
            "attrs": {},
            "evidence": [],
        }
    )

    text = audit(document)
    assert "1 dead candidate" in text
    assert "Read by code, and never used" in text
    assert "OLD_API_KEY" in text
    assert "app.py:3" in text

    with pytest.raises(
        PlanError, match="still referenced by dead code or an unused workflow binding"
    ):
        plan(document, ["aws-secret:prod/old"])


# --- Constructs where the value is used outside the plain identifier count --------------------


@pytest.mark.parametrize(
    ("rel", "code"),
    [
        (
            "app.py",
            "import os\n\ndef init():\n    global API_TOKEN\n    API_TOKEN = os.environ['API_TOKEN']\n",
        ),
        (
            "app.py",
            "import os\n\ndef outer():\n    token = os.environ['API_TOKEN']\n"
            "    def inner():\n        nonlocal token\n        token = 'x'\n    return inner\n",
        ),
        (
            "app.js",
            "const apiKey = process.env.STRIPE_API_KEY;\nmodule.exports = { apiKey };\n",
        ),
        (
            "app.ts",
            "export function run() {\n  const token = process.env.API_TOKEN;\n"
            "  return makeClient({ token });\n}\n",
        ),
        (
            "main.rs",
            'pub fn run() {\n    let api_token = std::env::var("API_TOKEN").unwrap();\n'
            '    println!("Bearer {api_token:>4}");\n}\n',
        ),
        ("run.sh", 'PGPASSWORD="$DB_PASSWORD" psql -c "select 1"\n'),
    ],
)
def test_a_value_used_by_global_shorthand_inline_format_or_command_prefix_is_not_dead(
    rel: str, code: str
):
    facts = Facts()
    deadcode.analyze_file(rel, code, ".", facts)
    assert facts.dead_reads == []


def test_an_unused_rust_local_is_still_dead_when_a_format_string_only_escapes_its_braces():
    code = (
        'pub fn run() {\n    let api_token = std::env::var("API_TOKEN").unwrap();\n'
        '    println!("{{api_token}}");\n}\n'
    )
    facts = Facts()
    deadcode.analyze_file("main.rs", code, ".", facts)
    assert [d.detail for d in facts.dead_reads] == ["assigned to unused local variable api_token"]


@pytest.mark.parametrize(
    ("rel", "code", "expected_dead"),
    [
        (
            "client.js",
            "\n".join(
                f'function f{i}() {{ const t = process.env["TOKEN"]; return t.length; }}'
                for i in range(200)
            )
            + "\nexport function main() { return f0(); }\n",
            199,
        ),
        (
            "main.rs",
            "\n".join(
                f'fn f{i}() {{ let t = std::env::var("TOKEN").unwrap(); println!("{{}}", t.len()); }}'
                for i in range(200)
            )
            + "\npub fn main() { f0(); }\n",
            199,
        ),
        (
            "client.go",
            'package client\nimport "os"\n'
            + "\n".join(
                f'func f{i}() int {{ t := os.Getenv("TOKEN"); return len(t) }}' for i in range(200)
            )
            + "\nfunc Main() int { return f0() }\n",
            199,
        ),
        (
            "Client.java",
            "public class Client {\n"
            + "\n".join(
                f'    private int f{i}() {{ String t = System.getenv("TOKEN"); return t.length(); }}'
                for i in range(200)
            )
            + "\n    public int main() { return f0(); }\n}\n",
            199,
        ),
    ],
)
def test_deadcode_ident_checks_walk_linearly_not_quadratically(
    monkeypatch: pytest.MonkeyPatch, rel: str, code: str, expected_dead: int
):
    real_walk = deadcode._ts_walk
    visited = 0

    def counting_walk(node):
        nonlocal visited
        for item in real_walk(node):
            visited += 1
            yield item

    monkeypatch.setattr(deadcode, "_ts_walk", counting_walk)

    facts = Facts()
    deadcode.analyze_file(rel, code, ".", facts)

    assert len([d for d in facts.dead_reads if d.kind == "private-helper"]) == expected_dead
    # With 200 functions (~5k-8k AST nodes), a quadratic per-function root walk visits >1,000,000 nodes.
    assert visited < 50_000


def test_computed_env_names_and_non_env_properties_not_flagged(tmp_path: Path):
    files = {
        "app.js": """
function run(region) {
    const t = process.env["STRIPE_" + region + "_SECRET"];
    const u = process.env[`STRIPE_${region}_KEY`];
    const v = process.env["not-an-env-key"];
    const ok = process.env[`JS_TEMPLATE_LITERAL_KEY`];
}
""",
        "main.go": """
package main
import "os"
func run(tenant string) {
    k := os.Getenv("TENANT_" + tenant + "_API_KEY")
    _ = k
}
""",
        "App.java": """
import java.util.Properties;
public class App {
    public void run(Properties props) {
        String a = System.getenv("PREFIX_" + suffix() + "_TOKEN");
        String ks = System.getProperty("javax.net.ssl.keyStorePassword");
        String db = props.getProperty("db.password");
    }
    private String suffix() { return "A"; }
}
""",
        "lib.rs": """
pub fn run(suffix: &str) {
    let r = std::env::var(format!("PREFIX_{}_KEY", suffix));
}
""",
    }
    document = scan(write_tree(tmp_path, files))
    flagged = {g["name"] for g in _dead_reads(document)}
    assert flagged == {"JS_TEMPLATE_LITERAL_KEY"}
    assert not any(
        n.get("kind") == "env"
        and n.get("attrs", {}).get("name") in ("javax.net.ssl.keyStorePassword", "db.password")
        for n in document["nodes"]
    )
