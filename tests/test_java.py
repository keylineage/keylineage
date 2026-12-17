"""Java and Spring: where code reads an environment variable, and the placeholders of Spring's configuration files."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import edges, write_tree

from keylineage.model import Facts
from keylineage.readers import java
from keylineage.readers.java import spring_names
from keylineage.scan import scan
from keylineage.walk import is_spring_config, routed

JAVA = """
package demo;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.Environment;

class Keys {
    static final String KEY_NAME = "FROM_A_CONSTANT";
    static final String TWICE = "A";
    static String notFinal = "NOT_FINAL";

    @Value("${app.api-key}") String relaxed;
    @Value("${OPENAI_API_KEY:none} and ${second.one}") String two;
    @Value("#{systemProperties['x']}") String expression;
    @Value(NAME) String computed;

    private final Environment environment;
    private ConfigurableEnvironment configurable;

    void read(Environment parameter) {
        String a = System.getenv("DIRECT");
        String b = java.lang.System.getenv("FULLY_QUALIFIED");
        String c = System.getenv().get("THROUGH_MAP");
        String d = System.getenv(KEY_NAME);
        String e = System.getenv(notFinal);
        String f = System.getenv(computed());
        String g = System.getProperty("JVM_PROPERTY");
        String h = environment.getProperty("spring.datasource.password");
        String i = configurable.getRequiredProperty("STRIPE_KEY");
        String j = parameter.getProperty("from.a.parameter");
        String k = other.getProperty("NOT_AN_ENVIRONMENT");
        String l = System.getenv();
        String m = System.getenv("not a name");
    }
}
"""


def reads(document: dict, reader: str) -> list[tuple[str, int, dict]]:
    return sorted(
        (e["dst"].removeprefix("env:.:"), ev["line"], e["attrs"])
        for e in edges(document, "reads")
        for ev in e["evidence"]
        if ev["reader"] == reader
    )


def test_java_reads_each_way_a_name_is_read_and_spring_names_by_springs_own_rule(tmp_path):
    document = scan(write_tree(tmp_path, {"src/Keys.java": JAVA}))

    assert reads(document, "java.env-read") == [
        ("APP_APIKEY", 12, {"spring": "relaxed"}),
        ("APP_API_KEY", 12, {"spring": "relaxed"}),
        ("DIRECT", 21, {}),
        ("FROM_A_CONSTANT", 24, {}),
        ("FROM_A_PARAMETER", 30, {"spring": "relaxed"}),
        ("FULLY_QUALIFIED", 22, {}),
        ("OPENAI_API_KEY", 13, {}),
        ("SECOND_ONE", 13, {"spring": "relaxed"}),
        ("SPRING_DATASOURCE_PASSWORD", 28, {"spring": "relaxed"}),
        ("STRIPE_KEY", 29, {}),
        ("THROUGH_MAP", 23, {}),
    ]
    assert [(u["line"], u["text"]) for u in document["unresolved"]] == [
        (15, "@Value(...)"),
        (25, "System.getenv(...)"),
        (26, "System.getenv(...)"),
        (32, "System.getenv()"),
        (33, "System.getenv(...)"),
    ]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("OPENAI_API_KEY", [("OPENAI_API_KEY", False)]),
        ("database", [("DATABASE", True)]),
        # A dash is read by both forms: Spring's own lookup keeps the underscore, Boot drops the dash.
        ("app.api-key", [("APP_API_KEY", True), ("APP_APIKEY", True)]),
        ("app.foo-bar", [("APP_FOO_BAR", True), ("APP_FOOBAR", True)]),
        # Both forms become one where there is no dash to drop.
        ("spring.datasource.password", [("SPRING_DATASOURCE_PASSWORD", True)]),
        ("list[0].key", None),
        ("a b", None),
        ("9lives", None),
    ],
)
def test_springs_rule_names_each_variable_a_shell_would_set(name, expected):
    assert spring_names(name) == expected


CONFIG = """
spring.datasource.password=${DB_PASSWORD}
app.key=${app.api-key:fallback}
# app.ignored=${IN_A_COMMENT}
! also=${IN_A_BANG_COMMENT}
plain=value
odd=${list[0].key}
"""


def test_a_spring_configuration_files_placeholders_are_reads_by_the_application(tmp_path):
    files = {
        "src/main/resources/application.properties": CONFIG,
        "src/main/resources/application-prod.yml": "spring:\n  password: ${PROD_PASSWORD}\n",
        "other.properties": "x=${NOT_SPRING}\n",
    }
    document = scan(write_tree(tmp_path, files))

    assert reads(document, "spring.placeholder") == [
        ("APP_APIKEY", 2, {"spring": "relaxed"}),
        ("APP_API_KEY", 2, {"spring": "relaxed"}),
        ("DB_PASSWORD", 1, {}),
        ("PROD_PASSWORD", 2, {}),
    ]
    assert [(u["line"], u["reason"]) for u in document["unresolved"]] == [
        (6, "not a name an environment variable can have")
    ]
    assert (
        is_spring_config("a/bootstrap.yml")
        and is_spring_config("application-dev.properties")
        and routed("x/application.properties")
    )
    assert not is_spring_config("app.properties") and not routed("other.properties")


def test_a_broken_java_file_is_noted_and_a_thread_that_cannot_start_ends_nothing(
    tmp_path, monkeypatch
):
    document = scan(
        write_tree(
            tmp_path, {"A.java": 'class A { void f() { System.getenv("KEPT"); }\nvoid broken( {\n'}
        )
    )
    assert [n["kind"] for n in document["notes"]] == ["java-partly-parsed"]

    monkeypatch.setattr(java, "_on_own_stack", lambda size, work: False)
    facts = Facts()
    java.read("a.java", "class A {}", ".", facts)
    assert [n.kind for n in facts.notes] == ["java-not-parsed"]


def test_a_name_bound_for_java_code_is_compared_with_it(tmp_path):
    job = '{"env": {\n  "JAVA_KEY": "{{secrets/s/java}}",\n  "DEAD_KEY": "{{secrets/s/dead}}"\n}}\n'
    document = scan(
        write_tree(
            tmp_path,
            {"job.json": job, "A.java": 'class A { String k = System.getenv("JAVA_KEY"); }\n'},
        )
    )
    assert [(e["src"], e["dst"]) for e in edges(document, "bound-to")] == [
        ("env:.:JAVA_KEY", "databricks:s/java")
    ]
    assert [(g["kind"], g["name"]) for g in document["gaps"] if g["kind"].startswith("bound-")] == [
        ("bound-not-named", "DEAD_KEY")
    ]


def test_a_dashed_property_is_read_by_boots_environment_name_and_its_binding_is_named(tmp_path):
    # Spring Boot reads `demo.item-price` from the environment as `DEMO_ITEMPRICE` (dots to underscores,
    # dashes removed); Spring's own lookup accepts `DEMO_ITEM_PRICE` too. Both are reads, so a binding of
    # either is named, and neither is a dead candidate.
    job = '{"env": {\n  "DEMO_ITEMPRICE": "{{secrets/s/demo}}"\n}}\n'
    code = (
        "import org.springframework.beans.factory.annotation.Value;\n"
        "class A {\n"
        '  @Value("${demo.item-price}") String price;\n'
        "}\n"
    )
    document = scan(write_tree(tmp_path, {"job.json": job, "src/main/java/A.java": code}))

    assert reads(document, java.READER) == [
        ("DEMO_ITEMPRICE", 3, {"spring": "relaxed"}),
        ("DEMO_ITEM_PRICE", 3, {"spring": "relaxed"}),
    ]
    assert [(e["src"], e["dst"]) for e in edges(document, "bound-to")] == [
        ("env:.:DEMO_ITEMPRICE", "databricks:s/demo")
    ]
    # The binding is named, so it is no longer a candidate for removal. `DEMO_ITEM_PRICE`, the form
    # nothing here binds, is still read without a binding of its own.
    assert [(g["kind"], g["node"]) for g in document["gaps"]] == [
        ("no-binding-read", "env:.:DEMO_ITEM_PRICE")
    ]


def test_deep_nesting_is_not_walked_past_its_bound(tmp_path):
    deep = "(" * 300 + 'System.getenv("TOO_DEEP")' + ")" * 300
    document = scan(write_tree(tmp_path, {"A.java": f"class A {{ Object k = {deep}; }}\n"}))
    assert reads(document, "java.env-read") == []
    assert [(n["kind"], n["file"]) for n in document["notes"]] == [("java-partly-parsed", "A.java")]


def test_reads_in_a_file_of_its_own_keep_its_line(tmp_path: Path):
    document = scan(
        write_tree(
            tmp_path, {"A.java": 'class A {\n  String k = System.getenv("ON_LINE_TWO");\n}\n'}
        )
    )
    assert reads(document, "java.env-read") == [("ON_LINE_TWO", 2, {})]


def test_a_value_annotation_of_another_library_is_not_springs(tmp_path):
    code = 'import lombok.Value;\n@Value("${NOT_SPRING}")\nclass A {}\n'
    document = scan(write_tree(tmp_path, {"A.java": code}))
    assert reads(document, "java.env-read") == [] and document["unresolved"] == []


def test_three_more_ways_java_reads_a_name_are_reads(tmp_path):
    # The review of 2026-11-29: `this.env.getProperty`, `System.getenv().getOrDefault`, and a static import of getenv.
    code = """package a;
import static java.lang.System.getenv;
import org.springframework.core.env.Environment;
class A {
  private Environment env;
  private Other other;
  String a() { return this.env.getProperty("THIS_ENV"); }
  String b() { return System.getenv().getOrDefault("OR_DEFAULT", "x"); }
  String c() { return getenv("STATIC_IMPORT"); }
  String d() { return this.other.getProperty("NOT_AN_ENVIRONMENT"); }
  String e() { return System.getenv().getOrDefault("ONE_ARGUMENT"); }
  String f() { return that.env.getProperty("NOT_THIS"); }
}
"""
    document = scan(write_tree(tmp_path, {"src/main/java/a/A.java": code}))
    assert [(name, line) for name, line, _ in reads(document, java.READER)] == [
        ("OR_DEFAULT", 8),
        ("STATIC_IMPORT", 9),
        ("THIS_ENV", 7),
    ]
    # Without the static import, a bare getenv is some other method.
    wild = code.replace(
        "import static java.lang.System.getenv;", "import static java.lang.System.*;"
    )
    assert ("STATIC_IMPORT", 9) in [
        (n, line)
        for n, line, _ in reads(
            scan(write_tree(tmp_path / "w", {"src/main/java/a/A.java": wild})), java.READER
        )
    ]
    none = code.replace(
        "import static java.lang.System.getenv;", "import static java.lang.Math.max;"
    )
    assert "STATIC_IMPORT" not in [
        n
        for n, _, _ in reads(
            scan(write_tree(tmp_path / "n", {"src/main/java/a/A.java": none})), java.READER
        )
    ]


def test_java_constant_shadowing_non_static_final_and_env_map(tmp_path: Path):
    code = """package a;
import java.util.Map;

class A {
    static final String NAME = "SERVICE_NAME";
    static String ok() { return System.getenv(NAME); }
    static String shadowedParam(String NAME) { return System.getenv(NAME); }
    static String shadowedLocal() {
        String NAME = compute();
        return System.getenv(NAME);
    }
    static String lambdaParam() {
        java.util.function.Function<String, String> fn = NAME -> System.getenv(NAME);
        return fn.apply("X");
    }
    static String compute() { return "X"; }
}

class B {
    private final String KEY = "DEFAULT_KEY";
    static String read(String KEY) { return System.getenv(KEY); }
    static String crossClass() { return System.getenv(NAME); }
    static String nonStaticFinal() { return System.getenv(KEY); }
}

class EnvMapReader {
    private static final Map<String, String> FIELD_ENV = System.getenv();

    static String fromFieldMap() {
        return FIELD_ENV.get("FIELD_MAP_KEY");
    }
    static String fromMap() {
        Map<String, String> env = System.getenv();
        String a = env.get("MAP_GET_KEY");
        String b = env.getOrDefault("MAP_DEFAULT_KEY", "fallback");
        return a + b;
    }
    static void varargsAndTry(String... NAME) throws Exception {
        System.getenv(NAME[0]);
        try (var res = open()) {
            System.getenv(res);
        } catch (Exception NAME2) {
            System.getenv(NAME2);
        }
        for (String item : new String[] { "a" }) {
            System.getenv(item);
        }
        for (String idx = "0"; idx.isEmpty(); ) {
            System.getenv(idx);
        }
    }
    static AutoCloseable open() { return null; }
    static Map<String, String> wholeEnv() {
        return System.getenv();
    }
}
"""
    document = scan(write_tree(tmp_path, {"src/main/java/a/A.java": code}))
    assert reads(document, java.READER) == [
        ("FIELD_MAP_KEY", 30, {}),
        ("MAP_DEFAULT_KEY", 35, {}),
        ("MAP_GET_KEY", 34, {}),
        ("SERVICE_NAME", 6, {}),
    ]
    assert [(u["line"], u["text"]) for u in document["unresolved"]] == [
        (7, "System.getenv(...)"),
        (10, "System.getenv(...)"),
        (13, "System.getenv(...)"),
        (21, "System.getenv(...)"),
        (22, "System.getenv(...)"),
        (23, "System.getenv(...)"),
        (39, "System.getenv(...)"),
        (41, "System.getenv(...)"),
        (43, "System.getenv(...)"),
        (46, "System.getenv(...)"),
        (49, "System.getenv(...)"),
        (54, "System.getenv()"),
    ]
