"""C and C++ (item 34): words compared, environment reads, store reads through the AWS and Azure SDKs, and keys sent
with libcurl."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import edges, write_tree

from keylineage.model import Facts
from keylineage.readers import cpp
from keylineage.scan import scan
from keylineage.walk import is_c_family, routed

DEPLOYMENT = """\
apiVersion: apps/v1
kind: Deployment
metadata: {name: billing}
spec:
  template:
    spec:
      containers:
        - name: billing
          env:
            - name: BILLING_API_KEY
              valueFrom: {secretKeyRef: {name: billing, key: api-key}}
"""


def scanned(tmp_path: Path, files: dict[str, str]) -> dict:
    return scan(write_tree(tmp_path, files))


def reads(document: dict, reader: str = cpp.READER) -> list[tuple[str, int]]:
    return sorted(
        (e["dst"], ev["line"])
        for e in edges(document, "reads")
        for ev in e["evidence"]
        if ev["reader"] == reader
    )


def unresolved(document: dict, reader: str = cpp.READER) -> list[tuple[int, str, str]]:
    return sorted(
        (u["line"], u["reason"], u["text"]) for u in document["unresolved"] if u["reader"] == reader
    )


def sent(document: dict) -> list[tuple[str, str, str, int]]:
    return sorted(
        (e["src"], e["dst"], e["attrs"].get("through", ""), ev["line"])
        for e in edges(document)
        if e["kind"] in ("sent-to", "value-in-code")
        for ev in e["evidence"]
        if ev["reader"] == cpp.READER_KEY
    )


# --- words: a name C or C++ holds is never called dead ---------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "billing.cpp",
        "billing.c",
        "billing.h",
        "billing.cc",
        "billing.cxx",
        "billing.hpp",
        "billing.hh",
        "billing.hxx",
    ],
)
def test_a_name_only_c_or_cpp_reads_is_not_dead(tmp_path, name):
    document = scanned(
        tmp_path,
        {
            "deploy.yaml": DEPLOYMENT,
            "app.py": "x = 1\n",
            name: 'const char *key = std::getenv("BILLING_API_KEY");\n',
        },
    )
    assert not [g for g in document["gaps"] if g["kind"] == "bound-not-named"]
    assert not [n for n in document["notes"] if n["kind"] == "bindings-not-compared"]


def test_a_repository_of_cpp_alone_is_compared(tmp_path):
    document = scanned(
        tmp_path, {"deploy.yaml": DEPLOYMENT, "main.cpp": "int main() { return 0; }\n"}
    )
    assert [(g["kind"], g["node"]) for g in document["gaps"] if g["kind"] == "bound-not-named"] == [
        ("bound-not-named", "k8s-secret:.:_/billing#api-key")
    ]
    assert not [n for n in document["notes"] if n["kind"] == "bindings-not-compared"]


def test_extensions_are_taken_exactly():
    assert all(
        is_c_family(f"a{ext}") and routed(f"a{ext}")
        for ext in (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx")
    )
    assert not is_c_family("a.CPP") and not routed("a.CPP") and not is_c_family("a.cpp.txt")


# --- environment reads ----------------------------------------------------------------------------------------------

READS_CPP = """\
#include <cstdlib>
#define KEY_NAME "FROM_DEFINE"
#define WIDE_NAME L"FROM_WIDE_DEFINE"
#define NOT_A_STRING 42
#define TWICE "A"
#define TWICE "B"
static constexpr const char *kToken = "FROM_CONSTEXPR";
const char kArray[] = "FROM_ARRAY";
std::string kMutable = "NOT_CONST";
const int kNumber = 7, kOther = 8;
namespace cfg { const char *kSpaced = "FROM_NAMESPACE"; }
extern "C" { const char *kLinked = "FROM_EXTERN_C"; }
#ifdef WIN32
const char *kBranch = "WIN_BRANCH";
#else
const char *kBranch = "OTHER_BRANCH";
#endif
int main() {
  const char *a = std::getenv("PLAIN");
  const char *b = getenv(KEY_NAME);
  const char *c = ::getenv(kToken);
  char *d = secure_getenv(kArray);
  auto e = qgetenv("QT_NAME");
  QString f = qEnvironmentVariable("QT_VAR", "default");
  wchar_t *g = _wgetenv(L"WIDE");
  char *p; size_t n;
  _dupenv_s(&p, &n, "DUPED");
  _wdupenv_s(&p, &n, WIDE_NAME);
  getenv_s(&n, buf, sizeof buf, "FOUR_ARGS");
  getenv_s(&n, buf, "TEMPLATE_FORM");
  GetEnvironmentVariableA("WIN_A", buf, 64);
  GetEnvironmentVariableW(L"WIN_W", wbuf, 64);
  GetEnvironmentVariable(TEXT("WIN_TEXT"), buf, 64);
  GetEnvironmentVariable(_T("WIN_T"), buf, 64);
  getenv((cfg::kSpaced));
  getenv(kLinked);
  getenv(R"(RAW_NAME)");
  getenv(u8"U8_NAME");
  setenv("WRITTEN", "x", 1);
  putenv("ALSO_WRITTEN=x");
  getenv(kSpaced);
  getenv(name_from_elsewhere);
  getenv(TWICE);
  getenv(kBranch);
  getenv(NOT_A_STRING);
  getenv(kMutable);
  getenv("ESC\\x41");
  getenv("A_" "B");
  getenv("not a name");
  getenv();
  getenv(TEXT("A", "B"));
  return 0;
}
"""


def test_cpp_reads_each_way_a_name_is_read(tmp_path):
    document = scanned(tmp_path, {"main.cpp": READS_CPP})
    names = [(dst.removeprefix("env:.:"), line) for dst, line in reads(document)]
    assert names == sorted(
        [
            ("PLAIN", 19),
            ("FROM_DEFINE", 20),
            ("FROM_CONSTEXPR", 21),
            ("FROM_ARRAY", 22),
            ("QT_NAME", 23),
            ("QT_VAR", 24),
            ("WIDE", 25),
            ("DUPED", 27),
            ("FROM_WIDE_DEFINE", 28),
            ("FOUR_ARGS", 29),
            ("TEMPLATE_FORM", 30),
            ("WIN_A", 31),
            ("WIN_W", 32),
            ("WIN_TEXT", 33),
            ("WIN_T", 34),
            ("FROM_EXTERN_C", 36),
            ("RAW_NAME", 37),
            ("U8_NAME", 38),
            ("FROM_NAMESPACE", 41),
        ]
    )
    assert [line for line, _, _ in unresolved(document)] == [
        35,
        42,
        43,
        44,
        45,
        46,
        47,
        48,
        49,
        50,
        51,
    ]
    assert {reason for _, reason, _ in unresolved(document)} == {"the name is computed"}
    assert not [n for n in document["notes"] if n["kind"] == "cpp-partly-parsed"]


def test_a_qualified_name_in_a_namespace_is_read_through_its_last_part_only_when_written_bare(
    tmp_path,
):
    # `cfg::kSpaced` is a qualified identifier: not a constant's bare name, so the name is computed (line 35 above);
    # the bare `kSpaced` is the namespace's constant (line 41).
    document = scanned(tmp_path, {"main.cpp": READS_CPP})
    assert (35, "the name is computed", "getenv(...)") in unresolved(document)


def test_one_extern_c_declaration_is_a_constant_and_one_declared_only_is_not(tmp_path):
    code = 'extern "C" const char *kOneLinked = "FROM_ONE_EXTERN_C";\nextern const char *kOnlyDeclared;\nvoid f() { getenv(kOneLinked); getenv(kOnlyDeclared); getenv(GUARDED); }\n#ifdef USE_GUARD\n#define GUARDED "FROM_GUARD"\n#endif\n'
    document = scanned(tmp_path, {"main.cpp": code})
    assert reads(document) == [("env:.:FROM_GUARD", 3), ("env:.:FROM_ONE_EXTERN_C", 3)]
    assert unresolved(document) == [(3, "the name is computed", "getenv(...)")]


READS_C = """\
#include <stdlib.h>
#define NAME "C_DEFINE"
static const char *const kName = "C_CONST";
int main(void) {
  const char *a = getenv("C_PLAIN");
  const char *b = getenv(NAME);
  const char *c = secure_getenv(kName);
  const char *d = getenv(template);
  return 0;
}
static const char *const template = "C_TEMPLATE"; /* a name in C, a keyword in C++ */
"""


def test_c_reads_with_the_c_grammar(tmp_path):
    document = scanned(tmp_path, {"main.c": READS_C})
    assert [dst.removeprefix("env:.:") for dst, _ in reads(document)] == [
        "C_CONST",
        "C_DEFINE",
        "C_PLAIN",
        "C_TEMPLATE",
    ]
    assert not document["notes"]


def test_a_header_cpp_refuses_is_read_as_c_and_a_read_the_parser_loses_is_noted(tmp_path):
    # `template` is a name in C and a keyword in C++: as C++, the constant and the read of it are lost
    c_only = 'static const char *const template = "FROM_TEMPLATE";\nconst char *k(void) { return getenv(template); }\n'
    cpp_header = 'template <typename T> T f() { return T(std::getenv("FROM_CPP_HEADER")); }\n'
    broken = 'int f( { getenv("STILL_READ"); }\n'  # refused in part, every read still a call: nothing to say
    # a macro the grammar cannot take; the text names reads only in a comment and a string
    macro_only = 'void g() { getenv("FINE"); }\n/* getenv("IN_A_COMMENT") */ const char *s = "getenv(";\nFOO_BEGIN_DECLS int f( { return 1; }\n'
    declared = "char *getenv(const char *name);\n"  # parsed in full: a declaration names it, and is no read
    files = {
        "a.h": c_only,
        "b.h": cpp_header,
        "c.cpp": c_only,
        "d.cpp": broken,
        "e.cpp": macro_only,
        "f.cpp": declared,
        "g.h": broken,
    }
    document = scanned(tmp_path, files)
    assert [dst.removeprefix("env:.:") for dst, _ in reads(document)] == [
        "FINE",
        "FROM_CPP_HEADER",
        "FROM_TEMPLATE",
        "STILL_READ",
        "STILL_READ",
    ]
    assert [(n["file"], n["kind"], n["detail"]) for n in document["notes"]] == [
        (
            "c.cpp",
            "cpp-partly-parsed",
            "the parser did not accept all of it (a macro it cannot take, say), and 1 of the 1 environment reads its text names were not read",
        )
    ]
    assert (
        cpp._parsed("e.cpp", macro_only.encode()).has_error
        and cpp._parsed("d.cpp", broken.encode()).has_error
    )


def test_a_thread_that_cannot_start_is_noted(monkeypatch):
    monkeypatch.setattr(cpp, "_on_own_stack", lambda size, work: False)
    facts = Facts()
    cpp.read("a.cpp", 'getenv("X");', ".", facts)
    assert [n.kind for n in facts.notes] == ["cpp-not-parsed"]


def test_deep_nesting_is_read_to_a_bound(tmp_path):
    deep = (
        "int f() { return "
        + "(" * 300
        + 'getenv("TOO_DEEP")'
        + ")" * 300
        + "; }\n"
        + 'int g() { getenv("SHALLOW"); }\n'
    )
    document = scanned(tmp_path, {"deep.cpp": deep})
    assert [dst.removeprefix("env:.:") for dst, _ in reads(document)] == ["SHALLOW"]
    assert [(n["kind"], n["file"]) for n in document["notes"]] == [
        ("cpp-partly-parsed", "deep.cpp")
    ]


# --- store reads ---------------------------------------------------------------------------------------------------

STORES = """\
#include <aws/secretsmanager/model/GetSecretValueRequest.h>
#define DB_SECRET "prod/db"
using namespace Aws::SecretsManager::Model;
void aws() {
  GetSecretValueRequest request;
  request.SetSecretId(DB_SECRET);
  Aws::SecretsManager::Model::GetSecretValueRequest other;
  other.WithSecretId("arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf");
  auto chained = GetSecretValueRequest().WithVersionStage("AWSCURRENT").WithSecretId("chained/id");
  auto out = client.GetSecretValue(Aws::SecretsManager::Model::GetSecretValueRequest{}.WithSecretId("braced/id"));
  GetSecretValueRequest computed;
  computed.SetSecretId(std::string("prefix/") + suffix);
  Aws::SSM::Model::GetParameterRequest param;
  param.SetName("/prod/db/password");
  param.SetWithDecryption(true);
  auto plain = Aws::SSM::Model::GetParameterRequest().WithName("/prod/plain").WithWithDecryption(false);
  auto secure = Aws::SSM::Model::GetParameterRequest().WithName("/prod/secure").WithWithDecryption(true);
  auto weird = Aws::SSM::Model::GetParameterRequest().WithName(name).WithWithDecryption(true);
  DescribeSecretRequest describe;
  describe.SetSecretId("not/a/read");
  unknown.SetSecretId("not/known");
  GetParameterRequest twice;
  GetSecretValueRequest twice;
  twice.SetSecretId("ambiguous");
  param.SetSecretId("wrong/kind");
  request->SetSecretId(DB_SECRET);
  this->field.SetSecretId("on/a/field");
  GetSecretValueRequest made = GetSecretValueRequest();
  made.SetSecretId("made/id");
  GetSecretValueRequest *pointed = new GetSecretValueRequest();
}
void azure() {
  Azure::Security::KeyVault::Secrets::SecretClient client("https://my-vault.vault.azure.net/", credential);
  auto value = client.GetSecret("db-password").Value;
  SecretClient braced{"https://other-vault.vault.azure.net", credential};
  braced.GetSecret("api-key");
  auto shared = std::make_shared<SecretClient>("https://shared-vault.vault.azure.net/", credential);
  shared->GetSecret("shared-key");
  auto made = SecretClient("https://made-vault.vault.azure.net/", credential);
  made.GetSecret("made-key");
  SecretClient("https://inline-vault.vault.azure.net/", credential).GetSecret("inline-key");
  SecretClient computed(vault_url, credential);
  computed.GetSecret("some-key");
  client.GetSecret(name);
  client.GetSecret("not_a_kv_name");
  someone.GetSecret("not-a-client");
  auto unique = std::make_unique<Other>("https://x-vault.vault.azure.net/");
  unique->GetSecret("not-a-client-either");
  SecretClient copied = SecretClient{"https://brace-vault.vault.azure.net/", credential};
  copied.GetSecret("brace-key");
  SecretClient empty;
  empty.GetSecret("no-url");
}
"""


def test_store_reads_through_the_aws_and_azure_sdks(tmp_path):
    document = scanned(tmp_path, {"stores.cpp": STORES})
    assert reads(document, cpp.READER_STORE) == sorted(
        [
            ("aws-sm:prod/db", 6),
            ("aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf", 8),
            ("aws-sm:chained/id", 9),
            ("aws-sm:braced/id", 10),
            ("aws-ssm:/prod/db/password", 14),
            ("aws-ssm:/prod/secure", 17),
            ("aws-sm:prod/db", 26),
            ("aws-sm:made/id", 29),
            ("azure-kv:my-vault/db-password", 34),
            ("azure-kv:other-vault/api-key", 36),
            ("azure-kv:shared-vault/shared-key", 38),
            ("azure-kv:made-vault/made-key", 40),
            ("azure-kv:inline-vault/inline-key", 41),
            ("azure-kv:brace-vault/brace-key", 50),
        ]
    )
    assert unresolved(document, cpp.READER_STORE) == [
        (12, "the secret id is computed", "GetSecretValueRequest SecretId(...)"),
        (18, "the parameter's name is computed", "GetParameterRequest Name(...)"),
        (43, "the vault or the secret's name is computed", "SecretClient(...).GetSecret(...)"),
        (44, "the vault or the secret's name is computed", "SecretClient(...).GetSecret(...)"),
        (45, "the vault or the secret's name is computed", "SecretClient(...).GetSecret(...)"),
        (52, "the vault or the secret's name is computed", "SecretClient(...).GetSecret(...)"),
    ]


def test_a_request_with_no_setter_reads_nothing(tmp_path):
    document = scanned(
        tmp_path,
        {
            "a.cpp": "void f() { GetSecretValueRequest r; client.GetSecretValue(r); r.GetSecretId(); }\n"
        },
    )
    assert reads(document, cpp.READER_STORE) == [] and unresolved(document, cpp.READER_STORE) == []


# --- keys sent with libcurl ----------------------------------------------------------------------------------------

CURL = """\
#include <curl/curl.h>
#define API_URL "https://api.example.com/v1/charges"
void concatenated(CURL *curl) {
  const char *token = std::getenv("API_TOKEN");
  std::string header = std::string("Authorization: Bearer ") + token;
  struct curl_slist *headers = curl_slist_append(nullptr, header.c_str());
  curl_easy_setopt(curl, CURLOPT_URL, API_URL);
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
}
void formatted(CURL *curl) {
  char auth[256];
  snprintf(auth, sizeof(auth), "X-API-Key: %.*s%s", 8, "", getenv("FORMATTED_KEY"));
  headers = curl_slist_append(headers, auth);
  headers = curl_slist_append(headers, "Content-Type: application/json");
  curl_easy_setopt(curl, CURLOPT_URL, "https://api.example.com/v2/items?q=1");
  curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "put");
}
void bearer(CURL *curl) {
  curl_easy_setopt(curl, CURLOPT_XOAUTH2_BEARER, getenv("OAUTH_TOKEN"));
  curl_easy_setopt(curl, CURLOPT_URL, "https://mail.example.com/");
  curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
}
void literal(CURL *curl) {
  curl_slist_append(headers, "Authorization: Bearer sk-written-out");
  curl_slist_append(headers, "Authorization: Bearer ");
  curl_easy_setopt(curl, CURLOPT_URL, "https://literal.example.com/x");
}
void no_url(CURL *curl) {
  curl_slist_append(headers, ("Authorization: Bearer " + std::string{getenv("NO_URL_KEY")}).c_str());
}
void two_urls(CURL *curl) {
  sprintf(auth, "Authorization: Token %s %d %%", getenv("TWO_URL_KEY"), 3);
  curl_slist_append(headers, auth);
  curl_easy_setopt(curl, CURLOPT_URL, "https://a.example.com/");
  curl_easy_setopt(curl, CURLOPT_URL, "https://b.example.com/");
}
void computed_url(CURL *curl, const char *url) {
  std::string auth;
  auth = "Authorization: Bearer " + QString(getenv("COMPUTED_URL_KEY"));
  curl_slist_append(headers, auth.c_str());
  curl_easy_setopt(curl, CURLOPT_URL, url);
}
void computed_key(CURL *curl) {
  curl_slist_append(headers, ("Authorization: Bearer " + key_from_a_file()).c_str());
  std::string twice = std::string("Authorization: Bearer ") + getenv("FIRST_VALUE");
  twice += getenv("APPENDED");
  curl_slist_append(headers, twice.c_str());
  snprintf(buf, n, form, getenv("FORM_COMPUTED"));
  curl_slist_append(headers, buf);
  curl_slist_append(headers, std::string("Authorization: Bearer ") + getenv(name));
  curl_slist_append(headers, "Authorization: Bearer " + config.token);
  curl_easy_setopt(curl, CURLOPT_URL, "https://computed.example.com/");
  curl_easy_setopt(curl, CURLOPT_POST, 1L);
}
void lambdas() {
  auto send = [](CURL *curl) {
    curl_easy_setopt(curl, CURLOPT_XOAUTH2_BEARER, getenv("IN_A_LAMBDA"));
    curl_easy_setopt(curl, CURLOPT_URL, "https://lambda.example.com/");
  };
}
void other_options(CURL *curl) {
  curl_slist_append(headers);
  curl_easy_setopt(curl, opt, value);
  curl_easy_setopt(curl, CURLOPT_URL);
  curl_slist_append(headers, "NoColonHere");
  snprintf(config.buf, sizeof config.buf, "%s", getenv("INTO_A_FIELD"));
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
  curl_slist_append(headers, "Accept: */*");
}
"""


def test_keys_sent_with_libcurl(tmp_path):
    document = scanned(tmp_path, {"curl.cpp": CURL})
    assert sent(document) == sorted(
        [
            (
                "env:.:API_TOKEN",
                "endpoint:POST:api.example.com/v1/charges",
                "curl Authorization",
                6,
            ),
            ("env:.:FORMATTED_KEY", "endpoint:PUT:api.example.com/v2/items", "curl X-API-Key", 14),
            (
                "env:.:OAUTH_TOKEN",
                "endpoint:HEAD:mail.example.com/",
                "curl CURLOPT_XOAUTH2_BEARER",
                20,
            ),
            ("file:curl.cpp", "endpoint:GET:literal.example.com/x", "", 25),
            (
                "env:.:IN_A_LAMBDA",
                "endpoint:GET:lambda.example.com/",
                "curl CURLOPT_XOAUTH2_BEARER",
                58,
            ),
        ]
    )
    assert unresolved(document, cpp.READER_KEY) == [
        (30, "no URL is written in the same function", "curl Authorization"),
        (34, "more than one URL is written", "curl Authorization"),
        (41, "the URL is computed", "curl Authorization"),
        (45, "the key is computed", "curl Authorization"),
        (51, "the key is computed", "curl Authorization"),
        (52, "the key is computed", "curl Authorization"),
    ]
    literal = [ev["text"] for e in edges(document, "value-in-code") for ev in e["evidence"]]
    assert literal == ["curl Authorization <a literal> GET literal.example.com/x"]
    assert "sk-written-out" not in str(document)


def test_a_formatted_header_with_no_format_written_is_computed(tmp_path):
    function = cpp._Function.__new__(cpp._Function)
    function.f = cpp._File("a.cpp", ".", Facts(), cpp._parsed("a.cpp", b""))
    function.values = {}
    assert cpp._header([("other", "")]) is None
    assert cpp._header([("text", "Accept: x")]) is None
    assert cpp._header([("text", "Authori"), ("text", "zation: Bearer "), ("read", "K")]) == (
        "Authori" + "zation",
        [("text", " Bearer "), ("read", "K")],
    )
    assert function.pieces(None) == [("other", "")]


# --- a name kept in another file's constant (the field check: git's names are in environment.h) ---------------------


def test_a_name_in_another_files_define_is_read_where_the_repository_gives_it_one_value(tmp_path):
    files = {
        "app/.git/HEAD": "",
        "app/environment.h": '#define GIT_DIR_ENVIRONMENT "GIT_DIR"\n#define TWO_VALUES "A"\n#define NOT_A_STRING 3\nstatic const char *const kSame = "SAME_NAME";\n#define NOT_A_NAME "not a name"\n',
        "app/other.h": '#ifndef X\n#define TWO_VALUES "B"\n#endif\nstatic const char *const kSame = "SAME_NAME";\n',
        "app/main.c": "int f(const char *param) {\n  getenv(GIT_DIR_ENVIRONMENT);\n  getenv(TWO_VALUES);\n  getenv(NOT_A_STRING);\n  getenv(kSame);\n  getenv(param);\n  getenv(IN_THE_OTHER_REPOSITORY);\n  getenv(NOT_A_NAME);\n}\n",
        "lib/.git/HEAD": "",
        "lib/names.h": '#define IN_THE_OTHER_REPOSITORY "ELSEWHERE"\n',
    }
    document = scanned(tmp_path, files)
    found = [
        (e["dst"], e["attrs"], ev["line"], ev["text"])
        for e in edges(document, "reads")
        for ev in e["evidence"]
        if ev["reader"] == cpp.READER
    ]
    assert sorted(found) == [
        (
            "env:app:GIT_DIR",
            {"through": "GIT_DIR_ENVIRONMENT, of another file"},
            2,
            "getenv(GIT_DIR_ENVIRONMENT: GIT_DIR)",
        ),
        ("env:app:SAME_NAME", {"through": "kSame, of another file"}, 5, "getenv(kSame: SAME_NAME)"),
    ]
    assert unresolved(document) == [
        (3, "the name is computed", "getenv(...)"),
        (4, "the name is computed", "getenv(...)"),
        (6, "the name is computed", "getenv(...)"),
        (7, "the name is computed", "getenv(...)"),
        (8, "the name is computed", "getenv(...)"),
    ]
