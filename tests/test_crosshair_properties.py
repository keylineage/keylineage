"""Symbolic property-based tests pairing Hypothesis with CrossHair's Z3 SMT solver.

Using ``backend="crosshair"`` (provided by ``hypothesis-crosshair``), Hypothesis drives
symbolic execution with Z3 to prove invariants and catch subtle boundary, off-by-one,
clamping, or overflow-like edge cases that random generation alone can miss.

``KEYLINEAGE_CROSSHAIR_EXAMPLES`` controls how many examples Hypothesis draws/solves per
property (default 30).
"""

from __future__ import annotations

import os
from datetime import date, timedelta

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from keylineage.copies import kind_of, label
from keylineage.evidence import _FORMULA_PREFIXES, _csv_safe, _positive_int
from keylineage.ignore import Rule, apply, validate_day
from keylineage.lines import LineIndex
from keylineage.model import (
    _NOT_SHOWN,
    _SURROGATE,
    MAX_TEXT,
    attrs,
    bounded,
    ends_as_key,
    is_non_secret_name,
    may_embed_key,
    says_key,
)
from keylineage.naming.policy import (
    _ENV_NAME,
    _SEGMENT,
    MAX_NAME_LENGTH,
    PolicyError,
    normalize_segment,
)
from keylineage.naming.spans import EditSpan, _line_of_byte, _line_starts, apply_spans, text_lines
from keylineage.risk import (
    _DEAD_STORE_KINDS,
    TIER_ORDER,
    TIERS,
    meets_min_risk,
    score_finding,
    tier_of,
    validate_tier,
)
from keylineage.rotate.guard import _bare, _same
from keylineage.sarif import _fingerprint, _normalize_uri, _physical_location, _rule_name
from keylineage.walk import repository_of, unit_of

EXAMPLES = int(
    os.environ.get("KEYLINEAGE_CROSSHAIR_EXAMPLES") or os.environ.get("KEYLINEAGE_FUZZ_CASES", "30")
)
SYMBOLIC_SETTINGS = settings(
    backend="crosshair",
    max_examples=EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)


@SYMBOLIC_SETTINGS
@given(text=st.text(max_size=40), offset=st.integers(min_value=0, max_value=80))
def test_symbolic_line_index_binary_search_boundaries(text: str, offset: int) -> None:
    index = LineIndex(text)
    line = index.line_of(offset)
    assert 1 <= line <= len(index._starts)
    assert index.start_of(line) <= offset
    if line < len(index._starts):
        assert offset < index.start_of(line + 1)
    assert index.line_of(index.start_of(line)) == line
    assert line == text.count("\n", 0, offset) + 1


@SYMBOLIC_SETTINGS
@given(score1=st.integers(), score2=st.integers())
def test_symbolic_tier_of_thresholds_and_monotonicity(score1: int, score2: int) -> None:
    t1 = tier_of(score1)
    t2 = tier_of(score2)
    assert t1 in TIERS and t2 in TIERS
    if score1 >= 90:
        assert t1 == "critical"
    elif score1 >= 70:
        assert t1 == "high"
    elif score1 >= 45:
        assert t1 == "medium"
    elif score1 >= 20:
        assert t1 == "low"
    else:
        assert t1 == "info"
    if score1 <= score2:
        assert TIER_ORDER[t1] >= TIER_ORDER[t2]


@SYMBOLIC_SETTINGS
@given(t1=st.sampled_from(TIERS), t2=st.sampled_from(TIERS))
def test_symbolic_meets_min_risk_order_relation(t1: str, t2: str) -> None:
    assert validate_tier(f" {t1.upper()} ") == t1
    assert meets_min_risk(t1, "") is True
    assert meets_min_risk(t1, t1) is True
    assert meets_min_risk(t1, t2) == (TIER_ORDER[t1] <= TIER_ORDER[t2])


@SYMBOLIC_SETTINGS
@given(
    kind=st.sampled_from(
        [
            "key-in-file",
            "not-in-store",
            "no-reference-read",
            "only-dead",
            "no-binding-read",
            "set-in-file",
            "unknown-kind",
        ]
    ),
    rank=st.sampled_from(["key", "spelled", "rest", ""]),
    active=st.booleans(),
    never_retrieved=st.booleans(),
    places_count=st.integers(min_value=0, max_value=5),
    is_local=st.booleans(),
)
def test_symbolic_score_finding_clamping_and_tier_consistency(
    kind: str,
    rank: str,
    active: bool,
    never_retrieved: bool,
    places_count: int,
    is_local: bool,
) -> None:
    node = "env:.:KEY"
    record: dict[str, object] = {
        "kind": kind,
        "node": node,
        "rank": rank,
        "retrieved": "never" if never_retrieved else "recent",
        "places": [{"file": "a.py", "line": 1}] * places_count,
    }
    tier, score, reasons = score_finding(
        record,
        active_nodes={node} if active else frozenset(),
        local_nodes={node} if is_local else frozenset(),
    )
    assert 0 <= score <= 100
    assert tier == tier_of(score)
    assert len(reasons) >= 1
    assert ("confirmed never retrieved by store probe" in reasons) == (
        kind in _DEAD_STORE_KINDS and never_retrieved
    )


@SYMBOLIC_SETTINGS
@given(text=st.text(max_size=40), offset=st.integers(min_value=0, max_value=120))
def test_symbolic_line_of_byte_matches_newline_prefix_count(text: str, offset: int) -> None:
    raw = text.encode("utf-8")
    starts = _line_starts(raw)
    line = _line_of_byte(starts, offset)
    assert line == raw[:offset].count(b"\n") + 1
    assert starts[line - 1] <= offset
    if line < len(starts):
        assert offset < starts[line]


@SYMBOLIC_SETTINGS
@given(text=st.text(max_size=40))
def test_symbolic_text_lines_lossless_round_trip(text: str) -> None:
    lines = text_lines(text)
    assert "".join(lines) == text
    for line in lines[:-1]:
        assert line.endswith("\n")


@SYMBOLIC_SETTINGS
@given(
    raw=st.binary(min_size=0, max_size=24),
    a1=st.integers(min_value=0, max_value=24),
    b1=st.integers(min_value=0, max_value=24),
    a2=st.integers(min_value=0, max_value=24),
    b2=st.integers(min_value=0, max_value=24),
    rep1=st.text(alphabet="ab_", max_size=4),
    rep2=st.text(alphabet="xy_", max_size=4),
)
def test_symbolic_apply_spans_invariants_and_overlap_guard(
    raw: bytes,
    a1: int,
    b1: int,
    a2: int,
    b2: int,
    rep1: str,
    rep2: str,
) -> None:
    s1, e1 = min(a1, b1), max(a1, b1)
    s2, e2 = min(a2, b2), max(a2, b2)
    ascii_raw = bytes(b % 128 for b in raw)
    ascii_text = ascii_raw.decode("ascii")
    spans = [
        EditSpan("a.py", s1, e1, ascii_text[s1:e1], rep1, 1, "code", "replace"),
        EditSpan("a.py", s2, e2, ascii_text[s2:e2], rep2, 1, "code", "replace"),
    ]
    if e1 > len(ascii_raw) or e2 > len(ascii_raw):
        try:
            apply_spans(ascii_raw, spans)
        except ValueError:
            return
        raise AssertionError("out-of-bounds span should raise ValueError")
    if s1 < e2 and s2 < e1:
        try:
            apply_spans(ascii_raw, spans)
        except ValueError:
            return
        raise AssertionError("overlapping span should raise ValueError")
    patched = apply_spans(ascii_raw, spans)
    assert len(patched) == len(ascii_raw) - (e1 - s1) - (e2 - s2) + len(rep1) + len(rep2)


@SYMBOLIC_SETTINGS
@given(text=st.text(max_size=260))
def test_symbolic_bounded_idempotent_and_sanitized(text: str) -> None:
    out = bounded(text)
    assert len(out) <= MAX_TEXT
    assert "\n" not in out and "\r" not in out and "\t" not in out
    assert _NOT_SHOWN.search(out) is None
    assert _SURROGATE.search(out) is None
    assert bounded(out) == out


@SYMBOLIC_SETTINGS
@given(name=st.text(max_size=40))
def test_symbolic_secret_name_implications(name: str) -> None:
    if ends_as_key(name):
        assert says_key(name)
    if is_non_secret_name(name):
        assert bool(name)
        assert not says_key(name)
        assert not may_embed_key(name)


@SYMBOLIC_SETTINGS
@given(pairs=st.dictionaries(st.text(max_size=8), st.text(max_size=8), max_size=6))
def test_symbolic_attrs_sorted_and_non_empty(pairs: dict[str, str]) -> None:
    res = attrs(**pairs)
    assert all(bool(v) for _, v in res)
    assert list(res) == sorted(res)


@SYMBOLIC_SETTINGS
@given(
    delta_exp=st.integers(min_value=-3650, max_value=3650),
    delta_now=st.integers(min_value=-3650, max_value=3650),
)
def test_symbolic_ignore_expiry_strict_calendar_boundary(delta_exp: int, delta_now: int) -> None:
    base = date(2026, 1, 1)
    exp_date = base + timedelta(days=delta_exp)
    as_of = base + timedelta(days=delta_now)
    assert validate_day(exp_date.isoformat(), "expires") == exp_date
    rule = Rule(
        index=1,
        kind="no-binding-read",
        node="",
        name="",
        repository="",
        path="",
        reason="test",
        expires=exp_date.isoformat(),
        expires_date=exp_date,
    )
    assert rule.is_expired(exp_date) is False
    assert rule.is_expired(as_of) == (exp_date < as_of)


@SYMBOLIC_SETTINGS
@given(
    count=st.integers(min_value=0, max_value=6),
    expired=st.booleans(),
)
def test_symbolic_ignore_apply_conserves_findings_count(count: int, expired: bool) -> None:
    findings = [
        {"kind": "no-binding-read", "node": f"env:.:K{i}", "name": f"K{i}", "repository": "."}
        for i in range(count)
    ]
    exp = date(2025, 1, 1) if expired else date(2027, 1, 1)
    rule = Rule(
        index=1,
        kind="no-binding-read",
        node="",
        name="",
        repository="",
        path="",
        reason="test",
        expires=exp.isoformat(),
        expires_date=exp,
    )
    ignore_doc = type("IF", (), {"source": ".keylineage-ignore.toml", "rules": (rule,)})()
    ev = apply(findings, ignore_doc, as_of=date(2026, 1, 1))
    assert len(ev.active) + len(ev.suppressed) == len(findings)


@SYMBOLIC_SETTINGS
@given(line=st.integers())
def test_symbolic_sarif_physical_location_line_boundary(line: int) -> None:
    loc = _physical_location("app.py", line)
    if line >= 1:
        assert loc["region"] == {"startLine": line}
    else:
        assert "region" not in loc


@SYMBOLIC_SETTINGS
@given(path=st.text(max_size=40))
def test_symbolic_sarif_normalize_uri_prevents_traversal(path: str) -> None:
    uri = _normalize_uri(path)
    assert not uri.startswith(("/", "./", "../"))
    assert "/../" not in f"/{uri}/"
    assert "\n" not in uri


@SYMBOLIC_SETTINGS
@given(
    rule_id=st.text(max_size=20),
    node=st.text(max_size=20),
    name=st.text(max_size=20),
    repo=st.text(max_size=20),
    uri=st.text(max_size=20),
)
def test_symbolic_sarif_fingerprint_and_rule_name(
    rule_id: str, node: str, name: str, repo: str, uri: str
) -> None:
    fp = _fingerprint(rule_id, node, name, repo, uri)
    assert len(fp) == 32
    assert all(c in "0123456789abcdef" for c in fp)
    assert bool(_rule_name(rule_id))


@SYMBOLIC_SETTINGS
@given(text=st.text(max_size=250))
def test_symbolic_csv_safe_neutralizes_formula_injection(text: str) -> None:
    safe = _csv_safe(text)
    assert len(safe) <= MAX_TEXT + 1
    assert not safe or safe[0] not in _FORMULA_PREFIXES


@SYMBOLIC_SETTINGS
@given(value=st.one_of(st.integers(), st.booleans(), st.none(), st.text(max_size=6)))
def test_symbolic_positive_int_excludes_bools_and_non_positives(value: object) -> None:
    res = _positive_int(value)
    assert res >= 0
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        assert res == value
    else:
        assert res == 0


@SYMBOLIC_SETTINGS
@given(
    parts=st.lists(st.sampled_from(["a", "b", "c", "svc"]), min_size=1, max_size=4),
    repos=st.frozensets(st.sampled_from([".", "a", "a/b", "x"]), max_size=4),
    roots=st.frozensets(st.sampled_from([".", "a", "a/b", "svc"]), max_size=4),
)
def test_symbolic_walk_repository_and_unit_containment(
    parts: list[str], repos: frozenset[str], roots: frozenset[str]
) -> None:
    rel = "/".join([*parts, "file.py"])
    repo = repository_of(rel, repos)
    assert repo == "." or repo in repos
    unit = unit_of(rel, roots, repo)
    assert unit == "/".join(parts) or unit in roots


@SYMBOLIC_SETTINGS
@given(
    prefix=st.sampled_from(["aws-sm", "azure-kv", "vault", "databricks", "plain"]),
    scoped=st.booleans(),
    body=st.text(alphabet="ABCdef012/", min_size=1, max_size=12),
)
def test_symbolic_rotate_guard_and_copies_invariants(prefix: str, scoped: bool, body: str) -> None:
    node_id = f"{prefix}:[SCOPE]{body}" if scoped else f"{prefix}:{body}"
    b = _bare(node_id)
    assert "[SCOPE]" not in b
    s = _same(node_id)
    if prefix == "azure-kv":
        assert s == node_id.lower()
    else:
        assert s == node_id
    assert label(body) == "" or label(label(body)) == label(body)
    assert kind_of(node_id) != "" or prefix == "plain"


@SYMBOLIC_SETTINGS
@given(value=st.text(max_size=32))
def test_symbolic_normalize_segment_idempotent_and_posix_safe(value: str) -> None:
    try:
        once = normalize_segment(value)
    except PolicyError:
        return
    assert _SEGMENT.fullmatch(once)
    assert "__" not in once
    assert len(once) <= MAX_NAME_LENGTH
    assert _ENV_NAME.fullmatch(once)
    assert normalize_segment(once) == once
