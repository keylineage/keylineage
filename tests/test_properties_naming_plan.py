"""Hypothesis properties for the naming planner: determinism, the saved plan, and its seal.

Each example is a small repository that reads one env var, and a policy that names it. The
planner proposes a rename to the name the policy assembles. The properties are about the plan
that comes out: the same tree gives the same plan, a plan read back is the same plan, the new
name has the schema's shape, and the seal (`plan_hash`) covers every field.

`KEYLINEAGE_PLAN_EXAMPLES` sets how many examples each property runs (default 100).
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from keylineage.naming.plan import NamingPlanError, build_plan, plan_from_document, plan_to_json
from keylineage.naming.policy import PolicyError, load_policy_bytes

EXAMPLES = int(os.environ.get("KEYLINEAGE_PLAN_EXAMPLES", "100"))
SETTINGS = settings(
    max_examples=EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
WORD = st.from_regex(r"[a-z][a-z]{1,9}", fullmatch=True)
KEY = st.from_regex(r"[A-Z][A-Z]{2,8}_[A-Z]{2,8}", fullmatch=True)


@st.composite
def repository_and_policy(draw) -> tuple[dict[str, str], str, str, int]:
    """Files that read one env var, and a policy that names it: (files, policy text, key, segments)."""
    key = draw(KEY)
    project, role = draw(WORD), draw(WORD)
    policy = (
        '[naming]\nseparator = "__"\n'
        '[naming.schemas.pinecone]\nsegments = ["provider", "project", "role"]\n'
        f'[naming.keys."{key}"]\nprovider = "pinecone"\nproject = "{project}"\nrole = "{role}"\n'
    )
    code = draw(
        st.sampled_from(
            [
                f"import os\nx = os.environ['{key}']\n",
                f"import os\nx = os.getenv('{key}')\n",
            ]
        )
    )
    files = {"app.py": code}
    if draw(st.booleans()):
        files["README.md"] = f"Set {key} before starting.\n"
    return files, policy, key, 3


def plan_in(root: str, files: dict[str, str], policy_text: str):
    for rel, content in files.items():
        Path(root, rel).write_text(content, encoding="utf-8")
    return build_plan(
        root, load_policy_bytes(policy_text.encode("utf-8")), policy_text, mode="atomic"
    )


def plan_for(files: dict[str, str], policy_text: str):
    with tempfile.TemporaryDirectory() as root:
        return plan_in(root, files, policy_text)


@SETTINGS
@given(case=repository_and_policy())
def test_the_same_repository_in_the_same_place_gives_the_same_plan(case):
    files, policy_text, _, _ = case
    with tempfile.TemporaryDirectory() as root:
        first = plan_to_json(plan_in(root, files, policy_text))
        assert plan_to_json(plan_in(root, files, policy_text)) == first


@SETTINGS
@given(case=repository_and_policy())
def test_identical_repositories_in_two_places_give_byte_identical_plans(case):
    files, policy_text, _, _ = case
    texts = []
    for _ in range(2):
        with tempfile.TemporaryDirectory() as root:
            texts.append(plan_to_json(plan_in(root, files, policy_text)))
    assert texts[0] == texts[1]


@SETTINGS
@given(case=repository_and_policy())
def test_a_saved_plan_reads_back_unchanged(case):
    files, policy_text, _, _ = case
    text = plan_to_json(plan_for(files, policy_text))
    assert plan_to_json(plan_from_document(json.loads(text))) == text


@SETTINGS
@given(case=repository_and_policy())
def test_a_proposed_name_has_the_schema_shape(case):
    files, policy_text, _key, segments = case
    plan = plan_for(files, policy_text)
    assert len(plan.renames) == 1, [r.new_name for r in plan.renames]
    rename = plan.renames[0]
    assert rename.new_name.split("__")[0] == "PINECONE"
    assert len(rename.new_name.split("__")) == segments, rename.new_name


@SETTINGS
@given(case=repository_and_policy(), data=st.data())
def test_changing_any_field_of_a_saved_plan_breaks_its_seal(case, data):
    files, policy_text, _, _ = case
    document = json.loads(plan_to_json(plan_for(files, policy_text)))
    # Every top-level field except the seal itself is covered by it.
    field = data.draw(st.sampled_from(sorted(k for k in document if k != "plan_hash")))
    changed = copy.deepcopy(document)
    value = changed[field]
    if isinstance(value, str):
        changed[field] = value + "x"
    elif isinstance(value, list):
        changed[field] = [*value, "x"]
    elif isinstance(value, dict):
        changed[field] = {**value, "x": "x"}
    else:
        changed[field] = str(value) + "x"
    try:
        plan_from_document(changed)
    except (NamingPlanError, PolicyError):  # a changed policy text may simply not parse any more
        return
    raise AssertionError(f"a changed {field!r} still reads back as the same sealed plan")
