"""A new key's name, by the naming policy (`naming.toml`) then its generation: `<policy's name>__V<n>`.

A recipe that names the key it makes (Pinecone's, OpenAI's) is given the name (`--name`) and seals it in
the plan. Only the vendor's name for the key carries the generation: no code reads it, so the stores and
the names the code reads keep one name across rotations.

A name refused is quoted back only when it holds nothing but upper-case letters, digits and `_`, as a name of
the policy does, so a key pasted there by mistake (`sk-...`, `pcsk_...`, `lsv2_sk_...`) is not printed. A secret of only those
characters would be: that is accepted, since no key a recipe makes has that shape.
"""

from __future__ import annotations

import re

from ..naming.policy import (
    MAX_NAME_LENGTH,
    Policy,
    PolicyError,
    Schema,
    normalize_segment,
    provider_segment,
    schema_for,
)
from .plan import PlanError

_GENERATION = re.compile(r"(?P<base>.+)__V(?P<n>[1-9][0-9]{0,5})")
# What a name given is quoted back as, when it is refused: a name of the policy's letters only. Anything else may be a
# key pasted by mistake (`sk-...`, `pcsk_...`, `lsv2_sk_...`), and is not printed.
_SHOWN = re.compile(r"[A-Z0-9_]{0,200}")
# The longest name taken: the policy's longest, then the longest generation.
_LONGEST = MAX_NAME_LENGTH + len("__V999999")


def generation(name: str, policy: Policy, provider: str) -> tuple[str, int, list[str], Schema]:
    """What a new key's name says: the name without its generation, the generation, its segments and their schema.

    Args:
        name: The name given, `<policy's name>__V<n>`.
        policy: The naming policy the name follows.
        provider: The provider the key is the vendor's, as the policy names providers (`pinecone`).

    Returns:
        The name without its generation, the generation, the name's segments, and the provider's schema.
    """
    if policy.separator != "__":
        raise PlanError("a key's generation is read from its name, whose separator must be __")
    if len(name) > _LONGEST:
        raise PlanError(
            f"a name of the naming policy is at most {MAX_NAME_LENGTH} characters before its generation: "
            f"the name given has {len(name)}"
        )
    schema = schema_for(policy, provider)
    found = _GENERATION.fullmatch(name)
    parts = found["base"].split("__") if found else []
    try:
        valid = bool(parts) and all(normalize_segment(part) == part for part in parts)
    except PolicyError:
        valid = False
    if not (
        found
        and valid
        and len(schema.segments) <= len(parts) <= len(schema.segments) + len(schema.optional)
        and parts[0] == provider_segment(policy, provider)
    ):
        raise PlanError(
            f"name must follow the naming policy's schema for {provider}, {'__'.join(s.upper() for s in schema.segments)}, "
            "then the key's generation, __V1, __V2, ...: "
            + (
                f"{name!r} does not"
                if _SHOWN.fullmatch(name)
                else "the name given does not, and holds more than upper-case letters, digits and _"
            )
        )
    if len(found["base"]) > MAX_NAME_LENGTH:
        raise PlanError(
            f"a name of the naming policy is at most {MAX_NAME_LENGTH} characters before its generation"
        )
    return found["base"], int(found["n"]), parts, schema
