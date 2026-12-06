"""What a plan and its stores share: the error a plan gives, and the two filters every value passes on its way.

`stores.py` builds the commands that write a value, and `plan.py` reads a plan back only if each step that carries a
value ends in one of them, rebuilt from the plan's own stores (`plan.from_document`). So `plan.py` imports `stores.py`,
and both take these from here.
"""

from __future__ import annotations

STRIP_NEWLINES = ("tr", "-d", "\\n")
NOT_EMPTY = ("grep", ".")


class PlanError(ValueError):
    """A plan that cannot be made, read or run as written."""
