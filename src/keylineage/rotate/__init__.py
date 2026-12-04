"""Rotation: replace a credential in steps a person reviews first.

A recipe turns a few names (a user, a key id, the store entries that hold the key) into a plan:
an ordered list of commands for the vendors' own tools. The plan is a document with a hash.
Nothing runs until that hash is approved, and what runs is exactly what the document says.

A new secret never passes through keylineage. Where one tool makes it and another stores it, the
two are joined by a pipe the operating system carries; keylineage starts both, reads neither, and
discards what either prints about that step.
"""
