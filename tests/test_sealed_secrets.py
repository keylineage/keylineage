"""Sealed Secrets: a `SealedSecret` fills its own Secret, key by key, and no value is ever read.

The rule is the controller's own (`unseal`, sealed-secrets v0.41.2): the Secret takes the
`SealedSecret`'s name and namespace, its keys are those of `encryptedData` and `template.data`,
an encrypted key wins over a template of the same name, a null template value removes the key,
and the deprecated `data` field is a whole Secret whose keys cannot be seen.
"""

from __future__ import annotations

from conftest import edges, unresolved

from keylineage.diff import diff
from keylineage.scan import scan, to_json

WORKLOAD = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: api
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef: {name: db, key: password}
            - name: DB_URL
              valueFrom:
                secretKeyRef: {name: db, key: url}
            - name: DB_USER
              valueFrom:
                secretKeyRef: {name: db, key: user}
"""

SEALED = """
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: db
  namespace: prod
spec:
  encryptedData:
    password: AgBy3i4OJSWK+PLANTED-CIPHERTEXT
    dropped: AgCC4/PLANTED-DROPPED
  template:
    metadata:
      name: renamed-is-ignored
    data:
      url: "postgres://{{ .user }}:{{ .password }}@db:5432/app"
      user: PLANTED-PLAIN-USER
      password: "{{ .password }} is shadowed"
      dropped: null
"""


def test_a_sealed_secret_fills_each_key_of_its_own_secret(tree):
    document = scan(tree({"deploy/api.yaml": WORKLOAD, "deploy/db.sealed.yaml": SEALED}))
    db = "k8s-secret:deploy:prod/db"

    sealed = sorted(
        (e["src"], e["attrs"].get("form", ""), e["evidence"][0]["text"])
        for e in edges(document, "sealed-in-file")
    )
    assert sealed == [
        (f"{db}#password", "", "encryptedData.password"),
        (f"{db}#url", "template", "template.data.url"),
    ]
    # A template value with no template in it is written out in the file, as a Secret's own value would be.
    assert [(e["src"], e["evidence"][0]["text"]) for e in edges(document, "value-in-file")] == [
        (f"{db}#user", "template.data.user")
    ]
    assert {e["dst"] for e in edges(document, "sealed-in-file")} == {"file:deploy/db.sealed.yaml"}
    # Every key the workload reads is filled; the key a null template removed is in no edge.
    assert document["gaps"] == []
    assert not any("dropped" in e["src"] for e in document["edges"])
    assert not any("renamed-is-ignored" in n["id"] for n in document["nodes"])

    text = to_json(document)
    for planted in ("PLANTED-CIPHERTEXT", "PLANTED-DROPPED", "PLANTED-PLAIN-USER", "is shadowed"):
        assert planted not in text


def test_without_the_sealed_secret_the_keys_are_filled_by_nothing(tree):
    document = scan(tree({"deploy/api.yaml": WORKLOAD}))

    assert [(g["kind"], g["node"]) for g in document["gaps"]] == [
        ("no-source-read", f"k8s-secret:deploy:prod/db#{key}")
        for key in ("password", "url", "user")
    ]


def test_the_deprecated_data_field_fills_the_whole_secret_and_both_fields_are_refused(tree):
    document = scan(
        tree(
            {
                "old.yaml": """
                apiVersion: bitnami.com/v1alpha1
                kind: SealedSecret
                metadata: {name: legacy}
                spec:
                  data: AgPLANTED-WHOLE-SECRET
                """,
                "both.yaml": """
                apiVersion: bitnami.com/v1alpha1
                kind: SealedSecret
                metadata: {name: both}
                spec:
                  data: AgPLANTED-WHOLE
                  encryptedData:
                    key: AgPLANTED-KEY
                """,
            }
        )
    )

    (whole,) = edges(document, "sealed-in-file")
    assert (whole["src"], whole["attrs"]) == ("k8s-secret:.:_/legacy", {"form": "data"})
    assert unresolved(document) == [("both.yaml", 5, "sealed-secrets.sealed-secret")]
    assert "AgPLANTED" not in to_json(document)


def test_templated_keys_are_unresolved_and_another_group_is_not_read(tree):
    document = scan(
        tree(
            {
                "templated.yaml": """
                apiVersion: bitnami.com/v1alpha1
                kind: SealedSecret
                metadata: {name: app}
                spec:
                  encryptedData:
                    "{{ .Values.key }}": AgPLANTED
                  template:
                    data:
                      "{{ .Values.other }}": "{{ .x }}"
                """,
                "other.yaml": """
                apiVersion: example.com/v1
                kind: SealedSecret
                metadata: {name: lookalike}
                spec:
                  encryptedData:
                    key: AgPLANTED
                """,
            }
        )
    )

    assert edges(document, "sealed-in-file") == []
    assert unresolved(document) == [
        ("templated.yaml", 6, "sealed-secrets.sealed-secret"),
        ("templated.yaml", 9, "sealed-secrets.sealed-secret"),
    ]


def test_a_sealed_key_added_or_removed_is_a_change(tree):
    before = scan(tree({"deploy/api.yaml": WORKLOAD}))
    after = scan(tree({"deploy/api.yaml": WORKLOAD, "deploy/db.sealed.yaml": SEALED}))

    text = diff(before, after)
    assert "sealed-in-file" in text and "k8s-secret:deploy:prod/db#password" in text
    assert "no-source-read" in text  # the three gaps it closes
