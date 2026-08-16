"""Secret redaction tests.

Nothing sensitive may reach the model, the transcript, or the audit log. The bar
is: given a real `kubectl get secret -o yaml`, no original secret value survives.
"""

from __future__ import annotations

import base64

from agent.redact import PLACEHOLDER, scrub

SECRET_YAML = """\
apiVersion: v1
kind: Secret
metadata:
  name: db-creds
  namespace: chaos
type: Opaque
data:
  password: c3VwZXItc2VjcmV0LXBhc3N3b3Jk
  username: YWRtaW4=
"""


def test_yaml_secret_data_values_are_redacted():
    out = scrub(SECRET_YAML)
    assert "c3VwZXItc2VjcmV0LXBhc3N3b3Jk" not in out
    assert "YWRtaW4=" not in out
    assert PLACEHOLDER in out


def test_redaction_preserves_structure_and_keys():
    """The model still needs to see WHICH keys exist to diagnose a wrong keyRef."""
    out = scrub(SECRET_YAML)
    assert "password:" in out
    assert "username:" in out
    assert "kind: Secret" in out
    assert "name: db-creds" in out


def test_decoded_secret_values_do_not_survive():
    decoded = base64.b64decode("c3VwZXItc2VjcmV0LXBhc3N3b3Jk").decode()
    assert decoded not in scrub(SECRET_YAML)


def test_string_data_is_redacted():
    text = "stringData:\n  api-key: hunter2-in-the-clear\n"
    out = scrub(text)
    assert "hunter2-in-the-clear" not in out


def test_json_secret_data_is_redacted():
    text = '{"kind":"Secret","data":{"token":"c2VjcmV0dmFsdWU="}}'
    out = scrub(text)
    assert "c2VjcmV0dmFsdWU=" not in out


def test_authorization_header_is_redacted():
    out = scrub("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature")
    assert "eyJhbGciOiJIUzI1NiJ9.payload.signature" not in out


def test_anthropic_style_key_is_redacted():
    out = scrub("env: ANTHROPIC_API_KEY=sk-ant-api03-AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH")
    assert "AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH" not in out


def test_jwt_is_redacted():
    jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        ".dBjftJeZ4CVPmB92K27uhbUJU1p1r"
    )
    assert jwt not in scrub(f"token: {jwt}")


def test_ordinary_output_is_untouched():
    """Over-redaction destroys diagnosis. Normal kubectl output must survive intact."""
    text = (
        "NAME                   READY   STATUS             RESTARTS   AGE\n"
        "web-6d4b9c7f8d-x2vlq   0/1     CrashLoopBackOff   5          3m12s\n"
    )
    assert scrub(text) == text


def test_configmap_data_is_not_redacted():
    """ConfigMaps are not secrets — redacting them would hide the actual bug."""
    text = "kind: ConfigMap\ndata:\n  LOG_LEVEL: debug\n  UPSTREAM: http://api:8080\n"
    assert scrub(text) == text


def test_empty_and_none_safe():
    assert scrub("") == ""
    assert scrub(None) == ""  # type: ignore[arg-type]


# ==========================================================================
# Regressions from the adversarial review. Each block below is a verified leak
# in the first line-based implementation.
# ==========================================================================


# --- R2: `-o json` leaked the whole Secret via last-applied-configuration ---


def test_last_applied_configuration_annotation_is_redacted_in_json():
    text = (
        '{"apiVersion":"v1","data":{"password":"c3VwZXItc2VjcmV0"},"kind":"Secret",'
        '"metadata":{"annotations":{"kubectl.kubernetes.io/last-applied-configuration":'
        '"{\\"apiVersion\\":\\"v1\\",\\"data\\":{\\"password\\":\\"c3VwZXItc2VjcmV0\\"},'
        '\\"kind\\":\\"Secret\\"}\\n"}}}'
    )
    assert "c3VwZXItc2VjcmV0" not in scrub(text)


def test_last_applied_configuration_annotation_is_redacted_in_yaml():
    text = (
        "apiVersion: v1\nkind: Secret\nmetadata:\n  annotations:\n"
        "    kubectl.kubernetes.io/last-applied-configuration: |\n"
        '      {"data":{"pw":"c3VwZXItc2VjcmV0"},"kind":"Secret"}\n'
        "data:\n  pw: c3VwZXItc2VjcmV0\n"
    )
    assert "c3VwZXItc2VjcmV0" not in scrub(text)


# --- R3a: a block scalar exited the data block and leaked the rest ---


def test_block_scalar_value_is_redacted():
    text = (
        "kind: Secret\nstringData:\n  tls.key: |\n"
        "    -----BEGIN RSA PRIVATE KEY-----\n"
        "    MIIEowIBAAKCAQEAx7VwSUPERSECRETKEYMATERIAL\n"
        "    -----END RSA PRIVATE KEY-----\n"
        "  password: plaintextpw\n"
    )
    out = scrub(text)
    assert "SUPERSECRETKEYMATERIAL" not in out
    assert "plaintextpw" not in out


# --- R3b: a quoted key broke the entry regex and unmasked the whole block ---


def test_quoted_and_numeric_keys_are_redacted():
    text = 'kind: Secret\ndata:\n  "9999": c2VjcmV0LW51bWVyaWM=\n  zzz: c2Vjb25k\n'
    out = scrub(text)
    assert "c2VjcmV0LW51bWVyaWM=" not in out
    assert "c2Vjb25k" not in out


def test_yaml_bool_like_key_is_redacted():
    text = 'kind: Secret\ndata:\n  "no": c2VjcmV0LWJvb2w=\n  other: c2Vjb25k\n'
    assert "c2VjcmV0LWJvb2w=" not in scrub(text)


# --- R4: flow mappings were invisible to a line-based redactor ---


def test_yaml_flow_mapping_is_redacted():
    text = "kind: Secret\ndata: {pw: c3VwZXItZmxvdw==, user: YWRtaW4=}\n"
    out = scrub(text)
    assert "c3VwZXItZmxvdw==" not in out
    assert "YWRtaW4=" not in out


def test_json_value_containing_braces_is_redacted():
    text = '{"kind":"Secret","stringData":{"cfg":"{\\"a\\":1}","pw":"plaintextpw"}}'
    assert "plaintextpw" not in scrub(text)


# --- R5: `- data:` as a list item's first key was missed ---


def test_secret_inside_a_list_is_redacted():
    text = (
        "apiVersion: v1\nkind: List\nitems:\n"
        "- apiVersion: v1\n  data:\n    password: c3VwZXItc2VjcmV0\n  kind: Secret\n"
        "  metadata:\n    name: a\n"
        "- apiVersion: v1\n  data:\n    token: dG9wLXNlY3JldA==\n  kind: Secret\n"
        "  metadata:\n    name: b\n"
    )
    out = scrub(text)
    assert "c3VwZXItc2VjcmV0" not in out
    assert "dG9wLXNlY3JldA==" not in out


# --- Over-redaction must not regress ---


def test_configmap_inside_a_list_is_preserved():
    text = (
        "apiVersion: v1\nkind: List\nitems:\n"
        "- apiVersion: v1\n  data:\n    LOG_LEVEL: debug\n  kind: ConfigMap\n"
        "  metadata:\n    name: app\n"
    )
    assert "debug" in scrub(text)
