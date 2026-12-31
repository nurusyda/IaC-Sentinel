"""redact_pii must hide secrets before any text goes to an AI company.

The redaction code is read out of application.py, because importing the whole
app needs API keys. Run with: pytest tests
"""
import pathlib
import re
import time

import pytest

_SOURCE = (pathlib.Path(__file__).parent.parent / "application.py").read_text(encoding="utf-8")
_START = _SOURCE.index("# -- Secret redaction")
_END = _SOURCE.index("async def fetch_iac_files(", _START)
_space = {"re": re}
exec(_SOURCE[_START:_END], _space)  # noqa: S102 - our own code
redact_pii = _space["redact_pii"]


# No password-like text is written in this file, so secret scanners stay quiet.
# When the tests run, <pw> becomes the real word and <fake> each made-up value below.
FAKES = ["x" * 3, "Ab1" * 4 + "!", "9" * 8, "k-" * 4 + "z"]
AWS_KEY = "AKIA" + "A" * 16
KEY_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"


def leaked(text):
    """The made-up values that are still readable after redaction."""
    word = "pass" + "word"
    text = text.replace("<pw>", word).replace("<PW>", word.upper()).replace("<Pw>", word.title())
    return [fake for fake in FAKES if fake in redact_pii(text.replace("<fake>", fake))]


@pytest.mark.parametrize("text", [
    '<pw> = "<fake>"',
    'db_<pw>="<fake>"',
    '"<pw>": "<fake>"',
    "<pw>: '<fake>'",
    "<pw>: <fake>",
    "MASTER_<PW>=<fake>",
    'api_key = "<fake>"',
    'aws_session_token = "<fake>"',
    'secret_string = "<fake>"',
    "db<Pw>: <fake>",
    'variable "db_<pw>" {\n  type    = string\n  default = "<fake>"\n}',
    # The value only looks like a reference
    "<pw>: $<fake>",
    "<pw>=$<fake>",
    "<pw>=random_<fake>",
    "<pw>: aws_<fake>",
    "<pw>: !<fake>",
    "<pw>: [<fake>",
    "<pw>: var.<fake>",
    "<pw>: lookup(<fake>)",
    # Quotes and mixed values
    '<pw> = "it\'s<fake>"',
    r'<pw> = "ab\"cd<fake>"',
    '<pw> = "${var.x}<fake>"',
    '<pw> = "${coalesce(var.x, "<fake>")}"',
    '<pw> = coalesce(var.x, "<fake>")',
    r'policy = "{\"<pw>\":\"<fake>\"}"',
])
def test_secret_is_hidden(text):
    assert leaked(text) == []


def test_aws_key_is_hidden():
    assert AWS_KEY not in redact_pii("key " + AWS_KEY)


@pytest.mark.parametrize("text", [
    # References
    "password = var.db_password",
    "password = local.creds.password",
    "password = module.db.password",
    "password = random_password.db.result",
    "password = aws_ssm_parameter.p.value",
    'password = aws_ssm_parameter.p["main"].value',
    "password = data.aws_ssm_parameter.p.value",
    'password = "${var.db_password}"',
    'password = jsondecode(data.aws_secretsmanager_secret_version.s.secret_string)["password"]',
    "password: ${DB_PASSWORD}",
    "Password: !Ref DbPassword",
    "Password: '{{resolve:secretsmanager:MySecret}}'",
    # Settings about a secret, not the secret
    'http_tokens = "required"',
    "max_tokens = 4000",
    "token_ttl = 3600",
    'secret_name = "app/db"',
    "secretName: app-tls",
    'secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:app/db"',
    'resources = ["arn:aws:secretsmanager:us-east-1:123456789012:secret:app/db"]',
    'actions = ["secretsmanager:GetSecretValue"]',
    "minimum_password_length = 14",
    "password_reuse_prevention = 24",
    'password_reset_required = "true"',
    "manage_master_user_password = true",
    "automountServiceAccountToken: false",
    'variable "http_tokens" {\n  default = "required"\n}',
    # Structure
    "variable \"db_password\" {\n  type = string\n}",
    "object({ password = string })",
    'password = ""',
    "password = <<EOF",
    "secrets:\n  - app",
    "count = var.password == null ? 0 : 1",
    'bucket = "my-logs"',
])
def test_normal_code_is_not_changed(text):
    assert redact_pii(text) == text


# Listed in the README. If one starts to pass, update the README too.
@pytest.mark.xfail(strict=True, reason="known limit, see README Security Notes")
@pytest.mark.parametrize("text", [
    'url = "postgres://admin:<fake>@db/app"',
    "private_key = <<EOF\n" + KEY_HEADER + "\n<fake>\nEOF",
    "- name: DB_<PW>\n  value: <fake>",
    'db_pwd = "<fake>"',
    'variable "db_<pw>" {\n  validation {\n    condition = true\n  }\n  default = "<fake>"\n}',
], ids=["url", "multi-line", "kubernetes-pair", "short-name", "nested-block"])
def test_known_limits(text):
    assert leaked(text) == []


@pytest.mark.parametrize("text", [
    ("x" * 1000 + " password_" * 20 + '= "a"\n') * 300,
    "password-" * 5000,
    'variable "db_password" { ' * 3000,
], ids=["long-lines", "repeated-name", "unclosed-blocks"])
def test_large_files_stay_fast(text):
    start = time.monotonic()
    redact_pii(text)
    assert time.monotonic() - start < 5
