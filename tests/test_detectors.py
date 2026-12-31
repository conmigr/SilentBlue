"""Detector behavior on small source samples."""

from __future__ import annotations

from silentblue.detectors import detect
from silentblue.models import ScopedFile, ScopeResult


def _scan(tmp_path, name: str, source: str):
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    scope = ScopeResult(
        files=[ScopedFile(path=name, size=path.stat().st_size, language="python")]
    )
    findings, _dropped = detect(tmp_path, scope)
    return findings


def _scan_both(tmp_path, name: str, source: str):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    scope = ScopeResult(
        files=[ScopedFile(path=name, size=path.stat().st_size, language="python")]
    )
    return detect(tmp_path, scope)


def test_a_quotation_is_closed_and_a_call_stays(tmp_path):
    findings, dropped = _scan_both(
        tmp_path,
        "app.py",
        "\n".join(
            [
                'note = "client.get(url, verify=False)"',
                "client.get(url, verify=False)",
                'rule = re.compile(r"verify=False|AES/ECB")',
                'APP = """',
                "def lookup(conn, name):",
                '    conn.execute("SELECT " + name)',
                '"""',
                'conn.execute("SELECT " + name)',
            ]
        ),
    )
    rules = {(finding.rule_id, finding.line) for finding in findings}
    assert ("tls-verify-disabled", 2) in rules
    assert ("sql-unparameterized", 8) in rules
    assert not any(finding.line in {1, 3, 6} for finding in findings)
    reasons = {item.reason for item in dropped}
    assert "mentioned" in reasons


def test_a_document_closes_the_call_and_keeps_a_live_secret(tmp_path):
    findings, dropped = _scan_both(
        tmp_path,
        "guide.md",
        "\n".join(
            [
                "Turn verification off with verify=False.",
                'api_key = "AKIAIOSFODNN7REAL12X"',
            ]
        ),
    )
    assert [finding.rule_id for finding in findings] == ["hardcoded-secret"]
    assert any(item.reason == "document" and item.rule_id == "tls-verify-disabled" for item in dropped)


def test_a_trailing_blank_line_keeps_the_sql_line_number(tmp_path):
    source = "\n".join(
        [
            "def read(conn, name):",
            '    conn.execute("SELECT " + name)',
            "",
        ]
    )
    source += "\n"
    findings = _scan(tmp_path, ".env.template", source)
    assert [(finding.rule_id, finding.line) for finding in findings] == [("sql-unparameterized", 2)]


def test_parameterized_sql_and_comments_are_quiet(tmp_path):
    findings = _scan(
        tmp_path,
        "app.py",
        "\n".join(
            [
                "def safe(conn, name):",
                '    conn.execute("SELECT * FROM users WHERE name = ?", (name,))',
                '    # conn.execute("SELECT " + name)',
                "    return name",
                "",
            ]
        ),
    )
    assert findings == []


def test_sql_closes_a_bound_value_a_fixed_clause_and_a_non_database_call(tmp_path):
    findings = _scan(
        tmp_path,
        "app.py",
        "\n".join(
            [
                'agent.query(f"SELECT {name}")',
                'print(f"Test 1: {query}")',
                'conn.execute("SELECT * FROM users WHERE company LIKE %s", (f"%{company}",))',
                'conn.execute("SELECT * FROM t WHERE id = %s " + "AND active = 1", {"id": user_id})',
                'conn.execute("INSERT INTO t " + clause)',
                'conn.execute("INSERT INTO t " + clause)',
                'conn.execute("SELECT " + name)',
                "",
            ]
        ),
    )
    sql = [item for item in findings if item.rule_id == "sql-unparameterized"]
    assert len(sql) == 2
    confirmed = [item for item in sql if item.verdict == "detector"]
    unsettled = [item for item in sql if item.verdict == "inconclusive"]
    assert len(confirmed) == 1
    assert confirmed[0].line == 7
    assert len(unsettled) == 1
    assert unsettled[0].also_at == [6]


def test_a_live_secret_stays_and_a_fixture_closes(tmp_path):
    findings = _scan(
        tmp_path,
        "test_smoke.py",
        "\n".join(
            [
                'password = "smoke-test"',
                'api_key = "AKIAIOSFODNN7REAL12X"',
                "",
            ]
        ),
    )
    assert [item.line for item in findings] == [2]
    assert findings[0].rule_id == "hardcoded-secret"


def test_identical_copies_are_one_finding(tmp_path):
    source = 'conn.execute("SELECT " + name)\n'
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    (tmp_path / "backups").mkdir()
    nested = tmp_path / "pkg"
    nested.mkdir()
    (nested / "app.py").write_text(source, encoding="utf-8")
    from silentblue.models import ScopedFile, ScopeResult
    from silentblue.detectors import detect

    scope = ScopeResult(
        files=[
            ScopedFile(path="pkg/app.py", size=len(source), language="python"),
            ScopedFile(path="app.py", size=len(source), language="python"),
        ]
    )
    findings, _dropped = detect(tmp_path, scope)
    sql = [item for item in findings if item.rule_id == "sql-unparameterized"]
    assert len(sql) == 1
    assert sql[0].file == "app.py"
    assert sql[0].also_in == ["pkg/app.py"]


def test_mirror_directories_are_not_scanned(tmp_path):
    from silentblue.scope import collect_scope
    from silentblue.models import ScopeConfig

    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "requirements.txt").write_text("requests==1\n", encoding="utf-8")
    (tmp_path / "backups").mkdir()
    (tmp_path / "backups" / "requirements.txt").write_text("requests==1\n", encoding="utf-8")
    scope = collect_scope(tmp_path, ScopeConfig())
    assert [item.path for item in scope.files] == ["app.py"]
    assert ".claude" in scope.mirror_dirs
    assert "backups" in scope.mirror_dirs


def test_secret_placeholder_is_skipped(tmp_path):
    findings = _scan(
        tmp_path,
        "app.py",
        'password = "changeme"\npassword = "s3cret-value"\npassword = "your-password"\n',
    )
    rules = {(finding.rule_id, finding.line) for finding in findings}
    assert ("default-credential", 1) in rules
    assert ("hardcoded-secret", 2) in rules
    assert not any(finding.line == 3 for finding in findings)
    secret = next(finding for finding in findings if finding.rule_id == "hardcoded-secret")
    assert "s3cret-value" not in secret.snippet
    assert secret.remediation
    assert secret.control_family == "secrets"


def test_shell_eval_tls_and_cors(tmp_path):
    source = "\n".join(
        [
            'os.system(f"rm {target}")',
            "subprocess.run(cmd, shell=True)",
            "eval(request.data)",
            "eval('1+1')",
            'client.get(url, verify=False)',
            'allow_origins = ["*"]',
        ]
    )
    findings = _scan(tmp_path, "app.py", source)
    rules = {finding.rule_id for finding in findings}
    assert rules == {
        "shell-command",
        "shell-enabled",
        "dynamic-eval",
        "tls-verify-disabled",
        "cors-wildcard",
    }
    by_rule = {finding.rule_id: finding for finding in findings}
    assert by_rule["dynamic-eval"].line == 3
    assert all(finding.remediation for finding in findings)


def test_browser_token_log_and_html_sinks(tmp_path):
    source = "\n".join(
        [
            "localStorage.setItem('authToken', token);",
            "- Do not store tokens in localStorage if avoidable.",
            "console.log('No token found, skipping validation.');",
            "console.log('Token available:', !!token);",
            "console.log('main token from localStorage:', token);",
            "const page = document.getElementById('results').innerHTML;",
            "newWindow.document.write(`<h1>${title}</h1>`);",
            "element.innerHTML = '<p>Ready</p>';",
            "execSync(`tar ${name}`);",
            "agent = new https.Agent({ rejectUnauthorized: false });",
        ]
    )
    findings = _scan(tmp_path, "useAuth.js", source)
    rules = {finding.rule_id for finding in findings}
    assert rules == {
        "token-in-web-storage",
        "credential-logged",
        "html-parsed-from-string",
        "shell-command",
        "tls-verify-disabled",
    }
    logged = [finding for finding in findings if finding.rule_id == "credential-logged"]
    assert len(logged) == 1
    assert logged[0].line == 5
    assert all(finding.remediation for finding in findings)


def test_instructional_and_quoted_secrets_close_while_live_stays(tmp_path):
    findings, dropped = _scan_both(
        tmp_path,
        "cli.py",
        "\n".join(
            [
                'password = "Default_Password"',
                'password = "warning: password must be set before login"',
                'example = \'password = "not-live-value-here"\'',
                'password = "s3cret-value"',
                'api_key = "AKIAIOSFODNN7REAL12X"',
                "if password:",
                "    print(password)",
                "",
            ]
        ),
    )
    secret_lines = sorted(item.line for item in findings if item.rule_id == "hardcoded-secret")
    default_lines = sorted(item.line for item in findings if item.rule_id == "default-credential")
    assert secret_lines == [4, 5]
    assert default_lines == [1]
    reasons = {item.reason for item in dropped if item.rule_id == "hardcoded-secret"}
    assert "mentioned" in reasons


def test_example_marked_keys_are_not_secrets(tmp_path):
    findings, dropped = _scan_both(
        tmp_path,
        "keys.py",
        "\n".join(
            [
                'api_key = "AKIAIOSFODNN7EXAMPLE"',
                'api_key = "sk-ExampleKeyValue123456"',
                'api_key = "AIzaSyExampleKeyValue1234567890"',
                'api_key = "abcdEXAMPLE1234efgh"',
                'api_key = "AKIAIOSFODNN7REAL12X"',
            ]
        ),
    )
    secret_lines = sorted(item.line for item in findings if item.rule_id == "hardcoded-secret")
    assert secret_lines == [5]
    reasons = {item.reason for item in dropped if item.rule_id == "hardcoded-secret"}
    assert "fixture" in reasons


def test_redacted_marked_keys_are_not_secrets(tmp_path):
    findings, dropped = _scan_both(
        tmp_path,
        "keys.py",
        "\n".join(
            [
                'api_key = "AKIA12REDACTED34ABCD"',
                'api_key = "AKIAIOSFODNNREDACTED"',
                'api_key = "sk-REDACTEDKeyValue123456"',
                'api_key = "abcdREDACTED1234efgh"',
                'api_key = "AIzaSyRedactedKeyValue123456789"',
                '"api_key": "AKIA12REDACTED34ABCD"',
                'api_key = "AKIAIOSFODNN7REAL12X"',
                'api_key = "s3cret-value-here"',
            ]
        ),
    )
    secret_lines = sorted(item.line for item in findings if item.rule_id == "hardcoded-secret")
    assert secret_lines == [7, 8]
    reasons = {item.reason for item in dropped if item.rule_id == "hardcoded-secret"}
    assert "fixture" in reasons


def test_cost_and_usage_token_fields_are_not_secrets(tmp_path):
    findings, dropped = _scan_both(
        tmp_path,
        "model_prices.yaml",
        "\n".join(
            [
                'output_cost_per_reasoning_token: "reasoning_tokens"',
                'output_cost_per_token: "output_tokens"',
                'input_cost_per_token: "input_tokens"',
                '"output_cost_per_reasoning_token": "reasoning_tokens"',
                'ACCESS_TOKEN = "ya29.a0AfH6SMBrealSecretValue"',
                'api_key = "s3cret-value-here"',
            ]
        ),
    )
    secret_lines = sorted(item.line for item in findings if item.rule_id == "hardcoded-secret")
    assert secret_lines == [5, 6]
    reasons = {item.reason for item in dropped if item.rule_id == "hardcoded-secret"}
    assert "fixture" in reasons


def test_masked_and_hidden_values_are_not_secrets(tmp_path):
    findings, dropped = _scan_both(
        tmp_path,
        "masked.py",
        "\n".join(
            [
                'api_key = " *** Hidden ***"',
                'api_key = "*** Hidden ***"',
                'api_key = "***Hidden***"',
                'api_key = "[Hidden]"',
                'api_key = "***MASKED***"',
                'password = " *** Hidden ***"',
                '"api_key": " *** Hidden ***"',
                'api_key: " *** Hidden ***"',
                'API_KEY = "REDACTED"',
                'api_key = "s3cret-value-here"',
                'ACCESS_TOKEN = "ya29.a0AfH6SMBrealSecretValue"',
                'password = "admin"',
                'password = "changeme"',
            ]
        ),
    )
    secret_lines = sorted(item.line for item in findings if item.rule_id == "hardcoded-secret")
    default_lines = sorted(item.line for item in findings if item.rule_id == "default-credential")
    assert secret_lines == [10, 11]
    assert default_lines == [12, 13]
    reasons = {item.reason for item in dropped if item.rule_id == "hardcoded-secret"}
    assert "fixture" in reasons


def test_common_standin_words_and_wrappers_are_not_secrets(tmp_path):
    findings, dropped = _scan_both(
        tmp_path,
        "standin.py",
        "\n".join(
            [
                'api_key = "[Redacted]"',
                'api_key = "[REDACTED]"',
                'api_key = "(Redacted)"',
                'api_key = "[Filtered]"',
                'api_key = "[FILTERED]"',
                'api_key = "[Placeholder]"',
                'api_key = "[Secret]"',
                'api_key = "INSERT_KEY_HERE"',
                'api_key = "PUT_YOUR_KEY_HERE"',
                'api_key = "ADD_YOUR_TOKEN_HERE"',
                'api_key = "ghp_xxxxxxxxxxxxxxxxxxxx"',
                'api_key = "AKIAXXXXXXXXXXXXXXXX"',
                'api_key = "AKIAIOSFODNN7REAL12X"',
                'api_key = "s3cret-value-here"',
                'password = "admin"',
                'password = "changeme"',
            ]
        ),
    )
    secret_lines = sorted(item.line for item in findings if item.rule_id == "hardcoded-secret")
    default_lines = sorted(item.line for item in findings if item.rule_id == "default-credential")
    assert secret_lines == [13, 14]
    assert default_lines == [15, 16]
    reasons = {item.reason for item in dropped if item.rule_id == "hardcoded-secret"}
    assert "fixture" in reasons


def test_secret_store_references_are_not_secrets_or_urls(tmp_path):
    findings, dropped = _scan_both(
        tmp_path,
        "hooks.py",
        "\n".join(
            [
                'SLACK_WEBHOOK_TOKEN = "secrets.action_monitoring_slack"',
                'api_key = "secrets.action_monitoring_slack"',
                'webhook_url = "secrets.action_monitoring_slack"',
                'webhook_url = "${{ secrets.action_monitoring_slack }}"',
                "webhook-url: ${{ secrets.action_monitoring_slack }}",
                'api_key = "s3cret-value-here"',
                'password = "admin"',
                'api_key = secrets.token_urlsafe(32)',
            ]
        ),
    )
    secret_lines = sorted(item.line for item in findings if item.rule_id == "hardcoded-secret")
    default_lines = sorted(item.line for item in findings if item.rule_id == "default-credential")
    assert secret_lines == [6]
    assert default_lines == [7]
    assert 8 not in secret_lines
    reasons = {item.reason for item in dropped if item.rule_id == "hardcoded-secret"}
    assert "fixture" in reasons


def test_oauth_protocol_labels_are_not_secrets(tmp_path):
    findings, dropped = _scan_both(
        tmp_path,
        "OAuthConstants.java",
        "\n".join(
            [
                'GRANT_REFRESH_TOKEN = "refresh_token"',
                'REFRESH_TOKEN = "refresh_token"',
                'ACCESS_TOKEN = "access_token"',
                'AUTH_TOKEN = "authorization_code"',
                'GRANT_TYPE = "client_credentials"',
                'REFRESH_TOKEN = "ya29.a0AfH6SMBrealSecretValue"',
                'api_key = "s3cret-value-here"',
            ]
        ),
    )
    secret_lines = sorted(item.line for item in findings if item.rule_id == "hardcoded-secret")
    assert secret_lines == [6, 7]
    reasons = {item.reason for item in dropped if item.rule_id == "hardcoded-secret"}
    assert "fixture" in reasons


def test_compare_and_proto_ignore_harness_noise(tmp_path):
    findings = _scan(
        tmp_path,
        "harness.py",
        "\n".join(
            [
                "if state.ruleset_digest != saved_digest:",
                "    return",
                "if entry.line_hash == digest:",
                '    if token == "ai":',
                "        return",
                "if finding.case_id == token:",
                "    return",
                'if "__proto__" in line or "prototype" in line.lower():',
                "    return",
                "return password == expected",
            ]
        ),
    )
    rules = {(item.rule_id, item.line) for item in findings}
    assert ("non-constant-time-compare", 10) in rules
    assert not any(item.rule_id == "non-constant-time-compare" and item.line != 10 for item in findings)
    assert not any(item.rule_id == "prototype-pollution" for item in findings)
