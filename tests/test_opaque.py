import pytest
import hmac
import hashlib
import json
from datetime import datetime

from opaque_ci.rag.parser import parse_markdown_guidelines
from opaque_ci.scanner.secret_scanner import scan_diff_for_secrets
from opaque_ci.inference.llm_client import parse_llm_json
from opaque_ci.server.app import verify_github_signature

def test_markdown_parsing():
    content = """---
category: Security
---
# SQL Injection rules
Avoid interpolating dynamic inputs in SQL strings.

## Disallow Dynamic Selects
Always use database query parameters to bind variables.
"""
    chunks = parse_markdown_guidelines(content, "sql_rules.md")
    
    assert len(chunks) == 2
    assert chunks[0]["category"] == "Security"
    assert "SQL Injection rules" in chunks[0]["title"]
    assert chunks[1]["title"] == "Disallow Dynamic Selects"
    assert "Disallow Dynamic Selects" in chunks[1]["content"]

def test_secret_scanner():
    diff_text = """+++ b/src/config.py
@@ -1,4 +1,5 @@
 import os
+AWS_ACCESS_KEY = "AKIA1234567890123456"
+DB_PASSWORD = "supersecretpassword"
-OLD_TOKEN = ""
"""
    findings = scan_diff_for_secrets(diff_text)
    
    assert len(findings) == 2
    # Verify we caught the AWS Key
    categories = [f["category"] for f in findings]
    assert "Hardcoded Secret" in categories
    
    aws_finding = next(f for f in findings if "AWS Access Key" in f["description"])
    assert aws_finding["line"] == 2
    assert aws_finding["file"] == "src/config.py"
    
    passwd_finding = next(f for f in findings if "Generic Password" in f["description"])
    assert passwd_finding["line"] == 3

def test_llm_json_parsing():
    raw_text = """
    Here is the analysis findings:
    ```json
    [
      {
        "file": "db.py",
        "line": 12,
        "severity": "CRITICAL",
        "category": "SQL Injection",
        "description": "Raw string query interpolation detected.",
        "suggestion": "cursor.execute('select * from users where id = %s', (uid,))"
      }
    ]
    ```
    I hope this helps.
    """
    
    parsed = parse_llm_json(raw_text)
    assert len(parsed) == 1
    assert parsed[0]["file"] == "db.py"
    assert parsed[0]["severity"] == "CRITICAL"

def test_signature_verification():
    # Setup test env variable
    import os
    os.environ["OPAQUE_CI_WEBHOOK_SECRET"] = "my-test-secret"
    from opaque_ci import db
    db.init_db()  # Create SQLite tables first!
    db.set_setting("webhook_secret", "my-test-secret")
    
    payload = b'{"ref": "refs/heads/main"}'
    sig = hmac.new(b"my-test-secret", payload, hashlib.sha256).hexdigest()
    sig_header = f"sha256={sig}"
    
    assert verify_github_signature(payload, sig_header) is True
    assert verify_github_signature(payload, "sha256=invalid") is False
