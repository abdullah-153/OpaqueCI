import re
from typing import List, Dict, Any

# Simple regex definitions for common secrets
SECRET_PATTERNS = {
    "AWS Access Key": r"([^A-Z0-9]|^)(AKIA[A-Z0-9]{16})([^A-Z0-9]|$)",
    "AWS Secret Key": r"([^A-Za-z0-9/+=]|^)([A-Za-z0-9/+=]{40})([^A-Za-z0-9/+=]|$)",
    "GitHub Personal Access Token": r"([^a-zA-Z0-9]|^)(ghp_[a-zA-Z0-9]{36})([^a-zA-Z0-9]|$)",
    "GitHub OAuth Access Token": r"([^a-zA-Z0-9]|^)(gho_[a-zA-Z0-9]{36})([^a-zA-Z0-9]|$)",
    "Generic Password / Secret": r"(?i)(password|secret|passwd|api_key|apikey|private_key|token)\s*[:=]\s*['\"]([a-zA-Z0-9_\-\.\@\/]{8,64})['\"]",
    "Private Key": r"-----BEGIN (?:\w+\s+)?PRIVATE KEY-----",
    "Slack Webhook URL": r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/([a-zA-Z0-9]+)",
    "Google API Key": r"AIzaSy[A-Za-z0-9_\-]{33}"
}

def scan_diff_for_secrets(diff_text: str) -> List[Dict[str, Any]]:
    """
    Parses a unified diff and scans added lines (+) for credentials.
    """
    findings = []
    
    current_file = "unknown"
    current_line = 0
    
    # Simple parse of unified diff to track files and line numbers
    # Line starting with '+++ b/path/to/file' tells us the filename
    # Line starting with '@@ -l,s +l,s @@' gives line numbers
    for line in diff_text.split("\n"):
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            continue
        elif line.startswith("@@"):
            # Try to extract the added line start
            # Format: @@ -1,4 +1,5 @@
            match = re.search(r"\+(\d+)", line)
            if match:
                current_line = int(match.group(1)) - 1
            continue
        
        # In diff, added lines start with '+' but not '+++'
        if line.startswith("+") and not line.startswith("+++"):
            current_line += 1
            content = line[1:].strip()
            
            # Scan the content line
            for label, pattern in SECRET_PATTERNS.items():
                # Avoid catching template tags or environment variables e.g. {{ SECRET_KEY }} or ENV_VAR
                if label == "Generic Password / Secret":
                    # Check if value matches but ignore placeholders like 'your-password' or 'true'/'false'
                    match = re.search(pattern, line[1:])
                    if match:
                        secret_val = match.group(2)
                        if any(placeholder in secret_val.lower() for placeholder in ["placeholder", "example", "your-", "my-", "test", "dummy"]):
                            continue
                        if secret_val.lower() in ["true", "false", "null", "none"]:
                            continue
                        findings.append({
                            "file": current_file,
                            "line": current_line,
                            "severity": "CRITICAL",
                            "category": "Hardcoded Secret",
                            "description": f"Potential {label} detected in code: '{match.group(1)} = ****'",
                            "suggestion": "Remove this credential. Use environment variables or a local secure credential store."
                        })
                else:
                    match = re.search(pattern, line[1:])
                    if match:
                        findings.append({
                            "file": current_file,
                            "line": current_line,
                            "severity": "CRITICAL",
                            "category": "Hardcoded Secret",
                            "description": f"Potential {label} detected.",
                            "suggestion": "Remove this credential immediately. If active, rotate it immediately."
                        })
        elif not line.startswith("-") and not line.startswith("+++") and not line.startswith("---"):
            # Context line, increment line counter
            current_line += 1

    return findings
