import requests
import json
import re
from typing import List, Dict, Any
from opaque_ci import db

def parse_llm_json(raw_text: str) -> List[Dict[str, Any]]:
    """
    Cleans up LLM output (removes markdown fences, whitespace) and parses JSON.
    """
    # Remove markdown code fences
    cleaned = raw_text.strip()
    
    # Try to find json block inside markdown fences
    json_block_match = re.search(r"```(?:json)?\s*(.*?)\s*```", cleaned, re.DOTALL)
    if json_block_match:
        cleaned = json_block_match.group(1).strip()
        
    # If starting with [ or {, try parsing it
    try:
        data = json.loads(cleaned)
        if isinstance(data, dict):
            # Sometimes LLM wraps in a key e.g. "findings" or "issues"
            for key in ["findings", "issues", "results"]:
                if key in data and isinstance(data[key], list):
                    return data[key]
            return [data]
        elif isinstance(data, list):
            return data
    except json.JSONDecodeError:
        # Simple extraction backup: find first [ and last ]
        try:
            start_idx = cleaned.find("[")
            end_idx = cleaned.rfind("]")
            if start_idx != -1 and end_idx != -1:
                return json.loads(cleaned[start_idx:end_idx+1])
        except Exception:
            pass
            
    print(f"Failed to parse JSON from raw LLM output: {raw_text[:200]}...")
    return []

def run_local_code_review(
    diff_text: str,
    retrieved_rules: List[Dict[str, Any]],
    file_contexts: Dict[str, str] = None
) -> List[Dict[str, Any]]:
    """
    Formulates a security prompt and queries the selected LLM provider (Ollama, OpenAI, Anthropic, Gemini, OpenRouter, or Custom).
    """
    llm_provider = db.get_setting("llm_provider", "ollama")
    llm_model = db.get_setting("llm_model", "qwen2.5-coder:7b")
    api_key = db.get_setting("llm_api_key", "")
    api_url = db.get_setting("llm_api_url", "")
    ollama_host = db.get_setting("ollama_host", "http://localhost:11434")

    # 1. Format rules context
    rules_context = ""
    for idx, rule in enumerate(retrieved_rules):
        rules_context += f"Rule {idx+1} [{rule['title']} - Category: {rule['category']}]:\n{rule['content']}\n\n"
        
    if not rules_context:
        rules_context = "No specific custom coding rules matched for this diff. Apply standard OWASP Top 10 guidelines and clean code practices."

    # 2. Format file context expansion (if any)
    context_str = ""
    if file_contexts:
        context_str = "### Code Context (Surrounding functions/classes for lines modified):\n"
        for path, code in file_contexts.items():
            context_str += f"File: {path}\n```\n{code}\n```\n\n"

    # 3. System Prompt
    system_prompt = """You are "OpaqueCI", a Senior Security and Architecture Code Reviewer running in a high-security environment.
Your task is to analyze the Git pull request diff and identify security vulnerabilities, secrets exposure, memory leaks, performance bottlenecks, or violations of corporate coding standards.

You MUST follow these rules:
1. Review the provided Diff and Enclosing Code Context.
2. Evaluate the changes against the custom Coding Rules provided below.
3. Classify findings into severities:
   - CRITICAL: Severe security vulnerabilities (e.g. injection, open credentials, memory leaks, RCE).
   - WARNING: Architectural issues, bad practices, unsafe operations.
   - OPTIMIZATION: Code quality, style inconsistencies, efficiency improvements.
4. Do not flag minor style changes unless they violate a specific rule.
5. Keep descriptions actionable and direct.
6. Provide a 'suggestion' code snippet when possible.

You MUST respond ONLY with a valid JSON array of objects. Do not write introductory or concluding text. Use the following schema:
[
  {
    "file": "path/to/file.py",
    "line": 42,
    "severity": "CRITICAL | WARNING | OPTIMIZATION",
    "category": "SQL Injection | Insecure Direct Object Reference | Hardcoded Secret | Code Style",
    "description": "Detailed explanation of the issue.",
    "suggestion": "Optional suggestion code replacement (e.g. using parameter binding)."
  }
]"""

    user_content = f"""### Custom Coding Rules:
{rules_context}

{context_str}

### Pull Request Diff to Review:
```diff
{diff_text}
```

Identify any violations and return a JSON list of findings matching the schema."""

    try:
        if llm_provider == "ollama":
            # Call Ollama API
            payload = {
                "model": llm_model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content}
                ],
                "options": {
                    "temperature": 0.1,
                },
                "stream": False,
                "format": "json"
            }
            url = f"{ollama_host.rstrip('/')}/api/chat"
            response = requests.post(url, json=payload, timeout=120)
            response.raise_for_status()
            res_data = response.json()
            raw_output = res_data.get("message", {}).get("content", "")
            
        elif llm_provider == "openai":
            url = api_url or "https://api.openai.com/v1/chat/completions"
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json"
            }
            payload = {
                "model": llm_model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content}
                ],
                "temperature": 0.1,
                "response_format": {"type": "json_object"}
            }
            response = requests.post(url, json=payload, headers=headers, timeout=120)
            response.raise_for_status()
            res_data = response.json()
            raw_output = res_data["choices"][0]["message"]["content"]
            
        elif llm_provider == "anthropic":
            url = api_url or "https://api.anthropic.com/v1/messages"
            headers = {
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json"
            }
            payload = {
                "model": llm_model,
                "system": system_prompt,
                "messages": [
                    {"role": "user", "content": user_content}
                ],
                "max_tokens": 4096,
                "temperature": 0.1
            }
            response = requests.post(url, json=payload, headers=headers, timeout=120)
            response.raise_for_status()
            res_data = response.json()
            raw_output = res_data["content"][0]["text"]
            
        elif llm_provider == "gemini":
            model_name = llm_model or "gemini-1.5-pro"
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={api_key}"
            headers = {
                "Content-Type": "application/json"
            }
            payload = {
                "contents": [
                    {
                        "role": "user",
                        "parts": [{"text": user_content}]
                    }
                ],
                "systemInstruction": {
                    "parts": [{"text": system_prompt}]
                },
                "generationConfig": {
                    "temperature": 0.1,
                    "responseMimeType": "application/json"
                }
            }
            response = requests.post(url, json=payload, headers=headers, timeout=120)
            response.raise_for_status()
            res_data = response.json()
            raw_output = res_data["candidates"][0]["content"]["parts"][0]["text"]
            
        elif llm_provider == "openrouter":
            url = api_url or "https://openrouter.ai/api/v1/chat/completions"
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://opaque.ci",
                "X-Title": "OpaqueCI"
            }
            payload = {
                "model": llm_model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content}
                ],
                "temperature": 0.1
            }
            response = requests.post(url, json=payload, headers=headers, timeout=120)
            response.raise_for_status()
            res_data = response.json()
            raw_output = res_data["choices"][0]["message"]["content"]
            
        elif llm_provider == "custom":
            headers = {
                "Content-Type": "application/json"
            }
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            payload = {
                "model": llm_model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content}
                ],
                "temperature": 0.1
            }
            response = requests.post(api_url, json=payload, headers=headers, timeout=120)
            response.raise_for_status()
            res_data = response.json()
            raw_output = res_data["choices"][0]["message"]["content"]
            
        else:
            raise ValueError(f"Unknown LLM provider: {llm_provider}")
            
        return parse_llm_json(raw_output)
        
    except Exception as e:
        print(f"Error querying LLM ({llm_provider}): {e}")
        return [{
            "file": "System",
            "line": 0,
            "severity": "CRITICAL",
            "category": "Inference Error",
            "description": f"Failed to run code review using LLM Provider '{llm_provider}': {str(e)}",
            "suggestion": "Check your API connection, configuration tokens, endpoint urls, and status in Settings."
        }]
