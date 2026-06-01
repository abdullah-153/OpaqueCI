import time
import json
import traceback
from typing import List, Dict, Any
from sqlmodel import Session
from datetime import datetime
import requests

from opaque_ci import db
from opaque_ci.db import RunLog, RuleDocument
from opaque_ci.rag.vector_store import LanceDBStore
from opaque_ci.scanner.secret_scanner import scan_diff_for_secrets
from opaque_ci.scanner.ast_parser import get_code_context
from opaque_ci.inference.llm_client import run_local_code_review
from opaque_ci.inference.git_client import post_pr_review

def fetch_file_contents_from_git(repo_full_name: str, file_path: str, ref: str) -> str:
    """
    Attempts to fetch full file content from GitHub/GitLab API.
    """
    token = db.get_setting("git_token")
    provider = db.get_setting("git_provider", "github")
    api_url = db.get_setting("git_api_url")
    
    if not token:
        return ""
        
    try:
        if provider == "github":
            # GET /repos/{owner}/{repo}/contents/{path}?ref={ref}
            url = f"{api_url.rstrip('/')}/repos/{repo_full_name}/contents/{file_path}"
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github.raw+json"
            }
            params = {"ref": ref}
            resp = requests.get(url, headers=headers, params=params, timeout=10)
            if resp.status_code == 200:
                return resp.text
        elif provider == "gitlab":
            # GET /projects/:id/repository/files/:file_path/raw?ref={ref}
            # Note: file_path must be URL-encoded
            import urllib.parse
            encoded_path = urllib.parse.quote(file_path, safe='')
            url = f"{api_url.rstrip('/')}/projects/{urllib.parse.quote(repo_full_name, safe='')}/repository/files/{encoded_path}/raw"
            headers = {"PRIVATE-TOKEN": token}
            params = {"ref": ref}
            resp = requests.get(url, headers=headers, params=params, timeout=10)
            if resp.status_code == 200:
                return resp.text
    except Exception as e:
        print(f"Error fetching file content from git: {e}")
    return ""

def process_code_review(
    repo_name: str,
    pr_number: int,
    commit_sha: str,
    action: str,
    diff_text: str
) -> Dict[str, Any]:
    """
    Main review execution pipeline.
    Runs scanning, retrieval, local LLM evaluation, database saving, and posts comments.
    """
    start_time = time.time()
    rag_latency = 0.0
    inference_latency = 0.0
    
    # Initialize run log in SQLite
    run_log = RunLog(
        repo_name=repo_name,
        pr_number=pr_number,
        commit_sha=commit_sha,
        action=action,
        status="PENDING"
    )
    
    # Save run log
    with Session(db.engine) as session:
        session.add(run_log)
        session.commit()
        session.refresh(run_log)
        
    try:
        # --- Stage 1: Static Pre-Scanning ---
        run_log.status = "SCANNING"
        with Session(db.engine) as session:
            session.add(run_log)
            session.commit()
            
        static_findings = scan_diff_for_secrets(diff_text)
        
        # --- Stage 2: RAG Context Retrieval ---
        run_log.status = "RETRIEVING"
        with Session(db.engine) as session:
            session.add(run_log)
            session.commit()
            
        rag_start = time.time()
        
        # Query guidelines table based on modified file extensions and key changes
        # Extract files modified from the diff
        changed_files = set()
        for line in diff_text.splitlines():
            if line.startswith("+++ b/"):
                changed_files.add(line[6:].strip())
                
        # Build search queries based on keywords in diff
        # Simple extraction of keywords
        keywords = ["secret", "password", "sql", "inject", "auth", "encrypt", "crypto", "cors", "jwt", "session", "cache", "unsafe"]
        diff_lower = diff_text.lower()
        matched_keywords = [kw for kw in keywords if kw in diff_lower]
        
        # Search LanceDB store
        lancedb_store = LanceDBStore()
        retrieved_rules = []
        rules_triggered_titles = []
        
        # Always search general security if keywords present, or search specifically
        search_query = " ".join(matched_keywords) + " " + " ".join(list(changed_files)[:3])
        search_query = search_query.strip()
        
        if search_query:
            results = lancedb_store.search_relevant_guidelines(search_query, limit=5)
            # Remove duplicates
            seen = set()
            for r in results:
                if r["id"] not in seen:
                    seen.add(r["id"])
                    retrieved_rules.append(r)
                    rules_triggered_titles.append(f"{r['title']} ({r['filename']})")
                    
        rag_latency = (time.time() - rag_start) * 1000
        
        # --- Stage 3: AST Context Expansion ---
        file_contexts = {}
        # For small diffs, pull full files from Git Provider to provide Tree-Sitter context
        # Only pull if total changed files <= 5 to avoid heavy API rate-limiting
        if len(changed_files) <= 5:
            # Parse diff for changed line numbers per file
            changed_lines = {}
            current_file = None
            current_line = 0
            
            for line in diff_text.splitlines():
                if line.startswith("+++ b/"):
                    current_file = line[6:].strip()
                    changed_lines[current_file] = []
                elif line.startswith("@@"):
                    import re
                    match = re.search(r"\+(\d+)", line)
                    if match:
                        current_line = int(match.group(1)) - 1
                elif line.startswith("+") and not line.startswith("+++") and current_file:
                    current_line += 1
                    changed_lines[current_file].append(current_line)
                elif not line.startswith("-") and not line.startswith("+++") and not line.startswith("---"):
                    current_line += 1
            
            # Fetch content and parse AST
            for path, lines in changed_lines.items():
                if lines:
                    first_changed_line = lines[0]
                    # Fetch file from git API
                    full_content = fetch_file_contents_from_git(repo_name, path, commit_sha)
                    if full_content:
                        context = get_code_context(full_content, first_changed_line, path)
                        if context:
                            file_contexts[path] = context
                            
        # --- Stage 4: Local LLM Edge Inference ---
        run_log.status = "INFERRING"
        with Session(db.engine) as session:
            session.add(run_log)
            session.commit()
            
        inf_start = time.time()
        
        # Run local LLM reasoning
        llm_findings = run_local_code_review(diff_text, retrieved_rules, file_contexts)
        
        inference_latency = (time.time() - inf_start) * 1000
        
        # --- Stage 5: Feedback Posting ---
        # Merge static and LLM findings (avoiding duplicates)
        all_findings = []
        seen_findings = set()
        
        for f in static_findings + llm_findings:
            key = (f.get("file"), f.get("line"), f.get("category"))
            if key not in seen_findings:
                seen_findings.add(key)
                all_findings.append(f)
                
        # Post to git provider
        post_pr_review(repo_name, pr_number, commit_sha, all_findings)
        
        # Update Run Log
        total_latency = (time.time() - start_time) * 1000
        run_log.status = "SUCCESS"
        run_log.issues = all_findings
        run_log.rules = rules_triggered_titles
        run_log.rag_latency_ms = rag_latency
        run_log.inference_latency_ms = inference_latency
        run_log.total_latency_ms = total_latency
        
        with Session(db.engine) as session:
            session.add(run_log)
            session.commit()
            
        return {
            "status": "success",
            "findings_count": len(all_findings),
            "latency_ms": total_latency
        }

    except Exception as e:
        err_msg = f"{str(e)}\n{traceback.format_exc()}"
        print(f"Error in OpaqueCI execution loop: {err_msg}")
        
        run_log.status = "FAILED"
        run_log.error_message = err_msg
        
        with Session(db.engine) as session:
            session.add(run_log)
            session.commit()
            
        return {
            "status": "failed",
            "error": str(e)
        }
