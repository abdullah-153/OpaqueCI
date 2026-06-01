from fastapi import FastAPI, Request, HTTPException, BackgroundTasks, Depends, File, UploadFile, Form
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlmodel import Session, select, func
from datetime import datetime, timedelta
import hashlib
import hmac
import json
import os
import requests
from typing import Optional, List
from pathlib import Path

from opaque_ci import db
from opaque_ci.db import RunLog, RuleDocument, SystemSetting
from opaque_ci.orchestrator import process_code_review
from opaque_ci.rag.parser import parse_markdown_guidelines
from opaque_ci.rag.vector_store import LanceDBStore
from opaque_ci.scanner.secret_scanner import scan_diff_for_secrets
from opaque_ci.inference.llm_client import run_local_code_review

app = FastAPI(title="OpaqueCI On-Premise API")

# Enable CORS for local dev
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Webhook Secret Verification
def verify_github_signature(payload: bytes, signature_header: str) -> bool:
    if not signature_header:
        return False
    
    secret = db.get_setting("webhook_secret", "opaque-default-secret").encode("utf-8")
    # signature is sha256=HEX
    parts = signature_header.split("=", 1)
    if len(parts) != 2 or parts[0] != "sha256":
        return False
        
    expected_sig = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(parts[1], expected_sig)

# Background processing task
def run_async_review(repo_name: str, pr_number: int, commit_sha: str, action: str, diff_url: str):
    # Fetch diff
    token = db.get_setting("git_token")
    headers = {}
    if token:
        headers["Authorization"] = f"token {token}"
    
    # Git diff content fetching
    try:
        # Note: GitHub PR diff can be fetched by appending .diff to the HTML URL or requesting media-type
        resp = requests.get(diff_url, headers=headers, timeout=20)
        resp.raise_for_status()
        diff_text = resp.text
    except Exception as e:
        print(f"Error fetching diff from {diff_url}: {e}")
        # Insert a failed log run
        with Session(db.engine) as session:
            run_log = RunLog(
                repo_name=repo_name,
                pr_number=pr_number,
                commit_sha=commit_sha,
                action=action,
                status="FAILED",
                error_message=f"Failed to fetch PR diff content from URL {diff_url}: {str(e)}"
            )
            session.add(run_log)
            session.commit()
        return

    # Trigger orchestrator pipeline
    process_code_review(repo_name, pr_number, commit_sha, action, diff_text)

# --- WEBHOOK ENDPOINTS ---

@app.post("/webhooks/github")
async def github_webhook(request: Request, background_tasks: BackgroundTasks):
    payload = await request.body()
    signature = request.headers.get("X-Hub-Signature-256")
    
    # Validate secret if configured
    if not verify_github_signature(payload, signature):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")
        
    data = json.loads(payload.decode("utf-8"))
    
    # We are interested in Pull Requests
    # Action can be opened, synchronize, reopened
    if "pull_request" in data:
        action = data.get("action")
        if action in ["opened", "synchronize", "reopened"]:
            pr = data["pull_request"]
            repo = data["repository"]
            
            repo_full_name = repo["full_name"]
            pr_number = pr["number"]
            commit_sha = pr["head"]["sha"]
            diff_url = pr["diff_url"]
            
            # Run review asynchronously in background task to avoid Git timeout (typically 10s)
            background_tasks.add_task(
                run_async_review,
                repo_full_name,
                pr_number,
                commit_sha,
                action,
                diff_url
            )
            return {"status": "queued", "message": "Review process triggered"}
            
    return {"status": "ignored", "message": "Trigger event ignored"}

@app.post("/webhooks/gitlab")
async def gitlab_webhook(request: Request, background_tasks: BackgroundTasks):
    payload = await request.body()
    # GitLab uses X-Gitlab-Token header
    token = request.headers.get("X-Gitlab-Token")
    expected_token = db.get_setting("webhook_secret", "opaque-default-secret")
    
    if token != expected_token:
        raise HTTPException(status_code=401, detail="Invalid GitLab webhook token")
        
    data = json.loads(payload.decode("utf-8"))
    object_kind = data.get("object_kind")
    
    if object_kind == "merge_request":
        attrs = data.get("object_attributes", {})
        action = attrs.get("action")
        
        if action in ["open", "update", "reopen"]:
            project = data.get("project", {})
            repo_full_name = project.get("path_with_namespace") or str(project.get("id"))
            pr_number = attrs.get("iid")
            commit_sha = attrs.get("last_commit", {}).get("id")
            
            # GitLab diff extraction
            # In GitLab, we can get diff via Merge Request API
            api_url = db.get_setting("git_api_url", "https://gitlab.com/api/v4")
            # We can download diff directly using the MR diff endpoint
            diff_url = f"{api_url}/projects/{project['id']}/merge_requests/{pr_number}/diffs"
            
            # Use background tasks
            background_tasks.add_task(
                run_async_review,
                repo_full_name,
                pr_number,
                commit_sha,
                action,
                diff_url
            )
            return {"status": "queued", "message": "GitLab Review process triggered"}
            
    return {"status": "ignored", "message": "Event ignored"}

# --- DASHBOARD API ENDPOINTS ---

@app.get("/api/health")
def health():
    return {"status": "healthy", "timestamp": datetime.utcnow()}

@app.get("/api/analytics")
def get_analytics(session: Session = Depends(db.get_session)):
    # 1. Total Scans
    total_runs = session.exec(select(func.count(RunLog.id))).one()
    
    # 2. Avg Latency
    avg_latency = session.exec(select(func.avg(RunLog.total_latency_ms))).one() or 0.0
    avg_inference = session.exec(select(func.avg(RunLog.inference_latency_ms))).one() or 0.0
    
    # 3. Successful runs count
    successful_runs = session.exec(select(func.count(RunLog.id)).where(RunLog.status == "SUCCESS")).one()
    failed_runs = session.exec(select(func.count(RunLog.id)).where(RunLog.status == "FAILED")).one()
    
    # 4. Severity breakdown & finding statistics
    # Fetch all run logs
    runs = session.exec(select(RunLog).where(RunLog.status == "SUCCESS")).all()
    
    severity_breakdown = {"CRITICAL": 0, "WARNING": 0, "OPTIMIZATION": 0}
    category_counts = {}
    
    for run in runs:
        for issue in run.issues:
            sev = issue.get("severity", "WARNING").upper()
            if sev in severity_breakdown:
                severity_breakdown[sev] += 1
            else:
                severity_breakdown["WARNING"] += 1
                
            cat = issue.get("category", "Uncategorized")
            category_counts[cat] = category_counts.get(cat, 0) + 1
            
    # Language/file extensions breakdown
    lang_counts = {}
    for run in runs:
        # Check files in issues
        files_checked = set(issue.get("file", "") for issue in run.issues)
        for f in files_checked:
            if f and f != "System":
                _, ext = os.path.splitext(f)
                ext = ext.lstrip(".").lower() or "other"
                lang_counts[ext] = lang_counts.get(ext, 0) + 1

    # Format output
    return {
        "summary": {
            "total_scans": total_runs,
            "success_scans": successful_runs,
            "failed_scans": failed_runs,
            "avg_latency_ms": round(avg_latency, 1),
            "avg_inference_ms": round(avg_inference, 1),
            "total_findings": sum(severity_breakdown.values())
        },
        "severity_breakdown": severity_breakdown,
        "top_categories": sorted([{"name": k, "count": v} for k, v in category_counts.items()], key=lambda x: x["count"], reverse=True)[:5],
        "language_breakdown": lang_counts
    }

@app.get("/api/logs")
def get_logs(limit: int = 20, page: int = 1, session: Session = Depends(db.get_session)):
    offset = (page - 1) * limit
    statement = select(RunLog).order_by(RunLog.created_at.desc()).offset(offset).limit(limit)
    runs = session.exec(statement).all()
    
    # Total count for pagination
    total = session.exec(select(func.count(RunLog.id))).one()
    
    # Process issues JSON to count severity summary on listing
    results = []
    for r in runs:
        findings = r.issues
        sev_summary = {"critical": 0, "warning": 0, "opt": 0}
        for f in findings:
            s = f.get("severity", "WARNING").upper()
            if s == "CRITICAL":
                sev_summary["critical"] += 1
            elif s == "WARNING":
                sev_summary["warning"] += 1
            else:
                sev_summary["opt"] += 1
                
        results.append({
            "id": r.id,
            "repo_name": r.repo_name,
            "pr_number": r.pr_number,
            "commit_sha": r.commit_sha[:8],
            "action": r.action,
            "status": r.status,
            "created_at": r.created_at,
            "total_latency_ms": round(r.total_latency_ms, 0),
            "error": r.error_message,
            "findings_count": len(findings),
            "severity_summary": sev_summary,
            "rules_triggered": r.rules
        })
        
    return {"logs": results, "total": total, "page": page, "pages": (total + limit - 1) // limit}

@app.get("/api/logs/{run_id}")
def get_log_details(run_id: int, session: Session = Depends(db.get_session)):
    run = session.get(RunLog, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Log entry not found")
        
    return {
        "id": run.id,
        "repo_name": run.repo_name,
        "pr_number": run.pr_number,
        "commit_sha": run.commit_sha,
        "action": run.action,
        "status": run.status,
        "error": run.error_message,
        "total_latency_ms": run.total_latency_ms,
        "inference_latency_ms": run.inference_latency_ms,
        "rag_latency_ms": run.rag_latency_ms,
        "created_at": run.created_at,
        "issues": run.issues,
        "rules_triggered": run.rules
    }

@app.get("/api/rules")
def get_rules(session: Session = Depends(db.get_session)):
    statement = select(RuleDocument).order_by(RuleDocument.title.asc())
    rules = session.exec(statement).all()
    
    # Get details of active vectors if table is available
    vector_count = 0
    try:
        store = LanceDBStore()
        vector_count = len(store.table.to_pandas())
    except Exception:
        pass
        
    return {
        "rules": rules,
        "total_documents": len(rules),
        "total_vector_chunks": vector_count
    }

@app.post("/api/rules")
async def upload_rule(
    title: str = Form(...),
    category: str = Form(...),
    file: UploadFile = File(...),
    session: Session = Depends(db.get_session)
):
    if not file.filename.endswith(".md"):
        raise HTTPException(status_code=400, detail="Only markdown (.md) documents are accepted")
        
    content_bytes = await file.read()
    content = content_bytes.decode("utf-8")
    
    filename = file.filename
    
    # Split content and parse guidelines
    chunks = parse_markdown_guidelines(content, filename)
    for chunk in chunks:
        chunk["category"] = category
        
    # Check if duplicate filename exists and clear old
    existing_docs = session.exec(select(RuleDocument).where(RuleDocument.filename == filename)).all()
    for d in existing_docs:
        session.delete(d)
        
    # Insert new record in SQLite
    doc = RuleDocument(
        title=title,
        category=category,
        content=content,
        filename=filename,
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow()
    )
    session.add(doc)
    session.commit()
    
    # Synchronize LanceDB
    store = LanceDBStore()
    store.delete_guidelines_by_file(filename)
    store.add_guidelines(chunks)
    
    return {"status": "success", "message": f"Successfully ingested rules from {filename}", "chunks": len(chunks)}

@app.delete("/api/rules/{rule_id}")
def delete_rule(rule_id: int, session: Session = Depends(db.get_session)):
    doc = session.get(RuleDocument, rule_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Rule document not found")
        
    filename = doc.filename
    
    # Delete from SQLite
    session.delete(doc)
    session.commit()
    
    # Delete from LanceDB
    try:
        store = LanceDBStore()
        store.delete_guidelines_by_file(filename)
    except Exception as e:
        print(f"Error removing vectors for {filename}: {e}")
        
    return {"status": "success", "message": f"Deleted rule document {filename}"}

@app.get("/api/settings")
def get_settings():
    return {
        "ollama_host": db.get_setting("ollama_host"),
        "ollama_model": db.get_setting("ollama_model"),
        "git_provider": db.get_setting("git_provider"),
        "git_token": "****" if db.get_setting("git_token") else "",
        "git_api_url": db.get_setting("git_api_url"),
        "webhook_secret": "****" if db.get_setting("webhook_secret") else "",
        "llm_provider": db.get_setting("llm_provider", "ollama"),
        "llm_api_key": "****" if db.get_setting("llm_api_key") else "",
        "llm_api_url": db.get_setting("llm_api_url"),
        "llm_model": db.get_setting("llm_model", "qwen2.5-coder:7b")
    }

@app.post("/api/settings")
def update_settings(settings: dict):
    # Iterate and update each setting if key exists
    for key, val in settings.items():
        # Masked values shouldn't overwrite the original unless they changed
        if val == "****":
            continue
        db.set_setting(key, str(val))
    return {"status": "success", "message": "Settings updated successfully"}

# --- OLLAMA PROXY & SANDBOX TESTER ---

@app.get("/api/ollama/models")
def get_ollama_models():
    """
    Proxy request to local Ollama server to fetch installed models.
    """
    ollama_host = db.get_setting("ollama_host", "http://localhost:11434")
    try:
        resp = requests.get(f"{ollama_host.rstrip('/')}/api/tags", timeout=5)
        if resp.status_code == 200:
            return resp.json()
    except Exception as e:
        print(f"Error fetching Ollama models: {e}")
    return {"models": []}

@app.post("/api/sandbox/analyze")
async def sandbox_analyze(payload: dict):
    """
    Analyze a custom diff payload and return findings without posting comments back to Git.
    """
    diff_text = payload.get("diff", "").strip()
    if not diff_text:
        raise HTTPException(status_code=400, detail="Diff content is required")
        
    try:
        # Run static scanner
        static_findings = scan_diff_for_secrets(diff_text)
        
        # Parse files changed for RAG
        changed_files = set()
        for line in diff_text.splitlines():
            if line.startswith("+++ b/"):
                changed_files.add(line[6:].strip())
                
        keywords = ["secret", "password", "sql", "inject", "auth", "encrypt", "crypto", "cors", "jwt", "session", "cache", "unsafe"]
        diff_lower = diff_text.lower()
        matched_keywords = [kw for kw in keywords if kw in diff_lower]
        
        # Search LanceDB store
        lancedb_store = LanceDBStore()
        retrieved_rules = []
        
        search_query = " ".join(matched_keywords) + " " + " ".join(list(changed_files)[:3])
        search_query = search_query.strip()
        
        if search_query:
            results = lancedb_store.search_relevant_guidelines(search_query, limit=5)
            seen = set()
            for r in results:
                if r["id"] not in seen:
                    seen.add(r["id"])
                    retrieved_rules.append(r)
                    
        # Run local LLM review
        llm_findings = run_local_code_review(diff_text, retrieved_rules, None)
        
        # Merge results
        all_findings = []
        seen_findings = set()
        
        for f in static_findings + llm_findings:
            key = (f.get("file"), f.get("line"), f.get("category"))
            if key not in seen_findings:
                seen_findings.add(key)
                all_findings.append(f)
                
        return {
            "status": "success",
            "findings": all_findings,
            "rules_triggered": [r["title"] for r in retrieved_rules]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Sandbox run failed: {str(e)}")

# --- FRONTEND ROUTING & STATIC FILES ---

# We'll serve UI using FastAPI static route
# Make sure frontend directories exist
frontend_dir = Path("frontend")
frontend_dir.mkdir(exist_ok=True)
static_dir = frontend_dir / "static"
static_dir.mkdir(exist_ok=True)

# Try serving dashboard SPA
@app.get("/admin", response_class=HTMLResponse)
@app.get("/admin/{path:path}", response_class=HTMLResponse)
def serve_dashboard():
    # If the file exists, return it, otherwise write a basic fallback index.html
    index_file = frontend_dir / "index.html"
    if not index_file.exists():
        return HTMLResponse(
            "<h1>OpaqueCI UI Dashboard: Loading...</h1><p>Ensure index.html is placed inside the frontend/ directory.</p>"
        )
    return FileResponse(str(index_file))

# Mount static files under /static
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

# Catch-all route to redirect / to /admin dashboard
@app.get("/", response_class=HTMLResponse)
def redirect_to_admin():
    return HTMLResponse(
        content='<html><head><meta http-equiv="refresh" content="0; url=/admin" /></head><body>Redirecting to <a href="/admin">Dashboard</a>...</body></html>'
    )

# --- RULE DETAIL ENDPOINT ---
@app.get("/api/rules/{rule_id}")
def get_rule_detail(rule_id: int, session: Session = Depends(db.get_session)):
    doc = session.get(RuleDocument, rule_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Rule document not found")
    return doc

# --- HARDWARE AUTO-DETECTION ENDPOINT ---
@app.get("/api/status/hardware")
def get_hardware_info():
    import subprocess
    import platform
    
    ram_gb = None
    gpu_name = None
    vram_gb = None
    
    system_os = platform.system()
    if system_os == "Windows":
        try:
            # Get RAM in bytes
            out = subprocess.check_output("wmic ComputerSystem get TotalPhysicalMemory", shell=True).decode().strip()
            lines = [line.strip() for line in out.splitlines() if line.strip()]
            if len(lines) > 1 and lines[1].isdigit():
                ram_gb = round(int(lines[1]) / (1024**3), 1)
        except Exception:
            pass
            
        try:
            # Get GPU adapters
            out = subprocess.check_output("wmic path Win32_VideoController get AdapterRAM,Name", shell=True).decode().strip()
            lines = [line.strip() for line in out.splitlines() if line.strip()]
            
            gpu_list = []
            for line in lines[1:]:
                parts = line.split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    vram_bytes = int(parts[0])
                    name = parts[1]
                    if vram_bytes > 100 * 1024 * 1024:
                        gpu_list.append((vram_bytes, name))
            if gpu_list:
                max_gpu = max(gpu_list, key=lambda x: x[0])
                vram_gb = round(max_gpu[0] / (1024**3), 1)
                gpu_name = max_gpu[1]
        except Exception:
            pass
            
        if not vram_gb:
            try:
                out = subprocess.check_output("nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits", shell=True).decode().strip()
                parts = out.split(",")
                if len(parts) == 2:
                    gpu_name = parts[0].strip()
                    vram_gb = round(int(parts[1].strip()) / 1024, 1)
            except Exception:
                pass
                
    return {
        "os": system_os,
        "ram_gb": ram_gb or 16.0,
        "gpu_name": gpu_name or "Unknown GPU",
        "vram_gb": vram_gb or 6.0,
        "detected": ram_gb is not None or vram_gb is not None
    }

# --- CONNECTION STATUS CHECK ENDPOINT ---
@app.get("/api/status/connections")
def check_connections():
    ollama_host = db.get_setting("ollama_host", "http://localhost:11434")
    token = db.get_setting("git_token")
    provider = db.get_setting("git_provider", "github")
    api_url = db.get_setting("git_api_url", "https://api.github.com")
    
    llm_provider = db.get_setting("llm_provider", "ollama")
    llm_model = db.get_setting("llm_model", "qwen2.5-coder:7b")
    llm_api_key = db.get_setting("llm_api_key", "")
    llm_api_url = db.get_setting("llm_api_url", "")
    
    llm_connected = False
    
    if llm_provider == "ollama":
        try:
            resp = requests.get(f"{ollama_host.rstrip('/')}/api/tags", timeout=1.0)
            if resp.status_code == 200:
                llm_connected = True
        except Exception:
            pass
    elif llm_provider == "openai":
        if llm_api_key:
            try:
                url = llm_api_url or "https://api.openai.com/v1/models"
                resp = requests.get(url, headers={"Authorization": f"Bearer {llm_api_key}"}, timeout=1.0)
                if resp.status_code in [200, 400, 401]:
                    llm_connected = True
            except Exception:
                pass
    elif llm_provider == "anthropic":
        if llm_api_key:
            try:
                resp = requests.get("https://api.anthropic.com", timeout=1.0)
                if resp.status_code in [200, 403, 404]:
                    llm_connected = True
            except Exception:
                pass
    elif llm_provider == "gemini":
        if llm_api_key:
            try:
                resp = requests.get("https://generativelanguage.googleapis.com", timeout=1.0)
                if resp.status_code in [200, 403, 404]:
                    llm_connected = True
            except Exception:
                pass
    elif llm_provider == "openrouter":
        if llm_api_key:
            try:
                url = llm_api_url or "https://openrouter.ai/api/v1/models"
                resp = requests.get(url, timeout=1.0)
                if resp.status_code == 200:
                    llm_connected = True
            except Exception:
                pass
    elif llm_provider == "custom":
        if llm_api_url:
            try:
                resp = requests.options(llm_api_url, timeout=1.0)
                llm_connected = True
            except Exception:
                pass
                
    git_connected = False
    if token:
        try:
            if provider == "github":
                resp = requests.get(api_url.rstrip('/'), headers={"Authorization": f"token {token}"}, timeout=1.0)
                if resp.status_code in [200, 401, 403]:
                    git_connected = True
            elif provider == "gitlab":
                resp = requests.get(api_url.rstrip('/'), headers={"PRIVATE-TOKEN": token}, timeout=1.0)
                if resp.status_code in [200, 401, 403]:
                    git_connected = True
        except Exception:
            pass
            
    return {
        "ollama": {
            "status": "CONNECTED" if llm_connected else "DISCONNECTED",
            "model": f"{llm_provider}:{llm_model}"
        },
        "git": {
            "status": "CONNECTED" if git_connected else "DISCONNECTED",
            "provider": provider
        }
    }

# --- DATABASE SEEDING ENGINE & STARTUP ---
def inject_mock_data_if_empty():
    from sqlmodel import Session, select, func
    from opaque_ci.db import engine, RunLog, RuleDocument
    from datetime import datetime, timedelta
    import json
    
    with Session(engine) as session:
        # 1. Inject Mock Rules if empty
        rules_count = session.exec(select(func.count(RuleDocument.id))).one()
        if rules_count == 0:
            mock_rules = [
                {
                    "title": "Secure Coding Guidelines",
                    "category": "Security",
                    "filename": "secure_coding.md",
                    "content": """# Security Standards and Vulnerability Prevention

## SQL Injection Prevention
- Always use parameterized queries or ORMs (like SQLModel, SQLAlchemy).
- Never construct SQL queries via string formatting or interpolation.
- Example: Use `session.exec(select(User).where(User.username == username))` instead of raw SQL concatenation.

## Hardcoded Credentials Detection
- Never commit AWS access keys, GitHub tokens, database passwords, or JWT secrets to source code.
- Store sensitive values in environment variables and access them using config loaders.

## Open Redirect Mitigation
- Validate target URLs before redirecting users. Use domain allowlists for dynamic destinations."""
                },
                {
                    "title": "Database Performance Standards",
                    "category": "Performance",
                    "filename": "performance_guidelines.md",
                    "content": """# Database Query Optimization and Performance

## Unindexed Queries Prevention
- Ensure columns frequently filtered in `where` clauses (e.g. `user_id`, `email`, `status`) have database indexes.
- Avoid large table scans on production databases.

## Connection Pooling and Clean Closure
- Close database connections immediately after execution to prevent socket leaks.
- Utilize ORM connection pools (e.g., set pool_size, max_overflow).

## Prevent Memory Leaks
- Avoid loading full tables into memory; use paginated offsets and limits."""
                },
                {
                    "title": "System Architecture Standards",
                    "category": "Architecture",
                    "filename": "architecture_standards.md",
                    "content": """# System Architecture and Layer Isolation

## Domain Logic Separation
- Never write business or database logic inside the controller or API router layer.
- Keep the server layer clean and delegate core logic to orchestrators or services.

## Circular Dependency Prevention
- Avoid imports that form loops (e.g. module A imports B, B imports A).
- Use local imports within functions or restructure modules if dependency cycles occur.

## Thread Lock Concurrency Safety
- Always release locks using contextual managers (`with lock:`) to prevent thread deadlocks."""
                },
                {
                    "title": "Code Style and Quality Standards",
                    "category": "Style",
                    "filename": "style_conventions.md",
                    "content": """# Python Style Conventions and Type Safety

## Variable Naming Conventions
- Always write variable and function names in `snake_case`.
- Use `PascalCase` for classes and `UPPER_CASE` for constants.

## Type Hints & Annotations
- Use Python type hints on all function parameters and return targets to ensure type clarity.

## Function Complexity limits
- Keep functions short (under 50 lines) and focused on a single responsibility."""
                }
            ]
            
            # Write files to config/rules/ and database
            rules_dir = Path("config/rules")
            rules_dir.mkdir(parents=True, exist_ok=True)
            
            for r in mock_rules:
                filepath = rules_dir / r["filename"]
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(r["content"])
                
                doc = RuleDocument(
                    title=r["title"],
                    category=r["category"],
                    content=r["content"],
                    filename=r["filename"],
                    created_at=datetime.utcnow() - timedelta(days=2),
                    updated_at=datetime.utcnow() - timedelta(days=2)
                )
                session.add(doc)
                
                # Ingest into LanceDB
                try:
                    from opaque_ci.rag.parser import parse_markdown_guidelines
                    from opaque_ci.rag.vector_store import LanceDBStore
                    chunks = parse_markdown_guidelines(r["content"], r["filename"])
                    for chunk in chunks:
                        chunk["category"] = r["category"]
                    store = LanceDBStore()
                    store.delete_guidelines_by_file(r["filename"])
                    store.add_guidelines(chunks)
                except Exception as e:
                    print(f"Error indexing mock rule {r['filename']} in LanceDB: {e}")
                    
            session.commit()
            print("Successfully populated mock rules and vectors.")

        # 2. Inject Mock Logs if empty
        logs_count = session.exec(select(func.count(RunLog.id))).one()
        if logs_count == 0:
            mock_runs = [
                {
                    "repo_name": "opaque-ci",
                    "pr_number": 42,
                    "commit_sha": "a1b2c3d4e5f67890",
                    "action": "synchronize",
                    "status": "SUCCESS",
                    "rag_latency_ms": 12.5,
                    "inference_latency_ms": 3200.0,
                    "total_latency_ms": 3212.5,
                    "created_at": datetime.utcnow() - timedelta(hours=36),
                    "rules": ["Secure Coding Guidelines (secure_coding.md)", "Code Style and Quality Standards (style_conventions.md)"],
                    "issues": [
                        {
                            "category": "Hardcoded Secret",
                            "severity": "CRITICAL",
                            "file": "opaque_ci/inference/llm_client.py",
                            "line": 28,
                            "description": "Detected hardcoded local developer key in host settings string.",
                            "suggestion": "Remove key and load using system environment parameters."
                        },
                        {
                            "category": "Type Annotations",
                            "severity": "OPTIMIZATION",
                            "file": "opaque_ci/inference/llm_client.py",
                            "line": 42,
                            "description": "Function run_local_code_review is missing parameter type annotations.",
                            "suggestion": "Add type annotations: `def run_local_code_review(diff: str, rules: list) -> list:`"
                        }
                    ]
                },
                {
                    "repo_name": "backend-api",
                    "pr_number": 105,
                    "commit_sha": "f8e7d6c5b4a32109",
                    "action": "opened",
                    "status": "SUCCESS",
                    "rag_latency_ms": 18.0,
                    "inference_latency_ms": 4800.0,
                    "total_latency_ms": 4818.0,
                    "created_at": datetime.utcnow() - timedelta(hours=24),
                    "rules": ["Database Performance Standards (performance_guidelines.md)", "Secure Coding Guidelines (secure_coding.md)"],
                    "issues": [
                        {
                            "category": "SQL Injection",
                            "severity": "CRITICAL",
                            "file": "app/users/routes.py",
                            "line": 78,
                            "description": "User login input concatenated directly into database string.",
                            "suggestion": "Use SQLModel parameterized query matching user input fields."
                        },
                        {
                            "category": "Unindexed Queries",
                            "severity": "WARNING",
                            "file": "app/users/routes.py",
                            "line": 85,
                            "description": "Filtering table 'UserLogs' by 'device_token' which lacks database index.",
                            "suggestion": "Create a DB index on UserLogs(device_token) to avoid large table scans."
                        }
                    ]
                },
                {
                    "repo_name": "auth-service",
                    "pr_number": 88,
                    "commit_sha": "9988776655443322",
                    "action": "opened",
                    "status": "SUCCESS",
                    "rag_latency_ms": 8.2,
                    "inference_latency_ms": 1100.0,
                    "total_latency_ms": 1108.2,
                    "created_at": datetime.utcnow() - timedelta(hours=12),
                    "rules": ["System Architecture Standards (architecture_standards.md)"],
                    "issues": [
                        {
                            "category": "Circular Dependency",
                            "severity": "WARNING",
                            "file": "services/auth.py",
                            "line": 5,
                            "description": "Importing module 'models.user' which imports service back directly.",
                            "suggestion": "Move User models class definition or import locally inside functions."
                        }
                    ]
                },
                {
                    "repo_name": "payment-gateway",
                    "pr_number": 312,
                    "commit_sha": "b5b5b5b5b5b5b5b5",
                    "action": "synchronize",
                    "status": "FAILED",
                    "rag_latency_ms": 22.0,
                    "inference_latency_ms": 0.0,
                    "total_latency_ms": 22.0,
                    "created_at": datetime.utcnow() - timedelta(hours=4),
                    "rules": ["Secure Coding Guidelines (secure_coding.md)"],
                    "issues": [],
                    "error_message": "Ollama connection timeout on port 11434. Connection refused by remote host."
                },
                {
                    "repo_name": "frontend-dashboard",
                    "pr_number": 51,
                    "commit_sha": "1234567812345678",
                    "action": "opened",
                    "status": "SUCCESS",
                    "rag_latency_ms": 5.4,
                    "inference_latency_ms": 2100.0,
                    "total_latency_ms": 2105.4,
                    "created_at": datetime.utcnow() - timedelta(minutes=45),
                    "rules": ["Code Style and Quality Standards (style_conventions.md)"],
                    "issues": [
                        {
                            "category": "Function Complexity",
                            "severity": "OPTIMIZATION",
                            "file": "src/components/Sidebar.js",
                            "line": 150,
                            "description": "Function renderSidebarItems spans over 98 lines and holds high cognitive complexity.",
                            "suggestion": "Refactor item drawing into sub-components like SidebarItem."
                        }
                    ]
                }
            ]
            
            for mock in mock_runs:
                log = RunLog(
                    repo_name=mock["repo_name"],
                    pr_number=mock["pr_number"],
                    commit_sha=mock["commit_sha"],
                    action=mock["action"],
                    status=mock["status"],
                    rag_latency_ms=mock["rag_latency_ms"],
                    inference_latency_ms=mock["inference_latency_ms"],
                    total_latency_ms=mock["total_latency_ms"],
                    created_at=mock["created_at"],
                    error_message=mock.get("error_message")
                )
                log.rules = mock["rules"]
                log.issues = mock["issues"]
                session.add(log)
            session.commit()
            print("Successfully populated mock execution runs.")

@app.on_event("startup")
def startup_event():
    # Make sure tables exist
    db.init_db()
    # Populate mock data
    inject_mock_data_if_empty()
