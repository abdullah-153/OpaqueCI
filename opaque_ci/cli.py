import argparse
import sys
import os
import uvicorn
from sqlmodel import Session, select
from datetime import datetime

from opaque_ci import db
from opaque_ci.db import init_db, RuleDocument
from opaque_ci.rag.parser import parse_markdown_guidelines
from opaque_ci.rag.vector_store import LanceDBStore
from opaque_ci.orchestrator import process_code_review

def handle_ingest(args):
    """
    Ingests a guidelines markdown file, parses it, structures it in SQLite, and embeds it in LanceDB.
    """
    file_path = args.file
    if not os.path.exists(file_path):
        print(f"Error: File not found at {file_path}")
        sys.exit(1)
        
    filename = os.path.basename(file_path)
    title = args.title or filename.replace(".md", "").replace("_", " ").title()
    category = args.category or "General"
    
    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read()
        
    # Split guidelines into chunks
    chunks = parse_markdown_guidelines(content, filename)
    # Set correct category override
    for chunk in chunks:
        chunk["category"] = category
        
    # Initialize DB
    init_db()
    
    # 1. Update SQLite RuleDocument registry
    with Session(db.engine) as session:
        # Check if already exists, delete old metadata
        statement = select(RuleDocument).where(RuleDocument.filename == filename)
        existing = session.exec(statement).all()
        for doc in existing:
            session.delete(doc)
            
        rule_doc = RuleDocument(
            title=title,
            category=category,
            content=content,
            filename=filename,
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow()
        )
        session.add(rule_doc)
        session.commit()
        
    # 2. Ingest into LanceDB
    store = LanceDBStore()
    # Delete old vector segments from this file first
    store.delete_guidelines_by_file(filename)
    # Write new vectors
    store.add_guidelines(chunks)
    
    print(f"Success: Ingested file '{filename}' into vector database.")
    print(f"Split into {len(chunks)} rule chunks under category '{category}'.")

def handle_search(args):
    """
    Queries the LanceDB vector database.
    """
    init_db()
    store = LanceDBStore()
    results = store.search_relevant_guidelines(args.query, limit=args.limit)
    
    if not results:
        print("No guidelines matched this query.")
        return
        
    print(f"\nTop {len(results)} matches in LanceDB:")
    print("=" * 60)
    for idx, r in enumerate(results):
        print(f"{idx+1}. [{r['title']}] - Category: {r['category']} (File: {r['filename']}) - Distance: {r['score']:.4f}")
        print("-" * 60)
        # print first few lines of content
        content_snippet = "\n".join(r["content"].splitlines()[:5])
        print(content_snippet)
        if len(r["content"].splitlines()) > 5:
            print("...")
        print("=" * 60)

def handle_review(args):
    """
    Performs a dry-run local review using a local .diff file.
    """
    diff_path = args.diff_file
    if not os.path.exists(diff_path):
        print(f"Error: Diff file not found at {diff_path}")
        sys.exit(1)
        
    with open(diff_path, "r", encoding="utf-8") as f:
        diff_text = f.read()
        
    init_db()
    print("Starting local dry-run code review...")
    print(f"Analysing diff file: {diff_path} ({len(diff_text)} bytes)")
    
    result = process_code_review(
        repo_name="local/dry-run",
        pr_number=0,
        commit_sha="local-commit",
        action="dry-run",
        diff_text=diff_text
    )
    
    # Read the run log to show output
    with Session(db.engine) as session:
        # Fetch latest run log
        from opaque_ci.db import RunLog
        run = session.exec(select(RunLog).order_by(RunLog.id.desc())).first()
        
    if not run:
        print("Failed to retrieve run log.")
        return
        
    print("\nReview Execution Results:")
    print("=" * 60)
    print(f"Status: {run.status}")
    print(f"Time Taken: {run.total_latency_ms/1000:.2f}s (Inference: {run.inference_latency_ms/1000:.2f}s, RAG: {run.rag_latency_ms/1000:.2f}s)")
    print(f"Rules Triggered: {run.rules}")
    print("=" * 60)
    
    if run.error_message:
        print(f"Error: {run.error_message}")
        return
        
    findings = run.issues
    if not findings:
        print("No findings. Code matches all standards!")
        return
        
    print(f"Detected {len(findings)} issues:")
    for idx, f in enumerate(findings):
        print(f"\n[{idx+1}] {f.get('severity', 'WARNING')} - {f.get('category', 'Issue')} in {f.get('file')}:{f.get('line')}")
        print(f"Description: {f.get('description')}")
        suggestion = f.get("suggestion")
        if suggestion:
            print(f"Suggestion:\n{suggestion}")
    print("=" * 60)

def handle_start(args):
    """
    Launches the FastAPI server and automatically opens the browser.
    """
    init_db()
    
    # Configure ports from arguments or settings
    from opaque_ci import config
    port = args.port or config.PORT
    host = args.host or config.HOST
    
    # Automatic browser opening
    import webbrowser
    import threading
    import time
    
    def open_browser():
        time.sleep(1.5)  # Wait for uvicorn to boot up
        url = f"http://localhost:{port}/admin" if host == "0.0.0.0" else f"http://{host}:{port}/admin"
        print(f"Opening browser at: {url}")
        webbrowser.open(url)
        
    threading.Thread(target=open_browser, daemon=True).start()
    
    print(f"Starting OpaqueCI Webhook & Dashboard Server on http://{host}:{port}")
    uvicorn.run("opaque_ci.server.app:app", host=host, port=port, reload=args.reload)

def main():
    parser = argparse.ArgumentParser(description="OpaqueCI - On-Premise Secure Code Review Agent CLI")
    subparsers = parser.add_subparsers(dest="command", help="Command to run")
    
    # Ingest Command
    ingest_parser = subparsers.add_parser("ingest", help="Ingest a security standards markdown document")
    ingest_parser.add_argument("file", help="Path to markdown file")
    ingest_parser.add_argument("--category", "-c", default="General", help="Category tag for the guidelines")
    ingest_parser.add_argument("--title", "-t", help="Title override")
    
    # Search Command
    search_parser = subparsers.add_parser("search", help="Search the guidelines database")
    search_parser.add_argument("query", help="Vector search terms")
    search_parser.add_argument("--limit", "-l", type=int, default=3, help="Max matches to display")
    
    # Review Command
    review_parser = subparsers.add_parser("review", help="Run a dry-run review against a local diff file")
    review_parser.add_argument("diff_file", help="Path to unified .diff file")
    
    # Start Command
    start_parser = subparsers.add_parser("start", help="Start the webhook listener & web dashboard")
    start_parser.add_argument("--host", help="Binding host IP")
    start_parser.add_argument("--port", "-p", type=int, help="Binding port")
    start_parser.add_argument("--reload", action="store_true", help="Auto-reload on file changes")
    
    args = parser.parse_args()
    
    if args.command == "ingest":
        handle_ingest(args)
    elif args.command == "search":
        handle_search(args)
    elif args.command == "review":
        handle_review(args)
    elif args.command == "start":
        handle_start(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
