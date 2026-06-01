import requests
from typing import List, Dict, Any
from opaque_ci import db

def post_github_review(
    repo_full_name: str,
    pr_number: int,
    commit_sha: str,
    findings: List[Dict[str, Any]]
) -> bool:
    token = db.get_setting("git_token")
    api_url = db.get_setting("git_api_url", "https://api.github.com")
    
    if not token:
        print("Warning: GIT_TOKEN is empty. Skipping posting review upstream to GitHub.")
        return False
        
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"
    }
    
    # Format inline comments
    comments = []
    summary_body = "### OpaqueCI Security & Architecture Review Report\n"
    summary_body += "Our local, zero-trust AI engine evaluated this Pull Request.\n\n"
    
    critical_count = 0
    warning_count = 0
    opt_count = 0
    
    for f in findings:
        severity = f.get("severity", "WARNING").upper()
        if severity == "CRITICAL":
            critical_count += 1
        elif severity == "WARNING":
            warning_count += 1
        else:
            opt_count += 1
            
        file_path = f.get("file", "")
        line_no = f.get("line", 0)
        
        # Format the inline comment body
        body = f"#### 🤖 OpaqueCI: {severity} [{f.get('category', 'Issue')}]\n"
        body += f"{f.get('description', '')}\n"
        
        suggestion = f.get("suggestion", "")
        if suggestion:
            # Check if suggestion already contains suggestion tags or not
            if "```suggestion" not in suggestion:
                body += f"\n```suggestion\n{suggestion}\n```"
            else:
                body += f"\n{suggestion}"
                
        # Only add to inline comments if line is valid and not system error
        if file_path and file_path != "System" and line_no > 0:
            comments.append({
                "path": file_path,
                "line": line_no,
                "body": body
            })
            
    summary_body += f"- **Critical Issues**: {critical_count}\n"
    summary_body += f"- **Warnings**: {warning_count}\n"
    summary_body += f"- **Optimizations**: {opt_count}\n\n"
    
    if critical_count > 0:
        summary_body += "❌ **Status**: Action required. Please resolve critical security concerns before merging."
        event = "REQUEST_CHANGES"
    else:
        summary_body += "✅ **Status**: Code looks clean. No critical vulnerabilities found."
        event = "COMMENT"

    # API Payload to submit review
    # POST /repos/{owner}/{repo}/pulls/{pull_number}/reviews
    url = f"{api_url.rstrip('/')}/repos/{repo_full_name}/pulls/{pr_number}/reviews"
    
    payload = {
        "commit_id": commit_sha,
        "event": event,
        "body": summary_body
    }
    
    # We only include comments if they exist
    if comments:
        payload["comments"] = comments

    try:
        response = requests.post(url, json=payload, headers=headers)
        if response.status_code == 422:
            # 422 indicates line wasn't in the diff or format was incorrect.
            # Post a global comment instead of inline comments to avoid failing
            print("Warning: Failed to post inline comments (422). Posting global PR review instead...")
            payload_fallback = {
                "body": f"{summary_body}\n\n**Detailed Findings:**\n" + "\n".join(
                    f"* **{f.get('file')}:{f.get('line')}** [{f.get('severity')}] - {f.get('description')}" 
                    for f in findings
                )
            }
            fallback_url = f"{api_url.rstrip('/')}/repos/{repo_full_name}/issues/{pr_number}/comments"
            response = requests.post(fallback_url, json=payload_fallback, headers=headers)
            
        response.raise_for_status()
        return True
    except Exception as e:
        print(f"Error posting GitHub review: {e}")
        if 'response' in locals() and hasattr(response, 'text'):
            print(f"Response: {response.text}")
        return False

def post_gitlab_review(
    project_id: str,
    mr_iid: int,
    commit_sha: str,
    findings: List[Dict[str, Any]]
) -> bool:
    # GitLab review implementation
    token = db.get_setting("git_token")
    api_url = db.get_setting("git_api_url", "https://gitlab.com/api/v4")
    
    if not token:
        print("Warning: GIT_TOKEN is empty. GitLab integration skipped.")
        return False
        
    headers = {"PRIVATE-TOKEN": token}
    
    summary_body = "### OpaqueCI Security & Architecture Review Report\n\n"
    for f in findings:
        summary_body += f"#### [{f.get('severity')}] {f.get('category')} - {f.get('file')}:{f.get('line')}\n"
        summary_body += f"{f.get('description')}\n"
        suggestion = f.get("suggestion")
        if suggestion:
            summary_body += f"```\n{suggestion}\n```\n"
        summary_body += "---\n"
        
    # Post global notes to merge request
    # POST /projects/:id/merge_requests/:merge_request_iid/notes
    url = f"{api_url.rstrip('/')}/projects/{project_id}/merge_requests/{mr_iid}/notes"
    payload = {"body": summary_body}
    
    try:
        response = requests.post(url, json=payload, headers=headers)
        response.raise_for_status()
        return True
    except Exception as e:
        print(f"Error posting GitLab review: {e}")
        return False

def post_pr_review(
    repo_full_name: str,
    pr_number: int,
    commit_sha: str,
    findings: List[Dict[str, Any]]
) -> bool:
    provider = db.get_setting("git_provider", "github")
    if provider == "github":
        return post_github_review(repo_full_name, pr_number, commit_sha, findings)
    elif provider == "gitlab":
        return post_gitlab_review(repo_full_name, pr_number, commit_sha, findings)
    else:
        print(f"Unknown Git provider: {provider}")
        return False
