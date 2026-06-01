import re
from typing import List, Dict, Any
import hashlib

def parse_markdown_guidelines(content: str, filename: str) -> List[Dict[str, Any]]:
    """
    Parses a markdown string and splits it into logical sections by H1/H2 headers.
    Returns a list of guideline objects ready for ingestion.
    """
    # Try to find standard YAML front matter or use default category
    category = "General"
    title_override = None
    
    # Check for simple front matter e.g.
    # ---
    # category: Security
    # ---
    front_matter_match = re.match(r"^---\s*\n(.*?)\n---\s*\n", content, re.DOTALL)
    body_content = content
    if front_matter_match:
        front_matter = front_matter_match.group(1)
        body_content = content[front_matter_match.end():]
        
        # Simple key-value parser for front matter
        for line in front_matter.split("\n"):
            if ":" in line:
                key, val = line.split(":", 1)
                key = key.strip().lower()
                val = val.strip()
                if key == "category":
                    category = val
                elif key == "title":
                    title_override = val

    # Split body content by markdown headers (H1, H2, or H3)
    # Match headers starting with #, ##, or ###
    pattern = r"(^|\n)(?=(?P<header>#{1,3}\s+.+))"
    sections = list(re.finditer(pattern, body_content))
    
    chunks = []
    
    if not sections:
        # No headers found, treat the entire document as a single chunk
        title = title_override or filename.replace(".md", "").replace("_", " ").title()
        chunk_id = hashlib.md5(content.encode("utf-8")).hexdigest()
        chunks.append({
            "id": chunk_id,
            "title": title,
            "category": category,
            "content": f"# {title}\n\n{content.strip()}",
            "filename": filename
        })
        return chunks

    for i in range(len(sections)):
        start = sections[i].start()
        end = sections[i+1].start() if i + 1 < len(sections) else len(body_content)
        
        section_text = body_content[start:end].strip()
        if not section_text:
            continue
            
        # Parse the title from the first header line
        first_line = section_text.split("\n")[0]
        header_text = re.sub(r"^#{1,3}\s+", "", first_line).strip()
        
        # Clean up double newlines
        content_body = section_text
        
        chunk_id = hashlib.md5(f"{filename}_{header_text}_{i}".encode("utf-8")).hexdigest()
        chunks.append({
            "id": chunk_id,
            "title": header_text,
            "category": category,
            "content": content_body,
            "filename": filename
        })
        
    return chunks
