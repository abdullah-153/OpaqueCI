import os
from typing import List, Dict, Any, Optional

try:
    from tree_sitter_languages import get_parser
    HAS_TREE_SITTER = True
except ImportError:
    HAS_TREE_SITTER = False

def get_enclosing_block_tree_sitter(file_content: str, line_no: int, language: str) -> Optional[str]:
    """
    Parses code with Tree-sitter and returns the enclosing function or class for the line (1-indexed).
    """
    if not HAS_TREE_SITTER:
        return None
        
    try:
        # Map file extensions/names to tree-sitter language names
        lang_map = {
            "python": "python",
            "py": "python",
            "javascript": "javascript",
            "js": "javascript",
            "typescript": "typescript",
            "ts": "typescript",
            "tsx": "tsx",
            "go": "go",
            "java": "java",
            "c": "c",
            "cpp": "cpp",
            "rust": "rust"
        }
        
        ts_lang = lang_map.get(language.lower())
        if not ts_lang:
            return None
            
        parser = get_parser(ts_lang)
        tree = parser.parse(bytes(file_content, "utf8"))
        root_node = tree.root_node
        
        # Traverse tree to find smallest node enclosing the line
        # Line numbers in tree-sitter are 0-indexed
        target_line = line_no - 1
        
        found_node = None
        
        def traverse(node):
            nonlocal found_node
            # Check if target line is inside this node
            start_row = node.start_point[0]
            end_row = node.end_point[0]
            
            if start_row <= target_line <= end_row:
                # We want function/method or class declarations specifically
                if node.type in ["function_definition", "method_declaration", "class_definition", "function_declaration", "method_definition"]:
                    found_node = node
                # Continue searching children for tighter match
                for child in node.children:
                    traverse(child)
                    
        traverse(root_node)
        
        if found_node:
            start_row = found_node.start_point[0]
            end_row = found_node.end_point[0]
            lines = file_content.splitlines()
            # Return function source with line references
            block_lines = lines[start_row:end_row+1]
            return "\n".join(f"{start_row + i + 1}: {line}" for i, line in enumerate(block_lines))
            
    except Exception as e:
        print(f"Tree-sitter parse error: {e}")
        
    return None

def get_enclosing_block_fallback(file_content: str, line_no: int) -> str:
    """
    Fallback parser using line indentation context.
    Returns 5 lines before and 5 lines after the line_no (1-indexed).
    """
    lines = file_content.splitlines()
    total_lines = len(lines)
    
    # 0-indexed
    target = line_no - 1
    if target < 0 or target >= total_lines:
        return ""
        
    start = max(0, target - 10)
    end = min(total_lines, target + 11)
    
    block_lines = lines[start:end]
    return "\n".join(f"{start + i + 1}: {line}" for i, line in enumerate(block_lines))

def get_code_context(file_content: str, line_no: int, file_path: str) -> str:
    """
    Resolves the semantic code context enclosing the target line.
    """
    _, ext = os.path.splitext(file_path)
    lang = ext.lstrip(".")
    
    if HAS_TREE_SITTER and lang:
        block = get_enclosing_block_tree_sitter(file_content, line_no, lang)
        if block:
            return block
            
    return get_enclosing_block_fallback(file_content, line_no)
