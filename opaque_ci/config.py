import os
from pathlib import Path

# Paths
BASE_DIR = Path(os.environ.get("OPAQUE_CI_DIR", Path.home() / ".opaque-ci"))
BASE_DIR.mkdir(parents=True, exist_ok=True)

DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

LANCE_DB_PATH = os.environ.get("LANCE_DB_PATH", str(DATA_DIR / "lancedb"))
SQLITE_DB_PATH = os.environ.get("SQLITE_DB_PATH", f"sqlite:///{DATA_DIR}/opaque_ci.db")

# Host / Ports
HOST = os.environ.get("OPAQUE_CI_HOST", "0.0.0.0")
PORT = int(os.environ.get("OPAQUE_CI_PORT", 8000))

# Webhook Security
WEBHOOK_SECRET = os.environ.get("OPAQUE_CI_WEBHOOK_SECRET", "opaque-default-secret")

# Git Provider Config
GIT_PROVIDER = os.environ.get("OPAQUE_CI_GIT_PROVIDER", "github")  # 'github' or 'gitlab'
GIT_TOKEN = os.environ.get("OPAQUE_CI_GIT_TOKEN", "")
GIT_API_URL = os.environ.get("OPAQUE_CI_GIT_API_URL", "https://api.github.com" if GIT_PROVIDER == "github" else "https://gitlab.com/api/v4")

# Local Inference Config
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:7b")

# Embedding Config
EMBEDDING_MODEL = os.environ.get("EMBEDDING_MODEL", "all-MiniLM-L6-v2")

# Static Scanning Limits
MAX_DIFF_SIZE_BYTES = int(os.environ.get("MAX_DIFF_SIZE_BYTES", 500 * 1024))  # 500KB limit
