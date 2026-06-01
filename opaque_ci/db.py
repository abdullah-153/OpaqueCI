from datetime import datetime
from typing import Optional, List
from sqlmodel import Field, SQLModel, create_engine, Session, select
import json
from opaque_ci import config

# Create Engine
engine = create_engine(config.SQLITE_DB_PATH, connect_args={"check_same_thread": False})

class RuleDocument(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    title: str
    category: str  # e.g., "Security", "Style", "Performance"
    content: str
    filename: str
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    is_active: bool = Field(default=True)

class RunLog(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    repo_name: str
    pr_number: int
    commit_sha: str
    action: str  # e.g., "opened", "synchronize"
    status: str  # PENDING, SCANNING, RETRIEVING, INFERRING, SUCCESS, FAILED
    error_message: Optional[str] = None
    
    # Store JSON strings for complex fields
    issues_json: str = Field(default="[]")  # List of findings
    rules_json: str = Field(default="[]")   # List of rules triggered
    
    total_latency_ms: float = Field(default=0.0)
    inference_latency_ms: float = Field(default=0.0)
    rag_latency_ms: float = Field(default=0.0)
    
    created_at: datetime = Field(default_factory=datetime.utcnow)

    @property
    def issues(self) -> List[dict]:
        try:
            return json.loads(self.issues_json)
        except Exception:
            return []

    @issues.setter
    def issues(self, val: List[dict]):
        self.issues_json = json.dumps(val)

    @property
    def rules(self) -> List[str]:
        try:
            return json.loads(self.rules_json)
        except Exception:
            return []

    @rules.setter
    def rules(self, val: List[str]):
        self.rules_json = json.dumps(val)

class SystemSetting(SQLModel, table=True):
    key: str = Field(primary_key=True)
    value: str
    updated_at: datetime = Field(default_factory=datetime.utcnow)

def init_db():
    SQLModel.metadata.create_all(engine)
    
    # Insert default settings if they don't exist
    with Session(engine) as session:
        default_settings = [
            ("ollama_host", config.OLLAMA_HOST),
            ("ollama_model", config.OLLAMA_MODEL),
            ("git_provider", config.GIT_PROVIDER),
            ("git_token", config.GIT_TOKEN),
            ("git_api_url", config.GIT_API_URL),
            ("webhook_secret", config.WEBHOOK_SECRET),
            ("llm_provider", "ollama"),
            ("llm_api_key", ""),
            ("llm_api_url", ""),
            ("llm_model", "qwen2.5-coder:7b")
        ]
        for key, val in default_settings:
            existing = session.get(SystemSetting, key)
            if not existing:
                session.add(SystemSetting(key=key, value=val))
        session.commit()

def get_session():
    with Session(engine) as session:
        yield session

def get_setting(key: str, default: str = "") -> str:
    with Session(engine) as session:
        setting = session.get(SystemSetting, key)
        if setting:
            return setting.value
        return default

def set_setting(key: str, value: str):
    with Session(engine) as session:
        setting = session.get(SystemSetting, key)
        if setting:
            setting.value = value
            setting.updated_at = datetime.utcnow()
        else:
            setting = SystemSetting(key=key, value=value)
            session.add(setting)
        session.commit()
