# ØpaqueCI

OpaqueCI is an on-premise, zero-trust, automated code review system for Git pull requests. It integrates directly with repository webhooks, retrieves company coding standards using vector semantic search (RAG), and uses local LLMs (via Ollama) or cloud providers to post comments directly back onto pull requests.

---

## Key Features

- **Guidelines-Driven Review (RAG)**: Indexes Markdown rules, styles, and policies into a LanceDB vector database. When a pull request is opened, only the relevant rules are retrieved and injected into the prompt context.
- **High-Entropy Secrets Scanner**: Instantly parses pull request diffs using pre-configured regex matches to catch leaked passwords, database credentials, and cloud secrets before sending code to LLMs.
- **AST Context Expansion**: Analyzes changed code files to extract parent classes and full function contexts using indentation and syntax mapping, providing the LLMs with a complete understanding of modifications.
- **Multi-LLM Provider Engine**: Supports local execution via Ollama (offline, zero-data leak) as well as secure cloud APIs (OpenAI, Anthropic Claude, Google Gemini, OpenRouter) and custom OpenAI-compatible endpoints.
- **Monochromatic Management Console**: A stark, clean, minimalist frontend to monitor logs, inspect scanned pull requests, update settings, upload markdown coding guidelines, and view hardware system diagnostics.

---

## System Architecture

```
                    [ GitHub / GitLab Pull Request ]
                                │
                        (Webhook Event)
                                │
                                ▼
                       [ OpaqueCI Server ]
                                │
         ┌──────────────────────┼──────────────────────┐
         ▼                      ▼                      ▼
  [ Secret Scanner ]     [ RAG Search ]       [ AST Context ]
 (High-Entropy regex)   (LanceDB Vectors)    (Full Enclosing block)
         │                      │                      │
         └──────────────────────┼──────────────────────┘
                                │
                                ▼
                       [ Prompt Assembler ]
                                │
                                ▼
                        [ LLM Engine ]
                 (Ollama / OpenAI / Claude / Gemini)
                                │
                                ▼
                    [ Git Provider Comments ]
                 (Posted inline on the PR code)
```

---

## Project Structure

- `opaque_ci/` - Main Python package.
  - `server/app.py` - FastAPI app handling webhooks, analytics, database CRUD, and hardware specs detection.
  - `rag/` - Ingestion, document parsing, and LanceDB semantic search engine.
  - `scanner/` - Credentials detector and AST enclosing block extractor.
  - `inference/` - Prompt compilers, LLM endpoint orchestrators, and Git provider API clients.
  - `config.py` & `db.py` - Database configuration, CLI parameter settings, and SQLite storage logic.
- `frontend/index.html` - Minimalist HTML / Tailwind-free styling dashboard.
- `tests/` - Automated pytest validations.
- `config/rules/` - Default seed rule templates.

---

## Installation & Setup

### 1. Prerequisites
- Python 3.9 or higher.
- (Optional) [Ollama](https://ollama.com) installed and running locally for completely offline code analysis.

### 2. Install Dependencies
Clone the repository and install the dependencies listed in `requirements.txt`:
```bash
pip install -r requirements.txt
```

### 3. Initialize & Start the Server
Start the FastAPI server via the command-line interface:
```bash
python -m opaque_ci.cli start
```
This launches the server on `http://localhost:8000/`. On first startup, the database is automatically created and populated with starter mock run logs and markdown coding guidelines (Security, Style, Performance, Architecture).

---

## Ingesting Guidelines (RAG Library)

You can ingest guidelines through the **Rules & Standards Library** in the web dashboard, or using the CLI command:
```bash
python -m opaque_ci.cli ingest /path/to/security_standard.md
```
Guidelines are parsed into logical chunks based on headings, embedded using local sentence transformers (`all-MiniLM-L6-v2`), and indexed into LanceDB.

---

## Git Webhook Integration

### For GitHub:
1. Navigate to your repository settings -> **Webhooks** -> **Add webhook**.
2. Set **Payload URL** to `http://<your-server-ip>:8000/webhooks/github`.
3. Set **Content type** to `application/json`.
4. Enter a **Secret** (e.g. matching your configured webhook Ingress Secret).
5. Select **Let me select individual events** -> check **Pull requests**.
6. Click **Add webhook**.

---

## Configuration Variables

Configure parameters by exporting environment variables, or setting them in the **Settings** panel of the Admin Console:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `OPAQUE_CI_PORT` | `8000` | Ingress server port. |
| `OPAQUE_CI_WEBHOOK_SECRET` | `opaque-default-secret` | HMAC key to verify webhook signature header. |
| `OPAQUE_CI_GIT_TOKEN` | `""` | GitHub Personal Access Token or GitLab Project Token. |
| `OLLAMA_HOST` | `http://localhost:11434` | Local host connection URL for Ollama instances. |

---

## Testing & Quality Assurance

To execute the test suite (covering signature validations, parser chunks, regex rules, and JSON extraction logic):
```bash
python -m pytest
```
