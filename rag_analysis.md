# Technical Analysis: OpaqueCI RAG Retrieval Strategy

This document reviews the Retrieval-Augmented Generation (RAG) strategy deployed in OpaqueCI. It evaluates its performance characteristics, examines edge cases/failure modes in complex enterprise repositories, and outlines a roadmap for retrieval scaling.

---

## 1. Current Retrieval Workflow

OpaqueCI uses a lightweight **dense retrieval** flow utilizing:
- **Embedding Model**: `all-MiniLM-L6-v2` (384-dimensional dense vectors).
- **Vector DB**: LanceDB (serverless, disk-backed, high-speed vector query).
- **Segmentation**: Heading-based splitting (H1/H2 boundaries) for markdown documents.

### Matching Sequence:
1. A Git webhook delivers a unified `.diff`.
2. OpaqueCI parses files changed (e.g. `src/auth/jwt.py`) and extracts keywords from added/modified lines (e.g., `JWT`, `HS256`, `expire`, `verify`).
3. These terms are concatenated to form the dense vector search query: `"JWT HS256 expire verify src/auth/jwt.py"`.
4. LanceDB performs an L2 distance vector search to locate the 5 closest guideline blocks.
5. The text of these guidelines is injected into the prompt.

---

## 2. Challenges in Complex Codebase Scenarios

While simple keyword-based vector search is effective for targeted guidelines, it encounters performance bottlenecks and accuracy degradation in complex scenarios:

### Challenge A: Sparse vs. Dense Mismatch
* **Symptom**: Code guidelines often rely on exact naming conventions, framework libraries (e.g., `SQLAlchemy`, `boto3`), or specific configuration variables (e.g., `SESSION_COOKIE_HTTPONLY`). Dense vector models (like `MiniLM`) excel at semantic mapping but can miss exact keyword matches.
* **Impact**: A rule containing the literal variable `http_only=True` might not be retrieved if the code diff writes `secure=True` but omits the literal text "http_only", even though they are conceptually related.

### Challenge B: Contextual Dilution (The "Too Much Diff" Problem)
* **Symptom**: A large Pull Request modifying 20 files across 4 components (e.g., UI, database, authentication, billing) generates a massive, noisy query.
* **Impact**: Injected terms from billing (e.g. `Stripe`, `invoice`) dilute terms from security (e.g. `jwt_secret`), leading to unrelated guidelines (e.g. billing style guidelines) replacing critical security warnings in the top-5 retrieval limits.

### Challenge C: Syntax-Blind Chunking
* **Symptom**: Standard markdown splitting works on headings, but organization guidelines are often flat documents with complex subheadings.
* **Impact**: If a markdown chunk contains three subheaders, the parser might separate code snippets from the rule description that explains them, delivering fragmented chunks to the LLM.

---

## 3. RAG Performance & Optimization Roadmap

To scale OpaqueCI for enterprise-grade repositories, we propose a three-tier optimization strategy:

### Tier 1: Metadata Pre-Filtering (Implementable in LanceDB)
LanceDB supports SQL-like metadata filtering alongside vector searches. We can tag rule chunks with target directories or language extensions (`category`, `extension`) during ingestion.

```
                    ┌────────────────────────┐
                    │  Incoming Diff Event   │
                    └───────────┬────────────┘
                                │
                      [Get Changed Files]
                                │
                                ▼
                       Changed Languages?
                        (e.g., .py, .go)
                                │
                                ▼
                    ┌────────────────────────┐
                    │ LanceDB Vector Search  │
                    │ WHERE extension = 'py' │
                    └────────────────────────┘
```
* **Why it helps**: This instantly eliminates 90% of irrelevant guidelines (e.g., preventing Go concurrency guidelines from showing up for Python code reviews).

### Tier 2: Hybrid Retrieval (BM25 Keyword Matching + Dense Vectors)
Implement a hybrid search algorithm combining **BM25** (sparse search for exact keywords/library signatures) with **Dense Cosine Similarity** (for semantic concepts):

$$\text{Hybrid Score} = \alpha \cdot \text{DenseScore} + (1 - \alpha) \cdot \text{BM25Score}$$

* **Why it helps**: Captures exact syntactical tokens (like `AKIA` or `boto3`) while preserving semantic conceptual matching.

### Tier 3: Chunk-Level Hierarchical Ingestion
When ingesting documents, parse them into parent-child hierarchies:
- **Parent**: High-level rule description (e.g., "Always parameters SQL queries").
- **Child**: Individual programming language examples (e.g., Python code snippet, Go code snippet).
* **Execution**: Match against child chunks (smaller, precise vectors) but retrieve and inject the **parent** chunk to provide rich, comprehensive context.
