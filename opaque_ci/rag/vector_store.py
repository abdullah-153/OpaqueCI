import lancedb
import pyarrow as pa
from typing import List, Dict, Any
import numpy as np
import os
from sentence_transformers import SentenceTransformer
from opaque_ci import config

_model_cache = None

def get_embedding_model():
    global _model_cache
    if _model_cache is None:
        # Load local or remote model
        model_name = config.EMBEDDING_MODEL
        # In air-gapped systems, config.EMBEDDING_MODEL can point to a local directory
        _model_cache = SentenceTransformer(model_name)
    return _model_cache

class LanceDBStore:
    def __init__(self):
        self.db_path = config.LANCE_DB_PATH
        # Ensure parent folder exists
        os.makedirs(self.db_path, exist_ok=True)
        self.db = lancedb.connect(self.db_path)
        self.table_name = "guidelines"
        self._init_table()

    def _init_table(self):
        # We need a schema for LanceDB
        # all-MiniLM-L6-v2 vector dimension is 384
        try:
            model = get_embedding_model()
            dim = model.get_sentence_embedding_dimension()
        except Exception:
            dim = 384  # Default fallback dimension
            
        schema = pa.schema([
            pa.field("vector", pa.list_(pa.float32(), dim)),
            pa.field("id", pa.string()),
            pa.field("title", pa.string()),
            pa.field("category", pa.string()),
            pa.field("content", pa.string()),
            pa.field("filename", pa.string())
        ])
        
        # Open or create table
        if self.table_name in self.db.table_names():
            self.table = self.db.open_table(self.table_name)
        else:
            self.table = self.db.create_table(self.table_name, schema=schema)

    def add_guidelines(self, docs: List[Dict[str, Any]]):
        """
        Expects docs: list of dicts with keys: id, title, category, content, filename
        """
        if not docs:
            return
            
        model = get_embedding_model()
        texts = [doc["content"] for doc in docs]
        vectors = model.encode(texts, convert_to_numpy=True).astype(np.float32).tolist()
        
        data = []
        for doc, vector in zip(docs, vectors):
            data.append({
                "vector": vector,
                "id": str(doc.get("id", "")),
                "title": doc.get("title", ""),
                "category": doc.get("category", ""),
                "content": doc.get("content", ""),
                "filename": doc.get("filename", "")
            })
            
        self.table.add(data)

    def delete_guidelines_by_file(self, filename: str):
        """
        Remove guidelines associated with a file
        """
        # LanceDB supports SQL-like deletion
        self.table.delete(f"filename = '{filename}'")

    def search_relevant_guidelines(self, query_text: str, limit: int = 5) -> List[Dict[str, Any]]:
        """
        Embeds the query text and searches LanceDB
        """
        try:
            model = get_embedding_model()
            query_vector = model.encode(query_text, convert_to_numpy=True).astype(np.float32).tolist()
            
            # Run similarity search
            results = self.table.search(query_vector).limit(limit).to_list()
            
            # Return list of results formatted nicely, removing vectors to save bandwidth
            output = []
            for r in results:
                output.append({
                    "id": r["id"],
                    "title": r["title"],
                    "category": r["category"],
                    "content": r["content"],
                    "filename": r["filename"],
                    "score": float(r.get("_distance", 1.0))  # LanceDB returns distance (lower is closer)
                })
            return output
        except Exception as e:
            print(f"Error searching vector store: {e}")
            return []
