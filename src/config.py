"""Settings. Models and paths can be overridden with environment variables (used by Docker)."""
import os

EMB_MODEL = os.environ.get("EMB_MODEL", "qwen3-embedding:4b")  # must match the model used at ingest
LLM_MODEL = os.environ.get("LLM_MODEL", "qwen3:14b")            # "qwen3:8b" if you have little RAM
DB_PATH = os.environ.get("DB_PATH", "db")

LLM_OPTIONS = {"num_ctx": 8192, "temperature": 0, "seed": 42}
THINK_OPTIONS = {"num_ctx": 12288, "temperature": 0.6}          # used when thinking is on

# chunks retrieved per collection and per search query
TOP_K = {"cwe": 2, "examples": 3, "cves": 2}

MULTI_GUESS = True    # Step 1 lists 3 suspected weaknesses, each searched separately
THINK_FINAL = True    # default for analyze.py / evaluate.py: thinking on the final verdict

# web server: how much conversation history (characters) a follow-up answer may use
CHAT_HISTORY_CHARS = 20000
