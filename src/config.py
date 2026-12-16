"""Settings. Models and paths can be overridden with environment variables (used by Docker)."""
import os

EMB_MODEL = os.environ.get("EMB_MODEL", "qwen3-embedding:4b")  # must match the model used at ingest
LLM_MODEL = os.environ.get("LLM_MODEL", "qwen3:14b")            # "qwen3:8b" if you have little RAM
DB_PATH = os.environ.get("DB_PATH", "db")

LLM_OPTIONS = {"num_ctx": 8192, "temperature": 0, "seed": 42}
THINK_OPTIONS = {"num_ctx": 12288, "temperature": 0.6}          # used when thinking is on

# References: chunks retrieved per collection and per search query.
# Which set is used is chosen per message in the web UI (/cwe, /cve) or with --refs.
REFS = {
    "cwe":  {"cwe": 2, "examples": 3, "cves": 0},   # default: CWE definitions + code examples
    "cve":  {"cwe": 0, "examples": 0, "cves": 2},   # /cve: CVE entries only
    "both": {"cwe": 2, "examples": 3, "cves": 2},   # /cwe /cve: everything
}
DEFAULT_REFS = "cwe"
TOP_K = REFS[DEFAULT_REFS]

MULTI_GUESS = True        # Step 1 lists 3 suspected weaknesses, each searched separately
THINK_FINAL = True        # analyze.py / evaluate.py: thinking on the final verdict
WEB_THINK_DEFAULT = True  # web UI: thinking on unless the message says /nothink

# web server: how much conversation history (characters) a follow-up answer may use
CHAT_HISTORY_CHARS = 20000
