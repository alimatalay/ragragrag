# Code Vulnerability RAG

A local retrieval-augmented system that checks source code for security
vulnerabilities. You paste code into Open WebUI; the system finds related CWE
definitions and vulnerable/fixed code examples, and a local LLM (via Ollama) answers
whether the code is vulnerable, which weakness it is (CWE), the vulnerable line and a fix.

```
Browser ──> Open WebUI ──> RAG server (port 8000) ──> Ollama (port 11434)
                                  │
                                  └──> db/  (ChromaDB: CWE definitions + code examples)
```

- **LLM:** `qwen3:14b` · **Embeddings:** `qwen3-embedding:4b` · **Vector DB:** ChromaDB
- No model is trained or changed. The knowledge is embedded once into `db/` and
  retrieved for every question.

---

## What you need

- Linux with **Docker** and **Docker Compose** (for the Docker setups below)
- **Ollama** installed and running on the same machine
- About **16 GB RAM**; a GPU makes it much faster but is not required
- Disk: about 12 GB for the models, plus a few GB for the Open WebUI image

## 1. Pull the models

```
ollama pull qwen3:14b
ollama pull qwen3-embedding:4b
```

> Low on memory? Use `qwen3:8b` instead and set `LLM_MODEL = "qwen3:8b"` in `src/config.py`.
> The embedding model must stay the same as the one used to build `db/`.

## 2. Get the data

Put these files in the `data/` folder:

| File | Where to get it |
|---|---|
| `examples.json` | included |
| `cwe.csv` | https://cwe.mitre.org/data/downloads.html → "Research Concepts" (view 1000) CSV, unzip, rename to `cwe.csv` |
| `kev.json` *(optional)* | CISA KEV catalog → `known_exploited_vulnerabilities.json`, rename to `kev.json`. Only needed for the `/cve` reference mode. |

## 3. Build the knowledge database (once, a few minutes)

```
docker compose run --rm rag python src/ingest_all.py --reset
```

This embeds the data through your Ollama and writes the `db/` folder.
Run it again (with `--reset`) after changing `examples.json` or the embedding model.

> The `db/` folder is created by the container as root. To delete it later, use
> `sudo rm -rf db`.

---

## 4a. Setup A: everything in Docker (RAG server + Open WebUI)

For a machine **without** Open WebUI.

```
docker compose up -d --build
```

Open **http://localhost:8080** (the first start can take a minute or two). There is no
login, and the model dropdown shows **`vuln-rag`**. Thinking is on by default (several
minutes per analysis, most accurate); start a message with `/nothink` for a faster answer
(about a minute). See the commands in step 5.

Both containers use the host network, so they reach Ollama at `127.0.0.1:11434`
without any extra settings.

Start / stop: `docker compose up -d` / `docker compose down` (run in this folder).

## 4b. Setup B: connect an Open WebUI you already have

For a machine that **already runs Open WebUI** in Docker.

**Step 1: start only the RAG server**

```
docker compose -f docker-compose.rag-only.yml up -d --build
```

It listens on port 8000 and restarts automatically after a reboot.

*Without Docker (any OS):* create a Python environment, `pip install -r requirements.txt`,
build the database with `python src/ingest_all.py --reset`, then
`uvicorn server:app --app-dir src --host 0.0.0.0 --port 8000`.

**Step 2: add the connection in Open WebUI** (once)

1. **Admin Panel → Settings → Connections**
2. Under **OpenAI API**, click **+**
3. **URL:** see the table below. **API key:** any text, e.g. `local`
4. Click the verify button, then **Save**. Refresh the page.

`vuln-rag` now appears in the model dropdown next to your other models.

| How your Open WebUI container was started | URL to use |
|---|---|
| with `--network=host` | `http://127.0.0.1:8000/v1` |
| with `--add-host=host.docker.internal:host-gateway` (Open WebUI's standard command), or Docker Desktop | `http://host.docker.internal:8000/v1` |
| any other Docker setup on Linux | `http://172.17.0.1:8000/v1` |

> Open WebUI settings such as system prompt or temperature do not change this model:
> the RAG server uses its own prompts and the settings in `src/config.py`.

---

## 5. Test it

**Check the server**
```
curl http://127.0.0.1:8000/health        # {"status":"ok"}
curl http://127.0.0.1:8000/v1/models     # vuln-rag
docker compose exec rag python -c "import rag; print(rag.client.get_collection('examples').count())"   # 345
```
(In Setup B, add `-f docker-compose.rag-only.yml` after `docker compose`.)

**Try it in the chat.** Pick `vuln-rag`, paste code **inside a code block**, and send:

````
```python
import sqlite3

def find_user(conn, username):
    query = f"SELECT id, email FROM users WHERE username = '{username}'"
    return conn.execute(query).fetchone()
```
````

You should see:
1. A collapsible block with the pipeline steps: the suspected weaknesses, the search,
   and the model's reasoning (unless `/nothink`)
2. The answer: `VERDICT: VULNERABLE`, `CWE: 89`, the vulnerable line and a fix
3. A collapsible **References used by the RAG** section with the retrieved material

Then ask a follow-up without code, e.g. `why is this CWE-89?`. Follow-ups are answered
from the conversation (code, verdict, references) without a new search.

**More test files** are in `tests/` (vulnerable and safe versions, e.g.
`h_report_sql.java` / `h_report_safe.java`). Paste one in a code block and compare
with `tests/labels_holdout.json`.

**Commands** (at the start of a message, they can be combined, e.g. `/nothink /cve`):

| Command | Effect |
|---|---|
| `/think` · `/nothink` (or `/no_think`) | thinking on / off for this message (default: on) |
| `/cwe` | references: CWE definitions + code examples (default) |
| `/cve` | references: CVEs only (experimental, see Results) |
| `/cwe /cve` | references: both |
| `/analyze` | run the RAG pipeline on the message, even without a code block |
| `/chat` | plain answer, no RAG, even if the message contains code |
| `/help` | list the commands |

**Tips**
- Put code in a code block. Unmarked code is detected when it has at least 3
  code-like lines; for a one-liner use `/analyze`.
- Start a **new chat** for each new piece of code.
- Paste the function(s) that handle the input, not a whole project (see Limitations).
- File upload is not supported yet: paste the code instead.

---

## Command line and evaluation

Run inside the container (`docker compose exec rag ...`) or in a Python environment:

```
python src/analyze.py tests/login_sql.py                    # one file (thinking per config.py)
python src/analyze.py tests/login_sql.py --no-think         # faster
python src/analyze.py tests/login_sql.py --no-rag           # baseline without retrieval
python src/analyze.py tests/login_sql.py --show-context     # show retrieved chunks
python src/analyze.py tests/login_sql.py --refs cve         # references: cwe (default), cve, both

python src/evaluate.py --labels tests/labels_holdout.json --mode both --out results/holdout.csv
```

`evaluate.py` runs every labeled file with and without RAG and prints accuracy,
false positives/negatives and correct CWE (an answer counts when it names one of the
file's accepted CWE IDs anywhere in the text).

## Configuration (`src/config.py`)

| Setting | Meaning |
|---|---|
| `LLM_MODEL`, `EMB_MODEL` | Ollama models (the embedding model must match `db/`) |
| `REFS` | chunks retrieved per collection and per search, for each reference mode (`cwe`, `cve`, `both`) |
| `DEFAULT_REFS` | reference mode used without a command (`cwe`) |
| `MULTI_GUESS` | search with the LLM's 3 suspected weaknesses instead of 1 |
| `THINK_FINAL` | thinking on for `analyze.py` / `evaluate.py` |
| `WEB_THINK_DEFAULT` | thinking on in the web UI unless the message says `/nothink` |

After editing, run `docker compose restart rag` (the code folder is mounted into the container).

## How it works

1. **Suspects:** the LLM lists the 3 most likely weaknesses in the code, in plain words.
2. **Retrieval:** each suspect is embedded and searched in the CWE definitions and the
   345 code examples; the results are merged, and the CWE definitions of the retrieved
   examples are added by ID.
3. **Verdict:** the LLM reads the code plus the retrieved material and answers with the
   verdict, CWE, vulnerable line and fix.

The server sends code to this pipeline, and follow-up questions directly to the LLM with
the conversation history.

## Results (held-out set: 20 unseen files, 12 vulnerable and 8 safe)

| Setup | Accuracy | False alarms | Missed | Correct CWE |
|---|---|---|---|---|
| qwen3:14b, no RAG | 15/20 | 5 | 0 | 7/12 |
| qwen3:14b, no RAG, thinking | 19/20 | 1 | 0 | 8/12 |
| RAG with KEV CVEs | 18/20 | 1 | 1 | 11/12 |
| RAG with KEV CVEs, thinking | 20/20 | 0 | 0 | 12/12 |
| RAG without CVEs | 19/20 | 1 | 0 | 12/12 |

One run each; thinking runs use sampling, so results can vary slightly between runs.
Reasoning mainly improved the vulnerable/safe decision, retrieval mainly improved naming
the right weakness. The KEV CVEs did not help the verdict: they describe products, not
code patterns.

## Limitations

- Works best on single functions or short files (up to a few hundred lines). Longer
  code exceeds the context window, and the answer reports one main weakness per analysis.
- Does not follow code across files, and does not check dependency versions
  (use `npm audit` / `pip-audit` for that).
- Detects new instances of known weakness types, which most zero-days are, but not an
  entirely new class of weakness.
- Suggested fixes are not compiled or tested; review them before use.

## Troubleshooting

| Problem | Fix |
|---|---|
| Models not in the dropdown | Is the RAG server running (`docker ps`)? Check the connection URL (Setup B), then refresh the page. |
| "Connection error" in the chat | `docker compose logs -f rag` shows the server's error. |
| `no configuration file provided` | Run `docker compose` commands inside this folder. |
| Very slow | Normal on CPU or a small GPU; start messages with `/nothink`, or use `qwen3:8b`. |
| Empty answer with thinking | The reasoning filled the context; try again or use `/nothink`. |
| Errors reading `db/` | Rebuild it: `sudo rm -rf db`, then step 3. |
