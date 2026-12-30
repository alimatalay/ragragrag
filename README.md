# Code Vulnerability RAG

## Collaborators

```
İsmet Alim Atalay - 23118080771
Serhat Çakır - 23118080014
Anton Nunez - 26118080901
```

---

A local retrieval-augmented system that checks source code for security vulnerabilities, with two checks that work together:

- **Code check (`/cwe`):** is the code itself vulnerable? It retrieves related CWE definitions and vulnerable/fixed code examples, and a local LLM answers with a verdict, the weakness (CWE), the vulnerable line and a fix.
- **Dependency check (`/cve`):** do the libraries and versions the code uses have known vulnerabilities? Versions are compared exactly against the GitHub Advisory Database (about 33,000 reviewed advisories), and the result is printed as computed. No model writes it.

Everything runs offline once the data is downloaded. You paste code into Open WebUI and get the answer there.

```
Browser ──> Open WebUI ──> RAG server (port 8000) ──> Ollama (port 11434)
                                  │
                                  └──> db/  (ChromaDB: CWE definitions, code examples,
                                             GitHub advisories)
```

- **LLM:** `qwen3:14b` · **Embeddings:** `qwen3-embedding:4b` · **Vector DB:** ChromaDB
- No model is trained or changed. The knowledge is embedded once into `db/` and retrieved for every question.

---

## What you need

- Linux with **Docker** and **Docker Compose** (for the Docker setups below)
- **Ollama** installed and running on the same machine
- About **16 GB RAM**. It runs on CPU; a GPU makes it much faster but isn't required.
- Disk: about 12 GB for the models, about 1 GB for the advisory data, plus a few GB for the Open WebUI image

## 1. Pull the models

```
ollama pull qwen3:14b
ollama pull qwen3-embedding:4b
```

> Low on memory? Use `qwen3:8b` instead and set `LLM_MODEL = "qwen3:8b"` in `src/config.py`. The embedding model must stay the same as the one used to build `db/`.

## 2. Get the data

Put these in the `data/` folder:

| File | Where to get it |
|---|---|
| `examples.json` | included (348 vulnerable/fixed code pairs) |
| `cwe.csv` | https://cwe.mitre.org/data/downloads.html → "Research Concepts" (view 1000) CSV, unzip, rename to `cwe.csv` |
| `advisory-database/` | GitHub Advisory Database, reviewed advisories only (command below) |

Download the advisories (only the `github-reviewed` folder, about 39,000 small JSON files):

```
git clone --depth 1 --filter=blob:none --sparse https://github.com/github/advisory-database.git data/advisory-database
git -C data/advisory-database sparse-checkout set advisories/github-reviewed
git -C data/advisory-database log -1 --format=%cd      # snapshot date, note it for your results
```

To update it later, run `git -C data/advisory-database pull`, then the advisory ingest in step 3 again with `--reset`.

## 3. Build the knowledge database (once)

```
# CWE definitions + code examples: a few minutes
docker compose run --rm rag python src/ingest_all.py --reset

# advisories for the dependency check: the longest step, run one ecosystem at a time if you like
docker compose run --rm rag python src/advisories.py --ecosystem PyPI --ecosystem npm --ecosystem Maven --ecosystem Packagist
```

These embed the data through your Ollama and write the `db/` folder. The advisory ingest stores one chunk per advisory and package (PyPI 7,960, npm 8,824, Maven 8,902, Packagist 7,389; 33,075 in total for the 2026-12-29 snapshot).

- Run `ingest_all.py --reset` again after changing `examples.json` or the embedding model.
- `src/add_examples.py` adds new examples to `examples.json` and embeds only those, without a full re-ingest.

> The `db/` folder is created by the container as root. To delete it later, use `sudo rm -rf db`.

---

## 4a. Setup A: everything in Docker (RAG server + Open WebUI)

For a machine **without** Open WebUI.

```
docker compose up -d --build
```

Open **http://localhost:8080** (the first start can take a minute or two). There is no login, and the model dropdown shows **`vuln-rag`**. Thinking is on by default (most accurate, but several minutes per analysis). Start a message with `/nothink` for a faster answer. See the commands in step 5.

Both containers use the host network, so they reach Ollama at `127.0.0.1:11434` without any extra settings.

Start / stop: `docker compose up -d` / `docker compose down` (run in this folder).

## 4b. Setup B: connect an Open WebUI you already have

For a machine that **already runs Open WebUI** in Docker.

**Step 1: start only the RAG server**

```
docker compose -f docker-compose.rag-only.yml up -d --build
```

It listens on port 8000 and restarts automatically after a reboot.

*Without Docker (any OS):* create a Python environment, run `pip install -r requirements.txt`, build the database with the step 3 commands (without `docker compose run --rm rag`), then run `uvicorn server:app --app-dir src --host 0.0.0.0 --port 8000`.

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

> Open WebUI settings such as the system prompt or temperature don't change this model: the RAG server uses its own prompts and the settings in `src/config.py`.
> For faster replies, turn off Open WebUI's background tasks (title, tags, follow-up suggestions) under **Admin Panel → Settings → Interface**. Setup A already does this.

---

## 5. Test it

**Check the server**
```
curl http://127.0.0.1:8000/health        # {"status":"ok"}
curl http://127.0.0.1:8000/v1/models     # vuln-rag
docker compose exec rag python -c "import rag; c = rag.client; print(c.get_collection('examples').count(), c.get_collection('advisories').count())"   # 348 33075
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
1. A collapsible block with the pipeline steps: the suspected weaknesses, the search, and the model's reasoning (unless `/nothink`)
2. The answer: `VERDICT: VULNERABLE`, `CWE: 89`, the vulnerable line and a fix
3. A collapsible **References used by the RAG** section with the retrieved material

Then ask a follow-up without code, e.g. `why is this CWE-89?`. Follow-ups are answered from the conversation (code, verdict, references) without a new search.

**Try the dependency check.** Send `/cve` followed by code that includes its manifest or versions, for example:

````
/cve
```php
<?php
// composer.json: "phpmailer/phpmailer": "5.2.17"
$mail = new PHPMailer();
$mail->setFrom($_POST['email'], $_POST['name']);
```
````

The answer is computed, with one model call only to order the list:
```
STACK: AFFECTED
- Packagist phpmailer/phpmailer 5.2.17: AFFECTED by 8 of 14 known advisories. Upgrade to at least 6.5.0.
  - GHSA-5f37-gxvh-23v6 (CVE-2016-10033, CWE-77, CWE-88, CRITICAL): Remote code execution in PHPMailer. Affected: >= 5.0.0, < 5.2.18. Fixed in 5.2.18.
  - ...
  - and 4 more (most relevant to this code listed first).
```

**Commands** go at the start of a message and can be combined, e.g. `/nothink /cwe /cve`:

| Command | Effect |
|---|---|
| `/think` · `/nothink` (or `/no_think`) | thinking on / off for this message (default: on) |
| `/cwe` | code check: CWE definitions + code examples (default) |
| `/cve` | dependency check only: computed list, no verdict on the code |
| `/cwe /cve` | both: the model's code verdict, then the computed dependency list |
| `/analyze` | run the pipeline on the message, even without a code block |
| `/chat` | plain answer, no RAG, even if the message contains code |
| `/help` | list the commands (answered immediately, even while another analysis runs) |

**Dependency check results**

| Status | Meaning |
|---|---|
| `AFFECTED` | a version is inside an advisory's affected range; shows the upgrade target that fixes all of them |
| `CHECK VERSION` | package found without a version (e.g. only `import flask`); lists the ranges to compare yourself |
| `NOT AFFECTED` | versions given, none affected |
| `NONE DETECTED` | no PyPI / npm / Maven / Packagist dependency found (e.g. C code, standard library only) |
| `UNAVAILABLE` | the advisories collection isn't built (step 3) |

Versions are read from `requirements.txt`-style lines (`name==1.2.3`), `package.json` / `composer.json` lines (`"name": "1.2.3"`), Maven coordinates (`group:artifact:1.2.3`) and `pom.xml` blocks, also inside comments. Imports alone give the package without a version.

**Tips**
- Put code in a code block. Unmarked code is detected when it has at least 3 code-like lines; for a one-liner use `/analyze`.
- Start a **new chat** for each new piece of code.
- Paste the function(s) that handle the input, not a whole project (see Limitations).
- Pasting is the most reliable. For attached files, the server only sees the text Open WebUI passes on.
- The server runs one analysis at a time (the GPU is shared). A second request shows "Waiting for another request to finish...". **Stop** in the chat cancels the running analysis.

---

## Command line and evaluation

Run these inside the container (`docker compose exec rag ...`) or in a Python environment:

```
python src/analyze.py tests/h_report_sql.java                   # one file (thinking per config.py)
python src/analyze.py tests/h_report_sql.java --no-think        # faster
python src/analyze.py tests/h_report_sql.java --no-rag          # baseline without retrieval
python src/analyze.py tests/h_report_sql.java --show-context    # show the retrieved chunks
python src/analyze.py testset/p_theme_page.php --refs cve       # references: cwe (default), cve, both

python src/evaluate.py --labels tests/labels_holdout.json --mode both --out results/holdout.csv
python src/evaluate.py --labels testset/labels_product.json --stack-only    # no model, seconds
```

`evaluate.py` prints accuracy, false alarms, missed vulnerabilities and correct CWE. Options:

| Option | Meaning |
|---|---|
| `--mode rag / no_rag / both` | with retrieval, without it, or both |
| `--refs cwe / cve / both` | which check (as the chat commands) |
| `--think` / `--no-think` | override `THINK_FINAL` |
| `--stack-only` | score only the dependency check: computed, no model call |
| `--resume` | continue a stopped run: answers are saved to the CSV as they finish |
| `--files a,b` | only files whose name contains `a` or `b` |

Scoring rules:
- A **CWE** counts only when the verdict is VULNERABLE and the model's own text names one of the file's accepted CWE IDs. The computed dependency list is not counted.
- The **stack check** counts a file as correct when its target CVE is reported as affecting the version (`"stack": "affected"`) or as not affecting it (`"fixed"`).
- `code-decided files` scores the product files where only the code can decide (`"check": "cwe"`).

Test files are read from the folder of the labels file. Long runs can be started in the background:

```
nohup docker compose exec -T rag python src/evaluate.py --labels testset/labels_product.json --mode rag --refs both --no-think --resume --out results/testset_product.csv > results/log.txt 2>&1 &
```

## Configuration (`src/config.py`)

| Setting | Meaning |
|---|---|
| `LLM_MODEL`, `EMB_MODEL` | Ollama models (the embedding model must match `db/`) |
| `REFS` | chunks retrieved per collection and per search, for each mode (`cwe`, `cve`, `both`) |
| `DEFAULT_REFS` | reference mode used without a command (`cwe`) |
| `MULTI_GUESS` | search with the LLM's 3 suspected weaknesses instead of 1 |
| `THINK_FINAL` | thinking on for `analyze.py` / `evaluate.py` |
| `WEB_THINK_DEFAULT` | thinking on in the web UI unless the message says `/nothink` |
| `ADVISORY_DIR` | where the downloaded advisories are |
| `STACK_ECOSYSTEMS` | ecosystems the dependency check reads (PyPI, npm, Maven, Packagist) |
| `STACK_PER_PACKAGE`, `STACK_MAX` | advisories listed per package / in total (the counts and upgrade target always cover all of them) |
| `CHAT_HISTORY_CHARS` | conversation history a follow-up answer may use |

After editing, run `docker compose restart rag` (the code folder is mounted into the container).

## How it works

**Code check (`/cwe`)**
1. **Suspects:** the LLM lists the 3 most likely weaknesses in the code, in plain words (no thinking, so it's fast).
2. **Retrieval:** each suspect is embedded and searched in the CWE definitions and the code examples. The results are merged, and the CWE definitions of the retrieved examples are added by ID.
3. **Verdict:** the LLM reads the code plus the retrieved material and answers with the verdict, CWE, vulnerable line and fix (with thinking, unless `/nothink`).

**Dependency check (`/cve`)**
1. **Find dependencies** (no LLM): manifests, version lines and imports are parsed. Standard-library imports are skipped.
2. **Exact lookup:** all advisories for each package are fetched from ChromaDB by a metadata filter (ecosystem + package), not by similarity.
3. **Version comparison** in Python: OSV range rules, PEP 440 for PyPI, and a version comparator for npm / Maven / Packagist. For each package, it computes how many advisories affect the version and the lowest version that fixes all of them.
4. **Ordering:** Step 1 also writes one "usage" line per library (how the code uses it). Advisories are ordered by similarity to that line, plus a small severity bonus. This only decides which advisories are listed first.
5. **Output:** the list is printed from the computed data. In `/cve` there's no verdict call, so it's fast. In `/cwe /cve`, the model sees the facts as reference, writes the code verdict, and the list is appended.

The server sends code to this pipeline, and follow-up questions directly to the LLM with the conversation history.

## Results

All runs used `qwen3:14b` on a laptop (RTX 2060 6 GB, 16 GB RAM; the model runs about 60% on CPU, 40% on GPU, roughly 12 minutes per file with thinking). There was one run each, and thinking runs use sampling, so results can vary slightly between runs.

### Earlier test sets (`tests/`)

These sets were used during development: prompts, retrieval settings and examples were adjusted after looking at them. Some runs used a CISA KEV collection (known exploited CVEs, searched by similarity) that was **removed afterwards**: those rows come from earlier versions of the code, which are kept in the git history.

**Held-out set** (`labels_holdout.json`: 20 files, 12 vulnerable / 8 safe). This was the design at the time, when the reference set still included KEV CVEs:

| Setup | Accuracy | False alarms | Missed | Correct CWE* |
|---|---|---|---|---|
| no RAG | 15/20 | 5 | 0 | 7/12 |
| no RAG, thinking | 19/20 | 1 | 0 | 8/12 |
| RAG (CWE + examples + KEV CVEs) | 18/20 | 1 | 1 | 11/12 |
| RAG (CWE + examples + KEV CVEs), thinking | 20/20 | 0 | 0 | 12/12 |
| RAG (CWE + examples), no KEV | 19/20 | 1 | 0 | 12/12 |

**Weakness set** (`labels_weakness.json`: 20 files, 12 / 8), thinking on:

| Setup | Accuracy | False alarms | Missed | Correct CWE (strict) |
|---|---|---|---|---|
| no RAG | 17/20 | 2 | 1 | 6/12 |
| RAG (`/cwe`) | 19/20 | 0 | 1 | 8/12 |

**Product set** (`labels_product.json`: 20 files, 12 / 8), no thinking:

| Setup | Accuracy | False alarms | Missed | Correct CWE* | Named CVE |
|---|---|---|---|---|---|
| no RAG | 11/20 | 8 | 1 | 4/12 | n/a |
| RAG with KEV CVEs only (old `/cve`) | 12/20 | 4 | 4 | 7/12 | 2/12 |
| **Dependency check (new `/cve`)** | **stack check 17/18** | n/a | n/a | n/a | n/a |

\* These earlier CWE columns counted an ID mentioned anywhere in the answer. `evaluate.py` now uses the strict rule above, so new numbers are directly comparable only with the "strict" column.

The dependency check result uses the full advisory snapshot of 2026-12-29 and needs no model. Its only miss is `p_function_router.java`: the Spring Cloud Function advisory is filed under `spring-cloud-function-context`, while the file declares `spring-cloud-function-web`, which pulls that in as a transitive dependency.

What these runs showed:
- **Thinking** mainly improved the vulnerable/safe decision. **Retrieval** mainly improved naming the right weakness.
- **KEV CVEs didn't help the code verdict.** They describe products, not code patterns, and a similarity search can't tell whether a CVE applies to *your* version. That's why KEV was replaced by the version-aware dependency check and then removed.
- **Version twins** (same code, different library version) failed in every code-check mode, because the code is identical. The dependency check tells all of them apart.
- **Library bugs are invisible to the code check.** In `p_contact_form.php`, `setFrom($_POST['email'])` is normal use of the API; it's only dangerous because PHPMailer 5.2.17 had a bug (CVE-2016-10033). The code check guessed XSS, and the dependency check listed the right CVE with "upgrade to at least 6.5.0".
- **Newer fixes can cause false alarms.** `p_backup_restore_safe.py` uses `tarfile.extractall(..., filter="data")`, the Python 3.12 fix for tar path traversal, and the model still called it CWE-22. As a fix, three archive-extraction examples were added to `examples.json` (`"source": "added_after_tests"`). Because they were added after seeing this failure, that file no longer counts as unseen.
- **The database moves.** The "safe" twins `lodash 4.17.21`, `log4j 2.17.1`, `spring 5.3.18` and `next 15.2.3` are fixed for their target CVE, but newer advisories in the snapshot affect them, so their status line says AFFECTED. The stack score counts the target CVE, so it isn't affected.

### New test set (`testset/`)

40 files written after development and **not used for any tuning**: 20 weakness files and 20 product files, each 12 vulnerable / 8 safe twins. The product files are split into version twins, usage twins and library bugs, and each has a `check` field saying which check is responsible for it. See `testset/README.md`.

| Run | Result |
|---|---|
| Dependency check (`--stack-only`, 2026-12-29 snapshot) | **20/20**; every safe version twin is NOT AFFECTED by any advisory |
| Code check, weakness set | not run yet: `--labels testset/labels_weakness.json --mode both --refs cwe` |
| Both checks, product set | not run yet: `--labels testset/labels_product.json --mode rag --refs both` |

The weakness bugs were confirmed by running the code: AddressSanitizer for the C files, a `../../etc/passwd` request against the Go handler, and bypass inputs for the redirect check. Every vulnerable file shows the bug, and every safe twin blocks it.

## Files

| Path | Contents |
|---|---|
| `src/server.py` | OpenAI-compatible server for Open WebUI (commands, streaming, cancel, queue) |
| `src/rag.py` | the pipeline: suspects, retrieval, verdict |
| `src/dependencies.py` | finds packages and versions in code (no LLM) |
| `src/advisories.py` | advisory ingest, version comparison, dependency check and its output |
| `src/ingest_all.py`, `src/add_examples.py` | build the CWE and examples collections, add examples |
| `src/analyze.py`, `src/evaluate.py` | command-line analysis and scoring |
| `src/config.py` | settings |
| `data/` | `examples.json`, `cwe.csv`, `advisory-database/` (download) |
| `tests/` | development test sets and their labels (results above) |
| `testset/` | new unseen test set (see `testset/README.md`) |
| `db/`, `results/` | built database and evaluation CSVs (not in git) |

## Limitations

- **One file at a time:** works best on single functions or short files (up to a few hundred lines). Longer code exceeds the context window, the answer reports one main weakness per analysis, and code isn't followed across files.
- **Known weakness types:** it detects new instances of known weakness types, which most zero-days are, but not an entirely new class of weakness.
- **Dependency check scope:**
  - It says which advisories affect a version, not whether your code reaches the vulnerable function. For that judgment, ask a follow-up such as `/chat which of these advisories applies to my code?`.
  - It covers only PyPI, npm, Maven and Packagist. It doesn't cover C/C++, Go, Ruby or .NET packages, or the language runtime itself (Python's `tarfile`, Node).
  - Only dependencies written in the pasted code are checked. Transitive dependencies aren't resolved, and versions like `^4.17.0` are not exact versions.
  - Results are as current as the advisory snapshot. Pull and re-ingest to update.
- **Fixes:** suggested fixes aren't compiled or tested; review them before use.

## Troubleshooting

| Problem | Fix |
|---|---|
| Models not in the dropdown | Is the RAG server running (`docker ps`)? Check the connection URL (Setup B), then refresh the page. |
| "Connection error" in the chat | `docker compose logs -f rag` shows the server's error. |
| Server keeps restarting | Usually a syntax error after editing a file: `python3 -m py_compile src/*.py`, and check `docker compose logs rag`. |
| `no configuration file provided` | Run `docker compose` commands inside this folder. |
| Very slow | Normal on CPU or a small GPU. Start messages with `/nothink`, use `/cve` (one model call), or use `qwen3:8b`. |
| `/help` or a reply waits a long time | Another analysis (or an Open WebUI background task) is running; turn the tasks off (Setup B note). |
| Empty answer with thinking | The reasoning filled the context; try again or use `/nothink`. |
| `STACK: UNAVAILABLE` | Build the advisories (step 2 download, step 3 ingest). |
| `No advisory files in ...` | The advisories aren't in `data/advisory-database/advisories/github-reviewed`, or `ADVISORY_DIR` points elsewhere. |
| Suspects quote code that isn't in your message, or "Dependencies: none detected" despite a manifest | The code didn't reach the server: a long paste can become an attached file in Open WebUI. Check the message for a file chip, turn off pasting large text as a file (Settings → Interface), or check `docker compose logs rag \| grep "\[analyze\]"`. |
| Errors reading `db/` | Rebuild it: `sudo rm -rf db`, then step 3. |

---

## Examples

### Example 1

<img src="docs/images/output1.png" alt="Example 1" width="800">

CVE only mode output.

### Example 2

<img src="docs/images/output2.png" alt="Example 2" width="800">

CWE only mode output.

### Example 3

<img src="docs/images/output3.png" alt="Example 3" width="800">

CWE + CVE mode output.

### Info provided by RAG

<table>
  <tr>
    <td align="center" valign="top" width="33%">
      <img src="docs/images/output4.png" alt="Example 4" width="260"><br>
      CWE definitions
    </td>
    <td align="center" valign="top" width="33%">
      <img src="docs/images/output5.png" alt="Example 5" width="260"><br>
      Code examples
    </td>
    <td align="center" valign="top" width="33%">
      <img src="docs/images/output6.png" alt="Example 6" width="260"><br>
      CVE chunks
    </td>
  </tr>
</table>
