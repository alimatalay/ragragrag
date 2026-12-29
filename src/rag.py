"""Core RAG pipeline.

Step 1  qwen lists its 3 most likely weaknesses (MULTI_GUESS). Never uses thinking.
Step 2  each guess is searched in every collection; results are merged, and the CWE
        definitions of the retrieved examples are added by exact ID ("linking").
Step 3  final verdict from the code + retrieved reference material
        (thinking on when think=True, default THINK_FINAL).

Retrieval and prompts are identical to the evaluated version (multi-guess, no code search).
Set RAG_DEBUG=1 to print the search queries.
"""
import os, re
import ollama, chromadb
from config import (EMB_MODEL, LLM_MODEL, DB_PATH, LLM_OPTIONS, THINK_OPTIONS,
                    TOP_K, REFS, DEFAULT_REFS, STACK_REFS, MULTI_GUESS, THINK_FINAL)

DEBUG = bool(os.environ.get("RAG_DEBUG"))
EXAMPLES_EXTRA = 2          # examples may exceed TOP_K by this much when merging queries
client = chromadb.PersistentClient(path=DB_PATH)

TITLES = {
    "cwe": "CWE definitions",
    "examples": "Similar code examples",
    "cves": "Known exploited CVEs (CISA KEV)",
    "nvd": "Related NVD CVEs",
    "stack": "Known vulnerabilities in the code's dependencies (exact version check)",
}

FORMAT = ("Start your answer with exactly one line: 'VERDICT: VULNERABLE' or "
          "'VERDICT: SAFE'. If vulnerable, then give 'CWE: <id>', the vulnerable "
          "line, a short explanation, and a fix.")


def _noop(*_):
    pass


def embed(texts):
    """Embed one string or a list of strings, in batches."""
    if isinstance(texts, str):
        texts = [texts]
    out = []
    for i in range(0, len(texts), 32):
        out += ollama.embed(model=EMB_MODEL, input=texts[i:i + 32],
                            keep_alive="30m")["embeddings"]
    return out


def chat(prompt=None, think=False, on_token=None, messages=None):
    """One LLM call. Pass a prompt or a full message list.
    With on_token(kind, text) the answer is streamed; kind is 'thinking' or 'content'."""
    opts = dict(LLM_OPTIONS)
    if think:
        opts.update(THINK_OPTIONS)
    msgs = messages if messages is not None else [{"role": "user", "content": prompt}]
    if on_token is None:
        r = ollama.chat(model=LLM_MODEL, think=think, options=opts, keep_alive="30m",
                        messages=msgs)
        return r["message"]["content"].strip()
    parts = []
    for chunk in ollama.chat(model=LLM_MODEL, think=think, options=opts, keep_alive="30m",
                             messages=msgs, stream=True):
        t = getattr(chunk.message, "thinking", None)
        if t:
            on_token("thinking", t)
        c = chunk.message.content
        if c:
            parts.append(c)
            on_token("content", c)
    return "".join(parts).strip()


def parse_guesses(desc):
    """Pull the suspect lines ('- ...' or '1. ...') out of the Step 1 answer."""
    lines = [re.sub(r"^\s*(?:[-*•]|\d+[.)])\s*", "", l).strip()
             for l in desc.splitlines()
             if re.match(r"^\s*(?:[-*•]|\d+[.)])\s+\S", l)]
    lines = [l for l in lines if len(l) > 5][:3]
    return lines or [desc]          # fall back to one query if the format wasn't followed


def _interleave(result, k, linked, collect_cwe):
    """Merge results of several queries: best hit of each query first, no duplicates."""
    docs, seen = [], set()
    for rank in range(k):
        for qi in range(len(result["documents"])):
            if rank >= len(result["documents"][qi]):
                continue
            d = result["documents"][qi][rank]
            if d in seen:
                continue
            seen.add(d)
            docs.append(d[:1200])
            if collect_cwe:
                c = result["metadatas"][qi][rank].get("cwe")
                if c and c not in linked:
                    linked.append(c)
    return docs


def retrieve(queries, top_k=None):
    """Search every collection with every query, then add the CWE definitions
    of the retrieved examples. top_k: chunks per collection (default TOP_K)."""
    if isinstance(queries, str):
        queries = [queries]
    top_k = TOP_K if top_k is None else top_k
    embs = embed(queries)
    existing = {getattr(c, "name", c) for c in client.list_collections()}
    found, linked = {}, []
    for name, k in top_k.items():
        if name not in existing or k == 0:
            continue
        r = client.get_collection(name).query(query_embeddings=embs, n_results=k)
        docs = _interleave(r, k, linked, collect_cwe=(name == "examples"))
        found[name] = docs[:k + EXAMPLES_EXTRA] if name == "examples" else docs[:k + 1]
    if "cwe" in existing and linked:
        col = client.get_collection("cwe")
        defs = [d[:1200] for c in linked[:4] for d in col.get(ids=[f"cwe-{c}"])["documents"]]
        found["cwe"] = (defs + [d for d in found.get("cwe", []) if d not in defs])[:5]
    return {n: d for n, d in found.items() if d}      # drop empty sections


STEP1_MULTI = ("List the 3 most likely security weaknesses in this code, most "
               "likely first. Write one line per weakness, starting with '- ', "
               "in this form: '- <common weakness name>: <risky line> - <why, "
               "in one sentence>'. Use common names (for example SQL injection, "
               "path traversal, prototype pollution, mass assignment, race "
               "condition, integer overflow, ReDoS). If the code looks safe, "
               "still list the 3 closest candidates to double-check.\n\n")

STEP1_SINGLE = ("Name the security weakness in this code by its common name "
                "(for example: SQL injection, path traversal, hardcoded credentials, "
                "buffer overflow, XSS, command injection), then say in 1-2 sentences "
                "which line is risky and why. If there is none, say 'no obvious "
                "weakness' and what the code does.\n\n")


STEP1_STACK = (STEP1_MULTI.rstrip() + " Then write a line 'STACK USAGE:' and below it "
               "one line per third-party library the code uses, in this form: "
               "'- <library>: <what the code does with it, naming the functions or "
               "classes it calls and where their arguments come from>'. If the code "
               "uses no third-party library, write '- none'.\n\n")


def split_usage(desc):
    """Split a STEP1_STACK answer into (weakness part, [(library, usage), ...])."""
    m = re.search(r"STACK USAGE:?", desc, re.I)
    if not m:
        return desc, []
    usage = []
    for line in desc[m.end():].splitlines():
        line = re.sub(r"^\s*(?:[-*•]|\d+[.)])\s*", "", line).strip().strip("*")
        if ":" in line:
            lib, text = line.split(":", 1)
            lib = lib.strip(" *`")
            if lib and lib.lower() != "none":
                usage.append((lib, f"{lib}: {text.strip()}"))
    return desc[:m.start()], usage


CVE_NOTE = ("The reference material lists real vulnerabilities (CVEs) found in other "
            "products; use one only if the same mechanism appears in this code. ")

STACK_NOTE = (
    " The dependency section of the reference material was computed from exact version "
    "data and is shown to the user separately: do not repeat it or re-check versions. If one "
    "listed advisory clearly applies to how this code uses the library, add one line at the "
    "end: 'Most relevant advisory: <ID> - <the function or setting it names and the line of "
    "this code that reaches it>'. Otherwise add nothing about dependencies.")


def analyze(code, use_rag=True, think=None, on_event=None, info=None, refs=None):
    """Return (answer, retrieved_chunks). use_rag=False is the baseline.
    think=None uses THINK_FINAL. refs: 'cwe' (default), 'cve' (stack check),
    'both', or 'kev' (old KEV search).
    on_event(kind, text) receives progress:
    kind 'step' (progress line), 'tick' (Step 1 token, not shown),
    'thinking' or 'content' (streamed verdict).
    info, if a dict, is filled with the search queries and, in stack modes,
    'stack_status' and 'stack_affected_cves'."""
    think = THINK_FINAL if think is None else think
    refs = refs or DEFAULT_REFS
    top_k = REFS[refs]
    stack_mode = refs in STACK_REFS
    info = {} if info is None else info
    emit = on_event or _noop
    stream = (lambda k, t: emit(k, t)) if on_event else None

    if not use_rag:
        emit("step", "Writing the verdict without retrieval" + (" (thinking)" if think else ""))
        return chat("You are a code security reviewer. Decide whether the code "
                    f"below is vulnerable. {FORMAT}\n\nCode:\n{code}",
                    think=think, on_token=stream), {}

    # 1. suspected weaknesses (and, in stack modes, how the code uses its libraries)
    emit("step", "Step 1/3: listing the most likely weaknesses"
         + (" and library usage" if stack_mode else ""))
    tick = (lambda k, t: emit("tick", t)) if on_event else None   # lets a caller cancel mid-step
    usage = []
    if MULTI_GUESS:
        desc = chat((STEP1_STACK if stack_mode else STEP1_MULTI) + code, on_token=tick)
        weak_part, usage = split_usage(desc) if stack_mode else (desc, [])
        queries = parse_guesses(weak_part)
    else:
        desc = chat(STEP1_SINGLE + code, on_token=tick)
        queries = [desc]
    info["queries"] = queries
    info["usage"] = usage
    emit("step", "Suspects:\n" + "\n".join(f"    - {q}" for q in queries))
    if usage:
        emit("step", "Library usage:\n" + "\n".join(f"    - {u}" for _, u in usage))
    if DEBUG:
        print("SEARCH QUERIES:")
        for q in queries:
            print("  -", q)

    # 2. retrieve: CWE knowledge by meaning, dependency advisories by exact match
    found = {}
    if any(top_k.values()):
        sources = {"cwe": "CWE definitions and code examples", "both": "CWE definitions and code examples",
                   "kev": "CVEs (CISA KEV)"}.get(refs, "references")
        emit("step", f"Step 2/3: searching {sources}")
        found = retrieve(queries, top_k)
        emit("step", ("Found " + ", ".join(f"{len(d)} {TITLES.get(n, n)}" for n, d in found.items()))
             if found else "Found nothing (is the collection built?)")
    stack = None
    if stack_mode:
        import advisories
        emit("step", "Stack check: reading dependencies and matching versions")
        stack = advisories.check_stack(code, usage)
        info["stack_status"] = stack["status"]
        info["stack_affected_cves"] = stack["affected_cves"]
        info["stack_packages"] = [{k: v for k, v in p.items() if k != "advisories"}
                                  for p in stack["packages"]]
        emit("step", "Dependencies: " + (", ".join(
            f"{p['name']} {p['version'] or '?'} -> {p['status']}" for p in stack["packages"])
            or "none detected") + f" | stack status: {stack['status']}")
        if stack["status"] == "UNAVAILABLE":
            emit("step", "The advisories collection is not built yet (see README).")
        if stack["facts"]:
            found["stack"] = stack["facts"]
    context = "\n\n".join(f"## {TITLES[n]}\n" + "\n---\n".join(d)
                          for n, d in found.items())

    # 3. final answer. The stack section is computed and printed as is (no LLM).
    if refs == "cve":
        emit("step", "Writing the dependency report (computed, no model call)")
        answer = advisories.stack_block(stack)
        emit("content", answer)
        return answer, found
    emit("step", "Step 3/3: writing the verdict" + (" (thinking)" if think else ""))
    stack_note = STACK_NOTE if stack is not None and stack["facts"] else ""
    prompt = ("You are a code security reviewer. Use the reference material "
              "below to judge the code. The material is only a reference: do "
              "NOT report a weakness just because it appears there. If the "
              "code is not actually vulnerable, say SAFE. "
              f"{CVE_NOTE if refs == 'kev' else ''}{FORMAT}{stack_note}\n\n"
              f"Reference material:\n{context}\n\nCode:\n{code}")
    answer = chat(prompt, think=think, on_token=stream)
    if stack is not None:
        block = "\n\n" + advisories.stack_block(stack)
        emit("content", block)
        answer += block
    return answer, found
