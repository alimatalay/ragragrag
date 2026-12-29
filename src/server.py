"""OpenAI-compatible web server around the RAG pipeline, for Open WebUI.

One model, "vuln-rag". Thinking is on by default (WEB_THINK_DEFAULT in config.py).

What happens with each message:
  code block / pasted code / newly attached file  -> full RAG pipeline
  anything else (a follow-up question)            -> plain answer from qwen3 using the
                                                     conversation history, no retrieval
Commands at the start of a message (they can be combined):
  /think, /nothink (/no_think)  thinking on / off for this message
  /cwe                          references: CWE definitions + code examples (default)
  /cve                          dependency check: known vulnerabilities in the libraries
                                and versions the code uses       (/cwe /cve: both)
  /analyze                      force the RAG pipeline
  /chat                         force a plain answer
  /help                         list the commands

Run locally:  uvicorn server:app --host 127.0.0.1 --port 8000
"""
import asyncio, json, re, threading, time, uuid
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

import rag
from config import CHAT_HISTORY_CHARS, WEB_THINK_DEFAULT

MODELS = ["vuln-rag"]

HELP = """**vuln-rag commands** (at the start of a message, can be combined)

| Command | Effect |
|---|---|
| `/think` · `/nothink` | thinking on / off for this message (default: %s) |
| `/cwe` | references: CWE definitions + code examples (default) |
| `/cve` | dependency check: known vulnerabilities in the libraries and versions the code uses |
| `/cwe /cve` | both: the code itself and its dependencies |
| `/analyze` | analyze the message even without a code block |
| `/chat` | plain answer, no analysis |

Paste code in a code block to analyze it; ask follow-up questions without code.
Example: `/nothink /cve` followed by a code block.""" % ("on" if WEB_THINK_DEFAULT else "off")
LOCK = threading.Lock()        # one pipeline at a time: the GPU is shared
app = FastAPI(title="vuln-rag")

FOLLOWUP_SYSTEM = (
    "You are a code security assistant. Earlier in this conversation the user's code "
    "was analyzed by a retrieval-augmented pipeline: its answer contains a VERDICT, a "
    "CWE, the vulnerable line, a fix, and the reference material it retrieved (CWE "
    "definitions, similar code examples, CVEs). Answer the user's follow-up questions "
    "using the code, that analysis and its references. If you disagree with the "
    "earlier verdict, say so and explain why. Be concise.")

# ---------------------------------------------------------------- message helpers

def text_of(content):
    """Message content as plain text (Open WebUI may send a list of parts)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(p.get("text", "") for p in content
                         if isinstance(p, dict) and p.get("type") == "text")
    return ""


REASONING = re.compile(r"<think>.*?</think>|<details[^>]*type=\"reasoning\"[^>]*>.*?</details>",
                       re.S | re.I)
FENCE = re.compile(r"```[^\n`]*\n(.*?)```", re.S)
SOURCE = re.compile(r"<source[^>]*>(.*?)</source>", re.S | re.I)
CONTEXT = re.compile(r"<context>(.*?)</context>", re.S | re.I)
USER_QUERY = re.compile(r"<user_query>(.*?)</user_query>", re.S | re.I)
COMMAND = re.compile(r"\s*/(think|nothink|no_think|analyze|chat|cwe|cve|help)\b", re.I)

KEYWORDS = (r"def|class|import|from|function|const|let|var|public|private|protected|static|"
            r"return|package|func|using|namespace|struct|typedef|try|catch|except|elif|"
            r"else|switch|case|echo|require|module\.exports|app\.|router\.|@\w+|#include|#define")
CODE_LINE = re.compile(r"[;{}]\s*$"                       # ends like a statement or block
                       r"|^\s*(?:" + KEYWORDS + r")\b"     # starts with a keyword
                       r"|^\s*<\?php|=>|\$\w+\s*="         # php / arrow functions
                       r"|^(?:\s{2,}|\t)\S"                # indented
                       r"|\)\s*:\s*$",                     # python def/if/for line
                       re.I)


def looks_like_code(text):
    """At least 3 non-empty lines, and more than half of them look like code."""
    lines = [l for l in text.splitlines() if l.strip()]
    if len(lines) < 3:
        return False
    return sum(1 for l in lines if CODE_LINE.search(l)) / len(lines) > 0.5


def parse_commands(text):
    flags = set()
    while True:
        m = COMMAND.match(text)
        if not m:
            return flags, text.strip()
        flags.add(m.group(1).lower().replace("no_think", "nothink"))
        text = text[m.end():]


def attached_text(messages, last_user):
    """Text of attached files. Open WebUI wraps them in <source>/<context> tags,
    in the user message or in a system message."""
    texts = [text_of(m.get("content")) for m in messages if m.get("role") == "system"]
    if last_user is not None:
        texts.append(text_of(last_user.get("content")))
    found = []
    for t in texts:
        found += SOURCE.findall(t) or CONTEXT.findall(t)
    return "\n\n".join(s.strip() for s in found if s.strip())


def route(body):
    """Decide: 'analyze' (RAG pipeline), 'chat' (follow-up) or 'task' (Open WebUI housekeeping)."""
    messages = body.get("messages") or []
    last_user = next((m for m in reversed(messages) if m.get("role") == "user"), None)
    raw = text_of(last_user.get("content")) if last_user else ""

    # Open WebUI's own background requests (titles, tags...): answer quickly, no RAG
    if raw.lstrip().startswith("### Task:") and "<chat_history>" in raw:
        return {"mode": "task", "think": False, "code": None}

    q = USER_QUERY.search(raw)
    own = q.group(1) if q else SOURCE.sub("", CONTEXT.sub("", raw))
    flags, own = parse_commands(own)
    if "help" in flags:
        return {"mode": "help", "think": False, "code": None}

    refs = ("both" if {"cwe", "cve"} <= flags else
            "cve" if "cve" in flags else "cwe")
    think = WEB_THINK_DEFAULT or "think" in str(body.get("model", ""))
    effort = str(body.get("reasoning_effort") or "").lower()
    if effort:
        think = effort not in ("none", "off", "false", "minimal")
    if isinstance(body.get("think"), bool):
        think = body["think"]
    if "think" in flags:
        think = True
    if "nothink" in flags:
        think = False

    code = None
    if "chat" not in flags:
        blocks = FENCE.findall(own)
        attached = attached_text(messages, last_user)
        analyzed_before = any("VERDICT:" in text_of(m.get("content"))
                              for m in messages if m.get("role") == "assistant")
        if blocks:
            code = "\n\n".join(b.strip() for b in blocks)
        elif looks_like_code(own):
            code = own
        elif attached and ("analyze" in flags or not analyzed_before):
            code = attached
        elif "analyze" in flags and own:
            code = own
    return {"mode": "analyze" if code else "chat", "think": think, "code": code, "refs": refs}


def history(messages, budget=CHAT_HISTORY_CHARS):
    """Conversation for a follow-up: our system prompt, the first exchange (the code and
    its verdict) and as many recent messages as fit in the budget."""
    msgs = []
    for m in messages:
        role = m.get("role")
        if role not in ("user", "assistant"):
            continue
        t = REASONING.sub("", text_of(m.get("content"))).strip()
        if role == "user":
            t = parse_commands(t)[1]
        if t:
            msgs.append({"role": role, "content": t})
    head, tail = msgs[:2], []
    used = sum(len(m["content"]) for m in head)
    for m in reversed(msgs[2:]):
        if tail and used + len(m["content"]) > budget:
            break
        tail.insert(0, m)
        used += len(m["content"])
    return [{"role": "system", "content": FOLLOWUP_SYSTEM}] + head + tail


def references(info, found):
    """Collapsible section with what the RAG used. It stays in the chat history,
    so follow-up questions can refer to it."""
    parts = ["<details>", "<summary>References used by the RAG</summary>", ""]
    if info.get("queries"):
        parts += ["**Search guesses**", ""] + [f"- {q}" for q in info["queries"]] + [""]
    for name, docs in found.items():
        parts += [f"**{rag.TITLES.get(name, name)}**", ""]
        for d in docs:
            parts += ["```text", d[:500].strip(), "```", ""]
    parts.append("</details>")
    return "\n".join(parts)


class Cancelled(Exception):
    """The client closed the connection (Stop button): abandon the request."""


class Out:
    """Writes the answer: progress and model reasoning inside <think>...</think>
    (Open WebUI shows it as a collapsible block), then the visible answer."""

    def __init__(self, send, check=lambda: None):
        self.send, self.check = send, check
        self.open, self.wrote_text = False, False

    def think(self, t):
        if not self.open:
            self.send("<think>\n")
            self.open = True
        self.send(t)

    def text(self, t):
        if self.open:
            self.send("\n</think>\n\n")
            self.open = False
        if t:
            self.wrote_text = True
            self.send(t)

    def close(self):
        if self.open:
            self.send("\n</think>\n\n")
            self.open = False


def run(body, send, check=lambda: None):
    """Handle one request; everything the user sees goes through send().
    check() raises Cancelled when the client has gone away."""
    out = Out(send, check)
    try:
        r = route(body)
        if r["mode"] == "help":
            out.text(HELP)
            return

        if r["mode"] == "task":
            msgs = [{"role": m["role"], "content": text_of(m.get("content"))}
                    for m in body.get("messages", [])
                    if m.get("role") in ("system", "user", "assistant")]
            out.text(rag.chat(messages=msgs, think=False))
            return

        if r["mode"] == "analyze":
            names = {"cwe": "CWE + examples", "cve": "dependency check",
                     "both": "CWE + examples + dependency check", "kev": "KEV CVEs"}
            out.think(f"RAG analysis ({'thinking' if r['think'] else 'no thinking'}, "
                      f"references: {names[r['refs']]})\n")
            info = {}

            def on_event(kind, t):
                if kind == "tick":
                    out.check()
                elif kind == "step":
                    out.think(f"- {t}\n")
                elif kind == "thinking":
                    out.think(t)
                else:
                    out.text(t)

            answer, found = rag.analyze(r["code"], think=r["think"], refs=r["refs"],
                                        on_event=on_event, info=info)
            if not answer:
                out.text("_The model returned no verdict. Try again, or use /nothink._")
            out.text("\n\n" + references(info, found))
            return

        # follow-up chat: no retrieval, the conversation is the context
        out.think("Follow-up answer (no retrieval" + (", thinking" if r["think"] else "") + ")\n")
        rag.chat(messages=history(body.get("messages", [])), think=r["think"],
                 on_token=lambda k, t: out.think(t) if k == "thinking" else out.text(t))
        if not out.wrote_text:
            out.text("_The model returned no answer. Try again, or use /nothink._")
    except Cancelled:
        return
    except Exception as e:  # show errors in the chat instead of a silent failure
        try:
            out.text(f"\n\n**Error:** {type(e).__name__}: {e}")
        except Cancelled:
            return
    finally:
        try:
            out.close()
        except Cancelled:
            pass

# ---------------------------------------------------------------- endpoints

@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/v1/models")
def models():
    return {"object": "list",
            "data": [{"id": m, "object": "model", "created": 0, "owned_by": "vuln-rag"}
                     for m in MODELS]}


@app.post("/v1/chat/completions")
async def completions(request: Request):
    body = await request.json()
    model = body.get("model", "vuln-rag")
    cid, created = "chatcmpl-" + uuid.uuid4().hex[:12], int(time.time())
    loop, q = asyncio.get_running_loop(), asyncio.Queue()
    cancel = threading.Event()           # set when the client disconnects (Stop button)

    def check():
        if cancel.is_set():
            raise Cancelled()

    def send(t):
        check()
        loop.call_soon_threadsafe(q.put_nowait, t)

    def worker():
        try:
            if route(body)["mode"] == "help":      # no model call, no need to wait
                run(body, send, check)
                return
            if not LOCK.acquire(blocking=False):   # another request is running
                try:
                    send("<think>\nWaiting for another request to finish...\n</think>\n\n")
                except Cancelled:
                    return
                LOCK.acquire()
            try:
                if not cancel.is_set():            # stopped while waiting: skip it
                    run(body, send, check)
            finally:
                LOCK.release()
        finally:
            loop.call_soon_threadsafe(q.put_nowait, None)

    threading.Thread(target=worker, daemon=True).start()

    if not body.get("stream"):
        parts = []
        while (t := await q.get()) is not None:
            parts.append(t)
        return JSONResponse({
            "id": cid, "object": "chat.completion", "created": created, "model": model,
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": "".join(parts)}}]})

    def chunk(delta, finish=None):
        return "data: " + json.dumps({
            "id": cid, "object": "chat.completion.chunk", "created": created, "model": model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}) + "\n\n"

    async def stream():
        try:
            yield chunk({"role": "assistant", "content": ""})
            while True:
                try:
                    t = await asyncio.wait_for(q.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield chunk({"content": ""})   # keep-alive while the model works
                    continue
                if t is None:
                    break
                yield chunk({"content": t})
            yield chunk({}, "stop")
            yield "data: [DONE]\n\n"
        finally:
            cancel.set()   # client gone (or done): the worker stops at its next step

    return StreamingResponse(stream(), media_type="text/event-stream")
