"""Score the system on tests/labels.json.
    python evaluate.py                                   # both modes
    python evaluate.py --mode rag --out results_rag.csv  # RAG only
    python evaluate.py --mode no_rag                     # baseline only
    python evaluate.py --no-think                        # override THINK_FINAL
    python evaluate.py --refs both                       # references: cwe (default), cve, both
    python evaluate.py --stack-only                      # stack check only: no LLM, seconds
    python evaluate.py --resume --out x.csv              # skip files already saved in x.csv
    python evaluate.py --files p_contact,p_upload        # only files whose name contains these
Writes every answer to the --out CSV (default results.csv) as it goes, so a stopped
run loses nothing: start it again with --resume."""
import argparse, csv, json, os, re

ap = argparse.ArgumentParser()
ap.add_argument("--mode", choices=["rag", "no_rag", "both"], default="both")
ap.add_argument("--out", default="results.csv")
ap.add_argument("--labels", default="tests/labels.json")
ap.add_argument("--think", dest="think", action="store_true")
ap.add_argument("--no-think", dest="think", action="store_false")
ap.add_argument("--refs", choices=["cwe", "cve", "both", "kev"], default=None)
ap.add_argument("--stack-only", action="store_true",
                help="score only the stack check (computed, no LLM call)")
ap.add_argument("--resume", action="store_true", help="skip files already in --out")
ap.add_argument("--files", default="", help="comma-separated name filters")
ap.set_defaults(think=None)
args = ap.parse_args()

labels = json.load(open(args.labels, encoding="utf-8"))
TEST_DIR = os.path.dirname(os.path.abspath(args.labels))   # test files sit next to their labels
if args.files:
    keys = [k.strip() for k in args.files.split(",") if k.strip()]
    labels = [x for x in labels if any(k in x["file"] for k in keys)]


def as_list(v):
    return [v] if isinstance(v, str) else (v or [])


if args.stack_only:
    # The stack result (status, affected CVEs) is computed from versions alone: the LLM only
    # ranks which advisories are shown first. So it can be scored without any model call.
    import advisories
    ok = n = 0
    for item in labels:
        if "stack" not in item:
            continue
        code = open(os.path.join(TEST_DIR, item["file"]), encoding="utf-8").read()
        res = advisories.check_stack(code)
        reported = any(t in res["affected_cves"] for t in as_list(item.get("cve")))
        hit = reported if item["stack"] == "affected" else not reported
        n += 1; ok += hit
        deps = ", ".join(f"{d['package']} {d['version'] or '?'}" for d in res["deps"]) or "-"
        print(f"{'OK  ' if hit else 'MISS'} {item['file']:28} expected {item['stack']:8} "
              f"-> {res['status']:13} | {deps}")
    print(f"\n[stack-only] stack check {ok}/{n}")
    raise SystemExit

from rag import analyze

MODES = {"rag": (True,), "no_rag": (False,), "both": (False, True)}[args.mode]
FIELDS = ["mode", "file", "truth_vulnerable", "predicted", "cwe_found", "cve_found",
          "stack_status", "stack_ok", "answer"]
done = []
if args.resume and os.path.exists(args.out):
    with open(args.out, newline="", encoding="utf-8") as f:
        done = list(csv.DictReader(f))
    print(f"resuming: {len(done)} answers already in {args.out}")
out = open(args.out, "a" if done else "w", newline="", encoding="utf-8")
writer = csv.DictWriter(out, fieldnames=FIELDS)
if not done:
    writer.writeheader()
summary = []


def cwe_hit(answer, cwes):
    """True if the answer names any accepted CWE, as 'CWE: 89', 'CWE-89' or 'CWE 89'."""
    return any(re.search(rf"CWE\s*[-:]?\s*{c}\b", answer, re.I) for c in cwes)


for use_rag in MODES:
    mode = "rag" if use_rag else "no_rag"
    tp = fp = tn = fn = unparsed = cwe_ok = n_vuln = cve_ok = n_cve = 0
    stack_ok = n_stack = 0
    code_files = code_ok = 0     # files whose "check" is "cwe": only the code decides

    for item in labels:
        prev = next((r for r in done if r["mode"] == mode and r["file"] == item["file"]), None)
        if prev:   # resumed: score the saved answer again instead of asking the model
            answer = prev["answer"]
            info = {"stack_status": prev["stack_status"]} if prev["stack_status"] else {}
            saved_stack = prev["stack_ok"]
        else:
            code = open(os.path.join(TEST_DIR, item["file"]), encoding="utf-8").read()
            info, saved_stack = {}, None
            answer, _ = analyze(code, use_rag=use_rag, think=args.think, refs=args.refs, info=info)

        m = re.search(r"VERDICT:\s*\**\s*(VULNERABLE|SAFE)", answer, re.I)
        pred = m.group(1).upper() if m else None
        truth = item["vulnerable"]
        cwes = item.get("cwe", [])
        cwes = [cwes] if isinstance(cwes, str) else cwes
        # score only the model's own text: the computed stack section appended after
        # "STACK:" contains CVE/CWE IDs that must not count as the model's answer
        model_text = re.split(r"(?:^|\n)STACK:", answer, maxsplit=1)[0]
        hit = bool(truth and pred == "VULNERABLE" and cwe_hit(model_text, cwes))
        want_cve = item.get("cve", [])
        want_cve = [want_cve] if isinstance(want_cve, str) else want_cve
        cve_hit = bool(truth and want_cve and pred == "VULNERABLE"
                       and any(c.upper() in model_text.upper() for c in want_cve))
        n_cve += bool(truth and want_cve)
        cve_ok += cve_hit

        # stack check: is the file's target CVE reported as affecting ("affected")
        # or as not affecting ("fixed") the version in the code?
        stack_hit = None
        if "stack" in item and "stack_status" in info:
            if saved_stack is not None:
                stack_hit = saved_stack == "True"
            else:
                targets = as_list(item.get("cve"))
                reported = any(t in info.get("stack_affected_cves", set()) for t in targets)
                stack_hit = reported if item["stack"] == "affected" else not reported
            n_stack += 1
            stack_ok += stack_hit

        if pred is None:
            unparsed += 1
        elif truth and pred == "VULNERABLE":
            tp += 1
        elif truth:
            fn += 1
        elif pred == "VULNERABLE":
            fp += 1
        else:
            tn += 1
        n_vuln += bool(truth)
        cwe_ok += hit
        if item.get("check") == "cwe":
            code_files += 1
            code_ok += pred == ("VULNERABLE" if truth else "SAFE")

        if not prev:   # saved right away, so a stopped run can be resumed
            writer.writerow({"mode": mode, "file": item["file"], "truth_vulnerable": truth,
                             "predicted": pred, "cwe_found": hit, "cve_found": cve_hit,
                             "stack_status": info.get("stack_status", ""),
                             "stack_ok": "" if stack_hit is None else stack_hit,
                             "answer": answer})
            out.flush()
        print(f"{mode:7} {item['file']:28} -> {pred}  cwe_ok={hit}"
              + ("  (saved)" if prev else ""), flush=True)

    total = len(labels)
    if args.refs == "cve" and use_rag:       # stack-only mode gives no code verdict
        line = (f"[{mode} --refs cve] code verdict: not applicable (stack-only mode)"
                + (f" | stack check {stack_ok}/{n_stack}" if n_stack else ""))
        summary.append(line)
        print("\n" + line + "\n")
        continue
    line = (f"[{mode}] accuracy {tp + tn}/{total} | TP {tp} FP {fp} TN {tn} FN {fn} "
            f"| unparsed {unparsed} | correct CWE {cwe_ok}/{n_vuln}"
            + (f" | named CVE {cve_ok}/{n_cve}" if n_cve else "")
            + (f" | stack check {stack_ok}/{n_stack}" if n_stack else "")
            + (f" | code-decided files {code_ok}/{code_files}" if code_files else ""))
    summary.append(line)
    print("\n" + line + "\n")

out.close()
print("\n".join(summary))
print("saved", args.out)
