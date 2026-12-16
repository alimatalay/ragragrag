"""Score the system on tests/labels.json.
    python evaluate.py                                   # both modes
    python evaluate.py --mode rag --out results_rag.csv  # RAG only
    python evaluate.py --mode no_rag                     # baseline only
    python evaluate.py --no-think                        # override THINK_FINAL
    python evaluate.py --refs both                       # references: cwe (default), cve, both
Writes every answer to the --out CSV (default results.csv)."""
import argparse, csv, json, re
from rag import analyze

ap = argparse.ArgumentParser()
ap.add_argument("--mode", choices=["rag", "no_rag", "both"], default="both")
ap.add_argument("--out", default="results.csv")
ap.add_argument("--labels", default="tests/labels.json")
ap.add_argument("--think", dest="think", action="store_true")
ap.add_argument("--no-think", dest="think", action="store_false")
ap.add_argument("--refs", choices=["cwe", "cve", "both"], default=None)
ap.set_defaults(think=None)
args = ap.parse_args()

MODES = {"rag": (True,), "no_rag": (False,), "both": (False, True)}[args.mode]
labels = json.load(open(args.labels, encoding="utf-8"))
rows, summary = [], []


def cwe_hit(answer, cwes):
    """True if the answer names any accepted CWE, as 'CWE: 89', 'CWE-89' or 'CWE 89'."""
    return any(re.search(rf"CWE\s*[-:]?\s*{c}\b", answer, re.I) for c in cwes)


for use_rag in MODES:
    mode = "rag" if use_rag else "no_rag"
    tp = fp = tn = fn = unparsed = cwe_ok = n_vuln = cve_ok = n_cve = 0

    for item in labels:
        code = open(f"tests/{item['file']}", encoding="utf-8").read()
        answer, _ = analyze(code, use_rag=use_rag, think=args.think, refs=args.refs)

        m = re.search(r"VERDICT:\s*\**\s*(VULNERABLE|SAFE)", answer, re.I)
        pred = m.group(1).upper() if m else None
        truth = item["vulnerable"]
        cwes = item.get("cwe", [])
        cwes = [cwes] if isinstance(cwes, str) else cwes
        hit = bool(truth and cwe_hit(answer, cwes))
        want_cve = item.get("cve", [])
        want_cve = [want_cve] if isinstance(want_cve, str) else want_cve
        cve_hit = bool(truth and want_cve and any(c.upper() in answer.upper() for c in want_cve))
        n_cve += bool(truth and want_cve)
        cve_ok += cve_hit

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

        rows.append({"mode": mode, "file": item["file"], "truth_vulnerable": truth,
                     "predicted": pred, "cwe_found": hit, "cve_found": cve_hit,
                     "answer": answer})
        print(f"{mode:7} {item['file']:28} -> {pred}  cwe_ok={hit}", flush=True)

    total = len(labels)
    line = (f"[{mode}] accuracy {tp + tn}/{total} | TP {tp} FP {fp} TN {tn} FN {fn} "
            f"| unparsed {unparsed} | correct CWE {cwe_ok}/{n_vuln}"
            + (f" | named CVE {cve_ok}/{n_cve}" if n_cve else ""))
    summary.append(line)
    print("\n" + line + "\n")

with open(args.out, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["mode", "file", "truth_vulnerable",
                                      "predicted", "cwe_found", "cve_found", "answer"])
    w.writeheader()
    w.writerows(rows)

print("\n".join(summary))
print("saved", args.out)
