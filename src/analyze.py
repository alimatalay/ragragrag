"""Check one code file for vulnerabilities.
    python analyze.py tests/login_sql.py
    python analyze.py tests/login_sql.py --no-rag        # baseline, no retrieval
    python analyze.py tests/login_sql.py --no-think      # override THINK_FINAL
    python analyze.py tests/login_sql.py --show-context  # print retrieved chunks
    python analyze.py tests/login_sql.py --refs cve      # references: cwe (default), cve, both"""
import argparse
from rag import analyze, TITLES

ap = argparse.ArgumentParser()
ap.add_argument("file")
ap.add_argument("--no-rag", action="store_true")
ap.add_argument("--think", dest="think", action="store_true")
ap.add_argument("--no-think", dest="think", action="store_false")
ap.add_argument("--show-context", action="store_true")
ap.add_argument("--refs", choices=["cwe", "cve", "both", "kev"], default=None)
ap.set_defaults(think=None)
a = ap.parse_args()

answer, found = analyze(open(a.file, encoding="utf-8").read(),
                        use_rag=not a.no_rag, think=a.think, refs=a.refs)
if a.show_context:
    for name, docs in found.items():
        print(f"\n=== {TITLES[name]} ===")
        for d in docs:
            print(d[:300].replace("\n", " "), "\n")
    print("=" * 40)
print(answer)
