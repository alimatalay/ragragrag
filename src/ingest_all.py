"""Embed CWE docs, code examples and CISA KEV CVEs into ChromaDB.
    python ingest_all.py           # add / update (safe to re-run)
    python ingest_all.py --reset   # delete the three collections first (use after
                                   # changing examples.json or the embedding model)"""
import argparse, csv, json, os
from rag import embed, client

ap = argparse.ArgumentParser()
ap.add_argument("--reset", action="store_true")
args = ap.parse_args()

if args.reset:
    existing = {getattr(c, "name", c) for c in client.list_collections()}
    for name in ("cwe", "examples", "cves"):
        if name in existing:
            client.delete_collection(name)
            print("deleted", name)


def add(name, ids, docs, embed_texts, metas):
    col = client.get_or_create_collection(name)
    for i in range(0, len(ids), 64):
        s = slice(i, i + 64)
        col.upsert(ids=ids[s], documents=docs[s],
                   embeddings=embed(embed_texts[s]), metadatas=metas[s])
        print(f"{name}: {min(i + 64, len(ids))}/{len(ids)}", flush=True)


def clip(text, n):
    return (text or "").strip()[:n]


# 1. CWE docs: one chunk per CWE entry
if os.path.exists("data/cwe.csv"):
    ids, docs, metas = [], [], []
    with open("data/cwe.csv", newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            cid = (r.get("CWE-ID") or "").strip()
            if not cid or (r.get("Status") or "").lower() == "deprecated":
                continue
            docs.append(f"CWE-{cid}: {r.get('Name', '')}\n"
                        f"Description: {clip(r.get('Description'), 700)}\n"
                        f"Details: {clip(r.get('Extended Description'), 700)}\n"
                        f"Mitigations: {clip(r.get('Potential Mitigations'), 600)}")
            ids.append(f"cwe-{cid}")
            metas.append({"cwe": cid})
    add("cwe", ids, docs, docs, metas)
else:
    print("skipped CWE: data/cwe.csv not found")

# 2. Code examples: embed the explanation, store the code pair
if os.path.exists("data/examples.json"):
    ex = json.load(open("data/examples.json", encoding="utf-8"))
    add("examples",
        [f"ex-{i}" for i in range(len(ex))],
        [f"CWE-{e['cwe']} ({e['lang']})\nVulnerable:\n{e['bad']}\nFixed:\n{e['good']}"
         for e in ex],
        [f"CWE-{e['cwe']} {e['lang']}: {e['explain']}" for e in ex],
        [{"cwe": e["cwe"], "lang": e["lang"]} for e in ex])
else:
    print("skipped examples: data/examples.json not found")

# 3. CISA KEV CVEs
if os.path.exists("data/kev.json"):
    kev = json.load(open("data/kev.json", encoding="utf-8"))["vulnerabilities"]
    docs = []
    for v in kev:
        cw = [c for c in v.get("cwes", []) if c.startswith("CWE-")]
        tag = f" [{', '.join(cw)}]" if cw else ""
        docs.append(f"{v['cveID']}{tag}: {v.get('vulnerabilityName', '')} "
                    f"({v.get('vendorProject', '')} {v.get('product', '')})\n"
                    f"{v.get('shortDescription', '')}")
    metas = []
    for v in kev:
        cw = [c.replace("CWE-", "") for c in v.get("cwes", []) if c.startswith("CWE-")]
        metas.append({"cve": v["cveID"], "cwe": cw[0] if cw else ""})
    add("cves", [v["cveID"] for v in kev], docs, docs, metas)
else:
    print("skipped KEV: data/kev.json not found")

print("done")
