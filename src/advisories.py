"""Version-aware vulnerability data: GitHub's reviewed advisories (OSV format).

Ingest (once, per ecosystem):
    python src/advisories.py --ecosystem PyPI
    python src/advisories.py --ecosystem PyPI --packages pyyaml,django   # quick test
    python src/advisories.py --ecosystem npm --reset                    # rebuild that ecosystem

Data: ADVISORY_DIR (config.py) = the advisories/github-reviewed folder of
https://github.com/github/advisory-database (see README).

At question time, check_stack(code, usage_lines):
  1. finds dependencies in the code (dependencies.py, no LLM)
  2. looks up each package's advisories exactly (Chroma metadata filter, no search)
  3. compares versions against the advisories' affected ranges, in Python
  4. ranks the remaining advisories by similarity to how the code uses the package
"""
import argparse, functools, glob, json, math, os, re
from config import ADVISORY_DIR, STACK_ECOSYSTEMS, STACK_PER_PACKAGE, STACK_MAX
from dependencies import find_dependencies, norm_package, usage_for

COLLECTION = "advisories"
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}
# small ranking bonus, so a critical issue isn't outranked by a minor one on a close call
SEVERITY_BONUS = {"CRITICAL": 0.03, "HIGH": 0.02, "MODERATE": 0.01, "MEDIUM": 0.01}

# ------------------------------------------------------------------ version comparison

_QUALIFIER_RANK = {"dev": 0, "snapshot": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2,
                   "milestone": 3, "m": 3, "rc": 4, "cr": 4, "pre": 4, "preview": 4,
                   "final": 6, "ga": 6, "release": 6, "r": 6, "sp": 7, "post": 7}
_RELEASE = 6


def _tokens(v):
    return [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", v.lower())]


def _rank(t):
    return _QUALIFIER_RANK.get(t, 5)


def _generic_cmp(a, b):
    """Compare versions like 2.14.1, 2.0-beta9, 5.2.20.RELEASE, 15.2.3-canary.1."""
    ta, tb = _tokens(a), _tokens(b)
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, int):          # 1.0.1 > 1.0-rc1
            return 1 if _rank(y) <= _RELEASE else -1
        if isinstance(y, int):
            return -1 if _rank(x) <= _RELEASE else 1
        rx, ry = _rank(x), _rank(y)
        if rx != ry:
            return -1 if rx < ry else 1
        return -1 if x < y else 1
    rest_a, rest_b = ta[len(tb):], tb[len(ta):]
    for rest, sign in ((rest_a, 1), (rest_b, -1)):
        for t in rest:                  # trailing zeros and "final"/"release" change nothing
            if t == 0 or (isinstance(t, str) and _rank(t) == _RELEASE):
                continue
            if isinstance(t, int):
                return sign
            return -sign if _rank(t) < _RELEASE else sign
    return 0


def compare(a, b, ecosystem):
    """-1, 0 or 1. PyPI uses the official PEP 440 rules when they apply."""
    if ecosystem == "PyPI":
        try:
            from packaging.version import Version
            va, vb = Version(a), Version(b)
            return (va > vb) - (va < vb)
        except Exception:
            pass
    return _generic_cmp(a, b)


def in_range(version, events, ecosystem):
    """OSV range evaluation: walk the events in version order."""
    def key(e):
        v = next(iter(e.values()))
        return (0, "") if v == "0" else (1, v)
    def cmp_events(e1, e2):
        k1, k2 = key(e1), key(e2)
        if k1[0] != k2[0]:
            return k1[0] - k2[0]
        return compare(k1[1], k2[1], ecosystem) if k1[0] else 0
    affected = False
    for e in sorted(events, key=functools.cmp_to_key(cmp_events)):
        if "introduced" in e:
            if e["introduced"] == "0" or compare(version, e["introduced"], ecosystem) >= 0:
                affected = True
        elif "fixed" in e:
            if compare(version, e["fixed"], ecosystem) >= 0:
                affected = False
        elif "last_affected" in e:
            if compare(version, e["last_affected"], ecosystem) > 0:
                affected = False
    return affected


def is_affected(version, ranges, versions, ecosystem):
    """True / False for a known version; None if the advisory has no usable data."""
    if versions and any(compare(version, v, ecosystem) == 0 for v in versions):
        return True
    usable = [r for r in ranges if r.get("type") in ("ECOSYSTEM", "SEMVER")]
    if not usable and not versions:
        return None
    return any(in_range(version, r["events"], ecosystem) for r in usable)


def describe_ranges(ranges):
    parts = []
    for r in ranges:
        lo = hi = None
        for e in r.get("events", []):
            if "introduced" in e and e["introduced"] != "0":
                lo = f">= {e['introduced']}"
            if "fixed" in e:
                hi = f"< {e['fixed']}"
            if "last_affected" in e:
                hi = f"<= {e['last_affected']}"
        parts.append(", ".join(p for p in (lo, hi) if p) or "all versions")
    return "; ".join(parts)

# ------------------------------------------------------------------ ingest


def _advisory_chunks(path, ecosystems, packages):
    d = json.load(open(path, encoding="utf-8"))
    if d.get("withdrawn"):
        return []
    osv_id = d["id"]
    cves = [a for a in d.get("aliases", []) if a.startswith("CVE-")]
    cwes = [c.replace("CWE-", "") for c in (d.get("database_specific") or {}).get("cwe_ids", [])]
    severity = (d.get("database_specific") or {}).get("severity", "")
    summary = (d.get("summary") or "").strip()
    details = re.sub(r"\s+", " ", (d.get("details") or "")).strip()

    per_pkg = {}                            # one chunk per package, ranges merged
    for a in d.get("affected", []):
        eco, name = a["package"]["ecosystem"], a["package"]["name"]
        if eco not in ecosystems:
            continue
        pkg = norm_package(eco, name)
        if packages and pkg not in packages:
            continue
        entry = per_pkg.setdefault((eco, pkg), {"name": name, "ranges": [], "versions": []})
        entry["ranges"] += a.get("ranges", [])
        entry["versions"] += a.get("versions", [])

    chunks = []
    for (eco, pkg), e in per_pkg.items():
        fixed = sorted({ev["fixed"] for r in e["ranges"] for ev in r.get("events", []) if "fixed" in ev})
        versions = e["versions"] if len(json.dumps(e["versions"])) < 4000 else []
        tags = " ".join(f"[{t}]" for t in cves + [f"CWE-{c}" for c in cwes])
        doc = (f"{osv_id} {tags} {eco} {e['name']}: {summary}\n"
               f"Affected versions: {describe_ranges(e['ranges']) or 'see advisory'}"
               f"{'; fixed in ' + ', '.join(fixed) if fixed else ''}\n{details[:900]}")
        chunks.append({
            "id": f"{osv_id}:{eco}:{pkg}",
            "document": doc,
            "embed_text": f"{e['name']}: {summary}. {details[:800]}",
            "metadata": {"ecosystem": eco, "package": pkg, "name": e["name"], "osv_id": osv_id,
                         "cve": ",".join(cves), "cwe": ",".join(cwes), "severity": severity,
                         "summary": summary[:300], "fixed": ",".join(fixed),
                         "affected_text": describe_ranges(e["ranges"]),
                         "ranges": json.dumps(e["ranges"]), "versions": json.dumps(versions)},
        })
    return chunks


def ingest(ecosystems, packages=None, reset=False):
    from rag import embed, client
    if reset:
        col = client.get_or_create_collection(COLLECTION)
        for eco in ecosystems:
            col.delete(where={"ecosystem": eco})
            print("deleted existing", eco, "advisories")
    col = client.get_or_create_collection(COLLECTION)
    files = glob.glob(os.path.join(ADVISORY_DIR, "**", "*.json"), recursive=True)
    if not files:
        raise SystemExit(f"No advisory files in {ADVISORY_DIR}. See the README (stack check).")
    print(f"reading {len(files)} advisory files for {', '.join(ecosystems)} ...", flush=True)
    chunks = [c for f in files for c in _advisory_chunks(f, set(ecosystems), packages)]
    print(f"{len(chunks)} package advisories to embed", flush=True)
    for i in range(0, len(chunks), 64):
        b = chunks[i:i + 64]
        col.upsert(ids=[c["id"] for c in b], documents=[c["document"] for c in b],
                   embeddings=embed([c["embed_text"] for c in b]),
                   metadatas=[c["metadata"] for c in b])
        print(f"advisories: {min(i + 64, len(chunks))}/{len(chunks)}", flush=True)
    print("done")

# ------------------------------------------------------------------ stack check


def _cosine(a, b):
    a, b = [float(x) for x in a], [float(x) for x in b]
    na, nb = math.sqrt(sum(x * x for x in a)), math.sqrt(sum(x * x for x in b))
    return sum(x * y for x, y in zip(a, b)) / (na * nb) if na and nb else 0.0


def check_stack(code, usage_lines=()):
    """Dependency check for one piece of code. Returns a dict with:
    status   AFFECTED / CHECK VERSION / NOT AFFECTED / NONE DETECTED / UNAVAILABLE
    packages per-package results, facts (text for the prompt), affected_cves (set)."""
    from rag import embed, client
    deps = [d for d in find_dependencies(code) if d["ecosystem"] in STACK_ECOSYSTEMS]
    result = {"status": "NONE DETECTED", "packages": [], "facts": [], "affected_cves": set(),
              "deps": deps}
    if not deps:
        return result
    existing = {getattr(c, "name", c) for c in client.list_collections()}
    if COLLECTION not in existing:
        result["status"] = "UNAVAILABLE"
        return result
    col = client.get_collection(COLLECTION)

    for d in deps:
        got = col.get(where={"$and": [{"ecosystem": d["ecosystem"]}, {"package": d["package"]}]},
                      include=["documents", "metadatas", "embeddings"])
        cands = []
        for doc, meta, emb in zip(got["documents"], got["metadatas"], got["embeddings"]):
            aff = None
            if d["version"]:
                aff = is_affected(d["version"], json.loads(meta["ranges"]),
                                  json.loads(meta.get("versions") or "[]"), d["ecosystem"])
            cands.append({"doc": doc, "meta": meta, "emb": emb, "affected": aff, "score": 0.0})
        lines = usage_for(d["package"], usage_lines) or [t for _, t in usage_lines]
        if cands and lines:
            line_embs = embed(lines)
            for c in cands:
                c["score"] = max(_cosine(c["emb"], le) for le in line_embs)
        for c in cands:
            c["score"] += SEVERITY_BONUS.get(c["meta"]["severity"], 0.0)
        cands.sort(key=lambda c: (-c["score"], SEVERITY_ORDER.get(c["meta"]["severity"], 4)))
        if os.environ.get("RAG_DEBUG"):
            print(f"STACK RANKING {d['package']} | usage: {lines}")
            for c in cands[:10]:
                m = c["meta"]
                print(f"  {c['score']:.3f} {m['severity']:9} {m['osv_id']} {m['cve']:16} "
                      f"affected={c['affected']} | {m['summary'][:60]}")

        if not cands:
            status = "NO KNOWN ADVISORIES"
        elif not d["version"]:
            status = "CHECK VERSION"
        elif any(c["affected"] for c in cands):
            status = "AFFECTED"
        else:
            status = "NOT AFFECTED"
        affecting = [c for c in cands if c["affected"]]
        shown = (affecting if status == "AFFECTED" else cands)[:STACK_PER_PACKAGE]

        # lowest version that fixes every advisory affecting this version (computed, not by the LLM)
        upgrade_to, no_fix = None, 0
        if d["version"] and affecting:
            key = functools.cmp_to_key(lambda a, b: compare(a, b, d["ecosystem"]))
            needed, unfixed = [], []
            for c in affecting:
                above = [f for f in c["meta"]["fixed"].split(",")
                         if f and compare(f, d["version"], d["ecosystem"]) > 0]
                if above:
                    needed.append(min(above, key=key))
                else:
                    unfixed.append(c)
            upgrade_to = max(needed, key=key) if needed else None
            # an advisory without a "fixed" event can still end at last_affected (e.g. <= 3.9.19):
            # it only counts as unfixed if it also affects the upgrade target
            no_fix = sum(1 for c in unfixed if upgrade_to is None or is_affected(
                upgrade_to, json.loads(c["meta"]["ranges"]),
                json.loads(c["meta"].get("versions") or "[]"), d["ecosystem"]))
        for c in affecting:
            result["affected_cves"].update(x for x in c["meta"]["cve"].split(",") if x)
        result["packages"].append({**d, "status": status, "advisories": shown,
                                   "n_advisories": len(cands), "n_affecting": len(affecting),
                                   "upgrade_to": upgrade_to, "no_fix": no_fix})

    order = ["AFFECTED", "CHECK VERSION", "NOT AFFECTED", "NO KNOWN ADVISORIES"]
    statuses = [p["status"] for p in result["packages"]]
    best = min(statuses, key=order.index)
    result["status"] = "NOT AFFECTED" if best == "NO KNOWN ADVISORIES" else best

    # facts for the prompt, most important packages first, capped in total
    shown_total = 0
    for p in sorted(result["packages"], key=lambda p: order.index(p["status"])):
        head = (f"{p['ecosystem']} {p['name']} {p['version'] or '(version unknown)'}: {p['status']}"
                f" ({p['n_affecting']} of {p['n_advisories']} known advisories affect this version)"
                if p["version"] and p["n_advisories"] else
                f"{p['ecosystem']} {p['name']} {p['version'] or '(version unknown)'}: {p['status']}")
        lines = [head]
        if p.get("upgrade_to") or p.get("no_fix"):
            lines.append(
                (f"  Upgrade to at least {p['upgrade_to']} to fix all {p['n_affecting']} advisories "
                 f"affecting this version (computed)." if p.get("upgrade_to") else
                 "  No fixed version exists yet for the advisories affecting this version (computed).")
                + (f" {p['no_fix']} of them {'also affects' if p['no_fix'] == 1 else 'also affect'} that version: no fixed version yet."
                   if p.get("upgrade_to") and p.get("no_fix") else ""))
        for c in p["advisories"]:
            if shown_total >= STACK_MAX:
                break
            m = c["meta"]
            verdict = (f"AFFECTS VERSION {p['version']}: YES (computed)" if c["affected"] else
                       f"AFFECTS VERSION {p['version']}: NO (computed)" if c["affected"] is False else
                       "AFFECTS YOUR VERSION: UNKNOWN (no version given)")
            lines.append(f"  - {m['osv_id']} ({m['cve'] or 'no CVE'}; CWE-{m['cwe'] or '?'}): "
                         f"{m['summary']} Affected: {m['affected_text']}. "
                         f"{'Fixed in ' + m['fixed'] + '. ' if m['fixed'] else ''}=> {verdict}.\n"
                         f"    {c['doc'].split(chr(10), 2)[-1][:350]}")
            shown_total += 1
        result["facts"].append("\n".join(lines))
    return result


def stack_block(result):
    """The stack section shown to the user, built only from computed data (no LLM)."""
    status = result["status"]
    if status == "NONE DETECTED":
        return ("STACK: NONE DETECTED\nNo third-party dependency from PyPI, npm, Maven or "
                "Packagist was found. Include the manifest (requirements.txt, package.json, "
                "pom.xml, composer.json) or the imports to check dependencies.")
    if status == "UNAVAILABLE":
        return ("STACK: UNAVAILABLE\nThe advisories collection is not built yet. "
                "Run src/advisories.py (see README).")
    lines = [f"STACK: {status}"]
    order = ["AFFECTED", "CHECK VERSION", "NOT AFFECTED", "NO KNOWN ADVISORIES"]
    for p in sorted(result["packages"], key=lambda p: order.index(p["status"])):
        name = f"{p['ecosystem']} {p['name']} {p['version'] or '(version unknown)'}"
        if p["status"] == "AFFECTED":
            head = (f"- **{name}: AFFECTED** by {p['n_affecting']} of {p['n_advisories']} known advisories."
                    + (f" **Upgrade to at least {p['upgrade_to']}.**" if p.get("upgrade_to") else "")
                    + (f" {p['no_fix']} of them {'also affects' if p['no_fix'] == 1 else 'also affect'} that version (no fixed version yet)."
                       if p.get("upgrade_to") and p.get("no_fix") else "")
                    + (" No fixed version is listed for them." if not p.get("upgrade_to") and p.get("no_fix") else ""))
        elif p["status"] == "CHECK VERSION":
            head = (f"- **{name}: CHECK VERSION.** {p['n_advisories']} known advisories; "
                    "compare your installed version with the fixed versions below.")
        elif p["status"] == "NOT AFFECTED":
            head = f"- {name}: not affected by any of its {p['n_advisories']} known advisories."
        else:
            head = f"- {name}: no known advisories in the database."
        lines.append(head)
        if p["status"] in ("AFFECTED", "CHECK VERSION"):
            for c in p["advisories"]:
                m = c["meta"]
                tags = ", ".join(t for t in (m["cve"].replace(",", ", "),
                                             "CWE-" + m["cwe"].replace(",", ", CWE-") if m["cwe"] else "",
                                             m["severity"]) if t)
                lines.append(f"  - {m['osv_id']} ({tags}): {m['summary'].rstrip('.')}. "
                             f"Affected: {m['affected_text']}."
                             + (f" Fixed in {m['fixed'].replace(',', ', ')}." if m["fixed"] else ""))
            rest = (p["n_affecting"] if p["status"] == "AFFECTED" else p["n_advisories"]) - len(p["advisories"])
            if rest > 0:
                lines.append(f"  - and {rest} more (most relevant to this code listed first).")
    return "\n".join(lines)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ecosystem", action="append", required=True,
                    help="PyPI, npm, Maven, Packagist, ... (repeat for several)")
    ap.add_argument("--packages", default="", help="comma-separated package names (for testing)")
    ap.add_argument("--reset", action="store_true", help="delete these ecosystems' advisories first")
    a = ap.parse_args()
    pk = {norm_package(a.ecosystem[0], p) for p in a.packages.split(",") if p.strip()} or None
    ingest(a.ecosystem, pk, a.reset)
