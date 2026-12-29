"""Find third-party dependencies (ecosystem, package, version) in pasted code.

Reads manifest lines (requirements.txt, package.json, Maven coordinates, pom.xml,
composer.json) wherever they appear in the text, including inside comments, and falls
back to imports to detect packages without a version. Nothing here is guessed by the LLM.
"""
import re
import sys

PY_STDLIB = set(getattr(sys, "stdlib_module_names", ()))
NODE_BUILTINS = {"assert", "buffer", "child_process", "cluster", "crypto", "dgram", "dns",
                 "events", "fs", "http", "http2", "https", "net", "os", "path", "perf_hooks",
                 "process", "querystring", "readline", "stream", "string_decoder", "timers",
                 "tls", "tty", "url", "util", "v8", "vm", "worker_threads", "zlib"}

# Python import name -> PyPI package name, where they differ
PY_IMPORT_TO_PACKAGE = {
    "yaml": "pyyaml", "PIL": "pillow", "cv2": "opencv-python", "sklearn": "scikit-learn",
    "bs4": "beautifulsoup4", "jwt": "pyjwt", "Crypto": "pycryptodome", "dateutil": "python-dateutil",
    "dotenv": "python-dotenv", "jose": "python-jose", "magic": "python-magic",
    "OpenSSL": "pyopenssl", "lxml": "lxml", "jinja2": "jinja2", "werkzeug": "werkzeug",
}
# Java package prefix -> Maven group:artifact (a small map of common libraries)
JAVA_IMPORT_TO_PACKAGE = {
    "org.apache.logging.log4j": "org.apache.logging.log4j:log4j-core",
    "org.yaml.snakeyaml": "org.yaml:snakeyaml",
    "org.apache.commons.text": "org.apache.commons:commons-text",
    "com.fasterxml.jackson.databind": "com.fasterxml.jackson.core:jackson-databind",
    "com.opensymphony.xwork2": "org.apache.struts:struts2-core",
    "org.apache.struts2": "org.apache.struts:struts2-core",
    "org.springframework.web": "org.springframework:spring-webmvc",
    "org.springframework.cloud.function": "org.springframework.cloud:spring-cloud-function-context",
}
NPM_IGNORE_KEYS = {"name", "version", "description", "main", "node", "npm", "license",
                   "type", "private", "scripts", "dependencies", "devDependencies"}


def norm_package(ecosystem, name):
    """Normalize package names the way the advisory data is matched."""
    name = name.strip()
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


def _exact(version):
    """A pinned version like '4.17.11'; ranges like '^4.17.0' or '>=2' are not exact."""
    v = version.strip()
    return v if re.fullmatch(r"\d[\w.\-+]*", v) else None


def find_dependencies(code):
    """Return a list of dicts: ecosystem, package, name, version (or None), source."""
    found = {}

    def add(ecosystem, name, version, source):
        key = (ecosystem, norm_package(ecosystem, name))
        old = found.get(key)
        if old is None or (version and not old["version"]):
            found[key] = {"ecosystem": ecosystem, "package": key[1], "name": name,
                          "version": version, "source": source}

    # Maven coordinates group:artifact:version (in comments, build files, docs)
    for g, a, v in re.findall(r"\b([a-z][\w\-]*(?:\.[\w\-]+)+):([\w.\-]+):(\d[\w.\-]*)", code):
        add("Maven", f"{g}:{a}", _exact(v), "maven coordinate")
    # pom.xml dependency blocks
    for g, a, v in re.findall(r"<groupId>\s*([^<\s]+)\s*</groupId>\s*<artifactId>\s*([^<\s]+)\s*"
                              r"</artifactId>\s*<version>\s*([^<\s]+)\s*</version>", code):
        add("Maven", f"{g}:{a}", _exact(v), "pom.xml")
    # requirements.txt style: name==version on its own line (optionally commented)
    for name, v in re.findall(r"(?m)^\s*(?:#\s*)?([A-Za-z][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?"
                              r"==([0-9][A-Za-z0-9.!+\-]*)\s*$", code):
        add("PyPI", name, v, "requirements")
    # package.json / composer.json style: "name": "version"
    for name, v in re.findall(r'"(@?[a-z0-9][\w.\-]*(?:/[\w.\-]+)?)"\s*:\s*"([~^=<>v\s]*\d[\w.\-+]*)"',
                              code):
        if name in NPM_IGNORE_KEYS:
            continue
        v = v.strip().lstrip("v=")
        if "/" in name and not name.startswith("@"):
            add("Packagist", name, _exact(v), "composer.json")
        else:
            add("npm", name, _exact(v), "package.json")

    # Python imports (package detected, version unknown unless a manifest gave it).
    # Skip lines that are Java/JS/TS imports: they end with ';', use braces or quotes.
    for line in code.splitlines():
        s = line.strip()
        if s.endswith(";") or "{" in s or "'" in s or '"' in s:
            continue
        m = re.match(r"(?:from\s+([A-Za-z_]\w*)[\w.]*\s+import\b|import\s+([A-Za-z_]\w*)\s*(?:$|,|\.|\s+as\b))", s)
        if not m:
            continue
        mod = m.group(1) or m.group(2)
        if mod and mod not in PY_STDLIB and mod != "__future__":
            add("PyPI", PY_IMPORT_TO_PACKAGE.get(mod, mod), None, "import")
    # JavaScript / TypeScript imports
    for spec in re.findall(r"""require\(\s*['"]([^'"]+)['"]\s*\)|from\s+['"]([^'"]+)['"]""", code):
        mod = spec[0] or spec[1]
        if not mod or mod.startswith((".", "/", "node:")):
            continue
        parts = mod.split("/")
        pkg = "/".join(parts[:2]) if mod.startswith("@") else parts[0]
        if pkg not in NODE_BUILTINS:
            add("npm", pkg, None, "import")
    # Java imports of known libraries
    for imp in re.findall(r"(?m)^\s*import\s+([\w.]+)", code):
        for prefix, coord in JAVA_IMPORT_TO_PACKAGE.items():
            if imp.startswith(prefix + "."):
                add("Maven", coord, None, "import")

    return list(found.values())


def usage_for(package, usage_lines):
    """Pick the LLM's usage lines ('library: what the code does') that mention this package."""
    pkg_compact = re.sub(r"[^a-z0-9]", "", package.lower())
    tokens = [t for t in re.split(r"[:/._\-]", package.lower()) if len(t) >= 4]
    picked = []
    for lib, text in usage_lines:
        lib_compact = re.sub(r"[^a-z0-9]", "", lib.lower())
        if lib_compact and (lib_compact in pkg_compact or any(t in lib_compact for t in tokens)):
            picked.append(text)
    return picked
