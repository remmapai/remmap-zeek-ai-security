#!/usr/bin/env python3
"""Verify catalog and native detection mappings against pinned MITRE data."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load(name):
    return json.loads((ROOT / "mappings" / name).read_text(encoding="utf-8"))


def check():
    catalog = load("mitre-mappings.json")
    pinned = load("mitre-pinned.json")
    errors = []
    seen = set()
    cache = {}

    def read(path):
        if path not in cache:
            p = ROOT / path
            cache[path] = p.read_text(encoding="utf-8") if p.is_file() else ""
        return cache[path]

    def native(name):
        kind = 'zeek'
        if kind == "sigma":
            return read(name)
        if kind == "splunk":
            text = read("TA-remmap-ai-security/default/savedsearches.conf")
            for part in re.split(r"(?m)(?=^\[[^\n]+\]\s*$)", text):
                if part.splitlines() and part.splitlines()[0] == "[" + name + "]":
                    return part
            return ""
        if kind == "elastic":
            return read("detection-rules/src/" + name + ".json")
        if kind == "wazuh":
            for p in sorted((ROOT / "rules").glob("*.xml")):
                rel = str(p.relative_to(ROOT))
                m = re.search(r'<rule\s+id="' + re.escape(name) + r'"[^>]*>.*?</rule>', read(rel), re.S)
                if m:
                    return m.group(0)
            return ""
        if kind == "zeek":
            for p in sorted((ROOT / "scripts").glob("*.zeek")):
                lines = read(str(p.relative_to(ROOT))).splitlines()
                for i, line in enumerate(lines):
                    if re.match(r"\s*" + re.escape(name) + r"\s*,", line) and i:
                        return lines[i - 1]
            return ""
        return ""

    validate_library(catalog, pinned, errors, native, seen)
    return catalog, errors


def validate_library(catalog, pinned, errors, native, seen):
    for framework in ("atlas", "attack"):
        key = framework + "_version"
        if catalog.get(key) != pinned[framework]["version"]:
            errors.append(f"{framework}: catalog and pinned versions differ")
    if not catalog.get("detections"):
        errors.append("mapping catalog is empty")
    for entry in catalog.get("detections", []):
        name = entry["detection"]
        if name in seen:
            errors.append(f"{name}: duplicate detection")
        seen.add(name)
        content = native(name)
        if not content:
            errors.append(f"{name}: native detection not found")
        for framework in ("atlas", "attack"):
            mappings = entry.get("mitre_" + framework, [])
            if framework == "atlas" and not mappings:
                errors.append(f"{name}: no ATLAS mapping")
            ids = [m["id"] for m in mappings]
            if len(ids) != len(set(ids)):
                errors.append(f"{name}: duplicate {framework} identifier")
            for m in mappings:
                identifier = m["id"]
                official = pinned[framework]["techniques"].get(identifier)
                if official is None:
                    errors.append(f"{name}: {identifier} is absent from pinned {framework} data")
                elif m.get("name") != official:
                    errors.append(f"{name}: {identifier} name differs from pinned {framework} data")
                token = identifier
                if 'zeek' == "sigma":
                    token = ("atlas." if framework == "atlas" else "attack.") + identifier.lower()
                elif 'zeek' == "wazuh" and framework == "atlas":
                    token = "mitre_atlas_" + identifier.lower().replace(".", "_")
                haystack = content.lower()
                needle = token.lower()
                if content and not re.search(r"(?<![a-z0-9_])" + re.escape(needle) + r"(?![a-z0-9_])", haystack):
                    errors.append(f"{name}: native detection lacks {token}")


def main():
    catalog, errors = check()
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"OK: {len(catalog['detections'])} detections match pinned MITRE ATLAS and ATT&CK data.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
