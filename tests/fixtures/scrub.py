"""Normalise syft output for committing as test fixtures.

Replaces timestamps, serial numbers and document namespaces with fixed
values and pretty-prints the JSON. Usage: python3 -I scrub.py FILE...
"""
import json
import re
import sys

FIXED_TIME = "2026-01-01T00:00:00Z"
FIXED_UUID = "00000000-0000-0000-0000-000000000000"
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if "metadata" in doc:
        doc["metadata"]["timestamp"] = FIXED_TIME
        doc["serialNumber"] = "urn:uuid:" + FIXED_UUID
    if "creationInfo" in doc:
        doc["creationInfo"]["created"] = FIXED_TIME
        doc["documentNamespace"] = UUID.sub(FIXED_UUID, doc["documentNamespace"])
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
        f.write("\n")
