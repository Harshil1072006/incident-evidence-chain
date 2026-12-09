"""Incident Evidence Chain."""

import hashlib

GENESIS = "0" * 64

def analyze(document):
    if "chains" in document:
        from advanced import review
        return review(document, records, token, identifiers, instant)
    events = records(document, "events")
    identifiers(events, "evidence_id")
    previous, last = GENESIS, 0
    issues = []
    for event in events:
        seq = event.get("sequence")
        if type(seq) is not int or seq < 1:
            raise ValueError("sequence must be a positive integer")
        eid = token(event.get("evidence_id"), "evidence_id")
        token(event.get("event"), "event")
        if seq <= last:
            issues.append({"sequence": seq, "kind": "out_of_order"})
        elif seq > last + 1:
            issues.append({"sequence": seq, "kind": "gap", "first_missing": last + 1, "last_missing": seq - 1})
        if event.get("previous_hash") != previous:
            issues.append({"sequence": seq, "kind": "broken_link", "evidence_id": eid})
        body = {key: value for key, value in event.items() if key != "digest"}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        calculated = hashlib.sha256(canonical.encode()).hexdigest()
        if calculated != event.get("digest"):
            issues.append({"sequence": seq, "kind": "digest_mismatch", "evidence_id": eid})
        previous, last = calculated, seq
    expected = document.get("expected_head")
    if expected is not None:
        if not isinstance(expected, str) or len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise ValueError("expected_head must be a lowercase SHA-256 digest")
        if expected != previous:
            issues.append({"kind": "head_mismatch"})
    return {"evidence_count": len(events), "head": previous, "head_anchored": expected is not None, "intact": not issues, "issues": issues}


import argparse
import json
from pathlib import Path

def records(document, field):
    value = document.get(field)
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError(f"{field} must be a list of objects")
    return value

def token(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a nonempty string")
    return value.strip()

def identifiers(items, field):
    seen = set()
    for item in items:
        key = token(item.get(field), field)
        if key in seen:
            raise ValueError(f"duplicate {field}: {key}")
        seen.add(key)
    return seen

def instant(value, field):
    from datetime import datetime, timezone
    text = token(value, field)
    try:
        result = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO 8601 timestamp") from exc
    if result.tzinfo is None:
        raise ValueError(f"{field} must include a UTC offset")
    return result.astimezone(timezone.utc)

def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("input", type=Path)
    args = parser.parse_args()
    try:
        payload = json.loads(args.input.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("input must be a JSON object")
        result = analyze(payload)
    except (ValueError, OSError) as exc:
        parser.exit(2, f"error: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))

if __name__ == "__main__":
    main()
