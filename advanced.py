import hashlib
import json
import re

HEX = re.compile(r"[a-f0-9]{64}")
GENESIS = "0" * 64

def checked_hash(value, field):
    if not isinstance(value, str) or HEX.fullmatch(value) is None:
        raise ValueError(f"{field} must be a lowercase SHA-256 digest")
    return value

def canonical_digest(row):
    body = {key: value for key, value in row.items() if key != "digest"}
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()

def review(document, records, token, identifiers, instant):
    chains = records(document, "chains")
    keys = identifiers(chains, "id")
    checkpoints = records(document, "checkpoints")
    anchors = {}
    for row in checkpoints:
        key = token(row.get("chain"), "chain")
        seq = row.get("sequence")
        if key not in keys or type(seq) is not int or seq <= 0:
            raise ValueError("checkpoint must name a known chain and positive sequence")
        address = key, seq
        if address in anchors:
            raise ValueError("duplicate checkpoint")
        anchors[address] = (checked_hash(row.get("digest"), "checkpoint digest"),
                            token(row.get("authority"), "checkpoint authority"))
    results, evidence_ids = [], {}
    for chain in sorted(chains, key=lambda item: token(item.get("id"), "id")):
        key = token(chain.get("id"), "id")
        anchors_for_chain = {seq: data for (chain_id, seq), data in anchors.items() if chain_id == key}
        rows = records(chain, "records")
        seen, findings, matches, manifest = set(), [], [], {}
        previous, last_seq, last_instant = GENESIS, 0, None
        for row in rows:
            seq = row.get("sequence")
            if type(seq) is not int or seq <= 0:
                raise ValueError("record sequence must be positive")
            eid = token(row.get("evidence_id"), "evidence_id")
            source = token(row.get("source"), "source")
            owner = token(row.get("custodian"), "custodian")
            time = instant(row.get("collected_at"), "collected_at")
            content = checked_hash(row.get("artifact_sha256"), "artifact_sha256")
            expected = checked_hash(row.get("digest"), "digest")
            prior = checked_hash(row.get("previous_hash"), "previous_hash")
            calculated = canonical_digest(row)
            if row.get("chain") != key: findings.append({"sequence": seq, "code": "wrong_chain"})
            if seq in seen: findings.append({"sequence": seq, "code": "duplicate_sequence"})
            if seq != last_seq + 1: findings.append({"sequence": seq, "code": "non_contiguous", "expected_sequence": last_seq+1})
            if eid in evidence_ids: findings.append({"sequence": seq, "code": "reused_evidence_id", "first_chain": evidence_ids[eid]})
            if last_instant is not None and time < last_instant: findings.append({"sequence": seq, "code": "time_reversal"})
            if prior != previous: findings.append({"sequence": seq, "code": "previous_hash_mismatch"})
            if calculated != expected: findings.append({"sequence": seq, "code": "record_hash_mismatch"})
            if seq in anchors_for_chain:
                pin, authority = anchors_for_chain[seq]
                if seq not in seen and pin == calculated:
                    matches.append({"sequence": seq, "authority": authority})
                else:
                    findings.append({"sequence": seq, "code": "checkpoint_mismatch", "authority": authority})
            seen.add(seq)
            evidence_ids.setdefault(eid, key)
            manifest[eid] = {"source": source, "custodian": owner, "artifact_sha256": content, "sequence": seq}
            previous, last_seq, last_instant = calculated, seq, time
        for seq in sorted(anchors_for_chain.keys() - seen):
            findings.append({"sequence": seq, "code": "checkpoint_record_missing", "authority": anchors_for_chain[seq][1]})
        last_anchored = max((item["sequence"] for item in matches), default=0)
        status = "broken" if findings else ("anchored" if last_seq and last_anchored == last_seq else "unanchored_tail")
        results.append({"chain": key, "status": status, "head": previous, "last_anchored_sequence": last_anchored,
                        "unanchored_records": sum(row["sequence"] > last_anchored for row in rows),
                        "verified_checkpoints": matches, "provenance": manifest, "issues": findings})
    return {"chains": results, "broken_chains": sum(x["status"] == "broken" for x in results)}
