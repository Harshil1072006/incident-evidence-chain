# Incident Evidence Chain

AI-assisted portfolio demo using fictional data. Reviews exported incident evidence metadata for gaps and inconsistent hash links.

## Demo output

![Terminal output from the extended incident-evidence-chain example](docs/terminal-preview.png)

Captured from the extended synthetic fixture. The [full JSON output](verification/extended.output.json) is clickable and copyable.

## Run

Requires Python 3.10 or newer. No packages, credentials, or network access required.

```bash
python3 main.py examples/demo.json
python3 -m unittest discover -v
```

The command takes one JSON document and writes one deterministic JSON report. Malformed input exits 2 and does not emit a misleading success report.

## Design and fixture

Each record has sequence, evidence_id, event, previous_hash and digest. SHA-256 commits the whole record except its declared digest using canonical JSON. Verification follows the supplied order, compares each link with the preceding independently calculated digest, and checks breaks in sequence. The fixture has valid hashes but deliberately omits sequence 3. A separately stored expected_head detects common truncation or chain-rewrite errors.

## Limits

A digest without an independently trusted head is not proof of authenticity. This does not sign data, verify off-record content, or replace evidence retention procedures.

## Extended scenario

```bash
python3 main.py examples/extended.json
```

Each case has an independent genesis record. The case ID, custodian, source identity, collection time, artifact digest and prior link are committed in each canonical record. Separately supplied anchors name the submitting authority and exact sequence; a chain with valid links but records past its final matching anchor is marked unanchored_tail. The fixture has one fully anchored case and one legitimate but unanchored tail. Tampering and truncation are detected without stopping verification of the other case.

A matching anchor proves consistency only relative to a separately trusted copy. The authority text is not a digital signature; artifact digests are declarations, and this tool does not obtain or inspect artifacts. Collection time is compared within each supplied chain, not across cases. Input-order chain records are preserved to catch reordering. Verification scales linearly in total records plus sorting independent case identifiers.

## Reproduce the results

Run `python3 main.py examples/extended.json` to replay the extended case. Compare the output with [the captured result](verification/extended.output.json). Run `python3 verification/replay.py` to verify both fixtures against the captured output. The [verification record](verification/result.json) records fixture and output hashes.
