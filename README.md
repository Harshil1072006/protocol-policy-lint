# Protocol Policy Lint

AI-assisted portfolio demo using fictional data. Reviews only documented, fictional transport policy declarations for lifecycle and ownership issues.

## Demo output

![Terminal output from the extended protocol-policy-lint example](docs/terminal-preview.png)

Captured from the extended synthetic fixture. The [full JSON output](verification/extended.output.json) is clickable and copyable.

## Run

Requires Python 3.10 or newer. No packages, credentials, or network access required.

```bash
python3 main.py examples/demo.json
python3 -m unittest discover -v
```

The command takes one JSON document and writes one deterministic JSON report. Malformed input exits 2 and does not emit a misleading success report.

## Design and fixture

A policy owner supplies the allowed protocol inventory, the set requiring review, a certificate renewal threshold, and an as-of date. The linter reports missing owner, unregistered protocol, missing or overdue review date, expired or soon-expiring certificate, and mismatches between mutual-authentication intent and the declaration. Certificate date checks are arithmetic on metadata, not cryptographic verification. The fixture has one passing declaration and one with missing owner, unauthorized protocol, overdue review, and approaching certificate expiry.

## Limits

It does not connect anywhere, inspect packets, perform cryptographic operations, infer a live service state, or define universal protocol recommendations.

## Extended design

The lifecycle table attaches a numeric minimum version and optional sunset date to named transports. The sunset day is inclusive. A scoped exception may suppress only its explicitly named version or sunset finding within its inclusive date window. It cannot suppress ownership, authentication or certificate findings. A named approver is recorded metadata, not a verified signature. Protocol names and policy thresholds in fixtures are illustrative and do not represent a real technical standard.

This is an AI-assisted, offline demonstration with synthetic input. It does not access a live target.

```sh
python main.py examples/extended.json
python -m unittest discover -v
```

## Reproduce the results

Run `python3 main.py examples/extended.json` to replay the extended case. Compare the output with [the captured result](verification/extended.output.json). Run `python3 verification/replay.py` to verify both fixtures against the captured output. The [verification record](verification/result.json) records fixture and output hashes.
