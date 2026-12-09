"""Protocol Policy Lint."""

from datetime import date

def day(value, field):
    text = token(value, field)
    try:
        date_value = date.fromisoformat(text)
        if date_value.isoformat() != text:
            raise ValueError
        return date_value
    except ValueError as exc:
        raise ValueError(f"{field} must be YYYY-MM-DD") from exc

def names(value, label):
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    return {token(v, label) for v in value}

def analyze(document):
    as_of = day(document.get("as_of"), "as_of")
    allowed = names(document.get("allowed_protocols"), "allowed_protocols")
    needs_cert = names(document.get("certificate_protocols"), "certificate_protocols")
    if not needs_cert <= allowed:
        raise ValueError("certificate_protocols must be allowable")
    threshold = document.get("renewal_window_days")
    if type(threshold) is not int or not 0 <= threshold <= 365:
        raise ValueError("renewal_window_days must be an integer from 0 to 365")
    catalog = document.get("protocol_lifecycle", {})
    if not isinstance(catalog, dict) or not set(catalog) <= allowed:
        raise ValueError("protocol_lifecycle must map allowed transports")
    for spec in catalog.values():
        if not isinstance(spec, dict):
            raise ValueError("lifecycle entries must be objects")
        token(spec.get("minimum_version"), "minimum_version")
        version(spec["minimum_version"])
        if "sunset" in spec:
            day(spec["sunset"], "sunset")
    policy_id = token(document.get("policy_id", "unversioned"), "policy_id")
    declarations = records(document, "declarations")
    identifiers(declarations, "id")
    exceptions = records({"exceptions": document.get("exceptions", [])}, "exceptions")
    identifiers(exceptions, "id")
    known = identifiers(declarations, "id")
    waivers = {}
    for waiver in exceptions:
        target = token(waiver.get("declaration"), "declaration")
        rule = token(waiver.get("rule"), "rule")
        if target not in known or rule not in {"version_below_minimum", "protocol_sunset"}:
            raise ValueError("exception refers to an unknown declaration or non-waivable rule")
        token(waiver.get("approved_by"), "approved_by")
        token(waiver.get("rationale"), "rationale")
        opening = day(waiver.get("start"), "exception start")
        expiry = day(waiver.get("expires"), "exception expires")
        if opening > expiry:
            raise ValueError("exception start precedes or equals expiry")
        key = (target, rule)
        if key in waivers:
            raise ValueError("duplicate exception for declaration and rule")
        waivers[key] = (opening, expiry, token(waiver.get("id"), "id"))
    findings = []
    for row in sorted(declarations,key=lambda r: token(r.get("id"),"id")):
        code = token(row.get("id"), "id")
        protocol = token(row.get("transport"), "transport")
        issues = []
        if protocol not in allowed:
            issues.append("protocol_not_allowed")
        if not isinstance(row.get("owner"), str) or not row["owner"].strip():
            issues.append("owner_missing")
        review = row.get("review_due")
        if review is None:
            issues.append("review_date_missing")
        elif day(review, "review_due") < as_of:
            issues.append("review_overdue")
        requires_mutual = row.get("mutual_auth_required")
        declared_mutual = row.get("mutual_auth_declared")
        if type(requires_mutual) is not bool or type(declared_mutual) is not bool:
            issues.append("mutual_auth_metadata_incomplete")
        elif requires_mutual and not declared_mutual:
            issues.append("mutual_auth_not_declared")
        expires = row.get("certificate_expires")
        if protocol in needs_cert and expires is None:
            issues.append("certificate_expiry_missing")
        elif expires is not None:
            left = (day(expires, "certificate_expires") - as_of).days
            if left < 0:
                issues.append("certificate_expired")
            elif left <= threshold:
                issues.append("certificate_renewal_due")
        spec = catalog.get(protocol)
        if spec:
            raw_version = row.get("version")
            if raw_version is None:
                issues.append("version_missing")
            elif version(raw_version) < version(spec["minimum_version"]):
                issues.append("version_below_minimum")
            if "sunset" in spec and as_of >= day(spec["sunset"], "sunset"):
                issues.append("protocol_sunset")
        granted = []
        for rule in issues[:]:
            waiver = waivers.get((code, rule))
            if waiver and waiver[0] <= as_of <= waiver[1]:
                issues.remove(rule)
                granted.append({"rule": rule, "exception": waiver[2], "expires": waiver[1].isoformat()})
        findings.append({"declaration": code, "transport": protocol,
                         "state": "review" if issues else "exception" if granted else "pass",
                         "issues": issues, "exceptions_applied": granted})
    return {"as_of": as_of.isoformat(), "policy_id": policy_id, "declarations": findings,
            "review_count": sum(bool(f["issues"]) for f in findings),
            "exception_count": sum(bool(f["exceptions_applied"]) for f in findings)}


def version(value):
    s = token(value, "version")
    parts = s.split(".")
    if not 1 <= len(parts) <= 3 or any(not p.isascii() or not p.isdecimal() or len(p) > 6 for p in parts):
        raise ValueError("version must contain one to three bounded numeric components")
    return tuple(int(p) for p in parts) + (0,) * (3 - len(parts))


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
