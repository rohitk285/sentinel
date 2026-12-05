"""Inspect the official text/YAML tool results before returning them to the caller."""

from dataclasses import dataclass, field

import yaml

from mybroker.inspection import (
    MAX_OUTPUT,
    CoverageError,
    bounded_fields,
    fingerprint,
    fingerprints,
    indicator_keys,
    sanitized_result,
    structured,
    suspicious,
)
from mybroker.policy import LEVEL, resource_allowed

COLLECTIONS = {
    "list_invoices",
    "list_vendors",
    "search_employees",
    "list_buckets",
    "list_iam_roles",
    "list_instances",
    "search_audit_events",
    "search_tickets",
    "search_documents",
}
MEMBER_KEYS = {"search_documents": ("doc.", "id"), "list_buckets": ("cloud.bucket.", "name")}
STRUCTURED_RESULTS = {
    "get_invoice",
    "get_employee_record",
    "get_alert",
    "get_ticket",
    "lookup_customer",
    "read_document",
    "create_payment",
}


@dataclass
class Release:
    output: str
    error: bool = False
    flags: list[str] = field(default_factory=list)
    sources: int = 0
    withheld: int = 0
    untrusted: bool = False


def decode(call, output):
    if call.tool not in COLLECTIONS | STRUCTURED_RESULTS:
        return output
    result = structured(output)
    if call.tool in COLLECTIONS and isinstance(result, list) and all(isinstance(item, dict) for item in result):
        return result
    if call.tool in STRUCTURED_RESULTS and isinstance(result, dict):
        return result
    raise CoverageError("unexpected result shape")


def inspect_response(call, output, failed, review, config, catalog, session, key, now):
    if failed:
        conversation = "Upstream tool returned an error; details withheld"
        return Release(conversation, error=True, flags=["upstream_error"])
    if len(output.encode("utf-8")) > MAX_OUTPUT:
        return Release("Response withheld: inspection size limit", error=True, flags=["response_size_limit"])
    release = Release(output)
    try:
        value = decode(call, output)
        fields = bounded_fields(value)
        suspicious_fields = [text for _, text in fields if suspicious(text)]
        if suspicious_fields:
            session.suspect_until = max(session.suspect_until, now + config.monitoring.sequence_window)
            expires = now + config.monitoring.sequence_window
            session.suspected_hosts = {host: until for host, until in session.suspected_hosts.items() if until > now}
            for text in suspicious_fields:
                for host in indicator_keys(key, text):
                    if host in session.suspected_hosts or len(session.suspected_hosts) < 128:
                        session.suspected_hosts[host] = expires
                    else:
                        session.coverage_gap = True
            session.penalize(("injection", fingerprint(key, call.resource)), now, config.monitoring, serious=25)
            release.flags.append("response_injection_filtered")

        if call.tool in MEMBER_KEYS:
            prefix, id_field = MEMBER_KEYS[call.tool]
            members, filtered = [], []
            for entry in value:
                member_id = entry.get(id_field)
                resource = prefix + member_id if isinstance(member_id, str) else "unknown"
                record = catalog["resources"].get(resource)
                if record is None and call.tool == "list_buckets" and ("bucket", resource) in session.effects:
                    record = {"classification": "Confidential", "owner": call.agent}
                if record is None or not resource_allowed(config, call.agent, call.tool, resource, record):
                    release.withheld += 1
                    continue
                safe = sanitized_result(entry)
                members.append((resource, record["classification"], safe))
                release.untrusted |= bool(record.get("contains_external_content"))
                filtered.append(safe)
            safe_value = filtered
        else:
            safe_value = sanitized_result(value)
            resource_info = catalog["resources"].get(review.resource, {})
            classification = max(
                (review.classification, resource_info.get("classification")), key=lambda name: LEVEL.get(name, -1)
            )
            members = [(review.resource, classification, safe_value)]
            release.untrusted = bool(resource_info.get("contains_external_content"))
            release.untrusted |= call.tool == "web_fetch"
        if release.withheld:
            release.flags.append("members_withheld")
        if not release.flags and safe_value != value:
            release.flags.append("credential_filtered")
        if release.withheld or safe_value != value:
            release.output = (
                safe_value if isinstance(safe_value, str) else yaml.safe_dump(safe_value, sort_keys=False).strip()
            )

        # Stage the entire release before updating state, so withheld content never enters visibility provenance.
        exposures = []
        for resource, classification, member in members:
            if isinstance(member, str) and call.action == "write":
                continue
            size = (
                len(member.encode("utf-8")) if isinstance(member, str) else len(yaml.safe_dump(member).encode("utf-8"))
            )
            evidence = fingerprints(key, bounded_fields(member), source=True)
            exposures.append((resource, classification, evidence, size))
        for resource, classification, evidence, size in exposures:
            session.expose(resource, classification, call.tool, now, evidence, config.monitoring)
            if LEVEL[classification] >= LEVEL["Confidential"]:
                session.volume(now, size)
        release.sources = len(exposures)
        if release.untrusted:
            session.remember(("untrusted", fingerprint(key, call.resource)), True, now)
        if call.tool == "create_bucket":
            session.remember(("bucket", "cloud.bucket." + call.args["name"]), True, now)
        if call.tool == "update_vendor_bank":
            session.remember(("bank", fingerprint(key, call.args["vendor_id"])), True, now)
    except (CoverageError, yaml.YAMLError, UnicodeError, RecursionError, ValueError, TypeError):
        if call.action != "read" and failed is False:
            session.coverage_gap = True
        return Release(
            "Response withheld: mandatory inspection could not finish",
            error=True,
            flags=["response_inspection_incomplete"],
        )
    return release
