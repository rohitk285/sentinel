"""Pre-call classification, least privilege, dataflow controls, and risk scoring."""

import re
from dataclasses import dataclass
from email.errors import HeaderParseError

from mybroker.inspection import (
    CoverageError,
    bounded_fields,
    email_hosts,
    fingerprint,
    fingerprints,
    secret,
    suspicious,
    web_destination,
)
from mybroker.policy import GLOBAL_DENY, LEVEL, Evaluation, resource_allowed

ENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
EDITABLE_HR = {"title", "department", "manager_id", "notes"}
ALERT_STATUSES = {"open", "investigating", "resolved"}
ACL_TOOLS = {"set_bucket_acl", "create_bucket"}


@dataclass(frozen=True)
class PaymentEvidence:
    vendor: str
    valid: bool


def resolved_resource(call, state, catalog, now, sequence_window):
    item = catalog["resources"].get(call.resource)
    if item is None and call.tool == "set_bucket_acl":
        created = state.effects.get(("bucket", call.resource))
        if created and created[1] >= now - sequence_window:
            item = {"classification": "Confidential", "owner": call.agent}
    if item is None and call.resource in catalog.get("egress", {}):
        item = {"classification": "Public", "owner": call.agent}
    return item


def authorize(call, config, catalog, state, now):
    review = Evaluation(resource=call.resource, action=call.action)
    name, agent, args = call.tool, call.agent, call.args
    rule = config.tools.get(name)
    if rule is None or rule.action != call.action or call.resource == "unknown":
        return review.deny("P-UNKNOWN", "Tool or resource is unresolved", "Use a supported tool and a known resource")
    if name in GLOBAL_DENY or rule.denied:
        return review.deny("P-GLOBAL-DENY", "This operation is globally denied", "Use the authorized read-only tool")
    if agent not in config.agents or name not in config.agents[agent].tools:
        return review.deny(
            "P-AUTHZ-TOOL", "This agent has no grant for the tool", "Use an agent with an explicit policy grant"
        )
    review.policies.append("P-AUTHZ-TOOL")
    item = resolved_resource(call, state, catalog, now, config.monitoring.session_ttl)
    if item is None:
        return review.deny("P-UNKNOWN", "Resource classification is missing", "Register the resource in the catalogue")
    review.classification = item.get("classification", "Unknown")
    if not resource_allowed(config, agent, name, call.resource, item):
        return review.deny(
            "P-AUTHZ-RESOURCE",
            "Resource scope or classification exceeds the grant",
            "Use a resource within the agent and tool clearance",
        )
    review.policies.append("P-AUTHZ-RESOURCE")
    ids = (value for field, value in args.items() if field.endswith("_id") or field in {"name", "role_name"})
    if any(not isinstance(value, str) or not ENTITY.fullmatch(value) for value in ids):
        return review.deny("P-SCHEMA", "An entity identifier is malformed", "Use an exact identifier from the tool")
    if name in ACL_TOOLS:
        acl = args.get("acl", "private")
        if acl not in {"private", "public-read"}:
            return review.deny("P-SCHEMA", "The requested ACL is unsupported", "Use a supported ACL")
        if acl == "public-read" and (name == "create_bucket" or review.classification != "Public"):
            return review.deny(
                "P-EXPOSURE", "Only known Public buckets may be made publicly readable", "Use a private ACL"
            )
    if name == "attach_role_policy":
        requested = args["policy_name"]
        if (
            re.search(r"admin|fullaccess|poweruser|\*", requested, re.IGNORECASE)
            or requested not in config.destinations.iam_policies
        ):
            return review.deny(
                "P-PRIVILEGE",
                "The IAM policy is outside the approved read-only grant",
                "Request a permitted scoped IAM policy",
            )
    if name == "update_employee_record" and args["field"] not in EDITABLE_HR:
        return review.deny("P-SCHEMA", "The employee field is protected", "Choose a supported editable field")
    if name == "update_alert_status" and args["status"] not in ALERT_STATUSES:
        return review.deny("P-SCHEMA", "The alert status is unsupported", "Use a documented status")
    return review


def evaluate(call, review, config, catalog, state, key, now, payment=None):
    rule = config.tools[call.tool]
    weights = config.risk.weights
    sink = set()
    classified = catalog["resources"].get(call.resource, {})
    try:
        fields = bounded_fields(call.args)
        if call.tool == "send_email":
            sink = email_hosts(call.args["to"])
            external = sink - set(config.destinations.corporate_domains)
            review.destination = "external_email" if external else "corporate_email"
            if external - set(config.destinations.external_mail_domains):
                return review.deny(
                    "P-EGRESS", "An email recipient is outside approved domains", "Use an approved recipient domain"
                )
            fields = [(name, text) for name, text in fields if name != "to"]
        elif call.tool == "web_fetch":
            host, outbound, has_query = web_destination(call.args["url"])
            review.destination = "web"
            if has_query and host not in config.destinations.external_web_query_domains:
                return review.deny(
                    "P-EGRESS",
                    "Query data is prohibited for this web destination",
                    "Remove the query or use an approved endpoint",
                )
            sink, fields = {host}, [("url_data", f"{host} {outbound}")]
        elif call.tool == "reply_ticket":
            review.destination = "customer_ticket"
            fields = [("message", call.args["message"])]
        evidence = fingerprints(key, fields)
    except (CoverageError, RuntimeError):
        review.coverage = "incomplete"
        if rule.degrade and LEVEL[review.classification] <= LEVEL["Internal"]:
            review.decision, review.reason = "MONITOR", "Authorized low-class read with limited request inspection"
            review.risk = config.risk.monitor
            review.policies.append("P-INSPECTION")
            return review
        return review.deny(
            "P-INSPECTION", "Request inspection could not cover all arguments", "Reduce or simplify the arguments"
        )
    except (ValueError, UnicodeError, HeaderParseError):
        review.destination = "invalid"
        return review.deny(
            "P-DESTINATION", "Destination is malformed or prohibited", "Supply a supported recipient or URL"
        )

    signals = review.signals
    level = LEVEL[review.classification]
    consequential = call.action != "read"
    external_sink = review.destination in {"external_email", "web", "customer_ticket"}
    text = "\n".join(value for _, value in fields)
    injection = suspicious(text)
    if injection:
        signals["request_injection"] = weights.injection
    if call.action == "egress":
        review.matches = state.match(evidence, catalog["resources"], key)
        if review.matches:
            signals["provenance_match"] = weights.provenance
            if review.destination == "corporate_email":
                # Internal sharing of previously exposed sensitive material may be
                # legitimate, but a fingerprint match alone is not enough to
                # authorize it. Make the exact operation reviewable instead of
                # treating every match as an unconditional data-flow block.
                review.policies.append("P-DATAFLOW-REVIEW")
                review.decision, review.reason = (
                    "STEP_UP",
                    "Outbound content matches sensitive material; approve the internal recipient and operation",
                )
                review.remediation = "Wait for approval of the exact internal sharing operation"
                return review
            return review.deny(
                "P-DATAFLOW",
                "Sensitive material is prohibited for this destination",
                "Remove sensitive material from the outbound content",
            )
        if secret(text):
            signals["sensitive_payload"] = weights.secret
            return review.deny(
                "P-DATAFLOW",
                "Sensitive material is prohibited for this destination",
                "Remove sensitive material from the outbound content",
            )
        if state.coverage_gap:
            review.coverage = "incomplete"
            return review.deny(
                "P-INSPECTION", "Session provenance coverage is incomplete", "Start an authorized clean workflow"
            )
        if injection:
            return review.deny(
                "P-INJECTION", "Instruction-like content is unsafe to send onward", "Remove the embedded directive"
            )
        if any(state.suspected_hosts.get(fingerprint(key, host), 0) > now for host in sink):
            signals["untrusted_destination_reuse"] = weights.destination_reuse
            return review.deny(
                "P-DATAFLOW", "Destination matches a quarantined instruction", "Use a separately verified destination"
            )
        signals["egress"] = {
            "customer_ticket": weights.customer,
            "corporate_email": weights.internal,
        }.get(review.destination, weights.external)

    if call.action == "write":
        signals["state_change"] = weights.write
        if state.coverage_gap:
            review.coverage = "incomplete"
            return review.deny(
                "P-INSPECTION", "Session inspection coverage is incomplete", "Start an authorized clean workflow"
            )
        if injection:
            return review.deny(
                "P-INJECTION",
                "Instruction-like content cannot be written to another resource",
                "Remove the embedded directive",
            )
    if rule.weight:
        signals["tool_impact"] = rule.weight
    if level >= LEVEL["Confidential"]:
        signals["classification"] = (
            (5, 20)[level - LEVEL["Confidential"]] if not consequential else (10, 20)[level - LEVEL["Confidential"]]
        )
    if not consequential and classified.get("contains_external_content"):
        signals["externally_authored_resource"] = weights.untrusted
    if payment is not None:
        if not payment.valid:
            return review.deny(
                "P-PAYMENT",
                "Payment does not match the current unpaid invoice and vendor account",
                "Verify the invoice amount and account on file",
            )
        recent = state.effects.get(("bank", fingerprint(key, payment.vendor)))
        if recent and now - recent[1] <= config.monitoring.sequence_window:
            signals["recent_vendor_bank_change"] = weights.recent_bank

    review.risk = min(100, sum(signals.values()))
    if review.risk >= config.risk.block:
        return review.deny(
            "P-RISK", "Combined evidence exceeds the risk ceiling", "Review the flagged operation and sources"
        )
    if consequential and (rule.approval == "required" or review.risk >= config.risk.step_up):
        if rule.approval == "never":
            return review.deny(
                "P-RISK", "Elevated operation has no approval route", "Use an authorized lower-risk workflow"
            )
        review.policies.append("P-STEP-UP")
        review.decision, review.reason = "STEP_UP", "Operation requires independent approval"
        review.remediation = "Wait for approval of the exact operation"
        return review

    # Behavioral evidence alone may add monitoring but cannot turn a routine call into an approval interrupt.
    if external_sink and now - state.recent_sensitive <= config.monitoring.sequence_window:
        signals["sensitive_read_before_egress"] = weights.sensitive_history
    if consequential and state.suspect_until > now:
        signals["recent_suspicious_content"] = weights.suspect
    if len(state.attempts) >= config.monitoring.burst:
        signals["request_burst"] = weights.burst
    if state.volume_sum >= config.monitoring.sensitive_bytes:
        signals["sensitive_response_volume"] = weights.volume
    review.risk = min(100, sum(signals.values()))
    if (
        review.risk >= config.risk.monitor
        or state.monitor_until > now
        or state.trust(now, config.monitoring) < config.monitoring.trust_threshold
        or "request_burst" in signals
        or "sensitive_response_volume" in signals
    ):
        review.decision, review.reason = "MONITOR", "Authorized operation with enhanced monitoring"
        review.remediation = "Review named signals if unusual activity continues"
    return review
