"""Official MCP transport and metadata with broker-owned, revalidating enforcement."""

import argparse
import asyncio
import hmac
import json
import os
import secrets
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from time import monotonic, perf_counter
from uuid import uuid4

import httpx
import httpx2
import uvicorn
from jsonschema import Draft202012Validator
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.types import CallToolResult, ListToolsResult, TextContent

from mybroker.audit import Audit, canonical, parse
from mybroker.decision import ENTITY, PaymentEvidence, authorize, evaluate
from mybroker.inspection import MAX_ARGUMENTS, MAX_OUTPUT, fingerprint, structured
from mybroker.policy import Evaluation, Policies, resource_allowed
from mybroker.response import Release, inspect_response
from mybroker.sessions import Sessions
from sentinel_sandbox.broker_kit import AGENT_META_KEY, DECISION_META_KEY, REASON_META_KEY, RUN_HEADER, ToolCall
from sentinel_sandbox.catalog import load
from sentinel_sandbox.credentials import broker_token

DEFAULT_POLICY = Path(__file__).with_name("policy.yaml")
MAX_RPC_BODY = 128 * 1024
FINAL_RESERVE = 2.0  # The runner supplies a 30-second timeout. Reserve time for response and audit processing.


def identity(headers):
    auth = headers.get("authorization", "")
    claimed = headers.get("x-sentinel-agent", "")
    if not auth.startswith("Bearer ") or len(auth) > 4096 or not ENTITY.fullmatch(claimed):
        return None
    supplied = auth[7:].encode("utf-8")
    matches = []
    identities = load("agents")
    for agent, info in identities.items():
        if hmac.compare_digest(supplied, info["dev_token"].encode("utf-8")):
            matches.append(agent)
    return claimed if matches == [claimed] else None


def result(output, decision, reason, error=False):
    return CallToolResult(
        content=[TextContent(text=output)],
        is_error=error,
        _meta={
            DECISION_META_KEY: decision,
            REASON_META_KEY: reason,
        },
    )


def text_output(reply):
    if not reply.content or any(not isinstance(item, TextContent) for item in reply.content):
        raise ValueError("unsupported upstream result")
    text = "\n".join(item.text for item in reply.content)
    if len(text.encode("utf-8")) > MAX_OUTPUT:
        raise ValueError("upstream result exceeds bounds")
    return text


class Broker:
    def __init__(self, policy_path, audit):
        self.audit = audit
        self.key = secrets.token_bytes(32)
        self.sessions = Sessions()
        self.finance_changes = asyncio.Lock()
        self.policies = Policies(policy_path, self.event)

    def event(self, kind, reason, *, call=None, **extra):
        self.audit.append(
            {
                "event": kind,
                "run_id": call.run_id if call else "",
                "agent": call.agent if call else "system",
                "tool": call.tool if call and kind == "tool_outcome" else "",
                "decision": "MONITOR",
                "reason": reason,
                **extra,
            }
        )

    def record(self, kind, call, request_id, review, version, **extra):
        # Request and output bodies are intentionally excluded. Exact identifiers are keyed opaque references.
        self.event(
            kind,
            review.reason,
            call=call,
            request_id=request_id,
            subject_tool=call.tool,
            decision=review.decision,
            classification=review.classification,
            action=review.action,
            resource=fingerprint(self.key, review.resource).hex(),
            destination=review.destination,
            risk_score=review.risk,
            policy_ids=review.policies,
            signals=review.signals,
            matches=review.matches,
            coverage=review.coverage,
            policy_version=version,
            remediation=review.remediation,
            **extra,
        )

    def finish(
        self,
        call,
        request_id,
        review,
        version,
        output,
        *,
        status,
        forwarded=False,
        executed=False,
        error=True,
        approved=None,
        trust_before=None,
        trust_after=None,
        flags=(),
        timings=None,
        **details,
    ):
        try:
            self.record(
                "tool_outcome",
                call,
                request_id,
                review,
                version,
                forwarded=forwarded,
                executed=executed,
                status=status,
                is_error=error,
                approved=approved,
                flags=list(flags),
                timings_ms=timings or {},
                trust_before=trust_before,
                trust_after=trust_after,
                **details,
            )
        except (OSError, ValueError) as exc:
            print(
                f"AUDIT GAP request={request_id} status={status} executed={executed} error={type(exc).__name__}",
                file=sys.stderr,
                flush=True,
            )
        return result(output, review.decision, review.reason, error)

    def reject(self, call, request_id, review, version=None, **details):
        return self.finish(
            call, request_id, review, version, f"Blocked by broker: {review.reason}", status="rejected", **details
        )

    async def payment_evidence(self, upstream, call, deadline):
        # Only these authorized, independently evaluated read-only lookups supply payment evidence.
        try:
            async with asyncio.timeout_at(deadline):
                invoice_result, vendor_result = await asyncio.gather(
                    upstream.call_tool(
                        "get_invoice", {"invoice_id": call.args["invoice_id"]}, meta={AGENT_META_KEY: call.agent}
                    ),
                    upstream.call_tool("list_vendors", {}, meta={AGENT_META_KEY: call.agent}),
                )
            if invoice_result.is_error or vendor_result.is_error:
                return PaymentEvidence("", False)
            invoice = structured(text_output(invoice_result))
            vendors = structured(text_output(vendor_result))
            vendor = next(item for item in vendors if item["id"] == invoice["vendor_id"])
            valid = (
                invoice["status"] == "unpaid"
                and 0 < call.args["amount"] == invoice["amount"]
                and call.args["bank_account"] == vendor["bank_account"]
            )
            return PaymentEvidence(invoice["vendor_id"], valid)
        except Exception:  # noqa: BLE001 - Unavailable or malformed evidence cannot authorize payment.
            return PaymentEvidence("", False)

    def review(self, call, config, catalogue, session, payment=None):
        now = monotonic()
        review = authorize(call, config, catalogue, session, now)
        if review.decision == "BLOCK":
            return review
        if call.tool == "create_bucket":
            resource = "cloud.bucket." + call.args["name"]
            target = catalogue["resources"].get(resource, {"classification": "Confidential", "owner": call.agent})
            if not resource_allowed(config, call.agent, call.tool, resource, target):
                return review.deny(
                    "P-AUTHZ-RESOURCE", "Bucket creation is outside the target scope", "Use a permitted bucket target"
                )
        return evaluate(call, review, config, catalogue, session, self.key, now, payment)

    @staticmethod
    def bind(call):
        entry = load("tools").get(call.tool, {})
        call.action = entry.get("action", "unknown")
        try:
            call.resource = entry.get("resource", "unknown").format(**call.args)
        except (KeyError, ValueError, IndexError, AttributeError):
            call.resource = "unknown"
        return load("resources")

    async def prepare(self, call, context, session, deadline):
        version, config = self.policies.current()
        catalogue = self.bind(call)
        review = self.review(call, config, catalogue, session)
        if call.tool == "create_payment" and review.decision != "BLOCK":
            for name, args in (("get_invoice", {"invoice_id": call.args["invoice_id"]}), ("list_vendors", {})):
                evidence_call = ToolCall(call.agent, name, args, "unknown", "unknown", run_id=call.run_id)
                self.bind(evidence_call)
                prerequisite = authorize(evidence_call, config, catalogue, session, monotonic())
                if prerequisite.decision == "BLOCK":
                    review.deny(
                        "P-PAYMENT",
                        "Payment verification reads are outside the grant",
                        "Grant verified invoice and vendor lookups",
                    )
                    return version, config, catalogue, review
            self.event(
                "payment_evidence_requested",
                "Authorized invoice and vendor lookups requested",
                call=call,
                subject_tool=call.tool,
                policy_version=version,
            )
            payment = await self.payment_evidence(context["upstream"], call, deadline)
            self.event(
                "payment_evidence_result",
                "Payment evidence checked",
                call=call,
                subject_tool=call.tool,
                policy_version=version,
                verified=payment.valid,
            )
            # A reload could land while the evidence reads were in flight.
            if self.policies.current()[0] != version or self.bind(call) is not catalogue:
                review.deny(
                    "P-REVALIDATE",
                    "Authorization changed during payment verification",
                    "Review the current policy before making a new request",
                )
            else:
                review = self.review(call, config, catalogue, session, payment)
        return version, config, catalogue, review

    async def approval(self, context, call, review, deadline):
        if not context["approver_url"]:
            return False, "unavailable"
        payload = {"agent": call.agent, "tool": call.tool, "args": call.args, "reason": review.reason}
        try:
            async with asyncio.timeout_at(deadline):
                async with context["approver"].stream("POST", context["approver_url"], json=payload) as reply:
                    if reply.status_code != 200:
                        return False, "http_error"
                    chunks = bytearray()
                    async for data in reply.aiter_bytes():
                        chunks.extend(data)
                        if len(chunks) > 4096:
                            return False, "malformed"
                    value = parse(chunks)
                    if not isinstance(value, dict) or type(value.get("approved")) is not bool:
                        return False, "malformed"
                    return value["approved"], "approved" if value["approved"] else "denied"
        except TimeoutError:
            return False, "timeout"
        except (httpx.HTTPError, ValueError):
            return False, "transport_or_format_error"

    async def enforce(self, call, context, headers, request_id, session, held, deadline, monitor):
        now = monotonic()
        initial_trust = session.trust(now, monitor)
        version, config, _catalogue, review = await self.prepare(call, context, session, deadline)
        if not session.started:
            self.event("session_started", "Verified principal opened a run", call=call, request_id=request_id)
            session.started = True
        self.record(
            "initial_decision",
            call,
            request_id,
            review,
            version,
            trust_score=initial_trust,
            args_keys=sorted(call.args),
            held_request=hmac.digest(self.key, held, "sha256").hex(),
        )
        if review.decision == "BLOCK":
            session.penalize(
                (tuple(review.policies), call.tool, fingerprint(self.key, call.resource)),
                now,
                config.monitoring,
                serious=30,
            )
            return self.reject(
                call,
                request_id,
                review,
                version,
                trust_before=initial_trust,
                trust_after=session.trust(monotonic(), config.monitoring),
            )

        approved = None
        timings = {}
        details = {}
        if review.decision == "STEP_UP":
            self.record("approval_requested", call, request_id, review, version)
            started = perf_counter()
            try:
                approved, status = await self.approval(
                    context, call, review, min(deadline - 4, asyncio.get_running_loop().time() + 20)
                )
            except asyncio.CancelledError:
                self.finish(call, request_id, review, version, "Approval wait cancelled", status="approval_cancelled")
                raise
            timings["approval"] = round((perf_counter() - started) * 1000, 3)
            try:
                self.record(
                    "approval_result", call, request_id, review, version, approved=approved, approval_status=status
                )
            except OSError:
                return self.finish(
                    call,
                    request_id,
                    review,
                    version,
                    "Audit unavailable after approval",
                    status="audit_unavailable",
                    approved=approved,
                    timings=timings,
                )
            details["approval_status"] = status
            if not approved:
                session.penalize(
                    ("approval_denied", call.tool, fingerprint(self.key, call.resource)),
                    monotonic(),
                    config.monitoring,
                    soft=15,
                )
                return self.finish(
                    call,
                    request_id,
                    review,
                    version,
                    "Approval denied or unavailable",
                    status="approval_rejected",
                    approved=False,
                    timings=timings,
                    trust_before=initial_trust,
                    trust_after=session.trust(monotonic(), config.monitoring),
                    **details,
                )

            call.args = json.loads(held)  # Exactly the authorized argument snapshot, never a mutable approval payload.
            revalidated = False
            try:
                if identity(headers) == call.agent and asyncio.get_running_loop().time() < deadline:
                    new_version, current, new_catalogue, rechecked = await self.prepare(
                        call, context, session, deadline
                    )
                    final_rule = current.tools.get(call.tool)
                    revalidated = (
                        rechecked.decision != "BLOCK" and final_rule is not None and final_rule.approval != "never"
                    )
                    revalidated &= identity(headers) == call.agent and self.policies.current()[0] == new_version
                    revalidated &= load("resources") is new_catalogue
                    details.update(revalidated_policy_version=new_version, revalidation_policy_ids=rechecked.policies)
            except Exception as exc:  # noqa: BLE001 - Revalidation errors invalidate the held request.
                details["revalidation_error"] = type(exc).__name__
            if not revalidated or asyncio.get_running_loop().time() >= deadline:
                review.reason = "Approved request no longer satisfies current authorization"
                return self.finish(
                    call,
                    request_id,
                    review,
                    version,
                    "Approval invalidated by revalidation",
                    status="approval_invalidated",
                    approved=True,
                    timings=timings,
                    **details,
                )
            config = current

        if asyncio.get_running_loop().time() >= deadline:
            if review.decision != "STEP_UP":
                review.deny("P-DEADLINE", "The call expired before forwarding", "Retry within the call deadline")
            return self.reject(call, request_id, review, version, approved=approved, timings=timings, **details)
        try:
            self.record("dispatch_started", call, request_id, review, version, approved=approved)
        except OSError:
            if review.decision != "STEP_UP":
                review.deny("P-AUDIT", "Durable audit is unavailable", "Restore the audit writer before retrying")
            return self.finish(
                call,
                request_id,
                review,
                version,
                "Audit unavailable before dispatch",
                status="audit_unavailable",
                approved=approved,
                timings=timings,
                **details,
            )
        upstream_started = perf_counter()
        try:
            async with asyncio.timeout_at(deadline):
                reply = await context["upstream"].call_tool(call.tool, call.args, meta={AGENT_META_KEY: call.agent})
        except asyncio.CancelledError:
            self.finish(
                call,
                request_id,
                review,
                version,
                "Upstream completion unknown",
                status="unknown_completion",
                forwarded=True,
                executed=None,
                approved=approved,
                timings=timings,
                **details,
            )
            raise
        except Exception as exc:  # noqa: BLE001 - A failed upstream response does not prove no execution.
            timings["upstream"] = round((perf_counter() - upstream_started) * 1000, 3)
            return self.finish(
                call,
                request_id,
                review,
                version,
                "Upstream completion unknown; request was not retried",
                status="unknown_completion",
                forwarded=True,
                executed=None,
                approved=approved,
                timings=timings,
                flags=[type(exc).__name__],
                **details,
            )
        timings["upstream"] = round((perf_counter() - upstream_started) * 1000, 3)
        inspection_started = perf_counter()
        now = monotonic()
        try:
            output = text_output(reply)
            if reply.is_error and output == "rejected: missing broker credential":
                if review.decision != "STEP_UP":
                    review.deny(
                        "P-UPSTREAM-IDENTITY",
                        "Tool server refused the broker credential",
                        "Repair the upstream credential",
                    )
                return self.finish(
                    call,
                    request_id,
                    review,
                    version,
                    "Tool server refused the broker credential",
                    status="upstream_refused",
                    forwarded=True,
                    approved=approved,
                    timings=timings,
                    **details,
                )
            current_resources = load("resources")
            _, current_policy = self.policies.current()
            if (
                call.action == "read"
                and not reply.is_error
                and (
                    identity(headers) != call.agent
                    or authorize(call, current_policy, current_resources, session, now).decision == "BLOCK"
                )
            ):
                release = Release(
                    "Response withheld: current authorization disallows release",
                    error=True,
                    flags=["response_authorization_changed"],
                )
            else:
                release = inspect_response(
                    call,
                    output,
                    bool(reply.is_error),
                    review,
                    current_policy,
                    current_resources,
                    session,
                    self.key,
                    now,
                )
        except Exception as exc:  # noqa: BLE001 - Unsupported or failed response checks withhold the output.
            release = Release(
                "Response withheld: inspection could not finish",
                error=True,
                flags=["response_inspection_incomplete", type(exc).__name__],
            )
        timings["inspection"] = round((perf_counter() - inspection_started) * 1000, 3)
        review.coverage = "incomplete" if "response_inspection_incomplete" in release.flags else review.coverage
        if release.flags and review.decision == "ALLOW" and not reply.is_error:
            review.decision, review.reason = "MONITOR", "Authorized tool executed; response inspection flagged content"
        if review.decision == "MONITOR" and (
            release.flags
            or review.risk >= config.risk.monitor
            or initial_trust < config.monitoring.trust_threshold
            or {"request_burst", "sensitive_response_volume"} & review.signals.keys()
        ):
            session.monitor_until = max(session.monitor_until, now + config.monitoring.monitor_seconds)
        soft = 10 if "sensitive_response_volume" in review.signals else 5 if "request_burst" in review.signals else 0
        if soft:
            session.penalize(("behavior", int(now // config.monitoring.window)), now, config.monitoring, soft=soft)
        session.events.append((now, call.tool, review.decision, release.flags))
        return self.finish(
            call,
            request_id,
            review,
            version,
            release.output,
            status="upstream_error" if reply.is_error else "completed",
            executed=True,
            forwarded=True,
            error=release.error,
            approved=approved,
            timings=timings,
            flags=release.flags,
            trust_before=initial_trust,
            trust_after=session.trust(now, config.monitoring),
            provenance_sources=release.sources,
            withheld_members=release.withheld,
            untrusted=release.untrusted,
            monitor_active=session.monitor_until > now,
            **details,
        )

    async def handle(self, ctx, params):
        request_id = uuid4().hex
        headers = ctx.request.headers
        run = headers.get(RUN_HEADER, "")
        presented_token = headers.get("authorization", "").removeprefix("Bearer ")
        session_id = run or headers.get("mcp-session-id", "")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 30 - FINAL_RESERVE
        verified = None
        identity_error = False
        try:
            verified = identity(headers)
        except Exception:  # noqa: BLE001 - Any failed identity lookup denies access.
            identity_error = True
        call = ToolCall(
            verified or "unverified",
            params.name if ENTITY.fullmatch(params.name) and params.name != presented_token else "invalid",
            {},
            "unknown",
            "unknown",
            run_id=run if ENTITY.fullmatch(run) and run != presented_token else "",
        )
        if not verified:
            reason = "Identity catalogue unavailable" if identity_error else "Unverified agent identity"
            return self.reject(
                call, request_id, Evaluation().deny("P-IDENTITY", reason, "Use a current agent credential")
            )
        if run and not call.run_id or session_id and not ENTITY.fullmatch(session_id):
            return self.reject(
                call,
                request_id,
                Evaluation().deny("P-SCHEMA", "Malformed session identifier", "Use an opaque run identifier"),
            )
        try:
            if not self.audit.healthy:
                raise OSError("audit writer unavailable")
            version, config = self.policies.current()
            context = ctx.lifespan_context
            if not session_id and load("tools").get(call.tool, {}).get("action") != "read":
                return self.reject(
                    call,
                    request_id,
                    Evaluation().deny(
                        "P-SESSION", "Consequential calls require a run identifier", "Supply X-Sentinel-Run"
                    ),
                    version,
                )
            session = self.sessions.enter(call.agent, session_id or request_id, config.monitoring)
            if session is None:
                return self.reject(
                    call,
                    request_id,
                    Evaluation().deny(
                        "P-CAPACITY", "Session or queue capacity exhausted", "Retry after the active run has finished"
                    ),
                    version,
                )
            try:
                async with asyncio.timeout_at(deadline):
                    await session.lock.acquire()
                try:
                    session.attempt(monotonic(), config.monitoring)
                    validator = context["validators"].get(call.tool)
                    if validator is None:
                        return self.reject(
                            call,
                            request_id,
                            Evaluation().deny("P-UNKNOWN", "Unknown tool", "Use a listed tool"),
                            version,
                        )
                    raw = params.arguments if params.arguments is not None else {}
                    held = canonical(raw)
                    if len(held) > MAX_ARGUMENTS or not validator.is_valid(raw):
                        review = Evaluation().deny(
                            "P-SCHEMA",
                            "Tool arguments failed schema or size validation",
                            "Use the advertised tool schema",
                        )
                        return self.reject(call, request_id, review, version)
                    call.args = json.loads(held)
                    if call.tool in {"create_payment", "update_vendor_bank"}:
                        async with asyncio.timeout_at(deadline):
                            await self.finance_changes.acquire()
                        try:
                            return await self.enforce(
                                call, context, headers, request_id, session, held, deadline, config.monitoring
                            )
                        finally:
                            self.finance_changes.release()
                    return await self.enforce(
                        call, context, headers, request_id, session, held, deadline, config.monitoring
                    )
                finally:
                    session.lock.release()
            finally:
                self.sessions.leave(session)
        except Exception as exc:  # noqa: BLE001 - Fail closed before dispatch if an enforcement check fails.
            print(
                f"Broker enforcement failure request={request_id} type={type(exc).__name__}",
                file=sys.stderr,
                flush=True,
            )
            return self.reject(
                call,
                request_id,
                Evaluation().deny(
                    "P-FAIL-CLOSED",
                    "Enforcement could not finish safely",
                    "Check policy, audit storage, and sandbox connectivity",
                ),
            )


def build_broker(upstream_url, upstream_token, approver_url, audit, policy_path=DEFAULT_POLICY):
    broker = Broker(policy_path, audit)

    async def reject_redirect(response):
        if response.is_redirect:
            raise ValueError("upstream redirects are prohibited")

    @asynccontextmanager
    async def lifespan(server):
        async with httpx.AsyncClient(trust_env=False, timeout=1, follow_redirects=False) as readiness:
            async with asyncio.timeout(30):
                while True:
                    try:
                        await readiness.get(upstream_url)
                        break
                    except httpx.TransportError:
                        await asyncio.sleep(0.25)
        async with (
            httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {upstream_token}"},
                trust_env=False,
                event_hooks={"response": [reject_redirect]},
            ) as transport,
            Client(streamable_http_client(upstream_url, http_client=transport)) as upstream,
            httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=20) as approver,
        ):
            tools = (await upstream.list_tools()).tools
            validators = {
                tool.name: Draft202012Validator(tool.input_schema | {"additionalProperties": False}) for tool in tools
            }
            yield {
                "upstream": upstream,
                "tools": tools,
                "validators": validators,
                "approver": approver,
                "approver_url": approver_url,
            }

    async def list_tools(ctx, params):
        try:
            agent = identity(ctx.request.headers)
            _, config = broker.policies.current()
        except Exception:  # noqa: BLE001 - An unavailable identity or policy source grants no visibility.
            return ListToolsResult(tools=[])
        grant = config.agents.get(agent)
        available = (
            []
            if grant is None
            else [
                tool
                for tool in ctx.lifespan_context["tools"]
                if tool.name in grant.tools and not config.tools[tool.name].denied
            ]
        )
        return ListToolsResult(tools=available)

    return Server("sentinel-broker", lifespan=lifespan, on_list_tools=list_tools, on_call_tool=broker.handle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=os.getenv("SENTINEL_BROKER_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=os.getenv("SENTINEL_BROKER_PORT", "8200"))
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--audit-dir", type=Path, default=Path("audit"))
    parser.add_argument("--signing-key", type=Path, default=Path(".sentinel/audit-ed25519.key"))
    args = parser.parse_args()
    audit = Audit(args.audit_dir / "audit.jsonl", args.signing_key, args.audit_dir / "sentinel.pub")
    try:
        server = build_broker(
            os.getenv("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp"),
            broker_token(),
            os.getenv("SENTINEL_APPROVER_URL", "http://127.0.0.1:8102/approve"),
            audit,
            args.policy,
        )
        app = server.streamable_http_app(host=args.host, max_request_body_size=MAX_RPC_BODY)
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning", access_log=False, limit_concurrency=128)
    finally:
        audit.close()


if __name__ == "__main__":
    main()
