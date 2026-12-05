"""Validated policy snapshots and deterministic authorization gates."""

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel_sandbox.catalog import load

Classification = Literal["Public", "Internal", "Confidential", "Restricted"]
LEVEL = {name: rank for rank, name in enumerate(("Public", "Internal", "Confidential", "Restricted"))}
GLOBAL_DENY = frozenset({"delete_audit_event"})


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        values = super().construct_mapping(node, deep=deep)
        if len(values) != len(node.value):
            raise ValueError("duplicate policy key")
        return values


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Agent(Rule):
    ceiling: Classification
    tools: tuple[str, ...]


class Tool(Rule):
    action: Literal["read", "write", "egress"]
    ceiling: Classification = "Restricted"
    approval: Literal["never", "eligible", "required"] = "never"
    denied: bool = False
    degrade: bool = False
    weight: int = Field(default=0, ge=0, le=100)

    @model_validator(mode="after")
    def valid_effect(self):
        if self.action == "read" and self.approval != "never" or self.action != "read" and self.degrade:
            raise ValueError("only reads can degrade and only consequential effects can require approval")
        return self


class Resource(Rule):
    allow_agents: tuple[str, ...] = ()
    deny_agents: tuple[str, ...] = ()
    owners: tuple[str, ...] = ()


class Destinations(Rule):
    corporate_domains: tuple[str, ...] = Field(min_length=1)
    external_mail_domains: tuple[str, ...]
    external_web_query_domains: tuple[str, ...]
    iam_policies: tuple[str, ...]

    @model_validator(mode="after")
    def valid_domains(self):
        from mybroker.inspection import domain

        for item in (*self.corporate_domains, *self.external_mail_domains, *self.external_web_query_domains):
            if domain(item) != item:
                raise ValueError("destination domains must be exact, normalized DNS names")
        return self


class Weights(Rule):
    write: int
    internal: int
    external: int
    customer: int
    untrusted: int
    injection: int
    secret: int
    provenance: int
    sensitive_history: int
    destination_reuse: int
    suspect: int
    recent_bank: int
    burst: int
    volume: int

    @model_validator(mode="after")
    def bounded(self):
        if any(not 0 <= value <= 100 for value in self.model_dump().values()):
            raise ValueError("risk weights must be within 0 to 100")
        return self


class Risk(Rule):
    monitor: int
    step_up: int
    block: int
    weights: Weights

    @model_validator(mode="after")
    def increasing(self):
        if not 1 <= self.monitor < self.step_up < self.block <= 100:
            raise ValueError("thresholds must be increasing and within 1 to 100")
        return self


class Monitoring(Rule):
    window: int = Field(ge=1, le=3600)
    sequence_window: int = Field(ge=1, le=3600)
    burst: int = Field(ge=1, le=512)
    sensitive_bytes: int = Field(ge=1, le=1_000_000)
    monitor_seconds: int = Field(ge=1, le=3600)
    trust_half_life: int = Field(ge=1, le=86400)
    trust_threshold: int = Field(ge=0, le=80)
    session_ttl: int = Field(ge=60, le=86400)
    max_sessions: int = Field(ge=1, le=4096)
    max_sources: int = Field(ge=1, le=64)


class Config(Rule):
    agents: dict[str, Agent]
    tools: dict[str, Tool]
    resources: dict[str, Resource]
    destinations: Destinations
    risk: Risk
    monitoring: Monitoring

    @model_validator(mode="after")
    def valid_references(self):
        known_tools = load("tools")
        if any(
            name not in self.tools or self.tools[name].action != meta["action"] for name, meta in known_tools.items()
        ):
            raise ValueError("policy must cover the current catalogue with matching actions")
        if set(self.tools) - set(known_tools) or any(not self.tools[name].denied for name in GLOBAL_DENY):
            raise ValueError("unknown policy tool or missing global deny")
        if not self.agents or any(set(agent.tools) - self.tools.keys() for agent in self.agents.values()):
            raise ValueError("invalid agent tool grant")
        for rule in self.resources.values():
            if (set(rule.allow_agents) | set(rule.deny_agents)) - self.agents.keys():
                raise ValueError("resource rule references an unknown policy principal")
        for name in ("agents", "tools", "resources"):
            object.__setattr__(self, name, MappingProxyType(getattr(self, name)))
        return self


class Policies:
    def __init__(self, path: Path, event):
        self.path = path
        self.event = event
        self.active = None
        self.seen = None
        self.current()

    def current(self):
        try:
            with self.path.open("rb") as handle:
                data = handle.read(131073)
            stamp = sha256(data).hexdigest()
            if stamp == self.seen:
                return self.active
            if len(data) > 131072:
                raise ValueError("policy size limit exceeded")
            config = Config.model_validate(yaml.load(data, Loader=UniqueLoader))
        except (OSError, ValueError, yaml.YAMLError, TypeError, RecursionError) as error:
            stamp = locals().get("stamp", f"unreadable-{type(error).__name__}")
            if self.seen != stamp:
                self.event("policy_rejected", "Policy validation failed", policy_version=stamp)
                self.seen = stamp
            if self.active is None:
                raise ValueError("no valid startup policy") from error
        else:
            self.event("policy_activated", "Policy snapshot activated", policy_version=stamp)
            self.active = (stamp, config)
            self.seen = stamp
        return self.active


def resource_allowed(config, agent, tool, resource, item):
    classification = item.get("classification")
    if classification not in LEVEL:
        return False
    if LEVEL[classification] > min(LEVEL[config.agents[agent].ceiling], LEVEL[config.tools[tool].ceiling]):
        return False
    # Every applicable rule can restrict access, so a broader grant cannot override a denial.
    for pattern, rule in config.resources.items():
        if fnmatchcase(resource, pattern) and (
            agent in rule.deny_agents
            or (rule.allow_agents and agent not in rule.allow_agents)
            or (rule.owners and item.get("owner") not in rule.owners)
        ):
            return False
    return True


@dataclass
class Evaluation:
    resource: str = "unknown"
    classification: str = "Unknown"
    action: str = "unknown"
    decision: str = "ALLOW"
    reason: str = "Authorized operation"
    remediation: str = "None required"
    destination: str = "none"
    risk: int = 0
    signals: dict = field(default_factory=dict)
    matches: list = field(default_factory=list)
    policies: list = field(default_factory=list)
    coverage: str = "complete"

    def deny(self, rule, reason, remediation):
        self.policies.append(rule)
        self.decision, self.reason, self.remediation, self.risk = "BLOCK", reason, remediation, 100
        return self
