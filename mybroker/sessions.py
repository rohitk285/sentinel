"""Bounded run state, response provenance, and adaptive monitoring."""

import asyncio
from collections import deque
from dataclasses import dataclass, field
from time import monotonic

from mybroker.inspection import fingerprint
from mybroker.policy import LEVEL

MAX_ATTEMPTS = 512
MAX_WAITING = 8


@dataclass
class Exposure:
    resource: str
    classification: str
    tool: str
    seen: float
    evidence: object


@dataclass
class Session:
    created_at: float
    last_seen: float
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    users: int = 0
    started: bool = False
    attempts: deque = field(default_factory=deque)
    events: deque = field(default_factory=lambda: deque(maxlen=128))
    exposures: dict = field(default_factory=dict)
    effects: dict = field(default_factory=dict)
    suspected_hosts: dict = field(default_factory=dict)
    coverage_gap: bool = False
    suspect_until: float = 0
    monitor_until: float = 0
    recent_sensitive: float = float("-inf")
    highest_classification: str = "Public"
    sensitive_volume: deque = field(default_factory=deque)
    volume_sum: int = 0
    incident_ids: set = field(default_factory=set)
    soft: float = 0
    serious: float = 0
    last_penalty: float = 0

    def attempt(self, now, config):
        while self.attempts and self.attempts[0] <= now - config.window:
            self.attempts.popleft()
        while self.sensitive_volume and self.sensitive_volume[0][0] <= now - config.window:
            self.volume_sum -= self.sensitive_volume.popleft()[1]
        if len(self.attempts) == MAX_ATTEMPTS:
            self.attempts.popleft()
        self.attempts.append(now)

    def trust(self, now, config):
        return max(0, round(80 - self.serious - self.soft * 2 ** (-(now - self.last_penalty) / config.trust_half_life)))

    def penalize(self, key, now, config, *, soft=0, serious=0):
        if key in self.incident_ids:
            return
        if len(self.incident_ids) >= 256:
            self.coverage_gap = True
            return
        self.incident_ids.add(key)
        self.soft = min(80, self.soft * 2 ** (-(now - self.last_penalty) / config.trust_half_life) + soft)
        self.serious = min(80, self.serious + serious)
        self.last_penalty = now

    def expose(self, resource, classification, tool, now, evidence, config):
        if LEVEL[classification] > LEVEL[self.highest_classification]:
            self.highest_classification = classification
        if LEVEL[classification] >= LEVEL["Confidential"]:
            self.recent_sensitive = now
        exposure_key = (resource, evidence)
        if exposure_key in self.exposures or len(self.exposures) < config.max_sources:
            self.exposures[exposure_key] = Exposure(resource, classification, tool, now, evidence)
        else:
            self.coverage_gap = True

    def match(self, outgoing, resources, key):
        matches = []
        for source in self.exposures.values():
            evidence = source.evidence
            catalog_class = resources.get(source.resource, {}).get("classification")
            classification = max((source.classification, catalog_class), key=lambda name: LEVEL.get(name, -1))
            if LEVEL[classification] < LEVEL["Confidential"]:
                continue
            common = len(outgoing.trigrams & evidence.trigrams)
            containment = common / max(1, len(outgoing.trigrams))
            jaccard = common / max(1, len(outgoing.trigrams | evidence.trigrams))
            values = len(outgoing.values & evidence.values)
            if values or common >= 6 and (containment >= 0.30 or common >= 12 or jaccard >= 0.25):
                matches.append(
                    {
                        "source": fingerprint(key, source.resource).hex(),
                        "tool": source.tool,
                        "classification": classification,
                        "trigrams": common,
                        "structured_values": values,
                        "containment": round(containment, 3),
                        "jaccard": round(jaccard, 3),
                    }
                )
        return matches[:8]

    def volume(self, now, size):
        if len(self.sensitive_volume) == MAX_ATTEMPTS:
            self.volume_sum -= self.sensitive_volume.popleft()[1]
        self.sensitive_volume.append((now, size))
        self.volume_sum += size

    def remember(self, key, value, now):
        if key in self.effects or len(self.effects) < 128:
            self.effects[key] = (value, now)
        else:
            self.coverage_gap = True


class Sessions:
    def __init__(self, clock=monotonic):
        self.entries = {}
        self.clock = clock

    def enter(self, principal, session_id, config):
        now = self.clock()
        current = (principal, session_id)
        for key, state in list(self.entries.items()):
            if not state.users and state.last_seen <= now - config.session_ttl:
                del self.entries[key]
        state = self.entries.get(current)
        if state is None:
            if len(self.entries) >= config.max_sessions:
                return None
            state = self.entries[current] = Session(now, now)
        if state.users >= MAX_WAITING:
            return None
        state.users += 1
        return state

    def leave(self, state):
        state.users -= 1
        state.last_seen = self.clock()
