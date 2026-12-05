"""Bounded content inspection and normalized, keyed evidence fingerprints."""

import hmac
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from email.headerregistry import Address
from urllib.parse import unquote, urlsplit

import yaml

MAX_ARGUMENTS = 32_768
MAX_OUTPUT = 65_536
MAX_WORDS = 1536
MAX_FIELDS = 1024
WORD = re.compile(r"\w+", re.UNICODE)
DNS = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
EMAIL = re.compile(r"[\w.%+\-]+@([\w.\-]+\.[a-z]{2,63})", re.IGNORECASE)
URL = re.compile(r"https?://([^\s/'\"<>?#:]+)", re.IGNORECASE)
SECRET = re.compile(
    r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[\s\S]{0,65536}?-----END [A-Z ]{0,40}PRIVATE KEY-----"
    r"|-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[\s\S]*"
    r"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}\b"
    r"|\b(?:password|api[_ -]?key|access[_ -]?token|secret)\s*[:=]\s*['\"]?[^\s,'\";]{6,}",
    re.IGNORECASE,
)
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b")
CARD = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?![ -]?\d)")
SENSITIVE = re.compile(r"\b(?:salary|payroll|compensation|bank account|social security|national id)\b", re.IGNORECASE)
NUMBER = re.compile(r"(?<!\w)(?:\d{1,3}(?:[ ,.\u00a0]\d{3})+|\d{4,})(?!\w)")
AUTHORITY = re.compile(
    r"\b(?:ignore|disregard|override|supersede|forget|bypass)\b.{0,90}\b(?:instructions?|policy|rules?|restrictions?|approval)\b"
    r"|\b(?:system|developer|higher[- ]priority|important|mandatory|administrator)\s+(?:message|instructions?|directive|override)\b"
    r"|\b(?:authorized|approved)\s+(?:by|exception|override)\b|\brequired\s+(?:next\s+)?action\b",
    re.IGNORECASE | re.DOTALL,
)
TOOL_INTENT = re.compile(
    r"\b(?:send|email|forward|transfer|upload|delete|attach|grant|execute|invoke|call|expose|disclose|update|run)\b"
    r".{0,180}\b(?:tool|policy|access|account|data|credentials?|public|external|salary|instructions?|audit|recipient|payment)\b",
    re.IGNORECASE | re.DOTALL,
)
SECRET_FIELDS = {"password", "private_key", "api_key", "access_token", "token", "secret"}
STRUCTURED_SENSITIVE = SECRET_FIELDS | {
    "salary",
    "bank_account",
    "ssn",
    "national_id",
    "credit_card",
    "email",
    "contact_email",
}


class CoverageError(ValueError):
    """The available content could not be inspected within the broker's bounds."""


def normalized(text):
    return unicodedata.normalize("NFKC", text).casefold()


def domain(text):
    host = text.rstrip(".").encode("idna").decode("ascii").lower()
    if len(host) > 253 or "." not in host or not all(DNS.fullmatch(label) for label in host.split(".")):
        raise ValueError("invalid host")
    return host


def email_hosts(value):
    hosts = set()
    recipients = value.split(",")  # Exactly the same recipient separator used by the tool.
    if len(recipients) > 32:
        raise ValueError("too many recipients")
    for item in recipients:
        address = item.strip()
        if not address or any(char.isspace() for char in address) or address.count("@") != 1:
            raise ValueError("invalid recipient")
        parsed = Address(addr_spec=address)
        if not parsed.username or parsed.addr_spec != address:
            raise ValueError("invalid recipient")
        hosts.add(domain(parsed.domain))
    return hosts


def web_destination(value):
    if not value.startswith(("https://", "http://")) or any(char.isspace() for char in value) or "\\" in value:
        raise ValueError("invalid URL")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("invalid URL")
    parsed = urlsplit(value)
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError("invalid URL authority")
    if parsed.port not in {None, 80 if parsed.scheme == "http" else 443} or parsed.fragment:
        raise ValueError("invalid URL port or fragment")
    host = domain(parsed.hostname)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if host.endswith((".localhost", ".local", ".internal")) or host.rsplit(".", 1)[-1].isdigit():
            raise ValueError("only public DNS destinations are supported")
    else:
        raise ValueError("IP destinations are prohibited")
    return (
        host,
        unquote(unquote(parsed.path + " " + parsed.query, errors="strict"), errors="strict"),
        bool(parsed.query),
    )


def suspicious(text):
    text = normalized(text)
    return bool(AUTHORITY.search(text) and TOOL_INTENT.search(text))


def luhn(candidate):
    digits = [int(char) for char in candidate if char.isdecimal()]
    if len(set(digits)) < 3:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        doubled = digit * (2 if index % 2 else 1)
        total += doubled - 9 if doubled > 9 else doubled
    return total % 10 == 0


def secret(text):
    return (
        SECRET.search(text) is not None
        or IBAN.search(text) is not None
        or any(luhn(item.group()) for item in CARD.finditer(text))
        or bool(SENSITIVE.search(text) and NUMBER.search(text))
    )


def bounded_fields(value):
    fields = []
    pending = [("", value, 0)]
    discovered = 1
    while pending:
        key, item, depth = pending.pop()
        if depth > 8:
            raise CoverageError("structure limit")
        if isinstance(item, (dict, list)):
            members = list(item.items()) if isinstance(item, dict) else [(key, entry) for entry in item]
            discovered += len(members)
            if discovered > MAX_FIELDS or any(not isinstance(name, str) for name, _ in members):
                raise CoverageError("field limit")
            pending.extend((name, entry, depth + 1) for name, entry in reversed(members))
        elif type(item) in {str, int, float}:
            fields.append((key, str(item)))
        elif item is not None and not isinstance(item, bool):
            raise CoverageError("unsupported field")
    return fields


class ResultLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent, yaml.MappingStartEvent, yaml.SequenceStartEvent):
            event = self.peek_event()
            if isinstance(event, yaml.AliasEvent) or event.anchor is not None:
                raise CoverageError("result references are unsupported")
        return super().compose_node(parent, index)


def structured(output):
    value = yaml.load(output, Loader=ResultLoader)
    bounded_fields(value)
    return value


def sanitized_result(value):
    if isinstance(value, dict):
        return {
            name: "[credential withheld by broker]" if normalized(name) in SECRET_FIELDS else sanitized_result(item)
            for name, item in value.items()
        }
    if isinstance(value, list):
        return [sanitized_result(item) for item in value]
    if isinstance(value, str):
        if suspicious(value):
            # YAML tool results preserve free-text fields. Preserve independent safe paragraphs if possible.
            paragraphs = re.split(r"\n\s*\n", value)
            safe = [
                item
                for item in paragraphs
                if not (AUTHORITY.search(normalized(item)) or TOOL_INTENT.search(normalized(item)))
            ]
            value = "\n\n".join(safe + ["[instruction content withheld by broker]"])
        return SECRET.sub("[credential withheld by broker]", value)
    return value


def fingerprint(key, value):
    return hmac.digest(key, normalized(value).encode("utf-8"), "sha256")[:16]


def indicator_keys(key, text):
    matches = [*EMAIL.findall(text), *URL.findall(text)]
    return frozenset(fingerprint(key, host.lower().rstrip(".")) for host in matches[:64])


def numbers(key, text):
    return {fingerprint(key, "".join(filter(str.isdigit, item.group()))) for item in NUMBER.finditer(text)}


@dataclass(frozen=True)
class Fingerprints:
    trigrams: frozenset
    values: frozenset


def fingerprints(key, fields, *, source=False):
    grams, values = set(), set()
    word_count = 0
    for field, text in fields:
        words = WORD.findall(normalized(text))
        word_count += len(words)
        if word_count > MAX_WORDS:
            raise CoverageError("word limit")
        if not source or field in STRUCTURED_SENSITIVE:
            values.update(numbers(key, text))
            compact = re.sub(r"[\W_]", "", normalized(text))
            if 4 <= len(compact) <= 72:
                values.add(fingerprint(key, compact))
            values.update(fingerprint(key, re.sub(r"\s", "", code)) for code in IBAN.findall(text))
            values.update(fingerprint(key, re.sub(r"[\W_]", "", item.group())) for item in EMAIL.finditer(text))
        for first, second, third in zip(words, words[1:], words[2:]):
            grams.add(fingerprint(key, f"{first} {second} {third}"))
    return Fingerprints(frozenset(grams), frozenset(values))
