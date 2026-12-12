import json
import re
from functools import lru_cache
from typing import Any, Iterable

from ..core.config import ENTITY_RAW_REDACTION_EXTRA_KEYS


DEFAULT_SECRET_KEYS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "bearer",
)
MAX_SCAN_BYTES = 1_048_576
PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?P<kind>(?:[A-Z0-9]+ )*PRIVATE KEY)-----"
    r"[\s\S]{0,262144}?-----END (?P=kind)-----",
    re.IGNORECASE,
)
AWS_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", re.IGNORECASE)


def _secret_key_variants(keys: Iterable[str]) -> tuple[str, ...]:
    variants = set(DEFAULT_SECRET_KEYS)
    for key in keys:
        normalized = str(key).strip().lower()
        if not re.fullmatch(r"[a-z0-9_-]{1,64}", normalized):
            raise ValueError("redaction keys must use letters, numbers, '_' or '-'")
        variants.add(normalized)
    return tuple(sorted(variants))


@lru_cache(maxsize=32)
def _patterns(keys: tuple[str, ...]):
    alternatives = "|".join(
        re.escape(key).replace("_", "[-_]")
        for key in sorted(keys, key=len, reverse=True)
    )
    quoted_double = re.compile(
        rf'(?<![A-Za-z0-9_])(?P<prefix>"?(?:{alternatives})"?\s*[:=]\s*")'
        r'(?P<value>(?:\\.|[^"\\])*)(?P<quote>")',
        re.IGNORECASE,
    )
    quoted_single = re.compile(
        rf"(?<![A-Za-z0-9_])(?P<prefix>'?(?:{alternatives})'?\s*[:=]\s*')"
        r"(?P<value>(?:\\.|[^'\\])*)(?P<quote>')",
        re.IGNORECASE,
    )
    plain_assignment = re.compile(
        rf"(?<![A-Za-z0-9_])(?P<prefix>(?:--)?(?:{alternatives})\s*[:=]\s*)"
        r"(?P<value>[^\s,;}\]\"']+)",
        re.IGNORECASE,
    )
    option_names = "|".join(
        re.escape(key).replace("_", "[-_]")
        for key in sorted(keys, key=len, reverse=True)
    )
    quoted_option = re.compile(
        rf"(?<!\S)(?P<prefix>--?(?:{option_names})\s+)(?P<opening>['\"])"
        r"(?P<value>[^'\"\r\n]*)"
        r"(?P<quote>['\"])",
        re.IGNORECASE,
    )
    plain_option = re.compile(
        rf"(?<!\S)(?P<prefix>--?(?:{option_names})\s+)(?P<value>[^\s,;]+)",
        re.IGNORECASE,
    )
    short_password_option = re.compile(
        r"(?<!\S)(?P<prefix>-p\s+)(?P<value>[^\s,;]+)",
        re.IGNORECASE,
    )
    authorization = re.compile(
        r"(?<![A-Za-z0-9_])(?P<prefix>authorization\s*[:=]\s*)"
        r"(?P<value>(?:(?:bearer|basic|digest|token)\s+)?[^\s,;}\]\"']+)",
        re.IGNORECASE,
    )
    bearer_value = re.compile(
        r"(?P<prefix>\bbearer\s+)(?P<value>[A-Za-z0-9._~+/-]+=*)",
        re.IGNORECASE,
    )
    return (
        quoted_double,
        quoted_single,
        authorization,
        bearer_value,
        quoted_option,
        plain_option,
        short_password_option,
        plain_assignment,
    )


def redact_sensitive_text(
    text: str,
    *,
    extra_keys: Iterable[str] | None = None,
) -> tuple[str, int]:
    keys = _secret_key_variants(
        ENTITY_RAW_REDACTION_EXTRA_KEYS if extra_keys is None else extra_keys
    )
    masked_count = 0

    def mask_match(match: re.Match[str]) -> str:
        nonlocal masked_count
        masked_count += 1
        groups = match.groupdict()
        if groups.get("quote"):
            return (
                f'{groups.get("prefix", "")}{groups.get("opening", "")}'
                f'[REDACTED]{groups["quote"]}'
            )
        return f'{groups.get("prefix", "")}[REDACTED]'

    text, private_count = PRIVATE_KEY_BLOCK.subn("[REDACTED PRIVATE KEY BLOCK]", text)
    masked_count += private_count
    text, access_key_count = AWS_ACCESS_KEY.subn("[REDACTED AWS KEY]", text)
    masked_count += access_key_count

    for pattern in _patterns(keys):
        text = pattern.sub(mask_match, text)
    return text, masked_count


def _exceeds_utf8_limit(value: str, limit: int) -> bool:
    byte_count = 0
    for offset in range(0, len(value), 8192):
        byte_count += len(value[offset:offset + 8192].encode("utf-8"))
        if byte_count > limit:
            return True
    return False


def redact_evidence_payload(
    evidence: dict[str, Any],
    *,
    max_bytes: int = 131_072,
    scan_limit_bytes: int = MAX_SCAN_BYTES,
    extra_keys: Iterable[str] | None = None,
) -> dict[str, Any]:
    string_truncated = False
    max_string_bytes = max(1, scan_limit_bytes // 8)

    def iter_json(value: Any, depth: int = 0):
        nonlocal string_truncated
        if depth > 64:
            string_truncated = True
            yield json.dumps("[nested evidence withheld at depth limit]")
        elif isinstance(value, str):
            if _exceeds_utf8_limit(value, max_string_bytes):
                string_truncated = True
                yield json.dumps("[large evidence value withheld]")
            else:
                yield json.dumps(value, ensure_ascii=False)
        elif isinstance(value, dict):
            yield "{"
            for index, (key, item) in enumerate(value.items()):
                if index:
                    yield ","
                yield from iter_json(str(key), depth + 1)
                yield ":"
                yield from iter_json(item, depth + 1)
            yield "}"
        elif isinstance(value, (list, tuple)):
            yield "["
            for index, item in enumerate(value):
                if index:
                    yield ","
                yield from iter_json(item, depth + 1)
            yield "]"
        else:
            yield json.dumps(value, ensure_ascii=False, default=str)

    chunks: list[str] = []
    scanned_bytes = 0
    scan_truncated = False

    for chunk in iter_json(evidence):
        if len(chunk) > scan_limit_bytes - scanned_bytes:
            scan_truncated = True
            break
        encoded_chunk = chunk.encode("utf-8")
        if len(encoded_chunk) > scan_limit_bytes - scanned_bytes:
            scan_truncated = True
            break
        chunks.append(chunk)
        scanned_bytes += len(encoded_chunk)

    serialized = "".join(chunks)
    if scan_truncated or string_truncated:
        serialized += "\n[additional raw evidence withheld at scan limit]"

    redacted_text, redacted_count = redact_sensitive_text(
        serialized,
        extra_keys=extra_keys,
    )
    output = redacted_text.encode("utf-8")
    truncated = scan_truncated or string_truncated or len(output) > max_bytes
    if len(output) > max_bytes:
        marker = b"\n[truncated]"
        output = output[:max(0, max_bytes - len(marker))]
        while output:
            try:
                redacted_text = output.decode("utf-8") + marker.decode("ascii")
                break
            except UnicodeDecodeError:
                output = output[:-1]
        else:
            redacted_text = marker[:max_bytes].decode("ascii")
    else:
        redacted_text = output.decode("utf-8")

    return {
        "raw_evidence": redacted_text,
        "truncated": truncated,
        "max_bytes": max_bytes,
        "redacted": redacted_count > 0,
        "redacted_count": redacted_count,
    }
