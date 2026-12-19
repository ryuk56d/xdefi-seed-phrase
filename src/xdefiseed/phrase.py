"""BIP39 phrase validation, seed derivation and batch backup scanning.

Everything in this module is pure standard library and fully offline.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

DEFAULT_WORDLIST_SIZE = 2048
VALID_LENGTHS = (12, 15, 18, 21, 24)
PBKDF2_ROUNDS = 2048
DEFAULT_DERIVATION_PATH = "m/44'/60'/0'/0/0"

_WHITESPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class PhraseReport:
    """Outcome of validating a single candidate phrase."""

    phrase: str
    word_count: int
    valid: bool
    reason: str = ""
    entropy_hex: str = ""
    checksum_ok: bool = False


def normalize_phrase(text: str) -> str:
    """Normalize a candidate phrase to NFKD with single spaces."""
    folded = unicodedata.normalize("NFKD", text or "")
    return _WHITESPACE.sub(" ", folded.strip())


def load_wordlist(path: str) -> List[str]:
    """Load a BIP39 style wordlist from disk, one word per line."""
    words: List[str] = []
    with open(path, "r", encoding="utf-8") as handle:
        for raw in handle:
            word = normalize_phrase(raw)
            if word:
                words.append(word)
    if len(words) != DEFAULT_WORDLIST_SIZE:
        raise ValueError(
            "wordlist must contain exactly %d entries, got %d"
            % (DEFAULT_WORDLIST_SIZE, len(words))
        )
    if len(set(words)) != len(words):
        raise ValueError("wordlist contains duplicate entries")
    return words


def checksum_bits(word_count: int) -> int:
    """Number of checksum bits implied by a BIP39 word count."""
    if word_count not in VALID_LENGTHS:
        raise ValueError("unsupported word count: %d" % word_count)
    return word_count * 11 // 33


def _entropy_bits(word_count: int) -> int:
    return word_count * 11 - checksum_bits(word_count)


def validate_phrase(
    phrase: str,
    wordlist: Optional[Sequence[str]] = None,
) -> PhraseReport:
    """Validate word count, dictionary membership and the BIP39 checksum.

    When ``wordlist`` is omitted only the structural checks run, which keeps
    the function usable for quick triage of large backup dumps.
    """
    normalized = normalize_phrase(phrase)
    words = normalized.split(" ") if normalized else []
    count = len(words)

    if count not in VALID_LENGTHS:
        return PhraseReport(normalized, count, False, "unsupported word count")

    if wordlist is None:
        return PhraseReport(normalized, count, True, "structural check only")

    index_of: Dict[str, int] = {word: i for i, word in enumerate(wordlist)}
    indices: List[int] = []
    for word in words:
        if word not in index_of:
            return PhraseReport(normalized, count, False, "unknown word: %s" % word)
        indices.append(index_of[word])

    bitstring = "".join(format(i, "011b") for i in indices)
    entropy_len = _entropy_bits(count)
    entropy_bits = bitstring[:entropy_len]
    checksum_bits_value = bitstring[entropy_len:]

    entropy = int(entropy_bits, 2).to_bytes(entropy_len // 8, "big")
    digest = hashlib.sha256(entropy).digest()
    expected = format(digest[0], "08b")[: len(checksum_bits_value)]

    if checksum_bits_value != expected:
        return PhraseReport(normalized, count, False, "checksum mismatch")

    return PhraseReport(
        normalized,
        count,
        True,
        "ok",
        entropy.hex(),
        True,
    )


def entropy_from_phrase(
    phrase: str,
    wordlist: Sequence[str],
) -> bytes:
    """Return the raw entropy bytes for a valid phrase."""
    report = validate_phrase(phrase, wordlist)
    if not report.valid:
        raise ValueError("invalid phrase: %s" % report.reason)
    return bytes.fromhex(report.entropy_hex)


def phrase_to_seed(
    phrase: str,
    passphrase: str = "",
    rounds: int = PBKDF2_ROUNDS,
) -> bytes:
    """Derive the 64 byte BIP39 seed using PBKDF2-HMAC-SHA512."""
    normalized = normalize_phrase(phrase)
    salt = "mnemonic" + normalize_phrase(passphrase)
    return hashlib.pbkdf2_hmac(
        "sha512",
        normalized.encode("utf-8"),
        salt.encode("utf-8"),
        rounds,
        dklen=64,
    )


def derive_fingerprint(phrase: str, passphrase: str = "") -> str:
    """Short deterministic fingerprint of a phrase, safe to print in reports."""
    seed = phrase_to_seed(phrase, passphrase)
    return hmac.new(seed, b"xdefiseed-fingerprint", hashlib.sha256).hexdigest()[:16]


@dataclass
class ScanSummary:
    """Aggregated result of scanning a batch of candidate phrases."""

    scanned: int = 0
    valid: int = 0
    invalid: int = 0
    findings: List[PhraseReport] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {
            "scanned": self.scanned,
            "valid": self.valid,
            "invalid": self.invalid,
            "findings": [
                {
                    "word_count": item.word_count,
                    "fingerprint": derive_fingerprint(item.phrase),
                    "reason": item.reason,
                }
                for item in self.findings
            ],
        }


def scan_backup(
    candidates: Iterable[str],
    wordlist: Optional[Sequence[str]] = None,
    keep_invalid: bool = False,
) -> ScanSummary:
    """Scan an iterable of candidate phrases and aggregate the outcome."""
    summary = ScanSummary()
    for candidate in candidates:
        report = validate_phrase(candidate, wordlist)
        summary.scanned += 1
        if report.valid:
            summary.valid += 1
            summary.findings.append(report)
        else:
            summary.invalid += 1
            if keep_invalid:
                summary.findings.append(report)
    return summary


def split_lines(text: str) -> List[str]:
    """Split a backup dump into candidate phrases, one per non-empty line."""
    return [line for line in (normalize_phrase(raw) for raw in text.splitlines()) if line]


def parse_derivation_path(path: str) -> Tuple[int, ...]:
    """Parse a BIP32 style derivation path into hardened/unhardened indices."""
    cleaned = (path or "").strip()
    if not cleaned or cleaned[0] not in ("m", "M"):
        raise ValueError("derivation path must start with m")
    parts = cleaned.split("/")[1:]
    result: List[int] = []
    for part in parts:
        hardened = part.endswith("'")
        digits = part[:-1] if hardened else part
        if not digits.isdigit():
            raise ValueError("invalid derivation segment: %s" % part)
        value = int(digits)
        if value >= 2 ** 31:
            raise ValueError("derivation index out of range: %s" % part)
        result.append(value + 2 ** 31 if hardened else value)
    return tuple(result)
