"""Offline helpers for validating BIP39 seed phrases and wallet backups."""

from .phrase import (
    DEFAULT_WORDLIST_SIZE,
    PhraseReport,
    ScanSummary,
    checksum_bits,
    derive_fingerprint,
    entropy_from_phrase,
    load_wordlist,
    parse_derivation_path,
    phrase_to_seed,
    scan_backup,
    split_lines,
    validate_phrase,
)

__version__ = "1.0.0"

__all__ = [
    "DEFAULT_WORDLIST_SIZE",
    "PhraseReport",
    "ScanSummary",
    "checksum_bits",
    "derive_fingerprint",
    "entropy_from_phrase",
    "load_wordlist",
    "parse_derivation_path",
    "phrase_to_seed",
    "scan_backup",
    "split_lines",
    "validate_phrase",
    "__version__",
]
