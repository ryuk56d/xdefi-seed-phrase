"""Unit tests covering BIP39 validation and batch scanning behaviour."""

import hashlib
import unittest

from xdefiseed.cli import run
from xdefiseed.phrase import (
    checksum_bits,
    derive_fingerprint,
    parse_derivation_path,
    phrase_to_seed,
    scan_backup,
    split_lines,
    validate_phrase,
)


def sample_wordlist() -> list:
    """Build a deterministic 2048 entry wordlist for checksum tests."""
    return ["word%04d" % index for index in range(2048)]

