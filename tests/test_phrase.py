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


def build_phrase(entropy: bytes, wordlist) -> str:
    """Encode raw entropy into a checksummed phrase using the given wordlist."""
    digest = hashlib.sha256(entropy).digest()
    bitstring = format(int.from_bytes(entropy, "big"), "0%db" % (len(entropy) * 8))
    bitstring += format(digest[0], "08b")[: len(entropy) * 8 // 32]
    indices = [
        int(bitstring[i : i + 11], 2) for i in range(0, len(bitstring), 11)
    ]
    return " ".join(wordlist[i] for i in indices)


class PhraseValidationTests(unittest.TestCase):
    def test_checksum_roundtrip_and_seed_derivation(self):
        wordlist = sample_wordlist()
        entropy = bytes(range(16))
        phrase = build_phrase(entropy, wordlist)
        report = validate_phrase(phrase, wordlist)

        self.assertTrue(report.valid)
        self.assertEqual(report.word_count, 12)
        self.assertEqual(report.entropy_hex, entropy.hex())
        self.assertEqual(checksum_bits(12), 4)

        seed = phrase_to_seed(phrase)
        self.assertEqual(len(seed), 64)
        self.assertEqual(seed, phrase_to_seed("  " + phrase + "  "))
        self.assertEqual(len(derive_fingerprint(phrase)), 16)

    def test_invalid_checksum_and_unknown_word_are_rejected(self):
        wordlist = sample_wordlist()
        entropy = bytes(range(16))
        phrase = build_phrase(entropy, wordlist)
        words = phrase.split(" ")
        words[-1] = wordlist[(wordlist.index(words[-1]) + 1) % len(wordlist)]
        tampered = " ".join(words)

        self.assertFalse(validate_phrase(tampered, wordlist).valid)
        self.assertFalse(validate_phrase("word0000 " * 11 + "zzzz", wordlist).valid)
        self.assertFalse(validate_phrase("word0000 " * 5, wordlist).valid)

    def test_batch_scan_and_derivation_path(self):
        wordlist = sample_wordlist()
        entropy = bytes(range(16))
        phrase = build_phrase(entropy, wordlist)
        dump = phrase + "\n" + "word0000 " * 11 + "zzzz\n"

        summary = scan_backup(split_lines(dump), wordlist)
        self.assertEqual(summary.scanned, 2)
        self.assertEqual(summary.valid, 1)
        self.assertEqual(summary.invalid, 1)
        self.assertEqual(len(summary.findings), 1)
        self.assertEqual(parse_derivation_path("m/44'/60'/0'/0/0")[0], 2 ** 31 + 44)

    def test_cli_exit_codes(self):
        wordlist = sample_wordlist()
        entropy = bytes(range(16))
        phrase = build_phrase(entropy, wordlist)
        self.assertEqual(run([phrase]), 0)
        self.assertEqual(run(["word0000"]), 1)


if __name__ == "__main__":
    unittest.main()
