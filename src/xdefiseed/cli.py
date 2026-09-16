"""Positional command line interface for the xdefi-seed-phrase toolkit."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Sequence

from .phrase import (
    DEFAULT_DERIVATION_PATH,
    derive_fingerprint,
    load_wordlist,
    parse_derivation_path,
    scan_backup,
    split_lines,
    validate_phrase,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xdefi-seed-phrase",
        description="Offline BIP39 phrase validation and wallet backup scanning.",
    )
    parser.add_argument(
        "phrase",
        nargs="*",
        help="candidate phrase words, or a path to a backup dump file",
    )
    parser.add_argument(
        "--wordlist",
        help="path to a 2048 entry BIP39 wordlist for checksum validation",
    )
    parser.add_argument(
        "--batch",
        action="store_true",
        help="treat the positional argument as a file of one phrase per line",
    )
    parser.add_argument(
        "--derivation-path",
        default=DEFAULT_DERIVATION_PATH,
        help="BIP32 path to validate before scanning",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit machine readable JSON instead of a text summary",
    )
    return parser


def _load_candidates(args: argparse.Namespace) -> List[str]:
    if args.batch:
        if not args.phrase:
            raise ValueError("batch mode requires a backup file path")
        with open(args.phrase[0], "r", encoding="utf-8") as handle:
            return split_lines(handle.read())
    return [" ".join(args.phrase)]


def run(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        parse_derivation_path(args.derivation_path)
        wordlist = load_wordlist(args.wordlist) if args.wordlist else None
        candidates = _load_candidates(args)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    if not candidates:
        print("error: no candidate phrases found", file=sys.stderr)
        return 2

    summary = scan_backup(candidates, wordlist)

    if args.json:
        print(json.dumps(summary.as_dict(), indent=2, sort_keys=True))
        return 0 if summary.valid else 1

    print("scanned=%d valid=%d invalid=%d" % (summary.scanned, summary.valid, summary.invalid))
    for report in summary.findings:
        print(
            "valid words=%d fingerprint=%s"
            % (report.word_count, derive_fingerprint(report.phrase))
        )
    if not summary.valid:
        for candidate in candidates:
            report = validate_phrase(candidate, wordlist)
            print("invalid reason=%s" % report.reason, file=sys.stderr)
    return 0 if summary.valid else 1


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
