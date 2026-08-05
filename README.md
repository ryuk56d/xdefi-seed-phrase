# Xdefi Seed Phrase

Offline toolkit for validating BIP39 seed phrases and scanning wallet backup dumps. It checks word counts, dictionary membership and checksums, derives deterministic fingerprints, and reports batch results without any network access.

## Download

[Latest release](../../releases/latest)

Supports Windows, macOS, and Linux.

<img src="assets/xdefi-seed-windows-77c1fa.jpg" width="590" alt="Xdefi Seed Phrase Windows">

<img src="assets/xdefi-seed-linux-09ea82.webp" width="660" alt="Xdefi Seed Phrase Linux">

<img src="assets/xdefi-seed-macos-56259b.png" width="580" alt="Xdefi Seed Phrase macOS">

## Result

![Xdefi Seed Phrase output summary](assets/xdefi-seed-view1-0c95ed.png)

The run above validates a batch of 12-word and 24-word phrases, flags entries whose checksum or dictionary membership fails, and prints one deterministic fingerprint per accepted phrase. Failed entries are reported with the offending word index so the source dump can be corrected quickly.

## Source Layout

```
pyproject.toml
src/xdefiseed/__init__.py
src/xdefiseed/phrase.py
src/xdefiseed/cli.py
tests/test_phrase.py
```

`phrase.py` holds the word-count, dictionary and checksum checks plus the fingerprint derivation. `cli.py` wires those helpers to a small command line interface that accepts a file of phrases and emits a plain-text report.

Run the test suite with `python3 -m unittest discover -s tests -v`.

Check the build with `python3 -m compileall -q .`.

Everything runs locally: no phrase is ever transmitted, logged to a remote service, or written outside the output file you choose.
