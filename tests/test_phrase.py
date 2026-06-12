"""Unit tests covering BIP39 validation and batch scanning behaviour."""

import hashlib
import unittest

from xdefiseed.cli import run
from xdefiseed.phrase import (
