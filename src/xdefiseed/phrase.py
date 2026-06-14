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

