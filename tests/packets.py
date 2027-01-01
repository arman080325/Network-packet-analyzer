"""Builds real packet bytes for tests and the demo capture (standard library only)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.packetgen import *            # noqa: F401,F403
from core.dissect import dissect


def decode(frames):
    """[(ts, bytes)] -> dissected packets."""
    return [dissect(data, 1, ts) for ts, data in frames]
