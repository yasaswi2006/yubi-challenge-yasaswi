import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from hypothesis import settings  # noqa: E402

settings.register_profile("ci", max_examples=150, deadline=None, derandomize=True)
settings.load_profile("ci")


def make_call(turns, started="2026-11-10T11:00:00+05:30", campaign="collections", call_id="t-1"):
    """turns: list of (speaker, text). A compliant opening is NOT added automatically."""
    return {
        "call_id": call_id,
        "started_at": started,
        "campaign": campaign,
        "turns": [{"speaker": s, "text": x, "t": float(i * 3)} for i, (s, x) in enumerate(turns)],
    }


OPENING = [
    ("agent", "Hello, I am an AI assistant from Lotus Bank. This call is recorded."),
    ("customer", "Okay."),
]
