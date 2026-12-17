"""The wall-clock budget of the tool call in progress, visible to the thread
doing the work.

The dispatcher runs each handler in a thread under `asyncio.wait_for`. When
that times out the caller gets an answer, but the thread cannot be
cancelled: a traffic poll loop with no deadline of its own would keep
polling the PCE for as long as the query stayed non-terminal, and enough
abandoned loops would exhaust the executor (scan 2026-12, finding 7). So the
dispatcher publishes its deadline here, and the loops that can run long
check it.
"""
from __future__ import annotations

import contextvars
import time

TOOL_DEADLINE: contextvars.ContextVar[float | None] = contextvars.ContextVar("tool_deadline", default=None)


class DeadlinePassed(RuntimeError):
    """The tool call this work belongs to has already been answered."""


def set_deadline(seconds: float) -> contextvars.Token:
    """Start the budget for the current call; the returned token resets it."""
    return TOOL_DEADLINE.set(time.monotonic() + seconds)


def reset(token: contextvars.Token) -> None:
    TOOL_DEADLINE.reset(token)


def remaining() -> float | None:
    deadline = TOOL_DEADLINE.get()
    return None if deadline is None else deadline - time.monotonic()


def check(what: str = "work") -> None:
    """Raise DeadlinePassed once the call's budget is spent. No-op outside a call."""
    left = remaining()
    if left is not None and left <= 0:
        raise DeadlinePassed(f"stopped {what}: the tool call's time budget is spent")
