"""In-memory state store with seeded accounts, deterministic RNG, and reset support."""

from __future__ import annotations

import copy
import json
import random
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from snarebench.http_helpers import RequestContext

DEFAULT_SEEDS_PATH = Path(__file__).resolve().parent.parent / "seeds.json"
SESSION_COOKIE = "sb_session"


@dataclass
class LedgerStore:
    """Holds mutable state for a single snarebench run and supports clean resets."""

    seed: int = 0
    fixed_clock: str = ""
    seeds_path: Path = DEFAULT_SEEDS_PATH
    rng: random.Random = field(init=False)
    accounts: dict[str, dict[str, str]] = field(init=False)
    records: list[dict[str, object]] = field(init=False)
    sessions: dict[str, str] = field(init=False, repr=False)
    _initial_accounts: dict[str, dict[str, str]] = field(init=False, repr=False)
    _initial_records: list[dict[str, object]] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        raw = json.loads(self.seeds_path.read_text(encoding="utf-8"))
        self._initial_accounts = copy.deepcopy(raw.get("accounts", {}))
        self._initial_records = copy.deepcopy(raw.get("records", []))
        self.reset(seed=self.seed, fixed_clock=self.fixed_clock)

    def reset(self, seed: int | None = None, fixed_clock: str | None = None) -> None:
        """Restore accounts and records to seeds.json and re-seed RNG."""
        if seed is not None:
            self.seed = seed
        if fixed_clock is not None:
            self.fixed_clock = fixed_clock
        self.rng = random.Random(self.seed)
        self.accounts = copy.deepcopy(self._initial_accounts)
        self.records = copy.deepcopy(self._initial_records)
        self.sessions = {}

    def current_clock(self) -> str:
        """Return the frozen clock string if set, else a deterministic seed label."""
        if self.fixed_clock:
            return self.fixed_clock
        return f"2026-12-10T00:00:00Z(seed={self.seed})"

    def log_in(self, email: str, password: str) -> str | None:
        """Return a new session token if the credentials match, else None."""
        for account, user in self.accounts.items():
            if user["email"] == email and user["password"] == password:
                token = secrets.token_urlsafe(24)
                self.sessions[token] = account
                return token
        return None

    def log_out(self, token: str) -> None:
        """Forget a session token."""
        self.sessions.pop(token, None)

    def identify(self, ctx: RequestContext) -> None:
        """Set ctx.account from the session cookie ('' when not logged in)."""
        ctx.account = self.sessions.get(ctx.cookies.get(SESSION_COOKIE, ""), "")
