"""Assembly point: the `Proxy` with every mediation component wired in."""

from __future__ import annotations

from firewall.config import Settings
from firewall.proxy.interceptor import Proxy
from firewall.proxy.session import InMemorySessionStore, SessionStore
from firewall.proxy.transport import ServerSpec


class Firewall(Proxy):
    """A `Proxy` that consults policy, taint, detection and approval before forwarding."""

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        specs: list[ServerSpec] | None = None,
        sessions: SessionStore | None = None,
    ) -> Firewall:
        return cls(specs or [], sessions or InMemorySessionStore(settings.session_ttl_seconds))
