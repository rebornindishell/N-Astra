import json
import logging
import os
import time
from typing import Dict, Any, Optional, List
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.session_manager")


class UnresolvedIdentityError(KeyError):
    """Raised when an explicitly requested identity context cannot be resolved."""
    pass


class ExpiredSessionError(RuntimeError):
    """Raised when a resolved session record has expired and requires re-authentication."""
    pass


class IdentityProfile(BaseModel):
    """
    Structured identity profile representing an authenticated or anonymous actor.
    Used for multi-identity cross-tenant and vertical privilege escalation testing.
    """
    identity_id: str = Field(description="Unique actor identifier (e.g. 'user_a', 'user_b', 'admin', 'anon')")
    role: str = Field(default="tenant_user", description="Actor authorization role: anonymous, tenant_user, tenant_admin, global_admin")
    tenant_id: Optional[str] = Field(default=None, description="Logical tenant or organization partition identifier")
    cookie_header: str = Field(default="", description="Serialized HTTP Cookie header string")
    auth_headers: Dict[str, str] = Field(default_factory=dict, description="Authorization headers (e.g. Bearer JWT, API keys)")
    local_storage: Dict[str, str] = Field(default_factory=dict, description="Session storage / JWTs held in client storage")


class PersonaContext(BaseModel):
    """
    Immutable identity and session context tracking an individual principal.
    Strictly isolates authorization headers, cookies, client storage, and role boundaries
    to prevent cross-persona credential leakage during multi-identity testing (AGENTS.md Section 6).
    """
    persona_id: str = Field(description="Unique actor identifier (e.g. 'active_user', 'user_A', 'user_B', 'admin', 'anonymous')")
    role: str = Field(default="tenant_user", description="Authorization role: anonymous, tenant_user, tenant_admin, admin, global_admin")
    tenant_id: Optional[str] = Field(default=None, description="Partition / organization ID")
    cookie_header: str = Field(default="", description="Serialized Cookie header string")
    cookies: Dict[str, str] = Field(default_factory=dict, description="Parsed cookie key-value map")
    auth_headers: Dict[str, str] = Field(default_factory=dict, description="Authorization headers (e.g. Bearer JWT)")
    local_storage: Dict[str, str] = Field(default_factory=dict, description="Client storage items (JWTs, session tokens)")
    is_authenticated: bool = Field(default=False, description="Whether principal possesses verified authenticated credentials")
    created_at: float = Field(default_factory=time.time)
    last_refreshed: float = Field(default_factory=time.time)

    def get_headers(self) -> Dict[str, str]:
        """Returns isolated HTTP headers for wire requests without cross-persona state leakage."""
        headers = dict(self.auth_headers)
        if self.cookie_header:
            headers["Cookie"] = self.cookie_header
        elif self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        return headers


class SessionRecord(BaseModel):
    """
    Ephemeral in-memory session container.
    Decouples raw credentials, authorization tokens, and cookies from the World Model graph.
    """
    session_ref: str
    identity_id: str
    role: str = "tenant_user"  # anonymous, tenant_user, tenant_admin, global_admin
    tenant_id: Optional[str] = None
    cookies: Dict[str, str] = Field(default_factory=dict)
    cookie_header: str = ""
    auth_headers: Dict[str, str] = Field(default_factory=dict)
    local_storage: Dict[str, str] = Field(default_factory=dict)
    created_at: float = Field(default_factory=time.time)
    last_refreshed: float = Field(default_factory=time.time)


class SessionManager:
    """
    Central Multi-Identity Session Manager for LogicAuditor, BrowserGym, Investigator, and Scalpel.
    Ensures:
    1. World Model nodes store session references (e.g. session_user_a), NOT raw tokens.
    2. Dynamic browser logins automatically refresh the live session for downstream tools.
    3. Multi-identity coverage (user_A, user_B, admin, anon) maintains isolated session state
       enabling automated BOLA/IDOR, BFLA, and cross-tenant boundary verification.
    """

    ROLE_HIERARCHY = {
        "anonymous": 0,
        "tenant_user": 10,
        "authenticated_user": 10,
        "tenant_admin": 20,
        "admin": 20,
        "global_admin": 30,
        "super_admin": 30,
    }

    def __init__(self):
        self._sessions: Dict[str, SessionRecord] = {}
        self._personas: Dict[str, PersonaContext] = {}
        self._active_persona_id: str = "active_user"
        # Ensure anonymous default session and persona exist
        self.register_persona(
            PersonaContext(
                persona_id="anonymous",
                role="anonymous",
                tenant_id="none",
                is_authenticated=False,
            )
        )
        self.register_session("session_anonymous", identity_id="anonymous", role="anonymous", tenant_id="none")

    def register_persona(self, persona: PersonaContext) -> PersonaContext:
        """Registers or updates an immutable PersonaContext."""
        self._personas[persona.persona_id] = persona
        # Also maintain session mapping for backward compatibility
        s_ref = f"session_{persona.persona_id}"
        self.register_session(
            session_ref=s_ref,
            identity_id=persona.persona_id,
            role=persona.role,
            tenant_id=persona.tenant_id,
            cookie_header=persona.cookie_header,
            auth_headers=persona.auth_headers,
        )
        return persona

    def get_persona(self, persona_id: str) -> Optional[PersonaContext]:
        """Retrieves a PersonaContext by persona_id."""
        return self._personas.get(persona_id)

    def switch_persona(self, persona_id: str) -> PersonaContext:
        """Switches active persona context."""
        if persona_id not in self._personas:
            self.register_persona(
                PersonaContext(
                    persona_id=persona_id,
                    role="tenant_user",
                    is_authenticated=False,
                )
            )
        self._active_persona_id = persona_id
        return self._personas[persona_id]

    def get_active_persona(self) -> PersonaContext:
        """Returns the currently active PersonaContext."""
        if self._active_persona_id not in self._personas:
            self.register_persona(
                PersonaContext(
                    persona_id=self._active_persona_id,
                    role="tenant_user",
                    is_authenticated=False,
                )
            )
        return self._personas[self._active_persona_id]

    def sync_from_browser(
        self,
        persona_id: str = "active_user",
        cookies: Optional[Dict[str, str]] = None,
        cookie_header: str = "",
        auth_headers: Optional[Dict[str, str]] = None,
        local_storage: Optional[Dict[str, str]] = None,
    ):
        """Continuously streams harvested browser cookies, headers, and local_storage to PersonaContext."""
        p = self.get_persona(persona_id)
        if not p:
            p = PersonaContext(persona_id=persona_id, role="tenant_user")
            self._personas[persona_id] = p

        if cookies:
            p.cookies.update(cookies)
            p.cookie_header = "; ".join(f"{k}={v}" for k, v in p.cookies.items())
        elif cookie_header:
            p.cookie_header = cookie_header

        if auth_headers:
            p.auth_headers.update(auth_headers)

        if local_storage:
            p.local_storage.update(local_storage)
            # Auto-promote Bearer token from localStorage if Authorization header is absent
            if "Authorization" not in p.auth_headers:
                for k, v in local_storage.items():
                    if any(tk in k.lower() for tk in ("token", "jwt", "auth", "access", "id_token")) and isinstance(v, str) and len(v) > 20:
                        clean_t = v.replace("Bearer ", "").strip().strip('"')
                        p.auth_headers["Authorization"] = f"Bearer {clean_t}"
                        break

        p.is_authenticated = bool(p.cookie_header or p.auth_headers)
        p.last_refreshed = time.time()
        self.register_persona(p)

    def register_session(
        self,
        session_ref: str,
        identity_id: str = "active_user",
        role: str = "tenant_user",
        tenant_id: Optional[str] = None,
        cookie_header: str = "",
        auth_headers: Optional[Dict[str, str]] = None,
    ) -> SessionRecord:
        """Registers a new identity session reference."""
        record = SessionRecord(
            session_ref=session_ref,
            identity_id=identity_id,
            role=role,
            tenant_id=tenant_id,
            cookie_header=cookie_header or "",
            auth_headers=dict(auth_headers or {}),
            last_refreshed=time.time(),
        )
        self._sessions[session_ref] = record
        return record

    def register_identity(
        self,
        identity_id: str,
        role: str = "tenant_user",
        tenant_id: Optional[str] = None,
        cookie_header: str = "",
        auth_headers: Optional[Dict[str, str]] = None,
    ) -> SessionRecord:
        """Registers an explicit named identity profile for multi-identity testing."""
        session_ref = f"session_{identity_id}"
        return self.register_session(
            session_ref=session_ref,
            identity_id=identity_id,
            role=role,
            tenant_id=tenant_id,
            cookie_header=cookie_header,
            auth_headers=auth_headers,
        )

    def load_identities_file(self, filepath: str) -> int:
        """
        Loads structured multi-identity profiles from a JSON configuration file.
        Returns count of loaded identities.
        """
        if not filepath or not os.path.exists(filepath):
            logger.warning(f"[SessionManager] Identities file not found: {filepath}")
            return 0

        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)

            entries = data if isinstance(data, list) else data.get("identities", [])
            count = 0
            for item in entries:
                if not isinstance(item, dict):
                    continue
                ident_id = item.get("identity_id") or item.get("id") or item.get("name")
                if not ident_id:
                    continue
                role = item.get("role", "tenant_user")
                tenant = item.get("tenant_id") or item.get("tenant")
                cookies = item.get("cookie_header") or item.get("cookies", "")
                hdrs = item.get("auth_headers") or item.get("headers", {})
                if isinstance(cookies, dict):
                    cookies = "; ".join(f"{k}={v}" for k, v in cookies.items())

                self.register_identity(
                    identity_id=ident_id,
                    role=role,
                    tenant_id=tenant,
                    cookie_header=cookies,
                    auth_headers=hdrs,
                )
                count += 1

            logger.info(f"[SessionManager 🔑] Loaded {count} identity profiles from {filepath}")
            return count
        except Exception as e:
            logger.error(f"[SessionManager] Failed parsing identities from {filepath}: {e}")
            return 0

    def get_session(self, session_ref: str) -> Optional[SessionRecord]:
        """Retrieves an ephemeral session record."""
        return self._sessions.get(session_ref)

    def update_session(
        self,
        session_ref: str,
        cookies: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        local_storage: Optional[Dict[str, str]] = None,
        tenant_id: Optional[str] = None,
    ):
        """Updates live credentials for an existing session reference."""
        if session_ref not in self._sessions:
            self._sessions[session_ref] = SessionRecord(
                session_ref=session_ref,
                identity_id=session_ref,
                role="tenant_user",
                tenant_id=tenant_id,
            )
        record = self._sessions[session_ref]
        if cookies is not None:
            record.cookie_header = cookies
        if headers is not None:
            record.auth_headers.update(headers)
        if local_storage is not None:
            record.local_storage.update(local_storage)
        if tenant_id is not None:
            record.tenant_id = tenant_id
        record.last_refreshed = time.time()

    def sync_from_browser_cookies(self, cookie_header: str, session_ref: str = "active_user"):
        """Synchronizes live browser cookies captured from Playwright."""
        if not cookie_header:
            return
        if session_ref not in self._sessions:
            self.register_session(session_ref, identity_id="browser_user", role="tenant_user")
        self.update_session(session_ref, cookies=cookie_header)
        persona_key = session_ref.replace("session_", "")
        self.sync_from_browser(persona_id=persona_key, cookie_header=cookie_header)

    def get_session_by_identity(self, identity_id: str) -> Optional[SessionRecord]:
        """Finds session record by identity_id (e.g. 'user_A', 'user_B', 'admin')."""
        for s in self._sessions.values():
            if s.identity_id == identity_id:
                return s
        return None

    def _resolve_record(self, session_ref_or_identity: Optional[str]) -> Optional[SessionRecord]:
        """
        Internal resolution helper: looks up session by ref, identity_id, case-insensitive ID,
        role, or registered persona. Never performs cross-persona fallback.
        """
        if not session_ref_or_identity:
            return None
        # 1. Direct session_ref match
        record = self._sessions.get(session_ref_or_identity)
        if record:
            return record
        # 2. Identity ID match
        record = self.get_session_by_identity(session_ref_or_identity)
        if record:
            return record
        # 3. Case-insensitive identity match
        for s in self._sessions.values():
            if s.identity_id.lower() == session_ref_or_identity.lower():
                return s
        # 4. Role match
        for s in self._sessions.values():
            if s.role.lower() == session_ref_or_identity.lower():
                return s
        # 5. Registered persona fallback (constructs/links session if absent)
        persona = self._personas.get(session_ref_or_identity)
        if persona:
            s_ref = f"session_{persona.persona_id}"
            if s_ref in self._sessions:
                return self._sessions[s_ref]
            return SessionRecord(
                session_ref=s_ref,
                identity_id=persona.persona_id,
                role=persona.role,
                tenant_id=persona.tenant_id,
                cookie_header=persona.cookie_header,
                cookies=persona.cookies,
                auth_headers=persona.auth_headers,
                local_storage=persona.local_storage,
                created_at=persona.created_at,
                last_refreshed=persona.last_refreshed,
            )
        return None

    def get_session_status(self, identity_or_ref: Optional[str], max_age_seconds: Optional[float] = None) -> str:
        """
        Distinguishes unknown identity, expired session, active session, and anonymous identity.
        Returns one of: 'anonymous', 'active', 'expired', 'unresolved'.
        """
        if not identity_or_ref or identity_or_ref.strip().lower() in ("anonymous", "unauthenticated", "anon"):
            return "anonymous"

        record = self._resolve_record(identity_or_ref)
        if not record:
            return "unresolved"

        if max_age_seconds and max_age_seconds > 0:
            age = time.time() - getattr(record, "last_refreshed", record.created_at)
            if age > max_age_seconds:
                return "expired"

        return "active"

    def get_session_headers(
        self,
        session_ref_or_identity: Optional[str] = None,
        allow_default: bool = False,
        raise_on_unresolved: bool = False,
        max_age_seconds: Optional[float] = None,
    ) -> Dict[str, str]:
        """
        Builds the active HTTP headers dictionary for Scalpel or Investigator.
        Strictly enforces identity and session isolation (AGENTS.md Section 6):
        - 'anonymous' / 'unauthenticated' strictly returns empty headers {}.
        - Unspecified / None / 'default' / 'active_user' returns active_user headers ONLY when
          explicitly requested or when allow_default=True.
        - Explicit identities (e.g. 'user_b', 'admin') MUST NOT fall back to 'active_user'.
        - If an explicit identity cannot be resolved:
            - If raise_on_unresolved=True, raises UnresolvedIdentityError.
            - Otherwise, returns {} with an explicit warning (never returning another user's credentials).
        - If session is expired and max_age_seconds is set, raises ExpiredSessionError or returns {}.
        """
        norm_key = (session_ref_or_identity or "").strip().lower()

        # 1. Anonymous identity is strictly credential-free
        if norm_key in ("anonymous", "unauthenticated", "anon"):
            return {}

        # 2. Check for explicit active_user or default request
        is_default_request = (not session_ref_or_identity) or norm_key in ("active_user", "default") or allow_default

        if is_default_request:
            target_id = "active_user" if (not session_ref_or_identity or norm_key in ("active_user", "default")) else session_ref_or_identity
            record = self._resolve_record(target_id)
            if not record and self._active_persona_id:
                record = self._resolve_record(self._active_persona_id)
            if not record:
                return {}
        else:
            # 3. Explicit requested identity (e.g. 'user_b', 'admin', 'session_user_b')
            record = self._resolve_record(session_ref_or_identity)
            if not record:
                logger.warning(
                    f"[SessionManager 🛡️ Identity Isolation] Requested identity '{session_ref_or_identity}' could not be resolved. "
                    "Refusing fallback to active_user to prevent cross-tenant credential contamination."
                )
                if raise_on_unresolved:
                    raise UnresolvedIdentityError(
                        f"Requested identity '{session_ref_or_identity}' is not registered in SessionManager."
                    )
                return {}

        # 4. Check for session expiration if requested
        if max_age_seconds and max_age_seconds > 0:
            age = time.time() - getattr(record, "last_refreshed", record.created_at)
            if age > max_age_seconds:
                logger.warning(f"[SessionManager ⌛ Expired Session] Session '{record.session_ref}' expired ({age:.1f}s > {max_age_seconds}s).")
                if raise_on_unresolved:
                    raise ExpiredSessionError(f"Session '{record.session_ref}' for identity '{record.identity_id}' has expired.")
                return {}

        # 5. Build clean, isolated headers
        headers = dict(record.auth_headers)
        if record.cookie_header:
            headers["Cookie"] = record.cookie_header
        elif record.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in record.cookies.items())
        return headers

    def has_multi_identity(self) -> bool:
        """Checks if multiple distinct identity profiles (excluding anonymous) are active."""
        authenticated = [s for s in self._sessions.values() if s.role != "anonymous" and (s.cookie_header or s.auth_headers)]
        return len(authenticated) >= 2

    def get_all_authenticated_identities(self) -> List[SessionRecord]:
        """Returns all registered non-anonymous sessions with valid credentials."""
        return [s for s in self._sessions.values() if s.role != "anonymous" and (s.cookie_header or s.auth_headers)]

    def get_cross_tenant_peers(self, primary_identity: str) -> List[SessionRecord]:
        """
        Finds peer sessions belonging to a DIFFERENT tenant or different user with equal privilege,
        used for testing horizontal BOLA / IDOR.
        """
        primary = self.get_session_by_identity(primary_identity) or self.get_session(primary_identity)
        peers: List[SessionRecord] = []
        for s in self._sessions.values():
            if s.identity_id in (primary_identity, "anonymous"):
                continue
            # If tenant_ids are specified and differ, or if identity differs but role is equivalent
            if primary and primary.tenant_id and s.tenant_id and primary.tenant_id != s.tenant_id:
                peers.append(s)
            elif primary and s.role == primary.role and s.identity_id != primary.identity_id:
                peers.append(s)
            elif not primary and s.role != "anonymous":
                peers.append(s)
        return peers

    def get_lower_privilege_peers(self, primary_identity: str) -> List[SessionRecord]:
        """
        Finds sessions with strictly LOWER privilege than primary,
        used for testing vertical privilege escalation / BFLA.
        """
        primary = self.get_session_by_identity(primary_identity) or self.get_session(primary_identity)
        primary_level = self.ROLE_HIERARCHY.get(primary.role if primary else "tenant_admin", 10)

        lower_peers: List[SessionRecord] = []
        for s in self._sessions.values():
            if s.identity_id == primary_identity:
                continue
            peer_level = self.ROLE_HIERARCHY.get(s.role, 10)
            if peer_level < primary_level:
                lower_peers.append(s)
        return lower_peers

    def get_differential_identity_headers(self, primary_identity: str = "active_user") -> Dict[str, Dict[str, str]]:
        """
        Constructs the complete differential identity test matrix for an endpoint:
        {
            "primary": headers_primary,
            "cross_tenant": headers_peer,
            "anonymous": {}
        }
        """
        matrix: Dict[str, Dict[str, str]] = {
            "primary": self.get_session_headers(primary_identity),
            "anonymous": {},
        }

        cross_peers = self.get_cross_tenant_peers(primary_identity)
        if cross_peers:
            matrix["cross_tenant"] = self.get_session_headers(cross_peers[0].identity_id)

        lower_peers = self.get_lower_privilege_peers(primary_identity)
        if lower_peers and lower_peers[0].identity_id != "anonymous":
            matrix["lower_privilege"] = self.get_session_headers(lower_peers[0].identity_id)

        return matrix
