---
name: browser-session-continuity
description: Interpret login, partial authentication and session loss; use the supplied identity and existing runtime recovery to continue a permitted browser workflow.
metadata:
  runtime: n-astra-browser
  version: "1.0"
  required-actions: "navigate fill click"
---

# Authentication and continuity

Find authentication through observed controls, redirects or documented operations. Fill the supplied identity's sources exactly. Do not create another account, reset passwords, guess login routes or substitute an identity when login fails.

Distinguish rejected credentials, expiry, insufficient permission and incomplete authentication. A 401 from a rejected login is not proof that an existing session expired; a 403 alone is not a reason to relogin.

Verify authentication using an observed protected identity-specific read or independent application postcondition. Cookies, token presence, password disappearance or Logout are supporting clues rather than universal identity proof. A missing login form may mean authentication already completed.

Use existing runtime session recovery when exposed/configured. Instructions cannot invoke absent tools. Preserve context and persona; after legitimate reauthentication, verify identity and resume the safe prior operation. Establish the outcome of a possibly dispatched write before retrying it.

Bound repeated authentication attempts. MFA, external approval and anti-automation challenges require explicit user-required status. Keep credentials and tokens with their scoped runtime owner; do not expose them in summaries or introduce a parallel session store.
