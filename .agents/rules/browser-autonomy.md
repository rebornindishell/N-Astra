---
trigger: model_decision
description: Rules for core/browser/ exploration, Playwright runtime, semantic UI/SSO scaffolding, and browser-vs-reasoning boundaries.
---

# Browser Exploration & Autonomy Rules (`core/browser/`)

## Scope & Permitted Infrastructure
- **Semantic UI & Authentication Scaffolding:** `core/browser/` is permitted to use semantic selectors, standard credential/form heuristics (login field patterns, input types, CSRF token propagation), and standard enterprise SSO/auth recipes (Okta, Azure AD, Keycloak, Basic/Bearer auth, session cookies).
- **Modular Interaction Recipes:** Browser Skills in `.agents/skills/` may teach how to interpret forms, dialogs, navigation, authentication, and documented API operations. They must derive application-specific routes, controls, inputs, and outcomes from live observations or supplied configuration.
- **Deterministic Navigation Fallbacks:** When LLM decisions encounter ambiguous custom widgets (custom selects, canvas controls, nested iframes), deterministic interaction scaffolding is permitted, provided all resulting traffic and state mutations are captured into the Application World Model (AWM).
- **Library Reuse:** Reuse established libraries (Playwright, `lxml`, etc.) rather than reimplementing protocol/DOM primitives.

## Browser Investigation Discipline
- Treat the browser as an active observation environment (DOM, SPA hash/history navigation, modals, iframes, client-side state, background XHR/fetch wire traffic, native JS dialogs).
- Do not assume a DOM element is interactable merely because it is present, or that a click succeeded without verifying resulting DOM/network state.
- **Security Finding Invariant Preserved:** Browser navigation scaffolding must never declare a vulnerability finding, bypass verification oracles, or fabricate evidence. Finding confirmation remains governed strictly by the Universal Hypothesis-Oracle Contract.
- **Human Auth Challenges:** Never bypass human MFA or CAPTCHA challenges; report them explicitly if encountered.
