---
name: browser-forms-and-dialogs
description: Interpret visible forms, validation and modal dialogs; fill the intended controls and verify submission through existing native browser actions.
metadata:
  runtime: n-astra-browser
  version: "1.0"
  required-actions: "fill click press select"
---

# Forms and dialogs

Identify the intended form/dialog from its heading, labels, descriptions, required fields and parent context. Find its own submit control. A neighboring search or newsletter form is not a substitute.

Resolve an obstructing dialog through a visible control whose purpose is understood. Preserve unfinished workflows. Use native dismiss/consent controls consistent with the objective; do not remove backdrops or force an underlying click.

Use supplied value sources exactly. Native fill already focuses editable fields and triggers framework events. For readonly/custom controls, open the observed control and inspect newly visible choices before selecting. Follow observed format/validation requirements rather than entering placeholders or instructions as values.

Batch related fills before one submit. Inspect validation, application messages, network/result evidence and the relevant resulting view or record. A click receipt alone is not submission success; an open dialog alone is not submission failure.

If dispatch may have occurred, establish its result before another submission. Overlay obstruction, missing prerequisites and rejected input need different recovery. Use fresh references after transitions. Report missing input, user-required authentication challenges or unsupported controls rather than guessing.
