---
paths:
  - "agent_audit_kit/scanners/**"
  - "agent_audit_kit/engine.py"
  - "agent_audit_kit/models.py"
  - "agent_audit_kit/redaction.py"
  - "agent_audit_kit/fastpath.py"
  - "agent_audit_kit/filekinds.py"
---
# Scanners: read before changing
- A file a reader cannot read safely is refused through the `_helpers` refusing readers and reported as an INFO `AAK-INTERNAL-SCANNER-FAIL`. Never skip it in silence and never let it hang the scan (`pq_certs` is the one stated exception).
- Every cap added for speed is named in the rule's limitation, with a test that pins it at its exact edge.
- Every new reader gets `_SHAPES` rows in `tests/test_stalls_line_lookups.py`, sized so the slow version fails, with inputs under 1 MB and under the reader's own cap.
- Mutation-check each new guard: break it, and a test must fail. Report the counts.
- The stand-down passes and the redactor both parse evidence text. After rewording a rule's evidence, check the pass still matches and the text comes through `redact_evidence` intact.
- New-language taint arms stay held until their precision is measured; with the grammar installed, data flow replaces the regex finding for the same sink.
- The archive self-scan of the head must match main's up to line shifts. Build trigger strings from pieces and rename constants that look like secrets.
- A new client path is a `surfaces.CLIENTS` row, and a new scanner adds its `SCANNER_SURFACES` row and registers where the order tests expect.
Full context: kb/areas/scanners.md
