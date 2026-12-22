"""Citation verifier ensuring every claim and action is grounded in retrieved evidence."""

from __future__ import annotations

import re
from typing import Any

from vigil.core.models import CitationCheckResult, EvidenceItem

EVIDENCE_ID_RE = re.compile(r"\bEV-\d{3,4}\b")


def extract_inline_citations(text: str) -> list[str]:
    return sorted(set(EVIDENCE_ID_RE.findall(text or "")))


def verify_citations(
    synthesis: dict[str, Any],
    evidence_ledger: dict[str, EvidenceItem],
) -> CitationCheckResult:
    """Verify all cited evidence IDs exist in the retrieved evidence ledger."""
    cited: set[str] = set()

    for cid in synthesis.get("cited_evidence_ids", []) or []:
        if isinstance(cid, str) and cid.strip():
            cited.add(cid.strip())

    cited.update(extract_inline_citations(str(synthesis.get("executive_summary", ""))))
    cited.update(extract_inline_citations(str(synthesis.get("root_cause_hypothesis", ""))))

    issues: list[str] = []
    actions = synthesis.get("proposed_actions", []) or []
    for idx, act in enumerate(actions):
        if not isinstance(act, dict):
            continue
        act_cites = set(act.get("citations", []) or [])
        act_cites.update(extract_inline_citations(str(act.get("description", ""))))
        if not act_cites and not synthesis.get("abstain", False):
            issues.append(f"Proposed action #{idx + 1} ('{act.get('title', 'untitled')}') lacks evidence citations.")
        cited.update(act_cites)

    cited_sorted = sorted(cited)
    verified = [cid for cid in cited_sorted if cid in evidence_ledger]
    invalid = [cid for cid in cited_sorted if cid not in evidence_ledger]

    if invalid:
        issues.append(f"Fabricated or unretrieved evidence IDs cited: {', '.join(invalid)}")

    if not cited_sorted and not synthesis.get("abstain", False):
        issues.append("No evidence citations were provided for a non-abstained diagnosis.")

    grounding_ratio = (len(verified) / len(cited_sorted)) if cited_sorted else (1.0 if synthesis.get("abstain", False) else 0.0)
    valid = (len(invalid) == 0) and (len(verified) > 0 or bool(synthesis.get("abstain", False)))

    return CitationCheckResult(
        valid=valid,
        cited_ids=cited_sorted,
        verified_ids=verified,
        invalid_ids=invalid,
        grounding_ratio=round(grounding_ratio, 3),
        issues=issues,
    )
