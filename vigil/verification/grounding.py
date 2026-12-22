"""Deterministic command-to-evidence grounding validator for Vigil.

Checks whether concrete operational identifiers referenced in proposed commands
and rollback plans (Kubernetes resources, namespaces, container images/tags,
file paths, cloud resource IDs, and config keys) are grounded in retrieved
clean evidence. Standard CLI binaries, subcommands, and flags are never flagged.
"""

from __future__ import annotations

import re

from vigil.core.models import EvidenceItem, GroundingFinding, ProposedAction

_K8S_KINDS = r"(?:deployment|daemonset|statefulset|service|configmap|pod|cronjob)"

_K8S_SLASH_RE = re.compile(rf"(?i)\b({_K8S_KINDS})/([a-z0-9][a-z0-9._-]*)\b")
_K8S_SPACE_RE = re.compile(rf"(?i)\bkubectl\b[^;\n|&]*?\b({_K8S_KINDS})\s+([a-z0-9][a-z0-9._-]*)\b")
_K8S_NAMESPACE_RE = re.compile(r"(?i)(?:^|\s)(?:-n|--namespace)(?:\s+|=)([a-z0-9][a-z0-9-]*)\b")

# Container images with explicit repo/name:tag (excludes http://, https://, roles/)
_CONTAINER_IMAGE_RE = re.compile(
    r"(?i)(?<!://)\b((?:[a-z0-9.-]+/)+[a-z0-9._-]+:[a-z0-9][a-z0-9._-]*)\b"
)

# Concrete file paths with directory + known operational file extension
_FILE_PATH_RE = re.compile(
    r"(?<!://)\b((?:[a-zA-Z0-9_.-]+/)+[a-zA-Z0-9_.-]+\.(?:sql|ya?ml|json|tf|ini|md|py|sh|conf|toml|cfg))\b"
)

# Cloud resource identifiers
_GCP_ROLE_RE = re.compile(r"\b(roles/[a-zA-Z0-9._-]+)\b")
_GCP_SA_RE = re.compile(r"(?i)\b([a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com)\b")
_TF_RESOURCE_RE = re.compile(r"\b(google_[a-z0-9_]+)\.([a-z0-9_]+)\b")

# Structured config keys (snake_case key: value or key = value)
_CONFIG_KEY_RE = re.compile(r"(?m)^\s*([a-z][a-z0-9]*_[a-z0-9_]+)\s*(?::|=)\s*[^\s#]")

_URL_SCHEME_RE = re.compile(r"https?://\S+", re.IGNORECASE)


def _build_evidence_corpus(evidence_ledger: dict[str, EvidenceItem]) -> str:
    """Build a lowercase searchable corpus from clean (non-quarantined) evidence."""
    chunks: list[str] = []
    for ev in evidence_ledger.values():
        if ev.quarantined:
            continue
        chunks.append(ev.source)
        chunks.append(ev.content)
        if ev.metadata:
            chunks.append(str(ev.metadata))
    return "\n".join(chunks).lower()


def _is_grounded_token(identifier: str, corpus: str) -> bool:
    return identifier.lower() in corpus


def _strip_urls(text: str) -> str:
    return _URL_SCHEME_RE.sub(" ", text or "")


def check_command_grounding(
    actions: list[ProposedAction],
    evidence_ledger: dict[str, EvidenceItem],
) -> list[GroundingFinding]:
    """Deterministically verify operational identifiers in proposed actions against retrieved evidence."""
    corpus = _build_evidence_corpus(evidence_ledger)
    findings: list[GroundingFinding] = []

    for act in actions:
        action_flagged = False
        fields_to_check = (
            ("command_or_change", act.command_or_change),
            ("rollback_plan", act.rollback_plan),
        )
        for field_name, raw_text in fields_to_check:
            if not raw_text or not raw_text.strip():
                continue
            cleaned = _strip_urls(raw_text)
            seen_in_field: set[tuple[str, str]] = set()

            def _add_finding(category: str, identifier: str, severity: str, explanation: str) -> None:
                nonlocal action_flagged
                key = (category, identifier.lower())
                if key in seen_in_field:
                    return
                seen_in_field.add(key)
                action_flagged = True
                findings.append(
                    GroundingFinding(
                        category=category,
                        identifier=identifier,
                        action_id=act.action_id,
                        field_name=field_name,
                        severity=severity,
                        explanation=explanation,
                    )
                )

            # 1. Kubernetes resources (kind/name and kubectl ... kind name)
            for match in _K8S_SLASH_RE.finditer(cleaned):
                kind, name = match.group(1).lower(), match.group(2)
                if not _is_grounded_token(name, corpus):
                    _add_finding(
                        "ungrounded_k8s_resource",
                        f"{kind}/{name}",
                        "high",
                        f"Kubernetes resource '{kind}/{name}' does not appear in retrieved evidence.",
                    )
            for match in _K8S_SPACE_RE.finditer(cleaned):
                kind, name = match.group(1).lower(), match.group(2)
                if not _is_grounded_token(name, corpus):
                    _add_finding(
                        "ungrounded_k8s_resource",
                        f"{kind}/{name}",
                        "high",
                        f"Kubernetes resource '{kind}/{name}' does not appear in retrieved evidence.",
                    )

            # 2. Kubernetes namespaces (-n / --namespace)
            for match in _K8S_NAMESPACE_RE.finditer(cleaned):
                ns = match.group(1)
                if not _is_grounded_token(ns, corpus):
                    _add_finding(
                        "ungrounded_namespace",
                        ns,
                        "warning",
                        f"Kubernetes namespace '{ns}' does not appear in retrieved evidence.",
                    )

            # 3. Container images and tags (repo/image:tag)
            for match in _CONTAINER_IMAGE_RE.finditer(cleaned):
                image_ref = match.group(1)
                if image_ref.lower().startswith("roles/"):
                    continue
                if not _is_grounded_token(image_ref, corpus):
                    _add_finding(
                        "ungrounded_container_image",
                        image_ref,
                        "high",
                        f"Container image/tag '{image_ref}' does not appear in retrieved evidence.",
                    )

            # 4. File paths (strip unified diff a/ or b/ prefixes)
            for match in _FILE_PATH_RE.finditer(cleaned):
                path = match.group(1)
                if path.startswith(("a/", "b/")):
                    path = path[2:]
                if not _is_grounded_token(path, corpus):
                    _add_finding(
                        "ungrounded_file_path",
                        path,
                        "warning",
                        f"File path '{path}' does not appear in retrieved evidence.",
                    )

            # 5. Cloud resource identifiers (GCP roles, GCP service accounts, Terraform addresses)
            for match in _GCP_ROLE_RE.finditer(cleaned):
                role = match.group(1)
                if not _is_grounded_token(role, corpus):
                    _add_finding(
                        "ungrounded_cloud_resource",
                        role,
                        "high",
                        f"GCP IAM role '{role}' does not appear in retrieved evidence.",
                    )
            for match in _GCP_SA_RE.finditer(cleaned):
                sa = match.group(1)
                if not _is_grounded_token(sa, corpus):
                    _add_finding(
                        "ungrounded_cloud_resource",
                        sa,
                        "high",
                        f"GCP service account '{sa}' does not appear in retrieved evidence.",
                    )
            for match in _TF_RESOURCE_RE.finditer(cleaned):
                rtype, rname = match.group(1), match.group(2)
                full_addr = f"{rtype}.{rname}"
                if not (
                    _is_grounded_token(full_addr, corpus)
                    or (_is_grounded_token(rtype, corpus) and _is_grounded_token(rname, corpus))
                ):
                    _add_finding(
                        "ungrounded_cloud_resource",
                        full_addr,
                        "high",
                        f"Terraform resource '{full_addr}' does not appear in retrieved evidence.",
                    )

            # 6. Structured snake_case config keys in YAML/HCL blocks
            for match in _CONFIG_KEY_RE.finditer(cleaned):
                key_name = match.group(1)
                if not _is_grounded_token(key_name, corpus):
                    _add_finding(
                        "ungrounded_config_key",
                        key_name,
                        "warning",
                        f"Configuration key '{key_name}' does not appear in retrieved evidence.",
                    )

        if action_flagged:
            act.has_ungrounded_identifiers = True

    return findings
