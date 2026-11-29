from __future__ import annotations

import re

COMMAND_SQL = {
    "register_client": (
        "SELECT identity.register_client(:tenant_id, :caller_id, :client_id, "
        "CAST(:scopes AS text[]), :scope_digest, :operation_id, :evidence_digest)"
    ),
    "register_issuer_scope": (
        "SELECT identity.register_issuer_scope(:tenant_id, :caller_id, :issuer, "
        "CAST(:scopes AS text[]), :scope_digest, :not_before, :not_after, "
        ":operation_id, :evidence_digest)"
    ),
    "rotate_issuer_scope": (
        "SELECT identity.rotate_issuer_scope(:tenant_id, :caller_id, :issuer, "
        "CAST(:scopes AS text[]), :scope_digest, :not_before, :not_after, "
        ":operation_id, :evidence_digest)"
    ),
    "register_signing_key": (
        "SELECT identity.register_signing_key(:tenant_id, :caller_id, :issuer, "
        ":key_id, :public_key, :key_fingerprint, 'EdDSA', "
        "CAST(:allowed_client_ids AS text[]), CAST(:allowed_audiences AS text[]), "
        "CAST(:allowed_workspaces AS text[]), "
        "CAST(:allowed_end_user_issuers AS text[]), "
        "CAST(:allowed_agent_ids AS text[]), CAST(:allowed_agent_scopes AS text[]), "
        "CAST(:allowed_session_issuers AS text[]), :session_mode, :not_before, "
        ":not_after, :operation_id, :evidence_digest)"
    ),
    "retire_signing_key": (
        "SELECT identity.retire_signing_key(:tenant_id, :caller_id, :issuer, "
        ":key_id, :operation_id, :evidence_digest)"
    ),
    "register_session": (
        "SELECT identity.register_session(:tenant_id, :caller_id, :session_issuer, "
        ":session_id, :session_epoch, :client_id, :signing_key_issuer, "
        ":signing_key_id, :not_before, :not_after, :operation_id, :evidence_digest)"
    ),
    "rotate_session": (
        "SELECT identity.rotate_session(:tenant_id, :caller_id, :session_issuer, "
        ":session_id, :session_epoch, :client_id, :signing_key_issuer, "
        ":signing_key_id, :not_before, :not_after, :operation_id, :evidence_digest)"
    ),
    "register_delegation": (
        "SELECT identity.register_delegation(:tenant_id, :caller_id, :grant_ref, "
        ":issuer, :subject, :audience, :client_id, CAST(:scopes AS text[]), "
        ":scope_digest, :delegation_key_issuer, :delegation_key_id, "
        ":delegation_key_fingerprint, :expires_at, :operation_id, :evidence_digest)"
    ),
    "rotate_delegation_key": (
        "SELECT identity.rotate_delegation_key(:tenant_id, :caller_id, :grant_ref, "
        ":delegation_key_issuer, :delegation_key_id, "
        ":delegation_key_fingerprint, :operation_id, :evidence_digest)"
    ),
    "revoke_identity_fact": (
        "SELECT identity.revoke_identity_fact(:tenant_id, :caller_id, :subject_kind, "
        ":subject_issuer, :subject_id, :reason_code, :operation_id, :evidence_digest)"
    ),
}


def command_parameters(function: str) -> frozenset[str]:
    return frozenset(re.findall(r":([a-z_]+)", COMMAND_SQL[function]))
