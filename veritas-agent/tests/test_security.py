from __future__ import annotations

import json
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from veritas.security import (
    issue_execution_permit,
    load_key_material,
    require_private_key,
    resolve_api_principal,
    verify_execution_permit,
)


def make_rsa_pair() -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return private_pem, public_pem


def test_execution_permit_is_scoped_to_action_and_run():
    private_pem, public_pem = make_rsa_pair()
    token = issue_execution_permit(
        private_pem,
        reviewer="sec-lead",
        approval_method="human",
        change_id="CR-101",
        action="rotate-jwt-key",
        risk_level="high",
        run_id="run-123",
        review_comment="Approval rationale",
    )
    claims = verify_execution_permit(
        token,
        public_pem,
        change_id="CR-101",
        action="rotate-jwt-key",
        risk_level="high",
        idempotency_key="run-123:CR-101",
        review_comment="Approval rationale",
    )
    assert claims["sub"] == "sec-lead"
    assert claims["approval_method"] == "human"


@pytest.mark.parametrize(
    ("change_id", "action", "risk_level", "idempotency_key"),
    [
        ("CR-103", "rotate-jwt-key", "high", "run-123:CR-103"),
        ("CR-101", "drop-db-index", "high", "run-123:CR-101"),
        ("CR-101", "rotate-jwt-key", "critical", "run-123:CR-101"),
        ("CR-101", "rotate-jwt-key", "high", "other-run:CR-101"),
    ],
)
def test_execution_permit_rejects_scope_mismatch(
    change_id: str,
    action: str,
    risk_level: str,
    idempotency_key: str,
):
    private_pem, public_pem = make_rsa_pair()
    token = issue_execution_permit(
        private_pem,
        reviewer="sec-lead",
        approval_method="human",
        change_id="CR-101",
        action="rotate-jwt-key",
        risk_level="high",
        run_id="run-123",
        review_comment="Approval rationale",
    )
    with pytest.raises(PermissionError):
        verify_execution_permit(
            token,
            public_pem,
            change_id=change_id,
            action=action,
            risk_level=risk_level,
            idempotency_key=idempotency_key,
            review_comment="Approval rationale",
        )


def test_automatic_permit_is_restricted_to_low_risk():
    private_pem, public_pem = make_rsa_pair()
    with pytest.raises(ValueError):
        issue_execution_permit(
            private_pem,
            reviewer="policy:low-risk",
            approval_method="low_risk_policy",
            change_id="CR-101",
            action="rotate-jwt-key",
            risk_level="high",
            run_id="run-123",
        )
    token = issue_execution_permit(
        private_pem,
        reviewer="policy:low-risk",
        approval_method="low_risk_policy",
        change_id="CR-102",
        action="scale-replicas-3",
        risk_level="low",
        run_id="run-456",
    )
    claims = verify_execution_permit(
        token,
        public_pem,
        change_id="CR-102",
        action="scale-replicas-3",
        risk_level="low",
        idempotency_key="run-456:CR-102",
    )
    assert claims["approval_method"] == "low_risk_policy"


def test_api_bearer_token_maps_to_server_controlled_identity():
    configured = json.dumps({"sec-lead": "x" * 48, "operator": "y" * 48})
    assert resolve_api_principal("x" * 48, configured) == "sec-lead"
    with pytest.raises(PermissionError):
        resolve_api_principal("attacker", configured)
    with pytest.raises(RuntimeError):
        resolve_api_principal("token", "[]")



def test_execution_permit_rejects_invalid_lifetime():
    private_pem, _ = make_rsa_pair()
    for lifetime in (0, 601):
        with pytest.raises(ValueError, match="between 1 and 600"):
            issue_execution_permit(
                private_pem,
                reviewer="sec-lead",
                approval_method="human",
                change_id="CR-101",
                action="rotate-jwt-key",
                risk_level="high",
                run_id="run-expiry",
                lifetime_seconds=lifetime,
            )


def test_signed_reviewer_comment_cannot_be_changed_after_approval():
    private_pem, public_pem = make_rsa_pair()
    token = issue_execution_permit(
        private_pem,
        reviewer="sec-lead",
        approval_method="human",
        change_id="CR-101",
        action="rotate-jwt-key",
        risk_level="high",
        run_id="run-comment",
        review_comment="Approved after reviewing the rollback plan.",
    )
    with pytest.raises(PermissionError, match="scope"):
        verify_execution_permit(
            token,
            public_pem,
            change_id="CR-101",
            action="rotate-jwt-key",
            risk_level="high",
            idempotency_key="run-comment:CR-101",
            review_comment="Approved without a rollback plan.",
        )


def test_private_key_file_requires_restrictive_permissions(tmp_path):
    if os.name == "nt":
        pytest.skip("POSIX file permission bits are not available on Windows.")
    private_pem, _ = make_rsa_pair()
    key_path = tmp_path / "approval-private.pem"
    key_path.write_text(private_pem, encoding="utf-8")
    key_path.chmod(0o644)
    with pytest.raises(RuntimeError, match="permissions"):
        load_key_material("", str(key_path), "VERITAS_APPROVAL_PRIVATE_KEY")
    key_path.chmod(0o600)
    assert require_private_key(
        load_key_material("", str(key_path), "VERITAS_APPROVAL_PRIVATE_KEY"),
        "VERITAS_APPROVAL_PRIVATE_KEY",
    ) == private_pem.strip()
