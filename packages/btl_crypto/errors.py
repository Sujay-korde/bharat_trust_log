"""Typed, redacted error hierarchy for the BTL cryptographic core.

Error messages are intentionally static/generic and never echo private keys,
nonces N, HMAC secrets, tokens, or raw sensitive inputs (NF05).
"""

from typing import Final


class CryptoError(ValueError):
    """Base error for pure cryptographic primitive and verification failures."""

    def __init__(self, code: str, message: str, http_status: int = 400) -> None:
        super().__init__(message)
        self.code: Final[str] = code
        self.message: Final[str] = message
        self.http_status: Final[int] = http_status

    def to_error_body(self) -> dict[str, str]:
        """Return a redacted deterministic JSON error body."""
        return {"code": self.code, "message": self.message}


class CanonicalizationError(CryptoError):
    """Raised when RFC 8785 JCS canonicalization rejects an input value (HTTP 400)."""

    def __init__(
        self,
        code: str = "CANONICALIZATION_ERROR",
        message: str = "Value cannot be canonicalized under RFC 8785 JCS rules.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=400)


class SignatureVerificationError(CryptoError):
    """Raised when an Ed25519 signature or key binding fails verification (HTTP 401)."""

    def __init__(
        self,
        code: str = "SIGNATURE_VERIFICATION_FAILED",
        message: str = "Ed25519 signature verification failed.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=401)


class CommitmentError(CryptoError):
    """Raised on invalid commitment/nonce/uniqueness-tag inputs (HTTP 422)."""

    def __init__(
        self,
        code: str = "COMMITMENT_ERROR",
        message: str = "Invalid commitment or nonce input.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=422)


class MerkleProofError(CryptoError):
    """Raised on invalid RFC 9162 Merkle tree parameters (HTTP 400)."""

    def __init__(
        self,
        code: str = "MERKLE_PROOF_ERROR",
        message: str = "Invalid Merkle tree or proof parameter.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=400)


class CosignatureError(CryptoError):
    """Raised on invalid C2SP tlog-cosignature v1.1.0 formatting or checks (HTTP 422)."""

    def __init__(
        self,
        code: str = "COSIGNATURE_INVALID",
        message: str = "C2SP witness cosignature validation failed.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=422)


class DataIntegrityProofError(CryptoError):
    """Raised on invalid W3C DataIntegrityProof / eddsa-jcs-2022 structures (HTTP 422)."""

    def __init__(
        self,
        code: str = "DATA_INTEGRITY_PROOF_INVALID",
        message: str = "W3C DataIntegrityProof validation failed.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=422)


class ProofBundleError(CryptoError):
    """Raised when assembling or validating a DM-12 portable proof bundle fails closed."""

    def __init__(
        self,
        code: str = "PROOF_BUNDLE_INCOMPLETE",
        message: str = "Proof bundle is incomplete or failed verification.",
    ) -> None:
        super().__init__(code=code, message=message, http_status=422)
