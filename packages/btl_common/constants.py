"""Locked demo and cryptographic constants for Bharat Trust Log (BTL).

Single source of truth aligned with ADR-01, ADR-06, ADR-09, ADR-14, and P3-D03/P3-D05.
Do not duplicate or weaken these values across modules.
"""

from typing import Final

# Timing & SLA Parameters (ADR-06, ADR-09, ADR-14)
CHECKPOINT_INTERVAL_SEC: Final[int] = 5
INCLUSION_DEADLINE_SEC: Final[int] = 60
BACKDATING_WINDOW_HOURS: Final[int] = 24
WITNESS_CLOCK_SKEW_SEC: Final[int] = 300
STALE_CHECKPOINT_HOURS: Final[int] = 24
QUEUE_AGE_ALERT_SEC: Final[int] = 30

# Hostile Input Limits (P3-D03, NF07, T12)
MAX_PAYLOAD_BYTES: Final[int] = 16384
MAX_JSON_DEPTH: Final[int] = 6
MAX_STRING_LEN: Final[int] = 256

# Cryptographic Commitment Constants (P3-D03 §2, P3-D05 §1)
COMMITMENT_DOMAIN_TAG: Final[bytes] = b"BTL:v1"
NONCE_BYTE_LEN: Final[int] = 32
ED25519_PUBLIC_KEY_LEN: Final[int] = 32
ED25519_SIGNATURE_LEN: Final[int] = 64

# Canonical Schema Metadata
SCHEMA_VERSION: Final[str] = "1.0"
CLOUDEVENTS_SPEC_VERSION: Final[str] = "1.0"
CLOUDEVENTS_CONTENT_TYPE: Final[str] = "application/json"
JSON_SCHEMA_DRAFT: Final[str] = "https://json-schema.org/draft/2020-12/schema"
