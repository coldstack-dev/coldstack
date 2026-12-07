"""Context.dev connector for ColdMemory: native PKCE OAuth, Find Me dual-harvest, and the Living ColdMemory monitor poller (pure stdlib)."""

from .api import (
    ContextApiClient,
    ContextApiError,
    ZdrOcrConflictError,
)
from .find_me import (
    FindMeHarvester,
    HarvestItem,
    HarvestSummary,
    eligible_voice_document_kwargs,
)
from .living_memory import (
    LivingMemoryPoller,
    RevisionResult,
)
from .oauth import (
    AUTHORIZE_URL,
    DEFAULT_SCOPES,
    DEFAULT_TOKEN_PATH,
    REVOKE_URL,
    TOKEN_URL,
    AuthMode,
    ContextAuthError,
    ContextAuthManager,
    OAuthTokenRecord,
    pkce_challenge,
    pkce_pair,
)
from .security import (
    SecurityError,
    atomic_write_bytes,
    atomic_write_text,
    safe_slug,
    scrub_secret,
    validate_endpoint_url,
    validate_public_url,
)

__all__ = [
    "AUTHORIZE_URL",
    "AuthMode",
    "ContextApiClient",
    "ContextApiError",
    "ContextAuthError",
    "ContextAuthManager",
    "DEFAULT_SCOPES",
    "DEFAULT_TOKEN_PATH",
    "FindMeHarvester",
    "HarvestItem",
    "HarvestSummary",
    "LivingMemoryPoller",
    "OAuthTokenRecord",
    "REVOKE_URL",
    "RevisionResult",
    "SecurityError",
    "TOKEN_URL",
    "ZdrOcrConflictError",
    "atomic_write_bytes",
    "atomic_write_text",
    "eligible_voice_document_kwargs",
    "pkce_challenge",
    "pkce_pair",
    "safe_slug",
    "scrub_secret",
    "validate_endpoint_url",
    "validate_public_url",
]
