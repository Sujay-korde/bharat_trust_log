"""COMP-07 FastAPI route modules for Bharat Trust Log (BTL) TB-2 Core Service."""

from btl_core.routes.events_disputes import router as events_disputes_router
from btl_core.routes.health import router as health_router
from btl_core.routes.orgs_keys import router as orgs_keys_router
from btl_core.routes.public_read import router as public_read_router

__all__ = [
    "events_disputes_router",
    "health_router",
    "orgs_keys_router",
    "public_read_router",
]
