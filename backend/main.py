from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api import (
    access,
    admin,
    agent,
    applications,
    auth,
    devices,
    enforce,
    events,
    health,
    intelligence,
    mfa,
    onboarding,
    organization,
    risk,
    simulation,
    signup,
    account_links,
    subscriptions,
    telemetry,
    users,
)
from backend.config import APP_ENV, AUTO_SEED, DEMO_MODE, IS_PRODUCTION, SENTRY_DSN, get_allowed_origins
from backend.database import init_db

logger = logging.getLogger("uvicorn.error")

if SENTRY_DSN:
    import sentry_sdk

    sentry_sdk.init(dsn=SENTRY_DSN, environment=APP_ENV, traces_sample_rate=0.1, send_default_pii=False)


def _auto_seed_if_needed() -> None:
    if not AUTO_SEED:
        return
    try:
        from backend import models
        from backend.data.seed import seed
        from backend.database import SessionLocal

        with SessionLocal() as db:
            user_count = db.query(models.User).count()
            telemetry_count = db.query(models.Telemetry).count()
            if user_count == 0 or telemetry_count == 0:
                logger.info("Seeding initial demo data and baseline telemetry...")
                seed()
                logger.info("Demo data seed completed successfully.")
    except Exception as exc:
        logger.warning("Auto-seed check encountered an issue: %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    if not IS_PRODUCTION:
        init_db()  # production schema is managed by Alembic: `alembic upgrade head`
    _auto_seed_if_needed()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="CloudSentinel Backend",
        description="Backend foundation for the CloudSentinel Adaptive Zero Trust control plane.",
        version="1.1.0",
        lifespan=lifespan,
    )

    origins = get_allowed_origins()
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_origin_regex=None if IS_PRODUCTION else r"^https?://.*",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Cloud hosting health check and root endpoints
    @app.get("/", tags=["root"])
    def root():
        return {
            "service": "CloudSentinel Adaptive Zero Trust Control Plane",
            "status": "online",
            "version": "1.1.0",
            "health": "/api/health",
            "docs": "/docs",
        }

    @app.get("/health", tags=["health"])
    def health_alias():
        return {"status": "healthy", "service": "cloudsentinel-backend"}

    if DEMO_MODE:
        from fastapi import Depends

        from backend.auth.auth import require_roles

        @app.post("/api/seed", tags=["admin"])
        def manual_seed(_admin=Depends(require_roles("admin"))):
            from backend.data.seed import seed

            seed()
            return {"status": "ok", "message": "Demo data seeded successfully"}

    app.include_router(health.router, prefix="/api")
    app.include_router(auth.router, prefix="/api")
    app.include_router(subscriptions.router, prefix="/api")
    app.include_router(account_links.router, prefix="/api")
    app.include_router(signup.router, prefix="/api")
    app.include_router(mfa.router, prefix="/api")
    app.include_router(onboarding.router, prefix="/api")
    app.include_router(organization.router, prefix="/api")
    app.include_router(admin.router, prefix="/api")
    app.include_router(users.router, prefix="/api")
    app.include_router(intelligence.router, prefix="/api")
    app.include_router(enforce.router, prefix="/api")
    app.include_router(agent.router, prefix="/api")
    app.include_router(devices.router, prefix="/api")
    app.include_router(applications.router, prefix="/api")
    app.include_router(events.router, prefix="/api")
    app.include_router(telemetry.router, prefix="/api")
    app.include_router(risk.router, prefix="/api")
    app.include_router(access.router, prefix="/api")
    app.include_router(simulation.router, prefix="/api")

    return app


app = create_app()
