import logging
from fastapi import FastAPI
from app.config import settings
from app.core.exception_handlers import register_exception_handlers
from app.core.logging import configure_logging


logger = logging.getLogger("app.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    logger.info("starting_up", extra={"environment": settings.ENVIRONMENT})
    yield
    logger.info("shutting_down")
    await engine.dispose()  # close all pooled DB connections cleanly
    await close_redis()


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version="0.1.0",
        debug=settings.DEBUG,
        lifespan=lifespan,
        # Hide interactive docs in production to reduce attack surface.
        docs_url="/docs" if settings.ENVIRONMENT != "production" else None,
        redoc_url="/redoc" if settings.ENVIRONMENT != "production" else None,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    # Added after CORS but executes BEFORE it on incoming requests —
    # Starlette applies middleware in reverse-of-registration order,
    # so registering rate-limiting last means it runs first, rejecting
    # over-limit requests before they incur any other middleware cost.
    app.add_middleware(RateLimitMiddleware)

    register_exception_handlers(app)
    app.include_router(api_router, prefix=settings.API_V1_PREFIX)

    @app.get("/health", tags=["Health"])
    async def health_check() -> dict:
        return {"status": "ok", "environment": settings.ENVIRONMENT}

    return app


app = create_app()