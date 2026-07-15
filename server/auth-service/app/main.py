from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.db import db
from app.routes.auth import router as auth_router
from app.routes.org import router as org_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Establish connection with Neon DB on startup
    await db.connect()
    yield
    # Safely close connection on shutdown
    await db.disconnect()

app = FastAPI(
    title="Kit Auth Service",
    description="Authentication and Identity microservice for Kit platform",
    version="1.0.0",
    lifespan=lifespan
)

# Standard middleware configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include sub-routers
app.include_router(auth_router)
app.include_router(org_router)

@app.get("/health", tags=["system"])
async def health_check():
    """Simple status check route."""
    return {"status": "healthy", "service": "auth-service"}
