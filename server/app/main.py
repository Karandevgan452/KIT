from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.db import db
from app.routes.repository import router as repository_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Establish connection with Neon DB on startup
    await db.connect()
    yield
    # Safely close connection on shutdown
    await db.disconnect()

app = FastAPI(
    title="Kit Main Application Service",
    description="Core repository management and Git operations microservice for Kit",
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
app.include_router(repository_router)

@app.get("/health", tags=["system"])
async def health_check():
    """Simple status check route."""
    return {"status": "healthy", "service": "main-app-service"}
