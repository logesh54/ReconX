"""FastAPI dependencies."""

from __future__ import annotations

from collections.abc import Iterator

from fastapi import Request
from sqlalchemy.orm import Session


def get_db(request: Request) -> Iterator[Session]:
    sf = request.app.state.session_factory
    db = sf()
    try:
        yield db
    finally:
        db.close()


def get_orchestrator(request: Request):
    return request.app.state.orchestrator
