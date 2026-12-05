"""Optional local sign-in backed by a single account in SQLite."""

from __future__ import annotations

import argparse
import os
import secrets
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from hashlib import pbkdf2_hmac
from pathlib import Path
from time import monotonic

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

_COOKIE = "proofpath_session"
_SESSION_SECONDS = 8 * 60 * 60
_PUBLIC = {"/health", "/login", "/api/login", "/static/app.css", "/static/login.js"}
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _hash_password(password: str, salt: bytes) -> bytes:
    return pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000)


def create_local_account(database: Path, username: str, password: str) -> None:
    """Create the account without overwriting an existing login."""
    username = username.strip()
    if not 1 <= len(username) <= 80 or not 12 <= len(password) <= 256:
        raise ValueError("Use a 1–80 character username and a 12–256 character password.")
    salt = secrets.token_bytes(16)
    database.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS local_account ("
            "id INTEGER PRIMARY KEY CHECK (id = 1), username TEXT NOT NULL, "
            "salt BLOB NOT NULL, password_hash BLOB NOT NULL)"
        )
        connection.execute(
            "INSERT INTO local_account VALUES (1, ?, ?, ?)", (username, salt, _hash_password(password, salt))
        )


@dataclass(frozen=True)
class LocalAccount:
    username: str
    salt: bytes
    password_hash: bytes

    @classmethod
    def load(cls, database: Path) -> LocalAccount:
        try:
            with closing(sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)) as connection:
                row = connection.execute(
                    "SELECT username, salt, password_hash FROM local_account WHERE id = 1"
                ).fetchone()
        except sqlite3.Error as exc:
            raise RuntimeError("The local login database could not be opened. Check PROOFPATH_AUTH_DB.") from exc
        if (
            not row
            or not isinstance(row[0], str)
            or not row[0]
            or not isinstance(row[1], bytes)
            or len(row[1]) != 16
            or not isinstance(row[2], bytes)
            or len(row[2]) != 32
        ):
            raise RuntimeError("The local login database does not contain a valid account.")
        return cls(*row)

    def verify(self, username: str, password: str) -> bool:
        correct_password = secrets.compare_digest(_hash_password(password, self.salt), self.password_hash)
        return secrets.compare_digest(username.encode("utf-8"), self.username.encode("utf-8")) and correct_password


class LoginRequest(BaseModel):
    username: str = Field(max_length=80)
    password: str = Field(max_length=256)


def install_local_auth(app: FastAPI, web: Path) -> None:
    db_path = os.environ.get("PROOFPATH_AUTH_DB")
    account = LocalAccount.load(Path(db_path)) if db_path else None
    sessions: dict[str, float] = {}

    def signed_in(request: Request) -> bool:
        expiration = sessions.get(request.cookies.get(_COOKIE, ""))
        return expiration is not None and expiration > monotonic()

    @app.middleware("http")
    async def require_login(request: Request, call_next):
        if account is None:
            return await call_next(request)
        path = request.url.path
        origin = request.headers.get("origin")
        if request.method not in _SAFE_METHODS and origin and origin != str(request.base_url).rstrip("/"):
            return JSONResponse({"detail": "Open ProofPath directly in your browser to make changes."}, status_code=403)
        if path not in _PUBLIC and not signed_in(request):
            if path.startswith("/api/") or request.method not in _SAFE_METHODS:
                response = JSONResponse({"detail": "Sign in to continue."}, status_code=401)
            else:
                response = RedirectResponse("/login", status_code=303)
        else:
            response = await call_next(request)
        if not path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/login", include_in_schema=False)
    def login_page(request: Request):
        if account is None or signed_in(request):
            return RedirectResponse("/", status_code=303)
        return FileResponse(web / "login.html")

    @app.post("/api/login")
    async def login(request: Request, body: LoginRequest):
        if account is None:
            raise HTTPException(404, "Local sign-in is not enabled.")
        if not await run_in_threadpool(account.verify, body.username.strip(), body.password):
            raise HTTPException(401, "The username or password is incorrect. Check both and try again.")
        now = monotonic()
        for token, expires in list(sessions.items()):
            if expires <= now:
                sessions.pop(token, None)
        sessions.pop(request.cookies.get(_COOKIE, ""), None)
        token = secrets.token_urlsafe(32)
        sessions[token] = now + _SESSION_SECONDS
        response = JSONResponse({"ok": True})
        response.set_cookie(
            _COOKIE,
            token,
            max_age=_SESSION_SECONDS,
            httponly=True,
            secure=request.url.scheme == "https",
            samesite="strict",
        )
        return response

    @app.get("/api/auth/session")
    def auth_session():
        return {"enabled": account is not None}

    @app.post("/api/logout")
    async def logout(request: Request):
        sessions.pop(request.cookies.get(_COOKIE, ""), None)
        response = JSONResponse({"ok": True})
        response.delete_cookie(_COOKIE, httponly=True, secure=request.url.scheme == "https", samesite="strict")
        return response


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Create one local ProofPath login in SQLite.")
    parser.add_argument("database", type=Path)
    parser.add_argument("--username", default="t35-reviewer")
    args = parser.parse_args()
    password = secrets.token_urlsafe(16)
    try:
        create_local_account(args.database, args.username, password)
    except sqlite3.IntegrityError:
        parser.error("This database already has an account. Choose another database to create a new login.")
    print(f"Username: {args.username.strip()}\nPassword: {password}")
