"""Structured application errors."""

from fastapi import Request
from fastapi.responses import JSONResponse



async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}},
    )

def not_found(message: str = "The requested resource was not found") -> AppError:
    return AppError(404, "not_found", message)

def forbidden(message: str = "You do not have permission to do that") -> AppError:
    return AppError(403, "forbidden", message)

def bad_request(message: str) -> AppError:
    return AppError(400, "bad_request", message)

def unauthorized(message: str = "Sign in is required") -> AppError:
    return AppError(401, "unauthorized", message)
