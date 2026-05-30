from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from pydantic import BaseModel

from config import settings

security = HTTPBearer()


class TokenPayload(BaseModel):
    sub: str          # client_id
    rate_limit: int = 100


def create_token(client_id: str, rate_limit: int = 100) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.jwt_expire_minutes)
    payload = {
        "sub": client_id,
        "rate_limit": rate_limit,
        "exp": expire,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


async def require_auth(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> TokenPayload:
    try:
        data = jwt.decode(
            credentials.credentials,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
        )
        return TokenPayload(sub=data["sub"], rate_limit=data.get("rate_limit", 100))
    except JWTError as exc:
        raise HTTPException(status_code=401, detail="invalid or expired token") from exc
