
import os
import time
import json
import hmac
import hashlib
from decimal import Decimal
from urllib.parse import parse_qsl

import asyncpg
from aiohttp import web

BOT_TOKEN = os.getenv("BOT_TOKEN", "")
DATABASE_URL = os.getenv("DATABASE_URL", "")
WEBAPP_ORIGIN = os.getenv(
    "WEBAPP_ORIGIN",
    "https://3369f01b.guess2earn-dashboard.pages.dev"
).rstrip("/")

PORT = int(os.getenv("PORT", "10000"))
POINTS_PER_PESO = int(os.getenv("POINTS_PER_PESO", "40"))
MIN_WITHDRAW_PHP = Decimal(os.getenv("MIN_WITHDRAW_PHP", "300"))

TIER_CONFIG = {
    1: {"name": "Free", "captcha_limit": 25, "daily_bonus": 100, "price_php": 0},
    2: {"name": "Silver", "captcha_limit": 50, "daily_bonus": 200, "price_php": 99},
    3: {"name": "Gold", "captcha_limit": 100, "daily_bonus": 300, "price_php": 199},
}

pool = None


def php_value(points):
    return (
        Decimal(points) / Decimal(POINTS_PER_PESO)
    ).quantize(Decimal("0.01"))


def validate_telegram_init_data(init_data):
    if not BOT_TOKEN:
        raise web.HTTPInternalServerError(text="BOT_TOKEN is not configured")

    if not init_data or len(init_data) > 8192:
        raise web.HTTPUnauthorized(text="Missing or invalid Telegram initData")

    try:
        pairs = dict(parse_qsl(
            init_data,
            keep_blank_values=True,
            strict_parsing=True
        ))

        received_hash = pairs.pop("hash", None)

        if not received_hash:
            raise ValueError("Missing hash")

        auth_date = int(pairs.get("auth_date", "0"))
        now = int(time.time())

        if auth_date <= 0 or now - auth_date > 86400 or auth_date > now + 60:
            raise ValueError("Expired authentication")

        data_check_string = "\n".join(
            f"{key}={value}"
            for key, value in sorted(pairs.items())
        )

        secret_key = hmac.new(
            b"WebAppData",
            BOT_TOKEN.encode(),
            hashlib.sha256
        ).digest()

        calculated_hash = hmac.new(
            secret_key,
            data_check_string.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(calculated_hash, received_hash):
            raise ValueError("Hash mismatch")

        user = json.loads(pairs["user"])
        return int(user["id"]), user

    except Exception:
        raise web.HTTPUnauthorized(text="Telegram authentication failed")


def cors_allowed(origin):
    return origin == WEBAPP_ORIGIN


@web.middleware
async def cors_middleware(request, handler):
    origin = request.headers.get("Origin", "")

    if request.method == "OPTIONS":
        if not cors_allowed(origin):
            raise web.HTTPForbidden(text="Origin not allowed")

        response = web.Response(status=204)
    else:
        if origin and not cors_allowed(origin):
            raise web.HTTPForbidden(text="Origin not allowed")

        response = await handler(request)

    if cors_allowed(origin):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
        response.headers["Vary"] = "Origin"

    return response


async def health(request):
    return web.json_response({
        "status": "online",
        "service": "Guess2Earn API",
        "version": "1.0"
    })


async def api_me(request):
    try:
        body = await request.json()
    except Exception:
        raise web.HTTPBadRequest(text="Expected JSON body")

    user_id, tg_user = validate_telegram_init_data(
        body.get("initData", "")
    )

    db = request.app["pool"]

    async with db.acquire() as connection:
        row = await connection.fetchrow(
            """
            SELECT balance, solved_count, referrals, tier,
                   captcha_day, captcha_today, is_banned
            FROM users
            WHERE user_id = $1
            """,
            user_id
        )

        today = await connection.fetchval("SELECT CURRENT_DATE")

    if not row:
        raise web.HTTPForbidden(text="Please start the Telegram bot first")

    if row["is_banned"]:
        raise web.HTTPForbidden(text="Account restricted")

    tier = int(row["tier"] or 1)
    config = TIER_CONFIG.get(tier, TIER_CONFIG[1])

    used = (
        int(row["captcha_today"] or 0)
        if row["captcha_day"] == today
        else 0
    )

    balance = int(row["balance"])

    return web.json_response({
        "user": {
            "id": user_id,
            "first_name": tg_user.get("first_name", ""),
            "username": tg_user.get("username", "")
        },
        "balance_points": balance,
        "balance_php": str(php_value(balance)),
        "tier": tier,
        "tier_name": config["name"],
        "tier_price_php": config["price_php"],
        "captcha_limit": config["captcha_limit"],
        "captcha_used": used,
        "captcha_remaining": max(0, config["captcha_limit"] - used),
        "daily_bonus": config["daily_bonus"],
        "solved_count": int(row["solved_count"]),
        "referrals": int(row["referrals"]),
        "minimum_withdraw_php": str(MIN_WITHDRAW_PHP),
        "points_per_peso": POINTS_PER_PESO
    })


async def startup(app):
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL environment variable is missing")

    app["pool"] = await asyncpg.create_pool(
        DATABASE_URL,
        min_size=1,
        max_size=5,
        ssl="require"
    )
    print("Guess2Earn database connected")


async def cleanup(app):
    await app["pool"].close()


def create_app():
    app = web.Application(
        middlewares=[cors_middleware],
        client_max_size=16384
    )

    app.router.add_get("/health", health)
    app.router.add_post("/api/me", api_me)
    app.router.add_options("/api/me", lambda request: web.Response(status=204))

    app.on_startup.append(startup)
    app.on_cleanup.append(cleanup)

    return app


if __name__ == "__main__":
    web.run_app(
        create_app(),
        host="0.0.0.0",
        port=PORT
    )

