def create_bus() -> EventBus:
    if settings.event_bus == "redis":
        try:
            import redis as redis_lib

            client = redis_lib.Redis.from_url(settings.redis_url, socket_timeout=1)
            client.ping()
            client.close()
            logger.info("Event bus: Redis at %s", settings.redis_url)
            return RedisBus(settings.redis_url)
        except Exception:
            logger.warning(
                "Redis is not reachable. Falling back to the in memory event bus.",
                exc_info=True,
            )
    logger.info("Event bus: in memory")
    return MemoryBus()
