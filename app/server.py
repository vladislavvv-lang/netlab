"""Точка сборки: здесь, и только здесь, соединяются настройки, база и веб-интерфейс.

Запуск: uvicorn app.server:app --host 0.0.0.0 --port 8000
"""
import logging

from .api import create_app
from .db import connect
from .repository import MssqlRepository
from .settings import Settings

settings = Settings.from_env()
if not settings.api_key:
    logging.getLogger("app").warning("API_KEY не задан: изменения стенда через API и веб-панель запрещены")
app = create_app(lambda: MssqlRepository(connect(settings, retries=3)), tz_name=settings.timezone,
                 api_key=settings.api_key)
