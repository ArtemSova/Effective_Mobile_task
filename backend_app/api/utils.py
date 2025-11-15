"""
Вспомогательные утилиты для обработки HTTP запросов и ответов.

Этот модуль содержит вспомогательные функции для работы с HTTP протоколом,
которые используются в различных обработчиках API.

Основные функции:
    - send_headers: универсальная отправка HTTP заголовков ответа

Зависимости:
    http.server.BaseHTTPRequestHandler: базовый класс HTTP обработчика
"""

from http.server import BaseHTTPRequestHandler

def send_headers(handler: BaseHTTPRequestHandler, content_type: str):
    """
    Вспомогательный метод для отправки заголовков ответа.

    Args:
        content_type (str): MIME-тип контента
    """

    handler.send_header("Content-Type", content_type)
    handler.end_headers()
