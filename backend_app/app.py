"""
Основной модуль запуска HTTP сервера приложения

Этот модуль является точкой входа для запуска сервера аутентификации и управления пользователями.
Сервер обрабатывает HTTP запросы для регистрации, аутентификации, управления профилями
и проверки прав доступа через систему ролей.

Архитектура:
    - HTTP сервер на базе стандартной библиотеки http.server
    - Обработчик запросов из модуля api.routes
    - PostgreSQL база данных с SQLAlchemy ORM
    - JWT аутентификация
    - Ролевая модель доступа

Зависимости:
    http.server: HTTPServer для запуска HTTP сервера
    api.routes: RequestHandler для обработки HTTP запросов

Конфигурация:
    HOST (str): Хост для запуска сервера (по умолчанию 'localhost')
    PORT (int): Порт для запуска сервера (по умолчанию 8000)
"""

from http.server import HTTPServer
from api.routes import RequestHandler

if __name__ == '__main__':
    HOST='localhost'
    PORT=8000

    from init_db import init_db
    init_db()
    server = HTTPServer((HOST, PORT), RequestHandler)
    print(f"Сервер запущен на http://{HOST}:{PORT}")
    server.serve_forever()
