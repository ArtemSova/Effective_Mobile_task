"""
Модуль маршрутов HTTP API для системы аутентификации и управления пользователями.

Этот модуль определяет обработчик HTTP запросов на базе BaseHTTPRequestHandler,
который маршрутизирует запросы к соответствующим обработчикам функциональности.

Основные компоненты:
    - RequestHandler: основной класс-обработчик HTTP запросов
    - Маршрутизация POST, DELETE, GET запросов
    - Интеграция с модулями обработки аккаунтов и сервисных функций

Маршруты:
    POST: /register, /login, /profile, /check_access, /logout, /add_role
    DELETE: /delete-account
    GET: /confirm/<token>

Зависимости:
    http.server.BaseHTTPRequestHandler: базовый класс HTTP обработчика
    .account_handlers: обработчики операций с аккаунтами
    .service_handlers: сервисные обработчики (роли, подтверждение email)
"""

from http.server import BaseHTTPRequestHandler

from .account_handlers import register, login, update_profile, logout, delete_account
from .service_handlers import check_access_endpoint, add_role, confirm_email


class RequestHandler(BaseHTTPRequestHandler):
    """
    Обработчик HTTP запросов для системы аутентификации и управления пользователями.

    Обрабатывает следующие эндпоинты:
    POST: /register, /login, /profile, /check_access, /logout, /add_role
    DELETE: /delete-account
    GET: /confirm/<token>

    Атрибуты:
        Унаследованы от BaseHTTPRequestHandler
    """

    def do_POST(self):
        """
        Обрабатывает POST запросы к серверу.

        Маршруты:
            /register - регистрация нового пользователя
            /login - аутентификация пользователя
            /profile - обновление профиля пользователя
            /check_access - проверка прав доступа
            /logout - выход из системы
            /add_role - добавление новой роли (требуются права администратора)

        Ответы:
            404 - если маршрут не найден
        """

        if self.path == '/register':
            register(self)
        elif self.path == '/login':
            login(self)
        elif self.path == '/profile':
            update_profile(self)
        elif self.path == '/check_access':
            check_access_endpoint(self)
        elif self.path == '/logout':
            logout(self)
        elif self.path == '/add_role':
            add_role(self)
        else:
            self.send_response(404)
            self.end_headers()

    def do_DELETE(self):
        """
        Обрабатывает DELETE запросы к серверу.

        Маршруты:
            /delete-account - деактивация аккаунта пользователя

        Ответы:
            404 - если маршрут не найден
        """

        if self.path == '/delete-account':
            delete_account(self)
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        """
        Обрабатывает GET запросы к серверу.

        Маршруты:
            /confirm/<token> - подтверждение email адреса

        Ответы:
            404 - если маршрут не найден
        """

        if self.path.startswith('/confirm/'):
            confirm_email(self)
        else:
            self.send_response(404)
            self.end_headers()
