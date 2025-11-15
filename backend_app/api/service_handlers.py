"""
Модуль обработчиков для управления ролями и контроля доступа

Этот модуль содержит функции-обработчики для операций с ролями и проверки прав доступа:
- Добавление новых ролей в систему
- Проверка наличия требуемых ролей у пользователя
- Подтверждение email адресов пользователей

Все обработчики предназначены для использования в контексте BaseHTTPRequestHandler
и используют инъекцию зависимостей через параметр `self`.

Основные функции:
    add_role: Добавление новой роли (требуются права администратора)
    check_access_endpoint: Проверка ролевого доступа пользователя
    confirm_email: Подтверждение email адреса через токен

Зависимости:
    json: Парсинг и сериализация JSON данных
    sqlalchemy.orm: Работа с сессиями базы данных
    models: Модели User, Role
    db: Генератор сессий БД
    auth: Функции верификации токенов
    roles: Функция проверки ролевого доступа
    .middleware: Верификация токенов из заголовков
    .utils: Вспомогательные функции для отправки заголовков
"""

import json
import logging

import sqlalchemy
from sqlalchemy.orm import Session

from models import User, Role
from db import get_db
from auth import verify_token
from roles import roles_check
from .middleware import verify_token_from_header
from .utils import send_headers


def add_role(self):
    """
    Добавление новой роли в систему.

    Требуется:
        JWT токен в заголовке Authorization: Bearer <token>
        Права администратора

    Тело запроса (JSON):
        role_name (str, required): Название новой роли

    Ответы:
        201 - роль успешно добавлена
        400 - неверный JSON, роль уже существует
        401 - неавторизованный доступ
        403 - недостаточно прав
    """

    # 1. Проверка токена и прав администратора
    user_id = verify_token_from_header(self.headers)
    if not user_id:
        self.send_response(401)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"error": "Неавторизован"}).encode('utf-8'))
        return

    # Проверка, является ли пользователь администратором
    db: Session = next(get_db())
    try:
        is_admin = roles_check(db, user_id, ["admin"])
        if not is_admin:
            self.send_response(403)
            send_headers(self, "application/json")
            self.wfile.write(json.dumps({"error": "Нет прав"}).encode('utf-8'))
            return
    finally:
        db.close()

    # 2. Чтение тела запроса
    content_length = int(self.headers['Content-Length'])
    post_data = self.rfile.read(content_length)
    try:
        data = json.loads(post_data.decode('utf-8'))
    except json.JSONDecodeError:
        self.send_response(400)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"error": "Неверный JSON"}).encode('utf-8'))
        return

    role_name = data.get("role_name")
    if not role_name:
        self.send_response(400)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"error": "role_name обязателен"}).encode('utf-8'))
        return

    # 3. Добавление роли в БД
    db: Session = next(get_db())

    try:
        existing_role = db.query(Role).filter(Role.name == role_name).first()
        if existing_role:
            self.send_response(400)
            send_headers(self, "application/json")
            self.wfile.write(json.dumps({"error": "Роль уже существует"}).encode('utf-8'))
            return

        new_role = Role(name=role_name)
        db.add(new_role)
        db.commit()

        self.send_response(201)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"message": f"Роль {role_name} добавлена"}).encode('utf-8'))
    finally:
        db.close()


def check_access_endpoint(self):
    """
    Проверка наличия требуемых ролей у пользователя.

    Требуется:
        JWT токен в заголовке Authorization: Bearer <token>

    Тело запроса (JSON):
        required_roles (list, required): Список требуемых ролей

    Ответы:
        200 - доступ разрешен/запрещен (в теле ответа allowed: true/false)
        400 - неверный JSON, required_roles не является списком
        401 - неавторизованный доступ
        403 - доступ запрещен
    """

    user_id = verify_token_from_header(self.headers)
    if not user_id:
        self.send_response(401)
        self.end_headers()
        return

    content_length = int(self.headers['Content-Length'])
    post_data = self.rfile.read(content_length)
    try:
        data = json.loads(post_data.decode('utf-8'))
    except json.JSONDecodeError:
        self.send_response(400)
        self.end_headers()
        self.wfile.write(json.dumps({"error": "Неверный JSON"}).encode('utf-8'))
        return

    required_roles = data.get("required_roles", [])
    if not isinstance(required_roles, list):
        self.send_response(400)
        self.end_headers()
        self.wfile.write(json.dumps({"error": "required_roles должен быть списком"}).encode('utf-8'))
        return

    db: Session = next(get_db())
    try:
        allowed = roles_check(db, user_id, required_roles)
        self.send_response(200 if allowed else 403)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"allowed": allowed}).encode('utf-8'))
    finally:
        db.close()


def confirm_email(self):
    """
    Подтверждение email адреса пользователя по токену из ссылки.

    Args:
        self: Экземпляр BaseHTTPRequestHandler

    Процесс:
        1. Извлечение токена из пути URL
        2. Декодирование токена и получение user_id
        3. Поиск пользователя в БД по user_id
        4. Активация пользователя (is_active = True)
        5. Сохранение изменений в БД

    Ответы:
        200 - email успешно подтверждён
        400 - неверная ссылка или токен
        404 - пользователь не найден
        500 - внутренняя ошибка сервера
    """
    path_parts = self.path.split('/')
    # Проверяем, достаточно ли частей и что сам токен (последняя часть) не пуст
    if len(path_parts) < 3 or not path_parts[2]: # <-- Изменение: проверяем, что path_parts[2] не пуст
        self.send_response(400)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"error": "Неверная ссылка подтверждения."}).encode('utf-8'))
        return

    token = path_parts[2] # <-- Теперь токен гарантированно не пуст
    user_id = verify_token(token)
    if not user_id:
        self.send_response(400)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"error": "Неверный или просроченный токен."}).encode('utf-8'))
        return

    db = next(get_db())
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            self.send_response(404)
            send_headers(self, "application/json")
            self.wfile.write(json.dumps({"error": "Пользователь не найден."}).encode('utf-8'))
            return

        user.is_active = True
        db.commit()


        self.send_response(200)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"message": "Email подтверждён!"}).encode('utf-8'))

    except (sqlalchemy.exc.SQLAlchemyError, sqlalchemy.exc.DBAPIError) as e:
        db.rollback()
        logging.error("Ошибка базы данных при подтверждении email: %s", e)
        self.send_response(500)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"error": "Внутренняя ошибка сервера."}).encode('utf-8'))

    except Exception as e:    # pylint: disable=broad-exception-caught
        logging.critical("Непредвиденная ошибка при подтверждении email: %s", e)
        self.send_response(500)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"error": "Внутренняя ошибка сервера."}).encode('utf-8'))

    finally:
        db.close()
