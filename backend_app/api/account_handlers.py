"""
Модуль обработчиков запросов аутентификации и управления пользователями

Этот модуль содержит функции-обработчики для HTTP запросов, связанных с:
- Регистрацией и аутентификацией пользователей
- Управлением профилями и аккаунтами
- Работой с сессиями и токенами

Все обработчики предназначены для использования в контексте BaseHTTPRequestHandler
и используют инъекцию зависимостей через параметр `self`.

Основные функции:
    register: Регистрация нового пользователя
    login: Аутентификация пользователя
    update_profile: Обновление данных профиля
    delete_account: Деактивация аккаунта
    logout: Выход из системы

Зависимости:
    json: Парсинг и сериализация JSON
    logging: Логирование операций
    sqlalchemy.orm: Работа с сессиями БД
    models: Модели User, Role, UserRole
    db: Генератор сессий БД
    auth: Функции работы с паролями и JWT токенами
    email_service: Отправка email подтверждения
    .middleware: Промежуточное ПО для верификации токенов
    .utils: Вспомогательные функции
"""

import json
import logging
from sqlalchemy.orm import Session

from models import User, Role, UserRole
from db import get_db
from auth import hash_password, check_password, create_token
from email_service import send_confirmation_email
from .middleware import verify_token_from_header
from .utils import send_headers


def register(self):
    """
    Регистрация нового пользователя.

    Процесс:
        1. Проверка валидности JSON
        2. Проверка совпадения паролей
        3. Проверка уникальности email
        4. Хеширование пароля
        5. Создание пользователя с is_active=False
        6. Назначение роли 'guest'
        7. Генерация токена подтверждения
        8. Отправка email подтверждения

    Тело запроса (JSON):
        first_name (str, optional): Имя
        last_name (str, optional): Фамилия
        patronymic (str, optional): Отчество
        email (str, required): Email адрес
        password (str, required): Пароль
        confirm_password (str, required): Подтверждение пароля

    Ответы:
        201 - успешная регистрация
        400 - неверный JSON, пароли не совпадают, email уже используется
    """

    content_length = int(self.headers['Content-Length'])
    post_data = self.rfile.read(content_length)
    try:
        data = json.loads(post_data.decode('utf-8'))
    except json.JSONDecodeError:
        self.send_response(400)
        self.end_headers()
        self.wfile.write(json.dumps({"error": "Неверный JSON"}).encode('utf-8'))
        return

    if data['password'] != data['confirm_password']:
        self.send_response(400)
        self.end_headers()
        self.wfile.write(json.dumps({"error": "Пароли не совпадают"}).encode('utf-8'))
        return

    db: Session = next(get_db())
    try:
        existing_user = db.query(User).filter(User.email == data['email']).first()
        if existing_user:
            self.send_response(400)
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Email уже используется"}).encode('utf-8'))
            return

        hashed = hash_password(data['password'])
        user = User(
            first_name=data.get('first_name'),
            last_name=data.get('last_name'),
            patronymic=data.get('patronymic'),
            email=data['email'],
            password_hash=hashed,
        )
        db.add(user)
        db.commit()
        db.refresh(user)

        # Назначение роли guest (по-умолчанию)
        guest_role = db.query(Role).filter(Role.name == 'guest').first()
        if guest_role:
            user_role = UserRole(user_id=user.id, role_id=guest_role.id, is_active=True)
            db.add(user_role)
            db.commit()

        token = create_token(user.id)
        logging.info("Токен для %s получен", user.email)

        logging.info("Вызов send_confirmation_email...")
        send_confirmation_email(data['email'], token)
        logging.info("После вызова send_confirmation_email")

        self.send_response(201)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"message": "Регистрация успешна. Проверьте email."}).encode('utf-8'))
    finally:
        db.close()


def login(self):
    """
    Аутентификация пользователя.

    Процесс:
        1. Проверка валидности JSON
        2. Поиск активного пользователя по email
        3. Проверка пароля
        4. Генерация JWT токена

    Тело запроса (JSON):
        email (str, required): Email адрес
        password (str, required): Пароль

    Ответы:
        200 - успешный вход, возвращает JWT токен
        400 - неверный JSON
        401 - неверный email или пароль
    """

    content_length = int(self.headers['Content-Length'])
    post_data = self.rfile.read(content_length)
    try:
        data = json.loads(post_data.decode('utf-8'))
    except json.JSONDecodeError:
        self.send_response(400)
        self.end_headers()
        self.wfile.write(json.dumps({"error": "Неверный JSON"}).encode('utf-8'))
        return

    db: Session = next(get_db())
    try:
        user = db.query(User).filter(
            User.email == data['email'],
            User.is_active
        ).first()

        if user and check_password(data['password'], user.password_hash):
            token = create_token(user.id)
            self.send_response(200)
            send_headers(self, "application/json")
            self.wfile.write(json.dumps({"token": token}).encode('utf-8'))
        else:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Неверный email или пароль"}).encode('utf-8'))
    finally:
        db.close()


def update_profile(self):
    """
    Обновление профиля пользователя.

    Требуется:
        JWT токен в заголовке Authorization: Bearer <token>

    Тело запроса (JSON):
        first_name (str, optional): Имя
        last_name (str, optional): Фамилия
        patronymic (str, optional): Отчество

    Ответы:
        200 - профиль успешно обновлен
        400 - неверный JSON
        401 - неавторизованный доступ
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

    db: Session = next(get_db())
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if user:
            user.first_name = data.get('first_name', user.first_name)
            user.last_name = data.get('last_name', user.last_name)
            user.patronymic = data.get('patronymic', user.patronymic)
            db.commit()

        self.send_response(200)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"message": "Профиль обновлён"}).encode('utf-8'))
    finally:
        db.close()


def delete_account(self):
    """
    Деактивация аккаунта пользователя.

    Требуется:
        JWT токен в заголовке Authorization: Bearer <token>

    Процесс:
        Устанавливает is_active=False для пользователя

    Ответы:
        200 - аккаунт успешно деактивирован
        401 - неавторизованный доступ
    """

    user_id = verify_token_from_header(self.headers)
    if not user_id:
        self.send_response(401)
        self.end_headers()
        return

    db: Session = next(get_db())
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if user:
            user.is_active = False
            db.commit()

        self.send_response(200)
        send_headers(self, "application/json")
        self.wfile.write(json.dumps({"message": "Аккаунт удалён"}).encode('utf-8'))
    finally:
        db.close()


def logout(self):
    """
    Выход из системы.

    Примечание:
        В реальной системе требуется инвалидация токена

    Ответы:
        200 - успешный выход
    """

    self.send_response(200)
    send_headers(self, "application/json")
    self.wfile.write(json.dumps({"message": "Вы вышли"}).encode('utf-8'))
