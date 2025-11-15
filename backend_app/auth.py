"""
Модуль аутентификации и безопасности

Этот модуль предоставляет функции для работы с паролями и JWT токенами:
- Хеширование и проверка паролей с использованием bcrypt
- Создание и верификация JWT токенов
- Загрузка конфигурации из переменных окружения

Зависимости:
    bcrypt: для безопасного хеширования паролей
    jwt (PyJWT): для работы с JWT токенами
    datetime: для работы с временными метками
    python-dotenv: для загрузки переменных окружения
    os: для доступа к переменным окружения

Безопасность:
    - Пароли хешируются с солью using bcrypt
    - JWT токены имеют срок действия 24 часа
    - Секретный ключ хранится в переменных окружения
"""

import os
from datetime import datetime, timedelta
import bcrypt
import jwt

from dotenv import load_dotenv


load_dotenv()

SECRET_KEY = os.getenv("JWT_SECRET")
if not SECRET_KEY:
    raise RuntimeError("В .env отсутствует JWT_SECRET")

def hash_password(password):
    """
    Хеширует пароль с использованием bcrypt.

    Args:
        password (str): Пароль в чистом виде для хеширования

    Returns:
        str: Хешированный пароль в виде строки

    Процесс:
        1. Генерация случайной соли с помощью bcrypt.gensalt()
        2. Хеширование пароля с солью
        3. Декодирование бинарного результата в строку UTF-8
    """

    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def check_password(password, hashed):
    """
    Проверяет соответствие пароля его хешу.

    Args:
        password (str): Пароль в чистом виде для проверки
        hashed (str): Хешированный пароль для сравнения

    Returns:
        bool: True если пароль совпадает, иначе False

    Процесс:
        1. Кодирование введенного пароля в UTF-8
        2. Кодирование хеша в UTF-8
        3. Сравнение с использованием bcrypt.checkpw()

    Безопасность:
        Функция использует константное время выполнения для предотвращения timing-атак
    """

    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def create_token(user_id):
    """
    Создает JWT токен для пользователя.

    Args:
        user_id (int): ID пользователя для включения в токен

    Returns:
        str: JWT токен в виде строки

    Payload токена:
        user_id (int): Идентификатор пользователя
        exp (datetime): Время истечения токена (текущее время + 24 часа)

    Срок действия:
        Токен действителен в течение 24 часов с момента создания
    """

    payload = {
        "user_id": user_id,
        "exp": datetime.now() + timedelta(hours=24)
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")

def verify_token(token):
    """
    Проверяет валидность JWT токена и извлекает ID пользователя.

    Args:
        token (str): JWT токен для проверки

    Returns:
        int or None: ID пользователя если токен валиден, иначе None

    Обрабатываемые исключения:
        jwt.ExpiredSignatureError: Токен просрочен
        jwt.InvalidTokenError: Невалидный токен (неправильная подпись, некорректный формат)

    Безопасность:
        - Проверяет подпись токена с использованием SECRET_KEY
        - Проверяет срок действия токена
        - Использует алгоритм HS256 для подписи
    """

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return payload["user_id"]
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None
