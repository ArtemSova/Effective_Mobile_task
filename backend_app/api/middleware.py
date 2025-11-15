"""
Middleware для аутентификации и авторизации HTTP запросов.

Этот модуль предоставляет промежуточное программное обеспечение (middleware)
для обработки JWT токенов в HTTP заголовках и верификации прав доступа.

Основные функции:
    - verify_token_from_header: извлечение и валидация JWT токена из заголовков

Используемые библиотеки:
    logging: для логирования операций аутентификации
    jwt: для работы с JSON Web Tokens

Зависимости:
    auth.verify_token: функция верификации токенов из модуля аутентификации
"""

import logging
import jwt

from auth import verify_token


def verify_token_from_header(headers):
    """
    Извлечение и верификация JWT токена из заголовка Authorization.

    Returns:
        int or None: ID пользователя если токен валиден, иначе None
    """

    token = headers.get('Authorization')
    if not token or not token.startswith("Bearer "):
        return None
    token = token.split(" ")[1]

    try:
        return verify_token(token)
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError, jwt.DecodeError) as e:
        logging.debug("Invalid token: %s", e)
        return None
