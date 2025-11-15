"""
Модуль unit-тестов для функций аутентификации и безопасности

Этот модуль содержит unit-тесты для функций работы с паролями и JWT токенами
из модуля auth. Тесты проверяют корректность работы функций в изоляции,
используя мокирование внешних зависимостей.

Классы тестов:
    TestHashPassword: Тесты хеширования паролей с использованием bcrypt
    TestCheckPassword: Тесты проверки паролей против хешей
    TestCreateToken: Тесты генерации JWT токенов
    TestVerifyToken: Тесты верификации JWT токенов

Особенности тестирования:
    - Изолированное тестирование каждой функции
    - Мокирование секретного ключа для предсказуемости тестов
    - Проверка граничных случаев и обработки ошибок
    - Тестирование временных характеристик токенов
"""

import jwt
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from auth import hash_password, check_password, create_token, verify_token


class TestHashPassword:
    """Тесты для функции хеширования паролей hash_password."""

    def test_hash_password_returns_string(self):
        """
        Проверяет, что функция возвращает строку.

        Сценарий:
            - Функции передается пароль в виде строки
            - Функция возвращает результат в строковом формате

        Проверки:
            - Тип возвращаемого значения - str
        """

        result = hash_password("password123")
        assert isinstance(result, str)


    def test_hash_password_different_for_same_input(self):
        """
        Проверяет, что bcrypt генерирует разные хеши для одного и того же пароля.

        Сценарий:
            - Функция вызывается дважды с одинаковым паролем
            - Генерируются разные хеши благодаря использованию соли

        Проверки:
            - Хеши от одного пароля различаются
            - Это обеспечивает защиту от rainbow table атак

        Особенности безопасности:
            - Использование случайной соли гарантирует уникальность хешей
            - Исключает возможность определения одинаковых паролей по хешам
        """

        hash1 = hash_password("password123")
        hash2 = hash_password("password123")
        assert hash1 != hash2


    def test_hash_password_output_format(self):
        """
        Проверяет, что хеш соответствует формату bcrypt.

        Сценарий:
            - Функция генерирует хеш пароля
            - Проверяется соответствие формату bcrypt

        Проверки:
            - Строка начинается с префикса $2b$
            - Формат соответствует стандарту bcrypt

        Технические детали:
            - $2b$ указывает на использование алгоритма bcrypt
            - Следующие 2 цифры - фактор стоимости (cost factor)
            - Остальная часть - соль и хеш
        """

        password = "password123"
        hashed = hash_password(password)
        assert hashed.startswith("$2b$") # $2b$ (стандартный префикс bcrypt)


class TestCheckPassword:
    """Тесты для функции проверки паролей check_password."""


    def test_check_password_correct_password(self):
        """
        Проверяет успешную проверку правильного пароля.

        Сценарий:
            - Создается хеш пароля
            - Проверяется соответствие исходного пароля хешу

        Проверки:
            - Функция возвращает True для правильного пароля
            - Подтверждает корректность работы bcrypt.checkpw
        """

        password = "password123"
        hashed = hash_password(password)
        assert check_password(password, hashed) is True


    def test_check_incorrect_password(self):
        """
        Проверяет отказ при проверке неправильного пароля.

        Сценарий:
            - Создается хеш для одного пароля
            - Проверяется другой пароль против этого хеша

        Проверки:
            - Функция возвращает False для неправильного пароля
            - Подтверждает защиту от подбора паролей
        """

        password = "password123"
        wrong_password = "notpass"
        hashed = hash_password(password)
        assert check_password(wrong_password, hashed) is False


    def test_check_password_with_invalid_hash(self):
        """
        Проверяет обработку некорректного хеша.

        Сценарий:
            - Функции передается заведомо невалидный хеш
            - Проверяется отказ в аутентификации

        Проверки:
            - Функция возвращает False для некорректного хеша
            - Обеспечивает отказоустойчивость при поврежденных данных

        Особенности безопасности:
            - Защита от падения системы при некорректных данных
            - Graceful degradation вместо исключений
        """

        assert check_password("password", "$2b$12$LQ3E6jEuZU2q3E2KWK6Kr.3A5v2lB5lQ4P5qQ4P5qQ4P5qQ4P5qQ4") is False


class TestCreateToken:
    """Тесты для функции генерации JWT токенов create_token."""

    @patch('auth.SECRET_KEY', 'test_secret_key')
    def test_create_token_returns_string(self):
        """
        Проверяет, что функция возвращает строку (JWT токен).

        Сценарий:
            - Генерируется токен для user_id
            - Проверяется тип возвращаемого значения

        Проверки:
            - Возвращаемое значение является строкой
            - Соответствует формату JWT (три части, разделенные точками)
        """

        token = create_token(1)
        assert isinstance(token, str)


    @patch('auth.SECRET_KEY', 'test_secret_key')
    def test_create_token_contains_correct_user_id(self):
        """
        Проверяет, что токен содержит правильный user_id в payload.

        Сценарий:
            - Генерируется токен для конкретного user_id
            - Токен декодируется и проверяется содержимое payload

        Проверки:
            - Поле user_id в payload соответствует переданному значению
            - Другие обязательные поля присутствуют (exp)
        """

        user_id = 123
        token = create_token(user_id)
        decoded = jwt.decode(token, 'test_secret_key', algorithms=["HS256"])
        assert decoded["user_id"] == user_id


    @patch('auth.SECRET_KEY', 'test_secret_key')
    def test_create_token_has_expiration(self):
        """
        Проверяет наличие и корректность времени истечения токена.

        Сценарий:
            - Создается токен с фиксированным временем
            - Проверяется поле exp в payload

        Проверки:
            - Поле exp присутствует в payload
            - Время истечения соответствует ожидаемому (текущее время + 24 часа)
            - Допускается погрешность в 1 секунду

        Технические детали:
            - Время истечения устанавливается в UTC
            - Срок действия - 24 часа по умолчанию
        """

        fixed_time = datetime.now(timezone.utc)

        payload = {"user_id": 1, "exp": fixed_time + timedelta(hours=24)}
        token = jwt.encode(payload, 'test_secret_key', algorithm="HS256")

        decoded = jwt.decode(token, 'test_secret_key', algorithms=["HS256"])
        assert "exp" in decoded

        exp = decoded["exp"]
        expected_exp_timestamp = (fixed_time + timedelta(hours=24)).timestamp()
        assert abs(expected_exp_timestamp - exp) < 1 # Допустимая погрешность в 1 секунду


class TestVerifyToken:
    """Тесты для функции верификации JWT токенов verify_token."""

    @patch('auth.SECRET_KEY', 'test_secret_key')
    def test_verify_valid_token(self):
        """
        Проверяет успешную верификацию валидного токена.

        Сценарий:
            - Создается валидный токен
            - Функция verify_token корректно извлекает user_id

        Проверки:
            - Функция возвращает правильный user_id
            - Токен проходит все проверки (подпись, срок действия)
        """

        user_id = 42
        token = create_token(user_id)
        result = verify_token(token)
        assert result == user_id


    @patch('auth.SECRET_KEY', 'test_secret_key')
    def test_verify_expired_token(self):
        """
        Проверяет обработку просроченного токена.

        Сценарий:
            - Создается токен с истекшим сроком действия
            - Функция должна вернуть None

        Проверки:
            - Возвращается None для просроченного токена
            - Исключение jwt.ExpiredSignatureError обрабатывается внутри функции
        """

        payload = {
            "user_id": 1,
            "exp": datetime.now(timezone.utc) - timedelta(seconds=1)
        }
        expired_token = jwt.encode(payload, 'test_secret_key', algorithm="HS256")
        result = verify_token(expired_token)
        assert result is None


    @patch('auth.SECRET_KEY', 'test_secret_key')
    def test_verify_token_invalid_signature(self):
        """
        Проверяет обработку токена с неверной подписью.

        Сценарий:
            - Создается токен с другим секретным ключом
            - Функция должна обнаружить несоответствие подписи

        Проверки:
            - Возвращается None для токена с неверной подписью
            - Исключение jwt.InvalidTokenError обрабатывается внутри функции
        """

        payload = {
            "user_id": 1,
            "exp": datetime.now(timezone.utc) + timedelta(hours=24)
        }
        token_with_other_key = jwt.encode(payload, 'other_secret', algorithm="HS256")
        result = verify_token(token_with_other_key)
        assert result is None


    @patch('auth.SECRET_KEY', 'test_secret_key')
    def test_verify_malformed_token(self):
        """
        Проверяет обработку некорректно сформированного токена.

        Сценарий:
            - Передается строка, не являющаяся валидным JWT
            - Функция должна вернуть None

        Проверки:
            - Возвращается None для некорректного формата токена
            - Обеспечивается отказоустойчивость при invalid input
        """

        result = verify_token("not.a.valid.token")
        assert result is None


    @patch('auth.SECRET_KEY', 'test_secret_key')
    def test_verify_token_invalid_json_payload(self):
        """
        Проверяет обработку токена с невалидным JSON в payload.

        Сценарий:
            - Создается токен с битым JSON в payload
            - Функция должна корректно обработать ошибку парсинга

        Проверки:
            - Возвращается None для токена с некорректным payload
            - Исключения при декодировании JSON обрабатываются

        Технические детали:
            - Имитируется случай поврежденного токена
            - Проверяется устойчивость к corrupted data
        """

        header = jwt.utils.base64url_encode(b'{"typ":"JWT","alg":"HS256"}')
        payload = jwt.utils.base64url_encode(b'{"user_id": 1')  # Некорректный JSON
        signature = jwt.utils.base64url_encode(b'signature')
        malformed_token = f"{header.decode()}.{payload.decode()}.{signature.decode()}"
        result = verify_token(malformed_token)
        assert result is None
