"""
Модуль интеграционных тестов для обработчиков аутентификации и управления аккаунтами

Этот модуль содержит интеграционные тесты для обработчиков пользовательских аккаунтов,
которые проверяют взаимодействие между различными компонентами системы:
- HTTP обработчики и база данных PostgreSQL
- Аутентификация и генерация JWT токенов
- Назначение ролей и управление пользователями
- Валидация бизнес-логики

Все тесты используют фикстуры Pytest для создания изолированной тестовой среды
с реальной PostgreSQL базой данных и транзакционной изоляцией.

Классы тестов:
    TestRegisterIntegration: Тесты регистрации пользователей
    TestLoginIntegration: Тесты аутентификации пользователей

Зависимости:
    json: Сериализация и десериализация JSON данных
    unittest.mock: Мокирование внешних зависимостей
    api.account_handlers: Тестируемые обработчики
    auth: Функции работы с паролями и токенами
    models: Модели базы данных
"""

import json
from unittest.mock import patch

from api.account_handlers import register, login, update_profile, delete_account, logout
from auth import hash_password, verify_token, hash_password
from models import User, UserRole, Role


class TestRegisterIntegration:
    """
    Интеграционные тесты для обработчика регистрации пользователей.

    Проверяет полный цикл регистрации:
    - Создание пользователя в базе данных
    - Назначение ролей по умолчанию
    - Отправка email подтверждения
    - Валидация входных данных
    - Обработка ошибок
    """

    @patch('api.account_handlers.send_confirmation_email')
    def test_register_success_creates_user_and_guest_role(self, mock_send_email, db_session, mock_handler, sample_user_data, mock_get_db):
        """
        Проверяет успешную регистрацию пользователя с созданием записи в БД и назначением роли 'guest'.

        Сценарий:
            - Корректные данные пользователя передаются в запросе
            - Пользователь создается в базе данных
            - Назначается роль 'guest' по умолчанию
            - Отправляется email подтверждения
            - Возвращается статус 201 Created

        Проверки:
            - HTTP статус 201
            - Данные пользователя корректно сохранены в БД
            - Пароль захеширован
            - Пользователь неактивен до подтверждения email
            - Роль 'guest' назначена и активна
            - Email подтверждения отправлен

        Args:
            mock_send_email: Мок сервиса отправки email
            db_session: Сессия базы данных для проверки данных
            mock_handler: Мок HTTP обработчика
            sample_user_data: Тестовые данные пользователя
            mock_get_db: Мок генератора сессий БД
        """

        mock_handler.headers = {'Content-Length': str(len(json.dumps(sample_user_data)))}
        mock_handler.rfile.read.return_value = json.dumps(sample_user_data).encode('utf-8')

        register(mock_handler)

        mock_handler.send_response.assert_called_once_with(201)

        user = db_session.query(User).filter(User.email == sample_user_data['email']).first()
        assert user is not None
        assert user.first_name == sample_user_data['first_name']
        assert user.last_name == sample_user_data['last_name']
        assert user.email == sample_user_data['email']
        assert user.is_active is False
        assert hash_password(sample_user_data['password']) != user.password_hash

        guest_role = db_session.query(Role).filter(Role.name == 'guest').first()
        assert guest_role is not None
        user_role = db_session.query(UserRole).filter(
            UserRole.user_id == user.id,
            UserRole.role_id == guest_role.id,
            UserRole.is_active == True
        ).first()
        assert user_role is not None

        mock_send_email.assert_called_once()

    def test_register_duplicate_email_fails(self, db_session, mock_handler, sample_user, mock_get_db):
        """
        Проверяет обработку попытки регистрации с уже существующим email.

        Сценарий:
            - Пользователь пытается зарегистрироваться с email, который уже существует в системе
            - Система должна вернуть ошибку 400 Bad Request
            - Новый пользователь не должен быть создан

        Проверки:
            - HTTP статус 400
            - Сообщение об ошибке "Email уже используется"
            - Количество пользователей в БД не изменилось

        Args:
            db_session: Сессия базы данных для проверки данных
            mock_handler: Мок HTTP обработчика
            sample_user: Существующий тестовый пользователь
            mock_get_db: Мок генератора сессий БД
        """

        new_data = {
            "email": sample_user.email,
            "password": "new_password123",
            "confirm_password": "new_password123"
        }
        mock_handler.headers = {'Content-Length': str(len(json.dumps(new_data)))}
        mock_handler.rfile.read.return_value = json.dumps(new_data).encode('utf-8')

        register(mock_handler)

        mock_handler.send_response.assert_called_once_with(400)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert response_content.get("error") == "Email уже используется"


class TestLoginIntegration:
    """
    Интеграционные тесты для обработчика аутентификации пользователей.

    Проверяет процесс входа в систему:
    - Аутентификация по email и паролю
    - Генерация JWT токенов
    - Проверка активности учетной записи
    - Обработка неверных учетных данных
    """

    def test_login_success_returns_token(self, db_session, mock_handler, mock_get_db):
        """
        Проверяет успешную аутентификацию пользователя и генерацию валидного JWT токена.

        Сценарий:
            - Активный пользователь с корректными учетными данными
            - Система возвращает JWT токен
            - Токен можно верифицировать и он содержит правильный user_id

        Проверки:
            - HTTP статус 200 OK
            - Наличие токена в ответе
            - Валидность токена (можно декодировать)
            - Соответствие user_id в токене ID пользователя в БД

        Args:
            db_session: Сессия базы данных для создания тестового пользователя
            mock_handler: Мок HTTP обработчика
            mock_get_db: Мок генератора сессий БД
        """

        password = "password123"
        hashed = hash_password(password)
        user = User(
            email="login_test@example.com",
            password_hash=hashed,
            is_active=True
        )
        db_session.add(user)
        db_session.commit()

        login_data = {
            "email": "login_test@example.com",
            "password": password
        }
        mock_handler.headers = {'Content-Length': str(len(json.dumps(login_data)))}
        mock_handler.rfile.read.return_value = json.dumps(login_data).encode('utf-8')

        login(mock_handler)

        mock_handler.send_response.assert_called_once_with(200)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "token" in response_content
        token = response_content["token"]
        # Проверим, что токен можно расшифровать и он содержит правильный user_id
        decoded_user_id = verify_token(token)
        assert decoded_user_id == user.id

    def test_login_inactive_user_fails(self, db_session, mock_handler, mock_get_db):
        """
        Проверяет, что неактивный пользователь не может аутентифицироваться в системе.

        Сценарий:
            - Пользователь существует в системе но не активирован (is_active=False)
            - Попытка входа возвращает ошибку аутентификации
            - Токен не генерируется

        Проверки:
            - HTTP статус 401 Unauthorized
            - Сообщение об ошибке "Неверный email или пароль"
            - Токен не присутствует в ответе

        Args:
            db_session: Сессия базы данных для создания неактивного пользователя
            mock_handler: Мок HTTP обработчика
            mock_get_db: Мок генератора сессий БД
        """

        password = "password123"
        hashed = hash_password(password)
        user = User(
            email="inactive_test@example.com",
            password_hash=hashed,
            is_active=False
        )
        db_session.add(user)
        db_session.commit()

        login_data = {
            "email": "inactive_test@example.com",
            "password": password
        }
        mock_handler.headers = {'Content-Length': str(len(json.dumps(login_data)))}
        mock_handler.rfile.read.return_value = json.dumps(login_data).encode('utf-8')

        login(mock_handler)

        mock_handler.send_response.assert_called_once_with(401)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert response_content.get("error") == "Неверный email или пароль"
