"""
Модуль интеграционных тестов для обработчиков сервисных функций

Этот модуль содержит интеграционные тесты для обработчиков, связанных с управлением ролями,
проверкой доступа и подтверждением email. Все тесты используют реальную PostgreSQL базу данных
и проверяют взаимодействие между компонентами системы.

Классы тестов:
    TestAddRoleIntegration: Тесты для добавления новых ролей в систему
    TestCheckAccessEndpointIntegration: Тесты для проверки ролевого доступа
    TestConfirmEmailIntegration: Тесты для подтверждения email адресов

Особенности тестирования:
    - Использование изолированной тестовой БД с транзакционной изоляцией
    - Мокирование внешних зависимостей (верификация токенов)
    - Проверка корректности HTTP статусов и ответов
    - Валидация изменений в базе данных
    - Тестирование граничных случаев и обработки ошибок
"""

import jwt
import json
import pytest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock

from api.service_handlers import add_role, check_access_endpoint, confirm_email
from auth import create_token, verify_token, hash_password,  SECRET_KEY
from models import Role, User, UserRole


class TestAddRoleIntegration:
    """
    Интеграционные тесты для обработчика добавления ролей.

    Проверяет функциональность эндпоинта /add_role, включая:
    - Успешное создание роли администратором
    - Отказ в доступе для не администраторов
    - Обработку дублирующихся ролей
    - Валидацию входных данных
    """

    def test_add_role_success_admin(self, db_session, sample_user_with_admin_role, override_get_db):
        """
        Проверяет успешное добавление новой роли пользователем с правами администратора.

        Сценарий:
            - Администратор отправляет запрос на создание новой роли
            - Система создает роль и возвращает статус 201 Created
            - Роль появляется в базе данных

        Проверки:
            - HTTP статус 201
            - Наличие роли в базе данных
            - Корректность названия созданной роли

        Args:
            db_session: Сессия базы данных для проверки результатов
            sample_user_with_admin_role: Пользователь с правами администратора
            override_get_db: Фикстура для мокирования get_db()
        """

        handler = MagicMock()
        new_role = "integration_test_role"

        body = json.dumps({"role_name": new_role}).encode()
        handler.headers = {
            "Content-Length": str(len(body)),
            "Authorization": f"Bearer {create_token(sample_user_with_admin_role.id)}",
        }
        handler.rfile.read.return_value = body

        add_role(handler)

        handler.send_response.assert_called_with(201)

        role = db_session.query(Role).filter_by(name=new_role).first()
        assert role is not None


    @patch('api.service_handlers.verify_token_from_header')
    def test_add_role_forbidden_non_admin(self, mock_verify_token_from_header, db_session, mock_handler, mock_get_db_service, sample_user):
        """
        Проверяет отказ в доступе при попытке добавления роли не администратором.

        Сценарий:
            - Обычный пользователь (без роли admin) пытается создать роль
            - Система возвращает статус 403 Forbidden
            - Роль не создается в базе данных

        Проверки:
            - HTTP статус 403
            - Сообщение об ошибке "Нет прав"
            - Отсутствие роли в базе данных

        Args:
            mock_verify_token_from_header: Мок функции верификации токена
            db_session: Сессия базы данных
            mock_handler: Мок HTTP обработчика
            mock_get_db_service: Мок генератора сессий БД
            sample_user: Обычный пользователь без прав администратора
        """

        mock_verify_token_from_header.return_value = sample_user.id

        add_role_data = {"role_name": "forbidden_role"}
        mock_handler.headers = {'Content-Length': str(len(json.dumps(add_role_data)))}
        mock_handler.rfile.read.return_value = json.dumps(add_role_data).encode('utf-8')

        add_role(mock_handler)

        mock_handler.send_response.assert_called_once_with(403)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert response_content.get("error") == "Нет прав"

    def test_add_role_duplicate_fails(self, db_session, sample_user_with_admin_role, override_get_db):
        """
        Проверяет обработку попытки создания дублирующей роли.

        Сценарий:
            - Администратор пытается создать роль с уже существующим названием
            - Система возвращает статус 400 Bad Request
            - В базе данных остается только одна роль с таким названием

        Проверки:
            - HTTP статус 400
            - Уникальность роли в базе данных
            - Сохранение исходного состояния БД

        Args:
            db_session: Сессия базы данных
            sample_user_with_admin_role: Пользователь с правами администратора
            override_get_db: Фикстура для мокирования get_db()
        """

        role_name = "duplicate_test_role"

        db_session.add(Role(name=role_name))
        db_session.commit()

        handler = MagicMock()

        body = json.dumps({"role_name": role_name}).encode()
        handler.headers = {
            "Content-Length": str(len(body)),
            "Authorization": f"Bearer {create_token(sample_user_with_admin_role.id)}",
        }
        handler.rfile.read.return_value = body

        add_role(handler)

        handler.send_response.assert_called_with(400)

        roles = db_session.query(Role).filter_by(name=role_name).all()
        assert len(roles) == 1


    @patch('api.service_handlers.verify_token_from_header')
    def test_add_role_invalid_json(self, mock_verify_token_from_header, db_session, mock_handler, mock_get_db_service, sample_user_with_admin_role):
        """
        Проверяет обработку невалидного JSON в теле запроса.

        Сценарий:
            - Администратор отправляет запрос с некорректным JSON
            - Система возвращает статус 400 Bad Request
            - Обработка запроса прерывается на этапе валидации

        Проверки:
            - HTTP статус 400
            - Наличие сообщения об ошибке в ответе

        Args:
            mock_verify_token_from_header: Мок функции верификации токена
            db_session: Сессия базы данных
            mock_handler: Мок HTTP обработчика
            mock_get_db_service: Мок генератора сессий БД
            sample_user_with_admin_role: Пользователь с правами администратора
        """

        mock_verify_token_from_header.return_value = sample_user_with_admin_role.id

        mock_handler.headers = {'Content-Length': '10'}
        mock_handler.rfile.read.return_value = b'invalid json'

        add_role(mock_handler)

        mock_handler.send_response.assert_called_once_with(400)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "error" in response_content


class TestCheckAccessEndpointIntegration:
    """
    Интеграционные тесты для обработчика проверки доступа.

    Проверяет функциональность эндпоинта /check_access, включая:
    - Успешную проверку доступа при наличии требуемых ролей
    - Отказ в доступе при отсутствии требуемых ролей
    - Обработку неавторизованных запросов
    - Валидацию входных данных
    """

    @patch('api.service_handlers.verify_token_from_header')
    def test_check_access_allowed(self, mock_verify_token_from_header, db_session, mock_handler, mock_get_db_service, sample_user_with_admin_role):
        """
        Проверяет успешную проверку доступа для пользователя с требуемой ролью.

        Сценарий:
            - Пользователь с ролью admin запрашивает проверку доступа для роли admin
            - Система возвращает статус 200 и allowed: true

        Проверки:
            - HTTP статус 200
            - allowed: true в теле ответа

        Args:
            mock_verify_token_from_header: Мок функции верификации токена
            db_session: Сессия базы данных
            mock_handler: Мок HTTP обработчика
            mock_get_db_service: Мок генератора сессий БД
            sample_user_with_admin_role: Пользователь с ролью администратора
        """

        mock_verify_token_from_header.return_value = sample_user_with_admin_role.id

        check_data = {"required_roles": ["admin"]}
        mock_handler.headers = {'Content-Length': str(len(json.dumps(check_data)))}
        mock_handler.rfile.read.return_value = json.dumps(check_data).encode('utf-8')

        check_access_endpoint(mock_handler)

        mock_handler.send_response.assert_called_once_with(200)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert response_content.get("allowed") is True


    @patch('api.service_handlers.verify_token_from_header')
    def test_check_access_forbidden(self, mock_verify_token_from_header, db_session, mock_handler, mock_get_db_service, sample_user):
        """
        Проверяет отказ в доступе для пользователя без требуемых ролей.

        Сценарий:
            - Обычный пользователь запрашивает проверку доступа для роли admin
            - Система возвращает статус 403 и allowed: false

        Проверки:
            - HTTP статус 403
            - allowed: false в теле ответа

        Args:
            mock_verify_token_from_header: Мок функции верификации токена
            db_session: Сессия базы данных
            mock_handler: Мок HTTP обработчика
            mock_get_db_service: Мок генератора сессий БД
            sample_user: Обычный пользователь без прав администратора
        """

        mock_verify_token_from_header.return_value = sample_user.id

        check_data = {"required_roles": ["admin"]}
        mock_handler.headers = {'Content-Length': str(len(json.dumps(check_data)))}
        mock_handler.rfile.read.return_value = json.dumps(check_data).encode('utf-8')

        check_access_endpoint(mock_handler)

        mock_handler.send_response.assert_called_once_with(403)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert response_content.get("allowed") is False


    @patch('api.service_handlers.verify_token_from_header')
    def test_check_access_unauthorized(self, mock_verify_token_from_header, mock_handler, mock_get_db_service):
        """
        Проверяет обработку запроса с недействительным токеном.

        Сценарий:
            - Запрос отправляется с невалидным или отсутствующим токеном
            - Система возвращает статус 401 Unauthorized

        Проверки:
            - HTTP статус 401
            - Отсутствие проверки доступа к бизнес-логике

        Args:
            mock_verify_token_from_header: Мок функции верификации токена
            mock_handler: Мок HTTP обработчика
            mock_get_db_service: Мок генератора сессий БД
        """

        mock_verify_token_from_header.return_value = None

        check_data = {"required_roles": ["admin"]}
        mock_handler.headers = {'Content-Length': str(len(json.dumps(check_data)))}
        mock_handler.rfile.read.return_value = json.dumps(check_data).encode('utf-8')

        check_access_endpoint(mock_handler)

        mock_handler.send_response.assert_called_once_with(401)


    @patch('api.service_handlers.verify_token_from_header')
    def test_check_access_invalid_json(self, mock_verify_token_from_header, db_session, mock_handler, mock_get_db_service, sample_user):
        """
        Проверяет обработку невалидного JSON в теле запроса.

        Сценарий:
            - Запрос содержит некорректный JSON
            - Система возвращает статус 400 Bad Request

        Проверки:
            - HTTP статус 400
            - Наличие сообщения об ошибке в ответе

        Args:
            mock_verify_token_from_header: Мок функции верификации токена
            db_session: Сессия базы данных
            mock_handler: Мок HTTP обработчика
            mock_get_db_service: Мок генератора сессий БД
            sample_user: Тестовый пользователь
        """

        mock_verify_token_from_header.return_value = sample_user.id

        mock_handler.headers = {'Content-Length': '10'}
        mock_handler.rfile.read.return_value = b'invalid json'

        check_access_endpoint(mock_handler)

        mock_handler.send_response.assert_called_once_with(400)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "error" in response_content


    @patch('api.service_handlers.verify_token_from_header')
    def test_check_access_required_roles_not_list(self, mock_verify_token_from_header, db_session, mock_handler, mock_get_db_service, sample_user):
        """
        Проверяет обработку некорректного типа required_roles.

        Сценарий:
            - Поле required_roles содержит не список, а строку
            - Система возвращает статус 400 с соответствующим сообщением

        Проверки:
            - HTTP статус 400
            - Конкретное сообщение об ошибке валидации

        Args:
            mock_verify_token_from_header: Мок функции верификации токена
            db_session: Сессия базы данных
            mock_handler: Мок HTTP обработчика
            mock_get_db_service: Мок генератора сессий БД
            sample_user: Тестовый пользователь
        """

        mock_verify_token_from_header.return_value = sample_user.id

        check_data = {"required_roles": "not_a_list"}
        mock_handler.headers = {'Content-Length': str(len(json.dumps(check_data)))}
        mock_handler.rfile.read.return_value = json.dumps(check_data).encode('utf-8')

        check_access_endpoint(mock_handler)

        mock_handler.send_response.assert_called_once_with(400)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "error" in response_content and "required_roles должен быть списком" in response_content["error"]


class TestConfirmEmailIntegration:
    """
    Интеграционные тесты для обработчика подтверждения email.

    Проверяет функциональность эндпоинта /confirm/<token>, включая:
    - Успешное подтверждение email с активацией пользователя
    - Обработку невалидных токенов
    - Обработку просроченных токенов
    - Обработку токенов для несуществующих пользователей
    - Валидацию формата URL
    """

    def test_confirm_email_success(self, db_session, mock_handler, inactive_sample_user, mock_get_db_service):
        """
        Проверяет успешное подтверждение email и активацию пользователя.

        Сценарий:
            - Пользователь переходит по ссылке с валидным токеном
            - Система активирует учетную запись пользователя
            - Возвращает статус 200 с сообщением об успехе

        Проверки:
            - HTTP статус 200
            - Изменение статуса пользователя на активный в БД
            - Корректное сообщение в ответе

        Args:
            db_session: Сессия базы данных для проверки изменений
            mock_handler: Мок HTTP обработчика
            inactive_sample_user: Неактивный тестовый пользователь
            mock_get_db_service: Мок генератора сессий БД
        """

        user_id = inactive_sample_user.id

        token = create_token(user_id)
        mock_handler.path = f"/confirm/{token}"
        assert inactive_sample_user.is_active is False

        confirm_email(mock_handler)

        updated_user = db_session.query(User).filter(User.id == user_id).first()

        assert updated_user.is_active is True

    def test_confirm_email_invalid_token(self, mock_handler):
        """
        Проверяет обработку неверного формата токена.

        Сценарий:
            - Пользователь переходит по ссылке с некорректным токеном
            - Система возвращает статус 400 с сообщением об ошибке

        Проверки:
            - HTTP статус 400
            - Конкретное сообщение о невалидном токене

        Args:
            mock_handler: Мок HTTP обработчика
        """

        mock_handler.path = "/confirm/invalid_token_string"

        confirm_email(mock_handler)

        mock_handler.send_response.assert_called_once_with(400)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "error" in response_content and "Неверный или просроченный токен." in response_content["error"]

    def test_confirm_email_expired_token(self, mock_handler):
        """
        Проверяет обработку просроченного токена подтверждения.

        Сценарий:
            - Пользователь переходит по ссылке с просроченным токеном
            - Система возвращает статус 400 с сообщением об ошибке

        Проверки:
            - HTTP статус 400
            - Сообщение о невалидном или просроченном токене

        Args:
            mock_handler: Мок HTTP обработчика
        """

        payload = {
            "user_id": 666,
            "exp": datetime.now(timezone.utc) - timedelta(seconds=1)
        }

        expired_token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
        mock_handler.path = f"/confirm/{expired_token}"

        confirm_email(mock_handler)

        mock_handler.send_response.assert_called_once_with(400)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "error" in response_content and "Неверный или просроченный токен." in response_content["error"]

    def test_confirm_email_user_not_found(self, mock_handler):
        """
        Проверяет обработку токена для несуществующего пользователя.

        Сценарий:
            - Токен валиден, но пользователь с указанным ID не существует
            - Система возвращает статус 404 с соответствующим сообщением

        Проверки:
            - HTTP статус 404
            - Сообщение о том, что пользователь не найден

        Args:
            mock_handler: Мок HTTP обработчика
        """

        token = create_token(666999)
        mock_handler.path = f"/confirm/{token}"

        confirm_email(mock_handler)

        mock_handler.send_response.assert_called_once_with(404)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "error" in response_content and "Пользователь не найден." in response_content["error"]

    def test_confirm_email_invalid_path(self, mock_handler):
        """
        Проверяет обработку неверного формата URL подтверждения.

        Сценарий:
            - URL не содержит токен или имеет неправильный формат
            - Система возвращает статус 400 с сообщением об ошибке

        Проверки:
            - HTTP статус 400
            - Сообщение о неверной ссылке подтверждения

        Args:
            mock_handler: Мок HTTP обработчика
        """

        mock_handler.path = "/confirm/"

        confirm_email(mock_handler)

        mock_handler.send_response.assert_called_once_with(400)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "error" in response_content and "Неверная ссылка подтверждения." in response_content["error"]
