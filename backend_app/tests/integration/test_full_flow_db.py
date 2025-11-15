"""
Модуль end-to-end тестов полного жизненного цикла пользователя

Этот модуль содержит комплексные end-to-end тесты, которые проверяют полные сценарии
взаимодействия пользователя с системой от регистрации до удаления аккаунта.

Все тесты используют изолированную тестовую базу данных PostgreSQL и транзакционную
изоляцию для обеспечения независимости тестовых сценариев.

Основные классы тестов:
    TestFullFlowRegistrationLoginAdminAccess: Полный цикл с регистрацией, подтверждением,
        аутентификацией, проверкой прав и работой с ролями
    TestFullFlowInactiveUserLoginAttempt: Сценарий с попыткой входа до подтверждения email
    TestFullFlowProfileUpdateAndDeletion: Сценарий обновления профиля и деактивации аккаунта

Особенности тестирования:
    - Использование уникальных email через временные метки для избежания конфликтов
    - Мокирование внешних зависимостей (email сервис)
    - Проверка состояния базы данных на каждом этапе
    - Валидация JWT токенов
    - Тестирование ролевой модели доступа
"""

import time
import json
import pytest
from unittest.mock import patch

from api.account_handlers import register, login, logout, update_profile, delete_account
from api.service_handlers import confirm_email, add_role, check_access_endpoint
from auth import create_token, verify_token
from models import User, Role, UserRole


class TestFullFlowRegistrationLoginAdminAccess:
    """
    End-to-end тест полного цикла работы пользователя с системой ролей.

    Cценарий:
    1. Регистрация нового пользователя
    2. Подтверждение email адреса
    3. Успешная аутентификация
    4. Проверка доступа для гостевой роли
    5. Отказ в создании роли без прав администратора
    6. Назначение роли администратора
    7. Успешное создание роли с правами администратора
    8. Отказ в создании дублирующей роли
    9. Выход из системы

    Тест проверяет интеграцию всех компонентов системы и корректность
    работы ролевой модели доступа.
    """

    def test_full_flow_register_confirm_login_gues_access_add_role_logout(
        self, db_session, mock_handler, override_get_db_as_next, sample_user_data
    ):
        """
        Полный тестовый сценарий работы пользователя с системой ролей.

        Args:
            db_session: Изолированная сессия базы данных
            mock_handler: Мок HTTP обработчика
            override_get_db_as_next: Фикстура мокирования get_db()
            sample_user_data: Базовые данные тестового пользователя
        """

        # --- 1. Регистрация ---
        register_data = sample_user_data.copy()
        register_data['password'] = 'password123'
        register_data['confirm_password'] = 'password123'
        unique_email = f"{register_data['email'].split('@')[0]}+{int(time.time())}@{register_data['email'].split('@')[1]}"
        register_data['email'] = unique_email

        mock_handler.headers = {'Content-Length': str(len(json.dumps(register_data)))}
        mock_handler.rfile.read.return_value = json.dumps(register_data).encode('utf-8')
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()

        with patch('api.account_handlers.send_confirmation_email') as mock_send_email:
            register(mock_handler)

        mock_handler.send_response.assert_called_once_with(201)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "message" in response_content
        assert "проверьте email" in response_content["message"].lower()

        user_from_db = db_session.query(User).filter(User.email == register_data['email']).first()
        assert user_from_db is not None
        assert user_from_db.is_active is False
        guest_role = db_session.query(Role).filter(Role.name == 'guest').first()
        assert guest_role is not None
        user_role = db_session.query(UserRole).filter(
            UserRole.user_id == user_from_db.id,
            UserRole.role_id == guest_role.id,
            UserRole.is_active == True
        ).first()
        assert user_role is not None
        assert mock_send_email.called
        sent_email, sent_token = mock_send_email.call_args[0]
        assert sent_email == register_data['email']
        decoded_user_id_from_token = verify_token(sent_token)
        assert decoded_user_id_from_token == user_from_db.id

        # --- 2. Подтверждение Email ---
        mock_handler.path = f"/confirm/{sent_token}"
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()

        confirm_email(mock_handler)

        mock_handler.send_response.assert_called_once_with(200)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "message" in response_content
        assert "email подтверждён" in response_content["message"].lower()

        updated_user = db_session.query(User).filter(User.email == register_data['email']).first()
        assert updated_user.is_active is True

        # --- 3. Логин ---
        login_data = {"email": register_data['email'], "password": register_data['password']}
        mock_handler.headers = {'Content-Length': str(len(json.dumps(login_data)))}
        mock_handler.rfile.read.return_value = json.dumps(login_data).encode('utf-8')
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()

        login(mock_handler)

        mock_handler.send_response.assert_called_once_with(200)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "token" in response_content
        login_token = response_content["token"]
        assert verify_token(login_token) == updated_user.id

        # --- 4. Попытка получить доступ к эндпоинту без роли (гость) ---
        mock_handler.headers = {
            'Content-Length': str(len(json.dumps({"required_roles": ["guest"]}))),
            'Authorization': f'Bearer {login_token}'
        }
        mock_handler.rfile.read.return_value = json.dumps({"required_roles": ["guest"]}).encode('utf-8')
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()

        check_access_endpoint(mock_handler)

        mock_handler.send_response.assert_called_once_with(200)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert response_content.get("allowed") is True

        # --- 5. Попытка создать новую роль (не админ) -> отказ ---
        new_role_name = "new_role_attempt"
        add_role_data = {"role_name": new_role_name}
        mock_handler.headers = {
            'Content-Length': str(len(json.dumps(add_role_data))),
            'Authorization': f'Bearer {login_token}'
        }
        mock_handler.rfile.read.return_value = json.dumps(add_role_data).encode('utf-8')
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()

        add_role(mock_handler)

        mock_handler.send_response.assert_called_once_with(403)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert response_content.get("error") == "Нет прав"

        role = db_session.query(Role).filter(Role.name == new_role_name).first()
        assert role is None

        # --- 6. Прямое добавление роли 'admin' пользователю в БД ---
        admin_role = db_session.query(Role).filter(Role.name == 'admin').first()
        assert admin_role is not None, "Роль 'admin' должна существовать в БД"
        user_role_admin = UserRole(user_id=updated_user.id, role_id=admin_role.id, is_active=True)
        db_session.add(user_role_admin)
        db_session.commit()

        # --- 7. Создание новой роли от имени пользователя (теперь админа) -> успешно ---
        new_role_name_success = "new_role_by_admin"
        add_role_data = {"role_name": new_role_name_success}
        mock_handler.headers = {
            'Content-Length': str(len(json.dumps(add_role_data))),
            'Authorization': f'Bearer {login_token}'
        }
        mock_handler.rfile.read.return_value = json.dumps(add_role_data).encode('utf-8')
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()

        add_role(mock_handler)

        mock_handler.send_response.assert_called_once_with(201)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "message" in response_content
        assert new_role_name_success in response_content["message"]

        role = db_session.query(Role).filter(Role.name == new_role_name_success).first()
        assert role is not None

        # --- 8. Попытка создать ту же роль снова -> отказ ---
        add_role_data = {"role_name": new_role_name_success}
        mock_handler.headers = {
            'Content-Length': str(len(json.dumps(add_role_data))),
            'Authorization': f'Bearer {login_token}'
        }
        mock_handler.rfile.read.return_value = json.dumps(add_role_data).encode('utf-8')
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()

        add_role(mock_handler)

        mock_handler.send_response.assert_called_once_with(400)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert response_content.get("error") == f"Роль уже существует"

        roles = db_session.query(Role).filter(Role.name == new_role_name_success).all()
        assert len(roles) == 1

        # --- 9. Logout ---
        mock_handler.headers = {'Authorization': f'Bearer {login_token}'}
        mock_handler.rfile.read.return_value = b''
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()

        logout(mock_handler)

        mock_handler.send_response.assert_called_once_with(200)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "message" in response_content
        assert "вышли" in response_content["message"].lower()


class TestFullFlowInactiveUserLoginAttempt:
    """
    Тестирование сценария с попыткой входа до подтверждения email.

    Проверяет корректность работы системы при попытке аутентификации
    неактивного пользователя и последующей успешной аутентификации
    после подтверждения email.
    """

    def test_full_flow_register_login_inactive_then_active(
        self, db_session, mock_handler, override_get_db_as_next, sample_user_data
    ):
        """
        Сценарий:
        1. Регистрация пользователя.
        2. Попытка логина до подтверждения email -> отказ.
        3. Подтверждение email.
        4. Успешный логин.

        Args:
            db_session: Изолированная сессия базы данных
            mock_handler: Мок HTTP обработчика
            override_get_db_as_next: Фикстура мокирования get_db()
            sample_user_data: Базовые данные тестового пользователя
        """

        # --- 1. Регистрация ---
        register_data = sample_user_data.copy()
        register_data['password'] = 'password123'
        register_data['confirm_password'] = 'password123'
        unique_email = f"{register_data['email'].split('@')[0]}+{int(time.time())}@{register_data['email'].split('@')[1]}"
        register_data['email'] = unique_email
        mock_handler.headers = {'Content-Length': str(len(json.dumps(register_data)))}
        mock_handler.rfile.read.return_value = json.dumps(register_data).encode('utf-8')
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()

        with patch('api.account_handlers.send_confirmation_email') as mock_send_email:
            register(mock_handler)

        mock_handler.send_response.assert_called_with(201)
        user_from_db = db_session.query(User).filter(User.email == register_data['email']).first()
        assert user_from_db is not None
        assert user_from_db.is_active is False
        sent_email, sent_token = mock_send_email.call_args[0]
        assert sent_email == register_data['email']
        decoded_user_id_from_token = verify_token(sent_token)
        assert decoded_user_id_from_token == user_from_db.id

        # --- 2. Попытка логина до подтверждения ---
        login_data = {"email": register_data['email'], "password": register_data['password']}
        mock_handler.headers = {'Content-Length': str(len(json.dumps(login_data)))}
        mock_handler.rfile.read.return_value = json.dumps(login_data).encode('utf-8')
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()

        login(mock_handler)

        mock_handler.send_response.assert_called_once_with(401)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert response_content.get("error") == "Неверный email или пароль"

        # --- 3. Подтверждение email ---
        mock_handler.path = f"/confirm/{sent_token}"
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()
        confirm_email(mock_handler)
        mock_handler.send_response.assert_called_with(200)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "message" in response_content
        assert "email подтверждён" in response_content["message"].lower()

        updated_user = db_session.query(User).filter(User.email == register_data['email']).first()
        assert updated_user.is_active is True

        # --- 4. Успешный login ---
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()
        login(mock_handler)
        mock_handler.send_response.assert_called_once_with(200)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "token" in response_content
        login_token = response_content["token"]
        assert verify_token(login_token) == updated_user.id


class TestFullFlowProfileUpdateAndDeletion:
    """
    Тестирование полного цикла управления профилем пользователя.

    Проверяет сценарии обновления данных профиля и деактивации
    учетной записи с последующей проверкой невозможности входа.
    """

    def test_full_flow_register_confirm_login_update_profile_delete(
        self, db_session, mock_handler, override_get_db_as_next, sample_user_data
    ):
        """
        Сценарий:
        1. Регистрация.
        2. Подтверждение.
        3. Логин.
        4. Обновление профиля.
        5. Проверка обновления в БД.
        6. Деактивация аккаунта.
        7. Проверка, что аккаунт деактивирован в БД.

        Args:
            db_session: Изолированная сессия базы данных
            mock_handler: Мок HTTP обработчика
            override_get_db_as_next: Фикстура мокирования get_db()
            sample_user_data: Базовые данные тестового пользователя
        """

        # --- 1. Регистрация ---
        register_data = sample_user_data.copy()
        register_data['password'] = 'password123'
        register_data['confirm_password'] = 'password123'
        unique_email = f"{register_data['email'].split('@')[0]}+{int(time.time())}@{register_data['email'].split('@')[1]}"
        register_data['email'] = unique_email
        mock_handler.headers = {'Content-Length': str(len(json.dumps(register_data)))}
        mock_handler.rfile.read.return_value = json.dumps(register_data).encode('utf-8')
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()

        with patch('api.account_handlers.send_confirmation_email') as mock_send_email:
            register(mock_handler)

        mock_handler.send_response.assert_called_with(201)
        user_from_db = db_session.query(User).filter(User.email == register_data['email']).first()
        assert user_from_db is not None
        assert user_from_db.is_active is False
        sent_email, sent_token = mock_send_email.call_args[0]
        assert sent_email == register_data['email']
        decoded_user_id_from_token = verify_token(sent_token)
        assert decoded_user_id_from_token == user_from_db.id

        # --- 2. Подтверждение email ---
        mock_handler.path = f"/confirm/{sent_token}" # Используем токен из регистрации
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()
        confirm_email(mock_handler)
        mock_handler.send_response.assert_called_with(200)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "message" in response_content
        assert "email подтверждён" in response_content["message"].lower()

        updated_user = db_session.query(User).filter(User.email == register_data['email']).first()
        assert updated_user.is_active is True

        # --- 3. Логин ---
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()
        login_data = {"email": register_data['email'], "password": register_data['password']}
        mock_handler.headers = {'Content-Length': str(len(json.dumps(login_data)))}
        mock_handler.rfile.read.return_value = json.dumps(login_data).encode('utf-8')
        login(mock_handler)
        mock_handler.send_response.assert_called_once_with(200)
        response_content = json.loads(mock_handler.wfile.write.call_args[0][0].decode('utf-8'))
        assert "token" in response_content
        login_token = response_content["token"]
        assert verify_token(login_token) == updated_user.id

        # --- 4. Обновление профиля ---
        new_first_name = "Обновлённое_Имя"
        new_last_name = "Обновлённая_Фамилия"
        profile_data = {"first_name": new_first_name, "last_name": new_last_name}
        mock_handler.headers = {
            'Content-Length': str(len(json.dumps(profile_data))),
            'Authorization': f'Bearer {login_token}'
        }
        mock_handler.rfile.read.return_value = json.dumps(profile_data).encode('utf-8')
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()
        update_profile(mock_handler)
        mock_handler.send_response.assert_called_with(200)

        # --- 5. Проверка обновления в БД ---
        updated_user_after_update = db_session.query(User).filter(User.email == register_data['email']).first()
        assert updated_user_after_update is not None
        assert updated_user_after_update.first_name == new_first_name
        assert updated_user_after_update.last_name == new_last_name
        assert updated_user_after_update.id == updated_user.id
        assert updated_user_after_update.is_active is True

        # --- 6. Деактивация аккаунта ---
        mock_handler.path = '/delete-account'
        mock_handler.headers = {'Authorization': f'Bearer {login_token}'}
        mock_handler.rfile.read.return_value = b''
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()
        delete_account(mock_handler)
        mock_handler.send_response.assert_called_with(200)

        # --- 7. Проверка, что аккаунт деактивирован в БД ---
        updated_user_after_deletion = db_session.query(User).filter(User.email == register_data['email']).first()
        assert updated_user_after_deletion is not None
        assert updated_user_after_deletion.is_active is False
        # Проверим, что остальные поля не изменились
        assert updated_user_after_deletion.id == updated_user.id
        assert updated_user_after_deletion.first_name == new_first_name
        assert updated_user_after_deletion.last_name == new_last_name

        # --- 8. Проверка, что логин больше не работает ---
        mock_handler.wfile.write.reset_mock()
        mock_handler.send_response.reset_mock()
        login_data_retry = {"email": register_data['email'], "password": register_data['password']}
        mock_handler.headers = {'Content-Length': str(len(json.dumps(login_data_retry)))}
        mock_handler.rfile.read.return_value = json.dumps(login_data_retry).encode('utf-8')
        login(mock_handler)
        mock_handler.send_response.assert_called_once_with(401)
