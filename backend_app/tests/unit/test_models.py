"""
Модуль unit-тестов для моделей SQLAlchemy

Этот модуль содержит изолированные unit-тесты для моделей базы данных:
- User: Модель пользователя
- Role: Модель роли
- UserRole: Связующая модель многие-ко-многим

Особенности тестирования:
    - Использование in-memory SQLite для быстрого выполнения тестов
    - Изоляция тестов от реальной базы данных
    - Проверка валидации данных, ограничений и связей
    - Тестирование значений по умолчанию и бизнес-логики моделей

"""

import pytest

from models import Base, User, Role, UserRole
from auth import hash_password


class TestUserModel:
    """
    Тесты для модели User.

    Проверяет функциональность модели пользователя:
    - Создание и сохранение пользователя
    - Валидация обязательных полей
    - Ограничения уникальности
    - Значения по умолчанию
    - Связи с другими моделями
    """

    def test_user_creation(self, model_db_session):
        """
        Проверяет создание экземпляра User и сохранение в БД.

        Сценарий:
            - Создается пользователь со всеми обязательными полями
            - Объект сохраняется в базу данных
            - Данные корректно извлекаются обратно

        Проверки:
            - Пользователь успешно сохраняется в БД
            - Все поля содержат ожидаемые значения
            - Пароль хранится в захешированном виде
            - Поле is_active устанавливается в True

        Args:
            model_db_session: Изолированная сессия базы данных
        """

        user = User(
            first_name="Иван",
            last_name="Иванов",
            patronymic="Иванович",
            email="ivanov@example.com",
            password_hash=hash_password("password123"),
            is_active=True
        )
        model_db_session.add(user)
        model_db_session.commit()

        retrieved_user = model_db_session.query(User).filter_by(email="ivanov@example.com").first()
        assert retrieved_user is not None
        assert retrieved_user.first_name == "Иван"
        assert retrieved_user.last_name == "Иванов"
        assert retrieved_user.patronymic == "Иванович"
        assert retrieved_user.email == "ivanov@example.com"
        assert retrieved_user.is_active is True
        assert user.password_hash != "password123"


    def test_user_email_unique(self, model_db_session):
        """
        Проверяет ограничение уникальности для поля email.

        Сценарий:
            - Создается первый пользователь с email
            - Попытка создать второго пользователя с тем же email
            - Ожидается ошибка нарушения уникальности

        Проверки:
            - При попытке сохранить дубликат возникает исключение
            - Ограничение UNIQUE для email работает корректно

        Args:
            model_db_session: Изолированная сессия базы данных

        Важность теста:
            - Гарантирует уникальность email в системе
            - Предотвращает создание дублирующих учетных записей
        """

        user1 = User(
            email="unique@example.com",
            password_hash=hash_password("password123")
        )
        model_db_session.add(user1)
        model_db_session.commit()

        user2 = User(
            email="unique@example.com",
            password_hash=hash_password("password456")
        )
        model_db_session.add(user2)

        with pytest.raises(Exception):
            model_db_session.commit()


    def test_user_default_active(self, model_db_session):
        """
        Проверяет значение по умолчанию для поля is_active.

        Сценарий:
            - Создается пользователь без указания is_active
            - Проверяется, что значение устанавливается в False

        Проверки:
            - По умолчанию is_active = False
            - Пользователь неактивен до подтверждения email

        Args:
            model_db_session: Изолированная сессия базы данных

        Бизнес-логика:
            - Новые пользователи неактивны до подтверждения email
            - Требуется явная активация через подтверждение
        """

        user = User(
            email="default@example.com",
            password_hash=hash_password("password123")
        )
        model_db_session.add(user)
        model_db_session.commit()

        retrieved_user = model_db_session.query(User).filter_by(email="default@example.com").first()
        assert retrieved_user.is_active is False


    def test_user_relationships(self, model_db_session):
        """
        Проверяет связи модели User с другими моделями.

        Сценарий:
            - Создается пользователь и роль
            - Устанавливается связь через UserRole
            - Проверяются связи в обе стороны

        Проверки:
            - Связь User -> UserRole работает корректно
            - Связь User -> Role через UserRole доступна
            - Обратные связи также работают

        Args:
            model_db_session: Изолированная сессия базы данных

        Технические особенности:
            - Используется отношение один-ко-многим User -> UserRole
            - Используется отношение многие-ко-многим User <-> Role через UserRole
        """

        user = User(
            email="relations@example.com",
            password_hash=hash_password("password123")
        )
        role = Role(name="test_role")
        model_db_session.add(user)
        model_db_session.add(role)
        model_db_session.commit()

        user_role = UserRole(user_id=user.id, role_id=role.id)
        model_db_session.add(user_role)
        model_db_session.commit()

        model_db_session.refresh(user)
        model_db_session.refresh(role)

        assert len(user.user_roles) == 1
        assert user.user_roles[0].role == role
        assert len(role.user_roles) == 1
        assert role.user_roles[0].user == user


class TestRoleModel:
    """
    Тесты для модели Role.

    Проверяет функциональность модели ролей:
    - Создание и сохранение ролей
    - Ограничение уникальности названий ролей
    - Связи с пользователями
    """

    def test_role_creation(self, model_db_session):
        """
        Проверяет создание экземпляра Role и сохранение в БД.

        Сценарий:
            - Создается роль с уникальным названием
            - Роль сохраняется в базу данных
            - Данные корректно извлекаются обратно

        Проверки:
            - Роль успешно сохраняется в БД
            - Поле name содержит ожидаемое значение

        Args:
            model_db_session: Изолированная сессия базы данных
        """

        role = Role(name="moderator")
        model_db_session.add(role)
        model_db_session.commit()

        retrieved_role = model_db_session.query(Role).filter_by(name="moderator").first()
        assert retrieved_role is not None
        assert retrieved_role.name == "moderator"


    def test_role_name_unique(self, model_db_session):
        """
        Проверяет ограничение уникальности для поля name.

        Сценарий:
            - Создается первая роль с названием
            - Попытка создать вторую роль с тем же названием
            - Ожидается ошибка нарушения уникальности

        Проверки:
            - При попытке сохранить дубликат возникает исключение
            - Ограничение UNIQUE для name работает корректно

        Args:
            model_db_session: Изолированная сессия базы данных

        Важность теста:
            - Гарантирует уникальность названий ролей
            - Предотвращает дублирование ролей в системе
        """

        role1 = Role(name="unique_role")
        model_db_session.add(role1)
        model_db_session.commit()

        role2 = Role(name="unique_role")
        model_db_session.add(role2)

        with pytest.raises(Exception):
            model_db_session.commit()


class TestUserRoleModel:
    """
    Тесты для модели UserRole.

    Проверяет связующую модель многие-ко-многим:
    - Создание связей между пользователями и ролями
    - Значения по умолчанию
    - Связи с пользователями и ролями
    """

    def test_user_role_creation(self, model_db_session):
        """
        Проверяет создание экземпляра UserRole и сохранение в БД.

        Сценарий:
            - Создается пользователь и роль
            - Устанавливается связь между ними через UserRole
            - Связь сохраняется с явным указанием is_active=True

        Проверки:
            - Связь UserRole успешно сохраняется в БД
            - Связи с User и Role работают корректно
            - Поле is_active устанавливается в True

        Args:
            model_db_session: Изолированная сессия базы данных
        """

        user = User(email="ur@example.com", password_hash=hash_password("password123"))
        role = Role(name="test_role")
        model_db_session.add(user)
        model_db_session.add(role)
        model_db_session.commit()

        user_role = UserRole(user_id=user.id, role_id=role.id, is_active=True)
        model_db_session.add(user_role)
        model_db_session.commit()

        retrieved_user_role = model_db_session.query(UserRole).filter_by(user_id=user.id, role_id=role.id).first()
        assert retrieved_user_role is not None
        assert retrieved_user_role.user == user
        assert retrieved_user_role.role == role
        assert retrieved_user_role.is_active is True


    def test_user_role_default_is_active(self, model_db_session):
        """
        Проверяет значение по умолчанию для поля is_active в UserRole.

        Сценарий:
            - Создается связь UserRole без указания is_active
            - Проверяется, что значение устанавливается в True

        Проверки:
            - По умолчанию is_active = True
            - Новые связи активны по умолчанию

        Args:
            model_db_session: Изолированная сессия базы данных

        Бизнес-логика:
            - Новые назначения ролей активны по умолчанию
            - Позволяет временно деактивировать роли без удаления
        """

        user = User(email="ur_default@example.com", password_hash=hash_password("password123"))
        role = Role(name="default_role")
        model_db_session.add(user)
        model_db_session.add(role)
        model_db_session.commit()

        user_role = UserRole(user_id=user.id, role_id=role.id)
        model_db_session.add(user_role)
        model_db_session.commit()

        retrieved_user_role = model_db_session.query(UserRole).filter_by(user_id=user.id, role_id=role.id).first()
        assert retrieved_user_role.is_active is True


    def test_user_role_relationships(self, model_db_session):
        """
        Проверяет связи модели UserRole с User и Role.

        Сценарий:
            - Создается пользователь, роль и связь между ними
            - Проверяются прямые связи UserRole -> User и UserRole -> Role

        Проверки:
            - Связь UserRole.user возвращает правильного пользователя
            - Связь UserRole.role возвращает правильную роль

        Args:
            model_db_session: Изолированная сессия базы данных

        Технические детали:
            - Используются отношения многие-к-одному UserRole -> User
            - Используются отношения многие-к-одному UserRole -> Role
        """

        user = User(email="ur_rel@example.com", password_hash=hash_password("password123"))
        role = Role(name="rel_role")
        model_db_session.add(user)
        model_db_session.add(role)
        model_db_session.commit()

        user_role = UserRole(user_id=user.id, role_id=role.id)
        model_db_session.add(user_role)
        model_db_session.commit()

        model_db_session.refresh(user_role)

        assert user_role.user == user
        assert user_role.role == role
