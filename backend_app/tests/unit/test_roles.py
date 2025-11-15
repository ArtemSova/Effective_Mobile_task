"""
Модуль unit-тестов для функции проверки ролевого доступа

Этот модуль содержит комплексные unit-тесты для функции roles_check,
которая проверяет наличие у пользователя необходимых ролей для доступа.

Основной тестируемый компонент:
    roles_check: Функция для проверки наличия активных ролей у пользователя

Особенности тестирования:
    - Использование in-memory SQLite для изолированного тестирования
    - Проверка всех возможных сценариев ролевого доступа
    - Тестирование граничных случаев и некорректных входных данных
    - Валидация бизнес-логики системы ролей
"""


from models import Base, User, Role, UserRole
from roles import roles_check
from auth import hash_password


class TestRolesCheck:
    """
    Тесты для функции roles_check из roles.py.

    Проверяет логику ролевого доступа системы:
    - Наличие активных ролей у пользователя
    - Обработку неактивных связей пользователь-роль
    - Проверку нескольких ролей (логическое ИЛИ)
    - Граничные случаи и обработку ошибок
    """

    def test_roles_check_user_has_role(self, model_db_session):
        """
        Проверяет успешную проверку доступа при наличии требуемой роли.

        Сценарий:
            - Пользователь имеет активную роль 'admin'
            - Запрашивается доступ для роли 'admin'

        Проверки:
            - Функция возвращает True
            - Подтверждает корректность работы при наличии роли

        Args:
            model_db_session: Изолированная сессия базы данных
        """

        user = User(email="test@example.com", password_hash=hash_password("password123"), is_active=True)
        role_admin = Role(name="admin")
        role_guest = Role(name="guest")

        model_db_session.add(user)
        model_db_session.add(role_admin)
        model_db_session.add(role_guest)
        model_db_session.commit()

        user_role = UserRole(user_id=user.id, role_id=role_admin.id, is_active=True)
        model_db_session.add(user_role)
        model_db_session.commit()

        result = roles_check(model_db_session, user.id, ["admin"])

        assert result is True


    def test_roles_check_user_has_inactive_role(self, model_db_session):
        """
        Проверяет отказ в доступе при неактивной связи пользователь-роль.

        Сценарий:
            - Пользователь имеет роль 'admin', но связь неактивна
            - Запрашивается доступ для роли 'admin'

        Проверки:
            - Функция возвращает False
            - Подтверждает важность флага is_active в UserRole

        Args:
            model_db_session: Изолированная сессия базы данных

        Бизнес-логика:
            - Неактивные связи игнорируются при проверке доступа
            - Позволяет временно отключать роли без удаления записей
        """

        user = User(email="test@example.com", password_hash=hash_password("password123"), is_active=True)
        role_admin = Role(name="admin")

        model_db_session.add(user)
        model_db_session.add(role_admin)
        model_db_session.commit()

        user_role = UserRole(user_id=user.id, role_id=role_admin.id, is_active=False)
        model_db_session.add(user_role)
        model_db_session.commit()

        result = roles_check(model_db_session, user.id, ["admin"])

        assert result is False


    def test_roles_check_user_does_not_have_role(self, model_db_session):
        """
        Проверяет отказ в доступе при отсутствии требуемой роли.

        Сценарий:
            - Пользователь имеет роль 'admin'
            - Запрашивается доступ для роли 'guest'

        Проверки:
            - Функция возвращает False
            - Подтверждает корректность проверки отсутствующих ролей

        Args:
            model_db_session: Изолированная сессия базы данных
        """

        user = User(email="test@example.com", password_hash=hash_password("password123"), is_active=True)
        role_admin = Role(name="admin")
        role_guest = Role(name="guest")

        model_db_session.add(user)
        model_db_session.add(role_admin)
        model_db_session.add(role_guest)
        model_db_session.commit()

        user_role = UserRole(user_id=user.id, role_id=role_admin.id, is_active=True)
        model_db_session.add(user_role)
        model_db_session.commit()

        result = roles_check(model_db_session, user.id, ["guest"])

        assert result is False


    def test_roles_check_user_has_one_of_multiple_roles(self, model_db_session):
        """
        Проверяет успешную проверку доступа при наличии хотя бы одной из требуемых ролей.

        Сценарий:
            - Пользователь имеет роль 'guest'
            - Запрашивается доступ для ролей ['admin', 'guest'] (логическое ИЛИ)

        Проверки:
            - Функция возвращает True
            - Подтверждает корректность логики ИЛИ при проверке нескольких ролей

        Args:
            model_db_session: Изолированная сессия базы данных

        Логика доступа:
            - Достаточно одной активной роли из списка required_roles
            - Соответствует принципу наименьших привилегий
        """

        user = User(email="test@example.com", password_hash=hash_password("password123"), is_active=True)
        role_admin = Role(name="admin")
        role_guest = Role(name="guest")
        role_moderator = Role(name="moderator")

        model_db_session.add(user)
        model_db_session.add(role_admin)
        model_db_session.add(role_guest)
        model_db_session.add(role_moderator)
        model_db_session.commit()

        user_role = UserRole(user_id=user.id, role_id=role_guest.id, is_active=True)
        model_db_session.add(user_role)
        model_db_session.commit()

        result = roles_check(model_db_session, user.id, ["admin", "guest"])

        assert result is True


    def test_roles_check_user_has_none_of_multiple_roles(self, model_db_session):
        """
        Проверяет отказ в доступе при отсутствии всех требуемых ролей.

        Сценарий:
            - Пользователь имеет роль 'user'
            - Запрашивается доступ для ролей ['admin', 'guest']

        Проверки:
            - Функция возвращает False
            - Подтверждает строгость проверки при отсутствии всех требуемых ролей

        Args:
            model_db_session: Изолированная сессия базы данных
        """

        user = User(email="test@example.com", password_hash=hash_password("password123"), is_active=True)
        role_admin = Role(name="admin")
        role_guest = Role(name="guest")
        role_moderator = Role(name="moderator")

        model_db_session.add(user)
        model_db_session.add(role_admin)
        model_db_session.add(role_guest)
        model_db_session.add(role_moderator)
        model_db_session.commit()

        role_user = Role(name="user")
        model_db_session.add(role_user)
        model_db_session.commit()
        user_role = UserRole(user_id=user.id, role_id=role_user.id, is_active=True)
        model_db_session.add(user_role)
        model_db_session.commit()

        result = roles_check(model_db_session, user.id, ["admin", "guest"])

        assert result is False

    def test_roles_check_empty_role_list(self, model_db_session):
        """
        Проверяет обработку пустого списка требуемых ролей.

        Сценарий:
            - Пользователь имеет роль 'admin'
            - Запрашивается доступ для пустого списка ролей []

        Проверки:
            - Функция возвращает False
            - Корректная обработка edge case с пустым списком

        Args:
            model_db_session: Изолированная сессия базы данных

        Бизнес-логика:
            - Пустой список ролей означает отсутствие требований к доступу
            - Но функция интерпретирует это как "нет подходящих ролей"
        """

        user = User(email="test@example.com", password_hash=hash_password("password123"), is_active=True)
        role_admin = Role(name="admin")

        model_db_session.add(user)
        model_db_session.add(role_admin)
        model_db_session.commit()

        user_role = UserRole(user_id=user.id, role_id=role_admin.id, is_active=True)
        model_db_session.add(user_role)
        model_db_session.commit()

        result = roles_check(model_db_session, user.id, [])

        assert result is False


    def test_roles_check_nonexistent_role(self, model_db_session):
        """
        Проверяет обработку несуществующих ролей в списке требований.

        Сценарий:
            - Пользователь имеет роль 'admin'
            - Запрашивается доступ для ролей ['admin', 'nonexistent']

        Проверки:
            - Функция возвращает True (пользователь имеет 'admin')
            - Несуществующие роли игнорируются в проверке

        Args:
            model_db_session: Изолированная сессия базы данных

        Логика работы:
            - Функция ищет ID существующих ролей по именам
            - Несуществующие роли исключаются из проверки
            - Проверяется наличие существующих ролей у пользователя
        """

        user = User(email="test@example.com", password_hash=hash_password("password123"), is_active=True)
        role_admin = Role(name="admin")

        model_db_session.add(user)
        model_db_session.add(role_admin)
        model_db_session.commit()

        user_role = UserRole(user_id=user.id, role_id=role_admin.id, is_active=True)
        model_db_session.add(user_role)
        model_db_session.commit()

        result = roles_check(model_db_session, user.id, ["admin", "nonexistent"])

        assert result is True


    def test_roles_check_all_roles_nonexistent(self, model_db_session):
        """
        Проверяет обработку случая, когда все требуемые роли не существуют.

        Сценарий:
            - Пользователь имеет роль 'admin'
            - Запрашивается доступ для несуществующих ролей ['nonexistent1', 'nonexistent2']

        Проверки:
            - Функция возвращает False
            - Корректная обработка полностью невалидного списка ролей

        Args:
            model_db_session: Изолированная сессия базы данных

        Логика работы:
            - Поиск ID ролей возвращает пустой список
            - Если role_ids пуст, функция сразу возвращает False
        """

        user = User(email="test@example.com", password_hash=hash_password("password123"), is_active=True)
        role_admin = Role(name="admin")

        model_db_session.add(user)
        model_db_session.add(role_admin)
        model_db_session.commit()

        user_role = UserRole(user_id=user.id, role_id=role_admin.id, is_active=True)
        model_db_session.add(user_role)
        model_db_session.commit()

        result = roles_check(model_db_session, user.id, ["nonexistent1", "nonexistent2"])

        assert result is False

    def test_roles_check_user_id_not_found(self, model_db_session):
        """
        Проверяет обработку несуществующего пользователя.

        Сценарий:
            - Запрашивается проверка ролей для несуществующего user_id
            - Роль 'admin' существует в системе

        Проверки:
            - Функция возвращает False
            - Корректная обработка невалидного user_id

        Args:
            model_db_session: Изолированная сессия базы данных

        Логика работы:
            - Поиск связей UserRole для несуществующего user_id возвращает None
            - Функция корректно обрабатывает отсутствие пользователя
        """

        role_admin = Role(name="admin")
        model_db_session.add(role_admin)
        model_db_session.commit()

        result = roles_check(model_db_session, 999, ["admin"])

        assert result is False
