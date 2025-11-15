"""
Модуль фикстур для тестирования приложения аутентификации и управления пользователями

Этот модуль предоставляет набор фикстур Pytest для тестирования компонентов системы:
- Создание и управление тестовой базой данных PostgreSQL
- Инициализация таблиц и тестовых данных
- Мокирование внешних зависимостей (email, токены)
- Подготовка тестовых пользователей и ролей

Фикстуры организованы по уровням scope:
    session: Тестовая БД создается один раз на всю сессию тестов
    function: Сессии и данные создаются для каждого теста (изоляция)

Зависимости:
    pytest: Фреймворк для тестирования
    unittest.mock: Мокирование объектов и функций
    sqlalchemy: ORM для работы с базой данных
    sqlalchemy_utils: Утилиты для управления БД
    models: Модели SQLAlchemy (User, Role, UserRole)
    auth: Функции хеширования паролей
    dotenv: Загрузка переменных окружения

Основные группы фикстур:
    1. Управление тестовой БД - создание, удаление, таблицы
    2. Тестовые данные - пользователи, роли, связи
    3. Моки внешних сервисов - email, аутентификация
    4. Вспомогательные моки - HTTP обработчики, сессии БД
"""

import os
import pytest
from dotenv import load_dotenv
from unittest.mock import Mock, patch
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy_utils import database_exists, create_database, drop_database

from api import service_handlers
from models import Base, User, Role, UserRole
from auth import hash_password



load_dotenv()


@pytest.fixture(scope="session")
def base_db_url():
    """
    Возвращает строку подключения к основной БД из .env.

    Returns:
        str: Строка подключения к основной базе данных в формате:
             postgresql://user:password@host:port/database_name

    Используемые переменные окружения:
        DB_USER: Имя пользователя БД
        DB_PASSWORD: Пароль пользователя БД
        DB_HOST: Хост БД
        DB_PORT: Порт БД
        DB_NAME: Имя основной БД
    """
    return f"postgresql://{os.getenv('DB_USER')}:{os.getenv('DB_PASSWORD')}@{os.getenv('DB_HOST')}:{os.getenv('DB_PORT')}/{os.getenv('DB_NAME')}"


@pytest.fixture(scope="session")
def test_db_url(base_db_url):
    """
    Возвращает строку подключения к тестовой БД.

    Args:
        base_db_url: Фикстура с URL основной БД

    Returns:
        str: Строка подключения к тестовой БД. Имя тестовой БД формируется
             добавлением суффикса '_test' к имени основной БД.

    Пример:
        Основная БД: myapp → Тестовая БД: myapp_test
    """

    main_db_name = os.getenv('DB_NAME')
    test_db_name = f"{main_db_name}_test"
    return base_db_url.replace(f"/{main_db_name}", f"/{test_db_name}")


@pytest.fixture(scope="session")
def setup_test_db(test_db_url):     # pylint: disable=redefined-outer-name
    """
    Создает тестовую БД перед запуском тестов и удаляет после завершения.

    Args:
        test_db_url: Фикстура с URL тестовой БД

    Yields:
        str: URL тестовой БД для использования в других фикстурах

    Процесс:
        1. Проверяет существование тестовой БД и удаляет если существует
        2. Создает новую тестовую БД
        3. Передает управление тестам
        4. После завершения всех тестов отключает активные соединения и удаляет БД

    Особенности:
        - Использует временное подключение к БД 'postgres' для управления
        - Принудительно завершает активные соединения перед удалением БД
        - Scope: session - выполняется один раз для всей сессии тестов
    """

    if database_exists(test_db_url):
        drop_database(test_db_url)
    create_database(test_db_url)
    yield test_db_url

    # Удаление БД после завершения сессии тестов
    # Пытается сначала отключить всех пользователей
    temp_engine = create_engine(f"postgresql://{os.getenv('DB_USER')}:{os.getenv('DB_PASSWORD')}@{os.getenv('DB_HOST')}:{os.getenv('DB_PORT')}/postgres")
    with temp_engine.connect() as conn:
        conn = conn.execution_options(autocommit=False)
        conn.execute(text(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :db_name AND pid <> pg_backend_pid();"
        ), {"db_name": test_db_url.split('/')[-1]})
        conn.commit()
    temp_engine.dispose()


@pytest.fixture
def engine(setup_test_db):
    """
    Создает движок SQLAlchemy для тестовой БД PostgreSQL.

    Args:
        setup_test_db: Фикстура с URL тестовой БД

    Yields:
        Engine: SQLAlchemy engine для тестовой БД

    Особенности:
        - Включен echo=True для отладки SQL-запросов
        - Движок автоматически закрывается после использования
        - Scope: function - создается для каждого теста
    """

    engine_instance = create_engine(setup_test_db, echo=True)
    yield engine_instance
    engine_instance.dispose()


@pytest.fixture
def tables(engine):
    """
    Создает все таблицы в тестовой БД и инициализирует начальные данные (роли).

    Args:
        engine: Фикстура движка SQLAlchemy

    Yields:
        None: Управление передается тесту

    Процесс:
        1. Создает все таблицы на основе моделей SQLAlchemy
        2. Добавляет стандартные роли (admin, guest) если они отсутствуют
        3. Передает управление тесту
        4. Таблицы не удаляются явно (БД будет удалена после сессии)

    Инициализированные роли:
        - admin: Роль администратора
        - guest: Гостевая роль
    """

    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    db = Session()

    try:
        admin_role = db.query(Role).filter(Role.name == "admin").first()
        if not admin_role:
            db.add(Role(name="admin"))
        guest_role = db.query(Role).filter(Role.name == "guest").first()
        if not guest_role:
            db.add(Role(name="guest"))
        db.commit()
    finally:
        db.close()
    yield


@pytest.fixture
def db_session(engine, tables):
    """
    Создает сессию БД для теста с транзакционной изоляцией.

    Args:
        engine: Фикстура движка SQLAlchemy
        tables: Фикстура создания таблиц

    Yields:
        Session: SQLAlchemy сессия для тестовой БД

    Особенности:
        - Каждый тест работает в отдельной транзакции
        - После теста транзакция откатывается (все изменения отменяются)
        - Гарантирует изоляцию тестов друг от друга
        - Scope: function - создается для каждого теста
    """

    connection = engine.connect()
    transaction = connection.begin()
    Session = sessionmaker(bind=connection)
    session = Session()

    yield session

    session.close()
    transaction.rollback()
    connection.close()


@pytest.fixture
def sample_user_data():
    """
    Возвращает словарь с тестовыми данными пользователя.

    Returns:
        dict: Тестовые данные пользователя с полями:
            - first_name: Имя
            - last_name: Фамилия
            - patronymic: Отчество
            - email: Email адрес
            - password: Пароль
            - confirm_password: Подтверждение пароля
    """

    return {
        "first_name": "Юзер",
        "last_name": "Такойто",
        "patronymic": "Батькович",
        "email": "test@example.com",
        "password": "test_password123",
        "confirm_password": "test_password123"
    }


@pytest.fixture
def sample_user(db_session, sample_user_data):
    """
    Создает и возвращает пользователя в тестовой БД.

    Args:
        db_session: Фикстура сессии БД
        sample_user_data: Фикстура тестовых данных пользователя

    Returns:
        User: Объект пользователя с заполненными данными

    Особенности:
        - Пароль хешируется перед сохранением
        - Пользователь создается как активный (is_active=True)
        - Объект коммитится и обновляется в сессии
    """

    user = User(
        first_name=sample_user_data['first_name'],
        last_name=sample_user_data['last_name'],
        patronymic=sample_user_data['patronymic'],
        email=sample_user_data['email'],
        password_hash=hash_password(sample_user_data['password']),
        is_active=True # Для тестов можно сразу активировать
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture
def sample_admin_role(db_session):
    """
    Возвращает роль 'admin' из тестовой БД.

    Args:
        db_session: Фикстура сессии БД

    Returns:
        Role: Объект роли 'admin'

    Особенности:
        - Создает роль если она отсутствует в сессии
        - Коммитит изменения в БД
        - Обновляет объект для получения сгенерированного ID
    """

    role = db_session.query(Role).filter(Role.name == 'admin').first()
    if not role:
        role = Role(name='admin')
        db_session.add(role)
        db_session.commit()
        db_session.refresh(role) # Обновляем объект, чтобы получить ID, если он был сгенерирован БД
    return role


@pytest.fixture
def sample_guest_role(db_session):
    """
    Возвращает роль 'guest' из тестовой БД.

    Args:
        db_session: Фикстура сессии БД

    Returns:
        Role: Объект роли 'guest'

    Особенности:
        - Создает роль если она отсутствует в сессии
        - Коммитит изменения в БД
        - Обновляет объект для получения сгенерированного ID
    """

    role = db_session.query(Role).filter(Role.name == 'guest').first()
    if not role:
        role = Role(name='guest')
        db_session.add(role)
        db_session.commit()
        db_session.refresh(role)
    return role


@pytest.fixture
def sample_user_with_admin_role(db_session, sample_user, sample_admin_role):
    """
    Создает связь пользователя с ролью 'admin'.

    Args:
        db_session: Фикстура сессии БД
        sample_user: Фикстура тестового пользователя
        sample_admin_role: Фикстура роли администратора

    Returns:
        User: Объект пользователя с назначенной ролью admin

    Особенности:
        - Проверяет существование связи перед созданием
        - Активирует существующую связь если она неактивна
        - Гарантирует активную связь пользователь-роль
    """

    existing_user_role = db_session.query(UserRole).filter(
        UserRole.user_id == sample_user.id,
        UserRole.role_id == sample_admin_role.id
    ).first()

    if not existing_user_role:
        user_role = UserRole(user_id=sample_user.id, role_id=sample_admin_role.id, is_active=True)
        db_session.add(user_role)
        db_session.commit()
    else:
        # Если связь уже есть, убедимся, что она активна
        if not existing_user_role.is_active:
            existing_user_role.is_active = True
            db_session.commit()
    return sample_user


@pytest.fixture
def model_tables(engine):
    """
    Создает все таблицы перед тестом и удаляет после завершения.

    Args:
        engine: Фикстура SQLite движка

    Yields:
        None: Управление передается тесту

    Процесс:
        - Создание всех таблиц на основе моделей Base
        - Выполнение теста
        - Удаление всех таблиц после теста
    """

    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def model_db_session(engine, model_tables):
    """
    Создает изолированную сессию базы данных для теста test_models.py.

    Args:
        engine: Фикстура SQLite движка
        tables: Фикстура создания таблиц

    Yields:
        Session: SQLAlchemy сессия для работы с БД

    Особенности:
        - Сессия автоматически закрывается после теста
        - Каждый тест получает чистую сессию
        - Изменения не сохраняются между тестами
    """

    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()


# --- Фикстуры для моков внешних сервисов ---
@pytest.fixture
def mock_send_confirmation_email():
    """
    Мок для email_service.send_confirmation_email.

    Yields:
        Mock: Мок-объект функции отправки email

    Использование:
        def test_something(mock_send_confirmation_email):
            # Тестируемый код, который вызывает send_confirmation_email
            mock_send_confirmation_email.assert_called_once_with(...)
    """

    with patch('email_service.send_confirmation_email') as mock:
        yield mock


@pytest.fixture
def mock_verify_token_from_header():
    """
    Мок для middleware.verify_token_from_header.

    Yields:
        Mock: Мок-объект функции верификации токена

    Использование:
        def test_auth(mock_verify_token_from_header):
            mock_verify_token_from_header.return_value = 123  # user_id
            # Тестируемый код, который требует аутентификации
    """

    with patch('api.middleware.verify_token_from_header') as mock:
        yield mock


@pytest.fixture
def mock_handler():
    """
    Возвращает мок-объект BaseHTTPRequestHandler.

    Returns:
        Mock: Мок-объект с базовой конфигурацией HTTP обработчика

    Атрибуты мока:
        - headers: Пустой словарь заголовков
        - path: Тестовый путь '/test'
        - rfile.read: Возвращает пустые bytes
        - send_response: Mock метод
        - end_headers: Mock метод
        - wfile.write: Mock метод
    """

    handler = Mock()
    handler.headers = {}
    handler.path = '/test'
    handler.rfile.read.return_value = b''
    handler.send_response = Mock()
    handler.end_headers = Mock()
    handler.wfile.write = Mock()
    return handler


@pytest.fixture
def mock_get_db(db_session):
    """
    Мок для db.get_db, возвращающий тестовую сессию.

    Args:
        db_session: Фикстура тестовой сессии БД

    Yields:
        Mock: Мок-объект, возвращающий итератор с тестовой сессией

    Использование:
        Для тестов handlers из модуля api.account_handlers.
        Позволяет подменить реальный генератор сессии get_db на сессию, использующую нашу тестовую БД.
    """

    with patch('api.account_handlers.get_db') as mock:
        mock.return_value = iter([db_session])
        yield mock


@pytest.fixture
def mock_get_db_service(db_session):
    """
    Мок для db.get_db, возвращающий тестовую сессию.

    Args:
        db_session: Фикстура тестовой сессии БД

    Yields:
        Mock: Мок-объект, возвращающий итератор с тестовой сессией

    Использование:
        Для тестов handlers из модуля api.service_handlers
    """

    with patch('api.service_handlers.get_db') as mock:
        mock.return_value = iter([db_session])
        yield mock


@pytest.fixture
def override_get_db(db_session):
    """
    Переопределяет get_db внутри api.service_handlers для использования тестовой сессии.

    Args:
        db_session: Фикстура тестовой сессии БД

    Yields:
        None: Управление передается тесту

    Процесс:
        1. Сохраняет оригинальную функцию get_db
        2. Заменяет get_db на функцию, возвращающую тестовую сессию
        3. Выполняет тест
        4. Восстанавливает оригинальную функцию

    Особенности:
        - Используется для теста test_add_role_success_admin
        - Прямое переопределение вместо мокирования через patch
    """

    def _override():
        yield db_session

    old = service_handlers.get_db
    service_handlers.get_db = _override

    yield

    service_handlers.get_db = old


@pytest.fixture
def override_get_db_as_next(db_session):
    """
    Фикстура для мокирования вызова next(get_db()) в обработчиках.

    Заменяет вызовы next(get_db()) в модулях api.account_handlers и api.service_handlers
    на предоставленную тестовую сессию db_session, что позволяет:
    - Избежать исчерпания генератора get_db()
    - Использовать одну транзакционную сессию для всего теста
    - Обеспечить изоляцию тестов

    Args:
        db_session: Фикстура тестовой сессии БД

    Yields:
        None: Моки активны в течение выполнения теста
    """

    with patch('api.account_handlers.next') as mock_next_acc, \
         patch('api.service_handlers.next') as mock_next_serv:

        # next(get_db()) -> db_session
        mock_next_acc.return_value = db_session
        mock_next_serv.return_value = db_session

        yield


@pytest.fixture
def inactive_sample_user(db_session, sample_user_data):
    """
    Создает и возвращает неактивного пользователя в тестовой БД.

    Args:
        db_session: Фикстура сессии базы данных
        sample_user_data: Фикстура тестовых данных пользователя

    Returns:
        User: Объект неактивного пользователя

    Используется для тестирования сценариев с неподтвержденными
    пользователями в test_service_handlers_db.py.
    """

    user = User(
        first_name=sample_user_data['first_name'],
        last_name=sample_user_data['last_name'],
        patronymic=sample_user_data['patronymic'],
        email=sample_user_data['email'],
        password_hash=hash_password(sample_user_data['password']),
        is_active=False
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user
