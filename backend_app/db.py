"""
Модуль для работы с базой данных

Этот модуль предоставляет конфигурацию подключения к PostgreSQL базе данных
и управление сессиями SQLAlchemy для работы с БД.

Основные компоненты:
- Создание engine для подключения к БД
- Настройка sessionmaker для создания сессий
- Генератор сессий для dependency injection

Зависимости:
    sqlalchemy: ORM и инструменты для работы с БД
    dotenv: загрузка переменных окружения
    os: доступ к переменным окружения

Переменные окружения (должны быть указаны в .env файле):
    DB_USER: пользователь базы данных
    DB_PASSWORD: пароль пользователя
    DB_HOST: хост базы данных
    DB_PORT: порт базы данных
    DB_NAME: название базы данных
"""

import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from dotenv import load_dotenv


load_dotenv()

DATABASE_URL = (f"postgresql://{os.getenv('DB_USER')}:{os.getenv('DB_PASSWORD')}@{os.getenv('DB_HOST')}:"
                f"{os.getenv('DB_PORT')}/{os.getenv('DB_NAME')}")

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(bind=engine)

def get_db():
    """
    Генератор сессий базы данных для dependency injection.

    Yields:
        Session: Сессия SQLAlchemy для работы с БД

    Гарантирует:
        - Автоматическое закрытие сессии после использования
        - Корректное освобождение ресурсов даже при возникновении исключений

    Использование в FastAPI:
        @app.get("/items/")
        def read_items(db: Session = Depends(get_db)):
            return db.query(Item).all()

    Использование в других контекстах:
        db = next(get_db())
        try:
            # работа с БД
        finally:
            db.close()

    Пример:
        # В обработчике запроса
        db = next(get_db())
        users = db.query(User).all()
        db.close()
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
