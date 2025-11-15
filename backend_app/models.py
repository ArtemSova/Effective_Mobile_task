"""Модуль определяет SQLAlchemy ORM модели для пользователей, ролей и их связей."""

from datetime import datetime
from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey
from sqlalchemy.orm import declarative_base, relationship


Base = declarative_base()

class User(Base):
    """
    Модель пользователя системы.

    Представляет зарегистрированного пользователя с персональными данными
    и статусом активности.

    Атрибуты:
        id (int): Уникальный идентификатор пользователя (первичный ключ)
        first_name (str): Имя пользователя (макс. 50 символов)
        last_name (str): Фамилия пользователя (макс. 50 символов)
        patronymic (str): Отчество пользователя (макс. 50 символов)
        email (str): Email адрес (уникальный, обязательный)
        password_hash (str): Хеш пароля пользователя (обязательный)
        is_active (bool): Флаг активности аккаунта (по умолчанию False)
        created_at (datetime): Дата и время создания записи
        updated_at (datetime): Дата и время последнего обновления
        user_roles (relationship): Связь с ролями пользователя через UserRole

    Связи:
        user_roles: Один-ко-многим с UserRole

    Примечания:
        - Пользователь не активен до подтверждения email (is_active=False)
        - Пароль хранится в хешированном виде
        - Временные метки обновляются автоматически
    """

    __tablename__ = 'users'
    id = Column(Integer, primary_key=True)
    first_name = Column(String(50), info={'verbose_name': 'имя'})
    last_name = Column(String(50), info={'verbose_name': 'фамилия'})
    patronymic = Column(String(50), info={'verbose_name': 'отчество'})
    email = Column(String(100), unique=True, nullable=False, info={'verbose_name': 'email'})
    password_hash = Column(String, nullable=False, info={'verbose_name': 'хэш_пароля'})
    is_active = Column(Boolean, default=False, info={'verbose_name': 'активен'})
    created_at = Column(DateTime, default=datetime.now, info={'verbose_name': 'дата_создания'})
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now, info={'verbose_name': 'дата_обновления'})

    user_roles = relationship("UserRole", back_populates="user")

class Role(Base):
    """
    Модель ролей пользователей.

    Определяет различные уровни доступа и привилегии в системе.

    Атрибуты:
        id (int): Уникальный идентификатор роли (первичный ключ)
        name (str): Название роли (уникальное, макс. 50 символов)
        user_roles (relationship): Связь с пользователями через UserRole

    Связи:
        user_roles: Один-ко-многим с UserRole

    Примечания:
        - Названия ролей должны быть уникальными
        - Роли определяют права доступа к функционалу системы
    """

    __tablename__ = 'roles'
    id = Column(Integer, primary_key=True)
    name = Column(String(50), unique=True, info={'verbose_name': 'Название роли'})

    user_roles = relationship("UserRole", back_populates="role")

class UserRole(Base):
    """
    Связующая модель для отношений пользователей и ролей.

    Реализует отношение многие-ко-многим между User и Role
    с дополнительными атрибутами для управления доступом.

    Атрибуты:
        id (int): Уникальный идентификатор связи (первичный ключ)
        user_id (int): Внешний ключ к пользователю
        role_id (int): Внешний ключ к роли
        is_active (bool): Флаг активности связи (по умолчанию True)

    Связи:
        user: Связь с моделью User
        role: Связь с моделью Role

    Примечания:
        - Позволяет временно отключать роли для пользователей без удаления записи
        - Один пользователь может иметь несколько ролей
        - Одна роль может быть назначена нескольким пользователям
    """

    __tablename__ = 'user_roles'
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey('users.id'), info={'verbose_name': 'id_пользователя'})
    role_id = Column(Integer, ForeignKey('roles.id'), info={'verbose_name': 'id_роли'})
    is_active = Column(Boolean, default=True, info={'verbose_name': 'активна'})

    user = relationship("User", back_populates="user_roles")
    role = relationship("Role", back_populates="user_roles")
