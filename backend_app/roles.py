"""
Модуль проверки прав доступа

Этот модуль предоставляет функцию для проверки наличия у пользователя
необходимых ролей для доступа к определенным ресурсам системы.

Основная функция:
    roles_check(): Проверяет наличие активных ролей у пользователя

Зависимости:
    sqlalchemy.orm: Session для типизации
"""

from sqlalchemy.orm import Session

from models import UserRole, Role


def roles_check(db: Session, user_id: int, role_names: list[str]) -> bool:
    """
     Проверяет, есть ли у пользователя с ID `user_id` хотя бы одна активная роль
     из списка `role_names`.

     Args:
         db (Session): Сессия базы данных SQLAlchemy
         user_id (int): ID пользователя для проверки
         role_names (list[str]): Список названий ролей для проверки

     Returns:
         bool: True если пользователь имеет хотя бы одну из указанных активных ролей,
               False в противном случае

     Процесс проверки:
         1. Получение ID ролей по их названиям из базы данных
         2. Если ни одной роли не найдено - возврат False
         3. Проверка наличия активной связи между пользователем и любой из ролей
         4. Возврат результата проверки

     Логика:
         - Используется логическое ИЛИ: достаточно одной роли из списка
         - Проверяются только активные связи (UserRole.is_active == True)
         - Роли должны существовать в системе

     Особенности:
         - Функция возвращает False если передан пустой список ролей
         - Функция возвращает False если ни одна из ролей не найдена в системе
         - Проверяется именно активная связь пользователь-роль
     """

    role_ids = db.query(Role.id).filter(Role.name.in_(role_names)).all()
    role_ids = [rid[0] for rid in role_ids]

    if not role_ids:
        return False

    exists = db.query(UserRole).filter(
        UserRole.user_id == user_id,
        UserRole.role_id.in_(role_ids),
        UserRole.is_active == True              # pylint: disable=singleton-comparison
    ).first() is not None

    return exists
