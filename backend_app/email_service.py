"""
Модуль для отправки email-уведомлений

Этот модуль предоставляет функциональность для отправки email сообщений
через SMTP сервер с поддержкой SSL/TLS. Используется для отправки
подтверждающих писем при регистрации пользователей.

Основные возможности:
- Отправка email через SMTP с SSL/TLS поддержкой
- Форматирование текстовых сообщений
- Логирование процесса отправки и ошибок

Зависимости:
    smtplib: для работы с SMTP протоколом
    email.mime.text: для создания MIME сообщений
    dotenv: для загрузки переменных окружения
    os: для доступа к переменным окружения
    logging: для логирования операций

Переменные окружения (должны быть указаны в .env файле):
    EMAIL_HOST: SMTP сервер для отправки почты
    EMAIL_PORT: порт SMTP сервера
    EMAIL_HOST_USER: email адрес отправителя
    EMAIL_HOST_PASSWORD: пароль для аутентификации на SMTP сервере
    EMAIL_USE_SSL: использовать ли SSL соединение ('True' или 'False')
"""

import smtplib
import os
import logging
from email.mime.text import MIMEText
from dotenv import load_dotenv


logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

load_dotenv()

EMAIL_HOST = os.getenv('EMAIL_HOST')
EMAIL_PORT = int(os.getenv('EMAIL_PORT'))
EMAIL_HOST_USER = os.getenv('EMAIL_HOST_USER')
EMAIL_HOST_PASSWORD = os.getenv('EMAIL_HOST_PASSWORD')
EMAIL_USE_SSL = os.getenv('EMAIL_USE_SSL') == 'True'

def send_confirmation_email(to_email: str, token: str):
    """
    Отправляет email для подтверждения регистрации.

    Args:
        to_email (str): Email адрес получателя
        token (str): JWT токен для подтверждения email

    Процесс отправки:
        1. Создание MIME сообщения с ссылкой подтверждения
        2. Подключение к SMTP серверу (с SSL или без)
        3. Аутентификация на SMTP сервере
        4. Отправка сообщения
        5. Закрытие соединения

    Логирование:
        - Информационные сообщения на каждом этапе отправки
        - Ошибки в случае сбоя отправки

    Raises:
        Exception: Любые ошибки при подключении или отправке логируются
                  но не пробрасываются дальше
    """

    logging.info("Попытка отправки письма на %s", to_email)
    try:
        msg = MIMEText(f"Подтвердите ваш email по ссылке: http://localhost:8000/confirm/{token}")
        msg['Subject'] = 'Подтверждение email'
        msg['From'] = EMAIL_HOST_USER
        msg['To'] = to_email

        if EMAIL_USE_SSL:
            server = smtplib.SMTP_SSL(EMAIL_HOST, EMAIL_PORT)
        else:
            server = smtplib.SMTP(EMAIL_HOST, EMAIL_PORT)

        logging.info("Подключение к SMTP-серверу...")
        server.login(EMAIL_HOST_USER, EMAIL_HOST_PASSWORD)
        logging.info("Успешный вход в SMTP.")
        server.send_message(msg)
        logging.info("Письмо отправлено.")
        server.quit()
    except (smtplib.SMTPException, ConnectionError, TimeoutError) as e:
        logging.error("Ошибка при отправке письма: %s", e)
