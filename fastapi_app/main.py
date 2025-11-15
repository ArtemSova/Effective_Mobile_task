from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import requests
import secrets
from typing import Dict, Any


BACKEND_BASE_URL = "http://localhost:8000"
COOKIE_SESSION_ID_KEY = "web-app-session-id"

COOKIES: Dict[str, Dict[str, Any]] = {}

app = FastAPI()


class RegisterRequest(BaseModel):
    first_name: str
    last_name: str
    patronymic: str = None
    email: str
    password: str
    confirm_password: str

class LoginRequest(BaseModel):
    email: str
    password: str


def get_session_token(request: Request) -> str:
    session_id = request.cookies.get(COOKIE_SESSION_ID_KEY)
    if not session_id or session_id not in COOKIES:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return COOKIES[session_id].get("token")

def set_session_token(response: JSONResponse, token: str) -> str:
    session_id = secrets.token_urlsafe(32)
    COOKIES[session_id] = {"token": token}
    response.set_cookie(key=COOKIE_SESSION_ID_KEY, value=session_id, httponly=True)
    return session_id

def remove_session_token(request: Request, response: JSONResponse):
    session_id = request.cookies.get(COOKIE_SESSION_ID_KEY)
    if session_id and session_id in COOKIES:
        del COOKIES[session_id]
    response.delete_cookie(COOKIE_SESSION_ID_KEY)

def check_access_via_backend(token: str, required_roles: list[str]) -> bool:
    response = requests.post(
        f"{BACKEND_BASE_URL}/check_access",
        headers={"Authorization": f"Bearer {token}"},
        json={"required_roles": required_roles}
    )
    if response.status_code == 200:
        return response.json().get("allowed", False)
    return False


# ----- Эндпоинты -----

@app.post("/registration")
def registration(data: RegisterRequest):  # <-- Всё ещё ожидает JSON-тело
    response = requests.post(f"{BACKEND_BASE_URL}/register", json=data.dict())
    if response.status_code == 201:
        return response.json()
    else:
        raise HTTPException(status_code=response.status_code, detail=response.json())

@app.post("/login")
def login(data: LoginRequest):  # <-- Всё ещё ожидает JSON-тело
    response = requests.post(f"{BACKEND_BASE_URL}/login", json=data.dict())
    if response.status_code == 200:
        backend_response = response.json()
        token = backend_response.get("token")

        if not token:
            raise HTTPException(status_code=500, detail="Token not found in backend response")

        json_response = JSONResponse(content=backend_response)
        set_session_token(json_response, token)
        return json_response
    else:
        raise HTTPException(status_code=response.status_code, detail=response.json())

@app.post("/logout")
def logout(request: Request):
    token = get_session_token(request)
    # Отправляем logout в бэкенд с токеном
    response = requests.post(f"{BACKEND_BASE_URL}/logout", headers={"Authorization": f"Bearer {token}"})

    json_response = JSONResponse(content=response.json() if response.content else {"message": "Logged out"})
    remove_session_token(request, json_response)
    return json_response

@app.get("/admin_access")
def admin_access(request: Request):
    token = get_session_token(request)
    if check_access_via_backend(token, ["admin"]):
        return {"message": "Привет Админ!"}
    else:
        raise HTTPException(status_code=403, detail="В доступе отказано!")

@app.get("/user_access")
def user_access(request: Request):
    token = get_session_token(request)
    if check_access_via_backend(token, ["admin", "guest"]):
        return {"message": "Добро пожаловать!"}
    else:
        raise HTTPException(status_code=403, detail="В доступе отказано!")

