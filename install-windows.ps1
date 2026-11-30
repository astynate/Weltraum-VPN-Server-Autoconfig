# Переходим в папку, где лежит этот файл
$APP_DIR = $PSScriptRoot

# Проверяем Python
if (!(Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "Сначала установи Python: https://www.python.org/downloads/"
    exit 1
}

# Создаём виртуальное окружение
python -m venv "$APP_DIR\venv"

# Устанавливаем библиотеки
& "$APP_DIR\venv\Scripts\python.exe" -m pip install --upgrade pip
& "$APP_DIR\venv\Scripts\pip.exe" install fastapi uvicorn pydantic

# Запускаем API
Set-Location $APP_DIR
& "$APP_DIR\venv\Scripts\python.exe" -m uvicorn server.app:app --host 127.0.0.1 --port 8000