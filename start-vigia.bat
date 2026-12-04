@echo off
setlocal enabledelayedexpansion

REM ============================================================
REM  Vigia - start script
REM  Builds/starts the full stack (ollama + api + web) via
REM  Docker Compose, waits for the API to be healthy, then
REM  opens the web GUI in the default browser.
REM ============================================================

cd /d "%~dp0"

echo.
echo   Vigia - EASM OSINT Agent
echo   ------------------------
echo.

REM --- Docker check -------------------------------------------------------
where docker >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Docker no esta instalado o no esta en el PATH.
    echo         Instala Docker Desktop: https://www.docker.com/products/docker-desktop
    pause
    exit /b 1
)

docker info >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Docker Desktop no parece estar corriendo.
    echo         Abrilo y espera a que termine de iniciar, luego volve a ejecutar este script.
    pause
    exit /b 1
)

REM --- .env bootstrap -------------------------------------------------------
if not exist ".env" (
    echo [INFO] No se encontro .env, se crea a partir de .env.example ...
    copy /y ".env.example" ".env" >nul
)

REM --- Start stack -----------------------------------------------------------
echo [INFO] Levantando ollama + api + web con Docker Compose...
docker compose up -d --build
if errorlevel 1 (
    echo [ERROR] docker compose up fallo. Revisa el log de arriba.
    pause
    exit /b 1
)

REM --- Wait for API health ----------------------------------------------------
echo [INFO] Esperando a que la API responda en http://localhost:8000/health ...

set /a attempts=0
:wait_api
set /a attempts+=1
curl -s -o nul -w "%%{http_code}" http://localhost:8000/health > "%TEMP%\vigia_health.txt" 2>nul
set /p health_code=<"%TEMP%\vigia_health.txt"
if "%health_code%"=="200" goto api_ready

if %attempts% GEQ 60 (
    echo [ERROR] La API no respondio a tiempo ^(60s^). Revisa los logs con:
    echo         docker compose logs api
    pause
    exit /b 1
)
timeout /t 1 /nobreak >nul
goto wait_api

:api_ready
echo [OK] API lista.

REM --- Wait a moment for the web container, then open the browser -------------
echo [INFO] Abriendo la interfaz web...
timeout /t 3 /nobreak >nul
start "" "http://localhost:3000"

echo.
echo   Vigia esta corriendo:
echo     - Web:  http://localhost:3000
echo     - API:  http://localhost:8000
echo     - Docs: http://localhost:8000/docs
echo.
echo   Para ver logs:      docker compose logs -f
echo   Para detener todo:  docker compose down
echo.
pause
