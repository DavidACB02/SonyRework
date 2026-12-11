@echo off
title Sony IPELA - Monitor Multi-Camara v3

set PATH=%PATH%;C:\Program Files\nodejs;%APPDATA%\npm

echo.
echo  ============================================
echo   Sony IPELA - Monitor Multi-Camara v3.0
echo  ============================================
echo.

cd /d "%~dp0"

node --version >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Node.js no encontrado.
    echo  Descargalo desde: https://nodejs.org
    pause
    exit /b 1
)
for /f "tokens=*" %%v in ('node --version') do set NODE_VER=%%v
echo  [OK] Node.js: %NODE_VER%

if not exist "server.js" (
    echo  [ERROR] No se encontro server.js
    pause
    exit /b 1
)

cd /d "%~dp0"

if not exist "node_modules\express" (
    echo  Instalando dependencias...
    call npm.cmd install
    if not exist "node_modules\express" (
        echo  [ERROR] Fallo npm install.
        pause
        exit /b 1
    )
    echo  [OK] Dependencias instaladas.
) else (
    echo  [OK] Dependencias presentes.
)

echo.
echo  Primera ejecucion: se pediran dos claves:
echo    1. Clave maestra  - cifra datos en disco
echo    2. Contrasena web - para el login en el navegador
echo.
echo  Ejecuciones posteriores: solo la clave maestra.
echo.

start "" cmd /c "timeout /t 5 >nul && start http://localhost:3000"

echo  --------------------------------------------
echo   Servidor en: http://localhost:3000
echo   Cierra esta ventana para detener
echo  --------------------------------------------
echo.

node server.js

echo.
echo  Servidor detenido.
pause
