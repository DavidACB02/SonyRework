@echo off
chcp 65001 >nul 2>&1
title Sony SNC-RZ25P - Panel de Control

echo.
echo  ============================================
echo   Sony SNC-RZ25P - Panel de Control Moderno
echo  ============================================
echo.

:: Moverse al directorio donde esta el .bat
cd /d "%~dp0"

:: Verificar Node.js
node --version >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Node.js no esta instalado.
    echo.
    echo  Descargalo desde: https://nodejs.org
    echo  Instala la version LTS y vuelve a ejecutar este script.
    echo.
    pause
    exit /b 1
)

for /f "tokens=*" %%v in ('node --version') do set NODE_VER=%%v
echo  [OK] Node.js detectado: %NODE_VER%
echo.

:: Verificar que exista la carpeta de la app
if not exist "server.js" (
    echo  [ERROR] No se encontro server.js
    echo  Asegurate de que el .bat este dentro de la carpeta sony-deploy\
    echo.
    pause
    exit /b 1
)

:: Instalar dependencias
echo  Instalando dependencias (solo la primera vez)...
cd /d "%~dp0"
npm install --silent 2>nul
if %errorlevel% neq 0 (
    echo.
    echo  [ERROR] Fallo npm install. Verifica tu conexion a internet.
    pause
    exit /b 1
)
echo  [OK] Dependencias listas.
echo.

:: Abrir navegador tras 2 segundos
start "" cmd /c "timeout /t 2 >nul && start http://localhost:3000"

:: Iniciar servidor
echo  --------------------------------------------
echo   Servidor corriendo en http://localhost:3000
echo   Cierra esta ventana para detener el servidor
echo  --------------------------------------------
echo.

node server.js

pause
