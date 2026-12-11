#!/bin/bash

echo ""
echo " ╔══════════════════════════════════════════════╗"
echo " ║   Sony SNC-RZ25P — Panel de Control Moderno ║"
echo " ╚══════════════════════════════════════════════╝"
echo ""

# ── Verificar Node.js ──────────────────────────────────────────────────────
if ! command -v node &> /dev/null; then
    echo " [ERROR] Node.js no está instalado."
    echo ""
    echo " Instálalo con:"
    echo "   Ubuntu/Debian:  sudo apt install nodejs npm"
    echo "   macOS:          brew install node"
    echo "   O descarga desde https://nodejs.org"
    echo ""
    exit 1
fi

NODE_VER=$(node --version)
echo " [OK] Node.js detectado: $NODE_VER"

# ── Instalar dependencias ──────────────────────────────────────────────────
echo ""
echo " Instalando dependencias (solo la primera vez)..."
cd "$(dirname "$0")"
npm install --silent
if [ $? -ne 0 ]; then
    echo " [ERROR] Falló npm install."
    exit 1
fi
echo " [OK] Dependencias instaladas."

# ── Abrir navegador ────────────────────────────────────────────────────────
sleep 1
if command -v xdg-open &> /dev/null; then
    xdg-open "http://localhost:3000" &
elif command -v open &> /dev/null; then
    open "http://localhost:3000" &
fi

# ── Iniciar servidor ───────────────────────────────────────────────────────
echo ""
echo " ┌─────────────────────────────────────────────┐"
echo " │  Servidor corriendo en:                     │"
echo " │                                             │"
echo " │      http://localhost:3000                  │"
echo " │                                             │"
echo " │  Ctrl+C para detener                        │"
echo " └─────────────────────────────────────────────┘"
echo ""

node server.js
