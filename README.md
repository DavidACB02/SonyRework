# Panel de control moderno para cámaras Sony SNC-RZ25P

![Node.js](https://img.shields.io/badge/Node.js-16+-339933) ![Express](https://img.shields.io/badge/Express-4-black) ![AES-256](https://img.shields.io/badge/cifrado-AES--256--GCM-blue)

Las cámaras PTZ Sony SNC-RZ25P solo se pueden configurar desde una interfaz antigua que necesita ActiveX y el modo Internet Explorer. Hice esta aplicación para poder controlarlas desde cualquier navegador actual, con una interfaz limpia y varias cámaras a la vez.

Funciona como un pequeño servidor Node.js que habla con las cámaras por sus comandos CGI y ofrece una API REST que usa el panel web.

## Funcionalidades

- **Varias cámaras** en el mismo panel, con estado en vivo y vigilancia de conexión (watchdog).
- **Control PTZ**: joystick para mover la cámara, zoom, volver a inicio, guardar y llamar presets.
- **Imagen**: brillo, contraste, saturación, nitidez, balance de blancos, fps...
- **Red**: IP estática o DHCP, máscara, puerta de enlace, DNS y puertos.
- **Captura** de imagen al momento y registro de eventos.
- **FTP y patrullas**: configura el envío de imágenes por FTP y rondas automáticas por presets.
- **Copias de seguridad** de la configuración de cada cámara: crear, restaurar, importar y exportar.
- **Configuración avanzada**: acceso por IP, SNMP, multicast y parámetros internos de la cámara.
- **Seguridad**: el panel pide contraseña de acceso (con bloqueo tras varios intentos fallidos) y las IPs, usuarios y contraseñas de las cámaras se guardan cifrados con **AES-256-GCM**.

## Tecnologías

Node.js, Express, Axios, criptografía nativa de Node (`crypto`), HTML5, CSS3 y JavaScript sin frameworks.

## Cómo ejecutarlo

Necesitas Node.js 16 o superior y acceso de red a las cámaras.

```bash
npm install
npm start
```

Abre `http://localhost:3000` en el navegador. En Windows también puedes usar `instalar-y-ejecutar.bat`, y en Linux `instalar-y-ejecutar.sh`, que instalan las dependencias y arrancan el servidor.

## Lo que aprendí

Tuve que investigar el protocolo CGI de las cámaras analizando cómo se comunicaba la interfaz original, y montar un proxy que traduce esas llamadas a una API REST moderna. También fue mi primera vez cifrando credenciales en disco con AES-GCM.

## Autor

**David Alberto Cruz Barranco** · Técnico Superior en ASIR y DAM · Córdoba
