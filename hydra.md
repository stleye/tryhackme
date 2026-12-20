---
title: Hydra
nav_order: 5
---

# Hydra — fuerza bruta de contraseñas (online)

Notas de la room *Hydra* de TryHackMe. Herramienta para **adivinar contraseñas** contra un servicio vivo, probando muchas por segundo.

## En humano primero

Hydra es como probar miles de llaves en una cerradura, muy rápido. Toma una **lista de contraseñas** y las va enviando al servicio hasta que una entra.

> **Online vs offline:** Hydra ataca el **servicio en vivo** (hace login de verdad, una y otra vez). [Hashcat]({% link hashcat.md %}) ataca **hashes robados** en tu máquina, sin tocar el servidor.

| | Hydra (online) | Hashcat (offline) |
|---|---|---|
| **Contra qué** | El servicio corriendo (SSH, FTP, login web) | Un archivo de hashes que ya tenés |
| **Velocidad** | Lenta: la limita la red y el servidor | Rápida: la limita tu GPU |
| **Ruido** | Mucho: quedan logs y puede bloquear la cuenta | Ninguno: el servidor no se entera |

## Qué puede atacar

SSH, FTP, Telnet, RDP, SMB, SMTP, POP3, IMAP, MySQL, MS-SQL, PostgreSQL, MongoDB, VNC, SNMP, LDAP y **formularios web** (HTTP-FORM-GET/POST), entre muchos otros.

## Por qué importa (defensa)

- Una contraseña **común, corta (menos de 8) o sin caracteres especiales** cae rápido: está en las listas.
- Las listas tienen **cientos de millones** de contraseñas comunes.
- **Credenciales por defecto** como `admin:password` son el primer intento. Cámbialas siempre (cámaras, routers, paneles).
- Defensas: contraseñas largas y únicas, **MFA**, rate limiting, bloqueo tras N intentos y fail2ban.

> ⚠️ **Solo con autorización.** Correr Hydra contra un servicio ajeno es un ataque real y es ilegal. Usalo en las máquinas de TryHackMe, en laboratorios o en sistemas propios.
