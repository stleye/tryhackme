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

## Anatomía del comando

```
hydra -l <user> -P <lista> <IP> <servicio> [opciones]
```

| Opción | Qué hace |
|---|---|
| **`-l user`** | **un** usuario (minúscula). `-L users.txt` = lista de usuarios |
| **`-P lista.txt`** | lista de **contraseñas** (mayúscula). `-p pass` = una sola contraseña |
| **`-t 4`** | hilos en paralelo (4 es prudente para SSH; más = más rápido pero inestable) |
| **`-V`** | muestra cada intento (*verbose*) |
| **`-s <puerto>`** | puerto, si el servicio no está en el default |
| **`-f`** | frena al encontrar la primera válida |

> Regla fácil: **minúscula = valor único**, **MAYÚSCULA = lista**. `-l`/`-L`, `-p`/`-P`.

## SSH

```
hydra -l root -P passwords.txt <IP> -t 4 ssh
```

Prueba la lista `passwords.txt` con el usuario `root`, 4 intentos en paralelo.

También vale la forma `ssh://<IP>`:

```
hydra -l user -P passlist.txt ftp://<IP>
```

## Formulario web (POST)

```
hydra -l <user> -P <lista> <IP> http-post-form "<path>:<campos>:<fallo>" -V
```

Los **tres campos van separados por `:`**

| Parte | Qué es | Ejemplo |
|---|---|---|
| **path** | la URL del login | `/` o `/login.php` |
| **campos** | los datos que envía el form, con `^USER^` y `^PASS^` donde van las credenciales | `username=^USER^&password=^PASS^` |
| **fallo** | texto que aparece en la respuesta **cuando falla** el login | `F=incorrect` |

Ejemplo completo:

```
hydra -l admin -P rockyou.txt <IP> http-post-form "/:username=^USER^&password=^PASS^:F=incorrect" -V
```

> **La clave es el `F=`:** así Hydra sabe distinguir un login fallido de uno exitoso. Logueate mal una vez a mano y copiá una frase del error (ej. *"Invalid credentials"*). Si lo ponés mal, Hydra marca todo como válido o nada.
>
> **Cómo ver los campos del form:** DevTools (F12) → pestaña **Network** → enviá el login → mirá el request POST y los nombres de los campos. O con **Burp**, lo que acabás de ver.

## Por qué importa (defensa)

- Una contraseña **común, corta (menos de 8) o sin caracteres especiales** cae rápido: está en las listas.
- Las listas tienen **cientos de millones** de contraseñas comunes.
- **Credenciales por defecto** como `admin:password` son el primer intento. Cámbialas siempre (cámaras, routers, paneles).
- Defensas: contraseñas largas y únicas, **MFA**, rate limiting, bloqueo tras N intentos y fail2ban.

> ⚠️ **Solo con autorización.** Correr Hydra contra un servicio ajeno es un ataque real y es ilegal. Usalo en las máquinas de TryHackMe, en laboratorios o en sistemas propios.
