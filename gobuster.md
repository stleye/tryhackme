---
title: Gobuster
nav_order: 5
---

# Gobuster — enumeración web

Notas de la room *Gobuster: The Basics* de TryHackMe. Herramienta para **descubrir** directorios, archivos, subdominios y virtual hosts que existen en un servidor pero **no están enlazados** en ningún lado.

## En humano primero

Un sitio puede tener páginas que nadie linkea: `/admin`, `/backup`, `/config.php`. No las ves navegando, pero **están ahí**. Gobuster prueba miles de nombres de una **wordlist** y mira cuáles responden.

> **Gobuster vs Hydra:** los dos prueban una lista a gran velocidad. [Hydra]({% link hydra.md %}) adivina **contraseñas** (login). Gobuster adivina **nombres que existen** (rutas, subdominios). Es **enumeración**, el paso de reconocimiento antes de atacar.

## Conceptos

- **Enumeración:** listar todos los recursos de un sistema, estén accesibles o no.
- **Fuerza bruta:** probar todas las posibilidades hasta que una coincida (como probar llaves en una cerradura).

Gobuster va entre las fases de **reconocimiento** y **escaneo**. Escrito en Go, es rápido y multihilo.

## Flags que más vas a usar

| Flag | Qué hace |
|---|---|
| **`-u`** | la URL objetivo |
| **`-w`** | la wordlist |
| **`-t`** | hilos en paralelo (default 10; subir a 64 acelera mucho) |
| **`--delay`** | espera entre requests, para no disparar alarmas de rate limiting |
| **`-o`** | guardar los resultados en un archivo |
| **`--debug`** | ver qué pasa cuando algo falla |

## ¿Cómo sabe si existe?

Mira el **código de estado HTTP** de la respuesta:

| Código | Significa |
|---|---|
| **200** | Existe y responde OK |
| **301 / 302** | Redirige (suele existir) |
| **403** | Existe pero prohibido (¡interesante!) |
| **404** | No existe → lo descarta |

## Los 3 modos

| Modo | Qué busca | Ejemplo |
|---|---|---|
| **`dir`** | Directorios y archivos | `/admin`, `/login.php` |
| **`dns`** | Subdominios | `mail.sitio.com`, `dev.sitio.com` |
| **`vhost`** | Virtual hosts (varios sitios en una misma IP) | `internal.sitio.com` |

## Modo `dir` — directorios y archivos

```
gobuster dir -u "http://www.example.thm" -w /ruta/wordlist
```

`-u` y `-w` son **obligatorios**. Puntos importantes de la URL:

- **El protocolo va sí o sí** (`http://` o `https://`). Sin él, el escaneo falla.
- **Es el punto de partida.** Para enumerar dentro de una carpeta, ponela en la URL: `-u "http://www.example.thm/resources"`.
- **Mejor el HOSTNAME que la IP.** Un servidor aloja varios sitios en una IP (virtual hosting), así que por IP podés caer en otro sitio.
- **No es recursivo.** Si encuentra `/admin`, no entra solo: tenés que lanzar otro escaneo apuntando ahí.

### Flags útiles de `dir`

| Flag | Qué hace |
|---|---|
| **`-x .php,.js`** | buscar también archivos con esas extensiones |
| **`-r`** | seguir redirects (301/302) |
| **`-k`** | ignorar errores de certificado (CTFs con certs self-signed) |
| **`-c`** | mandar una cookie (ej. un session ID) |
| **`-H`** | mandar un header propio |
| **`-U` / `-P`** | usuario y contraseña, para zonas que piden login |
| **`-s` / `-b`** | mostrar solo ciertos status (`-s 200`) u ocultarlos (`-b 404`) |

### Ejemplo con extensiones

```
gobuster dir -u "http://www.example.thm" -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -x .php,.js -r
```

Busca directorios y además archivos `.php` y `.js`, siguiendo redirects.

> **Por qué importa el `-x`:** muchos archivos interesantes (`config.php`, `backup.sql`, `admin.js`) no aparecen sin su extensión. La wordlist trae nombres; `-x` prueba cada uno con cada extensión.

## Modo `dns` — subdominios

Busca subdominios (`mail.sitio.thm`, `dev.sitio.thm`). Importa porque **un subdominio puede ser vulnerable aunque el dominio principal esté parcheado**.

```
gobuster dns -d example.thm -w /ruta/wordlist
```

`-d` (dominio) y `-w` son **obligatorios**. Ojo: acá se usa **`-d`**, no `-u`, y va el **dominio pelado**, sin `http://`.

| Flag | Qué hace |
|---|---|
| **`-d`** | el dominio a enumerar |
| **`-i`** | mostrar las IPs a las que resuelve cada subdominio |
| **`-c`** | mostrar registros CNAME (no se puede con `-i`) |
| **`-r`** | usar un servidor DNS puntual |

Ejemplo:

```
gobuster dns -d example.thm -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-5000.txt
```

Toma cada palabra de la lista y arma una consulta DNS: si la primera es `all`, prueba `all.example.thm`. Lista los que existen (`www`, `shop`, `academy`...).

> **`-r` es la alternativa al DNS del sistema:** en vez de tocar `/etc/resolv-dnsmasq`, podés apuntar directo al DNS del lab con `-r <IP de la máquina>`.

## Modo `vhost` — virtual hosts

Un virtual host es **otro sitio en la misma IP**. Parece un subdominio, pero es distinto:

| | Subdominio (`dns`) | Virtual host (`vhost`) |
|---|---|---|
| **Dónde vive** | En el **DNS** (registro público) | En el **servidor**, por la cabecera `Host:` |
| **Cómo lo encuentra Gobuster** | Hace una consulta DNS | Pide la web cambiando el header `Host:` |
| **Por qué importa** | — | **No sale en el DNS:** sitios "ocultos" que solo respondés si sabés el nombre |

El truco: un mismo servidor puede alojar muchos sitios, y decide cuál mostrar según el `Host:` del request. Gobuster prueba nombres en ese header y mira qué cambia.

```
gobuster vhost -u "http://<IP>" --domain example.thm -w /ruta/wordlist --append-domain
```

| Flag | Qué hace |
|---|---|
| **`-u`** | la URL/IP base (acá va la **IP**, no el nombre) |
| **`--domain`** | el dominio base que se agrega a cada palabra |
| **`--append-domain`** | pega el dominio a cada entrada: `word` → `word.example.thm`. **Sin esto, falsos positivos** |
| **`--exclude-length`** | oculta respuestas de cierto tamaño, para filtrar falsos positivos |
| **`-r`** | seguir redirects |

> **El `--exclude-length` es la clave para leer el resultado.** Los falsos positivos (típicamente `404`) suelen tener todos el **mismo tamaño** de respuesta. Al excluir ese tamaño, quedan los de verdad. Un vhost real responde **`200`**.

Ejemplo real:

```
gobuster vhost -u "http://10.66.156.216" --domain offensivetools.thm -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-5000.txt --append-domain --exclude-length 250-320
```

## Wordlists

Son archivos de texto con un nombre por línea. En Kali/AttackBox viven en `/usr/share/wordlists/`. Las más usadas vienen de **SecLists**:

```
/usr/share/wordlists/dirb/common.txt                 # chica, rápida
/usr/share/seclists/Discovery/Web-Content/...        # grandes, completas
```

> Más grande la lista = más cobertura pero más lento y más ruidoso. Empezá por una chica.

> ⚠️ **Solo con autorización.** Gobuster hace miles de requests y queda en los logs del servidor. Usalo en máquinas de TryHackMe, labs o sistemas propios.
