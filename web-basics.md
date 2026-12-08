---
title: Web App Basics (HTTP, URL, headers)
nav_order: 9
---

# Fundamentos de Web Apps (HTTP, URL, headers)

Cheatsheet de referencia de la room *Web Application Basics* de TryHackMe. La base teórica detrás de todo el pentesting web (SQLi, XSS, file upload, bypass de WAF).

## Componentes de una web app

**Front End** (lo que ves en el navegador):

| Tecnología | Qué hace |
|---|---|
| **HTML** | Contenido y estructura (qué se muestra) |
| **CSS** | Estilo (colores, fuentes, layout) |
| **JavaScript** | Lógica e interacción (decisiones, dinamismo) |

**Back End** (lo que no ves, pero sostiene todo):

| Componente | Qué hace |
|---|---|
| **Web Server** | Aloja y **entrega** el contenido (Apache, Nginx, IIS, Flask) |
| **Database** | Guarda/recupera datos → objetivo del **SQLi** |
| **Infraestructura** | App servers, redes, storage |
| **WAF** (Web App Firewall) | Opcional: filtra requests peligrosos |

## Anatomía de una URL

```
https://user:pass@shop.example.com:443/productos/zapatos?color=rojo&talle=42#opiniones
└─┬─┘  └───┬───┘ └──────┬───────┘ └┬┘ └──────┬───────┘ └────────┬────────┘ └───┬───┘
scheme    user         host       port       path            query string    fragment
```

| Parte | Qué es | Ojo de seguridad |
|---|---|---|
| **Scheme** | Protocolo (`https://`) | HTTPS cifra; HTTP va en texto plano |
| **User** | Credenciales en la URL | 🚩 Inseguro, expone la clave |
| **Host/Domain** | Qué sitio | 🚩 Typosquatting (`gooogle.com`) = phishing |
| **Port** | Qué servicio/"puerta" | 80=HTTP, 443=HTTPS |
| **Path** | Qué página/archivo | Proteger rutas sensibles (objetivo de gobuster) |
| **Query string** | Parámetros tras `?` | 🚩 Editable → **inyecciones (SQLi)** |
| **Fragment** | Sección tras `#` | Editable también |

## Estructura de un mensaje HTTP

Los 4 bloques (en orden): **Start line → Headers → Línea vacía → Body**.

**Request (lo que manda el navegador):**
```
POST /login HTTP/1.1              ← start line (método + path + versión)
Host: shop.example.com           ┐
Content-Type: application/json    │ headers
Cookie: session=abc123           ┘
                                 ← línea vacía (separa headers del body)
{"usuario":"eva","pass":"1234"}  ← body
```

**Response (lo que contesta el server):**
```
HTTP/1.1 200 OK                  ← status line (versión + código + reason phrase)
Server: nginx                    ┐
Content-Type: text/html          │ headers
Content-Length: 1024             ┘
                                 ← línea vacía
<html>...</html>                 ← body
```

## Métodos HTTP

| Método | Qué hace | Riesgo |
|---|---|---|
| **GET** | Trae datos (sin cambios) | No poner tokens/passwords en la URL |
| **POST** | Envía datos (crear/actualizar) | Validar input → SQLi / XSS |
| **PUT** | Reemplaza/actualiza un recurso | Chequear autorización |
| **DELETE** | Borra un recurso | Solo usuarios autorizados |
| **PATCH** | Actualiza parte de un recurso | Validar datos |
| **HEAD** | Como GET pero solo headers | Chequear metadata |
| **OPTIONS** | Qué métodos permite el recurso | 👀 Útil para enumerar (recon) |
| **TRACE** | Debug de métodos | Se desactiva por seguridad |
| **CONNECT** | Túnel seguro (HTTPS/proxy) | — |

## Formatos del body (POST/PUT)

| Formato | Content-Type | Ejemplo |
|---|---|---|
| **URL Encoded** | `application/x-www-form-urlencoded` | `name=Ana&age=27` |
| **Form Data** | `multipart/form-data` | Bloques por *boundary* → subir archivos 📎 |
| **JSON** | `application/json` | `{ "name":"Ana" }` |
| **XML** | `application/xml` | `<user><name>Ana</name></user>` |

## Códigos de estado (status codes)

| Rango | Familia | Significa |
|---|---|---|
| **1xx** | Informational | "seguí, estoy recibiendo" |
| **2xx** | Success ✅ | Todo OK (`200`) |
| **3xx** | Redirection ↪️ | Se movió (`301`) |
| **4xx** | Client Error 🙋 | Culpa del cliente (`401`, `403`, `404`) |
| **5xx** | Server Error 💥 | Culpa del server (`500`) |

**Regla mnemotécnica:** 4xx = culpa tuya, 5xx = culpa del server. Un **500** suele significar que rompiste algo inesperado (ej. una comilla en un SQLi) → señal de vuln. 🔥

## Headers de request comunes

| Header | Para qué |
|---|---|
| **Host** | A qué dominio va el request (clave en virtual hosting) |
| **User-Agent** | Qué navegador sos (falseable) |
| **Referer** | De qué URL venís |
| **Cookie** | Datos de sesión que el server te guardó |
| **Content-Type** | Qué formato manda el body |

## Headers de response comunes

| Header | Para qué | Ojo |
|---|---|---|
| **Date** | Fecha/hora de la respuesta | — |
| **Content-Type** | Tipo de dato (HTML, JSON…) | — |
| **Server** | Software del server | 🚩 Filtra info → se oculta (fingerprinting) |
| **Set-Cookie** | Manda cookie al cliente | Usar `HttpOnly` + `Secure` |
| **Cache-Control** | Cuánto cachear | `no-cache` para datos sensibles |
| **Location** | A dónde redirigir (3xx) | 🚩 Open Redirect si lo controla el user |

## Security headers (defensivos)

| Header | Protege contra | Clave |
|---|---|---|
| **Content-Security-Policy (CSP)** | **XSS** / código externo | Lista blanca: `script-src 'self'` define de dónde cargan scripts |
| **Strict-Transport-Security (HSTS)** | Downgrade a HTTP / MITM | Fuerza HTTPS siempre |
| **X-Content-Type-Options** | MIME sniffing | Directiva `nosniff` |
| **Referrer-Policy** | Fuga de info del Referer | `no-referrer`, `same-origin`, `strict-origin`… |

**Cookies seguras:** `HttpOnly` (que JS no la lea → anti-XSS) + `Secure` (solo por HTTPS):
```
Set-Cookie: sessionId=abc; HttpOnly; Secure
```

> Herramienta útil: **https://securityheaders.io/** puntúa los security headers de cualquier web. Como pentester, mirás cuáles **faltan** (quick wins del reporte).
