---
title: Burp Suite
parent: Web
nav_order: 3
---

# Burp Suite

Notas de la room *Burp Suite: The Basics* de TryHackMe. Proxy para ver, frenar y modificar el tráfico entre el navegador y un sitio web.

## En humano primero

Burp es un **intermediario**: el navegador le entrega cada request a Burp, y Burp decide cuándo pasarlo, descartarlo o cambiarlo.

```
Navegador  →  Burp (127.0.0.1:8080)  →  Sitio web
```

## Configurar el proxy con FoxyProxy (Firefox)

FoxyProxy es un **interruptor**: prende y apaga el desvío del tráfico hacia Burp sin tocar los ajustes de Firefox. En la AttackBox ya viene instalado.

1. Instalar la extensión **FoxyProxy Basic**.
2. Ícono de FoxyProxy → **Options** → **Add**.
3. Completar y guardar:

| Campo | Valor |
|---|---|
| **Title** | Burp |
| **Proxy IP** | `127.0.0.1` (la propia máquina) |
| **Port** | `8080` (donde escucha Burp) |

4. Con Burp abierto, ícono de FoxyProxy → elegir **Burp**.
5. En Burp: **Proxy → Intercept** → **Intercept is on**.
6. Abrir el sitio en Firefox: queda cargando y el request aparece en Burp.

## Navegador incorporado (Burp Browser)

**Proxy → Intercept → Open browser** abre un Chromium que **ya viene configurado** para pasar por Burp. No necesita FoxyProxy ni instalar el certificado.

**Si no abre en Linux como root** (caso AttackBox), es porque Chromium no puede crear su *sandbox*:

| Solución | Cómo | Cuándo |
|---|---|---|
| **Segura** | Correr Burp con un usuario sin privilegios | En tu propia máquina |
| **Fácil** | *Settings → Tools → Burp's browser* → **Allow Burp's browser to run without a sandbox** | Solo en laboratorios como la AttackBox |

> **Sandbox** = jaula que aísla al navegador del resto del sistema. Sin ella, si un sitio malicioso compromete el navegador, puede llegar a **toda la máquina**, y como root es peor.

## Certificado para HTTPS

HTTPS cifra el tráfico entre el navegador y el sitio. Para leerlo, Burp se mete en el medio y presenta **su propio certificado**. Firefox no lo conoce y muestra un error. Solución: decirle que confíe en la **CA de PortSwigger** (la autoridad que firma esos certificados).

> En la **AttackBox** y en el **navegador incorporado** de Burp ya está resuelto.

1. Con Burp abierto y el proxy activo, entrar a `http://burp/cert` → descarga `cacert.der`.
2. En Firefox: `about:preferences` → buscar *certificates* → **View Certificates**.
3. Pestaña **Authorities** → **Import** → elegir `cacert.der`.
4. Marcar **Trust this CA to identify websites** → OK.

> Conviene usar un **perfil de Firefox aparte** para hacking y no instalarlo en el navegador de todos los días: quien tenga la clave de esa CA puede leer tu tráfico HTTPS.

## Qué hacer con un request interceptado

| Acción | Qué hace |
|---|---|
| **Forward** | Lo deja pasar al sitio |
| **Drop** | Lo descarta |
| **Clic derecho → Send to...** | Lo manda a otra herramienta (Repeater, Intruder...) |

## Pestaña Target

| Sub-pestaña | Para qué |
|---|---|
| **Site map** | Árbol con las páginas y endpoints del sitio. Se arma solo mientras navegás con el proxy activo |
| **Issue definitions** | Catálogo de vulnerabilidades web con descripción y referencias. Útil para reportes |
| **Scope settings** | Qué dominios/IPs incluir o excluir, para concentrarse en el objetivo |

- **Community vs Professional:** Pro además recorre el sitio solo (*crawling*) y escanea vulnerabilidades. En Community se navega a mano.
- **Sirve mucho para APIs:** registra los endpoints que la página llama por detrás, aunque no se vean en pantalla.

**Enumerar un sitio con el Site map:**

1. Apagar intercept (el proxy sigue registrando todo).
2. Visitar todas las páginas enlazadas desde el inicio.
3. **Target → Site map** → desplegar el objetivo.
4. Buscar lo raro: nombres sin sentido, rutas de admin, backups, endpoints de API.
5. Clic en la entrada → pestaña **Response** para ver qué devuelve.

## Scope: sacar el ruido

Son **dos ajustes distintos**, y hacen falta los dos:

| Ajuste | Dónde | Qué evita |
|---|---|---|
| **1. Definir el scope** | *Target → Site map* → clic derecho en el objetivo → **Add to scope** → **Yes** | Que se **registre** lo de afuera |
| **2. Limitar el intercept** | *Proxy → Proxy settings* → **Request interception rules** → activar **And / URL / Is in target scope** | Que se **frene** lo de afuera |

- Sin el paso 2, Burp sigue **interceptando todo**, aunque no lo registre.
- Para revisar o excluir dominios: *Target → Scope settings*.
- **En un pentest o bug bounty**, el scope también marca lo que estás **autorizado** a probar. Configurarlo ayuda a no tocar sistemas ajenos, pero no bloquea todo: hay que respetarlo igual.

## Ejemplo: saltar un filtro del navegador (Reflected XSS)

Un formulario rechaza caracteres especiales en el email, pero el filtro corre **en el navegador**. Con Burp se cambia el dato **después** de que pasó el filtro.

```
Formulario → filtro JS (ve un email válido) → Burp (cambia el valor) → Servidor
```

1. Proxy activo e **Intercept on**.
2. Completar con datos válidos (`pentester@example.thm`) y enviar.
3. En Burp, reemplazar **solo el valor** del email por el payload:

```html
<script>alert("Succ3ssful XSS")</script>
```

4. Seleccionar el payload y **Ctrl + U** para codificarlo (*URL encode*).
5. **Forward** → si aparece el `alert`, el sitio es vulnerable.

- **Por qué codificar:** caracteres como `&`, `=`, `+` o los espacios tienen significado propio en el request y pueden romperlo.
- **Reflected XSS:** el servidor devuelve el input en la respuesta sin escaparlo. Afecta a quien hace ese request, así que el atacante necesita que la víctima lo haga (ej: con un link).
- **Defensa:** validar **en el servidor** y **escapar el output**. El filtro del navegador es comodidad, no seguridad.

## Problemas comunes

| Síntoma | Causa probable | Solución |
|---|---|---|
| La página queda cargando | **Intercept on**: el request está frenado | Forward, o apagar intercept |
| Error de conexión al proxy | FoxyProxy activo con **Burp cerrado** | Abrir Burp o apagar FoxyProxy |
| Aparecen requests que no son del objetivo | Otras pestañas (WebSockets) o chequeos de Firefox (`firefox-portal-detection.com`) | Cerrar pestañas, definir el scope |
| Error de certificado en HTTPS | Falta el certificado de Burp | Ver *Certificado para HTTPS*, o usar el navegador incorporado |
| No abre el navegador de Burp | Burp corre como root en Linux | Ver *Navegador incorporado* |
| No carga la IP de la máquina | VPN desconectada o máquina apagada | Revisar ambas |
