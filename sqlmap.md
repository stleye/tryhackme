---
title: SQL Injection y SQLMap
parent: Databases
nav_order: 2
---

# SQL Injection y SQLMap

Notas de la room *SQL Injection* de TryHackMe. Qué es una SQLi, cómo funciona el payload clásico y cómo automatizar la detección con SQLMap.

## En humano primero

La web arma una **consulta SQL** con lo que vos escribís y la manda a la base de datos. Si no limpia tu input, podés **inyectar SQL propio** y cambiar lo que la consulta hace: saltarte un login, leer datos ajenos, etc.

> **La causa raíz:** el código mezcla **datos** (lo que escribe el usuario) con **instrucciones** (la consulta). Es el mismo problema de fondo que el *prompt injection* en LLMs: cuando dato e instrucción viajan juntos, el atacante disfraza uno de otro.

## Cómo funciona (login bypass)

Login normal. Escribís `John` / `Un@detectable444`, y la web arma:

```sql
SELECT * FROM users WHERE username = 'John' AND password = 'Un@detectable444';
```

Entra solo si **usuario Y contraseña** coinciden (los une un `AND`).

Ahora el atacante, sin saber la contraseña, pone:

- **Usuario:** `John`
- **Contraseña:** `abc' OR 1=1;-- -`

La consulta queda:

```sql
SELECT * FROM users WHERE username = 'John' AND password = 'abc' OR 1=1;-- -';
```

### Por qué funciona, pieza por pieza

| Parte del payload | Qué hace |
|---|---|
| **`'`** (después de `abc`) | **cierra** la cadena de la contraseña, para "salir" del dato y escribir SQL |
| **`OR 1=1`** | agrega una condición **siempre verdadera**. Como `OR`, basta que una parte sea cierta |
| **`;-- -`** | **comenta** todo lo que sigue (el `'` sobrante), para que no rompa la consulta |

El `AND password='abc'` falla, pero `OR 1=1` es siempre cierto → la consulta da verdadero y el atacante entra, normalmente como el **primer usuario** de la tabla (admin, a menudo).

> **La comilla `'` es la clave.** Sin ella, todo `abc OR 1=1;-- -` se tomaría como la contraseña literal. Con la comilla, cerrás el dato e inyectás lógica. Por eso probar una comilla suelta es el test clásico de SQLi.

> ⚠️ Solo con permiso del dueño de la aplicación. En TryHackMe, labs o sistemas propios.

## SQLMap — automatizar la SQLi

Herramienta que **detecta y explota SQLi sola**. Lo que a mano lleva horas, lo hace en minutos. Viene en Kali/AttackBox.

> Para principiantes: **`sqlmap --wizard`** te va preguntando paso a paso.

### El flujo típico (de menos a más)

```
sqlmap -u "http://sitio.thm/search?cat=1"            # 1. ¿es vulnerable?
sqlmap -u "..." --dbs                                 # 2. listar bases de datos
sqlmap -u "..." -D users --tables                     # 3. tablas de una base
sqlmap -u "..." -D users -T thomas --dump             # 4. volcar una tabla
```

Se va **encadenando**: con lo que descubrís en un paso, armás el siguiente.

### Flags clave

| Flag | Qué hace |
|---|---|
| **`-u`** | la URL con el parámetro GET a probar (`?cat=1`) |
| **`--dbs`** | listar todas las **bases de datos** |
| **`-D <base>`** | elegir una base |
| **`--tables`** | listar las **tablas** de esa base |
| **`-T <tabla>`** | elegir una tabla |
| **`--dump`** | **volcar** los registros (los datos) |
| **`--cookie="..."`** | mandar cookies de sesión ( zonas que piden login) |
| **`-r archivo.txt`** | usar un request interceptado (para **POST**, ej. logins) |

> **GET vs POST:** si el parámetro va en la **URL** (`?cat=1`), usás `-u`. Si va en el **cuerpo** (formularios de login/registro), interceptás el request con Burp, lo guardás en un `.txt` y usás `-r`.

### Tipos de SQLi que detecta

SQLMap reporta por qué técnica entró. Vale conocerlas:

| Técnica | Cómo saca la data |
|---|---|
| **Boolean-based blind** | Hace preguntas verdadero/falso y mira si la página cambia |
| **Error-based** | Provoca errores de la base que **filtran datos** en el mensaje |
| **Time-based blind** | Pide a la base que **espere** (`SLEEP(5)`) si una condición es cierta; mide el tiempo |
| **UNION query** | Pega un `SELECT` propio al original para traer datos extra |

> **"Blind"** = la página no muestra los datos directamente, así que SQLMap los deduce de a un bit: por el comportamiento (boolean) o por el tiempo de respuesta (time-based). Es lento pero funciona cuando no hay salida visible.

### Cuando el parámetro GET no se ve en la URL

Un login puede usar GET pero **no mostrar** los parámetros en la barra. Para sacarlos:

1. Clic derecho → **Inspect** → pestaña **Network**.
2. Poné credenciales de prueba y mandá login.
3. Clic en el request que aparece → copiá la **URL completa con los parámetros**.

Queda algo como:

```
http://MACHINE_IP/ai/includes/user_login?email=test&password=test
```

Ese es el que le pasás a SQLMap:

```
sqlmap -u 'http://MACHINE_IP/ai/includes/user_login?email=test&password=test' --level=5 --dbs
```

**Detalles que evitan errores:**

- **Comillas simples** alrededor de la URL: el `?` y el `&` tienen significado en la terminal y romperían el comando.
- **`--level=5`**: escaneo más profundo. Si el scan simple no encuentra nada, subir el nivel ayuda (prueba más puntos de inyección, como headers y cookies).
- SQLMap hace preguntas durante el scan; en este lab se responden con **`y`** casi todas (y `n` cuando pregunta si seguir probando otros parámetros, para ir más rápido).

### Respuestas de la task

- Flag para extraer todas las bases: **`--dbs`**
- Comando para las tablas de `members`:

```
sqlmap -u http://sqlmaptesting.thm/search/cat=1 -D members --tables
```