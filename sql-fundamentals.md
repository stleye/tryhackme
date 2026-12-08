---
title: SQL Fundamentals
parent: Databases
nav_order: 1
---

# SQL Fundamentals

Cheatsheet de la room *SQL Fundamentals* de TryHackMe. La base teórica detrás del **SQL injection**.

## Conceptos

| Tipo de DB | Cómo guarda | Cuándo |
|---|---|---|
| **Relacional (SQL)** | Tablas (filas/columnas) con relaciones | Datos estructurados, precisos (e-commerce) |
| **No relacional (NoSQL)** | Documentos / key-value | Datos variados (redes sociales) |

- **Tabla** = filas (registros) + columnas (campos, cada una con su tipo: `INT`, `VARCHAR`, `DATE`…).
- **Primary Key** → identifica cada fila de forma única (una por tabla).
- **Foreign Key** → apunta a la PK de otra tabla → crea la relación (varias por tabla).
- **DBMS** = el software (MySQL, MariaDB…); **SQL** = el lenguaje para hablarle.

## Statements de base y tabla

```sql
-- Bases
CREATE DATABASE nombre;
SHOW DATABASES;
USE nombre;              -- activar una base
DROP DATABASE nombre;

-- Tablas
CREATE TABLE book_inventory (
    book_id INT AUTO_INCREMENT PRIMARY KEY,
    book_name VARCHAR(255) NOT NULL,
    publication_date DATE
);
SHOW TABLES;
DESCRIBE book_inventory;              -- (o DESC) ver columnas y tipos
ALTER TABLE book_inventory ADD page_count INT;   -- modificar
DROP TABLE nombre;
```

## CRUD (Create, Read, Update, Delete)

```sql
INSERT INTO books (id, name) VALUES (1, "Android Security Internals");  -- Create
SELECT * FROM books;                 -- Read (todas las columnas)
SELECT name, description FROM books; -- Read (columnas específicas)
UPDATE books SET description = "..." WHERE id = 1;  -- Update
DELETE FROM books WHERE id = 1;      -- Delete
```

> ⚠️ En `UPDATE` y `DELETE`, el **`WHERE` decide qué filas se tocan**. Sin `WHERE`, afectás **toda** la tabla.

## Clauses (cómo se traen/filtran/ordenan los datos)

```sql
SELECT DISTINCT name FROM books;                       -- sin duplicados
SELECT name, COUNT(*) FROM books GROUP BY name;        -- agrupar
SELECT * FROM books ORDER BY published_date DESC;      -- ordenar (ASC/DESC)
SELECT name, COUNT(*) FROM books GROUP BY name HAVING COUNT(*) > 1;  -- filtrar grupos
```

- **`WHERE`** filtra **antes** de agrupar; **`HAVING`** filtra **después** (sobre los agregados).
- Orden obligatorio: `SELECT ... FROM ... WHERE ... GROUP BY ... HAVING ... ORDER BY ...`

## Operators

| Lógicos | | Comparación | |
|---|---|---|---|
| `LIKE "%x%"` | patrón (`%` = comodín) | `=` | igual |
| `AND` | todas verdaderas | `!=` | distinto |
| `OR` | al menos una | `<` `>` | menor / mayor |
| `NOT` | invierte | `<=` `>=` | menor-igual / mayor-igual |
| `BETWEEN a AND b` | rango | | |

Comodín del `LIKE`: `"x%"` empieza con x · `"%x"` termina en x · `"%x%"` contiene x.

## Functions

**String:** `CONCAT()` (une strings), `GROUP_CONCAT()` (une filas en uno), `SUBSTRING()`, `LENGTH()`.
**Agregación:** `COUNT()`, `SUM()`, `MAX()`, `MIN()`.
**Alias:** `SELECT COUNT(*) AS total FROM books;` (`AS` renombra la columna del resultado).

## 🎯 Del lado atacante (cómo se conecta con SQLi)

| Lo "normal" | Cómo lo usa un atacante |
|---|---|
| `SHOW DATABASES/TABLES`, `DESCRIBE` | Mapear la estructura tras la inyección (sqlmap: `--dbs`, `--tables`, `--columns`) |
| `OR`, `=` | `' OR '1'='1'` → el `OR` + algo siempre verdadero = **bypass de login** |
| `ORDER BY 1,2,3…` | Descubrir **cuántas columnas** tiene la query (para armar un UNION) |
| `UNION SELECT` | Pegar una query propia para traer otros datos |
| `CONCAT()` / `GROUP_CONCAT()` | Exfiltrar `usuario:password` de toda la tabla en una sola query |
| `information_schema` | La base del sistema que se saquea para ver todas las tablas/columnas |

Ejemplo de exfiltración (UNION-based):
```sql
UNION SELECT GROUP_CONCAT(username, ':', password SEPARATOR '\n') FROM users
```

> Lo que la room enseña como "funciones para reportes" es exactamente lo que se usa para **vaciar una base** vía SQL injection. Ver [Biblioteca]({% link rooms/biblioteca.md %}) para un caso real.
