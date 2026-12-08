---
title: JavaScript Essentials
parent: Web
nav_order: 2
---

# JavaScript Essentials (desde la mirada de seguridad)

Cheatsheet de la room *JavaScript Essentials* de TryHackMe. La idea que atraviesa todo: **el JS corre en el navegador del usuario → el usuario lo controla por completo** (lo lee, lo modifica, lo saltea).

## Sintaxis básica

**Variables:**
```js
var  nombre = "eva";   // function-scoped (viejo estilo, evitar)
let  edad   = 27;      // block-scoped, reasignable
const PI    = 3.14;    // block-scoped, constante (no cambia)
```
Regla: `const` por defecto, `let` si vas a reasignar, `var` casi nunca.

**Data types:** `string`, `number`, `boolean`, `null`, `undefined`, `object` (arrays/objetos).

**Funciones:**
```js
function PrintResult(rollNum) {
    alert("Roll " + rollNum + " aprobó");
}
PrintResult(101);
```

**Loops:**
```js
for (let i = 0; i < 100; i++) { /* se repite 100 veces */ }
```
`for`, `while`, `do...while`. Si te salís de un array, JS te da `undefined` (no explota).

## La consola del navegador
`Ctrl + Shift + I` → pestaña **Console**. Ejecutás JS en el contexto de la página (con sus cookies y sesión). Es el patio de juegos del atacante.
```js
console.log("Hello");   // imprime en la consola
```

## Integrar JS en HTML

| Forma | Cómo | Recon |
|---|---|---|
| **Internal** | `<script> ...código... </script>` | Lo leés directo en el source |
| **External** | `<script src="script.js"></script>` | Hay que ir a buscar el `.js` |

Verificar cuál usa: **click derecho → View Page Source**. `<script src>` = externo.

> 🎯 Los `.js` **externos** son un tesoro de recon: suelen tener endpoints de API, tokens o credenciales olvidados.

## Funciones de diálogo (y su abuso)

| Función | Qué hace | Devuelve |
|---|---|---|
| `alert("msg")` | Muestra mensaje | nada |
| `prompt("?")` | Pide input | el texto escrito (o `null` si cancela) |
| `confirm("?")` | OK / Cancel | `true` / `false` |

🎯 **`alert(1)` es la prueba universal de XSS**: si inyectás `<script>alert(1)</script>` y salta el alert, confirmaste que tu JS se ejecutó en la página.

## 🎯 Bypass de validación cliente-side (la lección central)

Un login hecho en JS es inseguro porque **el código está en tu navegador**:
```js
if (username === "admin" && password === "secret123") { /* logueado */ }
```
Cómo se rompe:
1. **View Page Source** → las credenciales están hardcodeadas ahí.
2. **DevTools → Sources** → leés/modificás el JS en vivo y forzás la condición a `true`.
3. Aunque esté **ofuscado**, se revierte.

> **Regla de oro:** la seguridad hecha solo en el cliente NO es seguridad. La validación/auth real va en el **servidor**.

## Minificación vs ofuscación

| Técnica | Qué hace | Para qué |
|---|---|---|
| **Minificar** | Saca espacios/comentarios, acorta nombres | Reducir tamaño → carga más rápido |
| **Ofuscar** | Renombra a gibberish, mete código dummy | Dificultar la lectura |

Ambas **mantienen el código funcional** — solo lo hacen ilegible. Y se revierten:
- **Desofuscar:** herramientas online (`obf-io.deobfuscate.io`)
- **Des-minificar:** DevTools → Sources → botón **`{ }`** (pretty print)
- **Truco:** los strings importantes (URLs, mensajes, keys) suelen quedar **en claro** en un array aunque esté ofuscado.

## Best practices (lado defensivo)

| Práctica | Por qué |
|---|---|
| No confiar solo en validación cliente-side | El user la desactiva/manipula → validar también en el server |
| No incluir librerías no confiables | Libs maliciosas con nombres parecidos (supply chain) |
| Nunca hardcodear secretos | `const apiKey = '...'` → el user lo ve en el source |
| Minificar + ofuscar | Demora al atacante, pero **no es seguridad real** |

> Resumen: ofuscar/minificar aparece como "buena práctica" para el dev, pero del lado atacante ya sabés que **todo lo que llega al navegador se puede revertir y leer**.
