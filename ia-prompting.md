---
title: LLMs y Prompt Engineering
parent: Inteligencia Artificial
nav_order: 4
---

# LLMs y Prompt Engineering

Notas de TryHackMe (learning path *AI Security*). Cómo procesa texto un LLM, por qué responde distinto cada vez y cómo controlarlo.

## En humano primero

Un LLM es una **máquina de probabilidades**: calcula qué pedacito de texto es más probable que siga, elige uno y repite. Los parámetros (temperature, top-p, max tokens) **no cambian lo que sabe**, cambian **cómo elige y cuánto escribe**.

## Tokens

El modelo no lee palabras: corta el texto en **tokens** y convierte cada uno en un **número (ID)**. Con esos números predice el siguiente.

```
"Hello, how are you?"  →  tokens  →  [15496, 11, 703, 527, 499]  →  predice el próximo número
```

- **Regla práctica (inglés):** 1 token ≈ 3-4 caracteres ≈ **0,75 palabras**. 100 tokens ≈ 75 palabras.
- Las palabras cortas y comunes (`the`, `cat`) suelen ser 1 token. Las largas o raras se parten: `butterfly` → `butter` + `fly`.
- Cada modelo corta distinto: **GPT** usa **Byte-Pair Encoding (BPE)** y **BERT** usa **WordPiece**.

> El español suele gastar **más tokens** que el inglés para decir lo mismo (agregado, no es de la room).

## Determinismo vs no determinismo

| | Mismo input → | Ejemplo |
|---|---|---|
| **Determinista** | Siempre el mismo output | Software tradicional, malware |
| **No determinista** | El output puede variar | LLMs |

Ningún parámetro elimina la variación por completo, ni siquiera temperature 0.

> 🎯 **En seguridad:** una defensa puede frenar un prompt malicioso **una vez y fallar la siguiente**. Probar una sola vez no demuestra nada: hay que repetir y medir **con qué frecuencia** falla.

## Parámetros

### Temperature: cuánto se arriesga

Suele ir de **0.0 a 2.0**, según el proveedor.

| Rango | Comportamiento | Para qué |
|---|---|---|
| **0.0 – 0.3** | Casi siempre el token más probable, lo más cerca del determinismo | Código, extracción de datos, preguntas factuales |
| **0.7 – 1.0** | Más variedad y creatividad | Brainstorming, historias, marketing |
| **1.2 – 1.5** | Empieza a perder coherencia | Solo experimentar |
| **1.5+** | Dominan los tokens improbables, parece "borracho" | Evitar |

### Max tokens: el techo de largo

Es un **límite, no un objetivo**. El modelo no resume para entrar: si llega al tope, **se corta** a mitad de frase. También sirve para controlar costos, porque las APIs cobran por token.

| Necesidad | Tokens |
|---|---|
| Respuesta corta o resumen | 50 – 150 |
| Explicación detallada | 500 – 1000 |
| Artículo o reporte | 2000+ |

### Top-p (nucleus sampling): la lista corta

Solo considera los tokens más probables **hasta sumar ese porcentaje**. Con `0.9` usa los que juntan el 90% y descarta la cola de opciones raras. Más alto = lista más larga.

Ejemplo con *"El cielo es ___"*:

| Opción | Probabilidad | Suma | ¿Entra con top-p 0.9? |
|---|---|---|---|
| azul | 60% | 60% | Sí |
| gris | 20% | 80% | Sí |
| celeste | 10% | 90% | Sí |
| infinito | 6% | 96% | No |
| queso | 4% | 100% | No |

**Temperature vs top-p:** temperature cambia **cuánto pesa** cada opción, top-p decide **cuáles entran**. Ajustá **uno u otro, no los dos**: combinados son difíciles de predecir.

## Context window: la memoria

Cantidad máxima de tokens que el modelo puede tener presentes a la vez.

| Modelo (ejemplos de la room) | Ventana |
|---|---|
| GPT-3.5 viejo | 8k |
| Claude 3.5 Sonnet | 200k (≈ 150.000 palabras) |
| Gemini 1.5 Pro | 1M+ |

Si te pasás, **se pierde lo más viejo** de la conversación sin avisar.

> **Matiz (no es de la room):** depende de la aplicación. Muchas APIs devuelven un **error** en vez de recortar, y algunos chats **resumen** lo anterior.

## Los 4 pilares de un buen prompt

| Pilar | Pregunta que responde | Ejemplo |
|---|---|---|
| **Instruction** (tarea) | ¿Qué tiene que hacer? Con un verbo claro | "Analizá estos logs de SSH" |
| **Context** (contexto) | ¿Qué necesita saber? Rol, audiencia, datos | "Sos analista SOC. El servidor está expuesto a internet" |
| **Output format** (formato) | ¿Cómo querés la respuesta? | "En una tabla: IP, intentos, severidad" |
| **Constraints** (límites) | ¿Qué reglas tiene que cumplir? | "Máximo 5 filas. Si falta un dato, decilo, no lo inventes" |

Los cuatro juntos:

```
Sos analista SOC y revisás un servidor Linux expuesto a internet.   ← contexto
Analizá estos logs de SSH y detectá intentos de fuerza bruta.       ← instrucción
Respondé en una tabla con IP, cantidad de intentos y severidad.     ← formato
Máximo 5 filas. Si falta un dato, decilo, no lo inventes.           ← límites
```

### Específico no es lo mismo que largo

| | Ejemplo | Problema |
|---|---|---|
| **Muy vago** | "Escribí una función que maneje datos de usuario" | ¿Qué es "manejar"? El modelo adivina |
| **Muy verboso** | "...un objeto o quizás un array, validalo pero también transformalo, que sea rápido, etc." | La tarea queda enterrada y puede ignorar partes |
| **Justo** | "Función JavaScript que: (1) recibe un usuario con name, email y age; (2) valida el email; (3) devuelve el objeto o un error con las fallas" | Entrada, validación y resultado definidos |

- Mezclar muchas tareas o detalles de más puede causar respuestas dispersas o **alucinaciones**.
- Es **iterativo**: probás, mirás qué falló y ajustás.
- Si importa un patrón, mostrale ejemplos (**few-shot**).

## Glosario rápido para preguntas de la room

| Término | Qué es |
|---|---|
| Unidad mínima que procesa un LLM | **Token** |
| Tokenización de GPT | **Byte-Pair Encoding** |
| Tokenización de BERT | **WordPiece** |
| Mismo input, outputs distintos | **Nondeterminism** |
| Controla la aleatoriedad | **Temperature** |
| Limita el largo de la respuesta | **Max tokens** |
| Otro nombre de top-p | **Nucleus sampling** |
| Memoria máxima del modelo, en tokens | **Context window** |
| Palabras por token en inglés | **≈ 0,75** |
| Los 4 pilares de un prompt | **Instruction, Context, Output format, Constraints** |
| Pilar que define la tarea con un verbo | **Instruction** |
| Pilar que da información de fondo o un rol | **Context** |
| Pilar que define la estructura de la respuesta | **Output format** |
| Pilar que pone reglas o límites | **Constraints** |
