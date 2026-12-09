---
title: Intro a la IA
parent: Inteligencia Artificial
nav_order: 1
---

# Introducción a la IA (ML, Deep Learning, LLMs)

Notas de la room *Intro to AI* de TryHackMe. La base teórica antes de meterse en **AI Security**: entender cómo funciona la tecnología para después atacarla y defenderla.

## En humano primero

Olvidate de la ciencia ficción. La IA de hoy no "piensa": **reconoce patrones en datos**. Toda la jerga (ML, Deep Learning, redes neuronales, LLMs) son capas de la misma idea, una adentro de la otra, como **muñecas rusas**:

```
┌─────────────────────────────────────────┐
│ IA — el campo entero                     │  "máquinas que imitan inteligencia humana"
│ ┌─────────────────────────────────────┐ │
│ │ ML — aprende de DATOS                │ │  no le escribís reglas; le das ejemplos
│ │ ┌─────────────────────────────────┐ │ │
│ │ │ Deep Learning — redes neuronales│ │ │  +3 capas, sin datos etiquetados, a escala
│ │ │ ┌─────────────────────────────┐ │ │ │
│ │ │ │ LLMs — texto (GPT, Claude)  │ │ │ │  transformers + predicción de palabras
│ │ │ └─────────────────────────────┘ │ │ │
│ │ └─────────────────────────────────┘ │ │
│ └─────────────────────────────────────┘ │
└─────────────────────────────────────────┘
```

**La diferencia clave** entre programación normal y ML:

| | Quién arma las reglas |
|---|---|
| **Programación clásica** | Vos: *"si el email dice 'premio gratis' → spam"* |
| **Machine Learning** | La máquina: le das miles de emails marcados spam/no-spam y **descubre las reglas sola** |

## IA y Machine Learning

- **IA (Inteligencia Artificial):** máquina que hace tareas que normalmente requieren razonamiento, comprensión, resolución de problemas o creatividad humanos. Nace como campo de investigación en los **años 50**.
- **ML (Machine Learning):** subcampo de la IA → aprende de los **datos sin instrucciones explícitas**. Con suficiente exposición a patrones, mejora su precisión sola.

### Ciclo de vida del ML

Es **iterativo**, no "lo hago una vez y listo":

1. **Definir el problema** (ej: ¿es spam este email?)
2. **Recolectar** datos
3. **Limpiar / preparar** datos
4. **Entrenar** el modelo
5. **Evaluar y ajustar** (tunear)
6. **Desplegar** (deploy)
7. **Monitorear + reentrenar** → vuelve al ciclo (el mundo cambia, el modelo se desactualiza)

### Overfitting ⚠️

Cuando el modelo **memoriza** los datos de entrenamiento en vez de **aprender el patrón** → anda perfecto con lo que ya vio, pero **falla con datos nuevos**.

- Analogía: el estudiante que memoriza las respuestas del examen de práctica pero no entiende la materia.
- Lo contrario (demasiado simple, ni aprende el patrón) = *underfitting*.
- **En seguridad:** un modelo que memorizó puede **filtrar** sus datos de entrenamiento (ataques de extracción / membership inference).

## Los 4 tipos de algoritmos de ML

| Tipo | Datos | Cómo aprende | Cómo reconocerlo |
|---|---|---|---|
| **Supervised** | Etiquetados (cada ejemplo trae la respuesta) | Mapea input → output | "Tengo ejemplos con la respuesta correcta" (spam, precio de casas) |
| **Unsupervised** | Sin etiquetar | Encuentra patrones/grupos solo | "Agrupá / detectá anomalías" (clustering de clientes, anomalías de red) |
| **Semi-supervised** | Pocos etiquetados + muchos sin etiquetar | Los pocos guían al resto | "Etiquetar todo es caro, tengo solo una parte" |
| **Reinforcement** | Sin dataset fijo | Agente actúa → recompensa/castigo | "Prueba y error, maximizar recompensa" (juegos, robots, autónomos) |

**Truco para clasificar rápido:**

1. ¿Hay respuestas correctas en los datos? Todas → **Supervised** · Ninguna → **Unsupervised** · Algunas → **Semi-supervised**
2. ¿No hay dataset, sino un agente que prueba y recibe premios/castigos? → **Reinforcement**

## Redes neuronales

Imitan (de forma muy simplificada) el cerebro:

| Cerebro | Red neuronal |
|---|---|
| Neurona | **Nodo** |
| Sinapsis (conexión) | **Conexión con un peso / weight** |
| Aprender = ajustar la fuerza de las sinapsis | Entrenar = ajustar los **pesos** |

### Las capas

```
INPUT            HIDDEN (1 o varias)          OUTPUT
datos crudos  →  extrae features         →    predicción final
                 (simples → complejas)
```

- **Input layer:** recibe los datos crudos. Nº de nodos = tipo de dato (imagen 4×4 px → **16 nodos**, uno por pixel).
- **Hidden layers:** capas tempranas detectan cosas simples (bordes, curvas); capas profundas las **combinan** en patrones complejos.
- **Output layer:** un nodo por posible respuesta → **gana el de mayor score**.
- Cada **conexión tiene un weight** = cuánta influencia tiene en la capa siguiente.

Ejemplo (reconocer un dígito escrito a mano): capas tempranas ven bordes y curvas → una línea vertical empuja hacia "1" o "7", las curvas hacia "3", "8" o "0" → el output elige el dígito con mayor probabilidad.

## Deep Learning (DL)

- **DL = red neuronal con MÁS de 3 capas** ("deep" = profunda).
- **Diferencia ML vs DL:** DL **no necesita datos etiquetados**. Toma datos crudos/no estructurados y **descubre las features solo**, sin humano. Por eso se lo llama **"ML escalable"** (procesa datasets enormes).
- El boom de DL de la última década se debe sobre todo a la **digitalización masiva**: de golpe hubo el volumen de datos que estos algoritmos necesitaban.

## LLMs (Large Language Models)

Lo que arrancó el boom actual (ChatGPT, LLaMA, DeepSeek, Claude…).

**Qué son:** modelos de Deep Learning que **predicen la siguiente palabra** en una secuencia. Cuando les escribís, por detrás hacen una cadena rapidísima de predicciones ("¿qué palabra va ahora?") hasta armar toda la respuesta. Es un **autocompletar gigante y muy bueno**.

### Cómo se entrenan

**1. Pre-training**

- Procesan **cantidades enormes** de texto (GPT-3: lo que un humano tardaría **2.600 años** en leer sin parar).
- No usan datos etiquetados → usan **miles de millones de parámetros** (valores numéricos, como piezas de puzzle, que codifican su "entendimiento" del lenguaje).
- Mecánica: frase con la **última palabra tapada** → el modelo adivina → se compara con la correcta → se ajustan los parámetros con **backpropagation** → repetir billones de veces.

**2. RLHF** (Reinforcement Learning from Human Feedback)

- **Humanos** evalúan las respuestas, marcan lo inútil o problemático, y se ajustan los parámetros.
- Es el paso que convierte un modelo crudo en un **asistente usable** (y con "modales").
- 🎯 **En seguridad:** acá se instalan las **reglas** que después se intentan romper con *prompt injection* / jailbreaking.

### Transformers ⚡

- Red neuronal especial del paper de Google **"Attention is All You Need" (2017)**.
- Procesan texto **en paralelo** (no palabra por palabra) → escalan (combinado con GPUs).
- La clave es **attention**: dar más o menos importancia a cada palabra **según el contexto**.
  - Ejemplo: *"The bank approved the loan because **it** was financially stable."* → attention conecta correctamente **"it" → "the bank"** (no "the loan").

## Glosario rápido para preguntas de la room

| Término | Qué es |
|---|---|
| Década en que nace la IA | **1950s** |
| Memorizar en vez de generalizar | **Overfitting** |
| Subcampo que aprende de datos | **Machine Learning** |
| Conexiones con peso entre nodos | **Synapses** (sinapsis) |
| Red neuronal con +3 capas | **Deep Learning** |
| Algoritmo que ajusta los parámetros | **Backpropagation** |
| Paper de los transformers (2017) | **Attention is All You Need** |
| Paso de ajuste con humanos | **RLHF** |
| Qué predice un LLM | **La siguiente palabra** |

## Por qué importa para seguridad

Todo esto es la base de **AI Security**: entender el modelo para atacarlo (prompt injection, envenenamiento de datos, extracción de datos de entrenamiento) y defenderlo. El paso **RLHF** es el que pone las reglas que un atacante intenta saltarse, y el **overfitting** es la puerta para filtrar datos memorizados.
