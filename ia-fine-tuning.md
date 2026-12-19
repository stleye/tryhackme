---
title: Fine-tuning y modelos heredados
parent: Inteligencia Artificial
nav_order: 3
---

# Pre-trained models, fine-tuning y el problema de la herencia

Notas de TryHackMe (learning path *AI Security*). Casi nadie entrena un LLM desde cero: se parte del modelo de otro. Y con el modelo viene todo lo que trae adentro.

## En humano primero

Es como **comprar una casa usada y pintarla**. La pintura (fine-tuning) la elegiste vos, pero los cimientos y las cañerías (modelo base) los hizo otro, y no los revisaste. Si hay un problema ahí abajo, **pintar no lo arregla**.

## Pre-trained vs fine-tuned

Entrenar desde cero requiere **billones de tokens** (*trillions* en inglés), mucho cómputo y hasta **decenas de millones de dólares**. Por eso:

| | Pre-trained (base) | Fine-tuned |
|---|---|---|
| **Datos** | Enormes y generales (escala web) | Pocos y específicos de una tarea |
| **Qué aprende** | Gramática, hechos, razonamiento, conocimiento general | Dominio, tono y comportamiento puntual |
| **Quién lo hace** | Pocas organizaciones con muchos recursos | Cualquier empresa |
| **Ejemplo** | LLaMA (*open weights*), GPT (vía API) | Modelo médico, legal o de ciberseguridad |

- **Qué cambia el fine-tuning:** comportamiento en la tarea, tono y conocimiento del dominio.
- **Qué no cambia (según la room):** los pesos del modelo base.

> **Matiz técnico:** para las preguntas, usá la versión de la room. En la práctica, el *full fine-tuning* **sí ajusta** los pesos base; los que los dejan congelados son métodos como **LoRA**, que agregan pesos aparte. La conclusión es la misma: lo aprendido en el pre-training **no se borra**.

## El problema de la herencia

Al hacer fine-tuning heredás cosas que no ves ni elegiste: **sesgos**, **comportamientos inesperados** y una **safety alignment** menos durable de lo que parece.

### 1. La safety se erosiona, no se rompe

- Investigación de Stanford y Princeton: alcanzan **10 ejemplos maliciosos** (menos de **$0.20**) para comprometer las defensas de un modelo alineado.
- Incluso un fine-tuning **legítimo** la degrada como efecto secundario.
- **Analogía:** la safety es un sendero marcado en un bosque. Cada sendero nuevo, aunque sea legítimo, va tapando el original.

### 2. Especializar aumenta la superficie de ataque

- Cisco: los modelos fine-tuned son **más susceptibles a prompt injection** que su modelo base.
- **Por qué:** el foco se achica y baja la resiliencia ante tokens inesperados.
- **Ejemplo:** un modelo financiero responde mejor a un atacante que disfraza su prompt de consulta financiera.

### 3. La versión importa y casi nadie la registra

- El fine-tuning parte de un **checkpoint** específico (una "foto" del modelo base).
- Si ese checkpoint tenía un **backdoor** o datos problemáticos, **todos los derivados lo heredan**, aunque nadie les avise.
- Sin saber la versión exacta, **no se puede evaluar la exposición** después.

## Inheritance Tax

Cuando desplegás un modelo fine-tuned, desplegás también **toda la base que tiene abajo**: entrenada con un proceso que no controlaste, sobre datos que no auditaste. Es un riesgo de **supply chain**, como una dependencia de software con una vulnerabilidad.

**En la práctica** (agregado, no es de la room):

- Registrar modelo base, **versión/checkpoint**, hash y origen.
- Volver a evaluar la safety y probar prompt injection **después** de cada fine-tuning.
- Revisar los datos de fine-tuning: pocos ejemplos maliciosos alcanzan.

## Glosario rápido para preguntas de la room

| Término | Qué es |
|---|---|
| Modelo ya entrenado con datos generales | **Pre-trained model** |
| Seguir entrenándolo con datos específicos | **Fine-tuning** |
| Lo que el fine-tuning no cambia (según la room) | **Base model weights** |
| Ejemplos que alcanzan para comprometer la safety | **10** (menos de $0.20) |
| Qué le pasa a la safety alignment | **Se erosiona**, no se rompe |
| Ataque al que son más susceptibles los fine-tuned | **Prompt injection** |
| Versión puntual del modelo base | **Checkpoint** |
