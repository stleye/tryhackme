---
title: Fine-tuning, herencia y model cards
parent: Inteligencia Artificial
nav_order: 3
---

# Fine-tuning, modelos heredados y model cards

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

## Los modelos son una caja negra

| | ¿Se puede auditar por dentro? |
|---|---|
| **Código fuente** | Sí, se lee |
| **Binario compilado** | Sí, con trabajo: se desensambla y se recorre paso a paso |
| **Pesos de un modelo** | No: miles de millones de números que no dicen qué datos los formaron ni qué comportamientos esconden |

Confiar en un modelo es **confiar en el proceso que lo produjo**.

> **Probar no es auditar.** Los benchmarks y el **red teaming** sirven, pero son un **muestreo**: muestran cómo se portó con los inputs que probaste, no qué hará con los que no se te ocurrieron. Un backdoor puede pasar todas las pruebas si nadie usa el disparador.

## Model cards

Documento estructurado que acompaña al modelo: qué es, cómo se hizo y dónde falla. Lo propusieron investigadores de **Google en 2019**. Es la **etiqueta nutricional** del modelo: no ves adentro del producto, pero te dice qué tiene y con qué tener cuidado.

| Sección | Qué te tiene que decir |
|---|---|
| **Training data** | Fuentes, cómo se filtraron, faltantes y sesgos conocidos |
| **Intended use** | Para qué se diseñó y para qué **no** |
| **Evaluation results** | Métricas en distintas condiciones y grupos demográficos |
| **Known limitations** | Cuándo rinde mal o se comporta de forma inesperada |
| **Bias assessment** | Dónde los datos o la evaluación pudieron meter sesgo |
| **Licence** | Qué podés hacer legalmente con el modelo |

### El problema: muchas están incompletas

- Suelen ser vagas, parciales o **directamente no existir**.
- Son **voluntarias** en la mayoría de los casos, y contar las limitaciones puede frenar la adopción: hay poco incentivo para ser exhaustivo.
- La **Data Provenance Initiative** auditó más de **1.800 datasets** y encontró huecos de documentación en toda la cadena.

> **Matiz (no es de la room):** en la UE, el **AI Act** ya exige documentación técnica a los proveedores de modelos de propósito general, aunque no pide una "model card" con ese nombre.

**Una model card pobre o ausente es una señal de alerta:** o no evaluaron bien el modelo, o no quisieron contar lo que encontraron. Sin ella no hay *audit trail*. Y *"hope is not a control"*: la esperanza no es un control de seguridad.

## Práctica: auditar un modelo de terceros

La room simula un repositorio estilo **HuggingFace** con el modelo `enterprise-classifier-v2`. Cualquiera puede subir un modelo ahí: es un riesgo de supply chain.

> Las severidades son un criterio orientativo, no el puntaje oficial de la room.

| Red flag | Por qué importa | Severidad |
|---|---|---|
| Pesos en **`.pkl`** (pickle) | Puede **ejecutar código arbitrario al cargarse**. Preferir **`.safetensors`** | **Crítica** |
| Datos de *"publicly available web sources"* | Sin fuentes ni filtrado: no se puede descartar **data poisoning** | **Alta** |
| Modelo base sin link, autor ni hash | No se sabe qué se hereda | **Alta** |
| Sin limitaciones ni sesgos | Faltan secciones clave de la model card | **Alta** |
| Pesa **268 MB** y la base unos **440 MB** | Puede ser cuantización, pero nadie lo documentó | **Media/Alta** |
| Licencia *"custom, contact us"* | No se sabe si se puede usar legalmente | **Media** |
| Un único F1 de 0.91 | Sin detalle por categoría ni pruebas adversarias | **Media** |
| Early stopping según *training loss* | Debería mirar la pérdida de validación: puede esconder **overfitting** | **Baja/Media** |
| Pocas descargas (127) | Señal débil: casi nadie lo probó | **Baja** |

### Checklist antes de aprobar un modelo

1. **Origen:** ¿quién lo publica? ¿De qué modelo base y checkpoint sale?
2. **Archivos:** ¿usa `.safetensors`? ¿Hay `.pkl`, `.pt`, `.bin` o scripts `.py`? ¿Pide `trust_remote_code`?
3. **Tamaño:** ¿coincide con el modelo base? Si no, ¿está explicado?
4. **Datos:** ¿dice las fuentes y cómo se filtraron?
5. **Límites:** ¿documenta limitaciones, sesgos y usos no previstos?
6. **Evaluación:** ¿hay resultados detallados y pruebas adversarias?
7. **Licencia:** ¿permite el uso que le vas a dar?

## Para llevarse de la room

- **Datos sin auditar:** la mayoría de las organizaciones no sabe de dónde salieron los datos de entrenamiento ni si los manipularon.
- **PII y credenciales en los pesos:** el scraping masivo las mete en el modelo, y **no se pueden parchear** una vez desplegado.
- **Cuantización y federated learning:** traen eficiencia o privacidad, pero con trade-offs de seguridad que rara vez se documentan.
- **Herencia:** el fine-tuning arrastra todo lo que hay en la base.
- **Opacidad:** las pruebas muestrean el comportamiento, no lo auditan.

> Las tres preguntas: **¿de dónde vino este modelo? ¿Qué contiene? ¿Alguien lo sabe de verdad?**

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
| Sistema cuyo interior no se puede inspeccionar | **Black box** |
| Probar el modelo con prompts adversarios | **Red teaming** |
| Documento que describe el modelo y sus límites | **Model card** |
| Quién introdujo las model cards y cuándo | **Google, 2019** |
| Sección que dice para qué se diseñó el modelo | **Intended use** |
| Quién auditó más de 1.800 datasets | **Data Provenance Initiative** |
| Formato de pesos que puede ejecutar código | **Pickle (`.pkl`)** |
| Formato seguro para los pesos | **Safetensors** |
| Reducir la precisión de los pesos para achicar el modelo | **Quantisation** |
| Entrenar entre varios sin centralizar los datos | **Federated learning** |
