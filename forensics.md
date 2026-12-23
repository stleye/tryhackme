---
title: Digital Forensics
nav_order: 5
---

# Digital Forensics

Notas de la room *Digital Forensics Fundamentals* de TryHackMe. Cómo se investiga un dispositivo digital para encontrar y analizar evidencia de un delito.

## En humano primero

**Forense** = aplicar métodos y procedimientos para investigar y resolver delitos. **Digital forensics** es la rama que investiga **cyber crimes** (cualquier delito cometido con o sobre un dispositivo digital).

La clave no es solo "encontrar archivos": es hacerlo siguiendo **procedimientos estrictos** para que la evidencia sirva en un juicio. Si la tocás mal, deja de valer.

> **Ejemplo de la room:** a un ladrón de banco le secuestran laptop, celular, disco y USB. El **digital forensics team** los analiza en su laboratorio y encuentra un mapa del banco, rutas de escape, la lista de controles de seguridad, fotos de robos anteriores y chats en grupos ilegales. Todo eso sirve como prueba legal.

## Las 4 fases (modelo NIST)

El **NIST** define un proceso general para cualquier caso, en cuatro fases en orden:

| Fase | Qué se hace | Clave |
|---|---|---|
| **1. Collection** | Identificar y **recolectar** los dispositivos (PCs, USBs, cámaras...) | **No alterar el original** y documentar todo lo recolectado |
| **2. Examination** | **Filtrar** el montón de datos y extraer solo lo relevante | Ej: de todas las fotos, solo las de cierta fecha; o los datos de un usuario puntual |
| **3. Analysis** | **Correlacionar** las evidencias para sacar conclusiones | Reconstruir las actividades del caso **en orden cronológico** |
| **4. Reporting** | Redactar el **informe** con metodología, hallazgos y recomendaciones | Incluir un **resumen ejecutivo** (lo leen personas no técnicas) |

> **Truco para recordar el orden:** primero **juntás** todo (collection), después **filtrás** lo que sirve (examination), después lo **conectás** (analysis) y por último lo **contás** (reporting).

## Tipos de digital forensics

Cada tipo de evidencia necesita sus propias herramientas:

| Tipo | Qué investiga |
|---|---|
| **Computer** | Computadoras (el más común) |
| **Mobile** | Celulares: llamadas, SMS, GPS |
| **Network** | Toda la red; sobre todo **logs de tráfico** |
| **Database** | Intrusiones a bases de datos (modificación o exfiltración de datos) |
| **Cloud** | Datos en la nube; **complicado**, porque hay poca evidencia disponible |
| **Email** | Correos: detectar phishing o fraude |

> **Conexión con lo que ya viste:** el *network forensics* analiza justo los logs que miraba el SOC; el *database forensics* investigaría un ataque como el SQLMap de ayer; el *email forensics* caza el phishing de la room de AI Security.

## Adquisición de evidencia

El tema central: recolectar **sin alterar el original**. Tres prácticas clave:

### 1. Autorización previa (Proper Authorization)

Hay que tener permiso de la autoridad correspondiente **antes** de recolectar. Evidencia juntada sin aprobación puede ser **inadmisible** en la corte, además de que se manejan datos privados y sensibles.

### 2. Cadena de custodia (Chain of Custody)

Documento formal que registra **todo el recorrido de cada evidencia**. Sin él, si algo se pierde o cambia, nadie es responsable y la prueba pierde valor.

Qué registra:

- **Descripción** (nombre, tipo)
- **Quién** la recolectó
- **Fecha y hora** de recolección
- **Dónde** se almacena cada pieza
- **Quién la accedió** y cuándo

> Prueba la **integridad y confiabilidad** de la evidencia ante un tribunal. Es, básicamente, el "historial de propietarios" de cada prueba.

### 3. Write blockers (bloqueadores de escritura)

Dispositivo que **impide escribir** en el medio que estás analizando. Al conectar el disco del sospechoso a la workstation, tareas de fondo del sistema podrían **cambiar timestamps** y arruinar el análisis. El write blocker deja leer pero **bloquea cualquier modificación**, así el original queda intacto.

> **La idea de fondo de las tres:** en forense, la evidencia solo sirve si podés demostrar que **nadie la tocó ni la alteró**. Autorización (legal), cadena de custodia (trazabilidad) y write blocker (técnico) cubren eso desde tres ángulos.

## Windows forensics

En la fase de **collection** se toman **imágenes forenses**: copias **bit a bit** de todo el sistema. Dos tipos, y la diferencia es clave:

| Imagen | Qué captura | Tipo de dato | Ejemplos |
|---|---|---|---|
| **Disk image** | Todo el almacenamiento (HDD/SSD) | **No volátil** (sobrevive al reinicio) | Archivos, media, documentos, historial de navegación |
| **Memory image** | La RAM del sistema | **Volátil** (se pierde al apagar) | Procesos corriendo, archivos abiertos, conexiones de red activas |

> **La regla de oro: capturá la memoria PRIMERO.** La RAM es volátil: un apagado o reinicio **borra todo**. El disco puede esperar, la memoria no. Esto es el **orden de volatilidad**.

### Herramientas

| Tarea | Herramienta | Para qué |
|---|---|---|
| **Disk — adquirir** | **FTK Imager** | Crea (y también analiza) imágenes de disco. Interfaz gráfica |
| **Disk — analizar** | **Autopsy** | Plataforma open-source: keyword search, recuperar borrados, metadata, extension mismatch |
| **Memory — adquirir** | **DumpIt** | Vuelca la RAM por línea de comandos |
| **Memory — analizar** | **Volatility** | Analiza imágenes de RAM con **plugins** (uno por artefacto). Soporta Windows, Linux, macOS, Android |

> **Cómo recordar el cuadro:** la dupla de **disco** es FTK Imager (saca) + Autopsy (lee); la de **memoria** es DumpIt (saca) + Volatility (lee). Un tomar y un leer por cada tipo de imagen.

## Caso práctico: metadata de archivos

**La idea:** todo lo que hacés en un dispositivo **deja rastros**. Los archivos guardan **metadata** (datos sobre el dato) que delata quién, cuándo y dónde se crearon. En el caso del gato secuestrado, la metadata del rescate es la pista.

Archivos del lab en la AttackBox:

```
cd /root/Rooms/introdigitalforensics
```

### Metadata de documentos — `pdfinfo`

Un `.txt` guarda poco (fecha de creación y modificación). Un documento de Word guarda **mucho más**, y al exportar a PDF **se mantiene casi toda**.

```
pdfinfo documento.pdf
```

Muestra: **Creator**, **Producer** (qué programa lo hizo), **CreationDate**, **ModDate**, páginas, versión de PDF, etc. Con eso sabés, por ejemplo, que se hizo con "MS Word for Office 365" tal fecha.

### Metadata de fotos — EXIF con `exiftool`

**EXIF** (*Exchangeable Image File Format*) es la metadata que una cámara o celular incrusta en cada foto:

- Modelo de cámara / celular
- Fecha y hora de la toma
- Ajustes (focal, apertura, ISO...)
- **Coordenadas GPS** (si el celu tiene el sensor activo) ← la joya forense

```
exiftool imagen.jpg
```

Buscá la línea **GPS Position**. Esas coordenadas te dicen **dónde se sacó la foto**.

> **Para buscarlas en un mapa:** reemplazá `deg` por `°` y sacá los espacios de más. Ej: `51 deg 31' 4.00" N` → `51°31'4.0"N`. Pegalo en Google/Bing Maps y aparece la calle.

> **La lección:** sacar una foto con el GPS activo y mandarla **filtra tu ubicación exacta**. Lo que para el forense es una pista, para vos es un riesgo de privacidad: limpiá la EXIF antes de publicar fotos.

## Qué cubre la room

- Fases del digital forensics
- Tipos de digital forensics
- Procedimiento de adquisición de evidencia
- Windows forensics
- Resolver un caso
