---
title: SOC (Security Operations Center)
nav_order: 5
---

# SOC — Security Operations Center

Notas de la room *Security Operations Center (SOC)* de TryHackMe. El equipo que vigila la red de una organización para detectar y frenar ataques.

## En humano primero

Un **SOC** es un equipo dedicado que **monitorea la red y los sistemas 24/7**, buscando actividad sospechosa para prevenir daño. Es el lado **defensivo** (Blue Team): mientras el atacante busca entrar, el SOC busca detectarlo y responder.

> **Secretos (secrets):** los datos críticos de una organización ya no son archivos físicos, viven en la red y los sistemas. Cualquier pérdida, robo o modificación no autorizada puede hacer un daño enorme. Por eso se dedica un equipo entero a cuidarlos.

## Por qué hace falta un SOC

- Los atacantes descubren y explotan **vulnerabilidades nuevas todos los días**.
- Las prácticas de seguridad tradicionales (un firewall y listo) **no alcanzan**.
- La vigilancia tiene que ser **continua**: los ataques no esperan al horario de oficina.

## El foco del SOC: detectar y responder

Todo lo que hace el SOC gira alrededor de dos verbos. Usa soluciones de seguridad que integran **toda la red en un punto centralizado** y la monitorean sin parar.

### Detección — qué busca

| Detecta | Qué es | Ejemplo |
|---|---|---|
| **Vulnerabilidades** | Debilidad que un atacante puede explotar | PCs Windows sin parchear contra una CVE conocida |
| **Actividad no autorizada** | Uso de accesos que no corresponden | Login con credenciales robadas desde otro país |
| **Violaciones de política** | Romper las reglas de seguridad de la empresa | Bajar material pirata, mandar archivos confidenciales sin cifrar |
| **Intrusiones** | Acceso no autorizado a sistemas/redes | Explotan la web, o un empleado se infecta en un sitio malicioso |

> Las vulnerabilidades no son *estrictamente* responsabilidad del SOC, pero una sin parchear baja la seguridad de toda la empresa, así que igual las vigila.

### Respuesta

Cuando se detecta un incidente, el SOC **apoya al equipo de incident response**: minimizar el impacto y hacer el **análisis de causa raíz** (root cause analysis) para entender cómo pasó y que no se repita.

## Los 3 pilares del SOC

Un SOC maduro se apoya en tres patas que conviven:

| Pilar | Qué es |
|---|---|
| **People** (gente) | Los analistas y profesionales del equipo |
| **Process** (procesos) | Los procedimientos que guían el trabajo |
| **Technology** (tecnología) | Las herramientas de seguridad |

> Gente capaz + herramientas de primera + procesos ordenados = SOC maduro. Si falta una pata, las otras no alcanzan. Las próximas tasks ven cada una por separado.

## Pilar 1: People (el equipo SOC)

Por más que se automatice, **la gente siempre importa**. Las herramientas generan muchísimas alertas, y muchas son ruido. Sin humanos que separen lo real de lo falso, el equipo pierde tiempo en lo irrelevante.

> **Analogía (la de la room):** una central de alarmas de incendio recibe mil avisos a la vez, pero la mayoría son por humo de cocina. Sin alguien que filtre, apagás "incendios" que no existen y malgastás recursos. En seguridad, eso son los **falsos positivos**.

### Roles y jerarquía

| Rol | Qué hace |
|---|---|
| **SOC Analyst L1** | **Primer respondedor.** Hace el *triage* inicial: ¿esta alerta es real o no? Reporta por los canales |
| **SOC Analyst L2** | Investiga más a fondo lo que L1 no resuelve. **Correlaciona datos** de varias fuentes |
| **SOC Analyst L3** | Veterano. **Threat hunting** proactivo y apoya el incident response (contención, erradicación, recuperación) |
| **Security Engineer** | **Despliega y configura** las herramientas de seguridad |
| **Detection Engineer** | Crea las **reglas de detección** (la lógica que dispara las alertas). A veces lo hacen L2/L3 |
| **SOC Manager** | Gestiona los procesos y el equipo. Reporta al **CISO** |

> **Triage** = clasificar rápido por gravedad y decidir qué se atiende primero, como en una guardia de hospital.
>
> **El flujo de una alerta:** L1 la recibe y filtra → si es seria, sube a L2 → si es crítica (un incidente real), entra L3. La cantidad de roles varía según el tamaño de la empresa.

## Pilar 2: Process (los procedimientos)

Cada rol tiene sus procesos. Los más importantes del SOC:

### Alert triage — las 5 W

Es la base del SOC: la **primera respuesta** a cualquier alerta. Sirve para medir la **severidad** y priorizar. Se trata de responder las **5 W**:

| W | Pregunta | Ejemplo (malware en "GEORGE PC") |
|---|---|---|
| **What?** | ¿Qué pasó? | Se detectó un archivo malicioso en un host de la red |
| **When?** | ¿Cuándo? | A las 13:20 del 5 de junio de 2024 |
| **Where?** | ¿Dónde? | En un directorio del host "GEORGE PC" |
| **Who?** | ¿Quién? | El usuario George |
| **Why?** | ¿Por qué? | Lo bajó de un sitio de software pirata para usarlo gratis |

### Reporting

Las alertas dañinas se **escalan a analistas de mayor nivel** como **tickets** asignados a la persona que corresponde. El reporte incluye las 5 W, el análisis completo y **capturas como evidencia**.

### Incident Response y Forensics

Si la detección apunta a algo **crítico**, los equipos de alto nivel arrancan un **incident response**. A veces se suma una actividad **forense**: analizar los *artifacts* (rastros) de un sistema o red para determinar la **causa raíz** del incidente.

> El hilo: **triage** (¿es serio?) → **reporting** (ticket con las 5 W) → si es crítico, **incident response + forensics** (¿cómo entró, qué tocó?).

## Pilar 3: Technology (las soluciones de seguridad)

Gente y procesos no alcanzan sin herramientas. Una red tiene muchísimos dispositivos y apps; revisarlos uno por uno sería imposible. Las soluciones **centralizan toda la info en un punto** y automatizan la detección y la respuesta.

| Solución | Qué es | Dónde actúa | Nota clave |
|---|---|---|---|
| **SIEM** | *Security Information and Event Management*. Junta logs de muchas fuentes y aplica **reglas de detección** que correlacionan y alertan | Toda la red (logs) | **Solo detecta**, no responde. Los modernos suman análisis de comportamiento, threat intel y ML |
| **EDR** | *Endpoint Detection and Response*. Visibilidad en tiempo real e histórica de cada dispositivo | En el **endpoint** (la PC/servidor) | Detecta **y responde** (automático, con pocos clics) |
| **Firewall** | Barrera entre la red interna y la externa (Internet) | En la **red** | Filtra tráfico no autorizado; tiene reglas para bloquear lo sospechoso antes de que entre |

> **La distinción que más cae en examen:** el **SIEM solo detecta** (te avisa), mientras que el **EDR también responde** (puede aislar el equipo). El SIEM mira **logs de toda la red**; el EDR mira **un endpoint** a fondo.

Otras que existen: **Antivirus, EPP, IDS/IPS, XDR, SOAR**. Qué desplegar depende de la superficie de ataque y los recursos de cada organización.

> **Glosario express:** **IDS** detecta intrusiones y avisa; **IPS** además las bloquea. **SOAR** automatiza y orquesta la respuesta. **XDR** = EDR extendido a más fuentes (red, mail, nube).

## Práctica: leer un port scan como Analyst L1

Alerta de **port scanning**. Así se completan las 5 W desde los logs del SIEM:

| W | Respuesta | Cómo se deduce |
|---|---|---|
| **What** | Port Scan | Un origen golpea **muchos puertos destino** distintos |
| **When** | timestamp del log | Columna Time |
| **Where** | IP **destino** | La que recibe el escaneo |
| **Who** | hostname origen (ej. `NESSUS`) | Source Host Name del origen |
| **Why** | Intended | Lo avisó el equipo de vuln assessment |

### Cómo se ve un port scan en los logs

```
Source IP fijo (10.0.0.8)  →  Dest IP fijo (10.0.0.3)
Source Port fijo (56927)   →  Dest Port cambia: 22, 53, 80, 443, 21, 25, 143...
todo en el mismo minuto
```

Un puerto origen fijo barriendo **muchos puertos destino** en segundos = alguien buscando qué está abierto. Es un **`nmap` visto desde el lado defensivo**.

> **Pista fina:** si en una fila se **invierten** origen y destino (`10.0.0.3 → 10.0.0.8` desde el puerto 22), significa que ese puerto **respondió** → estaba abierto, y hubo respuesta hacia el scanner.

> **Decisión del analista:** como el origen era **NESSUS** (un escáner de vulnerabilidades) y el test estaba avisado, es **Intended** → se cierra la alerta **sin escalar**. Si el origen fuera desconocido, se escala.