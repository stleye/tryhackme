---
title: Respuesta a Incidentes
nav_order: 6
---

# Respuesta a Incidentes (Incident Response)

{: .no_toc }

<details open markdown="block">
  <summary>Contenido</summary>
  {: .text-delta }
- TOC
{:toc}
</details>

---

## En humano primero

Imaginá tu casa en una zona insegura, llena de cosas de valor. Ponés **cámaras, rejas y un guardia**: eso es seguridad **proactiva** (prevenir *antes* de que pase algo). Pero, ¿y si igual te entran? Ahí necesitás otro tipo de medidas: **qué hacés después del ataque** — cómo reaccionás, cómo frenás al intruso y cómo minimizás las pérdidas.

Llevado al mundo digital: a un ataque informático se lo llama **incidente de seguridad** (*cyber security incident*). Y así como planificaste la seguridad de tu casa, los incidentes también necesitan **planificación y recursos** para no terminar en pérdidas enormes.

**Incident Response (IR)** es el manual completo para manejar un incidente **de principio a fin**: desde desplegar defensas para prevenirlo, hasta pelearlo cuando ocurre y reducir su impacto.

> **Dónde encaja con Forensics:** la [forensia]({% link forensics.md %}) es *investigar qué pasó*. Incident Response es más amplio — **detectar, contener, erradicar y recuperarse** — y la forensia es una de sus piezas.

---

## De evento a incidente

No todo lo que salta es un incidente. Hay una cadena que va del ruido normal hasta algo que hay que atender:

1. **Eventos** — todo proceso (interactivo como un juego, o de fondo como un servicio) genera registros de lo que hace. Se producen **en cantidades enormes**; la mayoría es actividad normal.
2. **Logs** — esos eventos se ingieren en soluciones de seguridad (un **SIEM**, por ejemplo). Son demasiados para revisarlos a mano.
3. **Alertas** — cuando la solución encuentra un evento (o grupo) asociado a una posible actividad dañina, **dispara una alerta**. Ahí empieza el análisis del equipo.
4. **Triage de la alerta:**

   | Tipo | Qué es | Ejemplo |
   |------|--------|---------|
   | **Falso positivo** | Parece peligroso pero **no** lo es | Alerta por mucha data saliendo a una IP externa → era un **backup** a la nube |
   | **Verdadero positivo** | Parece peligroso y **sí** lo es | Alerta de phishing → era un **mail de phishing** real para comprometer al usuario |

5. **Incidente** — un **verdadero positivo** confirmado se llama **incidente**.

### Niveles de severidad

Si caen varios incidentes a la vez, ¿cuál atendés primero? Se clasifican por el **impacto** que pueden causar:

| Severidad | Prioridad |
|-----------|-----------|
| **Critical** | La más alta — siempre primero |
| **High** | Después de los críticos |
| **Medium** | Impacto moderado |
| **Low** | La más baja |

> La severidad no cambia *qué* es el incidente, sino **en qué orden** lo atendés.

---

## Qué cubre la room

- Qué son los incidentes y sus **niveles de severidad**
- **Tipos** comunes de incidentes
- **Fases** de Incident Response (frameworks **SANS** y **NIST**)
- Herramientas de detección y respuesta, y el rol de los **Playbooks**
- El **Incident Response Plan**
- Resolver un primer incidente en la práctica
