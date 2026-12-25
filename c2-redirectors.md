---
title: C2 y Redirectors
nav_order: 6
---

# C2 y Redirectors (intermediarios)

Notas conceptuales sobre **Command & Control (C2)** y el uso de un **intermediario** (un router o dispositivo IoT comprometido) entre la víctima y el atacante. Foco en **entender el mecanismo** y, sobre todo, en **cómo se detecta** (lado SOC). No es una guía ofensiva paso a paso.

## En humano primero

Un malware en una víctima necesita recibir órdenes del atacante. Si se conecta **directo** a la IP del atacante, esa IP queda en todos los logs: la bloquean y además apunta a la infraestructura real. La solución del atacante es meter **saltos** en el medio:

```
[Víctima + implante]  →  [Intermediario: router / cámara IP]  →  [Atacante / C2 real]
```

La víctima nunca conoce la IP real del atacante; solo conoce al intermediario. Ese intermediario es un **redirector**.

## Conceptos clave

### La regla de hierro de TCP

Toda conexión necesita que **alguien escuche** (un puerto abierto) en **un** extremo. El que inicia (*cliente*) no necesita puerto abierto; el que recibe (*servidor*) sí. La pregunta útil no es "¿hay puerto abierto?" sino **"¿de qué lado, y es un puerto nuevo y sospechoso?"**.

Por eso el implante **llama a casa** (conexión saliente / *beacon*) en vez de esperar conexiones: así la **víctima no abre ningún puerto**.

### Beaconing

El implante no deja una conexión abierta (se detecta fácil). Cada cierto tiempo "llama a casa" preguntando *¿tenés órdenes?*. Eso es el **beacon**. La regularidad lo delata → el atacante le mete **jitter** (variación aleatoria del intervalo).

### El intermediario no abre un puerto *nuevo*

Reutiliza un puerto que **ya tenía abierto** legítimamente (en un router, el `:80` de su panel de admin). Así un escaneo no muestra nada nuevo: el puerto ya "pertenecía" al dispositivo.

### Puerto compartido, regla que separa

En el mismo `:80` conviven el tráfico legítimo (el panel del router) y el canal C2. Lo que los separa es una **regla de selección**: el beacon viene **marcado** y solo lo marcado se desvía al C2.

| Dónde va la "marca" | Ejemplo |
|---|---|
| URL / path | el beacon pide `/api/updates.js` |
| User-Agent | string fijo que solo usa el implante |
| Cookie / header | `Cookie: session=<token>` secreto |
| IP de origen | solo se desvía si viene de la víctima conocida |

Todo lo que **no** coincide con la marca → el router responde normal (su panel). A los curiosos se les muestra algo inocente (un 404, una web señuelo). La puerta secreta solo se abre con la llave correcta.

### Ponerse "en el medio" (interposición)

Siempre es una de dos cosas:

1. **Mover al legítimo y ocupar su lugar** — reconfigurar el servidor web real a un puerto interno y poner un *reverse proxy* delante en el `:80`, que filtra y reenvía.
2. **Desviar los paquetes antes de que lleguen a él** — una regla de firewall (`nftables`/`iptables`) que intercepta el `:80` a nivel kernel. Es el *proxy transparente*.

En ambos casos el atacante **reenvía al servicio real** para que nada parezca roto. El día que el panel deja de responder, el admin investiga y se cae el disfraz.

### Herramientas (doble uso)

- **Frameworks C2:** Cobalt Strike (comercial, el más abusado), Sliver/Mythic/Havoc/Empire (open source), Metasploit/Meterpreter (el de entrada). La "marca" se configura en los *perfiles maleables* (Malleable C2).
- **Redirector:** casi nunca software nuevo — se **abusa de herramientas legítimas**: `socat`/`nc` (tubo simple), `nginx`/Apache (reverse proxy con filtrado L7), `nftables`/`iptables` (redirección a nivel kernel). Eso es parte del disfraz: en el equipo no aparece "malware", aparece un `nginx` o una regla de firewall.

> **Metasploit/Meterpreter para esto:** sirve para la parte de **pivoting/relay** (`portfwd`, `route`/`autoroute`, módulo `socks_proxy`) — poner la máquina comprometida en el medio. **No** sirve para el redirector encubierto con filtrado L7 y disfraz de tráfico: es ruidoso y sus firmas las conoce todo IDS. Ver [Meterpreter]({% link meterpreter.md %}).

## Detección (lado SOC)

Lo valioso. La **consistencia** que el redirector necesita es justo lo que lo delata.

**En la red:**

- Un **User-Agent** raro o fijo que siempre aparece.
- Peticiones al mismo **path exótico cada X segundos** (beacon + regularidad → por eso importa el jitter).
- Un "navegador" que solo pide un recurso y nunca carga CSS/imágenes (no se comporta como navegador real).
- Firmas conocidas de frameworks (JA3/JARM, reglas Suricata/Sigma, catálogos tipo ThreatFox).

**En el dispositivo intermediario comprometido:**

- `ss -tlnp` / `netstat -tlnp` → ¿qué proceso escucha el `:80`? ¿cambió el binario/PID?
- `nft list ruleset` → **una regla de NAT/redirect que nadie del fabricante puso**.
- `net.ipv4.ip_forward = 1` en un dispositivo que **no es gateway** → anómalo.
- Tabla de *conntrack* → el dispositivo reenviando a un host externo inesperado.
- Hash del **firmware** que no coincide con el del fabricante (implante persistente).

> Clave: el `:80` **sigue respondiendo** su página legítima. "Nada parece roto" es justamente lo que esconde el canal. No alcanza con ver que el servicio funciona.

## Lab (resumen conceptual)

Se puede montar un lab **aislado** para ver la cadena sin malware real: el **beacon** se simula con un cliente HTTP en loop (una marca en el User-Agent + un path), y el **C2** con un servidor HTTP mínimo que loguea lo que recibe. Un dispositivo tipo router (p. ej. imagen de **OpenWrt**) hace de intermediario, con su web (uhttpd/LuCI) ya ocupando el `:80`.

Lo que se observa al interponer el redirector (desvío por IP de origen, a nivel `nftables`):

- La **víctima** cree hablar con el router pero recibe la respuesta del **C2**.
- Un **cliente cualquiera** (otra IP) sigue recibiendo la **web real** del router → *puerto compartido, regla que separa*, en vivo.
- El C2 ve como origen al **router**, no a la víctima → el `masquerade`/NAT **corta la atribución**.

### Aprendizajes del montaje (OpenWrt en contenedor)

Los tropiezos reales, que enseñan cómo funciona un router por dentro:

- **`netifd` reconfigura la interfaz:** al bootear, OpenWrt mete `eth0` en un bridge `br-lan` con `192.168.1.1` y pisa la IP que le dio el entorno → "host unreachable". Hay que devolverle la IP de la red del lab.
- **El firewall de OpenWrt (`fw4`/nftables) bloquea por zonas:** una interfaz nueva que no está en ninguna zona → el tráfico se rechaza con REJECT (se ve como "Connection refused").
- **`ip_forward`** tiene que estar en `1` para que el intermediario reenvíe a otro host (y en un router real ya lo está — en un dispositivo cualquiera, es señal de alarma).
- El desvío por **IP de origen** es filtrado de **capa 3/4** (`nftables` no entiende HTTP). El filtrado por **path/cookie/User-Agent** es **capa 7** y necesita un proxy tipo `nginx` delante.

## Relacionado

- [Meterpreter]({% link meterpreter.md %}) — pivoting (`portfwd`, `route`, `socks_proxy`).
- [SOC]({% link soc.md %}) — detección y respuesta.
- [Shells]({% link shells.md %}) — reverse/bind shells (la víctima inicia saliente).
- [Redes]({% link redes.md %}) — puertos, NAT, tcpdump.
