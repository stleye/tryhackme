---
title: Redes (puertos, tcpdump, Nmap)
nav_order: 4
---

## Puertos de Servicios

| Protocol | Transport Protocol | Default Port Number |
|-----------|--------------------|---------------------|
| TELNET    | TCP                | 23                  |
| DNS       | UDP or TCP         | 53                  |
| HTTP      | TCP                | 80                  |
| HTTPS     | TCP                | 443                 |
| FTP       | TCP                | 21                  |
| SMTP      | TCP                | 25                  |
| POP3      | TCP                | 110                 |
| IMAP      | TCP                | 143                 |


## tcpdump — Comandos importantes y avanzados

### Uso básico
```bash
sudo tcpdump -i INTERFACE           # capturar en interfaz
sudo tcpdump -i any                 # todas las interfaces
sudo tcpdump -i ens5 -c 100         # capturar 100 paquetes
sudo tcpdump -i ens5 -s 0 -w cap.pcap  # capturar paquetes completos en archivo
tcpdump -r cap.pcap                 # leer archivo pcap
```

### Filtros
- Por host: `host 192.168.1.10`
- Por puerto: `tcp port 80`
- Por red: `net 192.168.1.0/24`
- Por longitud: `greater 100`, `less 200`

### TCP flags
```bash
# Solo SYN
tcpdump 'tcp[tcpflags] == tcp-syn'

# SYN mínimo
tcpdump 'tcp[tcpflags] & tcp-syn != 0'

# SYN o ACK
tcpdump 'tcp[tcpflags] & (tcp-syn|tcp-ack) != 0'
```

### Visualización
| Opción | Descripción |
|--------|------------|
| `-q` | Quick output (información breve) |
| `-e` | Mostrar cabecera link-layer (MAC) |
| `-A` | Mostrar paquete en ASCII |
| `-xx` | Mostrar paquete en hexadecimal |
| `-X` | Mostrar paquete en hexadecimal + ASCII |

```bash
sudo tcpdump -r captura.pcap -q
sudo tcpdump -r captura.pcap -e
sudo tcpdump -r captura.pcap -A
sudo tcpdump -r captura.pcap -xx
sudo tcpdump -r captura.pcap -X
```

### Rotación y tamaño
```bash
sudo tcpdump -i ens5 -s 0 -C 100 -W 10 -w captura-%03d.pcap
```

### Binary operations y header bytes
```bash
# AND bit a bit
ether[0] & 1 != 0   # multicast Ethernet
ip[0] & 0xf != 5    # IP con opciones
```

---

# Nmap — Cheatsheet (rápido)

# Nmap Cheat Sheet

Referencia rápida de opciones comunes de **nmap** para discovery, escaneo de puertos, detección de servicios y performance.

---

## Contenido
- [Escaneo de hosts](#escaneo-de-hosts)
- [Detección de hosts](#detección-de-hosts)
- [Escaneo de puertos](#escaneo-de-puertos)
- [Detección de servicios / OS](#detección-de-servicios--os)
- [Timing / rendimiento](#timing--rendimiento)
- [Salida / reportes](#salida--reportes)
- [Opciones útiles y ejemplos](#opciones-útiles-y-ejemplos)
- [Tips rápidos (CLI / hacking)](#tips-rápidos-cli--hacking)
- [Advertencias legales y operativas](#advertencias-legales-y-operativas)

---

## Escaneo de hosts
| Opción | Descripción |
|---|---|
| `-sL` | List scan — lista targets sin realizar escaneo. |

## Detección de hosts
| Opción | Descripción |
|---|---|
| `-sn` | Ping scan — sólo descubrimiento de hosts (no escanea puertos). |
| `-Pn` | Tratar todos los hosts como online (no enviar pings). Usar con cuidado. |

## Escaneo de puertos
| Opción | Descripción |
|---|---|
| `-sT` | TCP connect scan — completa el three-way handshake (no requiere privilegios especiales). |
| `-sS` | TCP SYN scan — sólo el primer paso del handshake (requerirá privilegios/root para raw sockets). |
| `-sU` | UDP scan — escaneo de puertos UDP. |
| `-F` | Fast mode — escanea los 100 puertos más comunes. |
| `-p [range]` | Especifica rango de puertos. Ej.: `-p-` escanea todos los puertos. |
| `--open` | Mostrar sólo puertos que están abiertos (útil en scripts/filtrado). |

## Detección de servicios / OS
| Opción | Descripción |
|---|---|
| `-O` | Detección de sistema operativo (OS detection). |
| `-sV` | Detección de versión del servicio. |
| `-A` | Detecta OS, versiones y activa scripts adicionales (más ruido y tiempo). |

## Timing / rendimiento
| Opción | Descripción |
|---|---|
| `-T<0-5>` | Plantillas de timing: `0` paranoid, `1` sneaky, `2` polite, `3` normal, `4` aggressive, `5` insane. |
| `--min-parallelism <num>` / `--max-parallelism <num>` | Controla el número mínimo/máximo de probes en paralelo. |
| `--min-rate <num>` / `--max-rate <num>` | Controla la tasa mínima/máxima de paquetes por segundo. |
| `--host-timeout <time>` | Tiempo máximo de espera para un host. |

## Salida / reportes
| Opción | Descripción |
|---|---|
| `-v` / `-vv` / `-v4` | Verbosidad (niveles). |
| `-d` / `-d9` | Debug (niveles). |
| `-oN <file>` | Normal output a archivo. |
| `-oX <file>` | XML output a archivo. |
| `-oG <file>` | Grepable output a archivo. |
| `-oA <basename>` | Output en todos los formatos principales (genera `<basename>.nmap`, `.xml`, `.gnmap`). |

---

## Opciones útiles y ejemplos

### Ejemplos básicos
```bash
# Escaneo rápido de los 100 puertos más comunes en una red
sudo nmap -sS -F 192.168.1.0/24

# Escaneo completo de puertos TCP (0-65535) con detección de servicios y OS, salida en todos los formatos
sudo nmap -sS -p- -A -T4 -oA fullscan_local 192.168.1.10

# Escaneo UDP (más lento y ruidoso; se recomienda privilegios)
sudo nmap -sU -p 53,123 10.0.0.5

# Ping scan para descubrir hosts sin escanear puertos
nmap -sn 10.0.0.0/24

# Tratar hosts como online (ignorar ICMP/ARP/ping filtrados)
sudo nmap -Pn -p 22,80 203.0.113.0/24

# Escaneo con salida "solo abiertos" y verbosidad
sudo nmap --open -sS -p 22,80 -v 192.168.1.0/24
```

### Forzar tasa mínima y máxima (útil en redes lentas o cuando se necesita velocidad)
```bash
sudo nmap --min-rate 100 --max-rate 1000 -p 1-1000 192.168.1.0/24
```

### Limitar tiempo por host
```bash
sudo nmap --host-timeout 30s -p 1-1024 192.168.1.0/24
```
