---
title: IoT — Google Cast (Android TV)
nav_order: 10
---

# IoT — Reconocimiento de un dispositivo Google Cast / Android TV

Caso real: escaneando una red local apareció un host con 3 puertos raros. El recon fue revelando que no era un servidor de pentest, sino un **Android TV Box con Chromecast integrado**. Buen ejercicio de *fingerprinting* de IoT y de la lección de seguridad: **los dispositivos Cast no tienen autenticación en la red local**.

> Ejemplo hecho sobre un **dispositivo propio**. Interactuar con un Cast ajeno (lanzarle apps, interrumpir lo que reproduce) no corresponde aunque "se pueda".

## 1. El scan inicial (nmap)

```bash
nmap -sV -F -Pn <IP>
```
Resultado: 3 puertos abiertos, el resto *filtered* (firewall).

| Puerto | Qué dijo nmap | Qué es en realidad |
|---|---|---|
| `8008` | `http?` | Protocolo **DIAL/Cast** (control HTTP) |
| `8009` | `ssl/ajp13?` | Protocolo **Cast** (protobuf sobre TLS) — nmap lo confunde con AJP |
| `8443` | `ssl/https-alt?` | Cast sobre HTTPS |

**Aprendizaje:** nmap pone `?` cuando no está seguro. Esta terna de puertos (8008/8009/8443) es la firma de un dispositivo Cast, pero hay que confirmarlo.

## 2. Las webs dan 404 (pero están vivas)

```bash
curl -i http://<IP>:8008/        # 404 / 204
curl -ik https://<IP>:8443/      # 404
```
Un **404 no es un error tuyo**: es el servidor respondiendo. Significa "no hay nada en esta ruta", no "no hay servidor". Content discovery con gobuster encontró `/apps`:

```bash
gobuster dir -u http://<IP>:8008 -w ~/wordlists/common.txt
# apps   (Status: 204)
```
`204 No Content` en `/apps` = el endpoint del protocolo **DIAL** (así el celular sabe qué app está corriendo en la TV).

## 3. El certificado TLS lo delata (recon clave)

El truco que resolvió todo — leer el certificado del 8443:

```bash
openssl s_client -connect <IP>:8443 </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer
```
```
subject=... O=Google Inc, OU=Widevine, CN=<serial>
issuer =... Shenzhen SEI Robotics TV ... Amlogic AMLS905Y4 Cast ICA
```
**`O=Google Inc`, `OU=Widevine` (el DRM de Google), `Cast ICA`** → es un dispositivo **Google Cast**. El certificado filtra fabricante y chipset.

## 4. Fuga de info del protocolo DIAL (sin auth)

```bash
curl -s http://<IP>:8008/ssdp/device-desc.xml
```
Devuelve, **sin pedir credenciales**:
- `friendlyName`: Android TV
- `manufacturer`: SEI Robotics
- `modelName`: **Box R Lite 4K**
- `UDN` (UUID del dispositivo)

Con esto un atacante ya sabe el modelo exacto y puede buscar CVEs específicos.

## 5. Control total con `catt` (Cast All The Things)

Instalación:
```bash
pipx install catt
```
Uso (el protocolo Cast está en el 8009):
```bash
catt scan                                  # descubrir dispositivos Cast
catt -d <IP> status                        # qué reproduce, volumen, etc.
catt -d <IP> cast "<url de YouTube>"       # lanzar un video
catt -d <IP> volume 30                     # volumen
catt -d <IP> pause / play / stop           # controlar la reproducción
```

> Sin ninguna credencial, la terminal controla la TV. **Ese es el punto.**

## 6. La lección de seguridad (IoT)

| Lo que se hizo | La lección |
|---|---|
| nmap → puertos desconocidos | Fingerprinting de servicios |
| Certificado TLS → "Google Cast" | **El cert revela el producto** (recon pasivo) |
| `device-desc.xml` sin auth | **Fuga de info** (modelo, UUID) |
| `catt cast` funciona sin login | **IoT sin autenticación en la LAN** |

**Conclusión:** los dispositivos Cast/IoT confían en que "la red local es segura". Cualquiera conectado al WiFi puede controlarlos. Por eso conviene aislarlos en una **VLAN/red separada** de las máquinas importantes (notebooks, NAS, cámaras, etc.).

## Herramientas usadas
- `nmap` — escaneo de puertos y servicios
- `gobuster` — content discovery web
- `openssl s_client` — leer el certificado TLS
- `curl` — inspeccionar endpoints HTTP
- `catt` / `pychromecast` — control del dispositivo Cast
