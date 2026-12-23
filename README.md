# Multi-Station Industrial PLC Cloud Bridge (`Link`)

Puente de red multiplataforma con túnel inverso (equivalente a Siemens TIA Portal Cloud Connector) diseñado para conectar VMs de ingeniería en la nube con hardware industrial físico (PLCs, HMIs) conectado a la NIC local de un portátil, con soporte para tráfico **Capa 2** (PROFINET DCP, LLDP, ARP) y **Capa 3/4** (S7comm / S7comm Plus / ISO-on-TCP) hacia **múltiples estaciones remotas**.

La fuente de verdad técnica del proyecto se encuentra en [`especificaciones_cloud_connector.md`](./especificaciones_cloud_connector.md).

## Estructura del Workspace

```text
.
├── especificaciones_cloud_connector.md  # Especificación técnica (fuente de verdad)
├── Cargo.toml                           # Manifiesto raíz del workspace Rust
├── proto/                               # Framing binario (12 bytes BE), MsgType y mensajes de control MessagePack
├── core/                                # Codec, esquema stations.json, mTLS aislado, máquina de estados, L2 traits/anti-loop/mock
├── agent-remote/                        # Servidor en VM Cloud (WSS TLS 1.3 mTLS + adaptador TAP + forwarder TCP remoto)
├── agent-local/                         # Daemon local (gestor multi-estación + libpcap/Npcap L2 + proxy TCP S7comm + servidor IPC)
├── cli-ui/                              # Interfaz gráfica local reactiva (HTTP/SSE) + gestor CRUD de perfiles + cliente IPC CLI
└── config-examples/                     # Perfiles de ejemplo JSON para múltiples estaciones
```

## Requisitos previos y del Sistema Operativo (Captura L2 real)

### Compilación general
- **Rust** (`rustup` / `cargo`, edición 2021 o superior; probado con Rust 1.100).
- Certificados X.509 aislados por estación para mTLS (`client_cert_path`, `client_key_path`, `ca_cert_path`).

### Requisitos OS para captura/inyección L2 real y adaptador TAP

#### Linux (`agent-local`, `agent-remote` y `cli-ui`)
1. **Cabeceras y librería `libpcap`** para compilar y ejecutar `PcapL2Backend`:
   ```bash
   sudo apt-get update && sudo apt-get install -y libpcap-dev libpcap0.8 libcap2-bin
   ```
2. **Permisos de captura/inyección L2** (sin necesidad de ejecutar el proceso entero como `root`):
   ```bash
   sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/agent-local
   # Si lanzas la UI en modo integrado (sin daemon separado):
   sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/cli-ui
   ```
   > Si no existen permisos `CAP_NET_RAW`, la UI **no falla en silencio**: muestra un banner de diagnóstico visible con el comando exacto de remediación, y permite seguir operando en modo L3/mTLS (`--l3-only`).
3. **Adaptador virtual TAP (`/dev/net/tun`, modo `IFF_TAP`) en `agent-remote`:**
   ```bash
   sudo setcap cap_net_admin=eip ./target/release/agent-remote
   ```

#### Windows (`agent-local` y `agent-remote`)
1. **`agent-local` (captura/inyección L2 física):**
   - Instalar **Npcap** (https://npcap.com) habilitando **"Install Npcap in WinPcap API-compatible Mode"**.
   - Para compilar desde código fuente, descargar el **Npcap SDK** y exportar la ruta `Lib/x64` (`wpcap.lib`, `Packet.lib`) en la variable `LIB`.
   - Ejecutar `agent-local` con privilegios de **Administrador** (o como Servicio de Windows).
2. **`agent-remote` (adaptador virtual L2 en VM Windows):**
   - Requiere el controlador **TAP-Windows6** instalado y privilegios de Administrador.

> **Nota para tests:** Toda la suite `cargo test --workspace` usa el backend in-memory [`MockL2Backend`](./core/src/l2.rs) y servidores TCP/mTLS en `127.0.0.1`, por lo que **no requiere privilegios `root`/Administrador ni hardware PLC físico**.

## Compilación y pruebas

```bash
# Compilar todo el workspace
cargo build --workspace

# Compilar en modo release
cargo build --workspace --release

# Ejecutar la suite completa de las Fases 1-4 (unitarias + loopback mTLS + L2/L3 + UI/CRUD/IPC)
cargo test --workspace
```

---

## Guía rápida de arranque y logs de depuración

### 1. Arrancar el servidor remoto (VM en la nube) con log de depuración
```bash
cargo run -p agent-remote -- 0.0.0.0:443 ./certs/server.crt ./certs/server.key ./certs/ca.crt \
  --log-level debug --log-file ./remote-debug.log
# Opcional: adjuntar adaptador TAP virtual de Linux (--tap tap0)
```

### 2. Arrancar la interfaz gráfica local (`cli-ui`) con log de depuración
```bash
# Modo completo con captura L2 (requiere CAP_NET_RAW / Npcap)
cargo run -p cli-ui -- gui --config ./config-examples/stations.json --bind 127.0.0.1:8787 \
  --log-level debug --log-file ./ui-debug.log

# Modo L3/mTLS sin privilegios de captura L2 (útil para desarrollo rápido)
cargo run -p cli-ui -- gui --config ./config-examples/stations.json --bind 127.0.0.1:8787 --l3-only
```
Abre en tu navegador local **`http://127.0.0.1:8787`** para gestionar las estaciones en tiempo real.

### 3. Modo daemon privilegiado (`agent-local`) + cliente IPC desacoplado
```bash
# Terminal 1 (daemon privilegiado con IPC Unix Socket / Named Pipe y log de depuración)
cargo run -p agent-local -- ./config-examples/stations.json \
  --log-level debug --log-file ./local-debug.log

# Terminal 2 (cliente CLI ligero sin privilegios vía IPC)
cargo run -p cli-ui -- ipc --socket /var/run/plc-bridge.sock list
cargo run -p cli-ui -- ipc --socket /var/run/plc-bridge.sock connect station-plant-a
cargo run -p cli-ui -- ipc --socket /var/run/plc-bridge.sock disconnect-all
```

> **Depuración avanzada de conexiones (`--log-level` / `--log-file` / `RUST_LOG`):**
> - Niveles soportados en ambos lados: `trace`, `debug`, `info`, `warn`, `error` (también controlable por módulo con `RUST_LOG=agent_local=trace,agent_remote=trace`).
> - Registra cada paso crítico: handshake TCP/TLS 1.3 mTLS (rechazos de CA/hostname/caducidad), `CONTROL_AUTH`, `KEEP_ALIVE`, tramas L2 (EtherType, supresiones anti-loop y descartes por filtro) y sesiones L3 (`TCP_OPEN`, `TCP_CLOSE`, timeouts y política de subredes).
> - Los bloques PEM `PRIVATE KEY` se redactan automáticamente (`[REDACTED PRIVATE KEY]`) para no exponer claves privadas en disco ni consola.

---

## Cómo añadir una estación remota desde la UI

1. En el panel principal (`http://127.0.0.1:8787`), pulsa **`+ Nueva Estación`**.
2. Rellena el **ID de estación**, **Nombre**, **Host/Puerto remoto** (`wss://host:puerto/tunnel`) y parámetros de **heartbeat / backoff**.
3. Selecciona la **interfaz de red local** desde el desplegable alimentado por `list_interfaces()` (puedes pulsar **Refrescar** tras conectar un adaptador USB-Ethernet).
4. Indica las rutas a los certificados **mTLS** (`CA`, `certificado de cliente`, `clave privada`; soporta rutas relativas al archivo `stations.json` y variables `${VAR}`) y pulsa **`Verificar Certificados mTLS`** para validar vigencia y coincidencia clave/certificado antes de guardar.
5. Configura los **puertos TCP L3 permitidos** (por defecto **`102`** para S7comm / S7comm Plus) y las subredes CIDR locales.
6. Pulsa **`Guardar Perfil`**: el perfil se valida y se persiste atómicamente en `stations.json`. Desde la tarjeta resultante puedes **Conectar**, **Desconectar**, **Editar**, **Duplicar** o **Eliminar** cada estación de forma independiente.

---

## Cierre limpio de túneles y bandeja del sistema

- **Cierre ordenado al salir (`Ctrl+C` / SIGINT):** Tanto `agent-local` como `cli-ui` interceptan la señal de salida y ejecutan automáticamente el **Kill Switch (`disconnect_all`)**, cerrando todas las sesiones WebSocket mTLS activas, cancelando flujos TCP L3 y **vaciando/cerrando los buffers de captura L2** antes de finalizar el proceso.
- **Kill Switch inmediato en UI:** El botón **`Kill Switch (Desconectar Todas)`** en la cabecera detiene todas las estaciones activas al instante sin cerrar la aplicación.
- **Integración con bandeja del sistema (System Tray):** La UI embebida está desacoplada vía HTTP/SSE local (`127.0.0.1`) e IPC (`Unix Socket` / `Named Pipe`), lo que permite envolverla directamente como ventana/icono de bandeja en Tauri o ejecutable nativo sin modificar el motor `agent-local` ni la lógica del panel; al cerrar la ventana principal en modo bandeja, el daemon mantiene los túneles activos hasta que el usuario pulse **Kill Switch** o seleccione **Salir** (momento en el que se ejecuta `disconnect_all`).

## Hoja de ruta por fases

- [x] **Fase 1:** Estructura del workspace, modelos de datos (`stations.json`), protocolo binario de 12 bytes Big-Endian (`proto`), codec, reglas L2/BPF, auditoría y traits limpios (`core`).
- [x] **Fase 2:** Cargador mTLS aislado por estación, máquina de estados validada con eventos (`StationStateMachine`), backoff exponencial con jitter, cancelación limpia, servidor WSS TLS 1.3 (`agent-remote`) y gestor multi-estación (`agent-local`).
- [x] **Fase 3:** Abstracción L2 (`L2CaptureBackend`/`L2CaptureHandle`), backend real `libpcap`/`Npcap` + mock in-memory, filtro BPF + prevención explícita de bucles (`AntiLoopTracker`), adaptador Linux `IFF_TAP` y puente L3 TCP proxy multiplexado (`TCP_OPEN`/`TCP_DATA`/`TCP_CLOSE` para puerto `102`).
- [x] **Fase 4:** Interfaz gráfica local reactiva (`cli-ui`), gestor CRUD de perfiles con persistencia atómica JSON y pre-verificación mTLS, selector multi-estación con telemetría en vivo, visor de logs sanitizado, diagnóstico de privilegios L2 y servidor/cliente IPC.
