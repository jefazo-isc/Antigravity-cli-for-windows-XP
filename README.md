# AgyCLI para Windows XP x64 (NT 5.2)

Capa de compatibilidad, wrappers y scripts de lanzamiento para ejecutar **Antigravity CLI (`agy.exe`)** en **Windows XP Professional x64 Edition (NT 5.2)**.

> **Nota:** Este repositorio **no incluye** el binario `agy.exe` ni credenciales/tokens de sesión. Debes aportar tu propio `agy.exe` de Windows x64, aplicarle el parche con `src/build_agycli_xp64.py` e iniciar sesión en el equipo destino.

## Vista previa

![Antigravity CLI ejecutándose en Command Prompt de Windows XP x64](assets/preview.png)

---

## Estructura del repositorio

```text
.
├── assets/
│   └── preview.png                # Captura de vista previa de AgyCLI en cmd de Windows XP x64
├── dist/                          # Paquete listo para copiar a C:\AgyCLI en Windows XP x64
│   ├── k32_xp64.dll               # Capa kernel32 para XP x64 + traductor de secuencias VT/ANSI
│   ├── bcrypt.dll                 # Shim minimalista de BCrypt para XP x64
│   ├── ncrypt.dll                 # Shim minimalista de NCrypt para XP x64
│   ├── pwrp_k32.dll               # Wrapper Progwrp (Supermium) usado como fallback de kernel32
│   ├── p_*.dll                    # Wrappers de API de Win7+/Vista (advapi32, crypt32, ws2_32, etc.)
│   ├── powershell.exe             # Shim sin CRT que traduce invocaciones de PowerShell a cmd.exe
│   ├── agy.exe.local              # Activa redirección local de DLLs en el directorio de agy.exe
│   ├── cacert.pem                 # Bundle actualizado de certificados CA para TLS
│   ├── tui.bat                    # Lanzador TUI (con auto-restauración de agy_xp_ok.exe)
│   ├── chat.bat                   # Lanzador interactivo tipo chat para cmd.exe
│   ├── xp_tui.json                # Configuración TUI estándar ("altScreenMode": "default")
│   ├── xp_tui_alt.json            # Configuración TUI alternativa ("altScreenMode": "always")
│   ├── agyhelp.txt                # Referencia rápida de ayuda de agy
│   └── LEEME.txt                  # Nota breve de instalación
├── src/                           # Scripts generadores, parcheador PE y suite de pruebas
│   ├── build_agycli_xp64.py       # Ensambla k32_xp64.dll, bcrypt.dll, ncrypt.dll y parchea agy.exe
│   ├── build_powershell_shim.py   # Ensambla el ejecutable shim powershell.exe (cero CRT)
│   ├── inspect_agy.py             # Inspecciona inittasks e IAT callers de agy.exe
│   ├── test_k32_vt.c              # Harness en Linux para probar k32_xp64.dll en memoria (MS-ABI)
│   └── xp_k32_exports_cache.json  # Caché de exports/forwarders de kernel32.dll de XP x64
├── .gitignore
└── README.md
```

---

## Cómo compilar y parchear (en Linux)

### Requisitos

- **Python 3.10+**
- **NASM** (`nasm` para ensamblar binarios x86-64)
- **GNU binutils** (`objdump` para inspeccionar tablas PE)
- **GCC** *(opcional, solo para compilar y correr `src/test_k32_vt.c`)*

### 1. Compilar DLLs y parchear `agy.exe`

`src/build_agycli_xp64.py` genera `k32_xp64.dll`, `bcrypt.dll` y `ncrypt.dll` usando `src/xp_k32_exports_cache.json` (o leyendo `WINDOWS/system32/kernel32.dll` si montas tu partición XP en `XP_MOUNT`), verifica los wrappers `pwrp_k32.dll` y `p_*.dll` en `OUT_DIR` (o los copia desde `SUPERMIUM_DIR`), y aplica el parche mínimo a `agy.exe`:

- Ajusta `MajorOperatingSystemVersion`/`MajorSubsystemVersion` del encabezado PE a **5.2** (Windows XP x64).
- Limpia el directorio de firma digital (*Security Directory*) del PE.
- Redirige referencias de `kernel32.dll` → `k32_xp64.dll` y `ws2_32.dll` → `p_s232.dll` (manteniendo la longitud exacta y el guard de `LazyDLL`).
- Recalcula el *PE CheckSum*.

Variables de entorno admitidas:

| Variable | Valor por defecto | Descripción |
| --- | --- | --- |
| `OUT_DIR` | `./dist` | Carpeta de salida para las DLLs y el `agy.exe` parcheado |
| `SOURCE_AGY` | `/mnt/winxpx64/AgyCLI/agy.exe` | Ruta al `agy.exe` de Windows x64 original |
| `XP_MOUNT` | `/mnt/winxpx64` | Punto de montaje opcional de Windows XP x64 |
| `SUPERMIUM_DIR` | `$XP_MOUNT/Supermium` | Ruta opcional con los wrappers `pwrp_k32.dll` / `p_*.dll` |

Ejemplo completo (genera en una carpeta de salida o directamente sobre `dist/`):

```bash
SOURCE_AGY=/ruta/a/agy.exe OUT_DIR=./dist python3 src/build_agycli_xp64.py
```

Para recompilar únicamente `k32_xp64.dll` sin necesitar `agy.exe`:

```bash
python3 src/build_agycli_xp64.py --k32-only
```

### 2. Recompilar el shim `powershell.exe`

```bash
python3 src/build_powershell_shim.py
# o especificando otra ruta de salida:
python3 src/build_powershell_shim.py /ruta/de/salida/powershell.exe
```

### 3. Pruebas unitarias de `k32_xp64.dll` e inspección de `agy.exe`

```bash
# Ejecutar el harness de pruebas del traductor VT/ANSI y APIs de k32_xp64.dll en Linux
gcc -O2 -Wall -o src/test_k32_vt src/test_k32_vt.c
./src/test_k32_vt dist/k32_xp64.dll

# Inspeccionar tablas/llamadas IAT de un agy.exe (opcional)
python3 src/inspect_agy.py /ruta/a/agy.exe
```

---

## Cómo usarlo en Windows XP x64

1. Copia todo el contenido de `dist/` a `C:\AgyCLI\`.
2. Copia tu `agy.exe` ya parcheado a `C:\AgyCLI\agy.exe`.
3. *(Recomendado)* Protege el ejecutable parcheado frente al auto-actualizador:
   ```cmd
   copy /Y C:\AgyCLI\agy.exe C:\AgyCLI\agy_xp_ok.exe
   attrib +r C:\AgyCLI\agy.exe
   ```
   Cada vez que ejecutas `tui.bat`, el script compara el tamaño de `agy.exe` contra `agy_xp_ok.exe` y restaura automáticamente la copia buena si una actualización intentó reemplazarlo.
4. Inicia Antigravity CLI desde `cmd.exe`:
   - **Modo TUI (recomendado):**
     ```cmd
     C:\AgyCLI\tui.bat
     ```
   - **Modo TUI con pantalla alternativa (`altScreenMode: always`):**
     ```cmd
     C:\AgyCLI\tui.bat --alt
     ```
   - **Modo chat simple en consola (`cmd.exe`):**
     ```cmd
     C:\AgyCLI\chat.bat
     ```
     Comandos disponibles dentro de `chat.bat`: `/new`, `/models`, `/usage`, `salir` / `exit` (o `chat.bat -c` para continuar la última conversación).

### Almacenamiento de datos y carpeta compartida `AgyShare`

Al arrancar, `tui.bat` y `chat.bat` buscan automáticamente una unidad FAT32 local que contenga `\AgyShare\.agyshare_id` (útil en dual-boot XP/Linux para compartir el directorio `.gemini\antigravity-cli`). Si no existe, usan `C:\AgyCLI\data` como perfil (`USERPROFILE`, `LOCALAPPDATA` y `HOME`) y cargan certificados TLS desde `C:\AgyCLI\cacert.pem`.

---

## Nota para el login OAuth con Supermium (`HKCR\https\shell\open\command`)

Tanto `tui.bat` como `chat.bat` redirigen temporalmente `USERPROFILE` y `LOCALAPPDATA` hacia `C:\AgyCLI\data` (o `X:\AgyShare`). Cuando `agy.exe` abre el enlace de inicio de sesión OAuth de Google mediante el protocolo `https`, **Supermium** heredaría ese `LOCALAPPDATA` y abriría un perfil vacío distinto a aquel donde ya tienes iniciada tu sesión de Google.

Para fijar el perfil persistente de Supermium al abrir enlaces `https` desde `agy.exe`, ejecuta en `cmd.exe` (como Administrador) en Windows XP x64:

```cmd
reg add "HKCR\https\shell\open\command" /ve /t REG_SZ /d "\"C:\Supermium\chrome.exe\" --user-data-dir=\"C:\Supermium\User Data\" -- \"%1\"" /f
```

*(Opcional)* Aplica el mismo valor a `http`:

```cmd
reg add "HKCR\http\shell\open\command" /ve /t REG_SZ /d "\"C:\Supermium\chrome.exe\" --user-data-dir=\"C:\Supermium\User Data\" -- \"%1\"" /f
```

> Si guardas tu perfil de Supermium en otra ruta (por ejemplo `D:\AgyShare\Supermium\User Data`), sustituye `C:\Supermium\User Data` por tu carpeta real.

Para comprobar que la clave quedó escrita correctamente:

```cmd
reg query "HKCR\https\shell\open\command" /ve
```

El valor devuelto debe verse así:

```text
"C:\Supermium\chrome.exe" --user-data-dir="C:\Supermium\User Data" -- "%1"
```

---

## Seguridad y archivos excluidos

El archivo `.gitignore` bloquea explícitamente:

- `agy.exe`, `agy_xp_ok.exe` y respaldos `agy.exe.*.old`
- `data/`, `.gemini/` y cualquier archivo `*oauth-token*`
- `code.txt`, `url.txt`, logs (`k32_trace.log`, `models.log`) y binarios temporales de prueba (`src/test_k32_vt`)
