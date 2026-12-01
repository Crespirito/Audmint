# Audmint — prototipo 0.3.0

Recolector Windows reimplementado con APIs nativas de Windows. Ya no utiliza Impacket ni implementa SAMR/LSARPC desde Python. Las operaciones de consulta se realizan mediante NetAPI32 y las funciones nativas de resolución de SID.

## Requisitos

- Windows 10/11 o Windows Server como equipo desde el que se ejecuta Audmint.
- Python 3.10 o posterior.
- Conectividad y reglas de firewall que permitan la administración remota/RPC en el equipo consultado.
- Una cuenta autorizada para consultar los grupos y usuarios del equipo remoto.

No hay dependencias Python de ejecución. `ctypes` forma parte de Python y llama a DLL incluidas en Windows.

## Instalación (PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install --upgrade pip
py -m pip install pytest
```

## Ejecución

Ejecuta los comandos desde la carpeta `audmint_prototype`, sin instalar paquetes de ejecución adicionales.

Cuenta de dominio:

```powershell
py -m audmint PC-VENTAS-01 --username auditor --domain EMPRESA
```

Cuenta local del equipo remoto (se usa el nombre del equipo como autoridad):

```powershell
py -m audmint PC-VENTAS-01 --username auditor
```

Si se conecta por IP y la cuenta es local, utiliza `--domain NOMBRE_NETBIOS_DEL_EQUIPO` para indicar la autoridad local correcta.

La contraseña se solicita de forma interactiva y no se guarda. Audmint establece una conexión temporal a `\\EQUIPO\IPC$` con `WNetAddConnection2W`, realiza las consultas y cierra únicamente la conexión que ha creado. Si Windows devuelve un conflicto de credenciales (por ejemplo, error 1219), Audmint lo informa; no desconecta sesiones preexistentes.

Se generan `audmint_result.json` y `audmint_result.csv`.

## Qué hace esta versión

- Autenticación remota nativa con credenciales explícitas mediante WNet/IPC$.
- Consulta el SID conocido `S-1-5-32-544` para obtener el nombre localizado del grupo Administrators.
- Enumera sus miembros con `NetLocalGroupGetMembers` (nivel 2), conservando SID, nombre y dominio.
- Resuelve SID y tipos de cuenta con `LookupAccountSidW`.
- Recorre alias locales anidados con nuevas llamadas a `NetLocalGroupGetMembers`.
- Si se indica `--domain`, localiza un controlador mediante `DsGetDcNameW`.
- Expande grupos globales del dominio mediante `NetGroupGetUsers` y resuelve sus miembros a SID con `LookupAccountNameW`.
- Consulta alias/grupos de ámbito local del dominio mediante `NetLocalGroupGetMembers` en el controlador localizado.
- Conserva las rutas de pertenencia, recorre grupos anidados compatibles y protege frente a ciclos.
- Conserva usuarios, grupos, rutas alternativas, SID no resueltos y ciclos detectados.
- Obtiene el SID de la SAM local con `NetUserModalsGet`; para cuentas locales coincidentes intenta obtener `LastLogon` con `NetUserGetInfo`.
- Libera los búferes devueltos por NetAPI32 y los SID asignados por Windows.
- Mantiene los modelos de resultado y las exportaciones CSV/JSON de 0.1.1.
- No realiza cambios en equipos remotos.

## Limitaciones conocidas

- La autenticación explícita se realiza mediante una conexión temporal IPC$. La disponibilidad depende de la configuración de SMB/RPC y de las políticas de seguridad del equipo remoto.
- La API NetAPI32 gestiona internamente la comunicación remota; Audmint no fuerza ni selecciona un transporte alternativo.
- La expansión de grupos de dominio está implementada para grupos globales mediante `NetGroupGetUsers` y para alias/grupos de ámbito local consultables mediante `NetLocalGroupGetMembers` en el controlador.
- Los grupos universales no tienen todavía un mecanismo específico de expansión. Si aparecen, se conservan y el resultado se marca parcial.
- La implementación presupone que el grupo pertenece al dominio indicado con `--domain`; no resuelve todavía grupos de otros dominios/bosques ni relaciones de confianza.
- La consulta de pertenencia depende de la disponibilidad del controlador, RPC/NetAPI32 y las ACL del objeto de grupo. Tener credenciales de administrador de dominio no garantiza por sí solo que cualquier consulta esté permitida.
- `LastLogon` solo se consulta cuando el SID pertenece a la SAM local del equipo. No se consulta el `LastLogon` de cuentas de dominio.
- Las cuentas locales consultadas mediante IP pueden necesitar que se indique explícitamente el nombre NetBIOS del equipo en `--domain`.
- No se ha validado aún la conexión contra un Windows remoto real desde este entorno de desarrollo. Las pruebas locales usan una API simulada.
- No se implementa fallback RPC independiente ni una expansión LDAP/ADSI general para todos los ámbitos de grupo.

## Pruebas

```powershell
py -m pytest -q
```

Las pruebas unitarias verifican la lógica del recolector mediante una API simulada. No demuestran que las DLL, las credenciales, las políticas de seguridad o la conectividad RPC funcionen en un entorno Windows real.
