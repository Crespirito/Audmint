# Informe de pruebas — Audmint 0.3.0

Fecha: 2026-11-26

## Cambios desde 0.2.0

- Añadida localización de controlador de dominio mediante `DsGetDcNameW`.
- Añadida enumeración de miembros de grupos globales mediante `NetGroupGetUsers`.
- Añadida resolución de nombres de miembros a SID mediante `LookupAccountNameW`.
- Añadida expansión de alias/grupos de ámbito local consultables en el controlador mediante `NetLocalGroupGetMembers`.
- El recorrido de grupos conserva rutas y protección contra ciclos.
- La resolución de SID prueba el endpoint y, si es necesario, el controlador localizado.
- El resultado registra el controlador localizado y el dominio indicado.
- Se actualizan versión, README y limitaciones conocidas.

## Pruebas ejecutadas en este entorno

- `pytest -q`: **14 passed**.
- `python -m compileall -q audmint`: correcto.
- Prueba simulada de localización de DC y expansión de un grupo global a un usuario de dominio.
- Pruebas previas de alias locales, rutas, SID no resueltos, ciclos, estados y exportaciones conservadas.

## Limitaciones y pruebas pendientes

- Este entorno es Linux: no se han ejecutado las DLL reales de Windows ni las funciones `DsGetDcNameW`, `NetGroupGetUsers` o `LookupAccountNameW`.
- No se ha validado la expansión contra un Active Directory real.
- Los grupos universales no se expanden todavía; se conservan y generan resultado parcial.
- No se ha validado el tratamiento de grupos de otros dominios/bosques o relaciones de confianza.
- La prueba nueva es unitaria y simulada; no equivale a una prueba de integración en Windows.

## Conclusión

Audmint 0.3.0 incorpora una primera expansión de grupos de dominio mediante APIs nativas. La lógica está cubierta por pruebas simuladas, pero la integración real con un controlador de dominio sigue pendiente de validación en Windows. No debe considerarse una versión certificada para producción.
