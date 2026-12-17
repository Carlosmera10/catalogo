# Catálogo — fichas con filtros Y / O / NO

Catálogo personal para lo que quieras (juegos, libros, películas, inventario…). Tú defines los campos (categoría, dificultad, etiquetas, números, fechas…) y luego filtras combinando condiciones con **Y**, **O** y **NO**. Se instala como app (PWA) en el PC (Chrome) y en Android.

**App:** https://carlosmera10.github.io/catalogo/

## Qué hace

- **Varios catálogos**, cada uno con sus propios campos. Plantillas: vacío, juegos de mesa (con 14 ejemplos y vistas de prueba), libros, películas y series, inventario.
- **Tipos de campo**: texto corto, texto largo, número, fecha, categoría (una opción), etiquetas (varias opciones), sí/no, valoración (estrellas), enlace e imagen (foto del móvil, reducida automáticamente, o URL).
- **Filtros rápidos** (panel lateral) para categorías, etiquetas, sí/no y valoración:
  - un toque **incluye**, otro **excluye (NO)**, otro quita;
  - dentro de un campo las opciones se unen con **O**; en etiquetas se puede pedir **alguna (O)** o **todas (Y)**;
  - entre campos, **Y** (o **O**, si se cambia);
  - cada opción muestra cuántas fichas saldrían.
- **Filtro avanzado**: condiciones sobre cualquier campo (contiene, =, ≥, entre, antes de, en los últimos N días, tiene alguna/todas/ninguna…), agrupadas con paréntesis, cada grupo con Y u O y con NO para invertirlo. Muestra la expresión en lenguaje normal y el recuento en directo.
- **Búsqueda** en todos los campos, sin tildes ni mayúsculas: varias palabras = todas, `-palabra` excluye, `"frase exacta"`.
- **Vistas guardadas**: búsqueda + filtros rápidos + filtro avanzado + orden, con un toque.
- **Orden** por cualquier campo (las categorías se ordenan según el orden de sus opciones) y aleatorio.
- **Tres vistas**: tarjetas, lista y tabla (pulsando la cabecera se ordena).
- **🎲 Al azar**: elige una ficha entre las filtradas.
- **📊 Resumen**: recuentos por opción y mínimo / media / máximo / suma de los números, sobre lo filtrado.
- **Ficha**: navegación anterior/siguiente, duplicar, borrar con «Deshacer»; tocar una etiqueta filtra por ella.
- **Añadir varias fichas de golpe** (botón «≡＋ Varias», menú ⋯ o desde «Nueva ficha»): una por línea (se quitan viñetas y numeración) o tabla CSV / celdas de Excel, con o sin fila de títulos. Vista previa, elección del campo de cada columna (o campo nuevo), valores comunes para todas, aviso y salto de repetidas, y «Deshacer». Lee CSV en UTF-8 o en el formato antiguo de Excel (Windows-1252).
- **Importar / exportar**: copia de seguridad completa (.json), catálogo suelto (.json), CSV con punto y coma para Excel (todo o lo filtrado), y acceso a «Añadir varias» para cargar CSV o pegar celdas de Excel.
- Tema claro / oscuro / automático. Atajos: `/` buscar, `N` nueva ficha, `Esc` cerrar, `←` `→` en el detalle.

Los datos se guardan **solo en el dispositivo** (IndexedDB del navegador). Para pasarlos de un dispositivo a otro, usa la copia de seguridad.

## Archivos

| Archivo | Para qué |
|---|---|
| `index.html` | Toda la app (HTML + CSS + JS, sin dependencias) |
| `app.webmanifest` | Datos para instalarla como aplicación |
| `sw.js` | Service worker: funciona sin conexión. Si lo cambias, sube el número de `CACHE` |
| `icon-192.png`, `icon-512.png`, `icon-maskable-512.png` | Iconos |
| `tools/actualizar-csp.mjs` | Recalcula la huella SHA-256 del script en la política de seguridad |
| `tests/seguridad.mjs` | Prueba de seguridad sin dependencias (código, CSP, secretos, limpieza de datos) |
| `tests/navegador.mjs` | Prueba con ataques reales en Chrome (necesita Playwright) |

## Seguridad

Todas las apps de `carlosmera10.github.io` comparten el almacenamiento del navegador, así que esta app se protege también por las demás:

- **Datos de fuera, siempre limpios.** Las copias `.json`, los CSV, lo guardado en el navegador y lo que se escribe pasan por el bloque `SEGURIDAD` de `index.html`: identificadores, tipos, colores, fechas, números, enlaces e imágenes se validan; lo que no cumple se descarta. Todo texto se pinta escapado.
- **Enlaces** solo `http`, `https` o `mailto`; **imágenes** solo `http(s)` o fotos propias (`data:image/…`).
- **Política de seguridad (CSP)** en `<meta>`: solo se ejecuta el script de la propia página (por su huella SHA-256); ninguna conexión a otros sitios (`connect-src 'none'`); sin marcos, formularios ni plugins. Las imágenes por dirección `https:` son la única carga externa, y solo si tú pones esa dirección.
- **Almacenamiento:** solo su base IndexedDB `catalogo-app` y, de reserva, claves `catalogo-*` en localStorage. No lee claves de otras apps.
- **CSV para Excel:** los textos que empiezan por `=` `+` `-` `@` llevan un apóstrofo delante para que Excel no los ejecute como fórmula.
- No se deja abrir dentro de un marco de otra web, y no envía la dirección de la app a otros sitios (`no-referrer`).
- Sin librerías externas, sin secretos en el código ni en el historial.

**Si cambias el código de `index.html`:** ejecuta `node tools/actualizar-csp.mjs` (si no, el navegador bloqueará el script y la app no arrancará) y después `npm test`.
