# Hefest0

Herramienta para guiar, paso a paso, un análisis de vulnerabilidades **autorizado**: por terminal (CLI, TUI) o por una interfaz gráfica local en el navegador. Analiza, no explota: no incluye ningún módulo de explotación ni de fuerza bruta.

Todo corre en local, sin dependencias externas ni servicios de IA: el registro de alcance, el checklist y los informes quedan únicamente en tu máquina.

> ⚠ Uso exclusivo con autorización por escrito del responsable del sistema a analizar. Hefest0 solo permite ejecutar el reconocimiento pasivo (`scan`) contra sistemas que ya figuran en el registro de alcance.

## Qué hace

1. **Registra el alcance y la autorización** del trabajo: cliente, quién autoriza, sistemas en alcance y qué tipos de prueba están permitidos (pasiva, revisión de código, activa).
2. **Guía un checklist** de 23 puntos basado en la metodología OWASP Web Security Testing Guide (WSTG), organizado en 7 fases: reconocimiento pasivo, mapeo de la aplicación, configuración y dependencias, sesiones y autenticación, manejo de entradas, control de acceso e informe.
3. **Respeta el alcance automáticamente**: si el registro no autorizó pruebas activas o revisión de código, esos ítems quedan bloqueados y la herramienta nunca los sugiere.
4. **Automatiza el reconocimiento pasivo** (`scan`): cabeceras HTTP, cabeceras de seguridad, versión de TLS y vencimiento de certificado, registros DNS (SPF/DMARC) y un puñado de rutas convencionales (`robots.txt`, `.git/HEAD`, `.env`, etc.), sin descargar nunca el contenido de rutas sensibles.
5. **Chequea las dependencias del proyecto contra CVEs conocidos** (`deps`), vía la API pública de osv.dev — la única comprobación de Hefesto que sale a internet, y solo envía nombre+versión de cada paquete, nunca código. Requiere autorización de tipo `source_review`.
6. **Genera el informe final** en markdown, HTML autocontenido (logo y diseño propio embebidos) o PDF, con resumen ejecutivo, hallazgos por severidad, checklist completo como anexo y qué quedó fuera de alcance.
7. **Interfaz de terminal interactiva** (`tui`): navegar fases e ítems, resolver el checklist, lanzar un `scan` y generar el informe, todo con teclado.
8. **Interfaz gráfica local en el navegador** (`web`): un servidor Go que escucha solo en `127.0.0.1` (nunca expuesto a la red) y sirve una página sin frameworks ni build step, con las mismas acciones que la TUI más escanear, chequear dependencias y editar el alcance desde la propia página. Protegida con un token de sesión aleatorio para que otra pestaña del navegador no pueda operarla sin que vos la hayas abierto. Después de escanear, sugiere cómo completar los ítems de reconocimiento pasivo (P1-1 a P1-5) a partir de lo que encontró — vos revisás la vista previa y confirmás antes de que se guarde nada; el escaneo nunca decide un hallazgo por sí solo.
9. **Guía pruebas activas puntuales** (P5-3: manejo de entradas inesperadas; P6-2: IDOR / acceso horizontal entre usuarios): estos dos ítems solo aparecen si el registro de alcance autorizó `active`, y la guía describe la prueba estándar (la misma de cualquier guía pública de testing) para que la persona la haga a mano y registre la evidencia — Hefest0 nunca la ejecuta por su cuenta. Validado de punta a punta contra sitios de práctica legales: contra la demo pública de OWASP Juice Shop confirmó un IDOR real (con el token de una cuenta de prueba se pudo leer el carrito de otra vía `GET /rest/basket/{id}`, sin verificación de pertenencia), registrado como hallazgo de severidad alta con evidencia reproducible.

## Dónde practicar pruebas activas

Para P5-3 y P6-2 hace falta un sistema donde las pruebas activas estén autorizadas. Si no tenés un objetivo propio, hay sitios públicos armados a propósito para esto:

- **OWASP Juice Shop** — demo pública en `https://demo.owasp-juice.shop`, o local con `docker run -p 3000:3000 bkimminich/juice-shop`. Tiene IDOR real en `/rest/basket/{id}` (el caso validado arriba) y registro de cuenta propio, sin necesidad de credenciales ajenas.
- **zero.webappsecurity.com** — banco demo de HP/Fortify (mismo estilo que el ya retirado Altoro Mutual), útil para probar inyección (apóstrofe, XSS) en el buscador y el login.
- **PortSwigger Web Security Academy** (`portswigger.net/web-security`) — labs gratuitos con registro, uno por tipo de vulnerabilidad (incluye IDOR específico).
- **DVWA** (Damn Vulnerable Web App) — para correr localmente, clásico para SQLi/XSS.

## Uso

Guía paso a paso con ejemplos: [MANUAL.md](MANUAL.md). Referencia rápida de comandos:

```powershell
go build -o hefesto.exe ./cmd/hefesto

.\hefesto.exe init              # registra el alcance (interactivo)
.\hefesto.exe scan <sistema>    # reconocimiento pasivo contra un sistema en alcance
.\hefesto.exe deps <ruta>       # chequea dependencias del proyecto contra CVEs (osv.dev)
.\hefesto.exe edit <acción>     # modifica el alcance ya registrado (add-system, remove-system, allow, deny)
.\hefesto.exe next              # modo guiado: resuelve el checklist ítem por ítem
.\hefesto.exe status            # avance por fase
.\hefesto.exe list [fase]       # checklist completo
.\hefesto.exe report            # informe final: -format md (default), html o pdf
.\hefesto.exe tui               # interfaz interactiva de terminal
.\hefesto.exe web               # interfaz gráfica local (abre el navegador en 127.0.0.1)
```

## Estructura

```
cmd/hefesto/        CLI: comandos init, scan, deps, edit, next, status, list, report, tui, web
internal/model/     Alcance (Engagement), fases, ítems del checklist, persistencia en JSON
internal/recon/     Reconocimiento pasivo: HTTP, TLS, DNS, rutas convencionales
internal/deps/      Parseo de dependencias (go.mod, package.json, requirements.txt) y chequeo contra OSV
internal/report/    Generadores del informe en markdown, HTML y PDF
internal/tui/       Interfaz interactiva de terminal (Bubble Tea)
internal/web/       Servidor e interfaz gráfica local (HTML/CSS/JS embebido, sin dependencias de frontend)
```

## Qué queda fuera, a propósito

- Ningún módulo envía payloads de inyección, hace fuerza bruta de credenciales ni explota una vulnerabilidad una vez encontrada.
- `scan` nunca lee el contenido de rutas marcadas como sensibles (p. ej. `.env`): solo registra si respondieron o no.
- Los hallazgos siempre los decide una persona en `next`; `scan` y `deps` solo juntan información, nunca marcan algo como vulnerable por sí solos.
- `report -format pdf` no suma una librería de generación de PDF al binario: reutiliza Edge o Chrome ya instalados en modo headless (como un "Imprimir → Guardar como PDF" sin ventanas). Si no encuentra ninguno, avisa y queda la alternativa manual de imprimir el HTML desde el navegador.
- `web` nunca escucha en una dirección de red (solo `127.0.0.1`), así que nunca queda accesible desde otra máquina.

## Pendiente

- Tests automatizados para los paquetes `deps`, `recon`, `report` y `web` (la TUI ya tiene cobertura en `internal/tui/model_test.go`).
