package model

// DefaultPhases define el orden de la metodología guiada. Está inspirado en
// la OWASP Web Security Testing Guide (WSTG), pero simplificado para una
// herramienta de triaje guiado, no para cubrir la guía completa.
func DefaultPhases() []Phase {
	return []Phase{
		{ID: "P1", Order: 1, Name: "Reconocimiento pasivo",
			Description: "Observación externa: tecnologías, cabeceras, TLS, DNS. No se envían datos de prueba."},
		{ID: "P2", Order: 2, Name: "Mapeo de la aplicación",
			Description: "Inventario de páginas, formularios, endpoints y roles. Es catalogar, no probar."},
		{ID: "P3", Order: 3, Name: "Configuración y dependencias",
			Description: "Versiones de software, cabeceras de servidor, manejo de errores."},
		{ID: "P4", Order: 4, Name: "Sesiones y autenticación",
			Description: "Cookies, expiración de sesión, políticas de contraseña y recuperación de cuenta."},
		{ID: "P5", Order: 5, Name: "Manejo de entradas",
			Description: "Puntos de entrada de datos (buscadores, formularios, parámetros). Las pruebas activas solo se habilitan si el alcance las autoriza."},
		{ID: "P6", Order: 6, Name: "Control de acceso",
			Description: "Separación de privilegios entre roles y referencias directas a objetos (IDOR)."},
		{ID: "P7", Order: 7, Name: "Informe",
			Description: "Consolidación de hallazgos con evidencia, severidad y recomendación."},
	}
}

// DefaultItems define el checklist base. Reference usa códigos de la OWASP
// WSTG a modo de guía, no como cobertura certificada de esa metodología.
// Guidance resume, en base a esa misma metodología pública, un paso
// concreto para revisar el punto — qué mirar o qué comando correr — nunca
// un payload de explotación: en los dos ítems "active" (P5-3 y P6-2), que
// solo se muestran si el alcance autorizó pruebas activas, la guía describe
// la clase de entrada de prueba estándar (la misma que documenta cualquier
// guía pública de testing), para que una persona la pruebe a mano y
// registre la respuesta — no para automatizar un envío.
func DefaultItems() []ChecklistItem {
	raw := []struct {
		id, phase, title, ref, guidance string
		kind                            TestKind
	}{
		// P1 — Reconocimiento pasivo
		{"P1-1", "P1", "Identificar tecnologías y versiones expuestas (servidor, framework, CMS)", "WSTG-INFO-02/08",
			"Ya lo hace 'hefesto scan': mirá la cabecera Server/X-Powered-By. Si querés profundizar, revisá el código fuente de las páginas (comentarios, rutas de assets típicas de un CMS) y los mensajes de error.",
			TestPassive},
		{"P1-2", "P1", "Revisar cabeceras de seguridad HTTP (CSP, HSTS, X-Frame-Options, etc.)", "WSTG-CONF-07",
			"Ya lo hace 'hefesto scan'. Si falta alguna cabecera, ese es el hallazgo: anotá cuál falta y en qué respuesta la viste.",
			TestPassive},
		{"P1-3", "P1", "Revisar configuración TLS/SSL (versión de protocolo, cifrados, certificado)", "WSTG-CRYP-01",
			"Ya lo hace 'hefesto scan' (versión negociada y vencimiento del certificado). Para más detalle: `openssl s_client -connect host:443 -tls1_1` para confirmar si una versión vieja todavía responde.",
			TestPassive},
		{"P1-4", "P1", "Revisar registros DNS relevantes (SPF, DKIM, DMARC, subdominios expuestos)", "WSTG-INFO-03",
			"Ya lo hace 'hefesto scan' para SPF/DMARC. Para subdominios, probá `dig` o un buscador de certificados públicos (crt.sh) con el dominio del cliente.",
			TestPassive},
		{"P1-5", "P1", "Buscar archivos y rutas expuestas (robots.txt, backups, .git, .env)", "WSTG-CONF-04",
			"Ya lo hace 'hefesto scan' (robots.txt, security.txt, sitemap.xml, .git/HEAD, .env). Si una ruta sensible devuelve 200, ese es el hallazgo — no hace falta mirar el contenido para documentarlo.",
			TestPassive},

		// P2 — Mapeo de la aplicación
		{"P2-1", "P2", "Inventariar páginas, formularios y puntos de entrada", "WSTG-INFO-07",
			"Navegá el sitio como lo haría un usuario y anotá cada página, formulario y parámetro de URL que veas. Un sitemap.xml (si existe) ayuda a no repetir trabajo.",
			TestPassive},
		{"P2-2", "P2", "Identificar APIs y endpoints utilizados por la aplicación", "WSTG-INFO-06",
			"Abrí las herramientas de desarrollador del navegador (pestaña Network), filtrá por XHR/Fetch mientras navegás, y anotá las rutas que devuelvan JSON (/api/, /graphql, etc.).",
			TestPassive},
		{"P2-3", "P2", "Identificar roles de usuario y niveles de acceso", "WSTG-ATHZ-01",
			"Si el alcance te dio credenciales de más de un rol (cliente, admin), anotá qué puede ver y hacer cada uno. Si no tenés credenciales, documentalo como no cubierto por falta de acceso.",
			TestPassive},

		// P3 — Configuración y dependencias
		{"P3-1", "P3", "Verificar versiones de software/librerías contra CVEs conocidos", "WSTG-CONF-02",
			"Con la versión detectada en P1-1, buscala en el NVD (nvd.nist.gov) o cve.mitre.org para ver si tiene vulnerabilidades conocidas sin parchear.",
			TestPassive},
		{"P3-2", "P3", "Revisar configuración del servidor (listados de directorio, métodos HTTP habilitados)", "WSTG-CONF-06",
			"Probá `curl -X OPTIONS -i https://sistema` para ver qué métodos HTTP acepta, y abrí una carpeta típica (ej. /uploads/, /files/) para ver si lista su contenido sin un índice.",
			TestPassive},
		{"P3-3", "P3", "Revisar manejo de errores (mensajes detallados, stack traces expuestos)", "WSTG-ERRH-01",
			"Pedí una URL que no exista o un parámetro con un valor fuera de lo esperado, y fijate si la respuesta muestra una traza de pila, la versión del framework o una ruta interna del servidor.",
			TestPassive},
		{"P3-4", "P3", "Revisar dependencias declaradas en el proyecto (package.json, requirements.txt, etc.)", "WSTG-CONF-02",
			"Revisá el archivo de dependencias del proyecto (package.json, requirements.txt, go.mod, composer.json) y comparalas contra una base pública como osv.dev, o corré el auditor del propio ecosistema (npm audit, pip-audit).",
			TestSourceReview},

		// P4 — Sesiones y autenticación
		{"P4-1", "P4", "Revisar atributos de cookies de sesión (Secure, HttpOnly, SameSite)", "WSTG-SESS-02",
			"Iniciá sesión y mirá en las herramientas de desarrollador (Application → Cookies) si la cookie de sesión tiene los atributos Secure, HttpOnly y SameSite.",
			TestPassive},
		{"P4-2", "P4", "Revisar expiración y renovación de sesión", "WSTG-SESS-07",
			"Iniciá sesión, dejala inactiva un rato razonable y fijate si sigue autenticada. Probá también cerrar sesión y volver atrás con el navegador para ver si la sesión realmente se invalidó.",
			TestPassive},
		{"P4-3", "P4", "Revisar política de contraseñas y bloqueo de cuenta tras intentos fallidos", "WSTG-ATHN-03/07",
			"Si el alcance permite crear una cuenta de prueba, probá una contraseña débil (ej. \"123456\") para ver si la acepta. Para el bloqueo, fallá el login varias veces seguidas con una cuenta de prueba y fijate si limita o bloquea los intentos.",
			TestPassive},
		{"P4-4", "P4", "Revisar el proceso de recuperación de contraseña", "WSTG-ATHN-09",
			"Iniciá el flujo de \"olvidé mi contraseña\" con una cuenta de prueba y fijate si el link expira, si es de un solo uso, y si el mensaje revela si ese email existe o no en el sistema.",
			TestPassive},

		// P5 — Manejo de entradas
		{"P5-1", "P5", "Identificar puntos de entrada de datos (buscador, formularios, parámetros de URL)", "WSTG-INPV-01",
			"Listá cada campo de formulario, parámetro de URL y cabecera personalizada que la aplicación acepte como entrada del usuario (buscador, filtros, IDs en la URL).",
			TestPassive},
		{"P5-2", "P5", "Revisar validación de entrada y codificación de salida en el código fuente", "WSTG-INPV-01",
			"Buscá en el código dónde se arma una consulta a la base de datos concatenando strings, o dónde se imprime un valor del usuario sin escapar en HTML (buscá patrones como consultas armadas con \"+\", o el uso de innerHTML/dangerouslySetInnerHTML).",
			TestSourceReview},
		{"P5-3", "P5", "Probar manejo de entradas inesperadas en un punto de entrada autorizado", "WSTG-INPV",
			"Solo porque está autorizado: probá un apóstrofe simple (') en un campo de búsqueda o parámetro para ver si rompe una consulta, y una cadena inocua como <script>alert(1)</script> en un campo que se refleje en la página para ver si se ejecuta sin escapar. Registrá la respuesta exacta del servidor como evidencia.",
			TestActive},

		// P6 — Control de acceso
		{"P6-1", "P6", "Revisar separación de privilegios entre roles (acceso vertical)", "WSTG-ATHZ-02",
			"Con un usuario de rol bajo, intentá acceder directamente a una URL que debería ser solo de administrador (ej. /admin/panel) y fijate si te deja entrar.",
			TestPassive},
		{"P6-2", "P6", "Revisar referencias directas a objetos entre usuarios (acceso horizontal / IDOR)", "WSTG-ATHZ-04",
			"Solo porque está autorizado: con un usuario autenticado, cambiá un identificador en la URL o en un parámetro (ej. /pedido/105 → /pedido/106) y fijate si podés ver datos de otro usuario sin tener permiso para eso.",
			TestActive},

		// P7 — Informe
		{"P7-1", "P7", "Consolidar hallazgos con evidencia, severidad y sistema afectado", "",
			"Repasá cada hallazgo registrado: confirmá que tenga evidencia concreta (no solo una sospecha) y una severidad consistente con el impacto real.",
			TestPassive},
		{"P7-2", "P7", "Redactar recomendaciones de remediación por hallazgo", "",
			"Para cada hallazgo, la recomendación tiene que ser accionable para quien va a corregirlo (qué cambiar, no solo \"arreglar esto\"). 'hefesto report' arma el informe final con todo esto.",
			TestPassive},
	}

	items := make([]ChecklistItem, 0, len(raw))
	for _, r := range raw {
		items = append(items, ChecklistItem{
			ID:        r.id,
			PhaseID:   r.phase,
			Title:     r.title,
			Reference: r.ref,
			Guidance:  r.guidance,
			Kind:      r.kind,
			Status:    StatusPending,
		})
	}
	return items
}
