# Manual de uso — Hefest0

Guía rápida para usar la herramienta. Para el detalle de arquitectura y diseño, ver [README.md](README.md).

> ⚠ Usala solo contra sistemas donde tengas autorización por escrito. Hefest0 analiza, no explota.

## 1. Instalar

```powershell
go build -o hefesto.exe ./cmd/hefesto
```

Genera un único ejecutable (`hefesto.exe`). No necesita instalación ni dependencias externas.

## 2. Flujo típico de trabajo

```
init  →  scan (opcional)  →  next  →  status / list  →  report
```

### Paso 1 — Registrar el alcance (`init`)

```powershell
.\hefesto.exe init
```

Te pregunta, en orden:

- Cliente/organización y quién autoriza el trabajo (nombre y rol).
- Referencia del documento de autorización (contrato, ticket — opcional).
- Sistemas en alcance (dominios, IPs, apps — separados por coma).
- Qué tipos de prueba están autorizados: **pasiva** (observación, sin enviar datos), **revisión de código** (fuente del proyecto) y **activa** (enviar datos de prueba: inyección, IDOR). Marcá solo lo que el documento de autorización cubra.

Esto crea `engagement.json` en la carpeta actual — es el registro del trabajo, no lo borres hasta terminar.

### Paso 2 — Reconocimiento pasivo (`scan`), opcional pero recomendado

```powershell
.\hefesto.exe scan midominio.com
```

Solo contra un sistema que ya esté en el alcance. Revisa cabeceras HTTP y de seguridad, versión de TLS y certificado, registros DNS (SPF/DMARC) y un puñado de rutas convencionales (`robots.txt`, `.git/HEAD`, `.env`, etc.) sin descargar su contenido. Es de solo lectura: no manda datos de prueba.

### Paso 3 — Resolver el checklist (`next`)

```powershell
.\hefesto.exe next
```

Te lleva ítem por ítem (23 en total, 7 fases, metodología OWASP WSTG). Para cada uno podés responder:

1. **Sin hallazgo** — revisado, está bien.
2. **Hallazgo** — pide evidencia, severidad y recomendación.
3. **No aplica** — a este sistema en particular.
4. **Saltar por ahora** — seguís después, sin perder el lugar.
5. **Terminar la sesión** — podés retomarla cuando quieras con `next` de nuevo.

Los ítems que requieren revisión de código o pruebas activas solo aparecen si el alcance los autorizó; si no, quedan bloqueados (🔒) y la herramienta nunca los sugiere.

### Paso 4 — Ver el avance (`status`, `list`)

```powershell
.\hefesto.exe status       # resumen por fase
.\hefesto.exe list         # checklist completo
.\hefesto.exe list P6      # solo una fase
```

### Paso 5 — Generar el informe (`report`)

```powershell
.\hefesto.exe report                  # informe.md
.\hefesto.exe report -format html     # informe.html, autocontenido (con el logo embebido)
.\hefesto.exe report -format pdf      # informe.pdf, ya listo para enviar
```

Los tres incluyen resumen ejecutivo, hallazgos ordenados por severidad, el checklist completo como anexo, y qué quedó fuera de alcance, con el mismo diseño oscuro con tu logo. `-format pdf` necesita Edge o Chrome instalados (ver por qué en el [README](README.md#qué-queda-fuera-a-propósito)); si no los encuentra, usá la alternativa del HTML.

## 3. Otros comandos

```powershell
.\hefesto.exe deps <ruta>              # chequea dependencias del proyecto contra CVEs (osv.dev)
.\hefesto.exe edit add-system <host>   # suma un sistema al alcance
.\hefesto.exe edit remove-system <host>
.\hefesto.exe edit allow active        # autoriza un tipo de prueba (passive, source_review, active)
.\hefesto.exe edit deny active         # lo retira
```

`deps` requiere que el alcance tenga autorizada la **revisión de código** (`source_review`): solo envía nombre y versión de cada paquete a osv.dev, nunca código.

## 4. Interfaces alternativas

### Terminal interactiva (`tui`)

```powershell
.\hefesto.exe tui
```

Navegá fases e ítems con el teclado, resolvé el checklist, lanzá un `scan` (tecla `s`) y generá el informe (tecla `o`), todo sin salir de la terminal.

### Interfaz web local (`web`)

```powershell
.\hefesto.exe web
```

Abre el navegador en `http://127.0.0.1:8787` (nunca escucha en la red, solo en tu máquina). Desde ahí podés:

- Ver y resolver el checklist con un click.
- Escanear un sistema y, si corresponde, **aplicar las sugerencias** que arma a partir de lo encontrado (vos confirmás antes de guardar nada).
- Chequear dependencias y editar el alcance sin usar la terminal.
- Descargar el informe en markdown, HTML o PDF.

Queda protegida con un token de sesión aleatorio (en la URL y en cada pedido) para que otra pestaña del navegador no pueda tocarla sin que vos la hayas abierto.

## 5. Pruebas activas (P5-3, P6-2)

Estos dos ítems del checklist (manejo de entradas inesperadas, e IDOR / acceso horizontal) solo se habilitan con `edit allow active`, y se resuelven a mano: la herramienta te indica qué probar, vos lo hacés y registrás la evidencia. Si no tenés un sistema propio para practicar, en el [README](README.md#dónde-practicar-pruebas-activas) hay una lista de sitios públicos armados para esto (OWASP Juice Shop, PortSwigger Web Security Academy, etc.).

## 6. Dudas frecuentes

**¿Dónde queda guardado todo?** En `engagement.json`, en la carpeta donde corriste `init`. Es un archivo de texto plano: puede vivir en el repo del cliente, en una carpeta aparte, como prefieras.

**¿Puedo tener varios engagements a la vez?** Sí, corré cada uno desde una carpeta distinta (cada una con su propio `engagement.json`), o usá `-f` en los comandos que lo soportan para apuntar a un archivo específico.

**¿Qué pasa si corro `scan` contra algo que no está en el alcance?** Se rechaza: `scan` solo funciona contra sistemas ya registrados en `engagement.json`.

**¿Genera PDF directamente?** Sí, con `report -format pdf` (paso 5 más arriba). Si tu máquina no tiene Edge ni Chrome instalados, usá el HTML e imprimilo a PDF desde el navegador como alternativa.
