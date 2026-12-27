// Hefesto es una herramienta de terminal para guiar, paso a paso, un
// análisis de vulnerabilidades autorizado: primero registra el alcance y la
// autorización del trabajo, y después recorre un checklist que respeta ese
// alcance (por ejemplo, nunca sugiere pruebas activas si no fueron
// autorizadas explícitamente).
package main

import (
	"bufio"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"hefesto/internal/deps"
	"hefesto/internal/model"
	"hefesto/internal/recon"
	"hefesto/internal/report"
	"hefesto/internal/tui"
	"hefesto/internal/web"
)

const defaultFile = "engagement.json"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "status":
		err = cmdStatus(args)
	case "list":
		err = cmdList(args)
	case "next", "guide":
		err = cmdNext(args)
	case "report":
		err = cmdReport(args)
	case "scan":
		err = cmdScan(args)
	case "tui":
		err = cmdTUI(args)
	case "deps":
		err = cmdDeps(args)
	case "edit":
		err = cmdEdit(args)
	case "web":
		err = cmdWeb(args)
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "comando desconocido: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`Hefest0 — guía de análisis de vulnerabilidades autorizado

Uso:
  hefesto init              Registra el alcance y la autorización del trabajo
  hefesto status            Muestra el avance por fase
  hefesto list [fase]       Lista los ítems del checklist (opcionalmente de una fase)
  hefesto next              Modo guiado: resuelve los ítems pendientes uno por uno
  hefesto report            Genera el informe (-format md|html|pdf, por defecto md)
  hefesto scan <sistema>    Reconocimiento pasivo (cabeceras, TLS, DNS, rutas convencionales)
                             Solo corre contra un sistema ya listado en el alcance registrado
  hefesto tui               Interfaz interactiva de terminal para recorrer el checklist
  hefesto deps <ruta>       Revisa dependencias (package.json/requirements.txt/go.mod) contra OSV
                             Requiere que el alcance autorice revisión de código; consulta a osv.dev
  hefesto edit <acción>     Modifica el alcance ya registrado: add-system, remove-system, allow, deny
  hefesto web               Interfaz gráfica local en el navegador (127.0.0.1, nunca expuesta a la red)
  hefesto help              Muestra esta ayuda

Flags comunes:
  -f <archivo>   Archivo de registro (por defecto: engagement.json)
  -o <archivo>   (report) Archivo de salida (por defecto: informe.md/informe.html; usar "-" para stdout)
                 (scan) Si se pasa, también guarda el resultado en ese archivo`)
}

// ---------------------------------------------------------------------
// init
// ---------------------------------------------------------------------

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	file := fs.String("f", defaultFile, "archivo de registro a crear")
	fs.Parse(args)

	if model.Exists(*file) {
		return fmt.Errorf("ya existe un registro en %s; borralo primero si querés empezar de cero", *file)
	}

	reader := bufio.NewReader(os.Stdin)
	fmt.Println("Registro de alcance y autorización — esto queda guardado como documentación del trabajo.")
	fmt.Println()

	client := ask(reader, "Cliente / organización")
	authorizer := ask(reader, "Quién autoriza por escrito (nombre y rol)")
	authRef := ask(reader, "Referencia del documento de autorización (contrato, ticket; opcional)")
	systemsRaw := ask(reader, "Sistemas en alcance (separados por coma: dominios, IPs, apps)")
	notes := ask(reader, "Notas adicionales (opcional)")

	fmt.Println()
	fmt.Println("Tipos de prueba autorizados. Marcá solo lo que el documento de autorización cubra explícitamente.")
	allowPassive := askYesNo(reader, "¿Reconocimiento pasivo (observación externa, sin enviar datos de prueba)?", true)
	allowSource := askYesNo(reader, "¿Revisión de código fuente?", false)
	allowActive := askYesNo(reader, "¿Pruebas activas (enviar datos de prueba contra el sistema)?", false)

	var allowed []model.TestKind
	if allowPassive {
		allowed = append(allowed, model.TestPassive)
	}
	if allowSource {
		allowed = append(allowed, model.TestSourceReview)
	}
	if allowActive {
		allowed = append(allowed, model.TestActive)
	}

	systems := splitAndTrim(systemsRaw)

	e := &model.Engagement{
		Client:        client,
		Authorizer:    authorizer,
		AuthReference: authRef,
		StartDate:     time.Now(),
		Systems:       systems,
		AllowedTests:  allowed,
		Notes:         notes,
		CreatedAt:     time.Now(),
		Phases:        model.DefaultPhases(),
		Items:         model.DefaultItems(),
	}

	if err := model.Save(*file, e); err != nil {
		return err
	}

	fmt.Println()
	fmt.Printf("Registro creado en %s.\n", *file)
	if !allowActive {
		fmt.Println("Las pruebas activas quedan bloqueadas: la herramienta las va a saltar hasta que se autoricen explícitamente.")
	}
	fmt.Println("Usá 'hefesto status' para ver el avance, o 'hefesto list' para ver el checklist completo.")
	return nil
}

func ask(r *bufio.Reader, prompt string) string {
	fmt.Printf("%s: ", prompt)
	line, _ := r.ReadString('\n')
	return strings.TrimSpace(line)
}

func askYesNo(r *bufio.Reader, prompt string, def bool) bool {
	suffix := "[s/N]"
	if def {
		suffix = "[S/n]"
	}
	fmt.Printf("%s %s: ", prompt, suffix)
	line, _ := r.ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	if line == "" {
		return def
	}
	return line == "s" || line == "si" || line == "sí" || line == "y" || line == "yes"
}

// splitAndTrim separa la lista de sistemas por coma y normaliza cada uno
// (sin esquema, sin ruta, sin mayúsculas) para que "scan" después los
// reconozca tal cual, aunque la persona haya escrito una URL completa.
// wrapText corta un texto en líneas de a lo sumo width caracteres, sin
// partir palabras, para que un párrafo largo (como una guía) no quede todo
// en una sola línea en la terminal.
func wrapText(text string, width int) string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return ""
	}
	var lines []string
	line := words[0]
	for _, w := range words[1:] {
		if len(line)+1+len(w) > width {
			lines = append(lines, line)
			line = w
			continue
		}
		line += " " + w
	}
	lines = append(lines, line)
	return strings.Join(lines, "\n")
}

func splitAndTrim(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = model.NormalizeSystem(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ---------------------------------------------------------------------
// status
// ---------------------------------------------------------------------

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	file := fs.String("f", defaultFile, "archivo de registro")
	fs.Parse(args)

	e, err := model.Load(*file)
	if err != nil {
		return err
	}

	fmt.Printf("Cliente: %s\n", e.Client)
	fmt.Printf("Autorizado por: %s", e.Authorizer)
	if e.AuthReference != "" {
		fmt.Printf(" (%s)", e.AuthReference)
	}
	fmt.Println()
	fmt.Printf("Sistemas en alcance: %s\n", strings.Join(e.Systems, ", "))
	fmt.Printf("Pruebas autorizadas: %s\n", testKindsToString(e.AllowedTests))
	fmt.Println()

	for _, pp := range e.Progress() {
		fmt.Printf("%-4s %-30s  pendientes: %-3d ok: %-3d hallazgos: %-3d n/a: %-3d",
			pp.Phase.ID, pp.Phase.Name, pp.Pending, pp.OK, pp.Findings, pp.NotApplic)
		if pp.Blocked > 0 {
			fmt.Printf("  (bloqueados por alcance: %d)", pp.Blocked)
		}
		fmt.Println()
	}

	fmt.Println()
	next := e.NextPending()
	if next == nil {
		fmt.Println("No quedan ítems pendientes ejecutables dentro del alcance autorizado.")
	} else {
		fmt.Printf("Siguiente ítem sugerido: [%s] %s\n", next.ID, next.Title)
	}
	return nil
}

func testKindsToString(ks []model.TestKind) string {
	if len(ks) == 0 {
		return "(ninguna)"
	}
	s := make([]string, len(ks))
	for i, k := range ks {
		s[i] = string(k)
	}
	return strings.Join(s, ", ")
}

// ---------------------------------------------------------------------
// list
// ---------------------------------------------------------------------

func cmdList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	file := fs.String("f", defaultFile, "archivo de registro")
	fs.Parse(args)

	e, err := model.Load(*file)
	if err != nil {
		return err
	}

	phaseFilter := ""
	if fs.NArg() > 0 {
		phaseFilter = strings.ToUpper(fs.Arg(0))
	}

	for _, phase := range e.Phases {
		if phaseFilter != "" && phase.ID != phaseFilter {
			continue
		}
		fmt.Printf("== %s %s ==\n", phase.ID, phase.Name)
		for _, it := range e.Items {
			if it.PhaseID != phase.ID {
				continue
			}
			marker := statusMarker(it.Status)
			blocked := ""
			if it.Status == model.StatusPending {
				if it.Kind == model.TestActive && !e.AllowsActive() {
					blocked = "  [bloqueado: requiere autorización de pruebas activas]"
				} else if it.Kind == model.TestSourceReview && !e.AllowsSourceReview() {
					blocked = "  [bloqueado: requiere autorización de revisión de código]"
				}
			}
			ref := ""
			if it.Reference != "" {
				ref = " (" + it.Reference + ")"
			}
			fmt.Printf("  %s %-6s %s%s%s\n", marker, it.ID, it.Title, ref, blocked)
		}
		fmt.Println()
	}
	return nil
}

// ---------------------------------------------------------------------
// report
// ---------------------------------------------------------------------

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	file := fs.String("f", defaultFile, "archivo de registro")
	format := fs.String("format", "md", "formato del informe: md, html o pdf")
	out := fs.String("o", "", "archivo de salida (por defecto informe.md/informe.html/informe.pdf según el formato; \"-\" para stdout)")
	fs.Parse(args)

	e, err := model.Load(*file)
	if err != nil {
		return err
	}

	var content []byte
	var defaultName string
	switch *format {
	case "md", "markdown":
		content = []byte(report.GenerateMarkdown(e))
		defaultName = "informe.md"
	case "html":
		html, err := report.GenerateHTML(e)
		if err != nil {
			return fmt.Errorf("no se pudo generar el HTML: %w", err)
		}
		content = []byte(html)
		defaultName = "informe.html"
	case "pdf":
		pdf, err := report.GeneratePDF(e)
		if err != nil {
			return fmt.Errorf("no se pudo generar el PDF: %w", err)
		}
		content = pdf
		defaultName = "informe.pdf"
	default:
		return fmt.Errorf("formato desconocido: %q (usar md, html o pdf)", *format)
	}

	outPath := *out
	if outPath == "" {
		outPath = defaultName
	}

	if outPath == "-" {
		os.Stdout.Write(content)
		return nil
	}

	if err := os.WriteFile(outPath, content, 0o600); err != nil {
		return fmt.Errorf("no se pudo escribir %s: %w", outPath, err)
	}
	fmt.Printf("Informe generado en %s\n", outPath)
	return nil
}

// ---------------------------------------------------------------------
// deps (dependencias vs. OSV)
// ---------------------------------------------------------------------

func cmdDeps(args []string) error {
	fs := flag.NewFlagSet("deps", flag.ExitOnError)
	file := fs.String("f", defaultFile, "archivo de registro")
	out := fs.String("o", "", "si se indica, también guarda el resultado en este archivo")
	fs.Parse(args)

	if fs.NArg() < 1 {
		return fmt.Errorf("uso: hefesto deps <ruta-del-proyecto>")
	}
	path := fs.Arg(0)

	e, err := model.Load(*file)
	if err != nil {
		return err
	}
	if !e.AllowsSourceReview() {
		return fmt.Errorf("este chequeo requiere que el alcance autorice revisión de código (source_review), y no la autorizó; corregilo con 'hefesto edit allow source_review'")
	}

	fmt.Printf("Revisando dependencias en %s\n", path)
	fmt.Println("Se envía el nombre y la versión de cada paquete (nunca código) a la API pública de osv.dev — esta es la única comprobación de Hefesto que sale a internet.")
	fmt.Println()

	found, skipped, err := deps.ParseProject(path)
	if err != nil {
		return err
	}
	rep := deps.Check(found, skipped)
	text := deps.Format(rep)
	fmt.Print(text)

	if *out != "" {
		if err := os.WriteFile(*out, []byte(text), 0o600); err != nil {
			return fmt.Errorf("no se pudo guardar el resultado: %w", err)
		}
		fmt.Printf("\nGuardado en %s\n", *out)
	}

	fmt.Println()
	fmt.Println("Registrá lo que corresponda en el ítem P3-4 (o P3-1) con 'hefesto next'.")
	return nil
}

// ---------------------------------------------------------------------
// edit (modificar el alcance ya registrado)
// ---------------------------------------------------------------------

func cmdEdit(args []string) error {
	fs := flag.NewFlagSet("edit", flag.ExitOnError)
	file := fs.String("f", defaultFile, "archivo de registro")
	fs.Parse(args)

	if fs.NArg() < 2 {
		return fmt.Errorf("uso: hefesto edit <add-system|remove-system|allow|deny> <valor>")
	}
	action := fs.Arg(0)
	value := fs.Arg(1)

	e, err := model.Load(*file)
	if err != nil {
		return err
	}

	msg, err := e.EditScope(action, value)
	if err != nil {
		return err
	}
	fmt.Println(msg)

	return model.Save(*file, e)
}

// ---------------------------------------------------------------------
// tui (interfaz interactiva de terminal)
// ---------------------------------------------------------------------

func cmdTUI(args []string) error {
	fs := flag.NewFlagSet("tui", flag.ExitOnError)
	file := fs.String("f", defaultFile, "archivo de registro")
	fs.Parse(args)

	if !model.Exists(*file) {
		return fmt.Errorf("no existe %s; corré 'hefesto init' primero", *file)
	}
	e, err := model.Load(*file)
	if err != nil {
		return err
	}

	m := tui.New(*file, e)
	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err = p.Run()
	return err
}

// ---------------------------------------------------------------------
// web (interfaz gráfica local en el navegador)
// ---------------------------------------------------------------------

func cmdWeb(args []string) error {
	fs := flag.NewFlagSet("web", flag.ExitOnError)
	file := fs.String("f", defaultFile, "archivo de registro")
	port := fs.String("port", "8787", "puerto local a usar")
	noBrowser := fs.Bool("no-browser", false, "no abrir el navegador automáticamente")
	fs.Parse(args)

	if !model.Exists(*file) {
		return fmt.Errorf("no existe %s; corré 'hefesto init' primero", *file)
	}
	e, err := model.Load(*file)
	if err != nil {
		return err
	}

	srv, err := web.New(*file, e)
	if err != nil {
		return fmt.Errorf("no se pudo iniciar el servidor: %w", err)
	}
	handler, err := srv.Handler()
	if err != nil {
		return err
	}

	addr := "127.0.0.1:" + *port
	url := "http://" + addr + "/"

	fmt.Printf("Hefest0 corriendo en %s\n", url)
	fmt.Println("Solo escucha en localhost (127.0.0.1): nunca queda expuesto a la red.")
	fmt.Println("Ctrl+C para salir.")

	if !*noBrowser {
		if err := openBrowser(url); err != nil {
			fmt.Printf("No se pudo abrir el navegador automáticamente (%v); abrí la URL de arriba a mano.\n", err)
		}
	}

	return http.ListenAndServe(addr, handler)
}

func openBrowser(url string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}

// ---------------------------------------------------------------------
// scan (reconocimiento pasivo)
// ---------------------------------------------------------------------

func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	file := fs.String("f", defaultFile, "archivo de registro")
	out := fs.String("o", "", "si se indica, también guarda el resultado en este archivo")
	fs.Parse(args)

	if fs.NArg() < 1 {
		return fmt.Errorf("uso: hefesto scan <sistema>  (el sistema debe estar en el alcance registrado)")
	}
	target := model.NormalizeSystem(fs.Arg(0))

	e, err := model.Load(*file)
	if err != nil {
		return err
	}

	if !e.HasSystem(target) {
		return fmt.Errorf(
			"%q no figura entre los sistemas registrados en el alcance (%s)\nEl reconocimiento solo corre contra sistemas ya autorizados; si falta, corregilo editando el registro con 'hefesto init' o a mano",
			target, strings.Join(e.Systems, ", "))
	}

	fmt.Printf("Reconocimiento pasivo contra %s\n", target)
	fmt.Println("Comprobaciones de solo lectura: cabeceras HTTP, TLS, DNS y un puñado de rutas convencionales. No se envían datos de prueba ni se intenta explotar nada.")
	fmt.Println()

	rep := recon.Run(target)
	text := recon.Format(rep)
	fmt.Print(text)

	if *out != "" {
		if err := os.WriteFile(*out, []byte(text), 0o600); err != nil {
			return fmt.Errorf("no se pudo guardar el resultado: %w", err)
		}
		fmt.Printf("\nGuardado en %s\n", *out)
	}

	fmt.Println()
	fmt.Println("Esto es información recolectada, no un veredicto. Revisá cada punto y registrá lo que corresponda con 'hefesto next'.")
	return nil
}

// ---------------------------------------------------------------------
// next (modo guiado)
// ---------------------------------------------------------------------

func cmdNext(args []string) error {
	fs := flag.NewFlagSet("next", flag.ExitOnError)
	file := fs.String("f", defaultFile, "archivo de registro")
	fs.Parse(args)

	e, err := model.Load(*file)
	if err != nil {
		return err
	}

	reader := bufio.NewReader(os.Stdin)
	skipped := map[string]bool{}
	resolved := 0

	for {
		item := e.NextPendingExcluding(skipped)
		if item == nil {
			break
		}

		phase := e.PhaseByID(item.PhaseID)
		fmt.Println()
		fmt.Println(strings.Repeat("─", 60))
		if phase != nil {
			fmt.Printf("Fase %s — %s\n", phase.ID, phase.Name)
		}
		fmt.Printf("[%s] %s\n", item.ID, item.Title)
		if item.Reference != "" {
			fmt.Printf("Referencia: %s\n", item.Reference)
		}
		fmt.Printf("Tipo de prueba: %s\n", item.Kind)
		if item.Guidance != "" {
			fmt.Println()
			fmt.Println(wrapText("💡 "+item.Guidance, 72))
		}
		fmt.Println()

		fmt.Println("¿Qué encontraste al revisar este punto?")
		fmt.Println("  1) Sin hallazgo (revisado, está bien)")
		fmt.Println("  2) Hallazgo (hay un problema)")
		fmt.Println("  3) No aplica a este sistema")
		fmt.Println("  4) Saltar por ahora, seguir con el próximo")
		fmt.Println("  5) Terminar la sesión guiada")
		choice := askMenu(reader, "Opción", []string{"1", "2", "3", "4", "5"}, "1")

		switch choice {
		case "4":
			skipped[item.ID] = true
			continue
		case "5":
			fmt.Println("Sesión guiada detenida. Lo que ya resolviste quedó guardado.")
			printNextHint(e, skipped)
			return nil
		case "1", "3":
			notes := ask(reader, "Notas (opcional)")
			item.Notes = notes
			if choice == "1" {
				item.Status = model.StatusOK
			} else {
				item.Status = model.StatusNotApplicable
			}
		case "2":
			evidence := ask(reader, "Evidencia (qué viste, URL, captura, request/response)")
			severity := askSeverity(reader)
			recommendation := ask(reader, "Recomendación de corrección")
			notes := ask(reader, "Notas adicionales (opcional)")
			item.Status = model.StatusFinding
			item.Evidence = evidence
			item.Severity = severity
			item.Recommendation = recommendation
			item.Notes = notes
		}

		now := time.Now()
		item.UpdatedAt = &now
		resolved++

		if err := model.Save(*file, e); err != nil {
			return fmt.Errorf("no se pudo guardar el progreso: %w", err)
		}
		fmt.Println("Guardado.")

		if !askYesNo(reader, "¿Seguir con el próximo ítem?", true) {
			break
		}
	}

	fmt.Println()
	fmt.Printf("Ítems resueltos en esta sesión: %d\n", resolved)
	printNextHint(e, skipped)
	return nil
}

func printNextHint(e *model.Engagement, skipped map[string]bool) {
	if next := e.NextPendingExcluding(skipped); next != nil {
		fmt.Printf("Siguiente ítem pendiente: [%s] %s\n", next.ID, next.Title)
	} else if e.NextPending() == nil {
		fmt.Println("No quedan ítems pendientes ejecutables dentro del alcance autorizado.")
	} else {
		fmt.Println("Quedan ítems saltados en esta sesión; volvé a correr 'hefesto next' para retomarlos.")
	}
}

// askMenu pide una opción dentro de un conjunto fijo, repitiendo hasta que
// la respuesta sea válida. Un Enter vacío usa def.
func askMenu(r *bufio.Reader, prompt string, valid []string, def string) string {
	for {
		fmt.Printf("%s [%s] (por defecto %s): ", prompt, strings.Join(valid, "/"), def)
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		for _, v := range valid {
			if line == v {
				return v
			}
		}
		fmt.Println("Opción no válida, probá de nuevo.")
	}
}

func askSeverity(r *bufio.Reader) model.Severity {
	fmt.Println("Severidad del hallazgo:")
	fmt.Println("  1) Info")
	fmt.Println("  2) Baja")
	fmt.Println("  3) Media")
	fmt.Println("  4) Alta")
	fmt.Println("  5) Crítica")
	choice := askMenu(r, "Opción", []string{"1", "2", "3", "4", "5"}, "3")
	switch choice {
	case "1":
		return model.SeverityInfo
	case "2":
		return model.SeverityLow
	case "4":
		return model.SeverityHigh
	case "5":
		return model.SeverityCritical
	default:
		return model.SeverityMedium
	}
}

func statusMarker(s model.ItemStatus) string {
	switch s {
	case model.StatusOK:
		return "[x]"
	case model.StatusFinding:
		return "[!]"
	case model.StatusNotApplicable:
		return "[-]"
	default:
		return "[ ]"
	}
}
