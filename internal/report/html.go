package report

import (
	_ "embed"
	"encoding/base64"
	"html/template"
	"strings"
	"time"

	"hefesto/internal/model"
)

//go:embed assets/logo.png
var logoPNG []byte

var logoDataURI = "data:image/png;base64," + base64.StdEncoding.EncodeToString(logoPNG)

// GenerateHTML construye un informe autocontenido en HTML: CSS embebido,
// sin recursos externos ni JavaScript. Todo el texto libre (evidencia,
// notas, recomendaciones, incluso el nombre del cliente) pasa por
// html/template, que escapa automáticamente lo que reciba — si una
// evidencia incluye literalmente algo como "<script>alert(1)</script>"
// (un dato plausible al documentar una prueba de XSS), el informe lo
// muestra como texto, nunca lo ejecuta.
func GenerateHTML(e *model.Engagement) (string, error) {
	data := buildHTMLData(e)
	var b strings.Builder
	if err := htmlTemplate.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

type htmlFinding struct {
	Rank           int
	Title          string
	Severity       string
	SeverityClass  string
	ID             string
	Phase          string
	Reference      string
	Evidence       string
	Recommendation string
	Notes          string
	UpdatedAt      string
}

type htmlChecklistItem struct {
	ID          string
	Title       string
	Status      string
	StatusClass string
	Reference   string
}

type htmlPhase struct {
	ID    string
	Name  string
	Items []htmlChecklistItem
}

type htmlSeverityCount struct {
	Label string
	Class string
	Count int
}

type htmlData struct {
	LogoDataURI  template.URL
	Client       string
	Authorizer   string
	Systems      string
	AllowedTests string
	StartDate    string
	EndDate      string
	GeneratedAt  string
	Notes        string

	Reviewed      int
	Total         int
	Pending       int
	FindingsCount int

	SeverityCounts []htmlSeverityCount
	Findings       []htmlFinding
	Phases         []htmlPhase
	Blocked        []string
}

func buildHTMLData(e *model.Engagement) htmlData {
	findings := findingsSorted(e)
	counts := map[model.Severity]int{}
	for _, it := range findings {
		counts[it.Severity]++
	}

	var reviewed, pending int
	for _, it := range e.Items {
		if it.Status == model.StatusPending {
			pending++
		} else {
			reviewed++
		}
	}

	var sevCounts []htmlSeverityCount
	for _, sev := range []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo} {
		if counts[sev] > 0 {
			sevCounts = append(sevCounts, htmlSeverityCount{Label: severityLabel[sev], Class: severityClass(sev), Count: counts[sev]})
		}
	}

	hf := make([]htmlFinding, 0, len(findings))
	for i, it := range findings {
		phaseName := it.PhaseID
		if phase := e.PhaseByID(it.PhaseID); phase != nil {
			phaseName = phase.Name
		}
		updated := ""
		if it.UpdatedAt != nil {
			updated = formatDate(*it.UpdatedAt)
		}
		hf = append(hf, htmlFinding{
			Rank: i + 1, Title: it.Title, Severity: severityLabel[it.Severity], SeverityClass: severityClass(it.Severity),
			ID: it.ID, Phase: phaseName, Reference: it.Reference, Evidence: it.Evidence,
			Recommendation: it.Recommendation, Notes: it.Notes, UpdatedAt: updated,
		})
	}

	phases := make([]htmlPhase, 0, len(e.Phases))
	for _, phase := range e.Phases {
		hp := htmlPhase{ID: phase.ID, Name: phase.Name}
		for _, it := range e.Items {
			if it.PhaseID != phase.ID {
				continue
			}
			hp.Items = append(hp.Items, htmlChecklistItem{
				ID: it.ID, Title: it.Title, Status: statusLabel(e, it), StatusClass: statusClass(e, it), Reference: orDash(it.Reference),
			})
		}
		phases = append(phases, hp)
	}

	var blocked []string
	for _, it := range e.Items {
		if it.Status != model.StatusPending {
			continue
		}
		if (it.Kind == model.TestActive && !e.AllowsActive()) || (it.Kind == model.TestSourceReview && !e.AllowsSourceReview()) {
			blocked = append(blocked, "["+it.ID+"] "+it.Title+" — requiere autorización de tipo "+string(it.Kind))
		}
	}

	endDate := ""
	if !e.EndDate.IsZero() {
		endDate = formatDate(e.EndDate)
	}
	authLine := e.Authorizer
	if e.AuthReference != "" {
		authLine += " (" + e.AuthReference + ")"
	}

	return htmlData{
		LogoDataURI: template.URL(logoDataURI),
		Client: e.Client, Authorizer: authLine, Systems: strings.Join(e.Systems, ", "),
		AllowedTests: testKindsLabel(e.AllowedTests), StartDate: formatDate(e.StartDate), EndDate: endDate,
		GeneratedAt: formatDate(time.Now()), Notes: e.Notes,
		Reviewed: reviewed, Total: len(e.Items), Pending: pending, FindingsCount: len(findings),
		SeverityCounts: sevCounts, Findings: hf, Phases: phases, Blocked: blocked,
	}
}

func severityClass(s model.Severity) string {
	switch s {
	case model.SeverityCritical:
		return "sev-critical"
	case model.SeverityHigh:
		return "sev-high"
	case model.SeverityMedium:
		return "sev-medium"
	case model.SeverityLow:
		return "sev-low"
	default:
		return "sev-info"
	}
}

func statusClass(e *model.Engagement, it model.ChecklistItem) string {
	switch it.Status {
	case model.StatusOK:
		return "st-ok"
	case model.StatusFinding:
		return "st-finding"
	case model.StatusNotApplicable:
		return "st-na"
	default:
		if (it.Kind == model.TestActive && !e.AllowsActive()) || (it.Kind == model.TestSourceReview && !e.AllowsSourceReview()) {
			return "st-locked"
		}
		return "st-pending"
	}
}

var htmlTemplate = template.Must(template.New("report").Parse(htmlTemplateSrc))

const htmlTemplateSrc = `<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Informe de análisis de vulnerabilidades — {{.Client}}</title>
<style>
  :root {
    --bg: #0f1115; --panel: #171a21; --border: #2a2f3a; --text: #e6e8eb; --muted: #9aa3b2;
    --accent: #5b9dff;
    --critical: #ff5c5c; --high: #ff8a4c; --medium: #ffd166; --low: #5bc0ff; --info: #9aa3b2;
    --ok: #4cc38a;
  }
  * { box-sizing: border-box; }
  html { background: var(--bg); }
  body { background: var(--bg); color: var(--text); font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; margin: 0; padding: 2.5rem 2rem 3rem; line-height: 1.5; }
  .wrap { max-width: 900px; margin: 0 auto; }
  .cover { display: flex; align-items: center; gap: 1.25rem; padding-bottom: 1.5rem; margin-bottom: 1.5rem; border-bottom: 2px solid var(--border); }
  .cover-logo { height: 68px; width: auto; flex-shrink: 0; }
  .cover h1 { font-size: 1.5rem; margin: 0; }
  .cover-sub { color: var(--muted); font-size: 1rem; margin-top: .2rem; }
  h1 { font-size: 1.6rem; margin-bottom: .25rem; }
  h2 { font-size: 1.2rem; margin-top: 2.5rem; border-bottom: 1px solid var(--border); padding-bottom: .4rem; }
  h3 { font-size: 1.05rem; margin-bottom: .3rem; }
  .meta { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.25rem; margin-top: 1rem; }
  .meta dl { display: grid; grid-template-columns: 180px 1fr; gap: .4rem 1rem; margin: 0; }
  .meta dt { color: var(--muted); }
  .meta dd { margin: 0; }
  .badges { display: flex; gap: .5rem; flex-wrap: wrap; margin: 1rem 0; }
  .badge { border-radius: 999px; padding: .3rem .8rem; font-size: .85rem; font-weight: 600; }
  .sev-critical { background: color-mix(in srgb, var(--critical) 25%, transparent); color: var(--critical); }
  .sev-high { background: color-mix(in srgb, var(--high) 25%, transparent); color: var(--high); }
  .sev-medium { background: color-mix(in srgb, var(--medium) 25%, transparent); color: var(--medium); }
  .sev-low { background: color-mix(in srgb, var(--low) 25%, transparent); color: var(--low); }
  .sev-info { background: color-mix(in srgb, var(--info) 25%, transparent); color: var(--info); }
  .callout { background: color-mix(in srgb, var(--medium) 12%, var(--panel)); border: 1px solid var(--medium); border-radius: 8px; padding: .75rem 1rem; margin: 1rem 0; }
  .finding { background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--muted); border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }
  .finding.sev-critical { border-left-color: var(--critical); }
  .finding.sev-high { border-left-color: var(--high); }
  .finding.sev-medium { border-left-color: var(--medium); }
  .finding.sev-low { border-left-color: var(--low); }
  .finding.sev-info { border-left-color: var(--info); }
  .finding ul { margin: .5rem 0 0; padding-left: 1.1rem; }
  .finding li { margin-bottom: .25rem; }
  table { width: 100%; border-collapse: collapse; margin: .75rem 0 1.5rem; font-size: .92rem; }
  th, td { text-align: left; padding: .45rem .6rem; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; }
  .st-ok { color: var(--ok); }
  .st-finding { color: var(--high); font-weight: 600; }
  .st-na { color: var(--muted); }
  .st-locked { color: var(--muted); font-style: italic; }
  .st-pending { color: var(--text); }
  .blocked-list { margin: .5rem 0 0; padding-left: 1.1rem; color: var(--muted); }
  footer { margin-top: 3rem; color: var(--muted); font-size: .85rem; }
  .page-break { break-before: page; }

  @media print {
    html, body { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    body { padding: 0 .2in; }
    .wrap { max-width: none; }
    .cover, .meta, .finding, table, tr { break-inside: avoid; }
    h2 { break-after: avoid; }
  }
</style>
</head>
<body>
<div class="wrap">

  <div class="cover">
    <img class="cover-logo" src="{{.LogoDataURI}}" alt="Hefest0">
    <div>
      <h1>Informe de análisis de vulnerabilidades</h1>
      <div class="cover-sub">{{.Client}}</div>
    </div>
  </div>

  <div class="meta">
    <dl>
      <dt>Cliente</dt><dd>{{.Client}}</dd>
      <dt>Autorizado por</dt><dd>{{.Authorizer}}</dd>
      <dt>Sistemas en alcance</dt><dd>{{.Systems}}</dd>
      <dt>Pruebas autorizadas</dt><dd>{{.AllowedTests}}</dd>
      <dt>Fecha de inicio</dt><dd>{{.StartDate}}</dd>
      {{if .EndDate}}<dt>Fecha de cierre</dt><dd>{{.EndDate}}</dd>{{end}}
      <dt>Informe generado</dt><dd>{{.GeneratedAt}}</dd>
      {{if .Notes}}<dt>Notas del alcance</dt><dd>{{.Notes}}</dd>{{end}}
    </dl>
  </div>

  <h2>Resumen ejecutivo</h2>
  <p>Se revisaron <strong>{{.Reviewed}} de {{.Total}}</strong> puntos del checklist. Se identificaron <strong>{{.FindingsCount}} hallazgos</strong>.</p>
  <div class="badges">
    {{range .SeverityCounts}}<span class="badge {{.Class}}">{{.Label}}: {{.Count}}</span>{{end}}
    {{if not .SeverityCounts}}<span class="badge sev-info">Sin hallazgos registrados</span>{{end}}
  </div>
  {{if .Pending}}<div class="callout">⚠ Quedan <strong>{{.Pending}} puntos pendientes</strong> de revisión al momento de generar este informe. Ver el checklist completo más abajo.</div>{{end}}

  <h2>Hallazgos</h2>
  {{if not .Findings}}<p>No se registraron hallazgos.</p>{{end}}
  {{range .Findings}}
  <div class="finding {{.SeverityClass}}">
    <h3>{{.Rank}}. {{.Title}} — <span class="badge {{.SeverityClass}}">{{.Severity}}</span></h3>
    <ul>
      <li><strong>ID:</strong> {{.ID}}</li>
      <li><strong>Fase:</strong> {{.Phase}}</li>
      {{if .Reference}}<li><strong>Referencia:</strong> {{.Reference}}</li>{{end}}
      {{if .Evidence}}<li><strong>Evidencia:</strong> {{.Evidence}}</li>{{end}}
      {{if .Recommendation}}<li><strong>Recomendación:</strong> {{.Recommendation}}</li>{{end}}
      {{if .Notes}}<li><strong>Notas:</strong> {{.Notes}}</li>{{end}}
      {{if .UpdatedAt}}<li><strong>Fecha de revisión:</strong> {{.UpdatedAt}}</li>{{end}}
    </ul>
  </div>
  {{end}}

  <h2 class="page-break">Anexo: checklist completo</h2>
  <p>Registro de todos los puntos revisados, para trazabilidad del trabajo realizado.</p>
  {{range .Phases}}
  <h3>{{.ID}} {{.Name}}</h3>
  <table>
    <tr><th>ID</th><th>Ítem</th><th>Estado</th><th>Referencia</th></tr>
    {{range .Items}}<tr><td>{{.ID}}</td><td>{{.Title}}</td><td class="{{.StatusClass}}">{{.Status}}</td><td>{{.Reference}}</td></tr>{{end}}
  </table>
  {{end}}

  {{if .Blocked}}
  <h2>Alcance no cubierto</h2>
  <p>Los siguientes puntos no se evaluaron porque el alcance autorizado no incluía ese tipo de prueba:</p>
  <ul class="blocked-list">{{range .Blocked}}<li>{{.}}</li>{{end}}</ul>
  {{end}}

  <footer>Generado con Hefest0 — análisis, no explotación.</footer>
</div>
</body>
</html>
`
