// Package report genera el informe final en markdown a partir de un
// Engagement: resumen ejecutivo, hallazgos ordenados por severidad y el
// checklist completo como anexo (evidencia de qué se revisó y qué no).
package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"hefesto/internal/model"
)

// severityWeight define el orden de severidad, de más a menos grave.
var severityWeight = map[model.Severity]int{
	model.SeverityCritical: 5,
	model.SeverityHigh:     4,
	model.SeverityMedium:   3,
	model.SeverityLow:      2,
	model.SeverityInfo:     1,
}

var severityLabel = map[model.Severity]string{
	model.SeverityCritical: "Crítica",
	model.SeverityHigh:     "Alta",
	model.SeverityMedium:   "Media",
	model.SeverityLow:      "Baja",
	model.SeverityInfo:     "Info",
}

// GenerateMarkdown construye el informe completo en markdown.
func GenerateMarkdown(e *model.Engagement) string {
	var b strings.Builder

	writeHeader(&b, e)
	writeExecutiveSummary(&b, e)
	writeFindings(&b, e)
	writeChecklistAppendix(&b, e)
	writeLimitations(&b, e)

	return b.String()
}

func writeHeader(b *strings.Builder, e *model.Engagement) {
	fmt.Fprintf(b, "# Informe de análisis de vulnerabilidades — %s\n\n", e.Client)
	fmt.Fprintf(b, "| | |\n|---|---|\n")
	fmt.Fprintf(b, "| **Cliente** | %s |\n", e.Client)
	authLine := e.Authorizer
	if e.AuthReference != "" {
		authLine += fmt.Sprintf(" (%s)", e.AuthReference)
	}
	fmt.Fprintf(b, "| **Autorizado por** | %s |\n", authLine)
	fmt.Fprintf(b, "| **Sistemas en alcance** | %s |\n", strings.Join(e.Systems, ", "))
	fmt.Fprintf(b, "| **Pruebas autorizadas** | %s |\n", testKindsLabel(e.AllowedTests))
	fmt.Fprintf(b, "| **Fecha de inicio** | %s |\n", formatDate(e.StartDate))
	if !e.EndDate.IsZero() {
		fmt.Fprintf(b, "| **Fecha de cierre** | %s |\n", formatDate(e.EndDate))
	}
	fmt.Fprintf(b, "| **Informe generado** | %s |\n", formatDate(time.Now()))
	if e.Notes != "" {
		fmt.Fprintf(b, "| **Notas del alcance** | %s |\n", e.Notes)
	}
	b.WriteString("\n")
}

func writeExecutiveSummary(b *strings.Builder, e *model.Engagement) {
	b.WriteString("## Resumen ejecutivo\n\n")

	findings := findingsSorted(e)
	counts := map[model.Severity]int{}
	for _, it := range findings {
		counts[it.Severity]++
	}

	total := len(e.Items)
	var reviewed, pending int
	for _, it := range e.Items {
		if it.Status == model.StatusPending {
			pending++
		} else {
			reviewed++
		}
	}

	fmt.Fprintf(b, "Se revisaron **%d de %d** puntos del checklist. Se identificaron **%d hallazgos**.\n\n",
		reviewed, total, len(findings))

	b.WriteString("| Severidad | Cantidad |\n|---|---|\n")
	for _, sev := range []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo} {
		if counts[sev] > 0 {
			fmt.Fprintf(b, "| %s | %d |\n", severityLabel[sev], counts[sev])
		}
	}
	if len(findings) == 0 {
		b.WriteString("| _(sin hallazgos registrados)_ | 0 |\n")
	}
	b.WriteString("\n")

	if pending > 0 {
		fmt.Fprintf(b, "> ⚠ Quedan **%d puntos pendientes** de revisión al momento de generar este informe. Ver el checklist completo en el anexo.\n\n", pending)
	}
}

func writeFindings(b *strings.Builder, e *model.Engagement) {
	b.WriteString("## Hallazgos\n\n")

	findings := findingsSorted(e)
	if len(findings) == 0 {
		b.WriteString("No se registraron hallazgos.\n\n")
		return
	}

	for i, it := range findings {
		phase := e.PhaseByID(it.PhaseID)
		phaseName := it.PhaseID
		if phase != nil {
			phaseName = phase.Name
		}

		fmt.Fprintf(b, "### %d. %s — Severidad %s\n\n", i+1, it.Title, severityLabel[it.Severity])
		fmt.Fprintf(b, "- **ID:** %s\n", it.ID)
		fmt.Fprintf(b, "- **Fase:** %s\n", phaseName)
		if it.Reference != "" {
			fmt.Fprintf(b, "- **Referencia:** %s\n", it.Reference)
		}
		if it.Evidence != "" {
			fmt.Fprintf(b, "- **Evidencia:** %s\n", it.Evidence)
		}
		if it.Recommendation != "" {
			fmt.Fprintf(b, "- **Recomendación:** %s\n", it.Recommendation)
		}
		if it.Notes != "" {
			fmt.Fprintf(b, "- **Notas:** %s\n", it.Notes)
		}
		if it.UpdatedAt != nil {
			fmt.Fprintf(b, "- **Fecha de revisión:** %s\n", formatDate(*it.UpdatedAt))
		}
		b.WriteString("\n")
	}
}

func writeChecklistAppendix(b *strings.Builder, e *model.Engagement) {
	b.WriteString("## Anexo: checklist completo\n\n")
	b.WriteString("Registro de todos los puntos revisados, para trazabilidad del trabajo realizado.\n\n")

	for _, phase := range e.Phases {
		fmt.Fprintf(b, "### %s %s\n\n", phase.ID, phase.Name)
		b.WriteString("| ID | Ítem | Estado | Referencia |\n|---|---|---|---|\n")
		for _, it := range e.Items {
			if it.PhaseID != phase.ID {
				continue
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s |\n", it.ID, it.Title, statusLabel(e, it), orDash(it.Reference))
		}
		b.WriteString("\n")
	}
}

func writeLimitations(b *strings.Builder, e *model.Engagement) {
	var blocked []model.ChecklistItem
	for _, it := range e.Items {
		if it.Status != model.StatusPending {
			continue
		}
		if it.Kind == model.TestActive && !e.AllowsActive() {
			blocked = append(blocked, it)
		} else if it.Kind == model.TestSourceReview && !e.AllowsSourceReview() {
			blocked = append(blocked, it)
		}
	}
	if len(blocked) == 0 {
		return
	}

	b.WriteString("## Alcance no cubierto\n\n")
	b.WriteString("Los siguientes puntos no se evaluaron porque el alcance autorizado no incluía ese tipo de prueba:\n\n")
	for _, it := range blocked {
		fmt.Fprintf(b, "- **[%s] %s** — requiere autorización de tipo `%s`\n", it.ID, it.Title, it.Kind)
	}
	b.WriteString("\n")
}

// --- helpers ---

func findingsSorted(e *model.Engagement) []model.ChecklistItem {
	var findings []model.ChecklistItem
	for _, it := range e.Items {
		if it.Status == model.StatusFinding {
			findings = append(findings, it)
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		return severityWeight[findings[i].Severity] > severityWeight[findings[j].Severity]
	})
	return findings
}

func statusLabel(e *model.Engagement, it model.ChecklistItem) string {
	switch it.Status {
	case model.StatusOK:
		return "✅ Sin hallazgo"
	case model.StatusFinding:
		return "⚠ Hallazgo (" + severityLabel[it.Severity] + ")"
	case model.StatusNotApplicable:
		return "➖ No aplica"
	default:
		if it.Kind == model.TestActive && !e.AllowsActive() {
			return "🔒 Bloqueado (requiere autorización activa)"
		}
		if it.Kind == model.TestSourceReview && !e.AllowsSourceReview() {
			return "🔒 Bloqueado (requiere revisión de código)"
		}
		return "⬜ Pendiente"
	}
}

func testKindsLabel(ks []model.TestKind) string {
	if len(ks) == 0 {
		return "(ninguna)"
	}
	s := make([]string, len(ks))
	for i, k := range ks {
		s[i] = string(k)
	}
	return strings.Join(s, ", ")
}

func formatDate(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02 15:04")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
