package tui

import (
	"fmt"
	"strings"

	"hefesto/internal/model"
	"hefesto/internal/recon"
)

func (m *Model) View() string {
	var b strings.Builder

	b.WriteString(m.renderHeader())
	b.WriteString("\n\n")

	switch m.screen {
	case screenPhases:
		b.WriteString(m.viewPhases())
	case screenItems:
		b.WriteString(m.viewItems())
	case screenChoice:
		b.WriteString(m.viewChoice())
	case screenSimple:
		b.WriteString(m.viewSimple())
	case screenFinding:
		b.WriteString(m.viewFinding())
	case screenScanSelect:
		b.WriteString(m.viewScanSelect())
	case screenScanResult:
		b.WriteString(m.viewScanResult())
	}

	b.WriteString("\n\n")
	b.WriteString(m.renderFooter())
	return b.String()
}

func (m *Model) renderHeader() string {
	title := fmt.Sprintf(" Hefest0 — %s ", m.eng.Client)
	scope := fmt.Sprintf("Sistemas: %s", strings.Join(m.eng.Systems, ", "))
	return headerStyle.Render(title) + "\n" + helpStyle.Render(scope)
}

func (m *Model) renderFooter() string {
	var help string
	switch m.screen {
	case screenPhases:
		help = "↑/↓ moverse · Enter abrir fase · s escanear · o generar informe · r recargar · q salir"
	case screenItems:
		help = "↑/↓ moverse · Enter resolver ítem · Esc volver a fases · q salir"
	case screenChoice:
		help = "↑/↓ o 1/2/3 elegir · Enter confirmar · Esc cancelar"
	case screenSimple:
		help = "Enter guardar · Esc cancelar"
	case screenFinding:
		help = "Tab/Enter siguiente campo · ←/→ severidad · Esc cancelar"
	case screenScanSelect:
		help = "↑/↓ elegir sistema · Enter escanear · Esc cancelar"
	case screenScanResult:
		if m.scanLoading {
			help = "Escaneando... (puede tardar unos segundos)"
		} else {
			help = "Enter/Esc volver a fases"
		}
	}

	var lines []string
	if m.message != "" {
		if m.isErrMsg {
			lines = append(lines, flashErrStyle.Render(m.message))
		} else {
			lines = append(lines, flashOKStyle.Render(m.message))
		}
	}
	lines = append(lines, helpStyle.Render(help))
	return strings.Join(lines, "\n")
}

// --- fases ---

func (m *Model) viewPhases() string {
	var b strings.Builder
	b.WriteString(panelTitleStyle.Render("Fases"))
	b.WriteString("\n\n")

	progress := m.eng.Progress()
	for i, p := range progress {
		line := fmt.Sprintf("%-4s %-30s pend:%-3d ok:%-3d !:%-3d n/a:%-3d",
			p.Phase.ID, p.Phase.Name, p.Pending, p.OK, p.Findings, p.NotApplic)
		if p.Blocked > 0 {
			line += fmt.Sprintf("  🔒%d", p.Blocked)
		}
		if i == m.phaseCur {
			line = selectedStyle.Render("▶ " + line)
		} else {
			line = "  " + line
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

// --- lista de ítems ---

func (m *Model) viewItems() string {
	phase := m.eng.PhaseByID(m.curPhase)
	title := m.curPhase
	if phase != nil {
		title = phase.ID + " " + phase.Name
	}

	var b strings.Builder
	b.WriteString(panelTitleStyle.Render(title))
	b.WriteString("\n\n")

	idx := m.itemIndexes()
	for i, ii := range idx {
		it := m.eng.Items[ii]
		marker := m.statusMarker(it)
		line := fmt.Sprintf("%s %-6s %s", marker, it.ID, it.Title)
		if it.Reference != "" {
			line += " (" + it.Reference + ")"
		}
		if i == m.itemCur {
			line = selectedStyle.Render("▶ " + line)
		} else {
			line = "  " + line
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

func (m *Model) statusMarker(it model.ChecklistItem) string {
	if locked, _ := m.isLocked(&it); locked && it.Status == model.StatusPending {
		return markerLockedStyle.Render("🔒")
	}
	switch it.Status {
	case model.StatusOK:
		return markerOKStyle.Render("[x]")
	case model.StatusFinding:
		return markerFindingStyle.Render("[!]")
	case model.StatusNotApplicable:
		return markerNAStyle.Render("[-]")
	default:
		return "[ ]"
	}
}

// --- tarjeta de ítem, reutilizada en choice/simple/finding ---

func (m *Model) itemCard() string {
	it := m.curItem
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", titleStyle.Render(fmt.Sprintf("[%s] %s", it.ID, it.Title)))
	if it.Reference != "" {
		fmt.Fprintf(&b, "Referencia: %s\n", it.Reference)
	}
	fmt.Fprintf(&b, "Tipo de prueba: %s\n", it.Kind)
	if it.Guidance != "" {
		b.WriteString("\n")
		b.WriteString(helpStyle.Render(wrapText("💡 "+it.Guidance, 64)))
		b.WriteString("\n")
	}
	return b.String()
}

// wrapText corta un texto en líneas de a lo sumo width caracteres, sin
// partir palabras, para que la guía no quede como una sola línea larga.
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

// --- elegir sin hallazgo / hallazgo / no aplica ---

func (m *Model) viewChoice() string {
	var b strings.Builder
	b.WriteString(m.itemCard())
	b.WriteString("\n¿Qué encontraste al revisar este punto?\n\n")

	options := []string{
		"1) Sin hallazgo (revisado, está bien)",
		"2) Hallazgo (hay un problema)",
		"3) No aplica a este sistema",
	}
	for i, opt := range options {
		if i == m.choiceCur {
			b.WriteString(selectedStyle.Render("▶ " + opt))
		} else {
			b.WriteString("  " + opt)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// --- formulario simple ---

func (m *Model) viewSimple() string {
	var b strings.Builder
	b.WriteString(m.itemCard())
	b.WriteString("\n")
	b.WriteString(fieldLabelStyle.Render("Notas"))
	b.WriteString("\n")
	b.WriteString(fieldFocusedStyle.Render(m.simpleInput.View()))
	b.WriteString("\n")
	return b.String()
}

// --- formulario de hallazgo ---

func (m *Model) viewFinding() string {
	var b strings.Builder
	b.WriteString(m.itemCard())
	b.WriteString("\n")

	b.WriteString(m.renderField("Evidencia", fieldEvidence, m.inputs[0].View()))
	b.WriteString(m.renderSeverityField())
	b.WriteString(m.renderField("Recomendación", fieldRecommendation, m.inputs[1].View()))
	b.WriteString(m.renderField("Notas", fieldNotes, m.inputs[2].View()))
	return b.String()
}

func (m *Model) renderField(label string, field int, value string) string {
	box := fieldUnfocusedStyle.Render(value)
	if m.fieldCur == field {
		box = fieldFocusedStyle.Render(value)
	}
	return fmt.Sprintf("%s\n%s\n\n", fieldLabelStyle.Render(label), box)
}

func (m *Model) renderSeverityField() string {
	sev := severityOrder[m.severityCur]
	label := severityStyle[sev].Render(severityLabel[sev])
	box := fieldUnfocusedStyle.Render("← " + label + " →")
	if m.fieldCur == fieldSeverity {
		box = fieldFocusedStyle.Render("← " + label + " →")
	}
	return fmt.Sprintf("%s\n%s\n\n", fieldLabelStyle.Render("Severidad"), box)
}

// --- escanear (reconocimiento pasivo) ---

func (m *Model) viewScanSelect() string {
	var b strings.Builder
	b.WriteString(panelTitleStyle.Render("¿Qué sistema escanear?"))
	b.WriteString("\n\n")
	for i, sys := range m.eng.Systems {
		if i == m.scanSelectCur {
			b.WriteString(selectedStyle.Render("▶ " + sys))
		} else {
			b.WriteString("  " + sys)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (m *Model) viewScanResult() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n", panelTitleStyle.Render("Reconocimiento pasivo — "+m.scanTarget))

	if m.scanLoading {
		b.WriteString(helpStyle.Render("Comprobaciones de solo lectura: cabeceras HTTP, TLS, DNS y rutas convencionales..."))
		return b.String()
	}
	if m.scanResult == nil {
		b.WriteString(flashErrStyle.Render("No se pudo escanear."))
		return b.String()
	}
	b.WriteString(recon.Format(m.scanResult))
	b.WriteString("\n")
	b.WriteString(helpStyle.Render("Esto es información recolectada, no un veredicto. Registrá lo que corresponda con 'hefesto next'."))
	return b.String()
}
