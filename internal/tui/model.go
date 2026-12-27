// Package tui implementa la interfaz interactiva de terminal de Hefesto:
// navegar las fases, elegir un ítem, resolverlo (sin hallazgo / hallazgo /
// no aplica) y guardar, todo con teclado. No agrega ninguna lógica nueva de
// negocio: reutiliza internal/model tal cual la usa la CLI, solo cambia
// cómo se presenta y se recorre.
package tui

import (
	"os"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/bubbles/textinput"

	"hefesto/internal/model"
	"hefesto/internal/recon"
	"hefesto/internal/report"
)

type screen int

const (
	screenPhases screen = iota
	screenItems
	screenChoice
	screenSimple     // notas para "sin hallazgo" / "no aplica"
	screenFinding    // formulario completo para un hallazgo
	screenScanSelect // elegir qué sistema escanear (si hay más de uno)
	screenScanResult // "escaneando..." y después el resultado
)

// Campos del formulario de hallazgo, en el orden en que se recorren.
const (
	fieldEvidence = iota
	fieldSeverity
	fieldRecommendation
	fieldNotes
	fieldCount
)

// Model es el estado completo de la TUI.
type Model struct {
	path string
	eng  *model.Engagement

	screen   screen
	width    int
	height   int
	message  string
	isErrMsg bool

	phaseCur int
	itemCur  int
	curPhase string
	curItem  *model.ChecklistItem

	choiceCur int // 0=ok, 1=finding, 2=no aplica, dentro de screenChoice

	simpleInput textinput.Model // notas para screenSimple

	inputs      [3]textinput.Model // evidencia, recomendación, notas (screenFinding)
	fieldCur    int

	scanSelectCur int           // cursor en screenScanSelect
	scanTarget    string        // sistema que se está escaneando
	scanLoading   bool          // true mientras recon.Run corre en segundo plano
	scanResult    *recon.Report // nil hasta que termina
	severityCur int
}

// New arma el modelo inicial a partir de un Engagement ya cargado.
func New(path string, eng *model.Engagement) *Model {
	simple := textinput.New()
	simple.Placeholder = "Notas (opcional)"
	simple.CharLimit = 300
	simple.Width = 60

	var inputs [3]textinput.Model
	placeholders := [3]string{
		"Evidencia: qué viste, URL, captura, request/response",
		"Recomendación de corrección",
		"Notas adicionales (opcional)",
	}
	for i := range inputs {
		ti := textinput.New()
		ti.Placeholder = placeholders[i]
		ti.CharLimit = 500
		ti.Width = 60
		inputs[i] = ti
	}

	return &Model{
		path:        path,
		eng:         eng,
		screen:      screenPhases,
		width:       80,
		height:      24,
		simpleInput: simple,
		inputs:      inputs,
		severityCur: 2, // media, por defecto
	}
}

func (m *Model) Init() tea.Cmd {
	return nil
}

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case scanResultMsg:
		m.scanLoading = false
		m.scanResult = msg.report
		return m, nil

	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c":
			return m, tea.Quit
		}

		switch m.screen {
		case screenPhases:
			return m.updatePhases(msg)
		case screenItems:
			return m.updateItems(msg)
		case screenChoice:
			return m.updateChoice(msg)
		case screenSimple:
			return m.updateSimple(msg)
		case screenFinding:
			return m.updateFinding(msg)
		case screenScanSelect:
			return m.updateScanSelect(msg)
		case screenScanResult:
			return m.updateScanResult(msg)
		}
	}
	return m, nil
}

// --- fases ---

func (m *Model) updatePhases(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "esc":
		return m, tea.Quit
	case "up", "k":
		if m.phaseCur > 0 {
			m.phaseCur--
		}
	case "down", "j":
		if m.phaseCur < len(m.eng.Phases)-1 {
			m.phaseCur++
		}
	case "r":
		if fresh, err := model.Load(m.path); err == nil {
			m.eng = fresh
			m.setMessage("Recargado desde el archivo.", false)
		} else {
			m.setMessage("No se pudo recargar: "+err.Error(), true)
		}
	case "s":
		return m.startScan()
	case "o":
		m.generateReport()
	case "enter":
		m.curPhase = m.eng.Phases[m.phaseCur].ID
		m.itemCur = 0
		m.screen = screenItems
		m.message = ""
	}
	return m, nil
}

// --- reconocimiento pasivo (scan) ---

// scanResultMsg llega cuando recon.Run termina, en segundo plano, sin
// congelar el resto de la interfaz mientras tarda la red.
type scanResultMsg struct{ report *recon.Report }

func scanCmd(target string) tea.Cmd {
	return func() tea.Msg {
		return scanResultMsg{report: recon.Run(target)}
	}
}

// startScan decide si hay que elegir sistema (más de uno en el alcance) o
// si se puede escanear directamente (uno solo).
func (m *Model) startScan() (tea.Model, tea.Cmd) {
	if len(m.eng.Systems) == 0 {
		m.setMessage("No hay sistemas registrados en el alcance.", true)
		return m, nil
	}
	if len(m.eng.Systems) == 1 {
		return m.launchScan(m.eng.Systems[0])
	}
	m.scanSelectCur = 0
	m.screen = screenScanSelect
	m.message = ""
	return m, nil
}

func (m *Model) launchScan(target string) (tea.Model, tea.Cmd) {
	m.scanTarget = target
	m.scanLoading = true
	m.scanResult = nil
	m.screen = screenScanResult
	m.message = ""
	return m, scanCmd(target)
}

func (m *Model) updateScanSelect(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "q":
		m.screen = screenPhases
		return m, nil
	case "up", "k":
		if m.scanSelectCur > 0 {
			m.scanSelectCur--
		}
	case "down", "j":
		if m.scanSelectCur < len(m.eng.Systems)-1 {
			m.scanSelectCur++
		}
	case "enter":
		return m.launchScan(m.eng.Systems[m.scanSelectCur])
	}
	return m, nil
}

func (m *Model) updateScanResult(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.scanLoading {
		return m, nil // esperar a que termine
	}
	switch msg.String() {
	case "esc", "q", "enter":
		m.screen = screenPhases
	}
	return m, nil
}

// --- informe ---

// generateReport escribe el informe en markdown a informe.md. Es
// sincrónico (no hay red de por medio) así que no hace falta un tea.Cmd.
func (m *Model) generateReport() {
	content := report.GenerateMarkdown(m.eng)
	if err := os.WriteFile("informe.md", []byte(content), 0o600); err != nil {
		m.setMessage("No se pudo generar el informe: "+err.Error(), true)
		return
	}
	m.setMessage("Informe generado en informe.md ✓", false)
}

// --- ítems de una fase ---

func (m *Model) itemIndexes() []int {
	var idx []int
	for i, it := range m.eng.Items {
		if it.PhaseID == m.curPhase {
			idx = append(idx, i)
		}
	}
	return idx
}

func (m *Model) updateItems(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	idx := m.itemIndexes()
	switch msg.String() {
	case "q":
		return m, tea.Quit
	case "esc", "left", "h":
		m.screen = screenPhases
		m.message = ""
	case "up", "k":
		if m.itemCur > 0 {
			m.itemCur--
		}
	case "down", "j":
		if m.itemCur < len(idx)-1 {
			m.itemCur++
		}
	case "enter":
		if len(idx) == 0 {
			return m, nil
		}
		it := &m.eng.Items[idx[m.itemCur]]
		if locked, why := m.isLocked(it); locked {
			m.setMessage("🔒 Bloqueado: "+why, true)
			return m, nil
		}
		m.curItem = it
		m.choiceCur = choiceFromStatus(it.Status)
		m.screen = screenChoice
		m.message = ""
	}
	return m, nil
}

func (m *Model) isLocked(it *model.ChecklistItem) (bool, string) {
	if it.Kind == model.TestActive && !m.eng.AllowsActive() {
		return true, "este ítem requiere autorización de pruebas activas, que el alcance registrado no otorgó"
	}
	if it.Kind == model.TestSourceReview && !m.eng.AllowsSourceReview() {
		return true, "este ítem requiere autorización de revisión de código, que el alcance registrado no otorgó"
	}
	return false, ""
}

func choiceFromStatus(s model.ItemStatus) int {
	switch s {
	case model.StatusFinding:
		return 1
	case model.StatusNotApplicable:
		return 2
	default:
		return 0
	}
}

// --- elegir sin hallazgo / hallazgo / no aplica ---

func (m *Model) updateChoice(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.screen = screenItems
		m.message = ""
	case "up", "k":
		if m.choiceCur > 0 {
			m.choiceCur--
		}
	case "down", "j":
		if m.choiceCur < 2 {
			m.choiceCur++
		}
	case "1":
		m.choiceCur = 0
		return m.confirmChoice()
	case "2":
		m.choiceCur = 1
		return m.confirmChoice()
	case "3":
		m.choiceCur = 2
		return m.confirmChoice()
	case "enter":
		return m.confirmChoice()
	}
	return m, nil
}

func (m *Model) confirmChoice() (tea.Model, tea.Cmd) {
	if m.choiceCur == 1 {
		// Hallazgo: formulario completo.
		m.inputs[0].SetValue(m.curItem.Evidence)
		m.inputs[1].SetValue(m.curItem.Recommendation)
		m.inputs[2].SetValue(m.curItem.Notes)
		m.severityCur = severityIndex(m.curItem.Severity)
		m.fieldCur = fieldEvidence
		m.screen = screenFinding
		for i := range m.inputs {
			m.inputs[i].Blur()
		}
		cmd := m.inputs[0].Focus()
		return m, cmd
	}
	// Sin hallazgo / no aplica: solo notas.
	m.simpleInput.SetValue(m.curItem.Notes)
	m.screen = screenSimple
	cmd := m.simpleInput.Focus()
	return m, cmd
}

func severityIndex(s model.Severity) int {
	for i, sev := range severityOrder {
		if sev == s {
			return i
		}
	}
	return 2 // media, por defecto
}

// --- formulario simple (sin hallazgo / no aplica) ---

func (m *Model) updateSimple(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.simpleInput.Blur()
		m.screen = screenChoice
		return m, nil
	case "enter":
		if m.choiceCur == 2 {
			m.curItem.Status = model.StatusNotApplicable
		} else {
			m.curItem.Status = model.StatusOK
		}
		m.curItem.Notes = m.simpleInput.Value()
		m.simpleInput.Blur()
		m.saveAndReturn()
		return m, nil
	}
	var cmd tea.Cmd
	m.simpleInput, cmd = m.simpleInput.Update(msg)
	return m, cmd
}

// --- formulario de hallazgo ---

func (m *Model) updateFinding(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		for i := range m.inputs {
			m.inputs[i].Blur()
		}
		m.screen = screenChoice
		return m, nil

	case "tab", "down":
		if m.fieldCur == fieldNotes {
			return m.saveFinding()
		}
		m.fieldCur++
		return m, m.focusCurrentField()

	case "shift+tab", "up":
		if m.fieldCur > fieldEvidence {
			m.fieldCur--
		}
		return m, m.focusCurrentField()

	case "left":
		if m.fieldCur == fieldSeverity && m.severityCur > 0 {
			m.severityCur--
			return m, nil
		}
	case "right":
		if m.fieldCur == fieldSeverity && m.severityCur < len(severityOrder)-1 {
			m.severityCur++
			return m, nil
		}

	case "enter":
		if m.fieldCur == fieldNotes {
			return m.saveFinding()
		}
		m.fieldCur++
		return m, m.focusCurrentField()
	}

	if m.fieldCur == fieldSeverity {
		return m, nil // la severidad no es un textinput
	}
	var cmd tea.Cmd
	idx := textinputIndex(m.fieldCur)
	m.inputs[idx], cmd = m.inputs[idx].Update(msg)
	return m, cmd
}

// textinputIndex traduce el campo lógico (que incluye severidad, sin
// textinput propio) al índice dentro de m.inputs.
func textinputIndex(field int) int {
	if field > fieldSeverity {
		return field - 1
	}
	return field
}

func (m *Model) focusCurrentField() tea.Cmd {
	for i := range m.inputs {
		m.inputs[i].Blur()
	}
	if m.fieldCur == fieldSeverity {
		return nil
	}
	idx := textinputIndex(m.fieldCur)
	return m.inputs[idx].Focus()
}

func (m *Model) saveFinding() (tea.Model, tea.Cmd) {
	m.curItem.Status = model.StatusFinding
	m.curItem.Evidence = m.inputs[0].Value()
	m.curItem.Recommendation = m.inputs[1].Value()
	m.curItem.Notes = m.inputs[2].Value()
	m.curItem.Severity = severityOrder[m.severityCur]
	for i := range m.inputs {
		m.inputs[i].Blur()
	}
	m.saveAndReturn()
	return m, nil
}

// --- guardado común ---

func (m *Model) saveAndReturn() {
	now := time.Now()
	m.curItem.UpdatedAt = &now
	if err := model.Save(m.path, m.eng); err != nil {
		m.setMessage("No se pudo guardar: "+err.Error(), true)
	} else {
		m.setMessage("Guardado ✓", false)
	}
	m.screen = screenItems
}

func (m *Model) setMessage(s string, isErr bool) {
	m.message = s
	m.isErrMsg = isErr
}
