package tui

import (
	"os"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"hefesto/internal/model"
)

// key traduce una tecla legible a su tea.KeyMsg, para escribir escenarios
// de navegación sin depender de una terminal real.
func key(s string) tea.KeyMsg {
	switch s {
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "left":
		return tea.KeyMsg{Type: tea.KeyLeft}
	case "right":
		return tea.KeyMsg{Type: tea.KeyRight}
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	default:
		return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
	}
}

func send(t *testing.T, m *Model, keys ...string) {
	t.Helper()
	for _, k := range keys {
		res, _ := m.Update(key(k))
		mm, ok := res.(*Model)
		if !ok {
			t.Fatalf("Update no devolvió *Model para la tecla %q", k)
		}
		*m = *mm
	}
}

func typeText(t *testing.T, m *Model, text string) {
	t.Helper()
	for _, r := range text {
		send(t, m, string(r))
	}
}

func newTestEngagement(t *testing.T, path string, allowed ...model.TestKind) *model.Engagement {
	t.Helper()
	eng := &model.Engagement{
		Client:       "Test",
		Systems:      []string{"example.com"},
		AllowedTests: allowed,
		Phases:       model.DefaultPhases(),
		Items:        model.DefaultItems(),
	}
	if err := model.Save(path, eng); err != nil {
		t.Fatalf("no se pudo preparar el archivo de prueba: %v", err)
	}
	return eng
}

// Navega de la pantalla de fases a P2, abre el primer ítem, lo marca como
// hallazgo con evidencia, severidad, recomendación y notas, y confirma que
// se guardó tanto en memoria como en el archivo.
func TestNavigateAndResolveFinding(t *testing.T) {
	path := t.TempDir() + "/engagement.json"
	eng := newTestEngagement(t, path, model.TestPassive)
	m := New(path, eng)

	if m.screen != screenPhases {
		t.Fatalf("estado inicial esperado screenPhases, fue %v", m.screen)
	}

	send(t, m, "down") // P1 -> P2
	if m.phaseCur != 1 {
		t.Fatalf("phaseCur esperado 1, fue %d", m.phaseCur)
	}

	send(t, m, "enter") // entra a P2
	if m.screen != screenItems || m.curPhase != "P2" {
		t.Fatalf("esperaba screenItems en P2, screen=%v curPhase=%s", m.screen, m.curPhase)
	}

	send(t, m, "enter") // abre P2-1 (pasivo, no bloqueado)
	if m.screen != screenChoice {
		t.Fatalf("esperaba screenChoice, screen=%v mensaje=%q", m.screen, m.message)
	}
	if m.curItem == nil || m.curItem.ID != "P2-1" {
		t.Fatalf("curItem esperado P2-1, fue %+v", m.curItem)
	}

	send(t, m, "2") // elige "Hallazgo"
	if m.screen != screenFinding {
		t.Fatalf("esperaba screenFinding, fue %v", m.screen)
	}

	typeText(t, m, "Falta control de acceso")
	send(t, m, "tab")   // evidencia -> severidad
	send(t, m, "right") // media -> alta
	send(t, m, "tab")   // severidad -> recomendación
	typeText(t, m, "Revisar permisos por rol")
	send(t, m, "tab") // recomendación -> notas
	typeText(t, m, "Visto en el panel admin")
	send(t, m, "enter") // guarda

	if m.screen != screenItems {
		t.Fatalf("esperaba volver a screenItems tras guardar, screen=%v mensaje=%q", m.screen, m.message)
	}
	if m.isErrMsg {
		t.Fatalf("no se esperaba un mensaje de error: %q", m.message)
	}

	item := eng.FindItem("P2-1")
	if item.Status != model.StatusFinding {
		t.Fatalf("status esperado finding, fue %s", item.Status)
	}
	if item.Evidence != "Falta control de acceso" {
		t.Fatalf("evidencia inesperada: %q", item.Evidence)
	}
	if item.Severity != model.SeverityHigh {
		t.Fatalf("severidad esperada high, fue %s", item.Severity)
	}
	if item.Recommendation != "Revisar permisos por rol" {
		t.Fatalf("recomendación inesperada: %q", item.Recommendation)
	}
	if item.Notes != "Visto en el panel admin" {
		t.Fatalf("notas inesperadas: %q", item.Notes)
	}
	if item.UpdatedAt == nil {
		t.Fatal("UpdatedAt no se seteó al guardar")
	}

	reloaded, err := model.Load(path)
	if err != nil {
		t.Fatalf("no se pudo recargar el archivo guardado: %v", err)
	}
	saved := reloaded.FindItem("P2-1")
	if saved == nil || saved.Status != model.StatusFinding {
		t.Fatalf("el hallazgo no quedó persistido en el archivo: %+v", saved)
	}
}

// Confirma que un ítem bloqueado por el alcance (acá, uno que requiere
// pruebas activas sin autorizar) nunca abre el formulario de resolución.
func TestLockedItemCannotBeOpened(t *testing.T) {
	path := t.TempDir() + "/engagement.json"
	eng := newTestEngagement(t, path, model.TestPassive) // sin "active"
	m := New(path, eng)

	send(t, m, "down", "down", "down", "down") // P1 -> P5
	if got := m.eng.Phases[m.phaseCur].ID; got != "P5" {
		t.Fatalf("esperaba estar en P5, fue %s", got)
	}

	send(t, m, "enter")          // entra a P5
	send(t, m, "down", "down")   // P5-1 -> P5-3 (el ítem "active")
	send(t, m, "enter")          // intenta abrirlo

	if m.screen != screenItems {
		t.Fatalf("un ítem bloqueado no debería abrir el formulario; screen=%v", m.screen)
	}
	if !m.isErrMsg || m.message == "" {
		t.Fatalf("esperaba un mensaje de bloqueo, isErrMsg=%v mensaje=%q", m.isErrMsg, m.message)
	}
}

// Confirma que Esc en el formulario de hallazgo descarta los cambios: el
// ítem queda tal cual estaba, sin guardar lo que se haya tipeado.
func TestEscapeDiscardsChanges(t *testing.T) {
	path := t.TempDir() + "/engagement.json"
	eng := newTestEngagement(t, path, model.TestPassive)
	m := New(path, eng)

	send(t, m, "enter", "enter") // P1 -> primer ítem (P1-1)
	if m.screen != screenChoice {
		t.Fatalf("esperaba screenChoice, fue %v", m.screen)
	}

	send(t, m, "2") // Hallazgo
	typeText(t, m, "esto no debería guardarse")
	send(t, m, "esc") // cancela

	if m.screen != screenChoice {
		t.Fatalf("Esc en el formulario debería volver a screenChoice, fue %v", m.screen)
	}

	item := eng.FindItem("P1-1")
	if item.Status != model.StatusPending {
		t.Fatalf("el ítem no debería haberse modificado, status=%s", item.Status)
	}
	if item.Evidence != "" {
		t.Fatalf("la evidencia no debería haberse guardado, fue %q", item.Evidence)
	}
}

// Confirma que "o" desde la pantalla de fases genera informe.md.
func TestGenerateReportFromPhases(t *testing.T) {
	dir := t.TempDir()
	restoreWD(t, dir)

	path := dir + "/engagement.json"
	eng := newTestEngagement(t, path, model.TestPassive)
	m := New(path, eng)

	send(t, m, "o")
	if m.isErrMsg {
		t.Fatalf("no se esperaba un error generando el informe: %q", m.message)
	}
	data, err := os.ReadFile(dir + "/informe.md")
	if err != nil {
		t.Fatalf("no se generó informe.md: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("informe.md quedó vacío")
	}
}

// Confirma la navegación de "s" (escanear): con un solo sistema va directo
// a cargar; con más de uno, primero hay que elegir cuál.
func TestScanNavigation(t *testing.T) {
	path := t.TempDir() + "/engagement.json"
	eng := newTestEngagement(t, path, model.TestPassive)
	eng.Systems = []string{"example.com"}
	m := New(path, eng)

	send(t, m, "s")
	if m.screen != screenScanResult || !m.scanLoading || m.scanTarget != "example.com" {
		t.Fatalf("con un sistema, 's' debería escanear directo; screen=%v loading=%v target=%q",
			m.screen, m.scanLoading, m.scanTarget)
	}

	// Con más de un sistema, primero hay que elegir.
	path2 := t.TempDir() + "/engagement.json"
	eng2 := newTestEngagement(t, path2, model.TestPassive)
	eng2.Systems = []string{"a.example.com", "b.example.com"}
	m2 := New(path2, eng2)

	send(t, m2, "s")
	if m2.screen != screenScanSelect {
		t.Fatalf("con dos sistemas, 's' debería pedir elegir; screen=%v", m2.screen)
	}
	send(t, m2, "down", "enter")
	if m2.screen != screenScanResult || m2.scanTarget != "b.example.com" {
		t.Fatalf("esperaba escanear b.example.com, target=%q screen=%v", m2.scanTarget, m2.screen)
	}
}

// restoreWD cambia el directorio de trabajo a dir para la duración del
// test (generateReport escribe en el directorio actual) y lo restaura al
// terminar.
func restoreWD(t *testing.T, dir string) {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("no se pudo obtener el directorio actual: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("no se pudo cambiar al directorio temporal: %v", err)
	}
	t.Cleanup(func() { os.Chdir(orig) })
}
