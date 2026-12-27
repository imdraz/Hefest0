package tui

import (
	"github.com/charmbracelet/lipgloss"

	"hefesto/internal/model"
)

var (
	colorTitle   = lipgloss.Color("45")  // celeste
	colorAccent  = lipgloss.Color("213") // violeta (selección)
	colorOK      = lipgloss.Color("42")  // verde
	colorFinding = lipgloss.Color("203") // rojo/naranja
	colorNA      = lipgloss.Color("244") // gris medio
	colorLocked  = lipgloss.Color("240") // gris oscuro
	colorDim     = lipgloss.Color("240")

	headerStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("0")).
			Background(colorTitle).
			Padding(0, 1)

	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(colorTitle)

	helpStyle = lipgloss.NewStyle().Foreground(colorDim)

	selectedStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("0")).
			Background(colorAccent).
			Bold(true)

	panelTitleStyle = lipgloss.NewStyle().Bold(true).Underline(true)

	flashOKStyle  = lipgloss.NewStyle().Foreground(colorOK).Bold(true)
	flashErrStyle = lipgloss.NewStyle().Foreground(colorFinding).Bold(true)

	markerOKStyle      = lipgloss.NewStyle().Foreground(colorOK)
	markerFindingStyle = lipgloss.NewStyle().Foreground(colorFinding).Bold(true)
	markerNAStyle      = lipgloss.NewStyle().Foreground(colorNA)
	markerLockedStyle  = lipgloss.NewStyle().Foreground(colorLocked)

	fieldLabelStyle     = lipgloss.NewStyle().Bold(true)
	fieldFocusedStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("236")).Padding(0, 1)
	fieldUnfocusedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("250")).Padding(0, 1)
)

var severityStyle = map[model.Severity]lipgloss.Style{
	model.SeverityCritical: lipgloss.NewStyle().Foreground(lipgloss.Color("196")).Bold(true),
	model.SeverityHigh:     lipgloss.NewStyle().Foreground(lipgloss.Color("203")).Bold(true),
	model.SeverityMedium:   lipgloss.NewStyle().Foreground(lipgloss.Color("220")),
	model.SeverityLow:      lipgloss.NewStyle().Foreground(lipgloss.Color("39")),
	model.SeverityInfo:     lipgloss.NewStyle().Foreground(lipgloss.Color("244")),
}

var severityLabel = map[model.Severity]string{
	model.SeverityCritical: "Crítica",
	model.SeverityHigh:     "Alta",
	model.SeverityMedium:   "Media",
	model.SeverityLow:      "Baja",
	model.SeverityInfo:     "Info",
}

// severityOrder es el orden en que se recorre con ←/→ en el formulario.
var severityOrder = []model.Severity{
	model.SeverityInfo,
	model.SeverityLow,
	model.SeverityMedium,
	model.SeverityHigh,
	model.SeverityCritical,
}
