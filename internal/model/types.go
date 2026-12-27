// Package model define las estructuras centrales de Hefesto: el alcance
// autorizado de un trabajo (Engagement), las fases de la metodología y los
// ítems del checklist que se van resolviendo durante el análisis.
package model

import (
	"strings"
	"time"
)

// ItemStatus representa el estado de revisión de un ítem del checklist.
type ItemStatus string

const (
	StatusPending       ItemStatus = "pending"        // todavía no revisado
	StatusOK            ItemStatus = "ok"              // revisado, sin hallazgo
	StatusFinding       ItemStatus = "finding"         // revisado, con hallazgo
	StatusNotApplicable ItemStatus = "not_applicable" // no aplica a este sistema
)

// Severity es el nivel de severidad de un hallazgo.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// TestKind clasifica el tipo de prueba que requiere un ítem. Sirve para que
// la herramienta nunca habilite pruebas activas si el alcance autorizado no
// las incluye explícitamente.
type TestKind string

const (
	TestPassive      TestKind = "passive"       // observación externa, sin enviar payloads
	TestSourceReview TestKind = "source_review" // requiere acceso al código fuente
	TestActive       TestKind = "active"        // envío de datos de prueba contra el sistema
)

// ChecklistItem es un punto concreto a revisar dentro de una fase.
type ChecklistItem struct {
	ID        string   `json:"id"`         // p.ej. "P1-2"
	PhaseID   string   `json:"phase_id"`   // p.ej. "P1"
	Title     string   `json:"title"`
	Reference string   `json:"reference"`  // código de la guía, p.ej. "WSTG-CONF-07"
	Kind      TestKind `json:"kind"`
	Guidance  string   `json:"guidance,omitempty"` // paso concreto sugerido, basado en metodología pública (WSTG)

	Status         ItemStatus `json:"status"`
	Notes          string     `json:"notes,omitempty"`
	Evidence       string     `json:"evidence,omitempty"`
	Severity       Severity   `json:"severity,omitempty"`
	Recommendation string     `json:"recommendation,omitempty"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
}

// Phase agrupa ítems relacionados dentro de la metodología.
type Phase struct {
	ID          string `json:"id"`
	Order       int    `json:"order"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Engagement es el registro de alcance y autorización de un trabajo: a qué
// sistemas aplica, quién lo autoriza y qué tipos de prueba están permitidos.
// Ningún ítem de tipo TestActive debería ejecutarse si "active" no figura en
// AllowedTests.
type Engagement struct {
	Client       string     `json:"client"`
	Authorizer   string     `json:"authorizer"`   // quién autoriza por escrito
	AuthReference string    `json:"auth_reference,omitempty"` // documento/ticket de autorización
	StartDate    time.Time  `json:"start_date"`
	EndDate      time.Time  `json:"end_date"`
	Systems      []string   `json:"systems"`       // dominios/IPs/apps en alcance
	AllowedTests []TestKind `json:"allowed_tests"` // subconjunto de passive/source_review/active
	Notes        string     `json:"notes,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`

	Phases []Phase         `json:"phases"`
	Items  []ChecklistItem `json:"items"`
}

// AllowsActive indica si el alcance autoriza explícitamente pruebas activas.
func (e *Engagement) AllowsActive() bool {
	for _, t := range e.AllowedTests {
		if t == TestActive {
			return true
		}
	}
	return false
}

// AllowsSourceReview indica si el alcance autoriza revisión de código fuente.
func (e *Engagement) AllowsSourceReview() bool {
	for _, t := range e.AllowedTests {
		if t == TestSourceReview {
			return true
		}
	}
	return false
}

// NormalizeSystem limpia un sistema tal como lo escribe una persona
// ("https://www.example.com/", "example.com ", "EXAMPLE.COM") a la forma
// que el resto de la herramienta espera: solo el host, en minúsculas, sin
// esquema ni ruta ni barra final. Se usa tanto al registrar el alcance como
// al comparar contra él, para que "scan" siempre reconozca lo que "init"
// guardó, sin importar cómo se haya escrito.
func NormalizeSystem(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexAny(s, "/?#"); idx != -1 {
		s = s[:idx]
	}
	return strings.ToLower(s)
}
