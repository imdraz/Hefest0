package model

// PhaseProgress resume el avance de una fase.
type PhaseProgress struct {
	Phase     Phase `json:"phase"`
	Total     int   `json:"total"`
	Pending   int   `json:"pending"`
	OK        int   `json:"ok"`
	Findings  int   `json:"findings"`
	NotApplic int   `json:"not_applicable"`
	Blocked   int   `json:"blocked"` // ítems activos bloqueados porque el alcance no autoriza pruebas activas
}

// Progress calcula el avance por fase, en el orden definido por Phases.
func (e *Engagement) Progress() []PhaseProgress {
	byPhase := make(map[string]*PhaseProgress)
	for _, p := range e.Phases {
		byPhase[p.ID] = &PhaseProgress{Phase: p}
	}
	for _, it := range e.Items {
		pp, ok := byPhase[it.PhaseID]
		if !ok {
			continue
		}
		pp.Total++
		switch it.Status {
		case StatusPending:
			pp.Pending++
		case StatusOK:
			pp.OK++
		case StatusFinding:
			pp.Findings++
		case StatusNotApplicable:
			pp.NotApplic++
		}
		if it.Status == StatusPending && it.Kind == TestActive && !e.AllowsActive() {
			pp.Blocked++
		}
	}
	result := make([]PhaseProgress, 0, len(e.Phases))
	for _, p := range e.Phases {
		result = append(result, *byPhase[p.ID])
	}
	return result
}

// NextPending devuelve el primer ítem pendiente siguiendo el orden de fases,
// saltando los ítems activos que el alcance no autoriza. Devuelve nil si no
// queda nada pendiente ejecutable.
func (e *Engagement) NextPending() *ChecklistItem {
	return e.NextPendingExcluding(nil)
}

// NextPendingExcluding es igual que NextPending pero además ignora los IDs
// presentes en skip (por ejemplo, ítems que el usuario saltó en esta misma
// sesión guiada sin resolverlos todavía).
func (e *Engagement) NextPendingExcluding(skip map[string]bool) *ChecklistItem {
	order := make(map[string]int)
	for _, p := range e.Phases {
		order[p.ID] = p.Order
	}
	var best *ChecklistItem
	bestOrder := int(^uint(0) >> 1) // max int
	for i := range e.Items {
		it := &e.Items[i]
		if it.Status != StatusPending {
			continue
		}
		if skip[it.ID] {
			continue
		}
		if it.Kind == TestActive && !e.AllowsActive() {
			continue
		}
		if it.Kind == TestSourceReview && !e.AllowsSourceReview() {
			continue
		}
		if o := order[it.PhaseID]; o < bestOrder {
			bestOrder = o
			best = it
		}
	}
	return best
}

// HasSystem exige coincidencia exacta de host (ya normalizado, sin esquema
// ni mayúsculas) con un sistema ya registrado: el reconocimiento nunca debe
// salirse del alcance autorizado, ni siquiera "para un subdominio
// parecido". Los valores de e.Systems se normalizan acá por si el archivo
// fue editado a mano o viene de una versión anterior que no normalizaba al
// guardar.
func (e *Engagement) HasSystem(target string) bool {
	target = NormalizeSystem(target)
	for _, s := range e.Systems {
		if NormalizeSystem(s) == target {
			return true
		}
	}
	return false
}

// FindItem busca un ítem por ID.
func (e *Engagement) FindItem(id string) *ChecklistItem {
	for i := range e.Items {
		if e.Items[i].ID == id {
			return &e.Items[i]
		}
	}
	return nil
}

// PhaseByID busca una fase por ID.
func (e *Engagement) PhaseByID(id string) *Phase {
	for i := range e.Phases {
		if e.Phases[i].ID == id {
			return &e.Phases[i]
		}
	}
	return nil
}
