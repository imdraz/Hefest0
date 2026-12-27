package web

import "hefesto/internal/model"

// itemView agrega al ítem del checklist si está bloqueado por el alcance,
// para que el frontend no tenga que repetir esa lógica en JS.
type itemView struct {
	model.ChecklistItem
	Locked bool `json:"locked"`
}

type engagementView struct {
	Client             string                `json:"client"`
	Authorizer         string                `json:"authorizer"`
	AuthReference      string                `json:"auth_reference,omitempty"`
	StartDate          string                `json:"start_date"`
	EndDate            string                `json:"end_date,omitempty"`
	Systems            []string              `json:"systems"`
	AllowedTests       []model.TestKind      `json:"allowed_tests"`
	Notes              string                `json:"notes,omitempty"`
	AllowsActive       bool                  `json:"allows_active"`
	AllowsSourceReview bool                  `json:"allows_source_review"`
	Phases             []model.Phase         `json:"phases"`
	Progress           []model.PhaseProgress `json:"progress"`
	Items              []itemView            `json:"items"`
}

func isLocked(e *model.Engagement, it model.ChecklistItem) bool {
	if it.Kind == model.TestActive && !e.AllowsActive() {
		return true
	}
	if it.Kind == model.TestSourceReview && !e.AllowsSourceReview() {
		return true
	}
	return false
}

func buildView(e *model.Engagement) engagementView {
	items := make([]itemView, 0, len(e.Items))
	for _, it := range e.Items {
		items = append(items, itemView{ChecklistItem: it, Locked: isLocked(e, it)})
	}

	endDate := ""
	if !e.EndDate.IsZero() {
		endDate = e.EndDate.Format("2006-01-02")
	}

	return engagementView{
		Client: e.Client, Authorizer: e.Authorizer, AuthReference: e.AuthReference,
		StartDate: e.StartDate.Format("2006-01-02"), EndDate: endDate,
		Systems: e.Systems, AllowedTests: e.AllowedTests, Notes: e.Notes,
		AllowsActive: e.AllowsActive(), AllowsSourceReview: e.AllowsSourceReview(),
		Phases: e.Phases, Progress: e.Progress(), Items: items,
	}
}
