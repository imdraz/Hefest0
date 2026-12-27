package model

import "fmt"

// ParseTestKind valida que s sea uno de los tipos de prueba conocidos.
func ParseTestKind(s string) (TestKind, error) {
	switch TestKind(s) {
	case TestPassive, TestSourceReview, TestActive:
		return TestKind(s), nil
	default:
		return "", fmt.Errorf("tipo de prueba desconocido: %q (usar passive, source_review o active)", s)
	}
}

func containsTestKind(ks []TestKind, k TestKind) bool {
	for _, x := range ks {
		if x == k {
			return true
		}
	}
	return false
}

// EditScope aplica una edición al alcance ya registrado: agregar/sacar un
// sistema, o autorizar/retirar un tipo de prueba. Devuelve un mensaje de
// confirmación en caso de éxito; no guarda en disco, eso queda a cargo de
// quien llama. La comparten tanto la CLI (comando "edit") como la
// interfaz web, para no duplicar esta lógica de control de alcance.
func (e *Engagement) EditScope(action, value string) (string, error) {
	switch action {
	case "add-system":
		sys := NormalizeSystem(value)
		if sys == "" {
			return "", fmt.Errorf("sistema vacío tras normalizar %q", value)
		}
		if e.HasSystem(sys) {
			return "", fmt.Errorf("%q ya está en el alcance", sys)
		}
		e.Systems = append(e.Systems, sys)
		return fmt.Sprintf("Agregado %q al alcance.", sys), nil

	case "remove-system":
		sys := NormalizeSystem(value)
		idx := -1
		for i, s := range e.Systems {
			if NormalizeSystem(s) == sys {
				idx = i
				break
			}
		}
		if idx == -1 {
			return "", fmt.Errorf("%q no está en el alcance", sys)
		}
		e.Systems = append(e.Systems[:idx], e.Systems[idx+1:]...)
		return fmt.Sprintf("Sacado %q del alcance.", sys), nil

	case "allow", "deny":
		kind, err := ParseTestKind(value)
		if err != nil {
			return "", err
		}
		if action == "allow" {
			if containsTestKind(e.AllowedTests, kind) {
				return "", fmt.Errorf("%q ya está autorizado", kind)
			}
			e.AllowedTests = append(e.AllowedTests, kind)
			return fmt.Sprintf("Autorizado: %s.", kind), nil
		}
		idx := -1
		for i, k := range e.AllowedTests {
			if k == kind {
				idx = i
				break
			}
		}
		if idx == -1 {
			return "", fmt.Errorf("%q no estaba autorizado", kind)
		}
		e.AllowedTests = append(e.AllowedTests[:idx], e.AllowedTests[idx+1:]...)
		return fmt.Sprintf("Ya no autorizado: %s. Los ítems de ese tipo que estuvieran pendientes quedan bloqueados de nuevo.", kind), nil

	default:
		return "", fmt.Errorf("acción desconocida: %s (usar add-system, remove-system, allow o deny)", action)
	}
}
