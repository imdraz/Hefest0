package deps

import "net/http"

// Finding es una dependencia con al menos una vulnerabilidad conocida.
type Finding struct {
	Dep   Dependency
	Vulns []Vuln
}

// Report es el resultado completo de revisar un proyecto.
type Report struct {
	Total    int          // dependencias con versión exacta, consultadas
	Skipped  []string     // dependencias que no se pudieron consultar (sin versión exacta)
	Findings []Finding    // las que tienen vulnerabilidades conocidas
	Errors   []string     // errores de red, por dependencia
}

// Check consulta cada dependencia contra OSV, en secuencia (sin
// paralelismo agresivo, igual que el resto de Hefesto).
func Check(deps []Dependency, skipped []string) *Report {
	client := &http.Client{Timeout: timeout}
	r := &Report{Total: len(deps), Skipped: skipped}

	for _, d := range deps {
		vulns, err := queryOSV(client, d)
		if err != nil {
			r.Errors = append(r.Errors, d.Name+"@"+d.Version+": "+err.Error())
			continue
		}
		if len(vulns) > 0 {
			r.Findings = append(r.Findings, Finding{Dep: d, Vulns: vulns})
		}
	}
	return r
}
