// Package deps extrae las dependencias declaradas de un proyecto
// (package.json, requirements.txt, go.mod) y las compara contra OSV
// (osv.dev), una base de vulnerabilidades pública y gratuita. Es la
// versión automatizada del ítem P3-4 del checklist. Solo lee archivos
// locales y envía nombre+versión de cada paquete a esa API pública —
// nunca código fuente ni datos del cliente — así que, a diferencia del
// resto de la herramienta, sí sale tráfico a internet; eso se avisa en el
// comando de la CLI.
package deps

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Dependency es un paquete con una versión exacta, lista para consultar.
type Dependency struct {
	Ecosystem string // "npm", "PyPI", "Go"
	Name      string
	Version   string
	Source    string // archivo donde se encontró
}

// ParseProject busca manifiestos conocidos en dir y devuelve las
// dependencias con versión exacta que pudo extraer. No es un error que
// falte alguno de los manifiestos: solo se usan los que existen.
func ParseProject(dir string) ([]Dependency, []string, error) {
	var deps []Dependency
	var skipped []string

	if path := filepath.Join(dir, "package.json"); fileExists(path) {
		d, s, err := parsePackageJSON(path)
		if err != nil {
			return nil, nil, fmt.Errorf("leyendo %s: %w", path, err)
		}
		deps = append(deps, d...)
		skipped = append(skipped, s...)
	}

	if path := filepath.Join(dir, "requirements.txt"); fileExists(path) {
		d, s, err := parseRequirementsTxt(path)
		if err != nil {
			return nil, nil, fmt.Errorf("leyendo %s: %w", path, err)
		}
		deps = append(deps, d...)
		skipped = append(skipped, s...)
	}

	if path := filepath.Join(dir, "go.mod"); fileExists(path) {
		d, err := parseGoMod(dir)
		if err != nil {
			return nil, nil, fmt.Errorf("leyendo módulos de Go en %s: %w", dir, err)
		}
		deps = append(deps, d...)
	}

	if len(deps) == 0 && len(skipped) == 0 {
		return nil, nil, fmt.Errorf("no se encontró package.json, requirements.txt ni go.mod en %s", dir)
	}
	return deps, skipped, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// --- package.json (npm) ---

type packageJSON struct {
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func parsePackageJSON(path string) ([]Dependency, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var pkg packageJSON
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, nil, err
	}

	var deps []Dependency
	var skipped []string
	add := func(name, version string) {
		v := cleanNpmVersion(version)
		if v == "" {
			skipped = append(skipped, fmt.Sprintf("%s@%s (package.json: versión no exacta)", name, version))
			return
		}
		deps = append(deps, Dependency{Ecosystem: "npm", Name: name, Version: v, Source: "package.json"})
	}
	for name, v := range pkg.Dependencies {
		add(name, v)
	}
	for name, v := range pkg.DevDependencies {
		add(name, v)
	}
	return deps, skipped, nil
}

// cleanNpmVersion devuelve una versión exacta o "" si no la hay (rangos,
// "latest", "workspace:*", URLs de git, etc. no se pueden consultar).
func cleanNpmVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "^")
	v = strings.TrimPrefix(v, "~")
	v = strings.TrimPrefix(v, "=")
	if v == "" || v == "*" || v == "latest" {
		return ""
	}
	if strings.ContainsAny(v, "<>| ") {
		return "" // rango complejo, no una versión exacta
	}
	if strings.HasPrefix(v, "git") || strings.HasPrefix(v, "http") ||
		strings.HasPrefix(v, "file:") || strings.HasPrefix(v, "workspace:") ||
		strings.HasPrefix(v, "link:") {
		return ""
	}
	return v
}

// --- requirements.txt (PyPI) ---

func parseRequirementsTxt(path string) ([]Dependency, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	var deps []Dependency
	var skipped []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		// Cortar marcadores de entorno ("; python_version >= ...") y comentarios al final.
		if idx := strings.IndexAny(line, ";#"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
		if !strings.Contains(line, "==") {
			skipped = append(skipped, line+" (requirements.txt: sin versión exacta con ==)")
			continue
		}
		parts := strings.SplitN(line, "==", 2)
		name := strings.TrimSpace(parts[0])
		version := strings.TrimSpace(parts[1])
		if name == "" || version == "" {
			continue
		}
		deps = append(deps, Dependency{Ecosystem: "PyPI", Name: name, Version: version, Source: "requirements.txt"})
	}
	return deps, skipped, scanner.Err()
}

// --- go.mod (Go) ---

// parseGoMod usa el propio toolchain de Go ("go list -m -json all") para
// obtener el grafo de módulos ya resuelto (con replace y versiones
// mínimas aplicadas), en vez de parsear go.mod a mano.
func parseGoMod(dir string) ([]Dependency, error) {
	cmd := exec.Command("go", "list", "-m", "-json", "all")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("no se pudo correr 'go list -m -json all' (¿está Go instalado y el módulo compila?): %w", err)
	}

	type goModule struct {
		Path    string `json:"Path"`
		Version string `json:"Version"`
		Main    bool   `json:"Main"`
	}

	var deps []Dependency
	dec := json.NewDecoder(strings.NewReader(string(out)))
	for dec.More() {
		var m goModule
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("no se pudo interpretar la salida de 'go list': %w", err)
		}
		if m.Main || m.Version == "" {
			continue // el propio módulo, o uno sin versión resuelta (p.ej. reemplazado por una ruta local)
		}
		deps = append(deps, Dependency{Ecosystem: "Go", Name: m.Path, Version: m.Version, Source: "go.mod"})
	}
	return deps, nil
}
