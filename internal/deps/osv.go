package deps

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const (
	osvQueryURL = "https://api.osv.dev/v1/query"
	userAgent   = "hefesto/0.1 (chequeo de dependencias contra OSV)"
	timeout     = 10 * time.Second
)

// Vuln es una vulnerabilidad conocida, tal como la devuelve OSV.
type Vuln struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Aliases  []string `json:"aliases"` // suele incluir el CVE, p.ej. "CVE-2023-1234"
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
}

type osvQuery struct {
	Version string `json:"version"`
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
}

type osvResponse struct {
	Vulns []Vuln `json:"vulns"`
}

// queryOSV consulta una única dependencia. Nunca envía código ni datos del
// cliente: solo el nombre del paquete, su versión y su ecosistema.
func queryOSV(client *http.Client, dep Dependency) ([]Vuln, error) {
	q := osvQuery{Version: dep.Version}
	q.Package.Name = dep.Name
	q.Package.Ecosystem = dep.Ecosystem

	body, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest(http.MethodPost, osvQueryURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV respondió %d", resp.StatusCode)
	}

	var out osvResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.Vulns, nil
}
