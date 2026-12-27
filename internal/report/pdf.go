package report

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"hefesto/internal/model"
)

// GeneratePDF renderiza el mismo informe HTML a PDF usando un navegador
// Chromium ya instalado en el sistema (Edge o Chrome) en modo headless.
// No agrega ninguna dependencia al binario ni descarga nada: solo ejecuta
// un programa que ya está en la máquina, igual que "Imprimir → Guardar
// como PDF" desde el navegador, pero sin abrir ventanas.
func GeneratePDF(e *model.Engagement) ([]byte, error) {
	html, err := GenerateHTML(e)
	if err != nil {
		return nil, err
	}

	browser, err := findChromiumBrowser()
	if err != nil {
		return nil, err
	}

	dir, err := os.MkdirTemp("", "hefesto-pdf-*")
	if err != nil {
		return nil, fmt.Errorf("no se pudo crear una carpeta temporal: %w", err)
	}
	defer os.RemoveAll(dir)

	htmlPath := filepath.Join(dir, "informe.html")
	pdfPath := filepath.Join(dir, "informe.pdf")
	if err := os.WriteFile(htmlPath, []byte(html), 0o600); err != nil {
		return nil, fmt.Errorf("no se pudo escribir el HTML temporal: %w", err)
	}

	args := []string{
		"--headless",
		"--disable-gpu",
		"--print-to-pdf=" + pdfPath,
		"--no-pdf-header-footer",
		"--disable-extensions",
		"file:///" + filepath.ToSlash(htmlPath),
	}
	cmd := exec.Command(browser, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s no pudo generar el PDF: %w\n%s", filepath.Base(browser), err, out)
	}

	data, err := os.ReadFile(pdfPath)
	if err != nil || len(data) == 0 {
		return nil, fmt.Errorf("%s no generó ningún archivo PDF", filepath.Base(browser))
	}
	return data, nil
}

// findChromiumBrowser busca Edge o Chrome ya instalados. Es lo único que
// usa Hefesto para pasar el informe a PDF; si no encuentra ninguno, avisa
// con una alternativa manual en vez de fallar en silencio.
func findChromiumBrowser() (string, error) {
	for _, name := range chromiumCandidates() {
		if path, err := exec.LookPath(name); err == nil {
			return path, nil
		}
	}
	for _, path := range chromiumKnownPaths() {
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	return "", errors.New(
		"no se encontró Microsoft Edge ni Google Chrome instalados para generar el PDF; " +
			`generá el informe en HTML ("hefesto report -format html") y usá "Imprimir → Guardar como PDF" desde el navegador`)
}

func chromiumCandidates() []string {
	switch runtime.GOOS {
	case "windows":
		return []string{"msedge.exe", "msedge", "chrome.exe", "chrome"}
	case "darwin":
		return []string{"google-chrome", "chromium", "chrome"}
	default:
		return []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"}
	}
}

// chromiumKnownPaths cubre las instalaciones típicas de Windows que no
// quedan en el PATH (exec.LookPath no las encuentra).
func chromiumKnownPaths() []string {
	if runtime.GOOS != "windows" {
		return nil
	}
	var paths []string
	add := func(base, rel string) {
		if base != "" {
			paths = append(paths, filepath.Join(base, rel))
		}
	}
	add(os.Getenv("ProgramFiles"), `Microsoft\Edge\Application\msedge.exe`)
	add(os.Getenv("ProgramFiles(x86)"), `Microsoft\Edge\Application\msedge.exe`)
	add(os.Getenv("ProgramFiles"), `Google\Chrome\Application\chrome.exe`)
	add(os.Getenv("ProgramFiles(x86)"), `Google\Chrome\Application\chrome.exe`)
	add(os.Getenv("LocalAppData"), `Google\Chrome\Application\chrome.exe`)
	return paths
}
