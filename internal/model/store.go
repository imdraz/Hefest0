package model

import (
	"encoding/json"
	"fmt"
	"os"
)

// Load lee un Engagement desde un archivo JSON.
func Load(path string) (*Engagement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("no se pudo leer %s: %w", path, err)
	}
	var e Engagement
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("el archivo %s no tiene un formato válido: %w", path, err)
	}
	return &e, nil
}

// Save escribe el Engagement en un archivo JSON legible.
func Save(path string, e *Engagement) error {
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return fmt.Errorf("no se pudo serializar el registro: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("no se pudo escribir %s: %w", path, err)
	}
	return nil
}

// Exists indica si ya existe un registro en esa ruta.
func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
