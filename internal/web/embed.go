package web

import "embed"

//go:embed static/assets
var assetsFS embed.FS

//go:embed static/index.html
var indexTemplate []byte
