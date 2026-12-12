// Package api embeds the OpenAPI 3.1 contract, the source of truth for the
// web, phone and tablet clients.
package api

import _ "embed"

//go:embed openapi.yaml
var OpenAPI []byte
