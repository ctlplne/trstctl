// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
)

const defaultProblemLocale = "en-US"

type problemLocaleWriter struct {
	http.ResponseWriter
	locale string
}

func localizedProblemWriter(w http.ResponseWriter, r *http.Request) http.ResponseWriter {
	return &problemLocaleWriter{
		ResponseWriter: w,
		locale:         negotiateProblemLocale(r.Header.Get("Accept-Language")),
	}
}

func (w *problemLocaleWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type localizedProblem interface {
	problemLocale() string
}

func (w *problemLocaleWriter) problemLocale() string { return w.locale }

func problemLocaleFromWriter(w http.ResponseWriter) string {
	if localized, ok := w.(localizedProblem); ok && localized.problemLocale() != "" {
		return localized.problemLocale()
	}
	return defaultProblemLocale
}

func negotiateProblemLocale(acceptLanguage string) string {
	bestLocale := defaultProblemLocale
	bestQuality := -1.0
	for _, raw := range strings.Split(acceptLanguage, ",") {
		tag, quality := parseAcceptLanguageRange(raw)
		if tag == "" || quality <= 0 {
			continue
		}
		locale := problemLocaleForLanguageTag(tag)
		if locale == "" || quality <= bestQuality {
			continue
		}
		bestLocale = locale
		bestQuality = quality
	}
	return bestLocale
}

func problemLocaleForLanguageTag(tag string) string {
	switch strings.ToLower(tag) {
	case "en", "en-us":
		return "en-US"
	case "es", "es-es":
		return "es-ES"
	}
	lang, _, _ := strings.Cut(tag, "-")
	switch strings.ToLower(lang) {
	case "en":
		return "en-US"
	case "es":
		return "es-ES"
	default:
		return ""
	}
}

type problemCatalogEntry struct {
	code    string
	details map[string]string
}

var problemCatalog = map[string]problemCatalogEntry{
	"password change required": {
		code: "problem.auth.password_change_required",
		details: map[string]string{
			"en-US": "password change required",
			"es-ES": "se requiere cambiar la contrasena",
		},
	},
	"missing or invalid tenant": {
		code: "problem.auth.missing_or_invalid_tenant",
		details: map[string]string{
			"en-US": "Sign in to the console or send an API token for your organization using Authorization: Bearer <token>.",
			"es-ES": "Inicia sesión en la consola o envía un token de API de tu organización con Authorization: Bearer <token>.",
		},
	},
	"no such resource": {
		code: "problem.resource.not_found",
		details: map[string]string{
			"en-US": "This API path is unavailable. Check the HTTP method and path in /api/v1/openapi.json.",
			"es-ES": "Esta ruta de la API no está disponible. Comprueba el método HTTP y la ruta en /api/v1/openapi.json.",
		},
	},
	"resource not found": {
		code: "problem.resource.not_found",
		details: map[string]string{
			"en-US": "resource not found",
			"es-ES": "recurso no encontrado",
		},
	},
	"internal error": {
		code: "problem.internal.error",
		details: map[string]string{
			"en-US": "internal error",
			"es-ES": "error interno",
		},
	},
	"failed to encode response": {
		code: "problem.internal.encode_response",
		details: map[string]string{
			"en-US": "failed to encode response",
			"es-ES": "no se pudo codificar la respuesta",
		},
	},
	"rate limit exceeded for this tenant": {
		code: "problem.rate_limit.tenant_exceeded",
		details: map[string]string{
			"en-US": "rate limit exceeded for this tenant",
			"es-ES": "limite de tasa excedido para este tenant",
		},
	},
	"Idempotency-Key header is required for mutations": {
		code: "problem.mutation.idempotency_key_required",
		details: map[string]string{
			"en-US": "Idempotency-Key header is required for mutations",
			"es-ES": "el encabezado Idempotency-Key es obligatorio para mutaciones",
		},
	},
	"missing or invalid CSRF token": {
		code: "problem.auth.missing_or_invalid_csrf",
		details: map[string]string{
			"en-US": "missing or invalid CSRF token",
			"es-ES": "token CSRF faltante o no valido",
		},
	},
	"no tenant for this user": {
		code: "problem.auth.no_tenant_for_user",
		details: map[string]string{
			"en-US": "no tenant for this user",
			"es-ES": "sin tenant para este usuario",
		},
	},
}

// Tag only denials from the authenticated route guard. Resource-specific, hidden
// and Vault-compatible errors keep their existing disclosure rules.
func deniedRoutePermission(perm authz.Permission) *problem.Problem {
	p := problem.New(http.StatusForbidden, "forbidden: requires "+string(perm))
	if authz.IsComputed(perm) {
		return p.WithExtension("code", "problem.auth.scoped_access_required")
	}
	p = p.WithExtension("code", "problem.auth.permission_required").WithExtension("required_permission", string(perm))
	// What a person needs to know: what the refused right does and the role to ask for.
	summary, _, _ := strings.Cut(authz.Describe(perm), ";")
	if summary == "" {
		return p
	}
	return p.WithExtension("permission_summary", summary).WithExtension("suggested_role", suggestedRole(perm))
}

// askableRoles are the built-in roles that people are given, the narrowest first.
var askableRoles = []string{"viewer", "ra-officer", "secrets-reader", "secrets-developer", "auditor", "operator", "admin"}

// suggestedRole names the narrowest built-in role for people that allows perm.
func suggestedRole(perm authz.Permission) string {
	roles := authz.BuiltinRoles()
	for _, name := range askableRoles {
		if roles[name].Allows(perm) {
			return name
		}
	}
	return "admin"
}

func localizeProblemResponse(w http.ResponseWriter, p *problem.Problem) bool {
	if p == nil {
		return false
	}
	if p.Status == http.StatusForbidden {
		switch p.Extensions["code"] {
		case "problem.auth.permission_required":
			perm, ok := p.Extensions["required_permission"].(string)
			if !ok || perm == "" {
				return false
			}
			if problemLocaleFromWriter(w) == "es-ES" {
				p.Detail = "Esta operación requiere " + perm + " para este recurso. Pide a tu administrador que revise el rol de tu cuenta o los permisos del token."
			} else {
				p.Detail = "forbidden: requires " + perm + " for this resource. Ask your administrator to review your account role or API token scopes."
			}
			return true
		case "problem.auth.scoped_access_required":
			if problemLocaleFromWriter(w) == "es-ES" {
				p.Detail = "Tu cuenta no tiene acceso a esta operación para este recurso. Pide a tu administrador que revise los permisos asignados para esta tarea."
			} else {
				p.Detail = "Your account lacks access to this operation for the selected resource. Ask your administrator to review the permissions assigned for this task."
			}
			return true
		}
	}
	entry, ok := problemCatalog[p.Detail]
	if !ok {
		return false
	}
	if p.Extensions == nil {
		p.Extensions = make(map[string]any, 1)
	}
	if _, exists := p.Extensions["code"]; !exists {
		p.Extensions["code"] = entry.code
	}
	locale := problemLocaleFromWriter(w)
	if detail := entry.details[locale]; detail != "" {
		p.Detail = detail
		return true
	}
	if detail := entry.details[defaultProblemLocale]; detail != "" {
		p.Detail = detail
		return true
	}
	return false
}

func addVaryHeader(h http.Header, value string) {
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), value) {
				return
			}
		}
	}
	h.Add("Vary", value)
}
