// Copyright 2026 Canonical Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package stsv1

import "strings"

// ToMapClaims converts TokenClaims into a map suitable for JWT signing,
// omitting any unset string, timestamp, or slice fields and preserving
// RFC 7519 snake_case claim names with numeric int64 timestamps.
func (c *TokenClaims) ToMapClaims() map[string]interface{} {
	m := make(map[string]interface{})
	if c == nil {
		return m
	}
	setString := func(key, val string) {
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			m[key] = trimmed
		}
	}

	setString("iss", c.Iss)
	setString("sub", c.Sub)
	setString("aud", c.Aud)
	if c.Iat > 0 {
		m["iat"] = c.Iat
	}
	if c.Exp > 0 {
		m["exp"] = c.Exp
	}

	setString("email", c.Email)
	setString("name", c.Name)
	setString("tenant", c.Tenant)
	if len(c.Groups) > 0 {
		groups := make([]string, 0, len(c.Groups))
		for _, g := range c.Groups {
			if trimmed := strings.TrimSpace(g); trimmed != "" {
				groups = append(groups, trimmed)
			}
		}
		if len(groups) > 0 {
			m["groups"] = groups
		}
	}
	setString("u1_sso_id", c.U1SsoId)
	setString("client_id", c.ClientId)

	return m
}

// TokenClaimsFromMap builds a normalized TokenClaims message from a claims map
// (such as Session.Claims), trimming string values and ignoring unknown or
// malformed fields.
func TokenClaimsFromMap(raw map[string]interface{}) *TokenClaims {
	c := &TokenClaims{}
	if raw == nil {
		return c
	}

	getStr := func(key string) string {
		val, ok := raw[key].(string)
		if !ok {
			return ""
		}
		return strings.TrimSpace(val)
	}

	c.Iss = getStr("iss")
	c.Sub = getStr("sub")
	c.Aud = getStr("aud")
	c.Email = getStr("email")
	c.Name = getStr("name")
	c.Tenant = getStr("tenant")
	c.Groups = extractStringSlice(raw["groups"])
	c.U1SsoId = getStr("u1_sso_id")
	c.ClientId = getStr("client_id")

	return c
}

func extractStringSlice(raw interface{}) []string {
	switch v := raw.(type) {
	case []string:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	default:
		return nil
	}
}
