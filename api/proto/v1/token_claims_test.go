// Copyright 2026 Canonical Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package stsv1

import (
	"encoding/json"
	"reflect"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
)

func TestTokenClaims_ToMapClaimsAndProtojsonRoundTrip(t *testing.T) {
	in := &TokenClaims{
		Iss:      "https://sts.example.com",
		Sub:      "a1b2c3d4-e5f6-4789-abcd-ef1234567890",
		Aud:      "internal-services",
		Iat:      1700000000,
		Exp:      1700003600,
		Email:    "alice@canonical.com",
		Name:     "Alice Smith",
		TenantId: "canonical",
		Groups:   []string{"admins", "  platform  ", ""},
		U1SsoId:  "Xb6LTdm",
	}

	m := in.ToMapClaims()
	if m["iat"] != int64(1700000000) || m["exp"] != int64(1700003600) {
		t.Fatalf("expected numeric int64 iat/exp, got iat=%T(%v) exp=%T(%v)", m["iat"], m["iat"], m["exp"], m["exp"])
	}
	wantGroups := []string{"admins", "platform"}
	if !reflect.DeepEqual(m["groups"], wantGroups) {
		t.Fatalf("groups = %#v, want %#v", m["groups"], wantGroups)
	}
	for _, omitted := range []string{"client_id", "scope"} {
		if _, exists := m[omitted]; exists {
			t.Errorf("expected unset %q to be omitted, got %v", omitted, m[omitted])
		}
	}

	// Simulate future additive claims alongside standard numeric RFC 7519 iat/exp
	// to verify forward-compatible decoding with DiscardUnknown: true.
	m["future_claim"] = "forward-compat"
	rawJSON, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var decoded TokenClaims
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("protojson.Unmarshal failed on JWT JSON %s: %v", string(rawJSON), err)
	}
	if decoded.Sub != in.Sub || decoded.Email != in.Email || decoded.Name != in.Name ||
		decoded.TenantId != in.TenantId || decoded.U1SsoId != in.U1SsoId ||
		decoded.Iat != in.Iat || decoded.Exp != in.Exp || !reflect.DeepEqual(decoded.Groups, wantGroups) {
		t.Fatalf("protojson round-trip mismatch: got %+v", &decoded)
	}
}

func TestTokenClaims_OmitsUnsetFields(t *testing.T) {
	if empty := TokenClaimsFromMap(nil).ToMapClaims(); len(empty) != 0 {
		t.Fatalf("expected empty map for nil input, got %#v", empty)
	}
	// Sparse claims map: omits unset fields and strips unmapped legacy keys.
	c := TokenClaimsFromMap(map[string]interface{}{
		"email":        "u1@canonical.com",
		"u1_sso_id":    "Xb6LTdm",
		"nickname":     "ignored-nick",
		"idp_provider": "ignored-provider",
		"groups":       []interface{}{"  ", 42},
		"claimed_id":   "https://login.ubuntu.com/+id/Xb6LTdm",
	})

	m := c.ToMapClaims()
	for _, omitted := range []string{"sub", "tenant", "tenant_id", "groups", "claimed_id", "name", "client_id", "scope", "nickname", "idp_provider"} {
		if _, exists := m[omitted]; exists {
			t.Errorf("expected %q to be omitted, got %v", omitted, m[omitted])
		}
	}
	if m["email"] != "u1@canonical.com" || m["u1_sso_id"] != "Xb6LTdm" {
		t.Fatalf("unexpected map claims: %#v", m)
	}
}

func TestTokenClaims_ScopeNormalizationAndRoundTrip(t *testing.T) {
	tests := []struct {
		name      string
		raw       map[string]interface{}
		wantScope string
	}{
		{
			name:      "space-delimited scope string",
			raw:       map[string]interface{}{"client_id": "svc-1", "scope": "  read write  "},
			wantScope: "read write",
		},
		{
			name:      "scope string slice",
			raw:       map[string]interface{}{"client_id": "svc-1", "scope": []interface{}{"read", " write ", ""}},
			wantScope: "read write",
		},
		{
			name:      "hydra scp array fallback",
			raw:       map[string]interface{}{"client_id": "svc-1", "scp": []interface{}{"offline", "api:read"}},
			wantScope: "offline api:read",
		},
		{
			name:      "scope takes precedence over scp",
			raw:       map[string]interface{}{"client_id": "svc-1", "scope": "admin", "scp": []string{"ignored"}},
			wantScope: "admin",
		},
		{
			name:      "empty or absent scope omitted",
			raw:       map[string]interface{}{"client_id": "svc-1", "scope": "   "},
			wantScope: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			claims := TokenClaimsFromMap(tc.raw)
			if claims.Scope != tc.wantScope {
				t.Fatalf("Scope = %q, want %q", claims.Scope, tc.wantScope)
			}
			m := claims.ToMapClaims()
			if tc.wantScope == "" {
				if _, exists := m["scope"]; exists {
					t.Fatalf("expected scope to be omitted, got %v", m["scope"])
				}
				return
			}
			if m["scope"] != tc.wantScope {
				t.Fatalf("ToMapClaims[scope] = %v, want %q", m["scope"], tc.wantScope)
			}
			rawJSON, err := json.Marshal(m)
			if err != nil {
				t.Fatalf("json.Marshal failed: %v", err)
			}
			var decoded TokenClaims
			if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(rawJSON, &decoded); err != nil {
				t.Fatalf("protojson.Unmarshal failed: %v", err)
			}
			if decoded.Scope != tc.wantScope {
				t.Fatalf("decoded.Scope = %q, want %q", decoded.Scope, tc.wantScope)
			}
		})
	}
}
