// Copyright 2025 Canonical Ltd.
// SPDX-License-Identifier: AGPL-3.0-only

package httpserver

import (
	"fmt"
	"html"
	"net/http"
	"sort"
	"time"

	"github.com/canonical/secure-token-service/internal/cookie"
	"github.com/canonical/secure-token-service/internal/session"
	"go.uber.org/zap"
)

// handleHome displays user session information on the homepage
func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	// Try to get session cookie
	sessCookie, err := r.Cookie(cookie.SessionCookieName)

	// If no session cookie, show login page
	if err != nil || sessCookie.Value == "" {
		renderUnauthenticatedHome(w)
		return
	}

	// Decode session from cookie
	sessionID, err := s.cookieManager.Decode("session_id", sessCookie.Value, s.sessionMaxAge())
	if err != nil {
		s.logger(r.Context()).Error("failed to decode session cookie", zap.Error(err))
		renderUnauthenticatedHome(w)
		return
	}

	// Get session from store
	sess, err := s.sessionStore.Get(r.Context(), sessionID)
	if err != nil || sess == nil {
		s.logger(r.Context()).Error("failed to get session", zap.String("session_id", sessionID), zap.Error(err))
		renderUnauthenticatedHome(w)
		return
	}

	// Fail closed on legacy or malformed sessions so home page matches /auth/me and ExchangeSession.
	if err := sess.ValidateIdentity(); err != nil {
		s.logger(r.Context()).Warn("ignoring session with invalid identity contract on home page", zap.String("session_id", sessionID), zap.Error(err))
		renderUnauthenticatedHome(w)
		return
	}

	// Render authenticated home page with session data
	renderAuthenticatedHome(w, sess)
}

// renderUnauthenticatedHome renders the homepage for unauthenticated users
func renderUnauthenticatedHome(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Secure Token Service</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
        }
        .container {
            background: white;
            border-radius: 16px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            padding: 48px 40px;
            max-width: 480px;
            width: 100%;
            text-align: center;
        }
        h1 {
            color: #1a202c;
            font-size: 28px;
            margin-bottom: 12px;
            font-weight: 700;
        }
        p {
            color: #4a5568;
            font-size: 15px;
            line-height: 1.6;
            margin-bottom: 28px;
        }
        .provider-buttons {
            display: flex;
            flex-direction: column;
            gap: 14px;
            margin-bottom: 24px;
        }
        .btn {
            display: flex;
            align-items: center;
            justify-content: flex-start;
            padding: 14px 20px;
            border-radius: 10px;
            text-decoration: none;
            color: white;
            font-weight: 600;
            font-size: 15px;
            transition: transform 0.15s ease, box-shadow 0.15s ease;
            text-align: left;
            border: 2px solid transparent;
        }
        .btn:hover {
            transform: translateY(-2px);
        }
        .btn:focus-visible {
            outline: 3px solid #1a202c;
            outline-offset: 2px;
        }
        .btn-icon {
            font-size: 24px;
            margin-right: 14px;
            display: flex;
            align-items: center;
            justify-content: center;
            width: 32px;
            flex-shrink: 0;
        }
        .btn-details {
            display: flex;
            flex-direction: column;
        }
        .btn-title {
            font-weight: 600;
            font-size: 15px;
            line-height: 1.3;
        }
        .btn-subtitle {
            font-weight: 400;
            font-size: 12px;
            opacity: 0.9;
            line-height: 1.3;
        }
        .btn-oidc {
            background: linear-gradient(135deg, #4f46e5 0%, #7c3aed 100%);
            box-shadow: 0 4px 14px rgba(79, 70, 229, 0.35);
        }
        .btn-oidc:hover {
            box-shadow: 0 6px 20px rgba(79, 70, 229, 0.5);
        }
        .btn-openid {
            background: linear-gradient(135deg, #c7380b 0%, #77216F 100%);
            box-shadow: 0 4px 14px rgba(199, 56, 11, 0.35);
        }
        .btn-openid:hover {
            box-shadow: 0 6px 20px rgba(199, 56, 11, 0.5);
        }
        .default-provider {
            border-top: 1px solid #e2e8f0;
            padding-top: 18px;
            margin-top: 8px;
        }
        .default-link {
            color: #718096;
            font-size: 13px;
            text-decoration: none;
            transition: color 0.15s ease;
        }
        .default-link:hover {
            color: #1a202c;
            text-decoration: underline;
        }
        .icon {
            font-size: 56px;
            margin-bottom: 20px;
        }
    </style>
</head>
<body>
    <main class="container">
        <div class="icon" aria-hidden="true">🔐</div>
        <h1>Secure Token Service</h1>
        <p>Welcome! Select an authentication provider below to sign in and test authentication locally.</p>
        <div class="provider-buttons">
            <a href="/auth/login?provider=oidc" class="btn btn-oidc" id="login-oidc">
                <span class="btn-icon" aria-hidden="true">🌐</span>
                <span class="btn-details">
                    <span class="btn-title">Log In with OIDC</span>
                    <span class="btn-subtitle">Standard OpenID Connect Provider</span>
                </span>
            </a>
            <a href="/auth/login?provider=openid" class="btn btn-openid" id="login-openid">
                <span class="btn-icon" aria-hidden="true">🟠</span>
                <span class="btn-details">
                    <span class="btn-title">Log In with Ubuntu One</span>
                    <span class="btn-subtitle">Ubuntu One (OpenID 2.0)</span>
                </span>
            </a>
        </div>
        <div class="default-provider">
            <a href="/auth/login" class="default-link">Default Provider (/auth/login)</a>
        </div>
    </main>
</body>
</html>`
	w.Write([]byte(html))
}

// renderAuthenticatedHome renders the homepage for authenticated users with session data
func renderAuthenticatedHome(w http.ResponseWriter, sess *session.Session) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	// Mask tokens for security (show first 4 and last 4 chars for long tokens)
	maskToken := func(token string) string {
		if token == "" {
			return "N/A"
		}
		if len(token) <= 12 {
			return "***"
		}
		return token[:4] + "..." + token[len(token)-4:]
	}

	accessToken := maskToken(sess.AccessToken)
	idToken := maskToken(sess.IDToken)
	refreshToken := "N/A"
	if sess.RefreshToken != "" {
		refreshToken = maskToken(sess.RefreshToken)
	}

	provider := sess.Provider
	if provider == "" {
		provider = "oidc"
	}
	providerDisplayName := getProviderDisplayName(provider)

	var claimsSection string
	if len(sess.Claims) > 0 {
		var claimItems string
		keys := make([]string, 0, len(sess.Claims))
		for k := range sess.Claims {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			valStr := fmt.Sprintf("%v", sess.Claims[k])
			claimItems += fmt.Sprintf(`
                <div class="info-item">
                    <div class="label">%s</div>
                    <div class="value">%s</div>
                </div>`, html.EscapeString(k), html.EscapeString(valStr))
		}

		claimsSection = fmt.Sprintf(`
        <div class="card">
            <h2 style="color: #333; font-size: 24px; margin-bottom: 24px;">📋 Normalized Claims</h2>
            <div class="info-grid">
                %s
            </div>
        </div>`, claimItems)
	}

	html := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Session Info - Secure Token Service</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
            min-height: 100vh;
            padding: 40px 20px;
        }
        .container {
            max-width: 800px;
            margin: 0 auto;
        }
        .card {
            background: white;
            border-radius: 16px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            padding: 40px;
            margin-bottom: 24px;
        }
        h1 {
            color: #333;
            font-size: 32px;
            margin-bottom: 8px;
            font-weight: 700;
        }
        .subtitle {
            color: #888;
            font-size: 14px;
            margin-bottom: 32px;
        }
        .info-grid {
            display: grid;
            gap: 24px;
        }
        .info-item {
            border-bottom: 1px solid #f0f0f0;
            padding-bottom: 16px;
        }
        .info-item:last-child {
            border-bottom: none;
            padding-bottom: 0;
        }
        .label {
            font-size: 12px;
            color: #888;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 8px;
            font-weight: 600;
        }
        .value {
            font-size: 16px;
            color: #333;
            font-family: 'Monaco', 'Courier New', monospace;
            word-break: break-all;
        }
        .status {
            display: inline-block;
            padding: 6px 12px;
            border-radius: 20px;
            font-size: 14px;
            font-weight: 600;
        }
        .status.active {
            background: #d4edda;
            color: #155724;
        }
        .status.expired {
            background: #f8d7da;
            color: #721c24;
        }
        .provider-badge {
            display: inline-block;
            padding: 6px 14px;
            border-radius: 20px;
            font-size: 13px;
            font-weight: 600;
            color: white;
        }
        .provider-openid {
            background: linear-gradient(135deg, #c7380b 0%%, #77216F 100%%);
        }
        .provider-oidc {
            background: linear-gradient(135deg, #4f46e5 0%%, #7c3aed 100%%);
        }
        .switch-actions {
            display: flex;
            gap: 12px;
            flex-wrap: wrap;
            margin-top: 8px;
        }
        .switch-link {
            display: inline-block;
            padding: 10px 18px;
            border-radius: 8px;
            text-decoration: none;
            color: white;
            font-weight: 600;
            font-size: 13px;
            transition: transform 0.15s ease, box-shadow 0.15s ease;
        }
        .switch-link:hover {
            transform: translateY(-2px);
        }
        .switch-oidc {
            background: linear-gradient(135deg, #4f46e5 0%%, #7c3aed 100%%);
            box-shadow: 0 4px 12px rgba(79, 70, 229, 0.3);
        }
        .switch-openid {
            background: linear-gradient(135deg, #c7380b 0%%, #77216F 100%%);
            box-shadow: 0 4px 12px rgba(199, 56, 11, 0.3);
        }
        .btn {
            display: inline-block;
            background: #dc3545;
            color: white;
            padding: 12px 32px;
            border-radius: 8px;
            text-decoration: none;
            font-weight: 600;
            font-size: 14px;
            transition: transform 0.2s, box-shadow 0.2s;
            border: none;
            cursor: pointer;
            box-shadow: 0 4px 12px rgba(220, 53, 69, 0.3);
        }
        .btn:hover {
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(220, 53, 69, 0.5);
            background: #c82333;
        }
        .logout-form {
            text-align: center;
            margin-top: 24px;
        }
        .icon {
            font-size: 48px;
            margin-bottom: 16px;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="card">
            <div class="icon">👤</div>
            <h1>Session Information</h1>
            <p class="subtitle">Authenticated as %s</p>
            
            <div class="info-grid">
                <div class="info-item">
                    <div class="label">User ID</div>
                    <div class="value">%s</div>
                </div>
                <div class="info-item">
                    <div class="label">Authentication Provider</div>
                    <div class="value">
                        <span class="provider-badge provider-%s">%s</span>
                    </div>
                </div>
                <div class="info-item">
                    <div class="label">Session ID</div>
                    <div class="value">%s</div>
                </div>
                <div class="info-item">
                    <div class="label">Session Status</div>
                    <div class="value">
                        <span class="status %s">%s</span>
                    </div>
                </div>
                <div class="info-item">
                    <div class="label">Expires At</div>
                    <div class="value">%s</div>
                </div>
                <div class="info-item">
                    <div class="label">Created At</div>
                    <div class="value">%s</div>
                </div>
            </div>
        </div>

        %s

        <div class="card">
            <h2 style="color: #333; font-size: 24px; margin-bottom: 24px;">🔑 Tokens</h2>
            <div class="info-grid">
                <div class="info-item">
                    <div class="label">Access Token</div>
                    <div class="value">%s</div>
                </div>
                <div class="info-item">
                    <div class="label">ID Token</div>
                    <div class="value">%s</div>
                </div>
                <div class="info-item">
                    <div class="label">Refresh Token</div>
                    <div class="value">%s</div>
                </div>
            </div>
        </div>

        <div class="card">
            <h2 style="color: #333; font-size: 20px; margin-bottom: 12px;">🔄 Switch / Test Provider</h2>
            <p style="color: #666; font-size: 14px; margin-bottom: 16px;">Initiate a new authentication session with a different provider:</p>
            <div class="switch-actions">
                <a href="/auth/login?provider=oidc" class="switch-link switch-oidc">Log In with OIDC</a>
                <a href="/auth/login?provider=openid" class="switch-link switch-openid">Log In with Ubuntu One</a>
            </div>
        </div>

        <form method="POST" action="/auth/logout" class="logout-form">
            <button type="submit" class="btn">Logout</button>
        </form>
    </div>
</body>
</html>`,
		html.EscapeString(sess.UserID),
		html.EscapeString(sess.UserID),
		html.EscapeString(provider),
		html.EscapeString(providerDisplayName),
		html.EscapeString(sess.SessionID),
		getStatusClass(sess.ExpiresAt),
		getStatusText(sess.ExpiresAt),
		sess.ExpiresAt.Format("2006-01-02 15:04:05 MST"),
		sess.CreatedAt.Format("2006-01-02 15:04:05 MST"),
		claimsSection,
		accessToken,
		idToken,
		refreshToken,
	)

	w.Write([]byte(html))
}

// getStatusClass returns CSS class for session status
func getStatusClass(expiresAt time.Time) string {
	if time.Now().Before(expiresAt) {
		return "active"
	}
	return "expired"
}

// getStatusText returns text for session status
func getStatusText(expiresAt time.Time) string {
	if time.Now().Before(expiresAt) {
		return "Active"
	}
	return "Expired"
}

// getProviderDisplayName returns a formatted name for display
func getProviderDisplayName(provider string) string {
	switch provider {
	case "openid":
		return "Ubuntu One (OpenID 2.0)"
	case "oidc":
		return "OpenID Connect (OIDC)"
	default:
		if provider != "" {
			return provider
		}
		return "OIDC"
	}
}
