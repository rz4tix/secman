package middleware

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/rz4tix/secman/internal/api/response"
	"github.com/rz4tix/secman/internal/auth"
)

type contextKey string

const (
	// UserIDKey is the context key for the authenticated user's ID.
	UserIDKey contextKey = "user_id"
	// UsernameKey is the context key for the authenticated user's username.
	UsernameKey contextKey = "username"
	// RoleKey is the context key for the authenticated user's role.
	RoleKey contextKey = "role"
	// SessionIDKey is the context key for the caller's session.
	SessionIDKey contextKey = "session_id"
)

// AuthMiddleware returns middleware that requires a valid access token from the
// Authorization header, belonging to a session that has not been revoked.
func AuthMiddleware(authService *auth.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				response.WriteError(w, http.StatusUnauthorized, "missing authorization header")
				return
			}

			// Expect "Bearer <token>"
			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				response.WriteError(w, http.StatusUnauthorized, "invalid authorization header format")
				return
			}

			identity, err := authService.Authenticate(parts[1])
			if errors.Is(err, auth.ErrInvalidSession) {
				response.WriteError(w, http.StatusUnauthorized, "invalid or expired token")
				return
			}
			if err != nil {
				log.Printf("[Auth] %v", err)
				response.WriteError(w, http.StatusInternalServerError, "failed to verify session")
				return
			}

			// Store user info in context
			ctx := context.WithValue(r.Context(), UserIDKey, identity.UserID)
			ctx = context.WithValue(ctx, UsernameKey, identity.Username)
			ctx = context.WithValue(ctx, RoleKey, string(identity.Role))
			ctx = context.WithValue(ctx, SessionIDKey, identity.SessionID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// AdminMiddleware ensures the authenticated user has admin role.
func AdminMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if GetRole(r) != "admin" {
			response.WriteError(w, http.StatusForbidden, "admin access required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LoggerMiddleware logs incoming HTTP requests.
func LoggerMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		log.Printf("[%s] %s %s", r.Method, r.URL.Path, r.RemoteAddr)
		next.ServeHTTP(w, r)
		log.Printf("[%s] %s completed in %v", r.Method, r.URL.Path, time.Since(start))
	})
}

// GetUserID extracts the user ID from the request context.
func GetUserID(r *http.Request) int64 {
	if id, ok := r.Context().Value(UserIDKey).(int64); ok {
		return id
	}
	return 0
}

// GetUsername extracts the username from the request context.
func GetUsername(r *http.Request) string {
	if name, ok := r.Context().Value(UsernameKey).(string); ok {
		return name
	}
	return ""
}

// GetRole extracts the user role from the request context.
func GetRole(r *http.Request) string {
	if role, ok := r.Context().Value(RoleKey).(string); ok {
		return role
	}
	return ""
}

// GetSessionID extracts the caller's session ID from the request context.
func GetSessionID(r *http.Request) string {
	if id, ok := r.Context().Value(SessionIDKey).(string); ok {
		return id
	}
	return ""
}
