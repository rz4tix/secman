package handlers

import (
	"errors"
	"log"
	"math"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/rz4tix/secman/internal/api/middleware"
	"github.com/rz4tix/secman/internal/api/response"
	"github.com/rz4tix/secman/internal/auth"
)

const (
	refreshCookie     = "secman_refresh"
	refreshCookiePath = "/api/v1/auth"
)

// AuthHandler handles authentication endpoints.
type AuthHandler struct {
	service      *auth.Service
	throttle     *middleware.LoginThrottle
	cookieSecure bool
	refreshTTL   time.Duration
}

// NewAuthHandler creates a new AuthHandler.
func NewAuthHandler(service *auth.Service, cookieSecure bool, refreshTTL time.Duration) *AuthHandler {
	return &AuthHandler{
		service:      service,
		throttle:     middleware.NewLoginThrottle(),
		cookieSecure: cookieSecure,
		refreshTTL:   refreshTTL,
	}
}

// The refresh token lives in a cookie that scripts cannot read and that the
// browser does not send with requests started by other sites.
func (h *AuthHandler) setRefreshCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookie,
		Value:    value,
		Path:     refreshCookiePath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
}

// Cookie-authenticated endpoints also require a custom header. A page on another
// origin (including another port on the same host) cannot add one without a
// CORS preflight, which only FRONTEND_URL passes.
func fromApplication(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Requested-With") == "" {
		response.WriteError(w, http.StatusForbidden, "missing X-Requested-With header")
		return false
	}
	return true
}

// Login handles POST /api/v1/auth/login
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	// Another site can make a browser post a plain form here, which would sign
	// the visitor in to an account of its choosing. It cannot send this type
	// without a CORS preflight, which is refused.
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		response.WriteError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	var req auth.LoginRequest
	if err := response.DecodeJSON(r, &req); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	ip := r.RemoteAddr
	if wait, ok := h.throttle.Reserve(ip, req.Username); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		response.WriteError(w, http.StatusTooManyRequests, "too many failed sign-in attempts, try again later")
		return
	}

	resp, err := h.service.Login(req, r.Header.Get("User-Agent"), ip)
	if errors.Is(err, auth.ErrInvalidCredentials) {
		response.WriteError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err != nil {
		log.Printf("[Auth] login: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "sign-in failed")
		return
	}
	h.throttle.Succeeded(ip, req.Username)

	h.setRefreshCookie(w, resp.RefreshToken, int(h.refreshTTL.Seconds()))
	response.WriteJSON(w, http.StatusOK, resp)
}

// Refresh handles POST /api/v1/auth/refresh
func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	if !fromApplication(w, r) {
		return
	}
	cookie, err := r.Cookie(refreshCookie)
	if err != nil {
		response.WriteError(w, http.StatusUnauthorized, auth.ErrInvalidSession.Error())
		return
	}

	// The cookie is left in place on failure: when two tabs refresh at once, the
	// loser must not remove the cookie the winner has just received.
	tokens, err := h.service.Refresh(cookie.Value)
	if errors.Is(err, auth.ErrInvalidSession) {
		response.WriteError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err != nil {
		log.Printf("[Auth] refresh: %v", err)
		response.WriteError(w, http.StatusInternalServerError, "failed to refresh session")
		return
	}

	h.setRefreshCookie(w, tokens.RefreshToken, int(h.refreshTTL.Seconds()))
	response.WriteJSON(w, http.StatusOK, tokens)
}

// Logout handles POST /api/v1/auth/logout. It needs only the refresh cookie, so
// signing out works after the access token has expired.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	if !fromApplication(w, r) {
		return
	}
	if cookie, err := r.Cookie(refreshCookie); err == nil {
		if err := h.service.Logout(cookie.Value); err != nil {
			log.Printf("[Auth] logout: %v", err)
			response.WriteError(w, http.StatusInternalServerError, "failed to sign out")
			return
		}
	}
	h.setRefreshCookie(w, "", -1)
	response.WriteJSON(w, http.StatusOK, map[string]string{"message": "logged out successfully"})
}

// ChangePassword handles PUT /api/v1/auth/change-password
func (h *AuthHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r)
	if userID == 0 {
		response.WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := response.DecodeJSON(r, &req); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := h.service.ChangePassword(userID, middleware.GetSessionID(r), req.OldPassword, req.NewPassword); err != nil {
		response.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	response.WriteJSON(w, http.StatusOK, map[string]string{"message": "password changed successfully"})
}

// UpdateProfile handles PUT /api/v1/auth/profile
func (h *AuthHandler) UpdateProfile(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r)
	if userID == 0 {
		response.WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	var req struct {
		Username string `json:"username"`
	}
	if err := response.DecodeJSON(r, &req); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	user, err := h.service.UpdateProfile(userID, req.Username)
	if err != nil {
		response.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	response.WriteJSON(w, http.StatusOK, user)
}

// Me handles GET /api/v1/auth/me
func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r)
	if userID == 0 {
		response.WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	user, err := h.service.GetUserByID(userID)
	if err != nil {
		response.WriteError(w, http.StatusNotFound, err.Error())
		return
	}

	response.WriteJSON(w, http.StatusOK, user)
}
