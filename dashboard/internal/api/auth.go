package api

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

func (s *Server) checkAuth(r *http.Request) bool {
	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(user), []byte(s.cfg.AuthUsername)) != 1 {
		return false
	}
	if s.cfg.AuthPasswordHash != "" {
		return bcrypt.CompareHashAndPassword([]byte(s.cfg.AuthPasswordHash), []byte(pass)) == nil
	}
	return false
}

func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func AuthMiddleware(enabled bool, username, hash string, next http.Handler) http.Handler {
	if !enabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		user, pass, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(user), []byte(username)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="Security Dashboard"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if hash == "" || bcrypt.CompareHashAndPassword([]byte(hash), []byte(pass)) != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func ParseBasicAuthHeader(h string) (string, string) {
	parts := strings.SplitN(h, " ", 2)
	if len(parts) != 2 {
		return "", ""
	}
	return parts[0], parts[1]
}
