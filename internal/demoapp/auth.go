package demoapp

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	SessionCookieName    = "umai_session"
	SessionDuration      = 24 * time.Hour
	MaxActiveSessions    = 10000
	LoginRateLimitMax    = 10
	LoginRateLimitWindow = 60 * time.Second
)

var (
	ErrSessionCapacity  = errors.New("maximum active sessions reached")
	ErrLoginRateLimited = errors.New("too many failed login attempts")
)

// Session represents an active authenticated demo user session.
type Session struct {
	ID        string
	Username  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// AuthManager manages server-side demo sessions with scoped HttpOnly cookies.
type AuthManager struct {
	mu                        sync.RWMutex
	sessions                  map[string]*Session
	users                     map[string]string
	failedLogins              map[string][]time.Time // clientIP -> timestamps within LoginRateLimitWindow
	maxSessions               int
	cookieName                string
	validUsername             string
	validPassword             string
	disablePartitionedCookies bool
}

// NewAuthManager initializes demo session management.
func NewAuthManager(cookieName, username, password string) *AuthManager {
	if cookieName == "" {
		cookieName = SessionCookieName
	}
	users := make(map[string]string)
	if username != "" {
		users[username] = password
	}
	return &AuthManager{
		sessions:      make(map[string]*Session),
		users:         users,
		failedLogins:  make(map[string][]time.Time),
		maxSessions:   MaxActiveSessions,
		cookieName:    cookieName,
		validUsername: username,
		validPassword: password,
	}
}

// SetMaxSessions overrides the active session capacity cap (primarily for testing).
func (am *AuthManager) SetMaxSessions(max int) {
	if max <= 0 {
		return
	}
	am.mu.Lock()
	am.maxSessions = max
	am.mu.Unlock()
}

// CheckLoginRateLimit reports ErrLoginRateLimited when clientKey has exceeded LoginRateLimitMax
// failed login attempts within LoginRateLimitWindow.
func (am *AuthManager) CheckLoginRateLimit(clientKey string) error {
	now := time.Now().UTC()
	cutoff := now.Add(-LoginRateLimitWindow)
	am.mu.Lock()
	defer am.mu.Unlock()
	recent := am.failedLogins[clientKey]
	kept := recent[:0]
	for _, ts := range recent {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(am.failedLogins, clientKey)
	} else {
		am.failedLogins[clientKey] = kept
	}
	if len(kept) >= LoginRateLimitMax {
		return ErrLoginRateLimited
	}
	return nil
}

// RecordFailedLogin records a failed login attempt for clientKey.
func (am *AuthManager) RecordFailedLogin(clientKey string) {
	now := time.Now().UTC()
	cutoff := now.Add(-LoginRateLimitWindow)
	am.mu.Lock()
	defer am.mu.Unlock()
	recent := am.failedLogins[clientKey]
	kept := recent[:0]
	for _, ts := range recent {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	am.failedLogins[clientKey] = kept
}

// AddUser registers or updates an additional demo user account (e.g. for multi-user scope testing).
func (am *AuthManager) AddUser(username, password string) {
	if strings.TrimSpace(username) == "" {
		return
	}
	am.mu.Lock()
	am.users[username] = password
	am.mu.Unlock()
}

// SetDisablePartitionedCookies configures whether SetSessionCookie omits Partitioned=true on HTTPS
// (simulating unpartitioned enterprise SSO cookies blocked in third-party iframes).
func (am *AuthManager) SetDisablePartitionedCookies(disable bool) {
	am.mu.Lock()
	am.disablePartitionedCookies = disable
	am.mu.Unlock()
}

// CookieName returns the configured cookie name.
func (am *AuthManager) CookieName() string {
	return am.cookieName
}

// Authenticate verifies credentials in constant time and returns a new session ID if valid.
// When the active session table is full, Authenticate rejects the new login rather than evicting
// an existing authenticated user's session.
func (am *AuthManager) Authenticate(username, password string) (string, bool) {
	sessID, err := am.AuthenticateWithError(username, password)
	return sessID, err == nil
}

// AuthenticateWithError verifies credentials and distinguishes ErrSessionCapacity from invalid credentials.
func (am *AuthManager) AuthenticateWithError(username, password string) (string, error) {
	am.mu.RLock()
	expectedPass, exists := am.users[username]
	am.mu.RUnlock()

	pHash := sha256.Sum256([]byte(password))
	expPHash := sha256.Sum256([]byte(expectedPass))
	pMatch := subtle.ConstantTimeCompare(pHash[:], expPHash[:])
	if !exists || pMatch != 1 {
		return "", umaispoolUnauthorizedErr
	}

	now := time.Now().UTC()
	sessionID := generateSessionID()
	sess := &Session{
		ID:        sessionID,
		Username:  username,
		CreatedAt: now,
		ExpiresAt: now.Add(SessionDuration),
	}

	am.mu.Lock()
	for id, existing := range am.sessions {
		if now.After(existing.ExpiresAt) {
			delete(am.sessions, id)
		}
	}
	maxSess := am.maxSessions
	if maxSess <= 0 {
		maxSess = MaxActiveSessions
	}
	if len(am.sessions) >= maxSess {
		am.mu.Unlock()
		return "", ErrSessionCapacity
	}
	am.sessions[sessionID] = sess
	am.mu.Unlock()

	return sessionID, nil
}

var umaispoolUnauthorizedErr = errors.New("invalid username or password")

// ValidateSession checks if a session ID is valid and not expired.
func (am *AuthManager) ValidateSession(sessionID string) (*Session, bool) {
	if sessionID == "" {
		return nil, false
	}

	am.mu.RLock()
	sess, exists := am.sessions[sessionID]
	am.mu.RUnlock()

	if !exists {
		return nil, false
	}

	if time.Now().UTC().After(sess.ExpiresAt) {
		am.mu.Lock()
		delete(am.sessions, sessionID)
		am.mu.Unlock()
		return nil, false
	}

	return sess, true
}

// RevokeSession invalidates a session.
func (am *AuthManager) RevokeSession(sessionID string) {
	am.mu.Lock()
	delete(am.sessions, sessionID)
	am.mu.Unlock()
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if r.Header.Get("X-Forwarded-Proto") == "https" && isLoopbackHostPort(r.RemoteAddr) {
		return true
	}
	return false
}

func isLoopbackHostPort(addr string) bool {
	if addr == "" {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// SetSessionCookie writes the session cookie onto the HTTP response.
func (am *AuthManager) SetSessionCookie(w http.ResponseWriter, r *http.Request, sessionID string) {
	isSecure := isHTTPSRequest(r)
	am.mu.RLock()
	noPart := am.disablePartitionedCookies
	am.mu.RUnlock()

	sameSite := http.SameSiteLaxMode
	partitioned := false
	if isSecure && !noPart {
		sameSite = http.SameSiteNoneMode
		partitioned = true
	}

	cookie := &http.Cookie{
		Name:        am.cookieName,
		Value:       sessionID,
		Path:        "/",
		Expires:     time.Now().UTC().Add(SessionDuration),
		HttpOnly:    true,
		Secure:      isSecure,
		SameSite:    sameSite,
		Partitioned: partitioned,
	}
	http.SetCookie(w, cookie)
}

// ClearSessionCookie clears the session cookie.
func (am *AuthManager) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	isSecure := isHTTPSRequest(r)
	sameSite := http.SameSiteLaxMode
	if isSecure {
		sameSite = http.SameSiteNoneMode
	}
	cookie := &http.Cookie{
		Name:        am.cookieName,
		Value:       "",
		Path:        "/",
		Expires:     time.Unix(0, 0).UTC(),
		MaxAge:      -1,
		HttpOnly:    true,
		Secure:      isSecure,
		SameSite:    sameSite,
		Partitioned: isSecure,
	}
	http.SetCookie(w, cookie)
}

// GetSessionID extracts the session ID strictly from the HttpOnly session cookie.
func (am *AuthManager) GetSessionID(r *http.Request) string {
	if c, err := r.Cookie(am.cookieName); err == nil && c.Value != "" {
		return c.Value
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

func generateSessionID() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
