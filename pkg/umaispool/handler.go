package umaispool

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	umaijs "github.com/umai-protocol/umai/js"
)

// Operation identifies the spool or relay action being authorized by an Authorizer.
type Operation string

const (
	OpOutboxList Operation = "outbox:list"
	OpOutboxRead Operation = "outbox:read"
	OpInboxRead  Operation = "inbox:read"
	OpRelay      Operation = "relay:stream"
)

var (
	ErrUnauthorized      = errors.New("unauthorized")
	ErrForbidden         = errors.New("forbidden")
	ErrMissingAuthorizer = errors.New("spool handler requires a non-nil Authorizer")
	ErrMissingStorage    = errors.New("spool handler requires a non-nil Storage")
)

// Principal describes the authenticated caller approved by Authorizer.
type Principal struct {
	Subject       string
	SessionKey    string
	AllowedScopes []string // Optional explicit exchangeScope(s) permitted for this caller
	RelayOnly     bool     // When true, caller may ONLY invoke OpRelay carriage routes (plaintext routes return 403)
}

// Authorizer authenticates and authorizes incoming HTTP requests for a given spool Operation.
type Authorizer func(r *http.Request, op Operation) (Principal, error)

// HandlerConfig configures a reusable HTTP spool Handler and live mTLS 1.3 relay.
type HandlerConfig struct {
	Storage              *Storage
	Authorizer           Authorizer
	AppScopeResolver     ScopeResolverFunc // Optional explicit scope resolver for plaintext outbox/inbox routes when Relay is nil
	RoutePrefix          string
	ListenAddr           string
	AllowedServerOrigins []string
	Relay                *RelayConfig
}

// Handler exposes own-origin read-only spool inspection and live mTLS 1.3 relay HTTP endpoints.
type Handler struct {
	storage          *Storage
	authorizer       Authorizer
	appScopeResolver ScopeResolverFunc
	routePrefix      string
	listenAddr       string
	allowedOrigin    []string
	relay            *RelayManager
	mux              *http.ServeMux
}

// NewHandler validates configuration and returns a ready-to-mount HTTP spool/relay Handler.
func NewHandler(cfg HandlerConfig) (*Handler, error) {
	if cfg.Storage == nil && cfg.Relay == nil {
		return nil, ErrMissingStorage
	}
	if cfg.Authorizer == nil {
		return nil, ErrMissingAuthorizer
	}
	if cfg.Storage != nil && !cfg.Storage.HasSigningConfig() {
		return nil, ErrSigningNotConfigured
	}

	prefix := normalizeRoutePrefix(cfg.RoutePrefix)

	var allowed []string
	for _, raw := range cfg.AllowedServerOrigins {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" {
			allowed = append(allowed, trimmed)
		}
	}

	var rm *RelayManager
	if cfg.Relay != nil {
		var err error
		rm, err = newRelayManager(*cfg.Relay, cfg.Storage)
		if err != nil {
			return nil, err
		}
	}

	h := &Handler{
		storage:          cfg.Storage,
		authorizer:       cfg.Authorizer,
		appScopeResolver: cfg.AppScopeResolver,
		routePrefix:      prefix,
		listenAddr:       strings.TrimSpace(cfg.ListenAddr),
		allowedOrigin:    allowed,
		relay:            rm,
		mux:              http.NewServeMux(),
	}
	h.RegisterRoutes(h.mux)
	return h, nil
}

// Close shuts down any background relay scanner and open live mTLS paths owned by h.
func (h *Handler) Close() error {
	if h.relay != nil {
		return h.relay.Close()
	}
	return nil
}

// RevokeSession immediately closes any active live relay paths owned by sessionKey (e.g. on user logout).
func (h *Handler) RevokeSession(sessionKey string) int {
	if h.relay != nil {
		return h.relay.CloseSessionPaths(sessionKey)
	}
	return 0
}

// NotifyOutboxReady wakes active relay paths after in-process message publication.
func (h *Handler) NotifyOutboxReady() {
	if h.relay != nil {
		h.relay.NotifyOutboxReady()
	}
}

// Relay returns the underlying RelayManager when live mTLS relay is configured.
func (h *Handler) Relay() *RelayManager {
	return h.relay
}

func normalizeRoutePrefix(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "/api"
	}
	if trimmed == "/" {
		return ""
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return strings.TrimRight(trimmed, "/")
}

// RoutePrefix returns the normalized route prefix.
func (h *Handler) RoutePrefix() string {
	return h.routePrefix
}

// ServeHTTP dispatches requests through the spool handler's internal router.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	applyBaseSecurityHeaders(w)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	h.mux.ServeHTTP(w, r)
}

// RegisterRoutes mounts the live mTLS 1.3 relay routes and own-origin read-only outbox/inbox routes onto mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	p := h.routePrefix

	// Live mTLS 1.3 byte-stream relay routes (browser wire version 2)
	mux.HandleFunc("POST "+p+"/relay/open", h.guard(OpRelay, h.handleRelayOpen))
	mux.HandleFunc("GET "+p+"/relay/{path_id}/read", h.guard(OpRelay, h.handleRelayRead))
	mux.HandleFunc("POST "+p+"/relay/{path_id}/write", h.guard(OpRelay, h.handleRelayWrite))
	mux.HandleFunc("POST "+p+"/relay/{path_id}/wake", h.guard(OpRelay, h.handleRelayWake))
	mux.HandleFunc("POST "+p+"/relay/{path_id}/close", h.guard(OpRelay, h.handleRelayClose))

	if h.storage == nil {
		return
	}

	// Own-origin read-only outbox inspection endpoints
	mux.HandleFunc("GET "+p+"/outbox", h.guard(OpOutboxList, h.handleListOutbox))
	mux.HandleFunc("GET "+p+"/outbox/{id}", h.guard(OpOutboxRead, h.handleGetOutboxMessage))
	mux.HandleFunc("GET "+p+"/outbox/{id}/principal", h.guard(OpOutboxRead, h.handleGetOutboxPrincipal))
	mux.HandleFunc("GET "+p+"/outbox/{id}/attachments/{filename}", h.guard(OpOutboxRead, h.handleGetOutboxAttachment))

	// Own-origin read-only inbox inspection endpoints
	mux.HandleFunc("GET "+p+"/inbox", h.guard(OpInboxRead, h.handleListInbox))
	mux.HandleFunc("GET "+p+"/inbox/{id}", h.guard(OpInboxRead, h.handleGetInboxMessage))
	mux.HandleFunc("GET "+p+"/inbox/{id}/principal", h.guard(OpInboxRead, h.handleGetInboxPrincipal))
	mux.HandleFunc("GET "+p+"/inbox/{id}/attachments/{filename}", h.guard(OpInboxRead, h.handleGetInboxAttachment))
}

func applyBaseSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	if w.Header().Get("Content-Security-Policy") == "" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	}
}

func (h *Handler) guard(op Operation, fn func(w http.ResponseWriter, r *http.Request, principal Principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		applyBaseSecurityHeaders(w)

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete || r.Method == http.MethodPatch {
			if origin := r.Header.Get("Origin"); origin != "" {
				if !h.isSameServerOrigin(origin, r) {
					writeJSON(w, http.StatusForbidden, map[string]string{
						"error": "forbidden: cross-origin state-changing request rejected",
					})
					return
				}
			} else if r.Header.Get("Cookie") != "" && r.Header.Get("X-UMAI-CSRF") == "" {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "forbidden: missing Origin or X-UMAI-CSRF header on cookie-authenticated request",
				})
				return
			}
		} else if op == OpRelay && r.Method == http.MethodGet {
			// GET /relay/{path_id}/read drains stateful mTLS stream bytes; require custom CSRF header to block
			// cross-site simple GET/navigation requests from draining or aborting an active relay stream.
			if r.Header.Get("X-UMAI-CSRF") == "" {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "forbidden: missing X-UMAI-CSRF header on relay read",
				})
				return
			}
		}

		if h.authorizer == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		principal, authErr := h.authorizer(r, op)
		if authErr != nil {
			if errors.Is(authErr, ErrForbidden) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
				return
			}
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		// Relay-only / pool credentials carry encrypted mTLS bytes only (OpRelay);
		// reject any attempt to read plaintext outbox/inbox content.
		if principal.RelayOnly && op != OpRelay {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden: relay-only principal cannot access application content"})
			return
		}

		fn(w, r, principal)
	}
}

func (h *Handler) isSameServerOrigin(origin string, r *http.Request) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}

	for _, allowed := range h.allowedOrigin {
		if strings.EqualFold(origin, allowed) {
			return true
		}
	}

	expectedScheme := "http"
	if isHTTPSRequest(r) {
		expectedScheme = "https"
	}
	if !strings.EqualFold(u.Scheme, expectedScheme) {
		return false
	}

	reqHost := r.Host
	if reqHost == "" {
		reqHost = h.listenAddr
	}
	if reqHost != "" && strings.EqualFold(u.Host, reqHost) {
		return true
	}
	if h.listenAddr != "" && strings.EqualFold(u.Host, h.listenAddr) {
		return true
	}
	if reqHost != "" {
		if altHost, ok := swapLoopbackHost(reqHost); ok && strings.EqualFold(u.Host, altHost) {
			return true
		}
	}
	if h.listenAddr != "" {
		if altListen, ok := swapLoopbackHost(h.listenAddr); ok && strings.EqualFold(u.Host, altListen) {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Outbox & Inbox Scope Filtering Helpers
// -----------------------------------------------------------------------------

// appScopeFilter resolves the authorized exchangeScope set for plaintext outbox/inbox inspection routes.
// Fails closed with ErrForbidden if no explicit scopes or resolver are configured (never fails open).
func (h *Handler) appScopeFilter(principal Principal) (map[string]struct{}, error) {
	if principal.RelayOnly {
		return nil, ErrForbidden
	}
	if len(principal.AllowedScopes) > 0 {
		set := make(map[string]struct{}, len(principal.AllowedScopes))
		for _, sc := range principal.AllowedScopes {
			if err := ValidateExchangeScope(sc); err != nil {
				return nil, ErrForbidden
			}
			set[sc] = struct{}{}
		}
		return set, nil
	}
	if h.appScopeResolver != nil {
		peerID := ""
		if h.storage != nil {
			peerID = h.storage.PeerIdentity()
		}
		scopes, err := h.appScopeResolver(principal, peerID)
		if err != nil || len(scopes) == 0 {
			return nil, ErrForbidden
		}
		set := make(map[string]struct{}, len(scopes))
		for _, sc := range scopes {
			if err := ValidateExchangeScope(sc); err != nil {
				return nil, ErrForbidden
			}
			set[sc] = struct{}{}
		}
		return set, nil
	}
	if h.relay != nil {
		scopes, err := h.relay.resolveScopesForPrincipal(principal)
		if err != nil || len(scopes) == 0 {
			return nil, ErrForbidden
		}
		set := make(map[string]struct{}, len(scopes))
		for _, sc := range scopes {
			set[sc] = struct{}{}
		}
		return set, nil
	}
	return nil, ErrForbidden
}

func scopeSetAllows(scopeSet map[string]struct{}, scope string) bool {
	if _, ok := scopeSet[scope]; ok {
		return true
	}
	_, wild := scopeSet[BlindCourierScope]
	return wild
}

func (h *Handler) findScopedOutboxMsg(id string, principal Principal) (*Message, error) {
	scopeSet, err := h.appScopeFilter(principal)
	if err != nil {
		return nil, ErrForbidden
	}
	cleanID, err := SanitizeID(id)
	if err != nil {
		return nil, err
	}
	all, err := h.storage.ListOutbox()
	if err != nil {
		return nil, err
	}
	foundUnauthorized := false
	for _, m := range all {
		if m.ID == cleanID {
			if scopeSetAllows(scopeSet, m.ExchangeScope) {
				return m, nil
			}
			foundUnauthorized = true
		}
	}
	if foundUnauthorized {
		return nil, ErrForbidden
	}
	return nil, ErrNotFound
}

func (h *Handler) findScopedInboxMsg(id string, principal Principal) (*Message, error) {
	scopeSet, err := h.appScopeFilter(principal)
	if err != nil {
		return nil, ErrForbidden
	}
	cleanID, err := SanitizeID(id)
	if err != nil {
		return nil, err
	}
	all, err := h.storage.ListInbox()
	if err != nil {
		return nil, err
	}
	foundUnauthorized := false
	for _, m := range all {
		if m.ID == cleanID {
			if scopeSetAllows(scopeSet, m.ExchangeScope) {
				return m, nil
			}
			foundUnauthorized = true
		}
	}
	if foundUnauthorized {
		return nil, ErrForbidden
	}
	return nil, ErrNotFound
}

// -----------------------------------------------------------------------------
// Own-Origin Read-Only Outbox & Inbox Route Handlers
// -----------------------------------------------------------------------------

func (h *Handler) handleListOutbox(w http.ResponseWriter, _ *http.Request, principal Principal) {
	scopeSet, sErr := h.appScopeFilter(principal)
	if sErr != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	msgs, err := h.storage.ListOutbox()
	if err != nil {
		writeSpoolError(w, err)
		return
	}
	filtered := make([]*Message, 0, len(msgs))
	for _, m := range msgs {
		if scopeSetAllows(scopeSet, m.ExchangeScope) {
			filtered = append(filtered, m)
		}
	}
	writeJSON(w, http.StatusOK, filtered)
}

func (h *Handler) handleGetOutboxMessage(w http.ResponseWriter, r *http.Request, principal Principal) {
	id := r.PathValue("id")
	msg, err := h.findScopedOutboxMsg(id, principal)
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		if errors.Is(err, ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		writeSpoolError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, msg)
}

func (h *Handler) handleGetOutboxPrincipal(w http.ResponseWriter, r *http.Request, principal Principal) {
	id := r.PathValue("id")
	msg, err := h.findScopedOutboxMsg(id, principal)
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		if errors.Is(err, ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		writeSpoolError(w, err)
		return
	}
	data, err := h.storage.ReadOutboxPrincipalScoped(msg.ScopedKey())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		writeSpoolError(w, err)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Content-Disposition", "attachment; filename=\"principal.bin\"")
	_, _ = w.Write(data)
}

func (h *Handler) handleGetOutboxAttachment(w http.ResponseWriter, r *http.Request, principal Principal) {
	id := r.PathValue("id")
	filename := r.PathValue("filename")
	if decodedFile, err := url.PathUnescape(filename); err == nil && decodedFile != "" {
		filename = decodedFile
	}
	cleanName, err := SanitizeFilename(filename)
	if err != nil {
		writeSpoolError(w, err)
		return
	}

	msg, mErr := h.findScopedOutboxMsg(id, principal)
	if mErr != nil {
		if errors.Is(mErr, ErrForbidden) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		if errors.Is(mErr, ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		writeSpoolError(w, mErr)
		return
	}
	for i, att := range msg.Attachments {
		if att.Name == cleanName {
			rc, oErr := h.storage.OpenOutboxPart(msg.ScopedKey(), i+1)
			if oErr != nil {
				http.NotFound(w, r)
				return
			}
			defer rc.Close()
			w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", FormatContentDispositionAttachment(cleanName))
			_, _ = io.Copy(w, rc)
			return
		}
	}
	http.NotFound(w, r)
}

func (h *Handler) handleListInbox(w http.ResponseWriter, _ *http.Request, principal Principal) {
	scopeSet, sErr := h.appScopeFilter(principal)
	if sErr != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	msgs, err := h.storage.ListInbox()
	if err != nil {
		writeSpoolError(w, err)
		return
	}
	filtered := make([]*Message, 0, len(msgs))
	for _, m := range msgs {
		if scopeSetAllows(scopeSet, m.ExchangeScope) {
			filtered = append(filtered, m)
		}
	}
	writeJSON(w, http.StatusOK, filtered)
}

func (h *Handler) handleGetInboxMessage(w http.ResponseWriter, r *http.Request, principal Principal) {
	id := r.PathValue("id")
	msg, err := h.findScopedInboxMsg(id, principal)
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		if errors.Is(err, ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		writeSpoolError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, msg)
}

func (h *Handler) handleGetInboxPrincipal(w http.ResponseWriter, r *http.Request, principal Principal) {
	id := r.PathValue("id")
	msg, err := h.findScopedInboxMsg(id, principal)
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		if errors.Is(err, ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		writeSpoolError(w, err)
		return
	}
	data, err := h.storage.ReadInboxPrincipalScoped(msg.ScopedKey())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		writeSpoolError(w, err)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Content-Disposition", "attachment; filename=\"principal.bin\"")
	_, _ = w.Write(data)
}

func (h *Handler) handleGetInboxAttachment(w http.ResponseWriter, r *http.Request, principal Principal) {
	id := r.PathValue("id")
	filename := r.PathValue("filename")
	if decodedFile, err := url.PathUnescape(filename); err == nil && decodedFile != "" {
		filename = decodedFile
	}
	cleanName, err := SanitizeFilename(filename)
	if err != nil {
		writeSpoolError(w, err)
		return
	}

	msg, mErr := h.findScopedInboxMsg(id, principal)
	if mErr != nil {
		if errors.Is(mErr, ErrForbidden) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		if errors.Is(mErr, ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		writeSpoolError(w, mErr)
		return
	}
	for i, att := range msg.Attachments {
		if att.Name == cleanName {
			rc, oErr := h.storage.OpenInboxPart(msg.ScopedKey(), i+1)
			if oErr != nil {
				http.NotFound(w, r)
				return
			}
			defer rc.Close()
			w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", FormatContentDispositionAttachment(cleanName))
			_, _ = io.Copy(w, rc)
			return
		}
	}
	http.NotFound(w, r)
}

// FormatContentDispositionAttachment emits an RFC 6266 / RFC 5987 Content-Disposition attachment header
// with an ASCII-safe fallback filename and a UTF-8 percent-encoded filename* parameter.
func FormatContentDispositionAttachment(filename string) string {
	var asciiBuf strings.Builder
	for i := 0; i < len(filename); i++ {
		c := filename[i]
		if c >= 0x20 && c <= 0x7e && c != '"' && c != '\\' && c != ';' && c != '/' {
			asciiBuf.WriteByte(c)
		} else {
			asciiBuf.WriteByte('_')
		}
	}
	fallback := strings.TrimSpace(asciiBuf.String())
	if fallback == "" || fallback == "." || fallback == ".." {
		fallback = "download.bin"
	}

	var pctBuf strings.Builder
	const hexDigits = "0123456789ABCDEF"
	for i := 0; i < len(filename); i++ {
		c := filename[i]
		isAttrChar := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '!' || c == '#' || c == '$' || c == '&' || c == '+' || c == '-' || c == '.' ||
			c == '^' || c == '_' || c == '`' || c == '|' || c == '~'
		if isAttrChar {
			pctBuf.WriteByte(c)
		} else {
			pctBuf.WriteByte('%')
			pctBuf.WriteByte(hexDigits[c>>4])
			pctBuf.WriteByte(hexDigits[c&0x0f])
		}
	}
	return fmt.Sprintf("attachment; filename=\"%s\"; filename*=UTF-8''%s", fallback, pctBuf.String())
}

// -----------------------------------------------------------------------------
// Static Client Script Helper (Deterministic //go:embed Default)
// -----------------------------------------------------------------------------

// ServeClientScripts registers GET /js/umai.js and GET /js/umai-spool.js on mux.
// When jsDir is empty, scripts are served deterministically from the embedded js/ assets
// (no working-directory filesystem guessing). When jsDir is non-empty, files are read strictly from jsDir.
func ServeClientScripts(mux *http.ServeMux, jsDir string) {
	mux.HandleFunc("GET /js/umai.js", func(w http.ResponseWriter, r *http.Request) {
		serveJSFile(w, r, jsDir, "umai.js", umaijs.UmaiJS)
	})
	mux.HandleFunc("GET /js/umai-spool.js", func(w http.ResponseWriter, r *http.Request) {
		serveJSFile(w, r, jsDir, "umai-spool.js", umaijs.UmaiSpoolJS)
	})
}

func serveJSFile(w http.ResponseWriter, r *http.Request, jsDir string, filename string, embedded []byte) {
	var data []byte
	if dir := strings.TrimSpace(jsDir); dir != "" {
		b, err := os.ReadFile(filepath.Join(dir, filename))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		data = b
	} else {
		data = embedded
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}

// -----------------------------------------------------------------------------
// Internal HTTP Helpers
// -----------------------------------------------------------------------------

func isMaxBytesError(err error) bool {
	var maxBytesErr *http.MaxBytesError
	return err != nil && errors.As(err, &maxBytesErr)
}

// HTTPStatusForError maps spool domain, limit, conflict, and storage/durability errors to HTTP status codes.
func HTTPStatusForError(err error) int {
	if err == nil {
		return http.StatusOK
	}
	if isMaxBytesError(err) || errors.Is(err, ErrFileTooLarge) || errors.Is(err, ErrDescriptorTooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	if errors.Is(err, ErrNotFound) {
		return http.StatusNotFound
	}
	if errors.Is(err, ErrConflictingDuplicate) ||
		errors.Is(err, ErrStorageCollision) ||
		errors.Is(err, ErrAlreadyPublished) {
		return http.StatusConflict
	}
	if errors.Is(err, ErrInvalidID) ||
		errors.Is(err, ErrMissingPayload) ||
		errors.Is(err, ErrInvalidDescriptor) ||
		errors.Is(err, ErrUnsupportedDescVersion) ||
		errors.Is(err, ErrInvalidScope) ||
		errors.Is(err, ErrInvalidPartName) ||
		errors.Is(err, ErrDigestMismatch) ||
		errors.Is(err, ErrLengthMismatch) ||
		errors.Is(err, ErrMissingPartDigests) ||
		errors.Is(err, ErrTraversal) ||
		errors.Is(err, ErrDuplicateAttachment) ||
		errors.Is(err, ErrTooManyAttachments) ||
		errors.Is(err, ErrTooManyIDs) ||
		errors.Is(err, ErrInvalidMediaType) ||
		errors.Is(err, ErrInvalidSignature) ||
		errors.Is(err, ErrInvalidReceipt) {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func writeSpoolError(w http.ResponseWriter, err error) {
	status := HTTPStatusForError(err)
	if status == http.StatusInternalServerError {
		writeJSON(w, status, map[string]string{"error": "internal storage error"})
		return
	}
	if status == http.StatusRequestEntityTooLarge {
		writeJSON(w, status, map[string]string{"error": ErrFileTooLarge.Error()})
		return
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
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

func swapLoopbackHost(hostPort string) (string, bool) {
	if host, port, err := net.SplitHostPort(hostPort); err == nil {
		switch strings.ToLower(host) {
		case "127.0.0.1":
			return net.JoinHostPort("localhost", port), true
		case "localhost":
			return net.JoinHostPort("127.0.0.1", port), true
		default:
			return hostPort, false
		}
	}
	switch strings.ToLower(hostPort) {
	case "127.0.0.1":
		return "localhost", true
	case "localhost":
		return "127.0.0.1", true
	default:
		return hostPort, false
	}
}
