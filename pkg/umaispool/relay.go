package umaispool

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultRelayMaxFrameBytes (2 MiB) is the default per-frame TLS byte slice carried across MessagePort.
	DefaultRelayMaxFrameBytes = 2 * 1024 * 1024

	// MaxRelayFrameBytesCap (8 MiB) is the hard ceiling on outer relay frame sizes.
	MaxRelayFrameBytesCap = 8 * 1024 * 1024

	// DefaultRelayBufferBytes (4 MiB) bounds each direction's per-path TLS byte queue in Go.
	DefaultRelayBufferBytes = 4 * 1024 * 1024

	// DefaultRelayPollTimeout is the default HTTP long-poll read timeout before returning 204 No Content.
	DefaultRelayPollTimeout = 15 * time.Second

	// DefaultOutboxScanInterval is the default period for the single shared outbox scan across active paths.
	DefaultOutboxScanInterval = 1 * time.Second

	// DefaultMaxActiveRelayPaths bounds simultaneous live mTLS relay connections per Handler.
	DefaultMaxActiveRelayPaths = 64

	// DefaultMaxPathsPerSubject bounds simultaneous live relay paths held by a single authenticated user
	// so one user cannot exhaust the global relay path pool.
	DefaultMaxPathsPerSubject = 8

	// DefaultMinRelayIdleTimeout is the floor for automatic reaping of abandoned browser relay paths.
	DefaultMinRelayIdleTimeout = 45 * time.Second

	// BlindCourierScope ("*") authorizes a relay session to carry all scopes for the authenticated peer
	// (blind-courier mode: the browser carries encrypted mTLS bytes only, while endpoints enforce
	// admission policies and local recipient routing).
	BlindCourierScope = "*"
)

var (
	ErrRelayClosed         = errors.New("relay path is closed")
	ErrRelaySequence       = errors.New("relay write sequence mismatch")
	ErrRelayBufferFull     = errors.New("relay input buffer exceeded capacity")
	ErrRelayPathCapReached = errors.New("maximum active relay paths reached")
	ErrMissingScopeResolver = errors.New("relay requires an explicit ScopeResolver (e.g. BlindCourierScopeResolver or SharedSubjectScopeResolver)")
)

// ScopeResolverFunc maps an authenticated local Principal to the exchangeScope(s) permitted for peerIdentity
// on a live path. Returning an empty slice or error fails closed.
type ScopeResolverFunc func(principal Principal, peerIdentity string) ([]string, error)

// UserScopeForSubject formats a canonical user-scoped exchange label ("user:<subject>").
func UserScopeForSubject(subject string) (string, error) {
	trimmed := strings.TrimSpace(subject)
	if trimmed == "" {
		return "", ErrForbidden
	}
	sc := "user:" + trimmed
	if err := ValidateExchangeScope(sc); err != nil {
		return "", ErrForbidden
	}
	return sc, nil
}

// BlindCourierScopeResolver authorizes any authenticated caller to carry encrypted peer-to-peer
// mTLS traffic across all scopes ("*") without coupling cross-organization usernames.
// Endpoints may still filter or defer individual messages via AdmissionPolicyFunc.
func BlindCourierScopeResolver(principal Principal, _ string) ([]string, error) {
	if strings.TrimSpace(principal.Subject) == "" {
		return nil, ErrForbidden
	}
	return []string{BlindCourierScope}, nil
}

// SharedSubjectScopeResolver maps each authenticated principal to "user:<subject>" (or principal.AllowedScopes).
// ONLY use this when both applications share a federated identity provider (identical subject IDs for the same person).
func SharedSubjectScopeResolver(principal Principal, _ string) ([]string, error) {
	if len(principal.AllowedScopes) > 0 {
		out := make([]string, 0, len(principal.AllowedScopes))
		for _, sc := range principal.AllowedScopes {
			if err := ValidateExchangeScope(sc); err != nil {
				return nil, ErrForbidden
			}
			out = append(out, sc)
		}
		return out, nil
	}
	sc, err := UserScopeForSubject(principal.Subject)
	if err != nil {
		return nil, err
	}
	return []string{sc}, nil
}

// RelayConfig configures the live mTLS 1.3 HTTP byte-stream relay mounted on Handler.
type RelayConfig struct {
	MTLS                   MTLSConfig
	FixedTLSRole           TLSRole // Optional ("host" or "embedded"); when set, enforces deterministic role on this server
	Limits                 TransferLimits
	Source                 MessageSource       // Defaults to Handler.Storage when nil
	Sink                   MessageSink         // Defaults to Handler.Storage when nil
	Coordinator            *AttemptCoordinator // Shared across paths; created automatically when nil and Sink != nil
	OwnerIdleTimeout       time.Duration       // Idle timeout before evicting a stalled single-owner attempt
	AttemptTTL             time.Duration
	AdmissionPolicy        AdmissionPolicyFunc
	PeerSigningPublicKey   ed25519.PublicKey
	PeerSigningPublicKeys  []ed25519.PublicKey
	VerifyObjectSignature  func(desc Descriptor, canonicalDescBytes []byte, sigHex string) error
	ScopeResolver          ScopeResolverFunc // Mandatory (fails closed if nil); e.g. BlindCourierScopeResolver or custom policy
	MaxRelayFrameBytes     int
	MaxBufferedBytesPerDir int
	PollTimeout            time.Duration
	IdleTimeout            time.Duration // Closes abandoned relay paths with no HTTP activity; defaults to max(2*PollTimeout+15s, 45s)
	OutboxScanInterval     time.Duration
	MaxActivePaths         int
	MaxPathsPerSubject     int // Per-subject cap (defaults to DefaultMaxPathsPerSubject)
	OnAccepted             func(ScopedKey, [32]byte)
	OnRetired              func(ScopedKey, [32]byte)
	OnRefusal              func(RefusalEvent)
}

// RelayManager owns active live mTLS 1.3 + Endpoint paths and the single shared outbox scanner.
type RelayManager struct {
	cfg               RelayConfig
	coord             *AttemptCoordinator
	mu                sync.Mutex
	closed            bool
	paths             map[string]*relayPath
	stopScanCh        chan struct{}
	scanWakeCh        chan struct{}
	scanDoneCh        chan struct{}
	scanCount         atomic.Uint64
	handshakeFailures atomic.Uint64
	peakBufferedBytes atomic.Int64

	// Shared bounded discovery state (advances fairly across pages & scopes; eliminates per-path enumeration).
	ensureMu        sync.Mutex
	discMu          sync.RWMutex
	scanCursor      string
	sweepInProgress bool
	sweepScopesKey  string
	sweepAccum      map[string]OfferedMessage
	liveItems       map[string]OfferedMessage
	coveredScopes   map[string]bool
}

func newRelayManager(cfg RelayConfig, defaultStorage *Storage) (*RelayManager, error) {
	if err := cfg.MTLS.Validate(); err != nil {
		return nil, err
	}
	if cfg.FixedTLSRole != "" && cfg.FixedTLSRole != TLSRoleHost && cfg.FixedTLSRole != TLSRoleEmbedded {
		return nil, ErrInvalidTLSRole
	}
	if cfg.Source == nil && defaultStorage != nil {
		cfg.Source = defaultStorage
	}
	if cfg.Sink == nil && defaultStorage != nil {
		cfg.Sink = defaultStorage
	}
	if cfg.ScopeResolver == nil {
		return nil, ErrMissingScopeResolver
	}
	cfg.Limits = cfg.Limits.Normalize()
	if cfg.MaxRelayFrameBytes <= 0 {
		cfg.MaxRelayFrameBytes = DefaultRelayMaxFrameBytes
	}
	if cfg.MaxRelayFrameBytes > MaxRelayFrameBytesCap {
		cfg.MaxRelayFrameBytes = MaxRelayFrameBytesCap
	}
	if cfg.MaxBufferedBytesPerDir <= 0 {
		cfg.MaxBufferedBytesPerDir = DefaultRelayBufferBytes
	}
	if cfg.MaxBufferedBytesPerDir < cfg.MaxRelayFrameBytes*2 {
		cfg.MaxBufferedBytesPerDir = cfg.MaxRelayFrameBytes * 2
	}
	if cfg.PollTimeout <= 0 {
		cfg.PollTimeout = DefaultRelayPollTimeout
	}
	if cfg.IdleTimeout <= 0 {
		idle := 2*cfg.PollTimeout + 15*time.Second
		if idle < DefaultMinRelayIdleTimeout {
			idle = DefaultMinRelayIdleTimeout
		}
		cfg.IdleTimeout = idle
	}
	if cfg.OutboxScanInterval <= 0 {
		cfg.OutboxScanInterval = DefaultOutboxScanInterval
	}
	if cfg.MaxActivePaths <= 0 {
		cfg.MaxActivePaths = DefaultMaxActiveRelayPaths
	}
	if cfg.MaxPathsPerSubject <= 0 {
		cfg.MaxPathsPerSubject = DefaultMaxPathsPerSubject
	}

	coord := cfg.Coordinator
	if coord == nil && cfg.Sink != nil {
		coord = NewAttemptCoordinator(CoordinatorConfig{
			Sink:             cfg.Sink,
			OwnerIdleTimeout: cfg.OwnerIdleTimeout,
			AttemptTTL:       cfg.AttemptTTL,
		})
	}

	rm := &RelayManager{
		cfg:           cfg,
		coord:         coord,
		paths:         make(map[string]*relayPath),
		stopScanCh:    make(chan struct{}),
		scanWakeCh:    make(chan struct{}, 1),
		scanDoneCh:    make(chan struct{}),
		liveItems:     make(map[string]OfferedMessage),
		coveredScopes: make(map[string]bool),
	}
	go rm.runSharedOutboxScanner()
	return rm, nil
}

// Close shuts down the shared outbox scanner and terminates all active live relay paths.
func (rm *RelayManager) Close() error {
	rm.mu.Lock()
	if rm.closed {
		rm.mu.Unlock()
		return nil
	}
	rm.closed = true
	close(rm.stopScanCh)
	active := make([]*relayPath, 0, len(rm.paths))
	for _, p := range rm.paths {
		active = append(active, p)
	}
	rm.paths = make(map[string]*relayPath)
	rm.mu.Unlock()

	<-rm.scanDoneCh
	for _, p := range active {
		p.close()
	}
	if rm.coord != nil {
		rm.coord.AbortAll()
	}
	return nil
}

// NotifyOutboxReady triggers an immediate out-of-band check across active paths without waiting for the next tick.
func (rm *RelayManager) NotifyOutboxReady() {
	select {
	case rm.scanWakeCh <- struct{}{}:
	default:
	}
}

// ScanCount returns the total number of shared outbox discovery scans executed by the backend.
func (rm *RelayManager) ScanCount() uint64 {
	return rm.scanCount.Load()
}

// HandshakeFailures returns the count of failed inner mTLS 1.3 or HELLO handshakes.
func (rm *RelayManager) HandshakeFailures() uint64 {
	return rm.handshakeFailures.Load()
}

// PeakBufferedBytes returns the high-water mark of bytes buffered in any single relay pipe direction.
func (rm *RelayManager) PeakBufferedBytes() int64 {
	return rm.peakBufferedBytes.Load()
}

// Coordinator returns the shared AttemptCoordinator managing active multi-chunk leases across paths.
func (rm *RelayManager) Coordinator() *AttemptCoordinator {
	return rm.coord
}

// ActivePathCount returns the number of currently open live relay paths.
func (rm *RelayManager) ActivePathCount() int {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return len(rm.paths)
}

// CloseSessionPaths immediately closes every active relay path bound to sessionKey (e.g. on logout).
func (rm *RelayManager) CloseSessionPaths(sessionKey string) int {
	if strings.TrimSpace(sessionKey) == "" {
		return 0
	}
	rm.mu.Lock()
	var victims []*relayPath
	for _, p := range rm.paths {
		if p.ownerSessionKey == sessionKey {
			victims = append(victims, p)
		}
	}
	rm.mu.Unlock()
	for _, p := range victims {
		p.close()
	}
	return len(victims)
}

// CloseSubjectPaths immediately closes every active relay path bound to subject.
func (rm *RelayManager) CloseSubjectPaths(subject string) int {
	if strings.TrimSpace(subject) == "" {
		return 0
	}
	rm.mu.Lock()
	var victims []*relayPath
	for _, p := range rm.paths {
		if p.ownerSubject == subject {
			victims = append(victims, p)
		}
	}
	rm.mu.Unlock()
	for _, p := range victims {
		p.close()
	}
	return len(victims)
}

// reapIdlePaths closes any relay path whose last HTTP activity is older than rm.cfg.IdleTimeout.
func (rm *RelayManager) reapIdlePaths() int {
	if rm.cfg.IdleTimeout <= 0 {
		return 0
	}
	cutoff := time.Now().Add(-rm.cfg.IdleTimeout).UnixNano()
	rm.mu.Lock()
	var stale []*relayPath
	for _, p := range rm.paths {
		if p.lastActivity.Load() <= cutoff {
			stale = append(stale, p)
		}
	}
	rm.mu.Unlock()
	for _, p := range stale {
		p.close()
	}
	return len(stale)
}

func (rm *RelayManager) recordPeak(cur int64) {
	for {
		old := rm.peakBufferedBytes.Load()
		if cur <= old || rm.peakBufferedBytes.CompareAndSwap(old, cur) {
			return
		}
	}
}

// resolveScopesForPrincipal invokes the configured ScopeResolver (failing closed on empty/invalid scopes).
func (rm *RelayManager) resolveScopesForPrincipal(p Principal) ([]string, error) {
	peerID := rm.cfg.MTLS.ExpectedPeerIdentity
	scopes, err := rm.cfg.ScopeResolver(p, peerID)
	if err != nil || len(scopes) == 0 {
		return nil, ErrForbidden
	}
	out := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		if err := ValidateExchangeScope(sc); err != nil {
			return nil, ErrForbidden
		}
		out = append(out, sc)
	}
	return out, nil
}

// runSharedOutboxScanner executes ONE configurable periodic scan across all active paths,
// advancing a bounded cursor fairly across pages and scopes while feeding a shared in-memory
// snapshot so awakened paths never redundantly enumerate the underlying outbox.
// Browser GET /read requests never invoke this scanner.
func (rm *RelayManager) runSharedOutboxScanner() {
	defer close(rm.scanDoneCh)

	ticker := time.NewTicker(rm.cfg.OutboxScanInterval)
	defer ticker.Stop()

	scanOnce := func() {
		rm.reapIdlePaths()
		if rm.coord != nil {
			rm.coord.SweepExpired()
		}
		if rm.cfg.Source == nil {
			return
		}
		rm.mu.Lock()
		if len(rm.paths) == 0 {
			rm.mu.Unlock()
			return
		}
		scopeUnionMap := make(map[string]struct{})
		snapshot := make([]*relayPath, 0, len(rm.paths))
		for _, p := range rm.paths {
			snapshot = append(snapshot, p)
			for _, sc := range p.getAgreedScopes() {
				scopeUnionMap[sc] = struct{}{}
			}
		}
		rm.mu.Unlock()

		if len(scopeUnionMap) == 0 {
			return
		}
		unionScopes := make([]string, 0, len(scopeUnionMap))
		for sc := range scopeUnionMap {
			unionScopes = append(unionScopes, sc)
		}
		sort.Strings(unionScopes)
		scopesKey := strings.Join(unionScopes, "\x00")

		rm.discMu.RLock()
		cursor := rm.scanCursor
		rm.discMu.RUnlock()

		rm.scanCount.Add(1)
		items, nextCursor, err := rm.cfg.Source.ListEligible(unionScopes, cursor, MaxOfferPageCount, MaxOfferPageBytes)
		if err != nil {
			return
		}

		readyScopes := make(map[string]struct{}, len(items))
		rm.discMu.Lock()
		for _, sc := range unionScopes {
			rm.coveredScopes[sc] = true
		}
		if cursor == "" {
			rm.sweepInProgress = true
			rm.sweepScopesKey = scopesKey
			rm.sweepAccum = make(map[string]OfferedMessage, len(items))
		} else if rm.sweepInProgress && rm.sweepScopesKey != scopesKey {
			// Active scope set changed mid-sweep: keep advancing cursor fairly without pruning unscanned scopes.
			rm.sweepInProgress = false
			rm.sweepAccum = nil
		}
		for _, it := range items {
			canon := it.Key.CanonicalString()
			rm.liveItems[canon] = it
			if rm.sweepInProgress {
				rm.sweepAccum[canon] = it
			}
			readyScopes[it.Key.ExchangeScope] = struct{}{}
		}
		if nextCursor == "" {
			if rm.sweepInProgress && rm.sweepScopesKey == scopesKey {
				_, unionHasWild := scopeUnionMap[BlindCourierScope]
				for canon, existing := range rm.liveItems {
					_, inUnion := scopeUnionMap[existing.Key.ExchangeScope]
					if unionHasWild || inUnion {
						if _, stillPresent := rm.sweepAccum[canon]; !stillPresent {
							delete(rm.liveItems, canon)
						}
					}
				}
			}
			rm.scanCursor = ""
			rm.sweepInProgress = false
			rm.sweepAccum = nil
		} else {
			rm.scanCursor = nextCursor
		}
		rm.discMu.Unlock()

		if len(readyScopes) == 0 {
			return
		}
		for _, p := range snapshot {
			for _, sc := range p.getAgreedScopes() {
				if sc == BlindCourierScope {
					p.triggerWake()
					break
				}
				if _, match := readyScopes[sc]; match {
					p.triggerWake()
					break
				}
			}
		}
	}

	for {
		select {
		case <-rm.stopScanCh:
			return
		case <-ticker.C:
			scanOnce()
		case <-rm.scanWakeCh:
			scanOnce()
		}
	}
}

// ensureScopesCovered performs a single coalesced bounded scan if any scope in allowedScopes
// has not yet been scanned by the shared scanner (e.g. first tab opening for a new user).
func (rm *RelayManager) ensureScopesCovered(allowedScopes []string) error {
	if rm.cfg.Source == nil || len(allowedScopes) == 0 {
		return nil
	}
	var missing []string
	rm.discMu.RLock()
	if rm.coveredScopes[BlindCourierScope] {
		rm.discMu.RUnlock()
		return nil
	}
	for _, sc := range allowedScopes {
		if !rm.coveredScopes[sc] {
			missing = append(missing, sc)
		}
	}
	rm.discMu.RUnlock()
	if len(missing) == 0 {
		return nil
	}

	rm.ensureMu.Lock()
	defer rm.ensureMu.Unlock()

	missing = missing[:0]
	rm.discMu.RLock()
	if rm.coveredScopes[BlindCourierScope] {
		rm.discMu.RUnlock()
		return nil
	}
	for _, sc := range allowedScopes {
		if !rm.coveredScopes[sc] {
			missing = append(missing, sc)
		}
	}
	rm.discMu.RUnlock()
	if len(missing) == 0 {
		return nil
	}

	sort.Strings(missing)
	rm.scanCount.Add(1)
	items, _, err := rm.cfg.Source.ListEligible(missing, "", MaxOfferPageCount, MaxOfferPageBytes)
	if err != nil {
		return err
	}
	rm.discMu.Lock()
	for _, sc := range missing {
		rm.coveredScopes[sc] = true
	}
	for _, it := range items {
		rm.liveItems[it.Key.CanonicalString()] = it
	}
	rm.discMu.Unlock()
	return nil
}

// sharedDiscoverySource wraps rm.cfg.Source so every live relayPath reads eligible offers
// from RelayManager's shared bounded discovery snapshot rather than enumerating the outbox per path.
type sharedDiscoverySource struct {
	rm *RelayManager
}

func (s *sharedDiscoverySource) SourceCapabilities() SourceCapabilities {
	return s.rm.cfg.Source.SourceCapabilities()
}

func (s *sharedDiscoverySource) ListEligible(allowedScopes []string, cursor string, maxCount int, maxBytes int) ([]OfferedMessage, string, error) {
	if len(allowedScopes) == 0 {
		return nil, "", nil
	}
	if err := s.rm.ensureScopesCovered(allowedScopes); err != nil {
		return nil, "", err
	}
	if maxCount <= 0 {
		maxCount = MaxOfferPageCount
	}
	if maxBytes <= 0 {
		maxBytes = MaxOfferPageBytes
	}
	allowAll := false
	scopeSet := make(map[string]struct{}, len(allowedScopes))
	for _, sc := range allowedScopes {
		if sc == BlindCourierScope {
			allowAll = true
		}
		scopeSet[sc] = struct{}{}
	}

	s.rm.discMu.RLock()
	candidates := make([]sortableOffered, 0, len(s.rm.liveItems))
	for canon, it := range s.rm.liveItems {
		if !allowAll {
			if _, ok := scopeSet[it.Key.ExchangeScope]; !ok {
				continue
			}
		}
		if cursor != "" && canon <= cursor {
			continue
		}
		candidates = append(candidates, sortableOffered{sortKey: canon, item: it})
	}
	s.rm.discMu.RUnlock()

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].sortKey < candidates[j].sortKey
	})

	var page []OfferedMessage
	usedBytes := 0
	for i, c := range candidates {
		cost := len(c.item.DescriptorBytes) + 5
		if len(page) >= maxCount || (len(page) > 0 && usedBytes+cost > maxBytes) {
			return page, pageLastSortKey(candidates, i-1), nil
		}
		page = append(page, c.item)
		usedBytes += cost
	}
	return page, "", nil
}

func (s *sharedDiscoverySource) StreamRange(key ScopedKey, descriptorRef [32]byte, offset uint64, length uint64, w io.Writer) error {
	return s.rm.cfg.Source.StreamRange(key, descriptorRef, offset, length, w)
}

func (s *sharedDiscoverySource) Retire(ack AckConfirmation) error {
	if err := s.rm.cfg.Source.Retire(ack); err != nil {
		return err
	}
	s.rm.discMu.Lock()
	delete(s.rm.liveItems, ack.Key.CanonicalString())
	if s.rm.sweepAccum != nil {
		delete(s.rm.sweepAccum, ack.Key.CanonicalString())
	}
	s.rm.discMu.Unlock()
	return nil
}

// -----------------------------------------------------------------------------
// Single Live Relay Path Instance (Owns Bounded Pipes + mTLS 1.3 + Endpoint)
// -----------------------------------------------------------------------------

type relayPath struct {
	id              string
	rm              *RelayManager
	role            TLSRole
	ownerSubject    string
	ownerSessionKey string
	permittedScopes []string
	agreedScopesMu  sync.RWMutex
	agreedScopes    []string
	inbound         *boundedBytePipe // Browser POST /write -> tlsConn.Read
	outbound        *boundedBytePipe // tlsConn.Write -> Browser GET /read
	wakeCh          chan struct{}
	ctx             context.Context
	cancel          context.CancelFunc
	doneCh          chan struct{}
	closeOnce       sync.Once
	createdAt       time.Time
	lastActivity    atomic.Int64 // UnixNano of most recent HTTP activity (/open, /read, /write, /wake)
	writeInFlight   atomic.Bool  // Rejects concurrent /write requests on the same path before reading body
}

func (p *relayPath) touch() {
	p.lastActivity.Store(time.Now().UnixNano())
}

func (p *relayPath) setAgreedScopes(scopes []string) {
	p.agreedScopesMu.Lock()
	p.agreedScopes = append([]string(nil), scopes...)
	p.agreedScopesMu.Unlock()
}

func (p *relayPath) getAgreedScopes() []string {
	p.agreedScopesMu.RLock()
	defer p.agreedScopesMu.RUnlock()
	return append([]string(nil), p.agreedScopes...)
}

func (p *relayPath) triggerWake() {
	select {
	case p.wakeCh <- struct{}{}:
	default:
	}
}

func (p *relayPath) matchesOwner(caller Principal) bool {
	if p.ownerSubject == "" || caller.Subject != p.ownerSubject {
		return false
	}
	if p.ownerSessionKey != "" && caller.SessionKey != p.ownerSessionKey {
		return false
	}
	return true
}

// stillAuthorizedForScopes checks that every scope bound to this live path (both permittedScopes
// and any negotiated agreedScopes) is still present in currentScopes. Partial revocation returns false.
func (p *relayPath) stillAuthorizedForScopes(currentScopes []string) bool {
	if len(currentScopes) == 0 {
		return false
	}
	curSet := make(map[string]struct{}, len(currentScopes))
	for _, sc := range currentScopes {
		curSet[sc] = struct{}{}
	}
	for _, bound := range p.permittedScopes {
		if _, ok := curSet[bound]; !ok {
			return false
		}
	}
	for _, agreed := range p.getAgreedScopes() {
		if _, ok := curSet[agreed]; !ok {
			return false
		}
	}
	return true
}

func (p *relayPath) close() {
	p.closeOnce.Do(func() {
		p.cancel()
		_ = p.inbound.Close()
		_ = p.outbound.Close()
		p.rm.mu.Lock()
		delete(p.rm.paths, p.id)
		p.rm.mu.Unlock()
	})
}

type relayDuplexStream struct {
	r *boundedBytePipe
	w *boundedBytePipe
}

func (s *relayDuplexStream) Read(b []byte) (int, error)            { return s.r.Read(b) }
func (s *relayDuplexStream) Write(b []byte) (int, error)           { return s.w.Write(b) }
func (s *relayDuplexStream) SetReadDeadline(t time.Time) error     { return s.r.SetReadDeadline(t) }
func (s *relayDuplexStream) SetWriteDeadline(t time.Time) error    { return s.w.SetWriteDeadline(t) }
func (s *relayDuplexStream) Close() error {
	_ = s.w.CloseWrite()
	_ = s.r.Close()
	return nil
}

func (rm *RelayManager) openPath(principal Principal, requestedRole string) (*relayPath, error) {
	scopes, err := rm.resolveScopesForPrincipal(principal)
	if err != nil {
		return nil, err
	}

	var role TLSRole
	if rm.cfg.FixedTLSRole != "" {
		role = rm.cfg.FixedTLSRole
		if requestedRole != "" && TLSRole(requestedRole) != role {
			return nil, fmt.Errorf("%w: server requires role %q, got %q", ErrInvalidTLSRole, role, requestedRole)
		}
	} else {
		role = TLSRole(strings.TrimSpace(requestedRole))
		if role != TLSRoleHost && role != TLSRoleEmbedded {
			return nil, ErrInvalidTLSRole
		}
	}

	var pathSource MessageSource
	if rm.cfg.Source != nil {
		pathSource = &sharedDiscoverySource{rm: rm}
	}

	ep, err := NewEndpoint(EndpointConfig{
		LocalIdentity:         rm.cfg.MTLS.LocalIdentity,
		PeerIdentity:          rm.cfg.MTLS.ExpectedPeerIdentity,
		AllowedScopes:         scopes,
		SessionPrincipal:      principal,
		Limits:                rm.cfg.Limits,
		Source:                pathSource,
		Sink:                  rm.cfg.Sink,
		Coordinator:           rm.coord,
		AdmissionPolicy:       rm.cfg.AdmissionPolicy,
		PeerSigningPublicKey:  rm.cfg.PeerSigningPublicKey,
		PeerSigningPublicKeys: rm.cfg.PeerSigningPublicKeys,
		VerifyObjectSignature: rm.cfg.VerifyObjectSignature,
		OnAccepted:            rm.cfg.OnAccepted,
		OnRetired:             rm.cfg.OnRetired,
		OnRefusal:             rm.cfg.OnRefusal,
	})
	if err != nil {
		return nil, err
	}

	var rawID [24]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		return nil, err
	}
	pathID := hex.EncodeToString(rawID[:])

	now := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	p := &relayPath{
		id:              pathID,
		rm:              rm,
		role:            role,
		ownerSubject:    principal.Subject,
		ownerSessionKey: principal.SessionKey,
		permittedScopes: scopes,
		inbound:         newBoundedBytePipe(rm.cfg.MaxBufferedBytesPerDir, rm.recordPeak),
		outbound:        newBoundedBytePipe(rm.cfg.MaxBufferedBytesPerDir, rm.recordPeak),
		wakeCh:          make(chan struct{}, 1),
		ctx:             ctx,
		cancel:          cancel,
		doneCh:          make(chan struct{}),
		createdAt:       now,
	}
	p.lastActivity.Store(now.UnixNano())

	rm.reapIdlePaths()

	var evictVictim *relayPath
	rm.mu.Lock()
	if rm.closed {
		rm.mu.Unlock()
		cancel()
		return nil, ErrRelayClosed
	}
	subjectCount := 0
	var oldestSameSession *relayPath
	for _, existing := range rm.paths {
		if existing.ownerSubject == principal.Subject {
			subjectCount++
			if principal.SessionKey != "" && existing.ownerSessionKey == principal.SessionKey {
				if oldestSameSession == nil || existing.createdAt.Before(oldestSameSession.createdAt) {
					oldestSameSession = existing
				}
			}
		}
	}
	if subjectCount >= rm.cfg.MaxPathsPerSubject {
		if oldestSameSession != nil {
			delete(rm.paths, oldestSameSession.id)
			evictVictim = oldestSameSession
		} else {
			rm.mu.Unlock()
			cancel()
			return nil, ErrRelayPathCapReached
		}
	}
	if len(rm.paths) >= rm.cfg.MaxActivePaths {
		rm.mu.Unlock()
		cancel()
		if evictVictim != nil {
			evictVictim.close()
		}
		return nil, ErrRelayPathCapReached
	}
	rm.paths[pathID] = p
	rm.mu.Unlock()
	if evictVictim != nil {
		evictVictim.close()
	}

	go func() {
		defer close(p.doneCh)
		defer func() {
			// Close outbound write side so browser drains any final TLS Alert bytes before receiving 410 Gone,
			// and unregister path once drained or after a short grace window.
			_ = p.outbound.CloseWrite()
			_ = p.inbound.Close()
			go func() {
				time.Sleep(250 * time.Millisecond)
				p.close()
			}()
		}()

		rawStream := &relayDuplexStream{r: p.inbound, w: p.outbound}
		hsCtx, hsCancel := context.WithTimeout(ctx, 30*time.Second)
		tlsConn, hsErr := EstablishMTLSStream(hsCtx, rawStream, role, rm.cfg.MTLS)
		hsCancel()
		if hsErr != nil {
			rm.handshakeFailures.Add(1)
			return
		}
		defer func() {
			// Bound TLS close_notify so a disappeared browser with a full outbound pipe can never deadlock teardown.
			if ctx.Err() != nil {
				_ = p.outbound.Close()
			} else {
				_ = tlsConn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
			}
			_ = tlsConn.Close()
		}()

		_, sessErr := ep.RunLiveSession(ctx, tlsConn, p.wakeCh, func(agreed []string) {
			p.setAgreedScopes(agreed)
		})
		if sessErr != nil && (errors.Is(sessErr, ErrNoCommonScope) || errors.Is(sessErr, ErrPeerIdentityMismatch) || errors.Is(sessErr, ErrUnsupportedProfile)) {
			rm.handshakeFailures.Add(1)
		}
	}()

	return p, nil
}

// -----------------------------------------------------------------------------
// HTTP Route Handlers for Same-Origin Relay Byte-Stream Mapping
// -----------------------------------------------------------------------------

type relayOpenRequest struct {
	Role string `json:"role"`
}

type relayOpenResponse struct {
	PathID         string `json:"path_id"`
	Role           string `json:"role"`
	MaxFrameBytes  int    `json:"max_frame_bytes"`
	PollTimeoutMs  int64  `json:"poll_timeout_ms"`
}

func (h *Handler) handleRelayOpen(w http.ResponseWriter, r *http.Request, principal Principal) {
	if h.relay == nil {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req relayOpenRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid relay open request"})
			return
		}
	}

	p, err := h.relay.openPath(principal, req.Role)
	if err != nil {
		switch {
		case errors.Is(err, ErrForbidden):
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		case errors.Is(err, ErrInvalidTLSRole):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		case errors.Is(err, ErrRelayPathCapReached):
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to initialize relay path"})
		}
		return
	}

	writeJSON(w, http.StatusOK, relayOpenResponse{
		PathID:        p.id,
		Role:          string(p.role),
		MaxFrameBytes: h.relay.cfg.MaxRelayFrameBytes,
		PollTimeoutMs: h.relay.cfg.PollTimeout.Milliseconds(),
	})
}

func (h *Handler) lookupOwnedRelayPath(w http.ResponseWriter, r *http.Request, principal Principal) (*relayPath, bool) {
	if h.relay == nil {
		http.NotFound(w, r)
		return nil, false
	}
	pathID := strings.TrimSpace(r.PathValue("path_id"))
	if len(pathID) == 0 || len(pathID) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid path_id"})
		return nil, false
	}
	h.relay.mu.Lock()
	p, ok := h.relay.paths[pathID]
	h.relay.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusGone, map[string]string{"error": "relay path closed"})
		return nil, false
	}
	if !p.matchesOwner(principal) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden: relay path owned by another session"})
		return nil, false
	}
	// Re-verify principal's complete scope grant on every request so partial or full revocation closes the path immediately.
	curScopes, err := h.relay.resolveScopesForPrincipal(principal)
	if err != nil || !p.stillAuthorizedForScopes(curScopes) {
		p.close()
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return nil, false
	}
	return p, true
}

func (h *Handler) handleRelayRead(w http.ResponseWriter, r *http.Request, principal Principal) {
	p, ok := h.lookupOwnedRelayPath(w, r, principal)
	if !ok {
		return
	}
	p.touch()
	defer p.touch()

	maxRead := h.relay.cfg.MaxRelayFrameBytes
	if qMax := strings.TrimSpace(r.URL.Query().Get("max_bytes")); qMax != "" {
		n, err := strconv.Atoi(qMax)
		if err != nil || n <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid max_bytes query parameter"})
			return
		}
		if n < maxRead {
			maxRead = n
		}
	}

	// NOTE: Browser reads NEVER trigger an outbox filesystem scan; they read strictly from p.outbound!
	chunk, eof, err := p.outbound.PollRead(r.Context(), maxRead, h.relay.cfg.PollTimeout)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		p.close()
		writeJSON(w, http.StatusGone, map[string]string{"error": "relay path closed"})
		return
	}
	if len(chunk) > 0 {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(chunk)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(chunk)
		return
	}
	if eof {
		p.close()
		writeJSON(w, http.StatusGone, map[string]string{"error": "relay stream closed"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleRelayWrite(w http.ResponseWriter, r *http.Request, principal Principal) {
	p, ok := h.lookupOwnedRelayPath(w, r, principal)
	if !ok {
		return
	}
	p.touch()
	defer p.touch()

	seqRaw := strings.TrimSpace(r.Header.Get("X-UMAI-Seq"))
	seq, err := strconv.ParseUint(seqRaw, 10, 64)
	if err != nil || seq == 0 {
		p.close()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing or invalid X-UMAI-Seq header"})
		return
	}

	// Guard against concurrent /write amplification and out-of-sequence frames BEFORE reading up to 2 MiB of body.
	if !p.writeInFlight.CompareAndSwap(false, true) {
		p.close()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "concurrent relay write on same path"})
		return
	}
	defer p.writeInFlight.Store(false)

	if expectedSeq, open := p.inbound.ExpectedSeq(); !open {
		p.close()
		writeJSON(w, http.StatusGone, map[string]string{"error": "relay path closed"})
		return
	} else if seq != expectedSeq {
		p.close()
		writeJSON(w, http.StatusConflict, map[string]string{"error": fmt.Sprintf("%v: got %d, want %d", ErrRelaySequence, seq, expectedSeq)})
		return
	}

	maxFrame := int64(h.relay.cfg.MaxRelayFrameBytes)
	r.Body = http.MaxBytesReader(w, r.Body, maxFrame)
	payload, readErr := io.ReadAll(r.Body)
	if readErr != nil {
		p.close()
		if isMaxBytesError(readErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "relay frame exceeds max_frame_bytes"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed reading relay frame body"})
		return
	}
	if len(payload) == 0 {
		p.close()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "empty relay frame body"})
		return
	}

	if err := p.inbound.WriteSequenced(r.Context(), seq, payload); err != nil {
		p.close()
		if errors.Is(err, ErrRelaySequence) || errors.Is(err, ErrRelayBufferFull) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusGone, map[string]string{"error": "relay path closed"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]uint64{"accepted_seq": seq})
}

func (h *Handler) handleRelayWake(w http.ResponseWriter, r *http.Request, principal Principal) {
	p, ok := h.lookupOwnedRelayPath(w, r, principal)
	if !ok {
		return
	}
	p.touch()
	p.triggerWake()
	writeJSON(w, http.StatusOK, map[string]bool{"woken": true})
}

func (h *Handler) handleRelayClose(w http.ResponseWriter, r *http.Request, principal Principal) {
	if h.relay == nil {
		http.NotFound(w, r)
		return
	}
	pathID := strings.TrimSpace(r.PathValue("path_id"))
	h.relay.mu.Lock()
	p, ok := h.relay.paths[pathID]
	h.relay.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]bool{"closed": true})
		return
	}
	if !p.matchesOwner(principal) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	p.close()
	writeJSON(w, http.StatusOK, map[string]bool{"closed": true})
}

// -----------------------------------------------------------------------------
// Bounded Byte Pipe (Enforces Monotonic Inbound Seq & Backpressured Outbound)
// -----------------------------------------------------------------------------

type pipeTimeoutError struct{}

func (pipeTimeoutError) Error() string   { return "i/o timeout" }
func (pipeTimeoutError) Timeout() bool   { return true }
func (pipeTimeoutError) Temporary() bool { return true }
func (pipeTimeoutError) Unwrap() error   { return os.ErrDeadlineExceeded }

type boundedBytePipe struct {
	mu            sync.Mutex
	cond          *sync.Cond
	buf           []byte
	maxCap        int
	nextWriteSeq  uint64
	writeClosed   bool
	hardClosed    bool
	readDeadline  time.Time
	writeDeadline time.Time
	readTimer     *time.Timer
	writeTimer    *time.Timer
	onPeak        func(int64)
}

func newBoundedBytePipe(maxCap int, onPeak func(int64)) *boundedBytePipe {
	bp := &boundedBytePipe{
		maxCap:       maxCap,
		nextWriteSeq: 1,
		onPeak:       onPeak,
	}
	bp.cond = sync.NewCond(&bp.mu)
	return bp
}

func (bp *boundedBytePipe) ExpectedSeq() (uint64, bool) {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	if bp.writeClosed || bp.hardClosed {
		return 0, false
	}
	return bp.nextWriteSeq, true
}

func (bp *boundedBytePipe) SetReadDeadline(t time.Time) error {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	bp.readDeadline = t
	if bp.readTimer != nil {
		bp.readTimer.Stop()
		bp.readTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			bp.cond.Broadcast()
		} else {
			bp.readTimer = time.AfterFunc(d, func() {
				bp.mu.Lock()
				bp.cond.Broadcast()
				bp.mu.Unlock()
			})
		}
	}
	return nil
}

func (bp *boundedBytePipe) SetWriteDeadline(t time.Time) error {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	bp.writeDeadline = t
	if bp.writeTimer != nil {
		bp.writeTimer.Stop()
		bp.writeTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			bp.cond.Broadcast()
		} else {
			bp.writeTimer = time.AfterFunc(d, func() {
				bp.mu.Lock()
				bp.cond.Broadcast()
				bp.mu.Unlock()
			})
		}
	}
	return nil
}

func (bp *boundedBytePipe) deadlinePassedLocked(dl time.Time) bool {
	return !dl.IsZero() && !time.Now().Before(dl)
}

func (bp *boundedBytePipe) WriteSequenced(ctx context.Context, seq uint64, data []byte) error {
	bp.mu.Lock()
	defer bp.mu.Unlock()

	if bp.writeClosed || bp.hardClosed {
		return ErrRelayClosed
	}
	if seq != bp.nextWriteSeq {
		bp.hardClosed = true
		bp.writeClosed = true
		bp.cond.Broadcast()
		return fmt.Errorf("%w: got %d, want %d", ErrRelaySequence, seq, bp.nextWriteSeq)
	}
	if len(data) > bp.maxCap {
		bp.hardClosed = true
		bp.writeClosed = true
		bp.cond.Broadcast()
		return ErrRelayBufferFull
	}

	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			bp.mu.Lock()
			bp.cond.Broadcast()
			bp.mu.Unlock()
		case <-doneWatch:
		}
	}()

	for len(bp.buf)+len(data) > bp.maxCap && !bp.writeClosed && !bp.hardClosed && ctx.Err() == nil {
		bp.cond.Wait()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if bp.writeClosed || bp.hardClosed {
		return ErrRelayClosed
	}

	bp.buf = append(bp.buf, data...)
	bp.nextWriteSeq++
	if bp.onPeak != nil {
		bp.onPeak(int64(len(bp.buf)))
	}
	bp.cond.Broadcast()
	return nil
}

func (bp *boundedBytePipe) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	bp.mu.Lock()
	defer bp.mu.Unlock()

	written := 0
	for len(p) > 0 {
		for len(bp.buf) >= bp.maxCap && !bp.writeClosed && !bp.hardClosed && !bp.deadlinePassedLocked(bp.writeDeadline) {
			bp.cond.Wait()
		}
		if bp.writeClosed || bp.hardClosed {
			return written, io.ErrClosedPipe
		}
		if bp.deadlinePassedLocked(bp.writeDeadline) {
			return written, pipeTimeoutError{}
		}
		space := bp.maxCap - len(bp.buf)
		take := len(p)
		if take > space {
			take = space
		}
		bp.buf = append(bp.buf, p[:take]...)
		p = p[take:]
		written += take
		if bp.onPeak != nil {
			bp.onPeak(int64(len(bp.buf)))
		}
		bp.cond.Broadcast()
	}
	return written, nil
}

func (bp *boundedBytePipe) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	bp.mu.Lock()
	defer bp.mu.Unlock()

	for len(bp.buf) == 0 && !bp.writeClosed && !bp.hardClosed && !bp.deadlinePassedLocked(bp.readDeadline) {
		bp.cond.Wait()
	}
	if bp.hardClosed && len(bp.buf) == 0 {
		return 0, io.EOF
	}
	if len(bp.buf) == 0 && bp.writeClosed {
		return 0, io.EOF
	}
	if len(bp.buf) == 0 && bp.deadlinePassedLocked(bp.readDeadline) {
		return 0, pipeTimeoutError{}
	}
	n := copy(p, bp.buf)
	bp.drainLocked(n)
	bp.cond.Broadcast()
	return n, nil
}

func (bp *boundedBytePipe) PollRead(ctx context.Context, maxBytes int, timeout time.Duration) ([]byte, bool, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	doneWatch := make(chan struct{})
	defer close(doneWatch)

	var timedOut atomic.Bool
	go func() {
		select {
		case <-ctx.Done():
			bp.mu.Lock()
			bp.cond.Broadcast()
			bp.mu.Unlock()
		case <-timer.C:
			timedOut.Store(true)
			bp.mu.Lock()
			bp.cond.Broadcast()
			bp.mu.Unlock()
		case <-doneWatch:
		}
	}()

	bp.mu.Lock()
	defer bp.mu.Unlock()

	for len(bp.buf) == 0 && !bp.writeClosed && !bp.hardClosed && !timedOut.Load() && ctx.Err() == nil {
		bp.cond.Wait()
	}
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	if len(bp.buf) > 0 {
		take := len(bp.buf)
		if take > maxBytes {
			take = maxBytes
		}
		out := make([]byte, take)
		copy(out, bp.buf[:take])
		bp.drainLocked(take)
		bp.cond.Broadcast()
		return out, false, nil
	}
	if bp.writeClosed || bp.hardClosed {
		return nil, true, nil
	}
	return nil, false, nil
}

func (bp *boundedBytePipe) drainLocked(n int) {
	if n >= len(bp.buf) {
		bp.buf = bp.buf[:0]
		return
	}
	remaining := len(bp.buf) - n
	copy(bp.buf[:remaining], bp.buf[n:])
	bp.buf = bp.buf[:remaining]
}

func (bp *boundedBytePipe) CloseWrite() error {
	bp.mu.Lock()
	bp.writeClosed = true
	bp.cond.Broadcast()
	bp.mu.Unlock()
	return nil
}

func (bp *boundedBytePipe) Close() error {
	bp.mu.Lock()
	bp.writeClosed = true
	bp.hardClosed = true
	bp.buf = nil
	if bp.readTimer != nil {
		bp.readTimer.Stop()
		bp.readTimer = nil
	}
	if bp.writeTimer != nil {
		bp.writeTimer.Stop()
		bp.writeTimer = nil
	}
	bp.cond.Broadcast()
	bp.mu.Unlock()
	return nil
}
