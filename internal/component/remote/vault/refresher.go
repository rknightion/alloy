package vault

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/grafana/dskit/backoff"
	vault "github.com/hashicorp/vault/api"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/grafana/alloy/internal/component"
)

const tokenManagerInitializeTimeout = time.Minute

// defaultRetryBackoff paces retries after a token could not be renewed or
// retrieved again, for example while Vault is unavailable. MaxRetries is 0 so
// retries continue until they succeed.
var defaultRetryBackoff = backoff.Config{
	MinBackoff: time.Second,
	MaxBackoff: time.Minute,
	MaxRetries: 0,
}

type getTokenFunc func(ctx context.Context, client *vault.Client) (*vault.Secret, error)

// tokenSource is what a tokenManager needs to retrieve a token with one
// configuration. It's always replaced as a whole.
type tokenSource struct {
	// Client is used by Getter and to renew the token. Nothing else may use it.
	Client *vault.Client

	// LoginClient is the client of the tokenManager which logs in. Client gets its
	// auth token before every read. It must be nil if Getter logs in itself.
	LoginClient *vault.Client

	Getter getTokenFunc

	// RefreshInterval is how often to retrieve the token again, separate from
	// automatic renewal based on the token lease. 0 disables it.
	RefreshInterval time.Duration
}

// A tokenManager retrieves and manages the lifecycle of tokens. tokenManager,
// when running, will renew tokens before expiry, and will retrieve new tokens
// once expired tokens can no longer be renewed.
type tokenManager struct {
	log           *slog.Logger
	refreshTicker *ticker
	retryBackoff  backoff.Config
	onToken       func(*vault.Secret) // Optional. Called with every new token.
	onStateChange chan struct{}       // Written to when token changes.
	authReplaced  chan struct{}       // Written to when the auth token of LoginClient was replaced.
	onReplaced    func()              // Optional. Called when an expiring token was replaced.

	readCounter    prometheus.Counter
	refreshCounter prometheus.Counter

	mut       sync.RWMutex
	source    tokenSource
	sourceSet time.Time // When source was last replaced.

	token     *vault.Secret
	tokenCli  *vault.Client // The client which retrieved token, for renewing it.
	authToken string        // The auth token which was used to retrieve token.

	healthMut sync.RWMutex
	health    component.Health

	debugMut  sync.RWMutex
	debugInfo secretInfo
}

type tokenManagerOptions struct {
	tokenSource

	Log *slog.Logger

	ReadCounter, RefreshCounter prometheus.Counter

	// OnToken is called with every token which was retrieved, except for one that
	// is already outdated.
	OnToken func(*vault.Secret)

	// OnReplaced is called after a token that could no longer be renewed was
	// replaced by a new one. It must not block.
	OnReplaced func()
}

// newTokenManager creates a new, unstarted tokenManager. tokenManager will
// retrieve the initial token from getter.
func newTokenManager(opts tokenManagerOptions) (*tokenManager, error) {
	ctx, cancel := context.WithTimeout(context.Background(), tokenManagerInitializeTimeout)
	defer cancel()

	tm := &tokenManager{
		log:           opts.Log,
		refreshTicker: newTicker(opts.RefreshInterval),
		retryBackoff:  defaultRetryBackoff,
		onToken:       opts.OnToken,
		onStateChange: make(chan struct{}, 1),
		authReplaced:  make(chan struct{}, 1),
		onReplaced:    opts.OnReplaced,

		readCounter:    opts.ReadCounter,
		refreshCounter: opts.RefreshCounter,

		source: opts.tokenSource,
	}
	if err := tm.updateToken(ctx); err != nil {
		return nil, fmt.Errorf("failed to get token: %w", err)
	}
	return tm, nil
}

// updateToken attempts to update the token, logging an error if getting the
// token failed.
func (tm *tokenManager) updateToken(ctx context.Context) error {
	tm.mut.Lock()
	defer tm.mut.Unlock()

	return tm.updateTokenLocked(ctx)
}

// updateTokenLocked implements updateToken. mut must be held, so that health and
// debug info always describe the latest update.
func (tm *tokenManager) updateTokenLocked(ctx context.Context) error {
	// An update is canceled when another one made it unnecessary. It must not
	// replace the health which the other update reported.
	canceled := func() bool { return errors.Is(ctx.Err(), context.Canceled) }
	if canceled() {
		return ctx.Err()
	}

	token, authToken, err := tm.getToken(ctx)
	if err != nil {
		if canceled() {
			return err
		}
		tm.log.Error("failed to get token", "err", err)
		tm.updateHealth(component.Health{
			Health:     component.HealthTypeUnhealthy,
			Message:    fmt.Sprintf("failed to retrieve token: %s", err),
			UpdateTime: time.Now(),
		})
		tm.updateDebugInfo(tm.token, time.Now())
		return err
	}

	tm.token = token
	tm.tokenCli = tm.source.Client
	tm.authToken = authToken
	if tm.onToken != nil {
		tm.onToken(token)
	}

	tm.updateHealth(component.Health{
		Health:     component.HealthTypeHealthy,
		Message:    "retrieved token",
		UpdateTime: time.Now(),
	})
	tm.updateDebugInfo(token, time.Now())

	select {
	case tm.onStateChange <- struct{}{}:
	default:
	}
	return nil
}

// getToken retrieves a token, and returns it with the auth token which was used
// to retrieve it. mut must be held.
//
// Logins and reads don't wait for each other, so that a slow one can't hold up
// the other until a lease has ended. A leased token is therefore already outdated
// if the auth token was replaced while it was retrieved.
func (tm *tokenManager) getToken(ctx context.Context) (*vault.Secret, string, error) {
	source := tm.source
	if source.LoginClient == nil {
		token, err := source.Getter(ctx, source.Client)
		if err == nil {
			tm.readCounter.Inc()
		}
		return token, "", err
	}

	// Only try twice, because the caller has to report the failure and slow down
	// if this keeps happening.
	for range 2 {
		authToken := source.LoginClient.Token()
		source.Client.SetToken(authToken)

		token, err := source.Getter(ctx, source.Client)
		if err != nil {
			return nil, "", err
		}
		tm.readCounter.Inc()

		if !tm.leasedToEarlierAuth(token, authToken) {
			return token, authToken, nil
		}
		tm.log.Info("discarding leased token because the auth token was replaced while it was retrieved")
	}
	return nil, "", errors.New("auth token was replaced while the token was retrieved")
}

// replaceToken updates the token until that succeeds, ctx is canceled or another
// update has already replaced token. Errors are reported through health and debug
// info. It returns whether it replaced the token.
func (tm *tokenManager) replaceToken(ctx context.Context, token *vault.Secret) bool {
	bo := backoff.New(ctx, tm.retryBackoff)
	for bo.Ongoing() {
		tm.mut.Lock()
		if tm.token != token {
			tm.mut.Unlock()
			return false
		}
		err := tm.updateTokenLocked(ctx)
		tm.mut.Unlock()

		if err == nil {
			return true
		}
		bo.Wait()
	}
	return false
}

// AuthReplaced tells a running tokenManager that LoginClient has a new auth
// token, so that it can replace a token which is leased to the previous one.
func (tm *tokenManager) AuthReplaced() {
	select {
	case tm.authReplaced <- struct{}{}:
	default:
	}
}

// Run runs the tokenManager, blocking until the provided context is canceled.
func (tm *tokenManager) Run(ctx context.Context) {
	var current lifecycle
	defer func() { current.stop() }()

	for {
		select {
		case <-ctx.Done():
			return

		case tick := <-tm.refreshTicker.Chan():
			tm.refresh(ctx, tick)

		case <-tm.authReplaced:
			current = tm.updateLifecycle(ctx, current, false)

		case <-tm.onStateChange:
			current = tm.updateLifecycle(ctx, current, true)
		}
	}
}

// refresh updates the token because of a tick of refreshTicker. It ignores a tick
// from before the source was replaced, because that already updated the token and
// the interval may have changed.
func (tm *tokenManager) refresh(ctx context.Context, tick time.Time) {
	tm.mut.Lock()
	defer tm.mut.Unlock()

	if tick.Before(tm.sourceSet) {
		return
	}
	tm.log.Info("refreshing token")
	// Error is handled via setting health and debug info.
	_ = tm.updateTokenLocked(ctx)
}

// lifecycle is the background work for the current token: either renewing it, or
// replacing it because it's leased to an earlier auth token.
type lifecycle struct {
	cancel    context.CancelFunc
	replacing bool
}

func (l lifecycle) stop() {
	if l.cancel != nil {
		l.cancel()
	}
}

// updateLifecycle returns the lifecycle of the current token. It keeps the
// previous lifecycle if that's still right, and stops it otherwise. changed is
// whether the token was updated.
func (tm *tokenManager) updateLifecycle(ctx context.Context, previous lifecycle, changed bool) lifecycle {
	// Updates hold mut while they retrieve a token, so holding it here means that
	// an update is never canceled halfway, which could leave an unused lease.
	tm.mut.RLock()
	defer tm.mut.RUnlock()

	// An update may have finished while waiting for mut.
	select {
	case <-tm.onStateChange:
		changed = true
	default:
	}

	replace := tm.leasedToEarlierAuth(tm.token, tm.authToken)
	if !changed && (!replace || previous.replacing) {
		return previous
	}

	previous.stop()
	ctx, cancel := context.WithCancel(ctx)

	if replace {
		tm.log.Info("replacing leased token because the auth token which created it was replaced")
		// A successful update writes to onStateChange.
		go tm.replaceToken(ctx, tm.token)
	} else {
		tm.startLifecycleWatcher(ctx)
	}
	return lifecycle{cancel: cancel, replacing: replace}
}

// leasedToEarlierAuth returns whether token has a lease which was created by an
// auth token that is no longer in use. Vault revokes a lease together with
// the auth token that created it. mut must be held.
func (tm *tokenManager) leasedToEarlierAuth(token *vault.Secret, authToken string) bool {
	loginCli := tm.source.LoginClient
	return loginCli != nil && token != nil && token.LeaseID != "" && authToken != loginCli.Token()
}

func (tm *tokenManager) updateHealth(h component.Health) {
	tm.healthMut.Lock()
	defer tm.healthMut.Unlock()

	tm.health = h
}

func (tm *tokenManager) updateDebugInfo(token *vault.Secret, updateTime time.Time) {
	tm.debugMut.Lock()
	defer tm.debugMut.Unlock()

	tm.debugInfo = getSecretInfo(token, updateTime)
}

// updateRenewedDebugInfo updates the debug info after token was renewed, unless
// it was replaced in the meantime.
func (tm *tokenManager) updateRenewedDebugInfo(token *vault.Secret, renewedAt time.Time) {
	tm.mut.RLock()
	defer tm.mut.RUnlock()

	if tm.token == token {
		tm.updateDebugInfo(token, renewedAt)
	}
}

// startLifecycleWatcher renews the current token until ctx is canceled, and
// retrieves a new one once it can't be renewed any longer. mut must be held.
func (tm *tokenManager) startLifecycleWatcher(ctx context.Context) {
	token := tm.token
	if !needsLifecycleWatcher(token) {
		return
	}

	lw, err := tm.tokenCli.NewLifetimeWatcher(&vault.LifetimeWatcherInput{
		Secret:        token,
		RenewBehavior: vault.RenewBehaviorIgnoreErrors,
	})
	if err != nil {
		tm.log.Error("failed to create lifetime watcher, lease will not renew automatically", "err", err)
		return
	}

	go lw.Start()

	go func() {
		for {
			select {
			case <-ctx.Done():
				lw.Stop()
				return

			case <-lw.DoneCh():
				if ctx.Err() != nil {
					return
				}
				// The watcher is finished and a new one only starts after a
				// successful update, so a failed update has to be retried here
				// or the token is never retrieved again.
				if tm.replaceToken(ctx, token) && tm.onReplaced != nil {
					tm.onReplaced()
				}
				return

			case output := <-lw.RenewCh():
				tm.refreshCounter.Inc()
				tm.log.Debug("token has renewed")
				tm.updateRenewedDebugInfo(token, output.RenewedAt)
			}
		}
	}()
}

// needsLifecycleWatcher determines if a secret needs a lifecycle watcher.
// Secrets only need a lifecycle watcher if they are renewable or have a lease
// duration. A lease duration without a lease ID, such as the ttl of a KV v1
// secret, is only advisory and there is nothing to renew.
func needsLifecycleWatcher(secret *vault.Secret) bool {
	if secret == nil {
		return false
	}

	if secret.Auth != nil {
		return secret.Auth.Renewable || secret.Auth.LeaseDuration > 0
	}
	return secret.LeaseID != "" && (secret.Renewable || secret.LeaseDuration > 0)
}

// SetSource replaces the source of the token, and forces a new retrieval of the
// token.
func (tm *tokenManager) SetSource(source tokenSource) {
	tm.mut.Lock()
	defer tm.mut.Unlock()

	tm.source = source

	ctx, cancel := context.WithTimeout(context.Background(), tokenManagerInitializeTimeout)
	defer cancel()

	// Error is handled via setting health and debug info.
	_ = tm.updateTokenLocked(ctx)

	tm.refreshTicker.Reset(source.RefreshInterval)
	tm.sourceSet = time.Now()
}

// CurrentHealth returns the health of the tokenManager.
func (tm *tokenManager) CurrentHealth() component.Health {
	tm.healthMut.RLock()
	defer tm.healthMut.RUnlock()

	return tm.health
}

// DebugInfo returns the current DebugInfo for the tokenManager.
func (tm *tokenManager) DebugInfo() secretInfo {
	tm.debugMut.RLock()
	defer tm.debugMut.RUnlock()

	return tm.debugInfo
}

type secretInfo struct {
	LatestRequestID  string    `alloy:"latest_request_id,attr"`
	LastUpdateTime   time.Time `alloy:"last_update_time,attr"`
	SecretExpireTime time.Time `alloy:"secret_expire_time,attr"`
	Renewable        bool      `alloy:"renewable,attr"`
	Warnings         []string  `alloy:"warnings,attr"`
}

func getSecretInfo(secret *vault.Secret, updateTime time.Time) secretInfo {
	if secret == nil {
		return secretInfo{
			LastUpdateTime: updateTime,
			Warnings:       []string{"no secret necessary for configured auth mechanism"},
		}
	}

	return secretInfo{
		LatestRequestID:  secret.RequestID,
		LastUpdateTime:   updateTime,
		SecretExpireTime: secretExpireTime(secret),
		Renewable:        secret.Renewable,
		Warnings:         secret.Warnings,
	}
}

func secretExpireTime(secret *vault.Secret) time.Time {
	ttl, err := secret.TokenTTL()
	if err != nil || ttl == 0 {
		return time.Time{}
	}

	return time.Now().UTC().Add(ttl)
}
