package vault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grafana/dskit/backoff"
	vault "github.com/hashicorp/vault/api"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.uber.org/atomic"

	"github.com/grafana/alloy/internal/component"
	"github.com/grafana/alloy/internal/runtime/componenttest"
	"github.com/grafana/alloy/internal/util"
	"github.com/grafana/alloy/syntax"
	"github.com/grafana/alloy/syntax/alloytypes"
)

// Test_tokenManager_RetriesAfterExpiredLeaseCannotBeReplaced covers a Vault
// outage that outlasts a lease: once the lease expires, every attempt to get a
// new token fails until Vault is back, and the tokenManager must keep trying
// instead of giving up after the first failure.
func Test_tokenManager_RetriesAfterExpiredLeaseCannotBeReplaced(t *testing.T) {
	const failedAttempts = 2

	var calls atomic.Int32
	getter := func(_ context.Context, _ *vault.Client) (*vault.Secret, error) {
		n := calls.Inc()
		if n > 1 && n <= 1+failedAttempts {
			return nil, errors.New("vault unavailable")
		}
		return &vault.Secret{LeaseID: "lease", LeaseDuration: 1, Renewable: false}, nil
	}

	tm := newTestTokenManager(t, tokenSource{Client: newTestClient(t), Getter: getter})
	tm.retryBackoff = backoff.Config{MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go tm.Run(ctx)

	require.Eventually(t, func() bool {
		return calls.Load() >= 2+failedAttempts &&
			tm.CurrentHealth().Health == component.HealthTypeHealthy
	}, 10*time.Second, 20*time.Millisecond, "token was not retrieved again after Vault came back")
}

// Test_tokenManager_CanceledUpdateKeepsHealth checks that an update which was
// canceled because a newer one succeeded doesn't report the token as unhealthy.
func Test_tokenManager_CanceledUpdateKeepsHealth(t *testing.T) {
	tm := newTestTokenManager(t, tokenSource{
		Client: newTestClient(t),
		Getter: func(ctx context.Context, _ *vault.Client) (*vault.Secret, error) {
			return &vault.Secret{}, ctx.Err()
		},
	})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, tm.updateToken(ctx), context.Canceled)
	require.Equal(t, component.HealthTypeHealthy, tm.CurrentHealth().Health)
}

// Test_tokenManager_ReplacesSecretOfEarlierLogin checks that a leased secret is
// retrieved again after a new login. Vault revokes a lease together with the
// auth token which created it, however long the lease is.
func Test_tokenManager_ReplacesSecretOfEarlierLogin(t *testing.T) {
	// Only the first login expires during the test.
	login := func(n int64) (int, vaultReply) {
		if n == 1 {
			return loginReply(n, 2)
		}
		return loginReply(n, 3600)
	}

	v := &fakeVault{
		login: login,
		read:  func(n int64, auth string) (int, vaultReply) { return leaseReply(n, auth) },
	}
	c, err := v.start(t)
	require.NoError(t, err)
	requireExports(t, c, v, "user-1/login-1", "user-2/login-2")
}

// Test_tokenManager_KeepsUnleasedSecret checks that a new login only replaces a
// secret which has a lease.
func Test_tokenManager_KeepsUnleasedSecret(t *testing.T) {
	for leaseID, replaced := range map[string]bool{"": false, "lease": true} {
		login := newTestClient(t)
		tm := newTestTokenManager(t, tokenSource{
			Client:      newTestClient(t),
			LoginClient: login,
			Getter: func(context.Context, *vault.Client) (*vault.Secret, error) {
				return &vault.Secret{LeaseID: leaseID}, nil
			},
		})
		login.SetToken("new login")

		l := tm.updateLifecycle(t.Context(), lifecycle{}, true)
		defer l.stop()
		require.Equal(t, replaced, l.replacing, "lease ID %q", leaseID)
	}
}

// Test_tokenManager_LoginDuringRead checks a login which happens while a secret
// is read. A secret which was read with the earlier login is already outdated, so
// it must be replaced without being exported.
func Test_tokenManager_LoginDuringRead(t *testing.T) {
	// start reads the secret again in the background, and returns a channel with
	// the result.
	start := func(t *testing.T, c *Component) chan error {
		done := make(chan error, 1)
		go func() { done <- c.secretManager.updateToken(t.Context()) }()
		return done
	}
	login := func(t *testing.T, c *Component) {
		require.NoError(t, c.authManager.updateToken(t.Context()))
		c.authManager.onReplaced()
	}

	t.Run("before the request", func(t *testing.T) {
		reading, finishRead := newGate(), newGate()
		defer finishRead.open()
		v := &fakeVault{
			login: func(n int64) (int, vaultReply) { return loginReply(n, 3600) },
			read:  func(n int64, auth string) (int, vaultReply) { return leaseReply(n, auth) },
		}
		c, err := v.start(t)
		require.NoError(t, err)

		c.secretManager.mut.Lock()
		getter := c.secretManager.source.Getter
		c.secretManager.source.Getter = func(ctx context.Context, cli *vault.Client) (*vault.Secret, error) {
			reading.open()
			finishRead.wait(t)
			return getter(ctx, cli)
		}
		c.secretManager.mut.Unlock()

		done := start(t, c)
		reading.wait(t)
		login(t, c)
		finishRead.open()

		require.NoError(t, receive(t, done))
		requireExports(t, c, v, "user-1/login-1", "user-3/login-2")
		require.Equal(t, []string{"login-1", "login-1", "login-2"}, v.readLogins())
	})

	t.Run("before the response", func(t *testing.T) {
		reading, finishRead := newGate(), newGate()
		defer finishRead.open()
		v := &fakeVault{
			login: func(n int64) (int, vaultReply) { return loginReply(n, 3600) },
			read: func(n int64, auth string) (int, vaultReply) {
				switch n {
				case 2:
					reading.open()
					finishRead.wait(t)
				case 3:
					return http.StatusForbidden, vaultReply{"errors": []string{"try again"}}
				}
				return leaseReply(n, auth)
			},
		}
		c, err := v.start(t)
		require.NoError(t, err)

		done := start(t, c)
		reading.wait(t)
		login(t, c)
		finishRead.open()

		require.Error(t, receive(t, done))
		requireExports(t, c, v, "user-1/login-1", "user-4/login-2")
		require.Equal(t, []string{"login-1", "login-1", "login-2", "login-2"}, v.readLogins())
	})
}

// Test_tokenManager_LoginDuringEveryRead checks that a secret which is outdated
// after every read is reported, and is replaced once a read is fast enough.
func Test_tokenManager_LoginDuringEveryRead(t *testing.T) {
	var (
		calls atomic.Int32
		login = newTestClient(t)
	)
	tm := newTestTokenManager(t, tokenSource{
		Client:      newTestClient(t),
		LoginClient: login,
		Getter: func(context.Context, *vault.Client) (*vault.Secret, error) {
			n := calls.Inc()
			if n == 2 || n == 3 {
				login.SetToken(fmt.Sprintf("login-%d", n))
			}
			return &vault.Secret{LeaseID: fmt.Sprintf("lease-%d", n)}, nil
		},
	})
	earlier := tm.token

	require.ErrorContains(t, tm.updateToken(t.Context()), "auth token was replaced")
	require.EqualValues(t, 3, calls.Load())
	require.Same(t, earlier, tm.token)
	require.Equal(t, component.HealthTypeUnhealthy, tm.CurrentHealth().Health)

	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	require.True(t, tm.replaceToken(ctx, earlier))
	require.Equal(t, "lease-4", tm.token.LeaseID)
	require.Equal(t, component.HealthTypeHealthy, tm.CurrentHealth().Health)
}

// Test_tokenManager_ReadDuringLogin checks that a login which hangs doesn't stop
// the secret from being read.
func Test_tokenManager_ReadDuringLogin(t *testing.T) {
	loggingIn, finishLogin := newGate(), newGate()
	defer finishLogin.open()
	v := &fakeVault{
		login: func(n int64) (int, vaultReply) {
			if n == 2 {
				loggingIn.open()
				finishLogin.wait(t)
			}
			return loginReply(n, 3600)
		},
		read: func(n int64, auth string) (int, vaultReply) { return leaseReply(n, auth) },
	}
	c, err := v.start(t)
	require.NoError(t, err)

	login, read := make(chan error, 1), make(chan error, 1)
	go func() { login <- c.authManager.updateToken(t.Context()) }()
	loggingIn.wait(t)

	go func() { read <- c.secretManager.updateToken(t.Context()) }()
	require.NoError(t, receive(t, read))
	require.Equal(t, []string{"user-1/login-1", "user-2/login-1"}, v.exported())

	finishLogin.open()
	require.NoError(t, receive(t, login))
}

// Test_tokenManager_ReplacedDuringReload checks that a token which expires while
// a changed configuration is applied isn't replaced twice.
func Test_tokenManager_ReplacedDuringReload(t *testing.T) {
	var calls atomic.Int32
	reloading, finishReload := newGate(), newGate()
	defer finishReload.open()
	source := tokenSource{
		Client: newTestClient(t),
		Getter: func(context.Context, *vault.Client) (*vault.Secret, error) {
			if calls.Inc() == 2 {
				reloading.open()
				finishReload.wait(t)
			}
			return &vault.Secret{}, nil
		},
	}
	tm := newTestTokenManager(t, source)
	earlier := tm.token

	reloaded, replaced := make(chan struct{}), make(chan bool, 1)
	go func() {
		tm.SetSource(source)
		close(reloaded)
	}()
	reloading.wait(t)

	go func() { replaced <- tm.replaceToken(t.Context(), earlier) }()
	finishReload.open()

	receive(t, reloaded)
	require.False(t, receive(t, replaced), "the new token was replaced")
	require.EqualValues(t, 2, calls.Load())
}

// Test_tokenManager_IgnoresTickFromBeforeReload checks that a tick which was
// already received when the configuration changed doesn't cause another read.
func Test_tokenManager_IgnoresTickFromBeforeReload(t *testing.T) {
	for _, interval := range []time.Duration{0, time.Hour} {
		var calls atomic.Int32
		source := tokenSource{
			Client: newTestClient(t),
			Getter: func(context.Context, *vault.Client) (*vault.Secret, error) {
				if calls.Inc() == 2 {
					return nil, errors.New("vault unavailable")
				}
				return &vault.Secret{}, nil
			},
			RefreshInterval: time.Hour,
		}
		tm := newTestTokenManager(t, source)

		tick := time.Now()
		source.RefreshInterval = interval
		tm.SetSource(source)
		tm.refresh(t.Context(), tick)
		require.EqualValues(t, 2, calls.Load(), "interval %s", interval)

		tm.refresh(t.Context(), time.Now())
		require.EqualValues(t, 3, calls.Load(), "interval %s", interval)
	}
}

// Test_tokenManager_RenewsAtIssuingServer checks that a lease isn't renewed at a
// new server if nothing could be read from that yet.
func Test_tokenManager_RenewsAtIssuingServer(t *testing.T) {
	renewed := make(chan string, 10)
	client := func(name string) *vault.Client {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			select {
			case renewed <- name:
			default:
			}
			fmt.Fprint(w, `{"lease_id": "lease", "lease_duration": 3600, "renewable": true}`)
		}))
		t.Cleanup(srv.Close)

		cli := newTestClient(t)
		require.NoError(t, cli.SetAddress(srv.URL))
		return cli
	}

	tm := newTestTokenManager(t, tokenSource{
		Client: client("old"),
		Getter: func(context.Context, *vault.Client) (*vault.Secret, error) {
			return &vault.Secret{LeaseID: "lease", LeaseDuration: 3600, Renewable: true}, nil
		},
	})
	tm.SetSource(tokenSource{
		Client: client("new"),
		Getter: func(context.Context, *vault.Client) (*vault.Secret, error) {
			return nil, errors.New("vault unavailable")
		},
	})

	// The watcher renews the lease as soon as it starts.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go tm.Run(ctx)
	require.Equal(t, "old", receive(t, renewed))
}

// Test_Component_SharesRateLimit checks that logins and reads don't get a rate
// limit each.
func Test_Component_SharesRateLimit(t *testing.T) {
	v := &fakeVault{
		login: func(n int64) (int, vaultReply) { return loginReply(n, 3600) },
		read:  func(n int64, auth string) (int, vaultReply) { return leaseReply(n, auth) },
		env:   map[string]string{vault.EnvRateLimit: "100:100"},
	}
	c, err := v.start(t)
	require.NoError(t, err)

	limiter := c.authManager.source.Client.Limiter()
	require.NotNil(t, limiter)
	require.Same(t, limiter, c.secretManager.source.Client.Limiter())
}

// Test_Component_UnixSocket checks that a login and a read at the same time don't
// share a transport. The Vault client changes the transport when it's created for
// a Unix socket, which the race detector reports if another client is using it.
func Test_Component_UnixSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix sockets may not be available")
	}
	t.Chdir(t.TempDir()) // An absolute path can be too long for a socket.

	v := &fakeVault{
		socket: "vault.sock",
		login:  func(n int64) (int, vaultReply) { return loginReply(n, 3600) },
		read:   func(n int64, auth string) (int, vaultReply) { return leaseReply(n, auth) },
	}
	c, err := v.start(t)
	require.NoError(t, err)

	for range 10 {
		login := make(chan error, 1)
		go func() { login <- c.authManager.updateToken(t.Context()) }()
		require.NoError(t, c.secretManager.updateToken(t.Context()))
		require.NoError(t, receive(t, login))
	}
}

// Test_tokenManager_RenewedDebugInfo checks that a late renewal of an earlier
// token doesn't replace the debug info of the current one.
func Test_tokenManager_RenewedDebugInfo(t *testing.T) {
	var calls atomic.Int32
	tm := newTestTokenManager(t, tokenSource{
		Client: newTestClient(t),
		Getter: func(context.Context, *vault.Client) (*vault.Secret, error) {
			return &vault.Secret{RequestID: fmt.Sprintf("request-%d", calls.Inc())}, nil
		},
	})
	earlier := tm.token
	require.NoError(t, tm.updateToken(t.Context()))
	tm.updateRenewedDebugInfo(earlier, time.Now())
	require.Equal(t, "request-2", tm.DebugInfo().LatestRequestID)
}

// newTestClient returns a client which ignores the Vault settings of the machine.
func newTestClient(t *testing.T) *vault.Client {
	t.Helper()
	clearVaultEnv(t)

	cli, err := vault.NewClient(vault.DefaultConfig())
	require.NoError(t, err)
	return cli
}

// newTestTokenManager returns a tokenManager which isn't running.
func newTestTokenManager(t *testing.T, source tokenSource) *tokenManager {
	t.Helper()

	tm, err := newTokenManager(tokenManagerOptions{
		tokenSource:    source,
		Log:            util.TestLogger(t),
		ReadCounter:    prometheus.NewCounter(prometheus.CounterOpts{Name: "reads"}),
		RefreshCounter: prometheus.NewCounter(prometheus.CounterOpts{Name: "refreshes"}),
	})
	require.NoError(t, err)
	return tm
}

// gate blocks wait until it's opened. Tests must defer open, so that a failure
// doesn't leave a request hanging, which would block closing the server.
type gate struct {
	ch   chan struct{}
	open func()
}

func newGate() gate {
	ch := make(chan struct{})
	return gate{ch: ch, open: sync.OnceFunc(func() { close(ch) })}
}

// wait may be called from any goroutine.
func (g gate) wait(t *testing.T) {
	select {
	case <-g.ch:
	case <-time.After(testTimeout):
		t.Error("timed out waiting for the gate to open")
	}
}

const testTimeout = 10 * time.Second

// receive returns the next value of ch, or fails the test if there is none.
func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()

	select {
	case v := <-ch:
		return v
	case <-time.After(testTimeout):
		require.FailNow(t, "timed out")
		panic("unreachable")
	}
}

// requireExports waits until the component is healthy and made the wanted
// exports, and checks that it doesn't make others.
func requireExports(t *testing.T, c *Component, v *fakeVault, want ...string) {
	t.Helper()

	require.Eventually(t, func() bool {
		return len(v.exported()) >= len(want) && c.CurrentHealth().Health == component.HealthTypeHealthy
	}, 10*time.Second, 20*time.Millisecond, "secret was not exported by a healthy component")
	require.Never(t, func() bool { return len(v.exported()) > len(want) }, 300*time.Millisecond, 20*time.Millisecond,
		"secret was read more often than needed")
	require.Equal(t, want, v.exported())
}

// Test_Update_ServerChange checks that a reread which happens while remote.vault
// logs in to a new server doesn't request the new path from the old server.
func Test_Update_ServerChange(t *testing.T) {
	var (
		loggingIn    atomic.Bool
		rereads      = make(chan struct{}, 1)
		oldServerGot atomic.String
	)
	oldServer := newKVServer(t, "old", func(r *http.Request) {
		if !loggingIn.Load() {
			return
		}
		if strings.HasSuffix(r.URL.Path, "/new") {
			oldServerGot.Store(r.URL.Path)
		}
		select {
		case rereads <- struct{}{}:
		default:
		}
	}, func() {})
	newServer := newKVServer(t, "new", func(r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/new") {
			t.Errorf("%s was read from the new server", r.URL.Path)
		}
	}, func() {
		// Hold the login until the old server was read twice. The first read may
		// have started before the update.
		loggingIn.Store(true)
		for range 2 {
			select {
			case <-rereads:
			case <-time.After(10 * time.Second):
				t.Error("old server was not read during the login")
			}
		}
	})

	args := func(server, key string) Arguments {
		var args Arguments
		require.NoError(t, syntax.Unmarshal(fmt.Appendf(nil, `
			server           = "%s"
			path             = "secret"
			key              = "%s"
			reread_frequency = "5ms"

			auth.custom {
				path = "auth/fake/login"
				data = {}
			}
		`, server, key), &args))
		return args
	}

	var latest atomic.Value
	c, err := New(component.Options{
		ID:            "remote.vault.test",
		Logger:        util.TestLogger(t),
		Registerer:    prometheus.NewRegistry(),
		OnStateChange: func(e component.Exports) { latest.Store(e) },
	}, args(oldServer.URL, "old"))
	require.NoError(t, err)
	componenttest.RunInBackground(t, c.Run)

	require.NoError(t, c.Update(args(newServer.URL, "new")))
	require.True(t, loggingIn.Load(), "new server was not logged in to")
	require.Empty(t, oldServerGot.Load(), "new path was read from the old server")
	require.Equal(t, Exports{Data: map[string]alloytypes.Secret{"value": "new"}}, latest.Load())
}

// clearVaultEnv hides the Vault settings of the machine from the client, because
// an agent address, a proxy or a rate limit would get between it and a fake server.
func clearVaultEnv(t *testing.T) {
	t.Helper()

	for _, env := range os.Environ() {
		if name, _, _ := strings.Cut(env, "="); strings.HasPrefix(name, "VAULT_") {
			t.Setenv(name, "")
		}
	}
}

// newKVServer returns a fake Vault server on which every KV v2 secret has the
// given value. onRead and onLogin are called before it replies.
func newKVServer(t *testing.T, value string, onRead func(*http.Request), onLogin func()) *httptest.Server {
	t.Helper()
	clearVaultEnv(t)

	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/auth/fake/login", func(w http.ResponseWriter, _ *http.Request) {
		onLogin()
		fmt.Fprint(w, `{"auth": {"client_token": "t", "lease_duration": 3600}}`)
	})
	mux.HandleFunc("GET /v1/secret/data/", func(w http.ResponseWriter, r *http.Request) {
		onRead(r)
		fmt.Fprintf(w, `{"data": {"data": {"value": %q}, "metadata": {"version": 1}}}`, value)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}
