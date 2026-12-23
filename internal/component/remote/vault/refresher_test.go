package vault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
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

	cli, err := vault.NewClient(vault.DefaultConfig())
	require.NoError(t, err)

	tm, err := newTokenManager(tokenManagerOptions{
		Log:            util.TestLogger(t),
		Client:         cli,
		Getter:         getter,
		ReadCounter:    prometheus.NewCounter(prometheus.CounterOpts{Name: "reads"}),
		RefreshCounter: prometheus.NewCounter(prometheus.CounterOpts{Name: "refreshes"}),
	})
	require.NoError(t, err)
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
	cli, err := vault.NewClient(vault.DefaultConfig())
	require.NoError(t, err)

	tm, err := newTokenManager(tokenManagerOptions{
		Log:    util.TestLogger(t),
		Client: cli,
		Getter: func(ctx context.Context, _ *vault.Client) (*vault.Secret, error) {
			return &vault.Secret{}, ctx.Err()
		},
		ReadCounter:    prometheus.NewCounter(prometheus.CounterOpts{Name: "reads"}),
		RefreshCounter: prometheus.NewCounter(prometheus.CounterOpts{Name: "refreshes"}),
	})
	require.NoError(t, err)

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

	t.Run("leased", func(t *testing.T) {
		v := &fakeVault{
			login: login,
			read:  func(n int64, auth string) (int, vaultReply) { return leaseReply(n, auth, 3600) },
		}
		c, err := v.start(t)
		require.NoError(t, err)
		requireExports(t, c, v, "user-1/login-1", "user-2/login-2")
	})

	t.Run("not leased", func(t *testing.T) {
		v := &fakeVault{
			login: login,
			read: func(n int64, auth string) (int, vaultReply) {
				status, body := leaseReply(n, auth, 0)
				delete(body, "lease_id")
				return status, body
			},
		}
		c, err := v.start(t)
		require.NoError(t, err)
		require.Eventually(t, func() bool { return v.logins.Load() == 2 }, 10*time.Second, 20*time.Millisecond)
		requireExports(t, c, v, "user-1/login-1")
	})
}

// Test_tokenManager_LoginDuringRead checks a login which happens while a secret
// is read. The result of that read is already outdated, so it must be replaced
// without being exported, even if replacing it fails at first.
func Test_tokenManager_LoginDuringRead(t *testing.T) {
	reading, finishRead := newGate(), newGate()
	defer finishRead.open()
	v := &fakeVault{
		login: func(n int64) (int, vaultReply) { return loginReply(n, 3600) },
		read: func(n int64, auth string) (int, vaultReply) {
			switch n {
			case 2:
				reading.open()
				finishRead.wait()
			case 3:
				return http.StatusForbidden, vaultReply{"errors": []string{"try again"}}
			}
			return leaseReply(n, auth, 3600)
		},
	}
	c, err := v.start(t)
	require.NoError(t, err)

	// Do what the lifecycle watchers do when both leases end.
	go c.secretManager.updateTokenWithRetry(t.Context())
	reading.wait()
	require.True(t, c.authManager.updateTokenWithRetry(t.Context()))
	c.authManager.onReplaced()
	finishRead.open()

	requireExports(t, c, v, "user-1/login-1", "user-4/login-2")
	require.EqualValues(t, 4, v.reads.Load())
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
				finishLogin.wait()
			}
			return loginReply(n, 3600)
		},
		read: func(n int64, auth string) (int, vaultReply) { return leaseReply(n, auth, 3600) },
	}
	c, err := v.start(t)
	require.NoError(t, err)

	go c.authManager.updateTokenWithRetry(t.Context())
	loggingIn.wait()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	require.NoError(t, c.secretManager.updateToken(ctx))
	require.Equal(t, []string{"user-1/login-1", "user-2/login-1"}, v.exported())
}

// Test_tokenManager_RenewedDebugInfo checks that a late renewal of an earlier
// token doesn't replace the debug info of the current one.
func Test_tokenManager_RenewedDebugInfo(t *testing.T) {
	cli, err := vault.NewClient(vault.DefaultConfig())
	require.NoError(t, err)

	var calls atomic.Int32
	tm, err := newTokenManager(tokenManagerOptions{
		Log:    util.TestLogger(t),
		Client: cli,
		Getter: func(context.Context, *vault.Client) (*vault.Secret, error) {
			return &vault.Secret{RequestID: fmt.Sprintf("request-%d", calls.Inc())}, nil
		},
		ReadCounter:    prometheus.NewCounter(prometheus.CounterOpts{Name: "reads"}),
		RefreshCounter: prometheus.NewCounter(prometheus.CounterOpts{Name: "refreshes"}),
	})
	require.NoError(t, err)

	earlier := tm.token
	require.NoError(t, tm.updateToken(t.Context()))
	tm.updateRenewedDebugInfo(earlier, time.Now())
	require.Equal(t, "request-2", tm.DebugInfo().LatestRequestID)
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

func (g gate) wait() { <-g.ch }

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
