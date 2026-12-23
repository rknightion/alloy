package vault

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/grafana/dskit/backoff"
	vault "github.com/hashicorp/vault/api"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.uber.org/atomic"

	"github.com/grafana/alloy/internal/component"
	"github.com/grafana/alloy/internal/util"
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

	t.Run("idle", func(t *testing.T) {
		v := &fakeVault{
			login: login,
			read:  func(n int64, auth string) (int, vaultReply) { return leaseReply(n, auth, 3600) },
		}
		require.NoError(t, v.start(t))
		requireSecret(t, v, "user-2", "login-2")
	})

	// The lease of the first secret ends, and the read which replaces it is
	// still using the first login when the second login succeeds.
	t.Run("during a read", func(t *testing.T) {
		v := &fakeVault{login: login}
		v.read = func(n int64, auth string) (int, vaultReply) {
			switch n {
			case 1:
				return leaseReply(n, auth, 1)
			case 2:
				for deadline := time.Now().Add(10 * time.Second); v.logins.Load() < 2 && time.Now().Before(deadline); {
					time.Sleep(time.Millisecond)
				}
				time.Sleep(100 * time.Millisecond)
			case 3:
				return http.StatusForbidden, vaultReply{"errors": []string{"try again"}}
			}
			return leaseReply(n, auth, 3600)
		}
		require.NoError(t, v.start(t))
		requireSecret(t, v, "user-4", "login-2")
	})
}

// requireSecret waits for a secret and checks that it isn't replaced again.
func requireSecret(t *testing.T, v *fakeVault, username, login alloytypes.Secret) {
	t.Helper()

	want := map[string]alloytypes.Secret{"username": username, "login": login}
	require.Eventually(t, func() bool { return maps.Equal(want, v.data()) }, 10*time.Second, 20*time.Millisecond,
		"expected secret was not exported")
	require.Never(t, func() bool { return !maps.Equal(want, v.data()) }, 500*time.Millisecond, 20*time.Millisecond,
		"secret was replaced again")
}
