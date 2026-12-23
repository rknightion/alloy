package vault

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.uber.org/atomic"

	"github.com/grafana/alloy/internal/component"
	"github.com/grafana/alloy/internal/runtime/componenttest"
	"github.com/grafana/alloy/internal/util"
	"github.com/grafana/alloy/syntax"
	"github.com/grafana/alloy/syntax/alloytypes"
)

// fakeVault is a fake Vault server. login and read return the HTTP status and
// response of the nth login and the nth read of database/creds/app, counted
// from 1. auth is the auth token which was used for the read.
type fakeVault struct {
	login func(n int64) (int, vaultReply)
	read  func(n int64, auth string) (int, vaultReply)

	logins, reads, exports atomic.Int64
	latest                 atomic.Value
}

type vaultReply map[string]any

func loginReply(n int64, leaseSeconds int) (int, vaultReply) {
	return http.StatusOK, vaultReply{"auth": vaultReply{
		"client_token":   fmt.Sprintf("login-%d", n),
		"lease_duration": leaseSeconds,
	}}
}

func leaseReply(n int64, auth string, leaseSeconds int) (int, vaultReply) {
	return http.StatusOK, vaultReply{
		"lease_id":       fmt.Sprintf("database/creds/app/%d", n),
		"lease_duration": leaseSeconds,
		"data":           vaultReply{"username": fmt.Sprintf("user-%d", n), "login": auth},
	}
}

func (v *fakeVault) data() map[string]alloytypes.Secret {
	return v.latest.Load().(Exports).Data
}

// start creates remote.vault with read_mode set to logical and runs it in the
// background. It returns the error of creating the component.
func (v *fakeVault) start(t *testing.T) error {
	t.Helper()

	reply := func(w http.ResponseWriter, status int, body vaultReply) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/auth/fake/login", func(w http.ResponseWriter, _ *http.Request) {
		status, body := v.login(v.logins.Inc())
		reply(w, status, body)
	})
	mux.HandleFunc("GET /v1/database/creds/app", func(w http.ResponseWriter, r *http.Request) {
		status, body := v.read(v.reads.Inc(), r.Header.Get("X-Vault-Token"))
		reply(w, status, body)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	var args Arguments
	require.NoError(t, syntax.Unmarshal(fmt.Appendf(nil, `
		server    = "%s"
		read_mode = "logical"
		path      = "database/creds/app"

		auth.custom {
			path = "auth/fake/login"
			data = {}
		}
	`, srv.URL), &args))

	c, err := New(component.Options{
		ID:         "remote.vault.test",
		Logger:     util.TestLogger(t),
		Registerer: prometheus.NewRegistry(),
		OnStateChange: func(e component.Exports) {
			v.latest.Store(e)
			v.exports.Inc()
		},
	}, args)
	if err != nil {
		return err
	}
	componenttest.RunInBackground(t, c.Run)
	return nil
}

func Test_logicalStore_ReadsPath(t *testing.T) {
	v := &fakeVault{
		login: func(n int64) (int, vaultReply) { return loginReply(n, 3600) },
		read:  func(n int64, auth string) (int, vaultReply) { return leaseReply(n, auth, 3600) },
	}
	require.NoError(t, v.start(t))
	require.Equal(t, map[string]alloytypes.Secret{"username": "user-1", "login": "login-1"}, v.data())
}

func Test_logicalStore_NoSecret(t *testing.T) {
	for name, body := range map[string]vaultReply{
		"empty":    {},
		"warnings": {"warnings": []string{"no secret here"}},
	} {
		t.Run(name, func(t *testing.T) {
			v := &fakeVault{
				login: func(n int64) (int, vaultReply) { return loginReply(n, 3600) },
				read:  func(int64, string) (int, vaultReply) { return http.StatusNotFound, body },
			}
			require.ErrorContains(t, v.start(t), "no secret found")
		})
	}
}

// Test_logicalStore_AdvisoryTTL checks a KV v1 secret with a ttl, which has a
// lease duration but no lease.
func Test_logicalStore_AdvisoryTTL(t *testing.T) {
	v := &fakeVault{
		login: func(n int64) (int, vaultReply) { return loginReply(n, 3600) },
		read: func(int64, string) (int, vaultReply) {
			return http.StatusOK, vaultReply{"lease_duration": 3600, "data": vaultReply{"key": "value"}}
		},
	}
	require.NoError(t, v.start(t))
	require.Never(t, func() bool { return v.exports.Load() > 1 }, 500*time.Millisecond, 20*time.Millisecond,
		"secret without a lease was read again")
}

func Test_Arguments_ReadMode(t *testing.T) {
	tests := []struct {
		name, cfg, readMode, err string
	}{
		{name: "default", cfg: `key = "a"`, readMode: "kv_v2"},
		{name: "logical", cfg: `read_mode = "logical"`, readMode: "logical"},
		{name: "logical with key", cfg: "read_mode = \"logical\"\nkey = \"a\"", err: "key can't be used"},
		{name: "unknown", cfg: `read_mode = "kv"`, err: "unrecognized read_mode"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var args Arguments
			err := syntax.Unmarshal([]byte(tt.cfg+`
				server = "http://localhost"
				path   = "secret"
				auth.token { token = "t" }
			`), &args)
			if tt.err != "" {
				require.ErrorContains(t, err, tt.err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.readMode, args.ReadMode)
		})
	}
}
