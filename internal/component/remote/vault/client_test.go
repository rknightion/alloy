package vault

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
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
	login  func(n int64) (int, vaultReply)
	read   func(n int64, auth string) (int, vaultReply)
	socket string            // Optional. The path of a Unix socket to listen on.
	env    map[string]string // Optional. Environment variables to set.

	logins, reads atomic.Int64

	mut     sync.Mutex
	exports []map[string]alloytypes.Secret // Every export of the component.
	auths   []string                       // The auth token of every read.
}

type vaultReply map[string]any

func loginReply(n int64, leaseSeconds int) (int, vaultReply) {
	return http.StatusOK, vaultReply{"auth": vaultReply{
		"client_token":   fmt.Sprintf("login-%d", n),
		"lease_duration": leaseSeconds,
	}}
}

func leaseReply(n int64, auth string) (int, vaultReply) {
	return http.StatusOK, vaultReply{
		"lease_id":       fmt.Sprintf("database/creds/app/%d", n),
		"lease_duration": 3600,
		"data":           vaultReply{"username": fmt.Sprintf("user-%d", n), "login": auth},
	}
}

// exported returns a summary of every export, such as user-1/login-1.
func (v *fakeVault) exported() []string {
	v.mut.Lock()
	defer v.mut.Unlock()

	var res []string
	for _, data := range v.exports {
		res = append(res, fmt.Sprintf("%s/%s", string(data["username"]), string(data["login"])))
	}
	return res
}

// readLogins returns the auth token which each read was made with.
func (v *fakeVault) readLogins() []string {
	v.mut.Lock()
	defer v.mut.Unlock()

	return slices.Clone(v.auths)
}

// start creates remote.vault with read_mode set to logical and runs it in the
// background.
func (v *fakeVault) start(t *testing.T) (*Component, error) {
	t.Helper()
	clearVaultEnv(t)
	for name, value := range v.env {
		t.Setenv(name, value)
	}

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
		auth := r.Header.Get("X-Vault-Token")
		v.mut.Lock()
		v.auths = append(v.auths, auth)
		v.mut.Unlock()

		status, body := v.read(v.reads.Inc(), auth)
		reply(w, status, body)
	})
	srv := httptest.NewUnstartedServer(mux)
	address := "http://" + srv.Listener.Addr().String()
	if v.socket != "" {
		listener, err := net.Listen("unix", v.socket)
		require.NoError(t, err)
		require.NoError(t, srv.Listener.Close())
		srv.Listener = listener
		address = "unix://" + v.socket
	}
	srv.Start()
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
	`, address), &args))

	c, err := New(component.Options{
		ID:         "remote.vault.test",
		Logger:     util.TestLogger(t),
		Registerer: prometheus.NewRegistry(),
		OnStateChange: func(e component.Exports) {
			v.mut.Lock()
			defer v.mut.Unlock()
			v.exports = append(v.exports, e.(Exports).Data)
		},
	}, args)
	if err != nil {
		return nil, err
	}
	componenttest.RunInBackground(t, c.Run)
	return c, nil
}

func Test_logicalStore_ReadsPath(t *testing.T) {
	v := &fakeVault{
		login: func(n int64) (int, vaultReply) { return loginReply(n, 3600) },
		read:  func(n int64, auth string) (int, vaultReply) { return leaseReply(n, auth) },
	}
	_, err := v.start(t)
	require.NoError(t, err)
	require.Equal(t, []string{"user-1/login-1"}, v.exported())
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
			_, err := v.start(t)
			require.ErrorContains(t, err, "no secret found")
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
	_, err := v.start(t)
	require.NoError(t, err)
	require.Never(t, func() bool { return v.reads.Load() > 1 }, 500*time.Millisecond, 20*time.Millisecond,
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
