package vault

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/atomic"

	"github.com/grafana/alloy/internal/runtime/componenttest"
	"github.com/grafana/alloy/internal/util"
	"github.com/grafana/alloy/syntax"
	"github.com/grafana/alloy/syntax/alloytypes"
)

// dynamicVault is a fake Vault server with a secrets engine which issues a new
// credential, under a new lease, for every read of database/creds/app.
type dynamicVault struct {
	*httptest.Server

	logins, reads atomic.Int64
}

func newDynamicVault(t *testing.T, authLeaseSeconds int) *dynamicVault {
	t.Helper()

	v := &dynamicVault{}
	reply := func(w http.ResponseWriter, body map[string]any) {
		_ = json.NewEncoder(w).Encode(body)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/auth/fake/login", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"auth": map[string]any{
			"client_token":   fmt.Sprintf("login-%d", v.logins.Inc()),
			"lease_duration": authLeaseSeconds,
			"renewable":      false,
		}})
	})
	mux.HandleFunc("GET /v1/database/creds/app", func(w http.ResponseWriter, r *http.Request) {
		n := v.reads.Inc()
		reply(w, map[string]any{
			"lease_id":       fmt.Sprintf("database/creds/app/%d", n),
			"lease_duration": 3600,
			"renewable":      true,
			"data": map[string]any{
				"username": fmt.Sprintf("user-%d", n),
				"login":    r.Header.Get("X-Vault-Token"),
			},
		})
	})
	mux.HandleFunc("PUT /v1/sys/leases/renew", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"lease_id": "renewed", "lease_duration": 3600, "renewable": true})
	})

	v.Server = httptest.NewServer(mux)
	t.Cleanup(v.Close)
	return v
}

func (v *dynamicVault) run(t *testing.T) *componenttest.Controller {
	t.Helper()

	var args Arguments
	require.NoError(t, syntax.Unmarshal(fmt.Appendf(nil, `
		server = "%s"
		read_mode = "logical"
		path   = "database/creds/app"

		auth.custom {
			path = "auth/fake/login"
			data = {}
		}
	`, v.URL), &args))

	ctrl, err := componenttest.NewControllerFromID(util.TestLogger(t), "remote.vault")
	require.NoError(t, err)

	ctx := componenttest.TestContext(t)
	go func() {
		_ = ctrl.Run(ctx, args)
	}()

	require.NoError(t, ctrl.WaitRunning(time.Minute))
	require.NoError(t, ctrl.WaitExports(time.Minute))
	return ctrl
}

func Test_Logical_ReadsPathAsGiven(t *testing.T) {
	ctrl := newDynamicVault(t, 3600).run(t)

	require.Equal(t, Exports{Data: map[string]alloytypes.Secret{
		"username": "user-1",
		"login":    "login-1",
	}}, ctrl.Exports())
}

// Test_Logical_ReplacesSecretWithAuthToken checks that a leased secret is
// retrieved again when remote.vault has to log in again. Vault revokes a lease
// together with the auth token which created it, however long the lease is.
func Test_Logical_ReplacesSecretWithAuthToken(t *testing.T) {
	ctrl := newDynamicVault(t, 2).run(t)

	require.Eventually(t, func() bool {
		data := ctrl.Exports().(Exports).Data
		return data["username"] != "user-1" && data["login"] != "login-1"
	}, 10*time.Second, 50*time.Millisecond, "leased secret was not replaced after a new login")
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
