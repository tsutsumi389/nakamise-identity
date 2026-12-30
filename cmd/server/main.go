// server は identity を起動する。
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"

	"connectrpc.com/connect"
	"github.com/tsutsumi389/nakamise-contracts/gen/go/nakamise/identity/v1/identityv1connect"
	"github.com/tsutsumi389/nakamise-service-kit/app"
	"github.com/tsutsumi389/nakamise-service-kit/config"
	"github.com/tsutsumi389/nakamise-service-kit/event"

	"github.com/tsutsumi389/nakamise-identity/db"
	"github.com/tsutsumi389/nakamise-identity/internal/account"
	"github.com/tsutsumi389/nakamise-identity/internal/login"
	"github.com/tsutsumi389/nakamise-identity/internal/token"
)

func main() {
	app.Main("identity", db.Migrations(), setup)
}

// setup は環境変数を読み、APIとイベントの処理を組み立てる。
func setup(a *app.App) error {
	env := map[string]string{}
	for _, key := range []string{"AUTH_ISSUER", "AUTH_AUDIENCE", "CLIENTS", "SIGNING_KEYS_FILE", "OIDC_ISSUER", "OIDC_CREDENTIALS_FILE", "OIDC_VIEWER_TOKEN_FILE"} {
		v, err := config.Require(key)
		if err != nil {
			return err
		}
		env[key] = v
	}
	clients, err := account.ParseClients(env["CLIENTS"])
	if err != nil {
		return err
	}
	keys, err := os.ReadFile(env["SIGNING_KEYS_FILE"])
	if err != nil {
		return fmt.Errorf("署名の鍵の読み取り: %w", err)
	}
	signer, err := token.NewSigner(env["AUTH_ISSUER"], env["AUTH_AUDIENCE"], keys)
	if err != nil {
		return err
	}
	provider, err := login.NewProvider(login.Config{
		Issuer: env["OIDC_ISSUER"], DialAddress: config.Get("OIDC_DIAL_ADDRESS", ""), CredentialsFile: env["OIDC_CREDENTIALS_FILE"],
		ViewerTokenFile: env["OIDC_VIEWER_TOKEN_FILE"],
	})
	if err != nil {
		return err
	}
	if email := config.Get("FIRST_ADMIN_EMAIL", ""); email != "" {
		if err := account.EnsureFirstAdmin(context.Background(), a.DB, email); err != nil {
			return err
		}
	}

	requireMFA, err := strconv.ParseBool(config.Get("REQUIRE_STAFF_MFA", "true"))
	if err != nil {
		return fmt.Errorf("REQUIRE_STAFF_MFA: %w", err)
	}
	h := &account.Login{DB: a.DB, Provider: provider, Signer: signer, RequireStaffMFA: requireMFA}
	a.Server.HandleWith(clients.Authenticate, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return identityv1connect.NewLoginServiceHandler(h, opts...)
	})
	a.Server.Handle(func(opts ...connect.HandlerOption) (string, http.Handler) {
		return identityv1connect.NewStaffServiceHandler(&account.Staff{DB: a.DB}, opts...)
	})
	a.Server.Handle(func(opts ...connect.HandlerOption) (string, http.Handler) {
		return identityv1connect.NewContactServiceHandler(&account.Contact{DB: a.DB}, opts...)
	})
	a.Server.HandleOpen("GET /token", clients.Authenticate(http.HandlerFunc(h.ServiceToken)).ServeHTTP)
	a.Server.HandleOpen("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(signer.PublicKeys())
	})
	a.Go(h.Sweep)
	a.Go(account.Watch{DB: a.DB, Provider: provider, Log: a.Log}.Run)

	sub := event.NewSubscriber(a.Name, a.DB, a.JS, a.Log)
	account.Subscribe(sub)
	a.Go(sub.Run)
	return nil
}
