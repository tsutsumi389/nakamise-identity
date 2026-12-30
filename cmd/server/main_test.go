package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"
	identityv1 "github.com/tsutsumi389/nakamise-contracts/gen/go/nakamise/identity/v1"
	"github.com/tsutsumi389/nakamise-contracts/gen/go/nakamise/identity/v1/identityv1connect"
	sellerv1 "github.com/tsutsumi389/nakamise-contracts/gen/go/nakamise/seller/v1"
	"github.com/tsutsumi389/nakamise-service-kit/app"
	"github.com/tsutsumi389/nakamise-service-kit/authn"
	"github.com/tsutsumi389/nakamise-service-kit/event"
	"github.com/tsutsumi389/nakamise-service-kit/postgres"
	"github.com/tsutsumi389/nakamise-service-kit/testkit"

	"github.com/tsutsumi389/nakamise-identity/db"
	"github.com/tsutsumi389/nakamise-identity/internal/account"
	"github.com/tsutsumi389/nakamise-identity/internal/login"
	"github.com/tsutsumi389/nakamise-identity/internal/token"
)

type user struct {
	sub, email   string
	unverified   bool
	passwordOnly bool // 二段階認証をしていない
	// authTime は、ログイン画面で最後に確かめた時刻。空なら今。
	authTime time.Time
}

type grant struct {
	user                       user
	nonce, challenge, redirect string
}

// provider は、code と PKCE を確かめるログイン基盤の代わり。
type provider struct {
	url    string
	grants map[string]grant
	// ended は、パスワードを変えた人と、その時刻。
	mu    sync.Mutex
	ended map[string]time.Time
	// started は、サーバーから最後に始めたログインのURL。
	started string
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	keys, err := token.NewKeys()
	if err != nil {
		t.Fatal(err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(keys, &set); err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: set.Keys[0]}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &provider{grants: map[string]grant{}, ended: map[string]time.Time{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.url, "authorization_endpoint": p.url + "/authorize", "token_endpoint": p.url + "/token", "jwks_uri": p.url + "/keys",
			"end_session_endpoint": p.url + "/end", "id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	// 本物と同じく、始めたログインに番号を付けて、ログイン画面へ移す。
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		p.started = p.url + "/authorize?" + r.URL.RawQuery
		w.Header().Set("Location", "/ui/v2/login/login?authRequest=V2_1")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("POST /admin/v1/events/_search", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer viewer" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		events := []any{}
		for sub, at := range p.ended {
			events = append(events, map[string]any{"aggregate": map[string]string{"id": sub}, "creationDate": at})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"events": events})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{set.Keys[0].Public()}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		g, ok := p.grants[r.FormValue("code")]
		h := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		id, secret, _ := r.BasicAuth()
		if !ok || g.challenge != base64.RawURLEncoding.EncodeToString(h[:]) || g.redirect != r.FormValue("redirect_uri") || id != "app" || secret != "app-secret" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		delete(p.grants, r.FormValue("code"))
		methods := []string{"pwd", "otp", "mfa"}
		if g.user.passwordOnly {
			methods = methods[:1]
		}
		at := g.user.authTime
		if at.IsZero() {
			at = time.Now()
		}
		idToken, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": p.url, "aud": "app", "sub": g.user.sub, "exp": time.Now().Add(time.Hour).Unix(), "nonce": g.nonce, "auth_time": at.Unix(),
			"email": g.user.email, "email_verified": !g.user.unverified, "name": "花子 見本", "given_name": "花子", "family_name": "見本", "preferred_username": g.user.email, "amr": methods,
		}).Serialize()
		if err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "x", "token_type": "Bearer", "id_token": idToken})
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	p.url = ts.URL
	return p
}

// authorize は、u がログイン画面でログインしたことにして、戻り先に付く code と state を返す。
func (p *provider) authorize(t *testing.T, authURL string, u user) (code, state string) {
	t.Helper()
	parsed, err := url.Parse(authURL)
	if err != nil || !strings.HasPrefix(authURL, p.url+"/authorize?") {
		t.Fatalf("got %s %v", authURL, err)
	}
	q := parsed.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("client_id") != "app" {
		t.Fatalf("got %v", q)
	}
	code = uuid.NewV4().String()
	p.grants[code] = grant{u, q.Get("nonce"), q.Get("code_challenge"), q.Get("redirect_uri")}
	return code, q.Get("state")
}

const secret = "test-secret"

type env struct {
	t        *testing.T
	app      *app.App
	url      string
	provider *provider
	verifier authn.Verifier
}

func start(t *testing.T) env {
	t.Helper()
	p, dir := newProvider(t), t.TempDir()
	keys, err := token.NewKeys()
	if err != nil {
		t.Fatal(err)
	}
	creds, err := json.Marshal(login.Credentials{ClientID: "app", ClientSecret: "app-secret"})
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"keys": keys, "creds": creds, "viewer": []byte("viewer\n")} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range map[string]string{
		"AUTH_ISSUER": "http://identity.test", "AUTH_AUDIENCE": "nakamise", "SIGNING_KEYS_FILE": filepath.Join(dir, "keys"),
		"OIDC_ISSUER": p.url, "OIDC_CREDENTIALS_FILE": filepath.Join(dir, "creds"), "OIDC_VIEWER_TOKEN_FILE": filepath.Join(dir, "viewer"), "FIRST_ADMIN_EMAIL": "Admin@example.com",
		"CLIENTS": `[{"name":"shop","secret":"` + secret + `","kind":"member","url":"http://shop.test"},
			{"name":"portal","secret":"` + secret + `","kind":"seller","url":"http://portal.test"},
			{"name":"admin","secret":"` + secret + `","kind":"staff","url":"http://admin.test"},
			{"name":"order","secret":"` + secret + `","kind":"service"}]`,
	} {
		t.Setenv(k, v)
	}
	a, u := testkit.Serve(t, db.Migrations(), setup)
	v, err := authn.NewOIDCVerifier(context.Background(), authn.OIDCConfig{Issuer: "http://identity.test", JWKSURL: u + "/jwks", Audience: "nakamise"})
	if err != nil {
		t.Fatal(err)
	}
	return env{t, a, u, p, v}
}

func (e env) as(client, secret string) identityv1connect.LoginServiceClient {
	r := http.Request{Header: http.Header{}}
	r.SetBasicAuth(client, secret)
	return identityv1connect.NewLoginServiceClient(http.DefaultClient, e.url, connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			req.Header().Set("Authorization", r.Header.Get("Authorization"))
			return next(ctx, req)
		}
	})))
}

func (e env) login(client string, u user) (*identityv1.CompleteLoginResponse, error) {
	e.t.Helper()
	c := e.as(client, secret)
	s, err := c.StartLogin(e.t.Context(), connect.NewRequest(&identityv1.StartLoginRequest{}))
	if err != nil {
		e.t.Fatal(err)
	}
	code, state := e.provider.authorize(e.t, s.Msg.GetAuthorizationUrl(), u)
	res, err := c.CompleteLogin(e.t.Context(), connect.NewRequest(&identityv1.CompleteLoginRequest{LoginToken: s.Msg.GetLoginToken(), Code: code, State: state}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (e env) mustLogin(client string, u user) *identityv1.CompleteLoginResponse {
	e.t.Helper()
	res, err := e.login(client, u)
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

// principal は、他のサービスと同じ方法でトークンを確かめる。
func (e env) principal(value string) authn.Principal {
	e.t.Helper()
	p, err := e.verifier.Verify(e.t.Context(), value)
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func (e env) issue(client, session string) (*identityv1.IssueTokenResponse, error) {
	res, err := e.as(client, secret).IssueToken(e.t.Context(), connect.NewRequest(&identityv1.IssueTokenRequest{SessionToken: session}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (e env) staff(accountID string, roles ...string) identityv1connect.StaffServiceClient {
	return identityv1connect.NewStaffServiceClient(http.DefaultClient, e.url, testkit.As(authn.Principal{Subject: accountID, Kind: authn.KindStaff, Roles: roles}))
}

func setRoles(t *testing.T, c identityv1connect.StaffServiceClient, email string, roles ...string) error {
	_, err := c.SetStaffRoles(t.Context(), connect.NewRequest(&identityv1.SetStaffRolesRequest{Email: email, Roles: roles}))
	return err
}

func wantCode(t *testing.T, what string, err error, want connect.Code) {
	t.Helper()
	if err == nil || connect.CodeOf(err) != want {
		t.Fatalf("%s: got %v, want %v", what, err, want)
	}
}

func TestMemberLogin(t *testing.T) {
	e, ctx := start(t), t.Context()
	hanako := user{sub: "z1", email: "hanako@example.com"}
	res := e.mustLogin("shop", hanako)
	if p := e.principal(res.GetAccessToken().GetValue()); p.Kind != authn.KindMember || p.Subject != res.GetViewer().GetAccountId() || len(p.Roles)+len(p.ShopIDs) != 0 {
		t.Fatalf("got %+v", p)
	}
	if res.GetViewer().GetName() != "見本 花子" {
		t.Fatalf("got %v", res.GetViewer())
	}
	if again := e.mustLogin("shop", user{sub: "z1", email: "new@example.com"}); again.GetViewer().GetAccountId() != res.GetViewer().GetAccountId() {
		t.Fatal("メールを変えると別のアカウントになりました")
	}

	if _, err := e.issue("shop", res.GetSessionToken()); err != nil {
		t.Fatal(err)
	}
	_, err := e.issue("portal", res.GetSessionToken())
	wantCode(t, "別の画面のログイン", err, connect.CodeUnauthenticated)

	out, err := e.as("shop", secret).Logout(ctx, connect.NewRequest(&identityv1.LogoutRequest{SessionToken: res.GetSessionToken()}))
	if err != nil || !strings.HasPrefix(out.Msg.GetLogoutUrl(), e.provider.url+"/end?") || !strings.Contains(out.Msg.GetLogoutUrl(), url.QueryEscape("http://shop.test/")) || !strings.Contains(out.Msg.GetLogoutUrl(), "logout_hint=") {
		t.Fatalf("got %v %v", out, err)
	}
	_, err = e.issue("shop", res.GetSessionToken())
	wantCode(t, "ログアウトした後", err, connect.CodeUnauthenticated)

	// 保存した値からは、ログインを乗っ取れない。
	var stored string
	if err := e.app.DB.QueryRow(ctx, `SELECT encode(token_hash, 'escape') FROM sessions`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	_, err = e.issue("shop", stored)
	wantCode(t, "保存した値", err, connect.CodeUnauthenticated)
}

func TestLogoutEverywhere(t *testing.T) {
	e, ctx := start(t), t.Context()
	hanako, other := user{sub: "z1", email: "hanako@example.com"}, user{sub: "z2", email: "taro@example.com"}
	phone, pc, portal, theirs := e.mustLogin("shop", hanako), e.mustLogin("shop", hanako), e.mustLogin("portal", hanako), e.mustLogin("shop", other)
	logout := func() error {
		_, err := e.as("shop", secret).Logout(ctx, connect.NewRequest(&identityv1.LogoutRequest{SessionToken: pc.GetSessionToken(), Everywhere: true}))
		return err
	}
	if err := logout(); err != nil {
		t.Fatal(err)
	}
	for what, s := range map[string]struct{ client, token string }{"別の端末": {"shop", phone.GetSessionToken()}, "この端末": {"shop", pc.GetSessionToken()}, "別の画面": {"portal", portal.GetSessionToken()}} {
		_, err := e.issue(s.client, s.token)
		wantCode(t, what, err, connect.CodeUnauthenticated)
	}
	if _, err := e.issue("shop", theirs.GetSessionToken()); err != nil {
		t.Fatalf("他の人のログインが終わりました: %v", err)
	}
	wantCode(t, "切れたログインから", logout(), connect.CodeUnauthenticated)

	// 別の端末のログイン画面に残ったログインでは、パスワードから確かめ直すまで入れない。
	old := hanako
	old.authTime = time.Now().Add(-time.Hour)
	res := e.mustLogin("shop", old)
	if res.GetSessionToken() != "" || res.GetAccessToken() != nil || !strings.Contains(res.GetSecondFactor().GetAuthorizationUrl(), "prompt=login") {
		t.Fatalf("got %v", res)
	}
	if e.mustLogin("shop", hanako).GetSessionToken() == "" {
		t.Fatal("確かめ直しても入れません")
	}
}

func TestChangedPasswordEndsLogins(t *testing.T) {
	e := start(t)
	hanako, other := user{sub: "z1", email: "hanako@example.com"}, user{sub: "z2", email: "taro@example.com"}
	before, theirs := e.mustLogin("shop", hanako).GetSessionToken(), e.mustLogin("shop", other).GetSessionToken()
	at := time.Now()
	e.provider.mu.Lock()
	e.provider.ended["z1"] = at
	e.provider.mu.Unlock()
	after := e.mustLogin("shop", hanako).GetSessionToken()

	p, err := login.NewProvider(login.Config{Issuer: e.provider.url, ViewerTokenFile: os.Getenv("OIDC_VIEWER_TOKEN_FILE")})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	w := account.Watch{DB: e.app.DB, Provider: p, Log: slog.New(slog.DiscardHandler), Every: 10 * time.Millisecond}
	go func() { done <- w.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for limit := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		_, err := e.issue("shop", before)
		if connect.CodeOf(err) == connect.CodeUnauthenticated && err != nil {
			break
		}
		if time.Now().After(limit) {
			t.Fatal("パスワードを変えても、前のログインが続きます")
		}
	}
	// 何度読み直しても、変えた後のログインと、他の人のログインは続く。
	time.Sleep(50 * time.Millisecond)
	for what, s := range map[string]string{"変えた後": after, "他の人": theirs} {
		if _, err := e.issue("shop", s); err != nil {
			t.Fatalf("%sのログインが終わりました: %v", what, err)
		}
	}
	hanako.authTime = at.Add(-time.Hour)
	if e.mustLogin("shop", hanako).GetSessionToken() != "" {
		t.Fatal("変える前のログイン画面のログインで入れます")
	}
}

func TestLoginCannotBeReplayedOrSwapped(t *testing.T) {
	e, ctx := start(t), t.Context()
	c, u := e.as("shop", secret), user{sub: "z1", email: "a@example.com"}
	begin := func() (loginToken, code, state string) {
		s, err := c.StartLogin(ctx, connect.NewRequest(&identityv1.StartLoginRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		code, state = e.provider.authorize(t, s.Msg.GetAuthorizationUrl(), u)
		return s.Msg.GetLoginToken(), code, state
	}
	finish := func(client, loginToken, code, state string) error {
		_, err := e.as(client, secret).CompleteLogin(ctx, connect.NewRequest(&identityv1.CompleteLoginRequest{LoginToken: loginToken, Code: code, State: state}))
		return err
	}

	lt, code, state := begin()
	if err := finish("shop", lt, code, state); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "2回目", finish("shop", lt, code, state), connect.CodeUnauthenticated)

	lt, code, _ = begin()
	wantCode(t, "違う state", finish("shop", lt, code, "x"), connect.CodeUnauthenticated)

	lt, code, state = begin()
	wantCode(t, "別の画面", finish("portal", lt, code, state), connect.CodeUnauthenticated)

	// 他人の code を、自分の途中のログインに差し込む。
	mine, _, myState := begin()
	_, theirs, _ := begin()
	wantCode(t, "他人の code", finish("shop", mine, theirs, myState), connect.CodeUnauthenticated)

	lt, code, state = begin()
	if _, err := e.app.DB.Exec(ctx, `UPDATE login_attempts SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "期限切れ", finish("shop", lt, code, state), connect.CodeUnauthenticated)
}

func TestSessionExpires(t *testing.T) {
	e := start(t)
	for _, column := range []string{"idle_until", "expires_at"} {
		s := e.mustLogin("shop", user{sub: "z1", email: "a@example.com"}).GetSessionToken()
		if _, err := e.app.DB.Exec(t.Context(), `UPDATE sessions SET `+column+` = now() - interval '1 second'`); err != nil {
			t.Fatal(err)
		}
		_, err := e.issue("shop", s)
		wantCode(t, column, err, connect.CodeUnauthenticated)
	}
}

func TestSellerGetsShopAfterApproval(t *testing.T) {
	e, ctx := start(t), t.Context()
	res := e.mustLogin("portal", user{sub: "z1", email: "a@example.com"})
	if p := e.principal(res.GetAccessToken().GetValue()); p.Kind != authn.KindSeller || len(p.ShopIDs) != 0 {
		t.Fatalf("got %+v", p)
	}
	if err := postgres.InTx(ctx, e.app.DB, func(tx pgx.Tx) error {
		return event.NewOutbox("seller").Add(ctx, tx, "shop-1", time.Now(), &sellerv1.ShopApproved{Revision: 1, Name: "店", OwnerSubject: res.GetViewer().GetAccountId()})
	}); err != nil {
		t.Fatal(err)
	}
	testkit.Eventually(t, "店舗が加わる", func() bool {
		got, err := e.issue("portal", res.GetSessionToken())
		return err == nil && slices.Equal(e.principal(got.GetAccessToken().GetValue()).ShopIDs, []string{"shop-1"})
	})
	// 同じ人でも、購入画面では店舗を扱えない。
	member := e.mustLogin("shop", user{sub: "z1", email: "a@example.com"})
	if p := e.principal(member.GetAccessToken().GetValue()); p.Kind != authn.KindMember || len(p.ShopIDs) != 0 {
		t.Fatalf("got %+v", p)
	}
}

func TestStaff(t *testing.T) {
	e, ctx := start(t), t.Context()
	_, err := e.login("admin", user{sub: "z0", email: "admin@example.com", unverified: true})
	wantCode(t, "確認していないメール", err, connect.CodePermissionDenied)
	_, err = e.login("admin", user{sub: "z2", email: "other@example.com"})
	wantCode(t, "登録のない人", err, connect.CodePermissionDenied)

	admin := e.mustLogin("admin", user{sub: "z1", email: "admin@example.com"})
	if p := e.principal(admin.GetAccessToken().GetValue()); p.Kind != authn.KindStaff || !slices.Equal(p.Roles, []string{"admin"}) {
		t.Fatalf("got %+v", p)
	}
	_, err = e.login("admin", user{sub: "z9", email: "admin@example.com"})
	wantCode(t, "同じメールの別の人", err, connect.CodePermissionDenied)
	e.mustLogin("admin", user{sub: "z1", email: "changed@example.com"})

	a := e.staff(admin.GetViewer().GetAccountId(), "admin")
	wantCode(t, "管理者でない人の変更", setRoles(t, e.staff("x", "shop_reviewer"), "b@example.com", "admin"), connect.CodePermissionDenied)
	wantCode(t, "登録を消された管理者の変更", setRoles(t, e.staff(uuid.NewV4().String(), "admin"), "b@example.com", "admin"), connect.CodePermissionDenied)
	wantCode(t, "知らない役割", setRoles(t, a, "b@example.com", "root"), connect.CodeInvalidArgument)
	wantCode(t, "メールの形式", setRoles(t, a, "b"), connect.CodeInvalidArgument)
	wantCode(t, "自分の管理者を外す", setRoles(t, a, "admin@example.com", "shop_reviewer"), connect.CodeFailedPrecondition)
	if err := setRoles(t, a, "B@example.com", "shop_reviewer", "product_reviewer", "shop_reviewer"); err != nil {
		t.Fatal(err)
	}
	b := e.mustLogin("admin", user{sub: "z3", email: "b@example.com"})
	if !slices.Equal(b.GetViewer().GetRoles(), []string{"product_reviewer", "shop_reviewer"}) {
		t.Fatalf("got %v", b.GetViewer())
	}
	list, err := a.ListStaff(ctx, connect.NewRequest(&identityv1.ListStaffRequest{}))
	if err != nil || len(list.Msg.GetStaff()) != 2 || list.Msg.GetStaff()[1].GetName() != "見本 花子" {
		t.Fatalf("got %v %v", list, err)
	}

	// 登録を消すと、続いているログインも使えなくなる。
	if err := setRoles(t, a, "b@example.com"); err != nil {
		t.Fatal(err)
	}
	_, err = e.issue("admin", b.GetSessionToken())
	wantCode(t, "登録を消された後", err, connect.CodeUnauthenticated)

	var leaked int
	if err := e.app.DB.QueryRow(ctx, `SELECT count(*) FROM kit.audit_log WHERE audit_log::text LIKE '%example.com%'`).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("操作の記録にメールが %d 件あります %v", leaked, err)
	}
}

func TestClients(t *testing.T) {
	e, ctx := start(t), t.Context()
	_, err := e.as("shop", "wrong-secret").StartLogin(ctx, connect.NewRequest(&identityv1.StartLoginRequest{}))
	wantCode(t, "違う秘密の値", err, connect.CodeUnauthenticated)
	_, err = e.as("order", secret).StartLogin(ctx, connect.NewRequest(&identityv1.StartLoginRequest{}))
	wantCode(t, "サービスのログイン", err, connect.CodePermissionDenied)

	id := uuid.NewV4().String()
	guest := func(client, id string) (*connect.Response[identityv1.IssueGuestTokenResponse], error) {
		return e.as(client, secret).IssueGuestToken(ctx, connect.NewRequest(&identityv1.IssueGuestTokenRequest{GuestId: id}))
	}
	g, err := guest("shop", id)
	if err != nil {
		t.Fatal(err)
	}
	if p := e.principal(g.Msg.GetAccessToken().GetValue()); p.Kind != authn.KindGuest || p.Subject != "guest-"+id {
		t.Fatalf("got %+v", p)
	}
	_, err = guest("portal", id)
	wantCode(t, "出店者の画面のお客さま", err, connect.CodePermissionDenied)
	_, err = guest("shop", "x")
	wantCode(t, "番号の形式", err, connect.CodeInvalidArgument)

	service := func(user, pass string) (int, string) {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.Replace(e.url, "http://", "http://"+user+":"+pass+"@", 1)+"/token", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, body := service("order", secret); code != http.StatusOK || e.principal(body).Kind != authn.KindService || e.principal(body).Subject != "order" {
		t.Fatalf("got %d %s", code, body)
	}
	if code, _ := service("order", "wrong-secret"); code != http.StatusUnauthorized {
		t.Fatalf("got %d", code)
	}
	if code, _ := service("shop", secret); code != http.StatusForbidden {
		t.Fatalf("got %d", code)
	}

	res, err := http.Get(e.url + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if b, _ := io.ReadAll(res.Body); strings.Contains(string(b), `"d"`) {
		t.Fatal("秘密鍵が公開されています")
	}
}

// 運営スタッフは、二段階認証が済むまで入れない。
func TestStaffNeedsSecondFactor(t *testing.T) {
	e, ctx := start(t), t.Context()
	_, err := e.login("admin", user{sub: "z2", email: "other@example.com", passwordOnly: true})
	wantCode(t, "登録のない人", err, connect.CodePermissionDenied)

	admin := user{sub: "z1", email: "admin@example.com", passwordOnly: true}
	res := e.mustLogin("admin", admin)
	if res.GetSessionToken() != "" || res.GetAccessToken() != nil || res.GetViewer() != nil {
		t.Fatalf("二段階認証の前に入れました: %v", res)
	}
	var sessions, linked int
	if err := e.app.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM staff WHERE account_id IS NOT NULL)`).Scan(&sessions, &linked); err != nil || sessions+linked != 0 {
		t.Fatalf("got %d %d %v", sessions, linked, err)
	}
	next := res.GetSecondFactor()
	u, err := url.Parse(next.GetAuthorizationUrl())
	if err != nil || u.Path != "/ui/v2/login/mfa/set" || u.Query().Get("requestId") != "oidc_V2_1" || u.Query().Get("loginName") != admin.email {
		t.Fatalf("got %v %v", u, err)
	}

	// 設定の画面から戻っても、二段階認証が済んでいなければ、もう一度求める。
	finish := func(loginToken string, u user) *identityv1.CompleteLoginResponse {
		code, state := e.provider.authorize(t, e.provider.started, u)
		r, err := e.as("admin", secret).CompleteLogin(ctx, connect.NewRequest(&identityv1.CompleteLoginRequest{LoginToken: loginToken, Code: code, State: state}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	again := finish(next.GetLoginToken(), admin)
	if again.GetSessionToken() != "" || again.GetSecondFactor() == nil {
		t.Fatalf("got %v", again)
	}
	admin.passwordOnly = false
	if done := finish(again.GetSecondFactor().GetLoginToken(), admin); !slices.Equal(e.principal(done.GetAccessToken().GetValue()).Roles, []string{"admin"}) {
		t.Fatalf("got %v", done)
	}

	// 購入画面と出店者の画面では求めない。
	for _, screen := range []string{"shop", "portal"} {
		if e.mustLogin(screen, user{sub: "z3", email: "a@example.com", passwordOnly: true}).GetSessionToken() == "" {
			t.Errorf("%s に入れません", screen)
		}
	}
}

// 仕事の画面では、ログイン済みでもアカウントを選ばせる。運営の画面では、パスワードから確かめ直す。購入画面では選ばせない。
func TestLoginPrompt(t *testing.T) {
	e := start(t)
	for _, c := range []struct {
		screen   string
		register bool
		want     string
	}{{"shop", false, ""}, {"shop", true, "create"}, {"portal", false, "select_account"}, {"portal", true, "create"}, {"admin", false, "login"}} {
		res, err := e.as(c.screen, secret).StartLogin(t.Context(), connect.NewRequest(&identityv1.StartLoginRequest{Register: c.register}))
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(res.Msg.GetAuthorizationUrl())
		if err != nil || u.Query().Get("prompt") != c.want {
			t.Errorf("%s 登録=%v: got %s %v", c.screen, c.register, u, err)
		}
	}
}

// メールアドレスと名前は、notification にだけ返す。
func TestContact(t *testing.T) {
	e := start(t)
	id := e.mustLogin("shop", user{sub: "z1", email: "hanako@example.com"}).GetViewer().GetAccountId()
	get := func(p authn.Principal, id string) (*connect.Response[identityv1.GetContactResponse], error) {
		return identityv1connect.NewContactServiceClient(http.DefaultClient, e.url, testkit.As(p)).
			GetContact(t.Context(), connect.NewRequest(&identityv1.GetContactRequest{AccountId: id}))
	}
	service := authn.Principal{Subject: "notification", Kind: authn.KindService}
	if r, err := get(service, id); err != nil || r.Msg.GetEmail() != "hanako@example.com" || r.Msg.GetName() == "" {
		t.Fatalf("got %v %v", r, err)
	}
	_, err := get(service, "00000000-0000-0000-0000-000000000000")
	wantCode(t, "いない人", err, connect.CodeNotFound)
	for _, p := range []authn.Principal{
		{Subject: id, Kind: authn.KindMember}, {Subject: "s", Kind: authn.KindSeller, ShopIDs: []string{"a"}}, {Subject: "a", Kind: authn.KindStaff, Roles: []string{"admin"}},
		{Subject: "search", Kind: authn.KindService},
	} {
		_, err := get(p, id)
		wantCode(t, string(p.Kind), err, connect.CodePermissionDenied)
	}
}
