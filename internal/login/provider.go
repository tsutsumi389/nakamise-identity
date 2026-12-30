// Package login は、ログイン基盤（OpenID Connect）とやり取りする。
package login

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// ErrRejected は、利用者がログインをやり直す必要がある失敗。
var ErrRejected = errors.New("ログインを確認できませんでした")

const callTimeout = 10 * time.Second

// Config はログイン基盤の設定。
type Config struct {
	// Issuer は、ブラウザーから見えるログイン基盤のURL。
	Issuer string
	// DialAddress を入れると、Issuer の代わりにこの場所へつなぐ。例: zitadel:8080
	// コンテナの中と外で、ログイン基盤の見え方が違うときに使う。
	DialAddress string
	// CredentialsFile は、cmd/setup が書いた Credentials のファイル。
	CredentialsFile string
	// ViewerTokenFile は、cmd/setup が書いた、基盤を読むだけの権限のファイル。
	ViewerTokenFile string
}

// Credentials は、ログイン基盤に登録したこのサービスの名前と秘密の値。
type Credentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// Identity は、ログインした人について基盤が保証した内容。
type Identity struct {
	Subject, Email, Name string
	EmailVerified        bool
	// LoginName は、ログイン画面での呼び名。
	LoginName string
	// MFA は、2つの要素（パスワードと認証アプリなど）か、パスキーで確かめたか。
	MFA bool
	// AuthTime は、パスワードなどで最後に確かめた時刻。ログイン画面に残っていたログインで入ると、前の時刻になる。
	AuthTime time.Time
}

// Provider はログイン基盤。
type Provider struct {
	config Config
	http   *http.Client

	mu    sync.Mutex
	known *endpoints
}

type endpoints struct {
	oauth      oauth2.Config
	verifier   *oidc.IDTokenVerifier
	endSession string
}

// NewProvider は設定を確かめるだけで、基盤にはまだつながない。
// 基盤が止まっていても、ログイン中の人の操作とサービス間の通信は続けられる。
func NewProvider(c Config) (*Provider, error) {
	issuer, err := url.Parse(c.Issuer)
	if err != nil || issuer.Host == "" {
		return nil, errors.New("login: Issuer が正しくありません")
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	if c.DialAddress != "" {
		var d net.Dialer
		t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == issuer.Host {
				address = c.DialAddress
			}
			return d.DialContext(ctx, network, address)
		}
	}
	return &Provider{config: c, http: &http.Client{Transport: t, Timeout: callTimeout}}, nil
}

// HTTPClient は、ログイン基盤につなぐ http.Client を返す。
func (p *Provider) HTTPClient() *http.Client { return p.http }

// get は、基盤の情報を最初に使うときに1回だけ取る。
func (p *Provider) get(ctx context.Context) (*endpoints, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.known != nil {
		return p.known, nil
	}
	b, err := os.ReadFile(p.config.CredentialsFile)
	if err != nil {
		return nil, fmt.Errorf("login: 登録情報の読み取り: %w", err)
	}
	var c Credentials
	if err := json.Unmarshal(b, &c); err != nil || c.ClientID == "" {
		return nil, errors.New("login: 登録情報の形式が正しくありません")
	}
	// 公開鍵の取得に使い続けるため、要求の期限を引き継がない。
	op, err := oidc.NewProvider(oidc.ClientContext(context.WithoutCancel(ctx), p.http), p.config.Issuer)
	if err != nil {
		return nil, fmt.Errorf("login: ログイン基盤への接続: %w", err)
	}
	var more struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if err := op.Claims(&more); err != nil {
		return nil, err
	}
	p.known = &endpoints{
		oauth: oauth2.Config{
			ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: op.Endpoint(),
			Scopes: []string{oidc.ScopeOpenID, "profile", "email"},
		},
		verifier:   op.Verifier(&oidc.Config{ClientID: c.ClientID}),
		endSession: more.EndSession,
	}
	return p.known, nil
}

// AuthURL の prompt。空なら、ログイン済みの人をそのまま通す。
const (
	PromptCreate = "create"         // 新しいアカウントを作る
	PromptSelect = "select_account" // ログイン済みでも、どのアカウントを使うかを選ばせる
	PromptLogin  = "login"          // ログイン済みでも、パスワードから確かめ直す
)

// AuthURL は、利用者を移すログイン画面のURLを返す。
func (p *Provider) AuthURL(ctx context.Context, redirectURL, state, nonce, verifier, prompt string) (string, error) {
	e, err := p.get(ctx)
	if err != nil {
		return "", err
	}
	o := e.oauth
	o.RedirectURL = redirectURL
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if prompt != "" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", prompt))
	}
	return o.AuthCodeURL(state, opts...), nil
}

// SecondFactorURL は、パスワードで確かめた人を移す、二段階認証の設定の画面のURLを返す。
// 基盤には「この画面の人だけ二段階認証を求める」設定がないので、続きのログインをこちらで始め、その番号を設定の画面に渡す。
func (p *Provider) SecondFactorURL(ctx context.Context, redirectURL, state, nonce, verifier, loginName string) (string, error) {
	start, err := p.AuthURL(ctx, redirectURL, state, nonce, verifier, "")
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, start, nil)
	if err != nil {
		return "", err
	}
	c := *p.http
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("login: 続きのログインの開始: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	next, err := res.Location()
	if err != nil {
		return "", fmt.Errorf("login: 続きのログインの開始: %d が返りました", res.StatusCode)
	}
	id := next.Query().Get("authRequest")
	if id == "" {
		return "", errors.New("login: 続きのログインの番号がありません")
	}
	q := url.Values{"loginName": {loginName}, "requestId": {"oidc_" + id}, "force": {"true"}, "checkAfter": {"true"}}
	return strings.TrimSuffix(p.config.Issuer, "/") + "/ui/v2/login/mfa/set?" + q.Encode(), nil
}

// Exchange は、ログイン画面から戻った code を、ログインした人の情報に替える。
func (p *Provider) Exchange(ctx context.Context, redirectURL, code, nonce, verifier string) (Identity, error) {
	e, err := p.get(ctx)
	if err != nil {
		return Identity{}, err
	}
	o := e.oauth
	o.RedirectURL = redirectURL
	t, err := o.Exchange(context.WithValue(ctx, oauth2.HTTPClient, p.http), code, oauth2.VerifierOption(verifier))
	if re, ok := errors.AsType[*oauth2.RetrieveError](err); ok && re.ErrorCode == "invalid_grant" {
		return Identity{}, ErrRejected
	}
	if err != nil {
		return Identity{}, fmt.Errorf("login: トークンの取得: %w", err)
	}
	raw, _ := t.Extra("id_token").(string)
	id, err := e.verifier.Verify(ctx, raw)
	if err != nil {
		return Identity{}, fmt.Errorf("login: 署名の確認: %w", err)
	}
	if id.Nonce != nonce {
		return Identity{}, ErrRejected
	}
	var c struct {
		Email         string   `json:"email"`
		EmailVerified bool     `json:"email_verified"`
		Name          string   `json:"name"`
		Family        string   `json:"family_name"`
		Given         string   `json:"given_name"`
		LoginName     string   `json:"preferred_username"`
		Methods       []string `json:"amr"`
		AuthTime      int64    `json:"auth_time"`
	}
	if err := id.Claims(&c); err != nil {
		return Identity{}, fmt.Errorf("login: 利用者の情報: %w", err)
	}
	name := c.Name
	if c.Family != "" && c.Given != "" {
		name = c.Family + " " + c.Given
	}
	return Identity{
		Subject: id.Subject, Email: strings.ToLower(c.Email), EmailVerified: c.EmailVerified, Name: name,
		LoginName: c.LoginName, MFA: slices.Contains(c.Methods, "mfa"), AuthTime: time.Unix(c.AuthTime, 0),
	}, nil
}

// LogoutURL は、基盤の側のログインも終わらせ、homeURL へ戻すURLを返す。
// email があれば、ログイン画面はその人のログインを、確認せずに終わらせる。
func (p *Provider) LogoutURL(ctx context.Context, homeURL, email string) string {
	e, err := p.get(ctx)
	if err != nil || e.endSession == "" {
		return homeURL
	}
	q := url.Values{"client_id": {e.oauth.ClientID}, "post_logout_redirect_uri": {homeURL}}
	if email != "" {
		q.Set("logout_hint", email)
	}
	return e.endSession + "?" + q.Encode()
}
