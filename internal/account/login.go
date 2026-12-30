// Package account は、アカウント、ログインの継続、所属する店舗、運営スタッフの役割を扱う。
package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	identityv1 "github.com/tsutsumi389/nakamise-contracts/gen/go/nakamise/identity/v1"
	"github.com/tsutsumi389/nakamise-service-kit/audit"
	"github.com/tsutsumi389/nakamise-service-kit/authn"
	"github.com/tsutsumi389/nakamise-service-kit/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/tsutsumi389/nakamise-identity/internal/login"
	"github.com/tsutsumi389/nakamise-identity/internal/store"
	"github.com/tsutsumi389/nakamise-identity/internal/token"
)

const (
	attemptTTL = 10 * time.Minute
	userTTL    = 5 * time.Minute // 店舗や役割の変更が、遅くともこの時間で行き渡る
	serviceTTL = time.Hour
	touchEvery = time.Minute
	sweepEvery = time.Hour
)

// Login は LoginService の実装。
type Login struct {
	DB       *pgxpool.Pool
	Provider *login.Provider
	Signer   *token.Signer
	// RequireStaffMFA は、運営スタッフに二段階認証を求めるか。
	RequireStaffMFA bool
}

// errSecondFactor は、運営スタッフが二段階認証を済ませていないこと。
var errSecondFactor = errors.New("二段階認証が済んでいません")

// errStale は、ログイン画面で確かめたのが、ログインを終わらせた時刻より前であること。
var errStale = errors.New("パスワードから確かめ直す必要があります")

// hashOf は、ブラウザーに渡した値を保存用に変える。値は十分に長い乱数なので、塩は使わない。
func hashOf(v string) []byte {
	h := sha256.Sum256([]byte(v))
	return h[:]
}

func expired() error {
	return connect.NewError(connect.CodeUnauthenticated, errors.New("ログインが切れました。もう一度ログインしてください"))
}

func forbidden(message string) error {
	return connect.NewError(connect.CodePermissionDenied, errors.New(message))
}

// screenOf は、呼び出し元が画面であることを確かめる。
func screenOf(ctx context.Context) (*Client, lifetime, error) {
	c := clientOf(ctx)
	if c == nil {
		return nil, lifetime{}, expired()
	}
	l, ok := lifetimes[c.Kind]
	if !ok {
		return nil, lifetime{}, forbidden("画面だけが使えます")
	}
	return c, l, nil
}

func (h *Login) StartLogin(ctx context.Context, req *connect.Request[identityv1.StartLoginRequest]) (*connect.Response[identityv1.StartLoginResponse], error) {
	c, _, err := screenOf(ctx)
	if err != nil {
		return nil, err
	}
	var prompt string
	switch {
	case req.Msg.GetRegister():
		prompt = login.PromptCreate
	case c.Kind == authn.KindStaff && h.RequireStaffMFA:
		// 開いたままのブラウザーから運営の画面に入れないよう、毎回確かめ直す。
		prompt = login.PromptLogin
	case c.Kind != authn.KindMember:
		// 買い物のアカウントのまま仕事の画面に入らないよう、選び直せるようにする。
		prompt = login.PromptSelect
	}
	res, err := h.begin(ctx, c, func(state, nonce, verifier string) (string, error) {
		return h.Provider.AuthURL(ctx, c.RedirectURL(), state, nonce, verifier, prompt)
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(res), nil
}

// begin は、ログインの途中の値を作って保存し、利用者を移すURLと一緒に返す。
func (h *Login) begin(ctx context.Context, c *Client, urlOf func(state, nonce, verifier string) (string, error)) (*identityv1.StartLoginResponse, error) {
	loginToken, state, nonce, verifier := rand.Text(), rand.Text(), rand.Text(), rand.Text()+rand.Text()
	u, err := urlOf(state, nonce, verifier)
	if err != nil {
		return nil, err
	}
	if err := store.New(h.DB).InsertLoginAttempt(ctx, store.InsertLoginAttemptParams{
		TokenHash: hashOf(loginToken), ClientID: c.Name, State: state, Nonce: nonce, Verifier: verifier, ExpiresAt: time.Now().Add(attemptTTL),
	}); err != nil {
		return nil, err
	}
	return &identityv1.StartLoginResponse{AuthorizationUrl: u, LoginToken: loginToken}, nil
}

func (h *Login) CompleteLogin(ctx context.Context, req *connect.Request[identityv1.CompleteLoginRequest]) (*connect.Response[identityv1.CompleteLoginResponse], error) {
	c, life, err := screenOf(ctx)
	if err != nil {
		return nil, err
	}
	a, err := store.New(h.DB).TakeLoginAttempt(ctx, store.TakeLoginAttemptParams{TokenHash: hashOf(req.Msg.GetLoginToken()), ClientID: c.Name})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, expired()
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if now.After(a.ExpiresAt) || subtle.ConstantTimeCompare([]byte(a.State), []byte(req.Msg.GetState())) != 1 {
		return nil, expired()
	}
	id, err := h.Provider.Exchange(ctx, c.RedirectURL(), req.Msg.GetCode(), a.Nonce, a.Verifier)
	if errors.Is(err, login.ErrRejected) {
		return nil, expired()
	}
	if err != nil {
		return nil, err
	}

	session := rand.Text() + rand.Text()
	var viewer *identityv1.Viewer
	err = postgres.InTx(ctx, h.DB, func(tx pgx.Tx) error {
		q := store.New(tx)
		acc, err := q.UpsertAccount(ctx, store.UpsertAccountParams{ID: uuid.NewV7().String(), Subject: id.Subject, Email: id.Email, Name: id.Name})
		if err != nil {
			return err
		}
		if id.AuthTime.Before(acc.LoginAfter.Truncate(time.Second)) { // 基盤の時刻は秒まで
			return errStale
		}
		// 他人のメールアドレスを名乗れないよう、確認済みのものだけを結び付ける。
		if c.Kind == authn.KindStaff && id.EmailVerified {
			if err := q.LinkStaff(ctx, store.LinkStaffParams{Email: id.Email, AccountID: &acc.ID}); err != nil {
				return err
			}
		}
		if viewer, err = viewerOf(ctx, q, c.Kind, acc); err != nil {
			return err
		}
		// 登録のある人にだけ設定を求める。済むまでは、上の結び付けも取り消す。
		if c.Kind == authn.KindStaff && h.RequireStaffMFA && !id.MFA {
			return errSecondFactor
		}
		if err := q.InsertSession(ctx, store.InsertSessionParams{
			TokenHash: hashOf(session), AccountID: acc.ID, ClientID: c.Name, IdleUntil: now.Add(life.idle), ExpiresAt: now.Add(life.total),
		}); err != nil {
			return err
		}
		actor := authn.WithPrincipal(ctx, authn.Principal{Subject: acc.ID, Kind: c.Kind})
		return audit.Record(actor, tx, audit.Entry{Action: "login", Target: acc.ID, Detail: map[string]string{"client": c.Name}})
	})
	if errors.Is(err, errSecondFactor) {
		next, err := h.begin(ctx, c, func(state, nonce, verifier string) (string, error) {
			return h.Provider.SecondFactorURL(ctx, c.RedirectURL(), state, nonce, verifier, id.LoginName)
		})
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&identityv1.CompleteLoginResponse{SecondFactor: next}), nil
	}
	if errors.Is(err, errStale) {
		next, err := h.begin(ctx, c, func(state, nonce, verifier string) (string, error) {
			return h.Provider.AuthURL(ctx, c.RedirectURL(), state, nonce, verifier, login.PromptLogin)
		})
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&identityv1.CompleteLoginResponse{SecondFactor: next}), nil
	}
	if err != nil {
		return nil, err
	}
	t, err := h.sign(c.Kind, viewer, now)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identityv1.CompleteLoginResponse{SessionToken: session, AccessToken: t, Viewer: viewer}), nil
}

// viewerOf は、その画面でできることを集める。運営スタッフの登録がなければ断る。
func viewerOf(ctx context.Context, q *store.Queries, kind authn.Kind, a store.Account) (*identityv1.Viewer, error) {
	v := &identityv1.Viewer{AccountId: a.ID, Name: a.Name, Email: a.Email}
	switch kind {
	case authn.KindSeller:
		ids, err := q.ListShopIDs(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		v.ShopIds = ids
	case authn.KindStaff:
		s, err := q.GetStaffByAccount(ctx, &a.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, forbidden("運営スタッフとして登録されていません")
		}
		if err != nil {
			return nil, err
		}
		v.Roles = s.Roles
	}
	return v, nil
}

func (h *Login) sign(kind authn.Kind, v *identityv1.Viewer, now time.Time) (*identityv1.AccessToken, error) {
	t, expires, err := h.Signer.Sign(authn.Principal{Subject: v.GetAccountId(), Kind: kind, ShopIDs: v.GetShopIds(), Roles: v.GetRoles()}, now, userTTL)
	if err != nil {
		return nil, err
	}
	return &identityv1.AccessToken{Value: t, ExpiresAt: timestamppb.New(expires)}, nil
}

func (h *Login) IssueToken(ctx context.Context, req *connect.Request[identityv1.IssueTokenRequest]) (*connect.Response[identityv1.IssueTokenResponse], error) {
	c, life, err := screenOf(ctx)
	if err != nil {
		return nil, err
	}
	q, now := store.New(h.DB), time.Now()
	row, err := q.GetSession(ctx, store.GetSessionParams{TokenHash: hashOf(req.Msg.GetSessionToken()), ClientID: c.Name})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, expired()
	}
	if err != nil {
		return nil, err
	}
	viewer, err := viewerOf(ctx, q, c.Kind, row.Account)
	if connect.CodeOf(err) == connect.CodePermissionDenied {
		return nil, expired() // 登録を消された運営スタッフ
	}
	if err != nil {
		return nil, err
	}
	if now.Sub(row.Session.LastUsedAt) > touchEvery {
		if err := q.TouchSession(ctx, store.TouchSessionParams{TokenHash: row.Session.TokenHash, IdleUntil: now.Add(life.idle)}); err != nil {
			return nil, err
		}
	}
	t, err := h.sign(c.Kind, viewer, now)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identityv1.IssueTokenResponse{AccessToken: t, Viewer: viewer}), nil
}

func (h *Login) Logout(ctx context.Context, req *connect.Request[identityv1.LogoutRequest]) (*connect.Response[identityv1.LogoutResponse], error) {
	c, _, err := screenOf(ctx)
	if err != nil {
		return nil, err
	}
	if req.Msg.GetEverywhere() {
		return h.logoutEverywhere(ctx, c, req.Msg.GetSessionToken())
	}
	// すでに切れていたときは email が空になり、誰のログインを終えるかをログイン画面が尋ねる。
	email, err := store.New(h.DB).DeleteSession(ctx, store.DeleteSessionParams{TokenHash: hashOf(req.Msg.GetSessionToken()), ClientID: c.Name})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	return connect.NewResponse(&identityv1.LogoutResponse{LogoutUrl: h.Provider.LogoutURL(ctx, c.HomeURL(), email)}), nil
}

// logoutEverywhere は、この人のすべての端末と画面のログインを終わらせる。
func (h *Login) logoutEverywhere(ctx context.Context, c *Client, session string) (*connect.Response[identityv1.LogoutResponse], error) {
	var email string
	err := postgres.InTx(ctx, h.DB, func(tx pgx.Tx) error {
		q := store.New(tx)
		row, err := q.GetSession(ctx, store.GetSessionParams{TokenHash: hashOf(session), ClientID: c.Name})
		if errors.Is(err, pgx.ErrNoRows) {
			return expired()
		}
		if err != nil {
			return err
		}
		email = row.Account.Email
		n, err := q.DeleteSessionsOf(ctx, row.Account.ID)
		if err != nil {
			return err
		}
		if _, err := q.EndLogins(ctx, store.EndLoginsParams{Subject: row.Account.Subject, Before: time.Now()}); err != nil {
			return err
		}
		actor := authn.WithPrincipal(ctx, authn.Principal{Subject: row.Account.ID, Kind: c.Kind})
		return audit.Record(actor, tx, audit.Entry{Action: "logout.everywhere", Target: row.Account.ID, Detail: map[string]any{"client": c.Name, "sessions": n}})
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identityv1.LogoutResponse{LogoutUrl: h.Provider.LogoutURL(ctx, c.HomeURL(), email)}), nil
}

func (h *Login) IssueGuestToken(ctx context.Context, req *connect.Request[identityv1.IssueGuestTokenRequest]) (*connect.Response[identityv1.IssueGuestTokenResponse], error) {
	if c := clientOf(ctx); c == nil || c.Kind != authn.KindMember {
		return nil, forbidden("購入画面だけが使えます")
	}
	id, err := uuid.Parse(req.Msg.GetGuestId())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("guest_id は UUID です"))
	}
	t, expires, err := h.Signer.Sign(authn.Principal{Subject: "guest-" + id.String(), Kind: authn.KindGuest}, time.Now(), serviceTTL)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identityv1.IssueGuestTokenResponse{AccessToken: &identityv1.AccessToken{Value: t, ExpiresAt: timestamppb.New(expires)}}), nil
}

// ServiceToken は、サービスとして他のサービスを呼ぶためのトークンを返す。
func (h *Login) ServiceToken(w http.ResponseWriter, r *http.Request) {
	c := clientOf(r.Context())
	if c == nil || c.Kind != authn.KindService {
		http.Error(w, "サービスだけが使えます", http.StatusForbidden)
		return
	}
	t, _, err := h.Signer.Sign(authn.Principal{Subject: c.Name, Kind: authn.KindService}, time.Now(), serviceTTL)
	if err != nil {
		http.Error(w, "トークンを作れませんでした", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(t))
}

// Sweep は、期限の切れたログインを片づけ続ける。
func (h *Login) Sweep(ctx context.Context) error {
	for {
		if err := store.New(h.DB).DeleteExpired(ctx); err != nil && ctx.Err() == nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(sweepEvery):
		}
	}
}
