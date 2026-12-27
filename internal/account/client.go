package account

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tsutsumi389/nakamise-service-kit/authn"
)

// Client は、このサービスを使う画面か、他のサービス。
type Client struct {
	Name   string `json:"name"`
	Secret string `json:"secret"`
	// Kind は、画面ではログインした人の種類、サービスでは service。
	Kind authn.Kind `json:"kind"`
	// URL は、画面をブラウザーで開くURL。末尾の / は付けない。
	URL string `json:"url"`

	hash [sha256.Size]byte
}

// RedirectURL は、ログイン画面から戻る場所。
func (c *Client) RedirectURL() string { return c.URL + "/login/callback" }

// HomeURL は、ログアウトした後に開く場所。
func (c *Client) HomeURL() string { return c.URL + "/" }

// lifetime は、ログインが切れるまでの時間。
type lifetime struct{ idle, total time.Duration }

var lifetimes = map[authn.Kind]lifetime{
	authn.KindMember: {30 * 24 * time.Hour, 180 * 24 * time.Hour},
	authn.KindSeller: {12 * time.Hour, 7 * 24 * time.Hour},
	authn.KindStaff:  {2 * time.Hour, 12 * time.Hour},
}

// Clients は登録した Client の一覧。
type Clients map[string]*Client

// ParseClients は JSON の配列を読む。
func ParseClients(b string) (Clients, error) {
	var list []*Client
	if err := json.Unmarshal([]byte(b), &list); err != nil {
		return nil, errors.New("CLIENTS の形式が正しくありません") // 秘密の値を含むので、元のエラーは出さない
	}
	clients := Clients{}
	for _, c := range list {
		if c.Name == "" || len(c.Secret) < 8 {
			return nil, fmt.Errorf("CLIENTS の %q に、名前と8文字以上の秘密の値が必要です", c.Name)
		}
		if _, ok := lifetimes[c.Kind]; ok {
			if u, err := url.Parse(c.URL); err != nil || u.Host == "" || strings.HasSuffix(c.URL, "/") {
				return nil, fmt.Errorf("CLIENTS の %q の url が正しくありません", c.Name)
			}
		} else if c.Kind != authn.KindService {
			return nil, fmt.Errorf("CLIENTS の %q の kind が正しくありません", c.Name)
		}
		if clients[c.Name] != nil {
			return nil, fmt.Errorf("CLIENTS の %q が重複しています", c.Name)
		}
		c.hash = sha256.Sum256([]byte(c.Secret))
		clients[c.Name] = c
	}
	return clients, nil
}

type clientKey struct{}

// Authenticate は Basic 認証で呼び出し元を確かめる。
func (cs Clients) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, secret, _ := r.BasicAuth()
		c, hash := cs[name], sha256.Sum256([]byte(secret))
		if c == nil || subtle.ConstantTimeCompare(hash[:], c.hash[:]) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"unauthenticated","message":"呼び出し元を確認できません"}`))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientKey{}, c)))
	})
}

func clientOf(ctx context.Context) *Client {
	c, _ := ctx.Value(clientKey{}).(*Client)
	return c
}
