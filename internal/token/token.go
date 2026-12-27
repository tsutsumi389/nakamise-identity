// Package token は、APIを呼ぶためのトークンに署名する。
package token

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/tsutsumi389/nakamise-service-kit/authn"
)

// Signer はトークンを作る。
type Signer struct {
	issuer, audience string
	signer           jose.Signer
	public           []byte
}

// NewSigner は、秘密鍵を含む JWKS から作る。先頭の鍵で署名し、公開鍵はすべて公開する。
//
// 鍵を替えるときは、新しい鍵を2番目に足して配り、全サービスが取り直した後に先頭へ移す。
// 古い鍵は、署名したトークンの期限が過ぎてから外す。
func NewSigner(issuer, audience string, keys []byte) (*Signer, error) {
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(keys, &set); err != nil {
		return nil, fmt.Errorf("token: 鍵の読み取り: %w", err)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("token: 鍵がありません")
	}
	public := jose.JSONWebKeySet{}
	for _, k := range set.Keys {
		if k.IsPublic() || !k.Valid() || k.KeyID == "" || k.Algorithm != string(jose.ES256) {
			return nil, errors.New("token: kid のある ES256 の秘密鍵だけを使えます")
		}
		p := k.Public()
		p.Use = "sig"
		public.Keys = append(public.Keys, p)
	}
	b, err := json.Marshal(public)
	if err != nil {
		return nil, err
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: set.Keys[0]}, nil)
	if err != nil {
		return nil, fmt.Errorf("token: 署名の準備: %w", err)
	}
	return &Signer{issuer: issuer, audience: audience, signer: s, public: b}, nil
}

// NewKeys は、新しい鍵を1つ持つ JWKS を作る。
func NewKeys() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: rand.Text(), Algorithm: string(jose.ES256)}}})
}

// PublicKeys は、署名を確かめるための公開鍵を JWKS で返す。
func (s *Signer) PublicKeys() []byte { return s.public }

// Sign は、p が now から ttl の間だけ使えるトークンを返す。
func (s *Signer) Sign(p authn.Principal, now time.Time, ttl time.Duration) (string, time.Time, error) {
	expires := now.Add(ttl).Truncate(time.Second)
	t, err := jwt.Signed(s.signer).Claims(map[string]any{
		"iss": s.issuer, "aud": s.audience, "sub": p.Subject, "iat": now.Unix(), "exp": expires.Unix(),
		"nakamise_kind": p.Kind, "nakamise_shop_ids": p.ShopIDs, "nakamise_roles": p.Roles,
	}).Serialize()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("token: 署名: %w", err)
	}
	return t, expires, nil
}
