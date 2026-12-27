package account

import (
	"context"

	"github.com/jackc/pgx/v5"
	sellerv1 "github.com/tsutsumi389/nakamise-contracts/gen/go/nakamise/seller/v1"
	"github.com/tsutsumi389/nakamise-service-kit/event"

	"github.com/tsutsumi389/nakamise-identity/internal/store"
)

// Subscribe は、出店が承認されたときに、持ち主がその店舗を扱えるようにする。
// 退店した後も、過去の注文を見られるように残す。何ができるかは各サービスが店舗の状態で決める。
func Subscribe(s *event.Subscriber) {
	event.On(s, func(ctx context.Context, tx pgx.Tx, m event.Meta, e *sellerv1.ShopApproved) error {
		return store.New(tx).AddShopMember(ctx, store.AddShopMemberParams{AccountID: e.GetOwnerSubject(), ShopID: m.ShopID})
	})
}
