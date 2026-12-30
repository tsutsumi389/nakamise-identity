package account

import (
	"context"
	"errors"
	"uuid"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	identityv1 "github.com/tsutsumi389/nakamise-contracts/gen/go/nakamise/identity/v1"
	"github.com/tsutsumi389/nakamise-service-kit/authn"

	"github.com/tsutsumi389/nakamise-identity/internal/store"
)

// Contact は ContactService の実装。個人情報を返すので、知らせを送る notification だけに使わせる。
type Contact struct{ DB *pgxpool.Pool }

func (h *Contact) GetContact(ctx context.Context, req *connect.Request[identityv1.GetContactRequest]) (*connect.Response[identityv1.GetContactResponse], error) {
	if err := authn.RequireService(ctx, "notification"); err != nil {
		return nil, err
	}
	if _, err := uuid.Parse(req.Msg.GetAccountId()); err != nil {
		return nil, invalid("IDの形式が正しくありません")
	}
	a, err := store.New(h.DB).GetAccount(ctx, req.Msg.GetAccountId())
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("アカウントが見つかりません"))
	}
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identityv1.GetContactResponse{Email: a.Email, Name: a.Name}), nil
}
