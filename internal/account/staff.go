package account

import (
	"context"
	"errors"
	"net/mail"
	"slices"
	"strings"
	"uuid"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	identityv1 "github.com/tsutsumi389/nakamise-contracts/gen/go/nakamise/identity/v1"
	"github.com/tsutsumi389/nakamise-service-kit/audit"
	"github.com/tsutsumi389/nakamise-service-kit/authn"
	"github.com/tsutsumi389/nakamise-service-kit/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/tsutsumi389/nakamise-identity/internal/store"
)

const roleAdmin = "admin"

var roles = []string{roleAdmin, "shop_reviewer", "product_reviewer", "accountant", "support"}

// Staff は StaffService の実装。
type Staff struct{ DB *pgxpool.Pool }

func invalid(message string) error {
	return connect.NewError(connect.CodeInvalidArgument, errors.New(message))
}

func (h *Staff) ListStaff(ctx context.Context, _ *connect.Request[identityv1.ListStaffRequest]) (*connect.Response[identityv1.ListStaffResponse], error) {
	if err := authn.RequireStaffRole(ctx, roleAdmin); err != nil {
		return nil, err
	}
	rows, err := store.New(h.DB).ListStaff(ctx)
	if err != nil {
		return nil, err
	}
	res := &identityv1.ListStaffResponse{}
	for _, r := range rows {
		s := &identityv1.Staff{Email: r.Email, Name: r.Name, Roles: r.Roles}
		if r.LastLoginAt != nil {
			s.LastLoginAt = timestamppb.New(*r.LastLoginAt)
		}
		res.Staff = append(res.Staff, s)
	}
	return connect.NewResponse(res), nil
}

func (h *Staff) SetStaffRoles(ctx context.Context, req *connect.Request[identityv1.SetStaffRolesRequest]) (*connect.Response[identityv1.SetStaffRolesResponse], error) {
	if err := authn.RequireStaffRole(ctx, roleAdmin); err != nil {
		return nil, err
	}
	me, _ := authn.FromContext(ctx)
	email, err := normalizeEmail(req.Msg.GetEmail())
	if err != nil {
		return nil, err
	}
	next := slices.Compact(slices.Sorted(slices.Values(req.Msg.GetRoles())))
	for _, r := range next {
		if !slices.Contains(roles, r) {
			return nil, invalid("roles に知らない役割があります")
		}
	}
	err = postgres.InTx(ctx, h.DB, func(tx pgx.Tx) error {
		q := store.New(tx)
		if err := q.LockStaff(ctx); err != nil {
			return err
		}
		// トークンを出した後に管理者でなくなった人を断る。
		if self, err := q.GetStaffByAccount(ctx, &me.Subject); errors.Is(err, pgx.ErrNoRows) || err == nil && !slices.Contains(self.Roles, roleAdmin) {
			return forbidden("この操作は許可されていません")
		} else if err != nil {
			return err
		}
		old, err := q.GetStaffByEmail(ctx, email)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if old.AccountID != nil && *old.AccountID == me.Subject && !slices.Contains(next, roleAdmin) {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("自分の管理者の役割は外せません"))
		}
		id := old.ID
		switch {
		case len(next) == 0 && id == "":
			return nil
		case len(next) == 0:
			if err := q.DeleteStaff(ctx, id); err != nil {
				return err
			}
		default:
			s, err := q.UpsertStaff(ctx, store.UpsertStaffParams{ID: uuid.NewV7().String(), Email: email, Roles: next})
			if err != nil {
				return err
			}
			id = s.ID
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "staff.roles", Target: id, Detail: map[string][]string{"before": old.Roles, "after": next}})
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identityv1.SetStaffRolesResponse{}), nil
}

func normalizeEmail(v string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if a, err := mail.ParseAddress(v); err != nil || a.Address != v || len(v) > 254 {
		return "", invalid("email の形式が正しくありません")
	}
	return v, nil
}

// EnsureFirstAdmin は、運営スタッフが1人もいないときだけ、email の人を管理者にする。
func EnsureFirstAdmin(ctx context.Context, db *pgxpool.Pool, email string) error {
	email, err := normalizeEmail(email)
	if err != nil {
		return err
	}
	return postgres.InTx(ctx, db, func(tx pgx.Tx) error {
		q := store.New(tx)
		if err := q.LockStaff(ctx); err != nil {
			return err
		}
		id := uuid.NewV7().String()
		n, err := q.InsertFirstStaff(ctx, store.InsertFirstStaffParams{ID: id, Email: email, Roles: []string{roleAdmin}})
		if err != nil || n == 0 {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "staff.first_admin", Target: id})
	})
}
