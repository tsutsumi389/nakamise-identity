package account

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tsutsumi389/nakamise-service-kit/postgres"

	"github.com/tsutsumi389/nakamise-identity/internal/login"
	"github.com/tsutsumi389/nakamise-identity/internal/store"
)

const (
	watchEvery = 30 * time.Second
	// watchOverlap は、読んだ所より少し前から読み直す長さ。遅れて書かれたものを落とさない。
	watchOverlap = time.Minute
)

// Watch は、パスワードを変えた人と使えなくした人を基盤から読み、それまでのログインを終わらせ続ける。
// 同じものを2回読んでも、その時刻より前のログインだけを終わらせるので、結果は変わらない。
type Watch struct {
	DB       *pgxpool.Pool
	Provider *login.Provider
	Log      *slog.Logger
	Every    time.Duration // 0 なら watchEvery
}

// Run は ctx が終わるまで動く。基盤につながらない間も、読んだ所を覚えているので、後から追い付く。
func (w Watch) Run(ctx context.Context) error {
	every := w.Every
	if every == 0 {
		every = watchEvery
	}
	for {
		more, err := w.one(ctx)
		if err != nil && ctx.Err() == nil {
			w.Log.ErrorContext(ctx, "パスワードを変えた人のログインを終わらせられませんでした。後でやり直します", "error", err)
		}
		if more && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
	}
}

func (w Watch) one(ctx context.Context) (more bool, err error) {
	since, err := store.New(w.DB).GetProviderCursor(ctx)
	if err != nil {
		return false, err
	}
	list, more, err := w.Provider.EndedSince(ctx, since.Add(-watchOverlap))
	if err != nil || len(list) == 0 {
		return false, err
	}
	last := list[len(list)-1].At
	return more && last.After(since), postgres.InTx(ctx, w.DB, func(tx pgx.Tx) error {
		q := store.New(tx)
		for _, e := range list {
			if _, err := q.EndLogins(ctx, store.EndLoginsParams{Subject: e.Subject, Before: e.At}); err != nil {
				return err
			}
		}
		return q.MoveProviderCursor(ctx, last)
	})
}
