package login

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Ended は、それまでのログインを続けさせてはいけなくなったこと。
type Ended struct {
	Subject string
	At      time.Time
}

// 誰かに知られたパスワードを変えた人と、使えなくした人。
// 間違えすぎて止まった人（user.locked）は含めない。他人がわざと間違えて、ログイン中の人を追い出せてしまうため。
var endingEvents = []string{"user.human.password.changed", "user.deactivated", "user.removed"}

const maxEvents = 1000

// EndedSince は、since より後に起きた Ended を古い順に返す。続きがあれば more は true。
func (p *Provider) EndedSince(ctx context.Context, since time.Time) (list []Ended, more bool, err error) {
	token, err := os.ReadFile(p.config.ViewerTokenFile)
	if err != nil {
		return nil, false, fmt.Errorf("login: 基盤を読む権限の読み取り: %w", err)
	}
	in, err := json.Marshal(map[string]any{"limit": maxEvents, "asc": true, "eventTypes": endingEvents, "from": since.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return nil, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(p.config.Issuer, "/")+"/admin/v1/events/_search", bytes.NewReader(in))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	res, err := p.http.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("login: 基盤で起きたことの取得: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		return nil, false, fmt.Errorf("login: 基盤で起きたことの取得: %d が返りました", res.StatusCode)
	}
	var out struct {
		Events []struct {
			Aggregate struct {
				ID string `json:"id"`
			} `json:"aggregate"`
			CreationDate time.Time `json:"creationDate"`
		} `json:"events"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return nil, false, fmt.Errorf("login: 基盤で起きたことの読み取り: %w", err)
	}
	for _, e := range out.Events {
		list = append(list, Ended{Subject: e.Aggregate.ID, At: e.CreationDate})
	}
	return list, len(list) == maxEvents, nil
}
