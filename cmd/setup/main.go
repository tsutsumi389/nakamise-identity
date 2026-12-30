// setup は、ZITADEL に nakamise の設定を入れ、identity が使うファイルを STATE_DIR に書く。何度実行してもよい。
//
//   - プロジェクトとアプリの登録。CLIENTS の画面を、ログインの後に戻ってよい場所にする
//   - 初めからある管理者の削除と、identity が基盤を読むだけの権限
//   - パスワードと認証アプリの番号を、続けて間違えられる回数
//   - ログイン画面の色、ロゴ、日本語の文
//   - oidc.json（アプリの名前と秘密の値）、signing-keys.json（トークンの署名の鍵）、viewer.pat（読むだけの権限）。すでにあれば変えない
//
// 使う環境変数: OIDC_ISSUER、OIDC_DIAL_ADDRESS（なくてもよい）、ZITADEL_TOKEN_FILE、CLIENTS、STATE_DIR。
package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/tsutsumi389/nakamise-service-kit/config"

	"github.com/tsutsumi389/nakamise-identity/internal/account"
	"github.com/tsutsumi389/nakamise-identity/internal/login"
	"github.com/tsutsumi389/nakamise-identity/internal/token"
)

const (
	name      = "nakamise"
	waitLimit = 3 * time.Minute
	// ZITADEL の準備を待つ間隔。
	retryInterval = 500 * time.Millisecond
)

// ZITADEL のログイン画面の日本語訳。サーバー側にないため、画面のソースから写した（MIT、LICENSE.zitadel-login）。
//
//go:embed branding/login.ja.json
var japanese []byte

//go:embed branding/logo.svg
var logo []byte

// 元の訳から変えるところ。
var wording = map[string]string{
	"common.title":                           "nakamise にログイン",
	"loginname.title":                        "ログイン",
	"loginname.description":                  "メールアドレスを入力してください。",
	"loginname.register":                     "アカウントを作る",
	"loginname.labels.loginname":             "メールアドレス",
	"loginname.labels.username":              "メールアドレス",
	"loginname.labels.usernameOrPhoneNumber": "メールアドレス",
	"loginname.labels.usernameOrEmail":       "メールアドレス",
	"register.title":                         "アカウントを作る",
	"register.description":                   "nakamise で使うアカウントを作ります。",
	"mfa.set.title":                          "二段階認証の設定",
	"mfa.set.description":                    "パスワードのほかに、もう1つの確かめ方を選んでください。",
	"otp.verify.title":                       "二段階認証",
	"otp.set.title":                          "二段階認証の設定",
	"otp.set.totpRegisterDescription":        "認証アプリでこの画像を読み取り、出てきた6桁の番号を入力してください。",
	"u2f.set.title":                          "二段階認証の設定",
	"u2f.set.description":                    "この端末かセキュリティーキーを登録します。",
	"u2f.verify.title":                       "二段階認証",
	"authenticator.methods.u2f":              "セキュリティーキー",
	"verify.verify.title":                    "メールアドレスの確認",
	"verify.verify.description":              "メールで届いた6文字の番号を入力してください。",
	"verify.verify.labels.code":              "番号",
	"verify.verify.codeSent":                 "番号をメールで送りました。",
	"verify.verify.noCodeReceived":           "届きませんか？",
	"verify.verify.resendCode":               "もう一度送る",
}

// 利用者に送るメールの文。
var mails = map[string]map[string]any{
	"verifyemail": {
		"title": "メールアドレスの確認", "preHeader": "メールアドレスの確認", "subject": "【nakamise】メールアドレスの確認",
		"greeting": "nakamise をご利用いただき、ありがとうございます。",
		"text":     "次の番号を画面に入力するか、下のボタンを押してください。番号: {{.Code}}　心当たりがない場合は、このメールを削除してください。", "buttonText": "メールアドレスを確認する",
	},
	"passwordreset": {
		"title": "パスワードの再設定", "preHeader": "パスワードの再設定", "subject": "【nakamise】パスワードの再設定",
		"greeting": "パスワードを再設定する手続きを受け付けました。",
		"text":     "次の番号を画面に入力するか、下のボタンを押してください。番号: {{.Code}}　心当たりがない場合は、何もしなければパスワードは変わりません。", "buttonText": "パスワードを再設定する",
	},
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	defer cancel()
	if err := run(ctx); err != nil {
		log.Fatal("ログイン基盤の設定に失敗しました: ", err)
	}
	log.Print("ログイン基盤の設定が終わりました")
}

func run(ctx context.Context) error {
	env := map[string]string{}
	for _, key := range []string{"OIDC_ISSUER", "ZITADEL_TOKEN_FILE", "CLIENTS", "STATE_DIR"} {
		v, err := config.Require(key)
		if err != nil {
			return err
		}
		env[key] = v
	}
	clients, err := account.ParseClients(env["CLIENTS"])
	if err != nil {
		return err
	}
	if err := writeOnce(filepath.Join(env["STATE_DIR"], "signing-keys.json"), token.NewKeys); err != nil {
		return err
	}
	pat, err := os.ReadFile(env["ZITADEL_TOKEN_FILE"])
	if err != nil {
		return err
	}
	provider, err := login.NewProvider(login.Config{Issuer: env["OIDC_ISSUER"], DialAddress: config.Get("OIDC_DIAL_ADDRESS", "")})
	if err != nil {
		return err
	}
	z := &zitadel{url: env["OIDC_ISSUER"], token: strings.TrimSpace(string(pat)), http: provider.HTTPClient()}
	if err := z.removeDefaultAdmin(ctx); err != nil {
		return fmt.Errorf("初めからある管理者の削除: %w", err)
	}
	if err := z.ensureViewer(ctx, filepath.Join(env["STATE_DIR"], "viewer.pat")); err != nil {
		return fmt.Errorf("読むだけの権限: %w", err)
	}
	if err := z.registerApp(ctx, clients, filepath.Join(env["STATE_DIR"], "oidc.json")); err != nil {
		return fmt.Errorf("アプリの登録: %w", err)
	}
	if err := z.limitAttempts(ctx); err != nil {
		return fmt.Errorf("間違えられる回数: %w", err)
	}
	if err := z.translate(ctx); err != nil {
		return fmt.Errorf("画面の文: %w", err)
	}
	if err := z.brand(ctx); err != nil {
		return fmt.Errorf("画面の見た目: %w", err)
	}
	return nil
}

// writeOnce は、ファイルがないときだけ作る。途中で止まっても、書きかけを残さない。
func writeOnce(path string, make func() ([]byte, error)) error {
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	b, err := make()
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

type zitadel struct {
	url, token string
	http       *http.Client
}

type apiError struct {
	status  int
	message string
}

func (e *apiError) Error() string { return fmt.Sprintf("%d %s", e.status, e.message) }

// noChange は、同じ設定を入れ直したときの失敗かを返す。
// ZITADEL は専用の番号を返さないので、文で見分ける。最初は英語、言葉を日本語に変えた後は日本語で返る。訳がない文は、その名前のまま返る。
func noChange(err error) bool {
	e, ok := errors.AsType[*apiError](err)
	return ok && slices.ContainsFunc([]string{
		"no changes", "not changed", "notchanged", "not been changed", "変更はありません", "変更は見つかりません", "変更されていません",
	}, func(text string) bool { return strings.Contains(strings.ToLower(e.message), text) })
}

func (z *zitadel) call(ctx context.Context, method, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return z.send(ctx, method, path, "application/json", b, out)
}

// notReady は、ZITADEL の準備が終わる前に断られた要求かを返す。どれも処理されていないので、送り直しても二重にならない。
func notReady(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	e, ok := errors.AsType[*apiError](err)
	if !ok {
		return false
	}
	// 起動の直後は、ZITADEL の入口が中の処理につなげないことがある。
	return e.status == http.StatusServiceUnavailable && strings.Contains(e.message, "connection refused") ||
		// 既定の言語を変えた直後は、使える言語を決めるときに、前の既定の言語と比べられることがある。
		strings.Contains(e.message, "COMMAND-L0m2u")
}

// send は、準備が終わる前に断られた要求を、ctx の期限まで送り直す。
func (z *zitadel) send(ctx context.Context, method, path, contentType string, body []byte, out any) error {
	for {
		err := z.sendOnce(ctx, method, path, contentType, body, out)
		if !notReady(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(retryInterval):
		}
	}
}

func (z *zitadel) sendOnce(ctx context.Context, method, path, contentType string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, z.url+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+z.token)
	req.Header.Set("Content-Type", contentType)
	res, err := z.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode >= http.StatusBadRequest {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(b, &e)
		return &apiError{res.StatusCode, e.Message}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

const (
	projects = "/zitadel.project.v2.ProjectService/"
	apps     = "/zitadel.application.v2.ApplicationService/"
	users    = "/zitadel.user.v2.UserService/"

	administrators = "/zitadel.internal_permission.v2.InternalPermissionService/"
)

func (z *zitadel) registerApp(ctx context.Context, clients account.Clients, file string) error {
	var redirects, logouts []string
	for _, c := range clients {
		if c.URL != "" {
			redirects = append(redirects, c.RedirectURL())
			logouts = append(logouts, c.HomeURL())
		}
	}
	slices.Sort(redirects)
	slices.Sort(logouts)

	project, err := z.ensureProject(ctx)
	if err != nil {
		return err
	}
	var list struct {
		Applications []struct {
			ID        string `json:"applicationId"`
			ProjectID string `json:"projectId"`
			Name      string `json:"name"`
			OIDC      struct {
				ClientID string `json:"clientId"`
			} `json:"oidcConfiguration"`
		} `json:"applications"`
	}
	if err := z.call(ctx, http.MethodPost, apps+"ListApplications", struct{}{}, &list); err != nil {
		return err
	}
	settings := map[string]any{
		"redirectUris": redirects, "postLogoutRedirectUris": logouts,
		"responseTypes": []string{"OIDC_RESPONSE_TYPE_CODE"}, "grantTypes": []string{"OIDC_GRANT_TYPE_AUTHORIZATION_CODE"},
		"applicationType": "OIDC_APP_TYPE_WEB", "authMethodType": "OIDC_AUTH_METHOD_TYPE_BASIC",
		"idTokenUserinfoAssertion": true,
		// https でない戻り先は、手元で動かすときだけ許す。
		"developmentMode": slices.ContainsFunc(redirects, func(u string) bool { return strings.HasPrefix(u, "http://") }),
	}
	for _, a := range list.Applications {
		if a.ProjectID != project || a.Name != name {
			continue
		}
		in := map[string]any{"applicationId": a.ID, "projectId": project, "oidcConfiguration": settings}
		if err := z.call(ctx, http.MethodPost, apps+"UpdateApplication", in, nil); err != nil && !noChange(err) {
			return err
		}
		// 秘密の値は後から読めないので、ファイルがなければ作り直す。
		return writeOnce(file, func() ([]byte, error) {
			var out struct {
				ClientSecret string `json:"clientSecret"`
			}
			in := map[string]any{"applicationId": a.ID, "projectId": project}
			if err := z.call(ctx, http.MethodPost, apps+"GenerateClientSecret", in, &out); err != nil {
				return nil, err
			}
			return json.Marshal(login.Credentials{ClientID: a.OIDC.ClientID, ClientSecret: out.ClientSecret})
		})
	}
	// 基盤を作り直したときは、前の登録情報が使えないので置き換える。
	if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return writeOnce(file, func() ([]byte, error) {
		var out struct {
			OIDC struct {
				ClientID     string `json:"clientId"`
				ClientSecret string `json:"clientSecret"`
			} `json:"oidcConfiguration"`
		}
		in := map[string]any{"projectId": project, "name": name, "oidcConfiguration": settings}
		if err := z.call(ctx, http.MethodPost, apps+"CreateApplication", in, &out); err != nil {
			return nil, err
		}
		return json.Marshal(login.Credentials{ClientID: out.OIDC.ClientID, ClientSecret: out.OIDC.ClientSecret})
	})
}

// organization は、利用者を入れている組織の番号を返す。
func (z *zitadel) organization(ctx context.Context) (string, error) {
	var me struct {
		Org struct {
			ID string `json:"id"`
		} `json:"org"`
	}
	err := z.call(ctx, http.MethodGet, "/management/v1/orgs/me", nil, &me)
	return me.Org.ID, err
}

// findUser は、名前が prefix で始まる利用者の番号を返す。いなければ空。
func (z *zitadel) findUser(ctx context.Context, prefix string) (string, error) {
	var list struct {
		Result []struct {
			ID string `json:"userId"`
		} `json:"result"`
	}
	in := map[string]any{"queries": []any{map[string]any{"userNameQuery": map[string]string{"userName": prefix, "method": "TEXT_QUERY_METHOD_STARTS_WITH"}}}}
	if err := z.call(ctx, http.MethodPost, users+"ListUsers", in, &list); err != nil || len(list.Result) == 0 {
		return "", err
	}
	return list.Result[0].ID, nil
}

// removeDefaultAdmin は、ZITADEL が最初に作る管理者を消す。
// 名前もパスワード（Password1!）も公開されていて、誰でもすべてのアカウントを乗っ取れてしまうため。
func (z *zitadel) removeDefaultAdmin(ctx context.Context) error {
	id, err := z.findUser(ctx, "zitadel-admin@zitadel.")
	if err != nil || id == "" {
		return err
	}
	err = z.call(ctx, http.MethodPost, users+"DeleteUser", map[string]string{"userId": id}, nil)
	if e, ok := errors.AsType[*apiError](err); ok && e.status == http.StatusNotFound {
		return nil // 消したことが、まだ一覧に反映されていない
	}
	return err
}

const viewer = "nakamise-identity"

// ensureViewer は、パスワードを変えた人などを identity が知るための、読むだけの権限を用意する。
func (z *zitadel) ensureViewer(ctx context.Context, file string) error {
	id, err := z.findUser(ctx, viewer)
	if err != nil {
		return err
	}
	if id == "" {
		// 基盤を作り直したときは、前の権限が使えないので置き換える。
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		org, err := z.organization(ctx)
		if err != nil {
			return err
		}
		var created struct {
			ID string `json:"id"`
		}
		in := map[string]any{"organizationId": org, "username": viewer, "machine": map[string]string{"name": viewer}}
		if err := z.call(ctx, http.MethodPost, users+"CreateUser", in, &created); err != nil {
			return err
		}
		id = created.ID
	}
	return writeOnce(file, func() ([]byte, error) {
		in := map[string]any{"userId": id, "resource": map[string]bool{"instance": true}, "roles": []string{"IAM_OWNER_VIEWER"}}
		err := z.call(ctx, http.MethodPost, administrators+"CreateAdministrator", in, nil)
		if e, ok := errors.AsType[*apiError](err); err != nil && (!ok || e.status != http.StatusConflict) {
			return nil, err
		}
		var out struct {
			Token string `json:"token"`
		}
		in = map[string]any{"userId": id, "expirationDate": "2099-01-01T00:00:00Z"}
		if err := z.call(ctx, http.MethodPost, users+"AddPersonalAccessToken", in, &out); err != nil {
			return nil, err
		}
		return []byte(out.Token), nil
	})
}

func (z *zitadel) ensureProject(ctx context.Context) (string, error) {
	var list struct {
		Projects []struct {
			ID   string `json:"projectId"`
			Name string `json:"name"`
		} `json:"projects"`
	}
	if err := z.call(ctx, http.MethodPost, projects+"ListProjects", struct{}{}, &list); err != nil {
		return "", err
	}
	for _, p := range list.Projects {
		if p.Name == name {
			return p.ID, nil
		}
	}
	org, err := z.organization(ctx)
	if err != nil {
		return "", err
	}
	var created struct {
		ID string `json:"projectId"`
	}
	err = z.call(ctx, http.MethodPost, projects+"CreateProject", map[string]string{"organizationId": org, "name": name}, &created)
	return created.ID, err
}

// maxAttempts は、続けて間違えられる回数。超えると、運営が解くまでログインできない。
// 少なくすると、メールアドレスを知っているだけの人が、他人をログインできなくできる。NIST SP 800-63B の上限に合わせる。
const maxAttempts = 100

func (z *zitadel) limitAttempts(ctx context.Context) error {
	in := map[string]any{"maxPasswordAttempts": maxAttempts, "maxOtpAttempts": maxAttempts}
	if err := z.call(ctx, http.MethodPut, "/admin/v1/policies/password/lockout", in, nil); err != nil && !noChange(err) {
		return err
	}
	return nil
}

func (z *zitadel) translate(ctx context.Context) error {
	t, err := translations()
	if err != nil {
		return err
	}
	org, err := z.organization(ctx)
	if err != nil {
		return err
	}
	// 登録やパスワードの設定では組織の訳が使われ、ない言語は全体の訳を継がずに英語になる。両方に入れる。
	for level, value := range map[string]any{"instance": true, "organizationId": org} {
		in := map[string]any{level: value, "locale": "ja", "translations": t}
		if err := z.call(ctx, http.MethodPut, "/v2/settings/hosted_login_translation", in, nil); err != nil {
			return err
		}
	}
	// 登録した人の言葉は空になり、使える言葉のどれかでメールが届く。日本語だけにして、必ず日本語で届くようにする。
	if err := z.call(ctx, http.MethodPut, "/admin/v1/languages/default/ja", struct{}{}, nil); err != nil && !noChange(err) {
		return err
	}
	if err := z.call(ctx, http.MethodPut, "/admin/v1/restrictions", map[string]any{"allowedLanguages": map[string]any{"list": []string{"ja"}}}, nil); err != nil && !noChange(err) {
		return err
	}
	for kind, text := range mails {
		if err := z.call(ctx, http.MethodPut, "/admin/v1/text/message/"+kind+"/ja", text, nil); err != nil && !noChange(err) {
			return err
		}
	}
	return nil
}

// translations は、元の訳に wording を重ねる。
func translations() (map[string]any, error) {
	var t map[string]any
	if err := json.Unmarshal(japanese, &t); err != nil {
		return nil, err
	}
	for key, text := range wording {
		path := strings.Split(key, ".")
		m := t
		for _, p := range path[:len(path)-1] {
			next, ok := m[p].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("訳に %s がありません", key)
			}
			m = next
		}
		last := path[len(path)-1]
		if _, ok := m[last].(string); !ok {
			return nil, fmt.Errorf("訳に %s がありません", key)
		}
		m[last] = text
	}
	return t, nil
}

func (z *zitadel) brand(ctx context.Context) error {
	err := z.call(ctx, http.MethodPut, "/admin/v1/policies/label", map[string]any{
		"primaryColor": "#18181b", "backgroundColor": "#ffffff", "warnColor": "#b32110", "fontColor": "#18181b",
		"disableWatermark": true, "hideLoginNameSuffix": true, "themeMode": "THEME_MODE_LIGHT",
	}, nil)
	if err != nil && !noChange(err) {
		return err
	}
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="file"; filename="logo.svg"`}, "Content-Type": {"image/svg+xml"},
	})
	if err != nil {
		return err
	}
	if _, err := part.Write(logo); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if err := z.send(ctx, http.MethodPost, "/assets/v1/instance/policy/label/logo", w.FormDataContentType(), body.Bytes(), nil); err != nil {
		return err
	}
	return z.call(ctx, http.MethodPost, "/admin/v1/policies/label/_activate", struct{}{}, nil)
}
