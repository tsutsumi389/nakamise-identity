# nakamise-identity

会員、出店者、運営スタッフのログインと権限を扱います。

パスワード、パスキー、メールの確認は [ZITADEL](https://zitadel.com/) に任せます。このサービスは、ログインした人が nakamise で何をできるかを決め、APIを呼ぶためのトークンを出します。

```
ブラウザー → 画面のサーバー → identity → ZITADEL
                   └ 5分で切れるトークンで → 各サービス
```

- 画面によって、ログインした人の種類が決まります。同じ人でも、購入画面では会員、出店者の画面では出店者です。
- 出店者が扱える店舗は、seller の `ShopApproved` を受けて加えます。
- 運営スタッフは、登録したメールアドレスの人だけがログインできます。役割は `admin`、`shop_reviewer`、`product_reviewer`、`accountant`、`support` です。
- 運営スタッフには二段階認証（認証アプリ、セキュリティーキー、パスキー）を求めます。まだない人は、ログインの途中で設定の画面に移ります。済むまで運営の画面には入れません。
- 運営の画面では、ログインのたびにパスワードから確かめ直します。
- パスワードか認証アプリの番号を続けて100回間違えると、その人はログインできなくなります。解き方は下にあります。
- 「すべての端末からログアウト」は、その人のすべての端末と画面のログインを終わらせます。
- パスワードを変えるか、ZITADEL で利用者を止めるか消すと、その人のログインをすべて終わらせます。30秒ごとに ZITADEL の記録を確かめます。
- どちらの後も、次のログインではパスワードから確かめ直します。
- 店舗や役割の変更、ログアウトは、遅くとも5分で全サービスに行き渡ります。

ログインが切れるまでの時間:

| 画面 | 使わないとき | 最長 |
|---|---|---|
| 購入画面 | 30日 | 180日 |
| 出店者の画面 | 12時間 | 7日 |
| 運営の画面 | 2時間 | 12時間 |

## 入口

| 入口 | 使う相手 | 確かめ方 |
|---|---|---|
| `LoginService` | 画面のサーバー | `CLIENTS` の名前と秘密の値（Basic 認証） |
| `StaffService` | 運営の画面 | 役割 `admin` のトークン |
| `ContactService` | notification | サービスのトークン。知らせを送る先のメールアドレスと名前を返す |
| `GET /token` | 他のサービス | `CLIENTS` の名前と秘密の値（Basic 認証） |
| `GET /jwks` | 全サービス | なし。トークンを確かめる公開鍵 |

## 開発

```sh
export TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres
make check     # 形式、静的検査、テスト
make generate  # db/ を変えたあと
```

## 起動に必要な環境変数

共通の `DATABASE_URL`、`NATS_URL`、`AUTH_ISSUER`、`AUTH_JWKS_URL`、`AUTH_AUDIENCE` に加えて、次を使います。

| 名前 | 内容 |
|---|---|
| `CLIENTS` | 画面とサービスの一覧。`[{"name","secret","kind","url"}]` の JSON。`kind` は `member`、`seller`、`staff`、`service` |
| `OIDC_ISSUER` | ブラウザーから見える ZITADEL のURL |
| `OIDC_DIAL_ADDRESS` | ZITADEL へ別の場所でつなぐときだけ。例: `login-front:8090`。管理のAPIも使うので、外に出していない入口を指す |
| `OIDC_CREDENTIALS_FILE` | `setup` が書いた `oidc.json` |
| `OIDC_VIEWER_TOKEN_FILE` | `setup` が書いた `viewer.pat`。ZITADEL の記録を読むだけの利用者のトークン |
| `SIGNING_KEYS_FILE` | `setup` が書いた `signing-keys.json` |
| `REQUIRE_STAFF_MFA` | 運営スタッフに二段階認証を求めるか。既定は `true`。手元で試すときだけ `false` にする |
| `FIRST_ADMIN_EMAIL` | 運営スタッフが1人もいないときに、管理者にする人 |

同じイメージの `/setup` が、ZITADEL への登録、ログイン画面の見た目と日本語の文、上の3つのファイルの用意をします。先に1回動かします。何度動かしても構いません。
ZITADEL が最初に作る管理者（`zitadel-admin@zitadel.…`）は、パスワードが公開されているので消します。ZITADEL の管理は、`setup` が使う管理者のトークンで行います。
手元での起動は [nakamise-platform](https://github.com/tsutsumi389/nakamise-platform) を使います。

## ログインできなくなった人を助ける

本人かどうかを、ログインとは別の方法で確かめてから行います。どちらも ZITADEL の管理者のトークンで呼びます。

- 続けて間違えて止まった人: `POST /v2/users/<利用者の番号>/unlock`
- 認証アプリをなくした運営スタッフ: `DELETE /v2/users/<利用者の番号>/totp`。次のログインで設定し直します。

## 決まり

- ログインを続けるための値は、ハッシュだけを保存します。
- メールアドレスと名前は、イベントと操作の記録に入れません。
- トークンに個人情報を入れません。
- `db/migrations` の適用済みのファイルは変えず、新しい番号で足します。

## まだないもの

- 店舗のスタッフの招待と、店長、受注担当、商品担当の役割。いまは持ち主だけが店舗を扱えます。

`cmd/setup/branding/login.ja.json` は ZITADEL のログイン画面の訳です（MIT License、同じ場所の `LICENSE.zitadel-login`）。
