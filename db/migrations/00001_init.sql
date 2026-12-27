-- +goose Up
-- ログインしたことのある人。会員、出店者、運営スタッフで共通。
CREATE TABLE accounts (
    id            uuid PRIMARY KEY,
    subject       text NOT NULL UNIQUE, -- ログイン基盤が付けた番号
    email         text NOT NULL,
    name          text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz NOT NULL DEFAULT now()
);

-- 出店者が扱える店舗。
CREATE TABLE shop_members (
    account_id text NOT NULL,
    shop_id    text NOT NULL,
    PRIMARY KEY (account_id, shop_id)
);

-- 運営スタッフ。初めてログインしたときにアカウントと結び付け、以後はメールが変わっても同じ人として扱う。
CREATE TABLE staff (
    id         uuid PRIMARY KEY,
    email      text NOT NULL UNIQUE CHECK (email = lower(email)),
    account_id uuid UNIQUE REFERENCES accounts (id),
    roles      text[] NOT NULL CHECK (cardinality(roles) > 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- ログインの途中。元の値は保存しない。
CREATE TABLE login_attempts (
    token_hash bytea PRIMARY KEY,
    client_id  text NOT NULL,
    state      text NOT NULL,
    nonce      text NOT NULL,
    verifier   text NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX login_attempts_expires ON login_attempts (expires_at);

-- 続いているログイン。元の値は保存しない。
CREATE TABLE sessions (
    token_hash   bytea PRIMARY KEY,
    account_id   uuid NOT NULL REFERENCES accounts (id),
    client_id    text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz NOT NULL DEFAULT now(),
    idle_until   timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL
);
CREATE INDEX sessions_idle ON sessions (idle_until);
CREATE INDEX sessions_account ON sessions (account_id);

-- +goose Down
DROP TABLE sessions, login_attempts, staff, shop_members, accounts;
