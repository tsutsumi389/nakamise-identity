-- +goose Up
-- これより前にログイン画面で確かめたログインは、受け付けずに確かめ直す。
-- すべての端末からログアウトしたときと、パスワードを変えたときに進める。
ALTER TABLE accounts ADD COLUMN login_after timestamptz NOT NULL DEFAULT 'epoch';

-- ログイン基盤で起きたことを、どこまで読んだか。1行だけ持つ。
CREATE TABLE provider_cursor (
    only_one   boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    read_until timestamptz NOT NULL
);
INSERT INTO provider_cursor (read_until) VALUES (now());

-- +goose Down
DROP TABLE provider_cursor;
ALTER TABLE accounts DROP COLUMN login_after;
