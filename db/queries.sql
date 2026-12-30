-- name: InsertLoginAttempt :exec
INSERT INTO login_attempts (token_hash, client_id, state, nonce, verifier, expires_at) VALUES ($1, $2, $3, $4, $5, $6);

-- 1回だけ使える。
-- name: TakeLoginAttempt :one
DELETE FROM login_attempts WHERE token_hash = $1 AND client_id = $2 RETURNING *;

-- name: UpsertAccount :one
INSERT INTO accounts (id, subject, email, name) VALUES ($1, $2, $3, $4)
ON CONFLICT (subject) DO UPDATE SET email = excluded.email, name = excluded.name, last_login_at = now()
RETURNING *;

-- name: InsertSession :exec
INSERT INTO sessions (token_hash, account_id, client_id, idle_until, expires_at) VALUES ($1, $2, $3, $4, $5);

-- name: GetSession :one
SELECT sqlc.embed(sessions), sqlc.embed(accounts) FROM sessions JOIN accounts ON accounts.id = sessions.account_id
WHERE token_hash = $1 AND client_id = $2 AND idle_until > now() AND expires_at > now();

-- name: TouchSession :exec
UPDATE sessions SET last_used_at = now(), idle_until = $2 WHERE token_hash = $1;

-- name: DeleteSession :one
DELETE FROM sessions WHERE token_hash = $1 AND client_id = $2
RETURNING (SELECT a.email FROM accounts a WHERE a.id = sessions.account_id)::text AS email;

-- name: DeleteExpired :exec
WITH a AS (DELETE FROM login_attempts WHERE expires_at < now())
DELETE FROM sessions WHERE idle_until < now() OR expires_at < now();

-- name: AddShopMember :exec
INSERT INTO shop_members (account_id, shop_id) VALUES ($1, $2) ON CONFLICT DO NOTHING;

-- name: ListShopIDs :many
SELECT shop_id FROM shop_members WHERE account_id = $1 ORDER BY shop_id;

-- まだ誰とも結び付いていないときだけ、メールで結び付ける。
-- name: LinkStaff :exec
UPDATE staff SET account_id = $2 WHERE staff.email = $1 AND staff.account_id IS NULL
AND NOT EXISTS (SELECT FROM staff s WHERE s.account_id = $2);

-- name: GetStaffByAccount :one
SELECT * FROM staff WHERE account_id = $1;

-- name: ListStaff :many
SELECT s.email, s.roles, coalesce(a.name, '')::text AS name, a.last_login_at
FROM staff s LEFT JOIN accounts a ON a.id = s.account_id ORDER BY s.created_at, s.id;

-- 役割の変更を1つずつ行い、管理者がいなくなるのを防ぐ。
-- name: LockStaff :exec
LOCK TABLE staff IN SHARE ROW EXCLUSIVE MODE;

-- name: GetStaffByEmail :one
SELECT * FROM staff WHERE email = $1;

-- name: UpsertStaff :one
INSERT INTO staff (id, email, roles) VALUES ($1, $2, $3)
ON CONFLICT (email) DO UPDATE SET roles = excluded.roles RETURNING *;

-- name: DeleteStaff :exec
DELETE FROM staff WHERE id = $1;

-- 運営スタッフが1人もいないときだけ加える。
-- name: InsertFirstStaff :execrows
INSERT INTO staff (id, email, roles) SELECT $1, $2, $3 WHERE NOT EXISTS (SELECT FROM staff);

-- name: GetAccount :one
SELECT * FROM accounts WHERE id = $1;

-- before より前に始めたログインを終わらせ、ログイン画面に残ったログインでも入れないようにする。
-- name: EndLogins :execrows
WITH a AS (
    UPDATE accounts SET login_after = GREATEST(login_after, sqlc.arg(before)::timestamptz) WHERE subject = sqlc.arg(subject) RETURNING id
)
DELETE FROM sessions USING a WHERE sessions.account_id = a.id AND sessions.created_at <= sqlc.arg(before)::timestamptz;

-- name: DeleteSessionsOf :execrows
DELETE FROM sessions WHERE account_id = $1;

-- name: GetProviderCursor :one
SELECT read_until FROM provider_cursor;

-- name: MoveProviderCursor :exec
UPDATE provider_cursor SET read_until = GREATEST(read_until, sqlc.arg(read_until)::timestamptz);
