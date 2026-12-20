#![allow(dead_code)]

use sqlx::{PgPool, postgres::PgPoolOptions};
use bigdecimal::BigDecimal;
use num_traits::ToPrimitive;
use sqlx::FromRow;

#[derive(Clone)]
pub struct WorldState {
    db: PgPool,
}

#[derive(Debug, FromRow)]
struct BalanceRow {
    balance: BigDecimal,
}

#[derive(Debug, FromRow)]
struct NonceRow {
    nonce: BigDecimal,
}

#[derive(Debug, FromRow)]
struct AccountRow {
    balance: BigDecimal,
    nonce: BigDecimal,
    sequence: i64,
}

impl WorldState {
    /// Buat WorldState dari DATABASE_URL (.env)
    pub async fn new() -> Self {
        let database_url =
            std::env::var("DATABASE_URL").expect("DATABASE_URL tidak ketemu. Pastikan .env ada");

        let db = PgPoolOptions::new()
            .max_connections(10)
            .connect(&database_url)
            .await
            .expect("Gagal connect ke Postgres");

        // Safety: pastiin table ada (biar user gak lupa)
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS accounts (
              address TEXT PRIMARY KEY,
              balance NUMERIC(78,0) NOT NULL,
              nonce NUMERIC(78,0) NOT NULL DEFAULT 0,
              sequence BIGINT NOT NULL DEFAULT 0
            );
            "#
        )
        .execute(&db)
        .await
        .expect("Gagal memastikan schema accounts");
        sqlx::query(r#"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS nonce NUMERIC(78,0) NOT NULL DEFAULT 0"#)
            .execute(&db)
            .await
            .expect("Gagal menambah kolom nonce");
        sqlx::query(r#"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS sequence BIGINT NOT NULL DEFAULT 0"#)
            .execute(&db)
            .await
            .expect("Gagal menambah kolom sequence");

        Self { db }
    }

    pub async fn create_account(&self, address: String, balance: u128) {
        let b = BigDecimal::from(balance);

        // ON CONFLICT: jangan overwrite kalau udah ada (genesis aman)
        let _ = sqlx::query(
            r#"
            INSERT INTO accounts (address, balance, nonce, sequence)
            VALUES ($1, $2, 0, 0)
            ON CONFLICT (address) DO NOTHING
            "#
        )
        .bind(address)
        .bind(b)
        .execute(&self.db)
        .await;
    }

    pub async fn get_balance(&self, address: &str) -> Option<u128> {
        let row = sqlx::query_as::<_, BalanceRow>(
            r#"SELECT balance FROM accounts WHERE address = $1"#
        )
        .bind(address)
        .fetch_optional(&self.db)
        .await
        .ok()??;

        // BigDecimal -> u128
        row.balance.to_u128()
    }

    pub async fn get_nonce(&self, address: &str) -> Option<u128> {
        let row = sqlx::query_as::<_, NonceRow>(
            r#"SELECT nonce FROM accounts WHERE address = $1"#
        )
        .bind(address)
        .fetch_optional(&self.db)
        .await
        .ok()??;

        row.nonce.to_u128()
    }

    /// Transfer atomic + aman dari race condition (pakai transaksi DB)
    pub async fn transfer_balance(&self, from: &str, to: &str, amount: u128) -> Result<String, String> {
        let mut tx = self.db.begin().await.map_err(|e| e.to_string())?;

        // Lock sender row
        let from_row: Option<AccountRow> = sqlx::query_as::<_, AccountRow>(
            r#"SELECT balance, nonce, sequence FROM accounts WHERE address=$1 FOR UPDATE"#
        )
        .bind(from)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        let (from_balance, _from_nonce) = match from_row {
            Some(r) => (r.balance.to_u128().unwrap_or(0), r.nonce.to_u128().unwrap_or(0)),
            None => (0, 0),
        };

        if from_balance < amount {
            return Err(format!("Insufficient balance: has {}, needs {}", from_balance, amount));
        }

        // Deduct sender
        let new_from = BigDecimal::from(from_balance - amount);
        sqlx::query(
            r#"UPDATE accounts SET balance=$1, nonce = nonce + 1 WHERE address=$2"#
        )
        .bind(new_from)
        .bind(from)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        // Credit receiver (create if not exist)
        let to_balance: Option<u128> = sqlx::query_as::<_, BalanceRow>(
            r#"SELECT balance FROM accounts WHERE address=$1 FOR UPDATE"#
        )
        .bind(to)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?
        .map(|r| r.balance.to_u128().unwrap_or(0));

        let to_balance = to_balance.unwrap_or(0);
        let new_to = BigDecimal::from(to_balance + amount);

        sqlx::query(
            r#"
            INSERT INTO accounts (address, balance)
            VALUES ($1, $2)
            ON CONFLICT (address) DO UPDATE SET balance = EXCLUDED.balance
            "#
        )
        .bind(to)
        .bind(new_to)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;

        // tx hash simple (nanti bisa ganti pakai Transaction.hash kamu)
        use std::time::{SystemTime, UNIX_EPOCH};
        use rand::Rng;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos();
        let r = rand::rng().random::<u32>();
        Ok(format!("0x{:x}{:x}", ts, r))
    }
}
