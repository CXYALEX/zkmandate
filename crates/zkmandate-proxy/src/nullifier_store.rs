use anyhow::Result;
use rusqlite::Connection;

pub enum InsertResult {
    Inserted,
    CollisionDetected {
        other_intent_hash: Vec<u8>,
        other_slashing_tag: Vec<u8>,
    },
}

pub struct NullifierStore {
    conn: Connection,
}

impl NullifierStore {
    pub fn new(db_path: &str) -> Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS nullifiers (
                scope TEXT NOT NULL,
                nullifier BLOB NOT NULL,
                slashing_tag BLOB NOT NULL,
                intent_hash BLOB NOT NULL,
                seen_at INTEGER NOT NULL,
                PRIMARY KEY (scope, nullifier, intent_hash)
            );
            CREATE INDEX IF NOT EXISTS idx_scope_nullifier ON nullifiers(scope, nullifier);"
        )?;
        Ok(Self { conn })
    }

    pub fn insert_or_detect_collision(
        &self,
        scope: &str,
        nullifier: &[u8],
        slashing_tag: &[u8],
        intent_hash: &[u8],
    ) -> Result<InsertResult> {
        let mut stmt = self.conn.prepare(
            "SELECT intent_hash, slashing_tag FROM nullifiers WHERE scope = ?1 AND nullifier = ?2"
        )?;

        let existing: Option<(Vec<u8>, Vec<u8>)> = stmt.query_row(
            rusqlite::params![scope, nullifier],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).ok();

        if let Some((existing_intent, existing_tag)) = existing {
            if existing_intent != intent_hash {
                return Ok(InsertResult::CollisionDetected {
                    other_intent_hash: existing_intent,
                    other_slashing_tag: existing_tag,
                });
            }
            return Ok(InsertResult::Inserted);
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        self.conn.execute(
            "INSERT INTO nullifiers (scope, nullifier, slashing_tag, intent_hash, seen_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![scope, nullifier, slashing_tag, intent_hash, now],
        )?;

        Ok(InsertResult::Inserted)
    }
}
