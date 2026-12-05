use anyhow::{bail, Result};
use rusqlite::{Connection, OptionalExtension};
use std::time::Duration;
#[derive(Debug, PartialEq)]
pub enum InsertResult {
    Inserted,
    Duplicate,
    CollisionDetected {
        other_challenge: Vec<u8>,
        other_tag: Vec<u8>,
    },
}
pub struct NullifierStore {
    conn: Connection,
}
impl NullifierStore {
    pub fn new(path: &str) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(10))?;
        let old: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='nullifiers')",
            [],
            |r| r.get(0),
        )?;
        if old {
            bail!("legacy nullifier database is incompatible; use a new database for the new scope epoch");
        }
        conn.execute_batch("PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS nullifiers_v3 (
                scope TEXT NOT NULL, nullifier BLOB NOT NULL, tag BLOB NOT NULL, challenge BLOB NOT NULL,
                PRIMARY KEY(scope,nullifier)
            );")?;
        Ok(Self { conn })
    }
    pub fn insert_or_detect_collision(
        &self,
        scope: &str,
        nullifier: &[u8],
        tag: &[u8],
        challenge: &[u8],
    ) -> Result<InsertResult> {
        // A single SQLite write decides the winner before Action execution, across connections/processes.
        let written=self.conn.execute("INSERT INTO nullifiers_v3(scope,nullifier,tag,challenge) VALUES(?1,?2,?3,?4) ON CONFLICT(scope,nullifier) DO NOTHING",rusqlite::params![scope,nullifier,tag,challenge])?;
        if written == 1 {
            return Ok(InsertResult::Inserted);
        }
        let other: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT challenge,tag FROM nullifiers_v3 WHERE scope=?1 AND nullifier=?2",
                rusqlite::params![scope, nullifier],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (other_challenge, other_tag) =
            other.ok_or_else(|| anyhow::anyhow!("nullifier state changed unexpectedly"))?;
        Ok(if other_challenge == challenge {
            InsertResult::Duplicate
        } else {
            InsertResult::CollisionDetected {
                other_challenge,
                other_tag,
            }
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn same_and_different_challenge_duplicates_reject() {
        let store = NullifierStore::new(":memory:").unwrap();
        assert_eq!(
            store
                .insert_or_detect_collision("s", b"n", b"t", b"c")
                .unwrap(),
            InsertResult::Inserted
        );
        assert_eq!(
            store
                .insert_or_detect_collision("s", b"n", b"t", b"c")
                .unwrap(),
            InsertResult::Duplicate
        );
        assert!(matches!(
            store
                .insert_or_detect_collision("s", b"n", b"t2", b"c2")
                .unwrap(),
            InsertResult::CollisionDetected { .. }
        ));
    }
    #[test]
    fn concurrent_connections_consume_once() {
        let path = std::env::temp_dir().join(format!("zkmandate-atomic-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = NullifierStore::new(path.to_str().unwrap()).unwrap();
        drop(store);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let jobs: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let store = NullifierStore::new(path.to_str().unwrap()).unwrap();
                    barrier.wait();
                    store
                        .insert_or_detect_collision("s", b"n", b"t", b"c")
                        .unwrap()
                        == InsertResult::Inserted
                })
            })
            .collect();
        assert_eq!(
            jobs.into_iter()
                .map(|j| j.join().unwrap())
                .filter(|won| *won)
                .count(),
            1
        );
        let _ = std::fs::remove_file(path);
    }
}
