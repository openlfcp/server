//! The store schema and its migrations.
//!
//! `schema_version` holds one row, the number of applied migrations.
//! Opening a database applies the missing migrations in order, each in its
//! own transaction, so a fresh database always ends up with the same
//! schema. Migrations are append-only: a released one is never edited.
//!
//! Every object table keeps the exact received bytes (`bytes`, the
//! authoritative copy) next to index columns derived from those bytes by
//! the sdk-rs decoders at insert time. There is no column for application
//! data: the server cannot decrypt Data Units or Snapshots and never
//! decodes the Shared Objects profile.

use rusqlite::{Connection, OptionalExtension};

/// The migrations, in order. Index `i` brings the schema to version `i + 1`.
pub const MIGRATIONS: &[&str] = &[
    // 1: the LFCP-045 model.
    r#"
    CREATE TABLE resources (
        resource_id   BLOB PRIMARY KEY CHECK (length(resource_id) = 32),
        genesis_id    BLOB NOT NULL UNIQUE CHECK (length(genesis_id) = 32)
    ) STRICT;

    -- Every stored Control Record, Genesis included. (resource, seq) is
    -- not unique: competing records of a fork are kept as evidence
    -- (WIRE-01 §13.2).
    CREATE TABLE control_records (
        record_id     BLOB PRIMARY KEY CHECK (length(record_id) = 32),
        resource_id   BLOB NOT NULL CHECK (length(resource_id) = 32),
        seq           INTEGER NOT NULL CHECK (seq >= 0),
        previous_id   BLOB CHECK (previous_id IS NULL OR length(previous_id) = 32),
        issuer        BLOB NOT NULL CHECK (length(issuer) = 32),
        control_type  INTEGER NOT NULL CHECK (control_type >= 0),
        bytes         BLOB NOT NULL
    ) STRICT;
    CREATE INDEX control_records_by_seq ON control_records (resource_id, seq);

    -- The accepted Control Head of each Resource. Moved only by
    -- compare-and-set (WIRE-01 §47).
    CREATE TABLE control_head (
        resource_id   BLOB PRIMARY KEY REFERENCES resources (resource_id),
        record_id     BLOB NOT NULL REFERENCES control_records (record_id),
        seq           INTEGER NOT NULL CHECK (seq >= 0)
    ) STRICT;

    -- (resource, actor, seq) is not unique: equivocation must be storable
    -- and detectable (WIRE-01 §26.2); the object ID is.
    CREATE TABLE data_units (
        unit_id       BLOB PRIMARY KEY CHECK (length(unit_id) = 32),
        resource_id   BLOB NOT NULL REFERENCES resources (resource_id),
        actor         BLOB NOT NULL CHECK (length(actor) = 32),
        seq           INTEGER NOT NULL CHECK (seq >= 1),
        epoch         INTEGER NOT NULL CHECK (epoch >= 0),
        previous_id   BLOB CHECK (previous_id IS NULL OR length(previous_id) = 32),
        control_head  BLOB NOT NULL CHECK (length(control_head) = 32),
        bytes         BLOB NOT NULL
    ) STRICT;
    CREATE INDEX data_units_by_actor ON data_units (resource_id, actor, seq);
    CREATE INDEX data_units_by_epoch ON data_units (resource_id, epoch);

    -- Several valid packages may exist for one (resource, epoch,
    -- recipient) (WIRE-01 §25.2); none is unique but the package ID.
    CREATE TABLE key_packages (
        package_id    BLOB PRIMARY KEY CHECK (length(package_id) = 32),
        resource_id   BLOB NOT NULL REFERENCES resources (resource_id),
        epoch         INTEGER NOT NULL CHECK (epoch >= 0),
        recipient     BLOB NOT NULL CHECK (length(recipient) = 32),
        sender        BLOB NOT NULL CHECK (length(sender) = 32),
        control_head  BLOB NOT NULL CHECK (length(control_head) = 32),
        bytes         BLOB NOT NULL
    ) STRICT;
    CREATE INDEX key_packages_by_recipient ON key_packages (resource_id, epoch, recipient);

    CREATE TABLE snapshots (
        snapshot_id   BLOB PRIMARY KEY CHECK (length(snapshot_id) = 32),
        resource_id   BLOB NOT NULL REFERENCES resources (resource_id),
        epoch         INTEGER NOT NULL CHECK (epoch >= 0),
        publisher     BLOB NOT NULL CHECK (length(publisher) = 32),
        seq           INTEGER NOT NULL CHECK (seq >= 1),
        control_head  BLOB NOT NULL CHECK (length(control_head) = 32),
        bytes         BLOB NOT NULL
    ) STRICT;
    CREATE INDEX snapshots_by_publisher ON snapshots (resource_id, epoch, publisher, seq);

    -- Hosting metadata: which session Principal hosted a Resource here and
    -- the durability promised. Infrastructure only: Resource authority is
    -- derived from the Control Chain, never from this table.
    CREATE TABLE hosting (
        resource_id   BLOB PRIMARY KEY REFERENCES resources (resource_id),
        host          BLOB NOT NULL CHECK (length(host) = 32),
        durability    INTEGER NOT NULL CHECK (durability BETWEEN 0 AND 3)
    ) STRICT;
    "#,
    // 2: server administration (LFCP-046). Infrastructure only: nothing
    // here is LFCP Resource authority.
    r#"
    -- The one-time setup code while no administrator is paired: only its
    -- hash, its expiry (Unix seconds) and the failed attempts.
    CREATE TABLE admin_setup (
        id            INTEGER PRIMARY KEY CHECK (id = 1),
        code_hash     BLOB NOT NULL CHECK (length(code_hash) = 32),
        expires_at    INTEGER NOT NULL,
        failures      INTEGER NOT NULL DEFAULT 0
    ) STRICT;

    -- The LFCP Principals paired as server administrators.
    CREATE TABLE admins (
        principal     BLOB PRIMARY KEY CHECK (length(principal) = 32),
        descriptor    BLOB NOT NULL,
        paired_at     INTEGER NOT NULL
    ) STRICT;

    -- Server settings changed through the admin API, such as the hosting
    -- policy (JSON).
    CREATE TABLE settings (
        key           TEXT PRIMARY KEY,
        value         TEXT NOT NULL
    ) STRICT;
    "#,
    // 3: storage accounting for quotas (POST-003). Infrastructure only.
    r#"
    -- The stored bytes of each Resource: the sum of length(bytes) over its
    -- Control Records, Data Units, Key Packages and Snapshots, kept by the
    -- triggers below in the inserting transaction (an INSERT OR IGNORE of
    -- a duplicate inserts nothing and adds nothing). Objects are never
    -- deleted.
    CREATE TABLE resource_usage (
        resource_id   BLOB PRIMARY KEY REFERENCES resources (resource_id),
        bytes         INTEGER NOT NULL DEFAULT 0 CHECK (bytes >= 0)
    ) STRICT;
    INSERT INTO resource_usage (resource_id, bytes)
    SELECT r.resource_id,
        (SELECT COALESCE(SUM(length(bytes)), 0) FROM control_records c WHERE c.resource_id = r.resource_id)
      + (SELECT COALESCE(SUM(length(bytes)), 0) FROM data_units d WHERE d.resource_id = r.resource_id)
      + (SELECT COALESCE(SUM(length(bytes)), 0) FROM key_packages k WHERE k.resource_id = r.resource_id)
      + (SELECT COALESCE(SUM(length(bytes)), 0) FROM snapshots s WHERE s.resource_id = r.resource_id)
    FROM resources r;
    CREATE TRIGGER resource_usage_on_host AFTER INSERT ON resources BEGIN
        INSERT INTO resource_usage (resource_id, bytes) VALUES (NEW.resource_id, 0);
    END;
    CREATE TRIGGER resource_usage_on_control AFTER INSERT ON control_records BEGIN
        UPDATE resource_usage SET bytes = bytes + length(NEW.bytes) WHERE resource_id = NEW.resource_id;
    END;
    CREATE TRIGGER resource_usage_on_data AFTER INSERT ON data_units BEGIN
        UPDATE resource_usage SET bytes = bytes + length(NEW.bytes) WHERE resource_id = NEW.resource_id;
    END;
    CREATE TRIGGER resource_usage_on_key_package AFTER INSERT ON key_packages BEGIN
        UPDATE resource_usage SET bytes = bytes + length(NEW.bytes) WHERE resource_id = NEW.resource_id;
    END;
    CREATE TRIGGER resource_usage_on_snapshot AFTER INSERT ON snapshots BEGIN
        UPDATE resource_usage SET bytes = bytes + length(NEW.bytes) WHERE resource_id = NEW.resource_id;
    END;

    -- The Resources each Principal hosts, for its quota.
    CREATE INDEX hosting_by_host ON hosting (host);

    -- Per-Principal quota overrides set through the admin API; NULL keeps
    -- the configured default.
    CREATE TABLE quota_overrides (
        principal       BLOB PRIMARY KEY CHECK (length(principal) = 32),
        resources       INTEGER CHECK (resources IS NULL OR resources >= 0),
        bytes           INTEGER CHECK (bytes IS NULL OR bytes >= 0),
        resource_bytes  INTEGER CHECK (resource_bytes IS NULL OR resource_bytes >= 0)
    ) STRICT;
    "#,
    // 4: hosting keyed by the Genesis owner (WIRE-01 §39, identity-01).
    // Infrastructure only.
    r#"
    -- The Genesis owner (field 1) of each hosted Resource, the second key
    -- of a quota lookup: a Principal's Resources are the rows it is the
    -- recorded host of or the owner of. New hosting rows use the Genesis
    -- owner, with or without field 5; older rows keep their recorded host
    -- and gain their owner here. Every Genesis
    -- stored before this migration is a pre-identity Genesis, without
    -- field 5 (a pre-identity server refuses it), so its issuer is its
    -- owner.
    ALTER TABLE hosting ADD COLUMN owner BLOB CHECK (owner IS NULL OR length(owner) = 32);
    UPDATE hosting SET owner = (
        SELECT c.issuer FROM resources r JOIN control_records c ON c.record_id = r.genesis_id
        WHERE r.resource_id = hosting.resource_id
    );
    CREATE INDEX hosting_by_owner ON hosting (owner);
    "#,
    // 5: Snapshots are derived accelerators (SOP/A§3.5): the store keeps
    // only the latest per (resource, publisher), so deleting one gives its
    // bytes back to the Resource's usage. Only Snapshots are ever deleted;
    // Data Units, Control Records and Key Packages stay.
    r#"
    CREATE TRIGGER resource_usage_on_snapshot_delete AFTER DELETE ON snapshots BEGIN
        UPDATE resource_usage SET bytes = bytes - length(OLD.bytes) WHERE resource_id = OLD.resource_id;
    END;

    -- An upgraded store keeps only the latest too: drop what earlier
    -- servers accumulated, by epoch, then Snapshot Sequence, then ID, the
    -- order put_snapshot prunes by. The trigger above returns the bytes.
    DELETE FROM snapshots
    WHERE snapshot_id <> (
        SELECT s.snapshot_id FROM snapshots s
        WHERE s.resource_id = snapshots.resource_id AND s.publisher = snapshots.publisher
        ORDER BY s.epoch DESC, s.seq DESC, s.snapshot_id DESC LIMIT 1);
    "#,
];

/// The schema version a fully migrated database has.
pub fn latest_version() -> u32 {
    MIGRATIONS.len() as u32
}

/// The applied version, 0 for an empty database.
pub fn version(conn: &Connection) -> rusqlite::Result<u32> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL) STRICT",
    )?;
    Ok(conn
        .query_row("SELECT version FROM schema_version", [], |row| {
            row.get::<_, u32>(0)
        })
        .optional()?
        .unwrap_or(0))
}

/// The applied version as stored, 0 for an empty database, without writing
/// anything: usable on a read-only connection, before [`migrate`].
pub fn stored_version(conn: &Connection) -> rusqlite::Result<u32> {
    let has_table = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !has_table {
        return Ok(0);
    }
    Ok(conn
        .query_row("SELECT version FROM schema_version", [], |row| {
            row.get::<_, u32>(0)
        })
        .optional()?
        .unwrap_or(0))
}

/// Apply every missing migration, each in its own transaction.
pub fn migrate(conn: &mut Connection) -> rusqlite::Result<u32> {
    let mut current = version(conn)?;
    for (index, sql) in MIGRATIONS.iter().enumerate().skip(current as usize) {
        let next = index as u32 + 1;
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.execute("DELETE FROM schema_version", [])?;
        tx.execute("INSERT INTO schema_version (version) VALUES (?1)", [next])?;
        tx.commit()?;
        current = next;
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrading_from_version_4_keeps_only_the_latest_snapshot_per_publisher() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for sql in &MIGRATIONS[..4] {
            conn.execute_batch(sql).unwrap();
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL) STRICT;
             INSERT INTO schema_version (version) VALUES (4);",
        )
        .unwrap();
        let id = |n: u8| vec![n; 32];
        conn.execute(
            "INSERT INTO resources VALUES (?1, ?2)",
            rusqlite::params![id(1), id(2)],
        )
        .unwrap();
        // Publisher 3: sequences 1–3; publisher 4: one Snapshot.
        for (n, publisher, seq) in [(10u8, 3u8, 1i64), (11, 3, 2), (12, 3, 3), (13, 4, 1)] {
            conn.execute(
                "INSERT INTO snapshots VALUES (?1, ?2, 0, ?3, ?4, ?5, ?6)",
                rusqlite::params![id(n), id(1), id(publisher), seq, id(2), vec![n; 7]],
            )
            .unwrap();
        }
        assert_eq!(migrate(&mut conn).unwrap(), latest_version());
        let kept: Vec<(u8, i64)> = conn
            .prepare("SELECT publisher, seq FROM snapshots ORDER BY publisher")
            .unwrap()
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?[0], r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(kept, [(3, 3), (4, 1)]);
        let bytes: i64 = conn
            .query_row("SELECT bytes FROM resource_usage", [], |r| r.get(0))
            .unwrap();
        assert_eq!(bytes, 14, "only the two kept Snapshots count");
    }
}
