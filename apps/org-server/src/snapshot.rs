use super::*;
use std::fs;
use std::io::Read;

type SnapshotResult<T> = Result<T, Box<dyn std::error::Error>>;

pub(super) struct Snapshot {
    pub sha256: String,
    pub size: u64,
    pub projects: i64,
    pub templates: i64,
}

fn private_directory(path: &Path) -> SnapshotResult<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

fn digest(path: &Path) -> SnapshotResult<String> {
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn check(db: &Connection, instance: &str, organization: &str) -> SnapshotResult<()> {
    let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    let violations: i64 = db.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0))?;
    let matching: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM org_singleton WHERE singleton_id=1
         AND org_instance_id=?1 AND organization_id=?2)",
        params![instance, organization], |r| r.get(0),
    )?;
    if integrity != "ok" || violations != 0 || !matching {
        return Err("snapshot database integrity or organization mismatch".into());
    }
    Ok(())
}

impl OrgServerState {
    pub(super) fn create_snapshot(
        &self, conn: &Connection, id: &str, organization: &str,
    ) -> SnapshotResult<Snapshot> {
        let dir = self.data_dir.join("snapshots");
        if !dir.try_exists()? {
            private_directory(&dir)?;
        }
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err("invalid snapshot directory".into());
        }
        let batch = dir.join(id);
        private_directory(&batch)?;
        let db_path = batch.join("org-server.sqlite");
        // VACUUM INTO includes committed WAL pages; copying the open main file alone would not.
        conn.execute("VACUUM INTO ?1", [db_path.to_str().ok_or("invalid snapshot path")?])?;
        let db = Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON; DELETE FROM org_sessions;")?;
        check(&db, &self.org_instance_id, organization)?;
        let projects = db.query_row("SELECT COUNT(*) FROM org_projects", [], |r| r.get(0))?;
        let templates = db.query_row("SELECT COUNT(*) FROM org_templates", [], |r| r.get(0))?;
        db.close().map_err(|(_, err)| err)?;
        let file = fs::OpenOptions::new().write(true).open(&db_path)?;
        file.sync_all()?;
        Ok(Snapshot { sha256: digest(&db_path)?, size: file.metadata()?.len(), projects, templates })
    }

    pub fn restore_snapshot(
        source: &Path, destination: &Path, expected_hash: &str, instance: &str, organization: &str,
    ) -> SnapshotResult<()> {
        if !fs::symlink_metadata(source)?.is_file() || expected_hash.len() != 64
            || digest(source)? != expected_hash || instance.trim().is_empty() || organization.trim().is_empty()
        {
            return Err("invalid backup or missing identity".into());
        }
        // Never open or replace an existing server directory, even if it looks empty.
        private_directory(destination)?;
        let pending = destination.join("restore.pending");
        let mut input = fs::File::open(source)?;
        let mut output = fs::OpenOptions::new().write(true).create_new(true).open(&pending)?;
        std::io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        drop(output);
        if digest(&pending)? != expected_hash {
            return Err("restored bytes do not match backup".into());
        }
        let db = Connection::open_with_flags(&pending, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        check(&db, instance, organization)?;
        let sessions: i64 = db.query_row("SELECT count(*) FROM org_sessions", [], |r| r.get(0))?;
        if sessions != 0 {
            return Err("snapshot contains active sessions".into());
        }
        db.close().map_err(|(_, err)| err)?;
        fs::hard_link(&pending, destination.join("org-server.sqlite"))?;
        fs::remove_file(pending)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_restores_wal_content_but_not_sessions_or_other_organizations() {
        let root = std::env::temp_dir().join(format!("org-backup-{}", Uuid::new_v4()));
        let server = OrgServerState::open(&root, Some("instance")).unwrap();
        let conn = server.conn.lock().unwrap();
        conn.execute_batch("UPDATE org_singleton SET organization_id='org';
            INSERT INTO org_projects VALUES ('p1','{}','{}','now');
            INSERT INTO org_sessions VALUES ('test','m',NULL,'now','later');").unwrap();
        let snap = server.create_snapshot(&conn, "backup", "org").unwrap();
        assert_eq!(snap.projects, 1);
        conn.execute("DELETE FROM org_projects", []).unwrap();
        let source = root.join("snapshots/backup/org-server.sqlite");
        let restore = |dest: &str, org: &str| OrgServerState::restore_snapshot(
            &source, &root.join(dest), &snap.sha256, "instance", org,
        );
        assert!(restore("wrong", "other").is_err());
        assert!(!root.join("wrong/org-server.sqlite").exists());
        restore("restored", "org").unwrap();
        assert!(restore("restored", "org").is_err());
        let restored = OrgServerState::open(&root.join("restored"), None).unwrap();
        assert_eq!(restored.public_key_b64(), server.public_key_b64());
        let count = |db: &Connection, sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(count(&conn, "SELECT count(*) FROM org_sessions"), 1);
        assert_eq!(count(&restored.conn.lock().unwrap(), "SELECT count(*) FROM org_sessions"), 0);
        assert_eq!(count(&restored.conn.lock().unwrap(), "SELECT count(*) FROM org_projects WHERE project_id='p1'"), 1);
        fs::OpenOptions::new().write(true).open(source.as_path()).unwrap().set_len(10).unwrap();
        assert!(restore("damaged", "org").is_err());
        drop(conn);
        drop(server);
        drop(restored);
        fs::remove_dir_all(root).unwrap();
    }
}
