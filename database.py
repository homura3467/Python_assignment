import sqlite3 as s3

conn = s3.connect("app.db")
conn.execute("PRAGMA foreign_keys = ON")
cursor = conn.cursor()

cursor.executescript("""
    CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY,
        public_id TEXT NOT NULL UNIQUE CHECK (length(public_id) = 36),
        account_number TEXT NOT NULL UNIQUE
            CHECK (
                length(account_number) BETWEEN 8 AND 20
                AND account_number NOT GLOB '*[^0-9]*'
            ),
        username TEXT NOT NULL UNIQUE COLLATE NOCASE
            CHECK (length(username) BETWEEN 3 AND 30),
        email TEXT NOT NULL UNIQUE COLLATE NOCASE
            CHECK (length(email) <= 254),
        email_verified INTEGER NOT NULL DEFAULT 0
            CHECK (email_verified IN (0, 1)),
        password_hash TEXT NOT NULL
            CHECK (length(password_hash) BETWEEN 20 AND 255),
        status TEXT NOT NULL DEFAULT 'active'
            CHECK (status IN ('pending', 'active', 'locked', 'closed')),
        failed_login_count INTEGER NOT NULL DEFAULT 0
            CHECK (failed_login_count >= 0),
        locked_until TEXT,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        last_login_at TEXT
    ) STRICT;

    CREATE TABLE IF NOT EXISTS admins (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE
            CHECK (length(username) BETWEEN 3 AND 30),
        email TEXT NOT NULL UNIQUE COLLATE NOCASE
            CHECK (length(email) <= 254),
        password_hash TEXT NOT NULL
            CHECK (length(password_hash) BETWEEN 20 AND 255),
        role TEXT NOT NULL
            CHECK (role IN ('analyst', 'senior_analyst', 'fraud_manager', 'auditor')),
        mfa_secret_enc TEXT NOT NULL
            CHECK (length(mfa_secret_enc) >= 16),
        is_active INTEGER NOT NULL DEFAULT 1
            CHECK (is_active IN (0, 1)),
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        last_login_at TEXT
    ) STRICT;

    CREATE TABLE IF NOT EXISTS fraud_alerts (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
        assigned_admin_id INTEGER REFERENCES admins(id) ON DELETE RESTRICT,
        rule_code TEXT NOT NULL CHECK (length(rule_code) BETWEEN 2 AND 50),
        risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
        status TEXT NOT NULL DEFAULT 'open'
            CHECK (status IN ('open', 'in_review', 'confirmed_fraud', 'false_positive')),
        resolution_note TEXT CHECK (length(resolution_note) <= 1000),
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        resolved_at TEXT, 
        UNIQUE (id, account_id),
        CHECK ((status IN ('confirmed_fraud','false_positive')) = (resolved_at IS NOT NULL))
    ) STRICT;

    CREATE TABLE IF NOT EXISTS fraud_audit_logs (
        id INTEGER PRIMARY KEY,
        admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
        alert_id INTEGER REFERENCES fraud_alerts(id) ON DELETE RESTRICT,
        action TEXT NOT NULL CHECK (
            action IN ('assigned', 'escalated', 'locked_account', 'unlocked_account', 'closed_alert')
        ),
        reason TEXT NOT NULL CHECK (length(reason) BETWEEN 5 AND 500),
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        FOREIGN KEY (alert_id, account_id)
            REFERENCES fraud_alerts (id,account_id)
    ) STRICT;

    CREATE INDEX IF NOT EXISTS idx_fraud_alerts_queue
        ON fraud_alerts (status, risk_score DESC, created_at);
        
    CREATE TRIGGER IF NOT EXISTS audit_no_update
    BEFORE UPDATE ON fraud_audit_logs
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

    CREATE TRIGGER IF NOT EXISTS audit_no_delete
    BEFORE DELETE ON fraud_audit_logs
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

    CREATE TRIGGER IF NOT EXISTS accounts_touch
    AFTER UPDATE ON accounts
    WHEN NEW.updated_at IS OLD.updated_at
    BEGIN
        UPDATE accounts
        SET updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now')
        WHERE id = NEW.id;
    END;
""")


conn.commit()
conn.close()
