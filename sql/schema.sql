-- =============================================================================
-- ITGC IAM & SoD Audit Schema (SQLite)
-- =============================================================================
-- Models HR authoritative employee records, target system accounts, assigned
-- entitlements (roles), and access provisioning approval records.
-- =============================================================================

PRAGMA foreign_keys = OFF;

DROP TABLE IF EXISTS access_requests;
DROP TABLE IF EXISTS sys_user_roles;
DROP TABLE IF EXISTS sys_users;
DROP TABLE IF EXISTS hr_employees;

PRAGMA foreign_keys = ON;

CREATE TABLE hr_employees (
    id               INTEGER PRIMARY KEY,
    full_name        TEXT    NOT NULL,
    department       TEXT    NOT NULL,
    status           TEXT    NOT NULL CHECK (status IN ('ACTIVE', 'TERMINATED')),
    termination_date DATE
);

CREATE TABLE sys_users (
    id              INTEGER PRIMARY KEY,
    employee_id     INTEGER NOT NULL REFERENCES hr_employees(id),
    username        TEXT    NOT NULL UNIQUE,
    is_active       INTEGER NOT NULL CHECK (is_active IN (0, 1)),
    last_login_date DATE,
    created_at      DATE    NOT NULL
);

CREATE TABLE sys_user_roles (
    user_id   INTEGER NOT NULL REFERENCES sys_users(id),
    role_name TEXT    NOT NULL,
    PRIMARY KEY (user_id, role_name)
);

CREATE TABLE access_requests (
    id           INTEGER  PRIMARY KEY,
    user_id      INTEGER  NOT NULL REFERENCES sys_users(id),
    role_name    TEXT     NOT NULL,
    requested_by TEXT     NOT NULL,
    approved_by  TEXT     NOT NULL,
    approved_at  DATETIME NOT NULL
);
