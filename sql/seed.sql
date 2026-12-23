-- =============================================================================
-- ITGC IAM & SoD Demo Seed Data (SQLite)
-- =============================================================================
-- Uses relative dates (date('now', '-N days')) so audit checks remain
-- deterministic regardless of when the repository is cloned and executed.
--
-- Intentional Audit Exceptions Seeded:
--   1. Orphan Accounts (ITGC-IAM-01):
--        - rsilva (Emp 10, TERMINATED, is_active = 1)
--        - nvega  (Emp 11, TERMINATED, is_active = 1)
--   2. SoD Conflicts (ITGC-SOD-01):
--        - gnavarro (Emp 12, ACTIVE): CREATE_VENDOR + APPROVE_PAYMENT
--        - fbenitez (Emp 13, ACTIVE): DEPLOY_PROD + APPROVE_PR
--   3. Inactive Active Accounts >90d (ITGC-IAM-02):
--        - mortiz  (Emp 14, ACTIVE): last_login_date = -124 days
--        - cduarte (Emp 15, ACTIVE): last_login_date = -168 days
--   4. Self-Approved Access Requests (ITGC-IAM-03):
--        - Request 7: gnavarro self-approved APPROVE_PAYMENT
--        - Request 8: fbenitez self-approved DEPLOY_PROD
--
-- Negative / Clean Control Cases:
--   - lherrera (Emp 8): TERMINATED & properly disabled (is_active = 0),
--     with historical conflicting roles and old login -> must NOT trigger alerts.
--   - pmorales (Emp 9): TERMINATED & properly disabled (is_active = 0).
--   - Employees 1-7: ACTIVE, recent logins, segregated roles, properly approved.
-- =============================================================================

-- 1. HR Employees (15 records)
INSERT INTO hr_employees (id, full_name, department, status, termination_date) VALUES
    (1,  'Ana Lopez',         'Finance',       'ACTIVE',     NULL),
    (2,  'Martin Garcia',     'Finance',       'ACTIVE',     NULL),
    (3,  'Sofia Fernandez',   'Engineering',   'ACTIVE',     NULL),
    (4,  'Diego Romero',      'Engineering',   'ACTIVE',     NULL),
    (5,  'Valentina Torres',  'Procurement',   'ACTIVE',     NULL),
    (6,  'Julian Castro',     'IT Operations', 'ACTIVE',     NULL),
    (7,  'Camila Mendez',     'HR',            'ACTIVE',     NULL),
    (8,  'Lucas Herrera',     'Finance',       'TERMINATED', date('now', '-45 days')),
    (9,  'Paula Morales',     'Engineering',   'TERMINATED', date('now', '-60 days')),
    (10, 'Ricardo Silva',     'Finance',       'TERMINATED', date('now', '-28 days')),
    (11, 'Natalia Vega',      'Engineering',   'TERMINATED', date('now', '-15 days')),
    (12, 'Gabriel Navarro',   'Finance',       'ACTIVE',     NULL),
    (13, 'Florencia Benitez', 'Engineering',   'ACTIVE',     NULL),
    (14, 'Mariano Ortiz',     'Procurement',   'ACTIVE',     NULL),
    (15, 'Carolina Duarte',   'IT Operations', 'ACTIVE',     NULL);

-- 2. System Users (15 accounts)
INSERT INTO sys_users (id, employee_id, username, is_active, last_login_date, created_at) VALUES
    (101, 1,  'alopez',     1, date('now', '-3 days'),   date('now', '-320 days')),
    (102, 2,  'mgarcia',    1, date('now', '-1 days'),   date('now', '-410 days')),
    (103, 3,  'sfernandez', 1, date('now', '-2 days'),   date('now', '-290 days')),
    (104, 4,  'dromero',    1, date('now', '-5 days'),   date('now', '-365 days')),
    (105, 5,  'vtorres',    1, date('now', '-10 days'),  date('now', '-210 days')),
    (106, 6,  'jcastro',    1, date('now', '-7 days'),   date('now', '-180 days')),
    (107, 7,  'cmendez',    1, date('now', '-14 days'),  date('now', '-250 days')),
    (108, 8,  'lherrera',   0, date('now', '-120 days'), date('now', '-500 days')),
    (109, 9,  'pmorales',   0, date('now', '-65 days'),  date('now', '-430 days')),
    (110, 10, 'rsilva',     1, date('now', '-30 days'),  date('now', '-390 days')),
    (111, 11, 'nvega',      1, date('now', '-16 days'),  date('now', '-275 days')),
    (112, 12, 'gnavarro',   1, date('now', '-4 days'),   date('now', '-310 days')),
    (113, 13, 'fbenitez',   1, date('now', '-2 days'),   date('now', '-260 days')),
    (114, 14, 'mortiz',     1, date('now', '-124 days'), date('now', '-350 days')),
    (115, 15, 'cduarte',    1, date('now', '-168 days'), date('now', '-420 days'));

-- 3. Assigned System Roles
INSERT INTO sys_user_roles (user_id, role_name) VALUES
    -- Clean segregated roles
    (101, 'CREATE_VENDOR'),
    (102, 'APPROVE_PAYMENT'),
    (103, 'DEPLOY_PROD'),
    (104, 'APPROVE_PR'),
    (105, 'VIEW_REPORTS'),
    (106, 'READ_ONLY_AUDIT'),
    (107, 'HR_ANALYST'),
    -- Disabled terminated user with historical conflicting roles (no active risk)
    (108, 'CREATE_VENDOR'),
    (108, 'APPROVE_PAYMENT'),
    (109, 'DEPLOY_PROD'),
    -- Orphan active accounts
    (110, 'VIEW_REPORTS'),
    (111, 'READ_ONLY_AUDIT'),
    -- SoD Conflict #1: Procure-to-Pay (CREATE_VENDOR + APPROVE_PAYMENT)
    (112, 'CREATE_VENDOR'),
    (112, 'APPROVE_PAYMENT'),
    -- SoD Conflict #2: Change Management (DEPLOY_PROD + APPROVE_PR)
    (113, 'DEPLOY_PROD'),
    (113, 'APPROVE_PR'),
    -- Inactive active accounts
    (114, 'VIEW_REPORTS'),
    (115, 'SUPPORT_TIER2');

-- 4. Access Provisioning Requests
INSERT INTO access_requests (id, user_id, role_name, requested_by, approved_by, approved_at) VALUES
    (1, 101, 'CREATE_VENDOR',   'alopez',     'mgarcia',    datetime('now', '-319 days')),
    (2, 102, 'APPROVE_PAYMENT', 'mgarcia',    'cfo_office', datetime('now', '-409 days')),
    (3, 103, 'DEPLOY_PROD',     'sfernandez', 'dromero',    datetime('now', '-288 days')),
    (4, 104, 'APPROVE_PR',      'dromero',    'vp_eng',     datetime('now', '-360 days')),
    (5, 105, 'VIEW_REPORTS',    'vtorres',    'mgarcia',    datetime('now', '-205 days')),
    (6, 106, 'READ_ONLY_AUDIT', 'jcastro',    'sec_lead',   datetime('now', '-179 days')),
    -- Self-approved access requests (ITGC-IAM-03 findings)
    (7, 112, 'APPROVE_PAYMENT', 'gnavarro',   'gnavarro',   datetime('now', '-40 days')),
    (8, 113, 'DEPLOY_PROD',     'fbenitez',   'fbenitez',   datetime('now', '-22 days'));
