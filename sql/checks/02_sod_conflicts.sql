-- =============================================================================
-- Control:   ITGC-SOD-01 - Segregation of Duties (SoD)
-- Severity:  CRITICAL
-- Objective: Detect active users holding mutually incompatible roles defined
--            in the organization's SoD conflict matrix.
-- Risk:      A single user can both initiate and approve high-risk business or
--            IT changes (e.g., fraudulent vendor payments or unreviewed prod
--            deployments) without independent oversight.
-- =============================================================================

WITH sod_matrix (conflict_rule, role_a, role_b, business_process) AS (
    VALUES
        ('P2P_VENDOR_PAYMENT', 'CREATE_VENDOR', 'APPROVE_PAYMENT', 'Procure-to-Pay'),
        ('CHG_CODE_DEPLOY',    'DEPLOY_PROD',   'APPROVE_PR',      'Change Management')
)
SELECT
    u.id              AS user_id,
    u.username,
    e.full_name,
    e.department,
    m.conflict_rule,
    m.business_process,
    m.role_a || ' + ' || m.role_b AS conflicting_roles
FROM sys_users AS u
INNER JOIN hr_employees AS e
    ON e.id = u.employee_id
INNER JOIN sys_user_roles AS r1
    ON r1.user_id = u.id
INNER JOIN sys_user_roles AS r2
    ON r2.user_id = u.id
INNER JOIN sod_matrix AS m
    ON r1.role_name = m.role_a
   AND r2.role_name = m.role_b
WHERE u.is_active = 1
ORDER BY m.conflict_rule ASC, u.username ASC;
