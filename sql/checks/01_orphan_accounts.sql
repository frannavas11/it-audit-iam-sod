-- =============================================================================
-- Control:   ITGC-IAM-01 - Timely User Deprovisioning (Orphan Accounts)
-- Severity:  CRITICAL
-- Objective: Identify system accounts that remain active after the employee
--            has been marked as TERMINATED in the authoritative HR system.
-- Risk:      Unauthorized access to corporate systems and financial data by
--            former employees (SOX / ISO 27001 A.9.2.6).
-- =============================================================================

SELECT
    u.id                                                                AS user_id,
    u.username,
    e.full_name,
    e.department,
    e.status                                                            AS hr_status,
    e.termination_date,
    u.last_login_date,
    CAST(julianday('now') - julianday(e.termination_date) AS INTEGER)   AS days_since_termination
FROM sys_users AS u
INNER JOIN hr_employees AS e
    ON e.id = u.employee_id
WHERE e.status = 'TERMINATED'
  AND u.is_active = 1
ORDER BY days_since_termination DESC, u.username ASC;
