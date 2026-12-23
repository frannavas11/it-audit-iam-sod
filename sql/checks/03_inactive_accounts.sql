-- =============================================================================
-- Control:   ITGC-IAM-02 - Dormant / Inactive Account Review (>90 Days)
-- Severity:  MEDIUM
-- Objective: Identify active accounts that have not authenticated in more than
--            90 days (or were created >90 days ago and never logged in).
-- Risk:      Unused accounts expand the attack surface and may indicate missed
--            role transfers, unrecorded departures, or excessive standing access.
-- =============================================================================

SELECT
    u.id                                                                            AS user_id,
    u.username,
    e.full_name,
    e.department,
    u.last_login_date,
    u.created_at,
    CAST(
        julianday('now') - julianday(COALESCE(u.last_login_date, u.created_at))
        AS INTEGER
    )                                                                               AS days_inactive
FROM sys_users AS u
INNER JOIN hr_employees AS e
    ON e.id = u.employee_id
WHERE u.is_active = 1
  AND (
        (u.last_login_date IS NOT NULL AND date(u.last_login_date) < date('now', '-90 days'))
     OR (u.last_login_date IS NULL     AND date(u.created_at)      < date('now', '-90 days'))
  )
ORDER BY days_inactive DESC, u.username ASC;
