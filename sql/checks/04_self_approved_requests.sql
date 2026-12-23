-- =============================================================================
-- Control:   ITGC-IAM-03 - Independent Access Request Approval
-- Severity:  HIGH
-- Objective: Detect access provisioning requests where the requester and the
--            approver are the same individual (self-approval).
-- Risk:      Bypass of management authorization controls allows users to grant
--            themselves privileged or conflicting entitlements unchecked.
-- =============================================================================

SELECT
    ar.id           AS request_id,
    u.username      AS target_username,
    e.full_name     AS target_full_name,
    e.department,
    ar.role_name,
    ar.requested_by,
    ar.approved_by,
    ar.approved_at
FROM access_requests AS ar
INNER JOIN sys_users AS u
    ON u.id = ar.user_id
INNER JOIN hr_employees AS e
    ON e.id = u.employee_id
WHERE LOWER(TRIM(ar.requested_by)) = LOWER(TRIM(ar.approved_by))
ORDER BY ar.approved_at DESC, ar.id ASC;
