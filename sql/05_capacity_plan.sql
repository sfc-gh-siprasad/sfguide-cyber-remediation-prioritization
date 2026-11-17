-- Cyber Remediation Prioritization: capacity planner query (read-only).
-- Findings that fit a weekly hours budget, taken in risk order. Change $hours to your team's capacity.
-- This SQL uses a running-total cut-off; the app also skips items that don't fit and keeps filling,
-- so the app's plan can include a few more small findings.
USE ROLE REMEDIATION_DEMO_ROLE;
USE WAREHOUSE REMEDIATION_DEMO_WH;
USE SCHEMA CYBER_REMEDIATION.DATA;

SET hours = 80;
SELECT risk_rank, finding_id, title, service_name, severity, risk_score, effort_hours,
       SUM(effort_hours) OVER (ORDER BY risk_rank) AS cumulative_hours
FROM FINDING_RISK
QUALIFY SUM(effort_hours) OVER (ORDER BY risk_rank) <= $hours
ORDER BY risk_rank;
