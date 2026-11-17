-- Cyber Remediation Prioritization: Dynamic Tables keep the risk-ranked queue current.
-- Same formula as app/scoring.py. The reporting date is fixed at 2026-11-01 so results
-- match the sample data; for real use replace it with CURRENT_DATE() (see README).
USE ROLE REMEDIATION_DEMO_ROLE;
USE WAREHOUSE REMEDIATION_DEMO_WH;
USE SCHEMA CYBER_REMEDIATION.DATA;

CREATE OR REPLACE DYNAMIC TABLE FINDING_RISK
  TARGET_LAG = '1 hour'
  WAREHOUSE = REMEDIATION_DEMO_WH
  COMMENT = 'Open findings with an explainable risk score and rank (synthetic data).'
AS
WITH w AS (
  SELECT
    MAX(IFF(factor = 'critical', points, NULL))          AS w_critical,
    MAX(IFF(factor = 'high', points, NULL))              AS w_high,
    MAX(IFF(factor = 'medium', points, NULL))            AS w_medium,
    MAX(IFF(factor = 'low', points, NULL))               AS w_low,
    MAX(IFF(factor = 'known_exploited', points, NULL))   AS w_kev,
    MAX(IFF(factor = 'exploit_available', points, NULL)) AS w_exploit,
    MAX(IFF(factor = 'internet_facing', points, NULL))   AS w_internet,
    MAX(IFF(factor = 'tier', points, NULL))              AS w_tier,
    MAX(IFF(factor = 'criticality', points, NULL))       AS w_crit,
    MAX(IFF(factor = 'overdue', points, NULL))           AS w_overdue,
    MAX(IFF(factor = 'due_soon', points, NULL))          AS w_due_soon
  FROM SCORING_WEIGHTS
),
base AS (
  SELECT f.*, a.asset_name, a.asset_type, a.internet_facing, a.criticality,
         s.service_name, s.tier, t.team_name,
         DATEDIFF('day', DATE '2026-11-01', f.due_date)  AS days_to_due,
         DATEDIFF('day', f.opened_date, DATE '2026-11-01') AS age_days
  FROM FINDINGS f
  JOIN ASSETS a   ON a.asset_id = f.asset_id
  JOIN SERVICES s ON s.service_id = a.service_id
  JOIN TEAMS t    ON t.team_id = s.owner_team_id
  WHERE f.status IN ('Open', 'In Progress')
),
scored AS (
  SELECT b.*,
    CASE b.severity WHEN 'Critical' THEN w.w_critical WHEN 'High' THEN w.w_high
                    WHEN 'Medium' THEN w.w_medium ELSE w.w_low END                 AS pts_severity,
    IFF(b.known_exploited, w.w_kev, 0)                                              AS pts_known_exploited,
    IFF(b.exploit_available AND NOT b.known_exploited, w.w_exploit, 0)              AS pts_exploit_available,
    IFF(b.internet_facing, w.w_internet, 0)                                         AS pts_internet_facing,
    (3 - b.tier) * w.w_tier                                                         AS pts_tier,
    (b.criticality - 1) * w.w_crit                                                  AS pts_criticality,
    IFF(b.days_to_due < 0, w.w_overdue, 0)
      + IFF(b.days_to_due BETWEEN 0 AND 7, w.w_due_soon, 0)                         AS pts_sla
  FROM base b CROSS JOIN w
),
totals AS (
  SELECT *,
    pts_severity + pts_known_exploited + pts_exploit_available + pts_internet_facing
      + pts_tier + pts_criticality + pts_sla AS risk_score
  FROM scored
)
SELECT *,
  ROUND(risk_score / effort_hours, 1) AS risk_per_hour,
  ROW_NUMBER() OVER (ORDER BY risk_score DESC, cvss_score DESC, age_days DESC, finding_id) AS risk_rank
FROM totals;

CREATE OR REPLACE DYNAMIC TABLE SERVICE_RISK
  TARGET_LAG = DOWNSTREAM
  WAREHOUSE = REMEDIATION_DEMO_WH
  COMMENT = 'Remediation risk rolled up by business service.'
AS
SELECT service_name, tier, team_name,
       COUNT(*)                         AS open_findings,
       SUM(risk_score)                  AS total_risk,
       MAX(risk_score)                  AS top_score,
       COUNT_IF(known_exploited)        AS known_exploited,
       COUNT_IF(days_to_due < 0)        AS overdue
FROM FINDING_RISK
GROUP BY service_name, tier, team_name;
