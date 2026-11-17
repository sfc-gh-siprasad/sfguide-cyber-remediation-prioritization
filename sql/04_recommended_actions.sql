-- Cyber Remediation Prioritization: Cortex AI_COMPLETE writes a next action for the top of the queue.
-- Runs once for the top 25 findings and stores results, so model cost stays small and bounded.
-- If this model is not available in your region, run SHOW CORTEX BASE MODELS and pick another.
USE ROLE REMEDIATION_DEMO_ROLE;
USE WAREHOUSE REMEDIATION_DEMO_WH;
USE SCHEMA CYBER_REMEDIATION.DATA;

CREATE OR REPLACE TABLE RECOMMENDED_ACTIONS AS
SELECT finding_id, risk_rank, CURRENT_TIMESTAMP() AS generated_at,
  TRIM(AI_COMPLETE(
    'llama3.3-70b',
    'You are helping a bank''s vulnerability remediation team. In at most 3 short sentences, give the next '
    || 'remediation step for this finding, why it should be prioritised, and an interim control if it cannot '
    || 'be fixed this week. Do not invent facts beyond these details. '
    || 'Finding: ' || title || '. Severity: ' || severity || ' (CVSS ' || cvss_score || '). '
    || 'Fix type: ' || fix_type || '. Estimated effort: ' || effort_hours || ' hours. '
    || 'Known exploited: ' || known_exploited || '. Public exploit available: ' || exploit_available || '. '
    || 'Internet-facing asset: ' || internet_facing || '. Asset type: ' || asset_type || '. '
    || 'Business service: ' || service_name || ' (Tier ' || tier || '). '
    || 'Days until due date (negative means overdue): ' || days_to_due || '.'
  ), '" ') AS recommended_action  -- the model sometimes wraps its answer in quotes
FROM FINDING_RISK
WHERE risk_rank <= 25;
