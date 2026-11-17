-- Cyber Remediation Prioritization: cleanup. Removes everything the setup created.
USE ROLE ACCOUNTADMIN;
DROP DATABASE IF EXISTS CYBER_REMEDIATION;   -- tables, dynamic tables, action table
DROP WAREHOUSE IF EXISTS REMEDIATION_DEMO_WH;
DROP ROLE IF EXISTS REMEDIATION_DEMO_ROLE;
