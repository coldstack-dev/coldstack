---
tags: [runbook, security]
---
# Secrets Handling

Keep credentials in the team password manager, never in notes. The lines below are what an engineer should not have pasted here.

- Cloud key: {{AWS_KEY}}
- aws_secret_access_key = {{AWS_SECRET}}
- The staging password is {{PASSWORD}}
- Database: {{DB_URL}}

After pasting a secret by mistake, rotate it first and only then delete the line.
