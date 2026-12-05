---
tags: [runbook, billing]
---
# Invoice Rerun

Rerun one clinic by passing its clinic number to the [[Juniper]] month-end job. The job replaces draft invoices only. If an invoice was already sent, issue a credit note and never edit the original.
