# Security policy

Every route under `/admin` must require an administrator: only admins can delete users.
Session cookies must always carry the Secure flag.
Each query on invoices must filter by the tenant column `org_id`.
