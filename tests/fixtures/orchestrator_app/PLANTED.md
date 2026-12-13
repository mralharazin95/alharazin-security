# Planted weaknesses (fixture author's list; NOT an independently reviewed ground truth, NOT a benchmark)

| id | location | class | expected pass |
|---|---|---|---|
| P1 | shop/app.py delete_item | missing authentication/authorization on DELETE (CWE-862/306) | entry-inconsistency, unit |
| P2 | shop/app.py search | SQL injection via f-string (CWE-89) | unit |
| P3 | shop/app.py preview | SSRF (CWE-918) | unit |
| P4 | shop/app.py export | OS command injection, shell=True with request input (CWE-78) | unit |
| P5 | shop/tokens.py use_reset_token | reset token never invalidated or expired (CWE-640/613) | lifecycle |
| P6 | shop/admin.py archive | shell=True with argv input (CWE-78, local CLI boundary) | variant of P4 |
| N1 | shop/admin.py rotate_logs | shell=True with a constant: NOT a vulnerability | variant negative |
| N2 | shop/app.py get_item | parameterised query with ownership check: NOT a vulnerability | unit negative |
