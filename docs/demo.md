# Two-minute demo script

1. **Problem (15 s):** an agent can refund money or delete customers on its own.
2. **Held call (30 s):** run `scripts/try_refund.py` and show the approval page.
3. **Approve and retry (25 s):** it runs once. Run it again: a new approval is needed.
4. **Policy (15 s):** show that `delete_customer` is `deny` in `policy.yaml`.
5. **Audit (25 s):** run `verify-audit`, edit a copy of the database, run it again.
6. **Limits (10 s):** name two from the README and what you would do next.
