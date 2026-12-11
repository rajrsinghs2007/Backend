# AUCTION Admin Portal — deployment notes

## What is included
- Secure admin-only portal at `admin.html`.
- Dashboard counts for users, auctions, bids, orders and contact messages.
- User search and account suspension/reactivation (admin accounts cannot be suspended from this panel).
- Auction review and cancellation with history retained; paid orders cannot be cancelled from this panel.
- Bid history and payment/order status views (read-only).
- Contact message inbox and mark-as-read action.
- Add/deactivate auction categories; the seller form loads active categories from the API.
- Admin audit log.
- Admin permissions are checked against PostgreSQL on every admin API request. The browser's role value is not trusted.

## Deploy
1. Replace the backend repository files with the contents of the `backend/` folder in the backend ZIP, then push to GitHub. Do not upload any `.env` file or credentials.
2. Replace the Vercel frontend repository files with the contents of the `frontend/` folder in the frontend ZIP, then deploy.
3. The backend runs `backend/schema.sql` at startup. The added SQL migrations use `IF NOT EXISTS` and preserve existing users, auctions, bids and orders.
4. Confirm `https://YOUR-BACKEND-DOMAIN/api/health` reports the database connected.

## Grant the first admin account
1. Register a normal account on the deployed AUCTION website using the email address that should own the administrator account.
2. Open the Render PostgreSQL database's private SQL/psql connection. Run this SQL after replacing the placeholder with that registered email:

```sql
UPDATE users
SET role = 'admin'
WHERE email = LOWER('YOUR_REGISTERED_EMAIL')
RETURNING id, name, email, role;
```

3. Confirm exactly the intended account is returned with role `admin`. If zero rows are returned, check that the account has registered and that the email is correct.
4. Sign out and sign in again, then open `https://YOUR-FRONTEND-DOMAIN/admin.html`. The Admin Portal link also appears in the navigation for admin accounts.

Do not make a public signup form that lets visitors choose the `admin` role. Do not share the PostgreSQL connection string, database password, JWT secret, Razorpay secrets, Cloudinary secret, or SMTP password in chat or in frontend files.

## Scope and safety
- Payment records are visible but payment/refund actions are not exposed here. Refunds must be processed through the payment provider and reconciled with the database.
- User accounts are suspended rather than deleted, preserving transaction and audit history.
- Auction cancellation preserves auction and bid history. Review bidder impact before cancelling an auction with bids.
- Keep Razorpay in test mode until the marketplace has been reviewed and the eligible account owner has completed provider onboarding.
