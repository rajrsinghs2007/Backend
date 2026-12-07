# AUCTION update deployment

## Backend
1. Deploy the contents of this `backend` folder to the Render backend service connected to the AUCTION PostgreSQL database.
2. Ensure the Render service root directory is `backend` if the repository contains both frontend and backend folders.
3. Add these Render environment variables for contact email delivery:
   - `SMTP_HOST=smtp.gmail.com`
   - `SMTP_PORT=465`
   - `SMTP_SECURE=true`
   - `SMTP_USER=laddu83352007@gmail.com`
   - `SMTP_PASS` = a Gmail App Password generated for the support mailbox (never put it in source code or share it in chat)
   - `SUPPORT_EMAIL=laddu83352007@gmail.com`
4. Keep existing database, JWT, Cloudinary, CORS, and Razorpay test settings unchanged. Do not enable live payments as part of this update.
5. Install dependencies with `npm install` and deploy. No SQL migration is required: the existing schema already allows `cancelled` auction status.

## Frontend
1. Deploy the contents of the `frontend` folder to the existing Vercel project.
2. `config.js` currently targets `https://backend-4eni.onrender.com`; change only if your active Render backend URL is different.

## Cancellation policy implemented
- Owner only; live or upcoming auctions only; before end time; no bids allowed.
- Auctions with one or more bids cannot be cancelled by the seller; direct the seller to support for review.
- Records and bid history are never physically deleted. Cancelled auctions are hidden from public listings.

## Contact email behavior
- The message is saved in PostgreSQL.
- The API reports success only after SMTP accepts the outgoing email.
- If SMTP is missing or fails, the page displays an error rather than falsely claiming delivery.
- Gmail SMTP generally requires an App Password with 2-Step Verification enabled on the mailbox.
