# Self-service workspace signup

Deploy the backend and frontend from the same revision. Apply the database migration with `python -m alembic upgrade head`. Use a non-demo deployment with HTTPS and a production JWT secret.

Set these backend environment variables in the hosting service:

- `SIGNUP_PUBLIC_ORIGIN` — the public HTTPS frontend origin, without a path.
- `SIGNUP_FROM_EMAIL` — an address on your verified Resend sending domain.
- `RESEND_API_KEY` — a sending credential, stored as a backend secret.

Set `VITE_API_BASE_URL` to the backend origin before building the frontend. Allow the frontend origin in backend CORS settings. No email credentials belong in the frontend.

To check a deployment, open the home page signed out, choose Create a workspace, and request a link using an inbox you control. Open the email, enter the company name and new admin credentials, then sign in. Confirm the organization name and admin navigation. Reopening a consumed or expired link must not create another workspace. Email delivery and DNS sender verification require operator-controlled provider credentials.
