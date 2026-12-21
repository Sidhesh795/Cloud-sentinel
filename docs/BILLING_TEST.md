# Phase 12 · Razorpay sandbox

This branch is for test transactions only. Never put credentials in Git, frontend variables, browser requests, logs or chat. Do not enable this sandbox against production customer data.

## Draft catalog

| Plan | Workspace price per month | Active seats |
|---|---:|---:|
| Free | ₹0 | 5 |
| Starter | ₹299 | 15 |
| Team | ₹699 | 50 |
| Business | ₹1,499 | 150 |

Prices and limits live in backend/billing.py. Admins count toward the limit. Invitations do not reserve seats. The API rechecks capacity when an invitation is accepted, a user is created or a disabled account is reactivated. Existing members retain access after a downgrade. A plan does not change resource authorization.

## Test configuration

1. Use an isolated, non-demo backend with its own database. Run `python -m alembic upgrade head`. Leave BILLING_MODE unset to keep checkout and limits disabled.
2. In the [Razorpay Dashboard](https://dashboard.razorpay.com/), select Test Mode. Under Account & Settings → API Keys, generate test keys. Store the secret privately.
3. In Subscriptions, create three INR plans with a one-month interval. For the dashboard use rupees. For the API use 29900, 69900 and 149900 paise. Save the three plan IDs separately.
4. Register an HTTPS webhook for the test backend at `/api/billing/webhook`. Subscribe to subscription events including authenticated, activated, charged, pending, halted, paused, resumed, cancelled and completed as available. Use a separate random webhook secret. Keep test and live settings separate.
5. Set backend variables RAZORPAY_KEY_ID (must start with rzp_test_), RAZORPAY_KEY_SECRET, RAZORPAY_WEBHOOK_SECRET, RAZORPAY_STARTER_PLAN_ID, RAZORPAY_TEAM_PLAN_ID, RAZORPAY_BUSINESS_PLAN_ID, DEMO_MODE=false and BILLING_MODE=razorpay_workspace_test. Before applying the billing-scope migration, set BILLING_TEST_SEED_ADMIN to the existing staging admin username. The migration marks that admin’s current workspace once. Other workspaces retain free access without seat enforcement. Only marked workspaces can use test checkout. Only enable it on a test instance.
6. Build the frontend with VITE_API_BASE_URL pointing to that backend. Allow that frontend origin on the backend.

## Acceptance

- Create a disposable workspace. Confirm an employee cannot see Billing or access its API. Check another workspace remains Free.
- As admin, select Billing → Choose Team. Open the Razorpay test link. Use only the provider's sandbox payment details. Checkout links expire after one hour. Each subscription requests 12 monthly cycles.
- Return and refresh. Confirm the plan changes only after Razorpay reports active status, a paid cycle and future period end. Review the test payment and webhook delivery in Razorpay. Check duplicate delivery and a declined test payment.
- Confirm cancellation at cycle end for active subscriptions. Verify the period end and cancellation in the Razorpay test dashboard. A new tier can be selected after the old subscription ends. There is no mid-cycle proration.
- Check seat limits with disposable members. When over the limit, remove or disable an unused test account before adding another.
- If creation times out, check the Razorpay test dashboard for an orphan subscription by workspace_id before retrying. Reconcile or cancel it in test mode. Do not rely on a checkout redirect as proof of payment.
- Disabling BILLING_MODE disables local enforcement. It does not cancel remote subscriptions.

## Checks and scope

Run `python -m pytest tests/test_billing.py -q`. In frontend run `npm run build` and `npx playwright test e2e/billing.spec.js` with Chrome installed. Tests mock the provider. No live merchant onboarding, invoice or tax handling, refunds or real charges are implemented.

[Subscription creation](https://razorpay.com/docs/api/payments/subscriptions/create-subscription/) · [Cancellation](https://razorpay.com/docs/api/payments/subscriptions/cancel-subscription/) · [Webhook verification](https://razorpay.com/docs/webhooks/validate-test/)
