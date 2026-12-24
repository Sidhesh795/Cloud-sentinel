import { expect, test } from "@playwright/test";
import { createServer } from "vite";

test.use({channel: process.env.PLAYWRIGHT_CHANNEL || "chrome"});
let server, origin;
const plans = {free:{price:0,seats:5},starter:{price:299,seats:15},team:{price:699,seats:50},business:{price:1499,seats:150}};
test.beforeAll(async () => {
  server = await createServer({server:{host:"127.0.0.1",port:5187}});
  await server.listen();
  origin = server.resolvedUrls.local[0];
});
test.afterAll(async () => { await server.close(); });

async function mock(page, role, pilot = true) {
  const user = {id:1,organization_id:1,role,username:"member",display_name:"Member",status:"ACTIVE",is_active:true};
  if (role) await page.addInitScript(() => {
    if (!sessionStorage.getItem("fixtureStarted")) {
      localStorage.setItem("cloudsentinel_token", "test");
      sessionStorage.setItem("fixtureStarted", "true");
    }
  });
  const account = {tier:"free",used:2,seats:5,checkout_enabled:pilot,limits_enabled:pilot,status:"free"};
  await page.route("**/api/**", route => {
    const req = route.request();
    const path = new URL(req.url()).pathname.slice(5);
    if (path === "billing/checkout") {
      expect(req.postDataJSON()).toEqual({tier:"team"});
      Object.assign(account,{status:"created",subscription:"team",checkout_url:"https://rzp.io/i/test"});
    }
    if (path === "billing/refresh") Object.assign(account,{status:"active",tier:"team",seats:50,checkout_url:null});
    if (path === "billing/cancel") account.cancel_requested = true;
    return route.fulfill({json:({
      "billing/plans":plans,billing:account,"billing/checkout":account,"billing/refresh":account,"billing/cancel":account,
      health:{demo_mode:false},"auth/me":user,users:[user],"users/1":user,"users/1/posture":{},
      organization:{id:1,name:"Example"}
    })[path] ?? []});
  });
  await page.goto(origin);
}

test("mobile landing offers free early access", async ({page}) => {
  await page.setViewportSize({width:390,height:844});
  await mock(page);
  await expect(page.getByRole("link",{name:"Free early access"})).toHaveAttribute("href","/?signup=start");
  await expect(page.getByText("₹699")).toHaveCount(0);
});

test("early-access admins see no checkout options", async ({page}) => {
  await mock(page, "ADMIN", false);
  await page.getByRole("button",{name:"Billing",exact:true}).click();
  await expect(page.getByRole("heading",{name:"Free early access"})).toBeVisible();
  await expect(page.getByRole("button",{name:/Choose/})).toHaveCount(0);
  await expect(page.getByText(/Razorpay/)).toHaveCount(0);
});

test("admin checkout stays free until confirmation, then accepts cancellation", async ({page}) => {
  await mock(page, "ADMIN");
  const click = name => page.getByRole("button",{name,exact:true}).click();
  await click("Billing");
  await click("Choose Team");
  await expect(page.getByRole("link",{name:/Open Razorpay/})).toHaveAttribute("href","https://rzp.io/i/test");
  await expect(page.getByText("Free workspace")).toBeVisible();
  await click("Refresh status");
  await expect(page.getByText("2 of 50 active seats")).toBeVisible();
  await click("Cancel subscription");
  await click("Confirm cancellation");
  await expect(page.getByText(/Cancellation requested/)).toBeVisible();
});

test("employee has no billing controls", async ({page}) => {
  await mock(page, "EMPLOYEE");
  await expect(page.getByText("User Risk Monitor")).toBeVisible();
  await expect(page.getByRole("button",{name:"Billing"})).toHaveCount(0);
});

for (const role of ["ADMIN", "EMPLOYEE", "ANALYST"]) {
  test(role + " can visit home, return to the workspace and log out", async ({page}) => {
    if (role === "EMPLOYEE") await page.setViewportSize({width:390,height:844});
    await mock(page, role);
    await expect(page.getByText("User Risk Monitor")).toBeVisible();
    await page.getByRole("link", {name:"CloudSentinel home"}).click();
    await page.getByRole("link", {name:"Workspace",exact:true}).first().click();
    await expect(page.getByText("User Risk Monitor")).toBeVisible();
    const logout = page.waitForRequest(request =>
      request.method() === "POST" && request.url().endsWith("/api/auth/logout"));
    await page.getByRole("button", {name:"Log out"}).click();
    expect((await logout).headers().authorization).toBe("Bearer test");
    await expect(page.getByText("Explore a decision")).toBeVisible();
    await page.goBack();
    await page.reload();
    await expect(page.getByText("User Risk Monitor")).toHaveCount(0);
    expect(await page.evaluate(() => localStorage.getItem("cloudsentinel_token"))).toBeNull();
  });
}

test("admin can find the registration pause from Organization", async ({page}) => {
  await mock(page, "ADMIN");
  await page.getByRole("button", {name:"Organization", exact:true}).click();
  await page.getByRole("link", {name:"Add organization"}).click();
  await expect(page.getByText("Workspace signup opens soon")).toBeVisible();
});
