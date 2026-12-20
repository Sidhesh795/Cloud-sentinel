import { chromium } from "playwright";
import { createServer } from "vite";
import assert from "node:assert/strict";

const server = await createServer({server:{host:"127.0.0.1",port:5183}});
await server.listen();
const browser = await chromium.launch({channel:"chrome",headless:true});
try {
  const page = await browser.newPage({viewport:{width:1440,height:900}});
  const errors = [];
  page.on("pageerror", err => errors.push(err.message));
  page.setDefaultTimeout(6000);
  page.setDefaultNavigationTimeout(30000);
  const me = {id:1, role:"ADMIN", display_name:"Owner", username:"owner", organization_id:9};
  const employee = {...me,id:2,role:"EMPLOYEE",display_name:"Member",username:"member"};
  const tag = {tag:"NORMAL_BEHAVIOR",severity:"LOW"};
  const responses = {
    "/api/auth/me":me, "/api/users":[me,employee], "/api/users/1":me, "/api/users/2":employee,
    "/api/organization":{name:"Example",id:9}, "/api/health":{demo_mode:false},
    "/api/applications":[{id:1,name:"Portal",cloud_provider:"AWS",sensitivity:20}],
    "/api/events":[{id:1,event_type:"DEVICE_ONLINE",severity:"INFO",timestamp:"2026-01-01T12:00:00Z"}],
    "/api/users/2/telemetry":[{requests_per_minute:2}],
    "/api/users/2/posture":{security_tags:[tag,tag]},
    "/api/users/2/risk":{risk_score:7,risk_level:"LOW",reasons:[]},
    "/api/users/2/access-matrix":[{application_id:1,application:"Portal",decision:"ALLOW",cloud:"AWS"}]
  };
  await page.addInitScript(()=>localStorage.setItem("cloudsentinel_token","dummy"));
  await page.route("**/api/**",r=>r.fulfill({json:responses[new URL(r.request().url()).pathname] || []}));
  const click = name => page.getByRole("button",{name,exact:true}).click();
  const see = text => page.getByText(text,{exact:true}).first().waitFor();
  await page.goto(server.resolvedUrls.local[0]);
  await see("No telemetry yet for owner");
  await click("Users");
  await page.locator(".panel-soft").filter({hasText:"Member"}).getByTitle("View identity").click();
  await see("- No elevated risk reasons reported.");
  assert.equal(await page.getByText("NORMAL BEHAVIOR",{exact:true}).count(),1);
  await page.getByLabel("Viewing user").selectOption("1");
  await see("No telemetry yet for owner");
  await click("Back");
  await see("User Security Profile");
  await see("Member");
  await page.goBack();
  await see("Organization Identities");
  await page.goForward();
  await see("Member");
  await page.reload();
  await see("Member");
  await click("Resources");
  await see("ALLOW");
  await click("View myself");
  await see("Not evaluated");
  await see("Portal");
  await click("Incidents");
  await see("DEVICE ONLINE");
  await page.getByRole("button",{name:/CRITICAL 0/}).click();
  await click("Show all events");
  await see("DEVICE ONLINE");
  await click("Back");
  await see("Not evaluated");
  assert.deepEqual(errors,[]);
  console.log("Navigation, history, identity, resources, events and empty states passed");
} finally {
  await browser.close();
  await server.close();
}
