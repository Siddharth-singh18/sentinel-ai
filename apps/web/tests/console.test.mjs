import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { chromium } from "playwright";

const origin = process.env.SENTINEL_WEB_ORIGIN ?? "http://127.0.0.1:3000";

test("demo dashboard, event import, evidence review and mobile navigation", { timeout: 60_000 }, async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.goto(origin);
    await page.getByRole("heading", { name:"Operations overview" }).waitFor();
    await page.getByText("Live monitoring", { exact:true }).waitFor();
    if (process.env.SENTINEL_SCREENSHOT) await page.screenshot({ path:process.env.SENTINEL_SCREENSHOT, fullPage:true });
    await page.getByRole("button", { name:"Live Events", exact:true }).click();
    await page.getByRole("button", { name:"Import telemetry" }).click();
    const asset = "lab-e2e-"+randomUUID().slice(0,8);
    const events = Array.from({ length:5 }, (_,i) => ({
      event_id:asset+"-"+i, source:"linux_auth", event_type:"login_failure",
      actor:{ username:"test-analyst", source_ip:"192.0.2.80" }, asset:{ hostname:asset },
    }));
    await page.getByLabel("Telemetry", { exact:true }).fill(JSON.stringify(events));
    await page.getByRole("button", { name:"Import events", exact:true }).click();
    await page.getByText("Imported 5 event(s). 0 duplicate(s) skipped.").waitFor();
    await page.getByLabel("Search telemetry").fill(asset);
    await page.getByRole("row").filter({ hasText:asset }).first().waitFor();
    await page.getByRole("button", { name:"Incidents", exact:true }).click();
    await page.getByLabel("Filter incidents").fill(asset);
    await page.getByRole("row").filter({ hasText:asset }).getByRole("button", { name:/^Repeated authentication failures/ }).click();
    await page.getByRole("button", { name:"Run investigation" }).click();
    await page.getByRole("heading", { name:"Verified evidence" }).waitFor();
    await page.getByRole("button", { name:"Approve simulation" }).click();
    await page.getByText("Evidence preservation recorded in simulation.", { exact:false }).waitFor();
    await page.getByRole("button", { name:"Close dialog" }).click();
    await page.getByRole("button", { name:"AI Copilot", exact:true }).click();
    await page.getByRole("button", { name:"Authentication triage", exact:true }).click();
    await page.getByRole("button", { name:"Send", exact:true }).click();
    await page.getByRole("button", { name:"[1] Authentication triage", exact:true }).waitFor();
    assert.deepEqual(errors, []);
    await page.setViewportSize({ width:390, height:844 });
    await page.getByRole("button", { name:"Open navigation" }).click();
    await page.getByRole("navigation").getByRole("button", { name:"Overview", exact:true }).click();
    await page.getByRole("heading", { name:"Operations overview" }).waitFor();
    const widths = await page.evaluate(() => ({
      window: innerWidth, doc: document.documentElement.scrollWidth,
      excess: [...document.querySelectorAll("body *")].map(node => {
        const bounds = node.getBoundingClientRect();
        return [node.tagName, node.getAttribute("class"), bounds.left, bounds.right];
      }).filter(item => item[3] > innerWidth + 1).slice(0,20),
    }));
    assert.ok(widths.doc<=widths.window, JSON.stringify(widths));
  } finally {
    await browser.close();
  }
});
