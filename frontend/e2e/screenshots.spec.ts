import path from "node:path";
import { expect, test } from "@playwright/test";

/** Captures documentation screenshots of a seeded instance. Run with:
 *  SHOTS_EMAIL=... SHOTS_PASSWORD=... npx playwright test screenshots */
const OUT = path.resolve(process.cwd(), "../docs/screenshots");
const EMAIL = process.env.SHOTS_EMAIL;
const PASSWORD = process.env.SHOTS_PASSWORD;

test.skip(!EMAIL || !PASSWORD, "SHOTS_EMAIL / SHOTS_PASSWORD not set");

test("documentation screenshots", async ({ page }) => {
  const errors: string[] = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await page.goto("/login");
  await page.screenshot({ path: `${OUT}/01-login.png` });
  await page.getByLabel("E-mail").fill(EMAIL!);
  await page.getByLabel("Password").fill(PASSWORD!);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText("Events processed")).toBeVisible();
  await page.waitForTimeout(1200);
  await page.screenshot({ path: `${OUT}/02-dashboard.png`, fullPage: true });

  const inv = await page.evaluate(async () => {
    const t = sessionStorage.getItem("ct.token");
    const r = await fetch("/api/v1/investigations", { headers: { Authorization: `Bearer ${t}` } });
    const list = (await r.json()) as { id: number; title: string }[];
    return list.find((i) => i.title.startsWith("Case: suspicious"))?.id ?? list[0]?.id;
  });

  const shots: [string, string, string][] = [
    ["/ingestion", "03-ingestion.png", "Upload history"],
    ["/events", "04-events.png", "Security event explorer"],
    ["/anomalies", "05-anomalies.png", "Detected anomalies"],
    [`/investigations/${inv}`, "06-workspace.png", "Reconstruction summary"],
    [`/investigations/${inv}/graph`, "07-evidence-graph.png", "Temporal evidence graph"],
    [`/investigations/${inv}/hypotheses`, "08-hypotheses.png", "Causal hypothesis explorer"],
    [`/investigations/${inv}/timeline`, "10-timeline.png", "Incident timeline"],
    ["/knowledge", "12-knowledge.png", "Indexed documents"],
    ["/reports", "13-reports.png", "Investigation reports"],
    ["/admin", "14-admin.png", "Administration"],
  ];
  for (const [url, file, marker] of shots) {
    await page.goto(url);
    await expect(page.getByText(marker).first()).toBeVisible();
    await page.waitForTimeout(1500);
    await page.screenshot({ path: `${OUT}/${file}`, fullPage: !file.includes("graph") });
  }

  await page.goto(`/investigations/${inv}/counterfactual`);
  await page.getByRole("tab", { name: /Evidence importance/ }).click();
  await page.getByRole("button", { name: /Run importance analysis/ }).click();
  await expect(page.getByText("Stage ablation")).toBeVisible({ timeout: 90_000 });
  await page.screenshot({ path: `${OUT}/09-counterfactual.png`, fullPage: true });

  await page.goto(`/assistant?investigation=${inv}`);
  await page.getByLabel("Question").fill("Explain the reconstructed incident. Which MITRE ATT&CK techniques are relevant?");
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.getByTestId("assistant-answer").last()).toContainText(/\[(E|H)\d+\]|Possible explanations/, { timeout: 360_000 });
  await page.screenshot({ path: `${OUT}/11-assistant.png`, fullPage: true });

  expect(errors.filter((e) => !/401/.test(e))).toEqual([]);
});
