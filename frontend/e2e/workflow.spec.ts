import path from "node:path";
import { expect, test, type Page } from "@playwright/test";

/**
 * Complete analyst workflow through the browser against the real API:
 * register → login → upload → persistence → anomaly detection → investigation →
 * evidence graph → hypotheses (supporting + contradicting) → counterfactual →
 * RAG assistant → PDF report.
 */
const SAMPLES = path.resolve(process.cwd(), "../datasets/samples");
const RUN = Date.now().toString(36);
const EMAIL = `e2e-${RUN}@example.org`;
const PASSWORD = "E2e-Passw0rd-Strong";

async function selectByLabelContaining(page: Page, label: string, text: string) {
  const sel = page.getByLabel(label, { exact: true });
  const value = await sel.locator("option", { hasText: text }).first().getAttribute("value");
  expect(value, `option containing "${text}"`).toBeTruthy();
  await sel.selectOption(value!);
}

test("full investigation workflow", async ({ page }) => {
  const consoleErrors: string[] = [];
  page.on("console", (m) => { if (m.type() === "error" && !/401|Failed to load resource/.test(m.text())) consoleErrors.push(m.text()); });

  // 1. register (auto-login)
  await page.goto("/register");
  await page.getByLabel("Full name").fill("E2E Analyst");
  await page.getByLabel("E-mail").fill(EMAIL);
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Confirm password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("heading", { name: "Security posture & investigations" })).toBeVisible();

  // 2. logout and log in again
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
  await page.getByLabel("E-mail").fill(EMAIL);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Security posture & investigations" })).toBeVisible();

  // 3. upload a baseline (CSV) and an incident dataset (JSON)
  await page.getByRole("link", { name: "Data Ingestion" }).click();
  for (const [file, name] of [["normal_seed1000.csv", `baseline-${RUN}`], ["contradictory_seed14.json", `incident-${RUN}`]]) {
    await page.getByTestId("file-input").setInputFiles(path.join(SAMPLES, file));
    await page.getByLabel("Dataset name").fill(name);
    await page.getByRole("button", { name: /Upload & ingest/ }).click();
    await expect(page.getByTestId("ingest-report")).toContainText(name);
    await expect(page.getByTestId("ingest-report")).toContainText("accepted");
  }

  // 4. persistence: the incident dataset's events are queryable
  await page.getByRole("link", { name: `incident-${RUN}` }).click();
  await expect(page.getByTestId("event-row").first()).toBeVisible();
  await expect(page.getByText(/^1–50 of [1-9][\d,]+$/)).toBeVisible();

  // 5. anomaly detection
  await page.getByRole("link", { name: "Anomaly Detection" }).click();
  await selectByLabelContaining(page, "Training dataset", `baseline-${RUN}`);
  await page.getByRole("button", { name: /Train & activate/ }).click();
  await expect(page.getByText(/Trained isolation-forest/)).toBeVisible({ timeout: 60_000 });
  await selectByLabelContaining(page, "Detection dataset", `incident-${RUN}`);
  await page.getByRole("button", { name: /Detect anomalies/ }).click();
  await expect(page.getByText(/events flagged/)).toBeVisible({ timeout: 60_000 });
  await selectByLabelContaining(page, "Dataset", `incident-${RUN}`);
  const boxes = page.getByRole("checkbox", { name: /Select event/ });
  await expect(boxes.first()).toBeVisible();
  for (let i = 0; i < 8; i++) await boxes.nth(i).check();

  // 6. create the investigation
  await page.getByRole("button", { name: /Investigate \(8\)/ }).click();
  await page.getByLabel("Title").fill(`E2E investigation ${RUN}`);
  await page.getByRole("button", { name: "Create investigation" }).click();
  await expect(page.getByRole("heading", { name: `E2E investigation ${RUN}` })).toBeVisible();

  // expand evidence and reconstruct
  await page.getByRole("button", { name: /Find related evidence/ }).click();
  await page.getByRole("button", { name: /^Add \d+ events$/ }).click();
  await expect(page.getByText(/Added \d+ related events/)).toBeVisible();
  await page.getByRole("button", { name: /Run reconstruction/ }).click();
  await expect(page.getByText(/Reconstruction complete/)).toBeVisible({ timeout: 90_000 });
  await expect(page.getByText("Competing hypotheses")).toBeVisible();

  // 7. temporal evidence graph
  await page.getByRole("link", { name: "Evidence graph", exact: true }).click();
  await expect(page.locator(".react-flow__node").first()).toBeVisible();
  expect(await page.locator(".react-flow__node").count()).toBeGreaterThan(10);
  await page.locator(".react-flow__node").first().click();
  await expect(page.getByText(/Relationships \(\d+\)/)).toBeVisible();

  // 8. hypotheses with supporting and contradicting evidence
  await page.getByRole("link", { name: "Hypotheses", exact: true }).click();
  await expect(page.getByText(/malicious explanation/).first()).toBeVisible();
  await expect(page.getByText(/benign explanation/).first()).toBeVisible();
  await expect(page.getByText(/Supporting evidence \(\d+\)/).first()).toBeVisible();
  await expect(page.getByText(/Contradicting evidence/).first()).toBeVisible();

  // 9. counterfactual analysis
  await page.getByRole("link", { name: "Counterfactual lab", exact: true }).click();
  await expect(page.getByText("SIMULATION.")).toBeVisible();
  await page.getByRole("tab", { name: /Evidence importance/ }).click();
  await page.getByRole("button", { name: /Run importance analysis/ }).click();
  await expect(page.getByText("Stage ablation")).toBeVisible({ timeout: 90_000 });

  // 10. RAG assistant grounded in the investigation
  await page.getByRole("link", { name: "Knowledge Base" }).click();
  await page.getByRole("button", { name: /Seed sample knowledge base/ }).click();
  await expect(page.getByText(/Added \d+ documents|already loaded/)).toBeVisible();
  await page.getByRole("link", { name: "RAG Assistant" }).click();
  await selectByLabelContaining(page, "Investigation context", `E2E investigation ${RUN}`);
  await page.getByLabel("Question").fill("Explain the reconstructed incident. What evidence contradicts it?");
  await page.getByRole("button", { name: "Send" }).click();
  const answer = page.getByTestId("assistant-answer").last();
  // works with either answer source: built-in rule engine (CI) or a local AI model (can take minutes on a CPU)
  await expect(answer).toContainText(/\[(E|H)\d+\]|Direct observations|Possible explanations/, { timeout: 360_000 });
  await expect(page.getByText(/built-in rule engine · no AI model|AI model ·/).last()).toBeVisible();

  // 11. PDF report
  await page.getByRole("link", { name: "Reports" }).click();
  await selectByLabelContaining(page, "Investigation", `E2E investigation ${RUN}`);
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: /Generate PDF/ }).click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/^investigation-\d+-.*\.pdf$/);
  const stream = await file.createReadStream();
  const head = await new Promise<string>((res) => stream!.once("data", (c: Buffer) => res(String(c).slice(0, 5))));
  expect(head).toBe("%PDF-");

  expect(consoleErrors, consoleErrors.join("\n")).toEqual([]);
});
