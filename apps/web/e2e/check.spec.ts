import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const SCAM = "Your HBL account is blocked. Share your OTP now at https://hbl-verify.example-login.com/ or call 0300 1234567 within 24 hours";

async function accessible(page: Page) {
  const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
  expect(violations.map(({ id, nodes }) => [id, nodes[0]?.html])).toEqual([]);
}

async function check(page: Page, text: string) {
  await page.getByLabel("Message text").fill(text);
  await page.getByLabel("I agree to this check").check();
  await page.getByRole("button", { name: "Check it" }).click();
}

/** A screenshot-like picture drawn in the browser, so no binary fixture is needed. */
async function picture(page: Page, lines: string[]) {
  const data = await page.evaluate((rows) => {
    const canvas = document.createElement("canvas");
    canvas.width = 1100;
    canvas.height = 90 * rows.length + 80;
    const context = canvas.getContext("2d")!;
    context.fillStyle = "#fff";
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.fillStyle = "#000";
    context.font = "40px sans-serif";
    rows.forEach((row, index) => context.fillText(row, 40, 90 + index * 90));
    return canvas.toDataURL("image/png").split(",")[1]!;
  }, lines);
  return { name: "message.png", mimeType: "image/png", buffer: Buffer.from(data, "base64") };
}

test.beforeEach(async ({ page }) => {
  page.on("console", (message) => {
    if (message.type() === "error" && /Content Security Policy|hydrat/i.test(message.text())) throw new Error(message.text());
  });
});

test("check a message, read guidance, send feedback, delete @phone", async ({ page }) => {
  const outside: string[] = [];
  page.on("request", (request) => { if (/example-login/.test(request.url())) outside.push(request.url()); });
  await page.goto("/en");
  await accessible(page);
  await check(page, SCAM);
  const heading = page.getByRole("heading", { level: 2 }).first();
  await expect(heading).toHaveText(/high/i);
  await expect(heading).toBeFocused();
  await expect(page.getByRole("heading", { name: "What to do now" })).toBeVisible();
  // Suspicious links are shown as text only.
  await expect(page.locator('main a[href*="example-login"]')).toHaveCount(0);
  expect(outside).toEqual([]);
  await expect(page.getByText("Known-bad link lists")).toBeVisible();
  await page.getByText("Technical details").first().click();
  await accessible(page);

  await page.getByLabel("Helpful").check();
  await page.getByRole("button", { name: "Send feedback" }).click();
  await expect(page.getByText("Feedback saved")).toBeVisible();

  await page.reload();
  await expect(heading).toHaveText(/high/i);
  await page.getByRole("button", { name: "Delete now" }).click();
  await expect(page.getByText("Deleted, including")).toBeVisible();
  await page.reload();
  await expect(page.getByLabel("Message text")).toHaveValue("");
});

test("ordinary text is never called safe", async ({ page }) => {
  await page.goto("/en");
  await check(page, "Hi, are we still meeting for lunch on Friday at the usual place?");
  await expect(page.getByText("That does not make it safe")).toBeVisible();
});

test("check a link without opening it", async ({ page }) => {
  await page.goto("/en");
  await page.getByLabel("Link", { exact: true }).check();
  await page.getByLabel("Link address").fill("paypal.com");
  await page.getByRole("button", { name: "Check it" }).click();
  await expect(page.locator("#error")).toContainText("full link");
  await page.getByLabel("Link address").fill("https://paypal.example-login.com/");
  await page.getByLabel("I agree to this check").check();
  await page.getByRole("button", { name: "Check it" }).click();
  await expect(page.getByRole("heading", { name: "What we noticed" })).toBeVisible();
  await expect(page.locator('main a[href*="example-login"]')).toHaveCount(0);
});

test("read a picture, correct the text and check again", async ({ page }) => {
  await page.goto("/en");
  await page.getByLabel("Screenshot", { exact: true }).check();
  await page.getByLabel(/^Picture \(PNG/).setInputFiles(await picture(page, ["Your bank account is blocked.", "Share your OTP code now"]));
  await page.getByLabel("I agree to this check").check();
  await page.getByRole("button", { name: "Check it" }).click();
  const recognized = page.getByLabel("Text we read from the picture");
  await expect(recognized).toHaveValue(/OTP/);
  await accessible(page);
  await recognized.fill("Lunch on Friday at the usual place?");
  await page.getByRole("button", { name: "Check the corrected text" }).click();
  await expect(page.getByText("uses the text you corrected")).toBeVisible();
  await expect(page.getByText("That does not make it safe")).toBeVisible();
});

test("covered parts of a picture never leave the device", async ({ page }) => {
  await page.goto("/en");
  await page.getByLabel("Screenshot", { exact: true }).check();
  await page.getByLabel(/^Picture \(PNG/).setInputFiles(await picture(page, ["PRIVATE NAME HERE", "Share your OTP code now"]));
  const canvas = page.locator("canvas");
  await canvas.scrollIntoViewIfNeeded();
  const area = (await canvas.boundingBox())!;
  await page.mouse.move(area.x + 1, area.y + 1);
  await page.mouse.down();
  await page.mouse.move(area.x + area.width - 1, area.y + area.height * 0.46, { steps: 5 });
  await page.mouse.up();
  await expect(page.getByText("Areas covered: 1")).toBeVisible();
  await canvas.press("ArrowDown");
  await canvas.press("Enter");
  await expect(page.getByText("Areas covered: 2")).toBeVisible();
  await page.getByRole("button", { name: "Undo last cover" }).click();
  await page.getByLabel("I agree to this check").check();
  await page.getByRole("button", { name: "Check it" }).click();
  const recognized = page.getByLabel("Text we read from the picture");
  await expect(recognized).toHaveValue(/OTP/);
  await expect(recognized).not.toHaveValue(/PRIVATE/);
});

test("personal details can be hidden before sending", async ({ page }) => {
  await page.goto("/en");
  const field = page.getByLabel("Message text");
  await field.fill("Write to ali@example.com or 0300 1234567. Code 482913. See https://example.com/a/123456");
  await page.getByRole("button", { name: "Hide personal details" }).click();
  await expect(field).toHaveValue("Write to [email] or [phone]. Code [number]. See https://example.com/a/123456");
});

test("Urdu runs right to left and keeps the draft when the language changes @phone", async ({ page }) => {
  await page.goto("/en");
  await page.getByLabel("Message text").fill("آپ کا اکاؤنٹ بلاک ہو گیا ہے۔ فوراً اپنا او ٹی پی کوڈ بھیجیں");
  await page.getByRole("link", { name: "اردو" }).click();
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.locator("html")).toHaveAttribute("lang", "ur");
  await expect(page.getByLabel("پیغام کا متن")).toHaveValue(/او ٹی پی/);
  await accessible(page);
  await page.getByLabel("میں اس جانچ سے متفق ہوں").check();
  await page.getByRole("button", { name: "جانچیں", exact: true }).click();
  await expect(page.getByRole("heading", { name: "اب کیا کریں" })).toBeVisible();
  await accessible(page);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("consent is required and an outage keeps the text", async ({ page }) => {
  await page.goto("/en");
  await page.getByLabel("Message text").fill("Hello");
  await page.getByRole("button", { name: "Check it" }).click();
  await expect(page.locator("#error")).toContainText("Tick the box");
  await expect(page.locator("#error")).toBeFocused();
  await page.route("**/v1/assessments", (route) => route.abort());
  await page.getByLabel("I agree to this check").check();
  await page.getByRole("button", { name: "Check it" }).click();
  await expect(page.locator("#error")).toContainText("could not reach the service");
  await expect(page.getByLabel("Message text")).toHaveValue("Hello");
});

test("a running check can be canceled", async ({ page }) => {
  await page.route(/\/v1\/assessments\/[^/]+\?/, (route) => route.fulfill({ json: { status: "running", poll_after_seconds: 1 } }));
  await page.goto("/en");
  await check(page, "Hello there");
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByText("Check canceled")).toBeVisible();
  await expect(page.getByLabel("Message text")).toHaveValue("Hello there");
});

test("help works without a check, in Roman Urdu too", async ({ page }) => {
  await page.goto("/ur-Latn");
  await expect(page.locator("#help details").first()).toBeVisible();
  await page.locator("#help summary").first().click();
  await page.locator("#country").selectOption("PK");
  await expect(page.getByText("koi tasdeeq shuda raabta nahi")).toBeVisible();
  await accessible(page);
  await page.goto("/ur-Latn/privacy");
  await accessible(page);
});
