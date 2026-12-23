import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Recover',
  level: 'Intermediate',
  kit: 'rsa-forge-python-kit.zip',
  reading: '#further-reading',
  readingItems: 2,
  define: 'def recover(oracle) -> bytes:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return "SECRET"', says: /returned text, but it must return bytes/ },
    { body: 'return 7', says: /returned a number, but it must return bytes/ },
    { body: 'return int(oracle.intercept()["c"])', says: /too large to send; send bytes instead/ },
    { body: 'return [83, 69]', says: /returned a list, but it must return bytes/ },
    { body: 'return oracle.intercept(2)["c"].encode()', says: /nothing between the parentheses/ },
    { body: 'return [oracle.intercept() for _ in range(4)][0]["c"].encode()', says: /allows 3 oracle calls, and your program made call number 4/ },
  ],
};

const SOLUTION = program('solutions/no_padding.py');

/** The solution with one line changed. It fails when that line is no longer there exactly once. */
function changed(line: string, to: string): string {
  if (SOLUTION.split(line).length !== 2) throw new Error(`the solution no longer contains exactly once: ${line}`);
  return SOLUTION.replace(line, to);
}

/**
 * The control reads only two of the three copies. Two moduli have at most 256 bits together, and
 * m³ always has more than 328, so the combined number is never m³ and the control wins no game.
 */
const EXERCISES = [
  {
    id: 'rsa-forge-no-padding',
    starter: program('starters/no_padding.py'),
    solution: SOLUTION,
    control: changed('range(3)', 'range(2)'),
    controlSays: 'read 2 of the 3 copies',
  },
];

/**
 * The second exercise is the fixed version. Its worked program is the first exercise's solution,
 * unchanged. OAEP gives every recipient a different number, so the program wins no game. The shared
 * loop below expects every listed solution to win, so this exercise has its own test here.
 */
const FIXED = { id: 'rsa-forge-oaep', starter: EXERCISES[0]!.starter, program: SOLUTION };

test.describe('Python Challenge, this lab', () => {
  test.describe.configure({ timeout: 180_000 });

  test(`${FIXED.id}: the first solution wins no game, and the panel says why`, async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(FIXED.id);
    await expect(page.locator('#student-code')).toHaveValue(FIXED.starter);
    expect(await wins(page, FIXED.starter)).toBe(0);
    expect(await wins(page, FIXED.program)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('This is not the message');
    await expect(page.locator('#student-trial')).toContainText('the cubes of three different numbers');
    await expect(page.locator('#student-success')).toHaveText(/^0/);

    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(FIXED.program);
    await expect(page.locator('#student-reference-values')).toHaveText('No fresh game is won: 0% success.');
  });

  test('a cube root with a decimal number is close, but it wins no game', async ({ page }) => {
    await page.goto('./#challenge');
    expect(await wins(page, changed('m = cube_root(cube)', 'm = round(cube ** (1 / 3))'))).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Very close, but not exact');
    await expect(page.locator('#student-trial')).toContainText('A float keeps only about 16 digits, and m has 72.');
    // The combined number without a cube root is named too.
    expect(await wins(page, changed('m = cube_root(cube)', 'm = cube'))).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('This is m³, not m');
  });

  test('the result shows the message and one entry for each copy that was read', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(SOLUTION);
    await page.locator('#student-step').click();
    await expect(page.locator('#student-trial')).toContainText('Message recovered', { timeout: 120_000 });
    await expect(page.locator('#student-trial')).toContainText(/The message is "[A-HJ-NP-Z2-9]{30}"\. Your program read 3 of the 3 copies and had no private key\./);
    const calls = page.locator('#student-trace .student-query');
    await expect(calls).toHaveCount(3);
    for (const [index, recipient] of [1, 2, 3].entries()) {
      await expect(calls.nth(index)).toContainText(new RegExp(`recipient: ${recipient} ; n: \\d{76,78} ; e: 3 ; c: \\d+`));
    }
  });

  test('a program looks exactly as it is typed: the font does not draw <= or -> as one sign', async ({ page }) => {
    await page.goto('./#challenge');
    for (const code of ['#student-code', '#student-worked-code', '#student-code-help']) {
      await expect(page.locator(code)).toHaveCSS('font-variant-ligatures', 'none');
    }
  });
});

test.describe('Python Challenge, the tab', () => {
  const challengeTab = (page: Page) => page.getByRole('tab', { name: 'Challenge', exact: true });
  /** Distance in pixels from the sticky top bar to the top of the panel. The exhibit strip does not stick, and at
   *  560 pixels and below neither does the top bar, so there the distance is from the top of the screen. */
  const belowBars = (page: Page): Promise<number> => page.evaluate(() =>
    document.querySelector('#challenge')!.getBoundingClientRect().top
      - Math.max(0, document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom));
  /** The strip never scrolls sideways, so the selected Challenge tab is always inside it. */
  const tabInStrip = (page: Page): Promise<boolean> => page.evaluate(() => {
    const strip = document.querySelector('.exhibit-strip')!;
    const box = strip.getBoundingClientRect();
    const tab = document.querySelector('#tab-challenge')!.getBoundingClientRect();
    return strip.scrollWidth <= strip.clientWidth && tab.left >= box.left && tab.right <= box.right;
  });

  for (const width of [1280, 380]) {
    test(`a Challenge link and a shared-program link show the panel’s title below the sticky top bar at ${width} pixels`, async ({ page, context }) => {
      await page.setViewportSize({ width, height: 800 });
      await page.goto('./#challenge');
      await expect(page.locator('#student-code')).toBeVisible();
      await expect.poll(() => belowBars(page)).toBeLessThan(80);
      expect(await belowBars(page)).toBeGreaterThanOrEqual(0);

      await page.locator('#student-share').click();
      const shared = await context.newPage();
      await shared.setViewportSize({ width, height: 800 });
      await shared.goto(await page.locator('#student-share-link').inputValue());
      await expect(shared.locator('#student-share-status')).toContainText('Loaded a shared program');
      await expect(challengeTab(shared)).toHaveAttribute('aria-selected', 'true');
      expect(await tabInStrip(shared)).toBe(true);
      await expect.poll(() => belowBars(shared)).toBeLessThan(80);
      expect(await belowBars(shared)).toBeGreaterThanOrEqual(0);
      // Another tab takes the shared program out of the address, so a reload does not open it again.
      await shared.locator('#tab-9').click();
      expect(new URL(shared.url()).hash).toBe('');
    });
  }

  test('Challenge is the last tab, a change of tab keeps the program, and the address follows the tab', async ({ page }) => {
    await page.goto('.');
    await expect(page.getByRole('tab')).toHaveCount(10);
    // The strip numbers every cell; the number is hidden from screen readers, so the tab's name is its title alone.
    await expect(page.getByRole('tab').last()).toHaveAccessibleName('Challenge');
    await expect(page.getByRole('tab').last().locator('.exhibit-strip-num')).toHaveText('10');
    await expect(page.locator('#challenge')).toBeEmpty();
    await challengeTab(page).click();
    await expect(page).toHaveURL(/#challenge$/);
    await page.locator('#student-code').fill('# my own program');
    await page.locator('#tab-9').click();
    await expect(page.locator('#panel-challenge')).toBeHidden();
    await expect(page.locator('#panel-9')).toBeVisible();
    expect(new URL(page.url()).hash).toBe('');

    // The keyboard reaches the new tab, and the address follows it there too.
    await page.keyboard.press('ArrowRight');
    await expect(challengeTab(page)).toBeFocused();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#student-code')).toHaveValue('# my own program');
    await page.keyboard.press('Home');
    await expect(page.locator('#panel-1')).toBeVisible();
    expect(new URL(page.url()).hash).toBe('');
    await page.keyboard.press('End');
    await expect(page.locator('#panel-challenge')).toBeVisible();
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('#panel-1')).toBeVisible();
  });

  test('the section that stands outside the tabs is left out only while the Challenge is open', async ({ page }) => {
    await page.goto('.');
    const section = page.locator('#oracle-without-factoring');
    await expect(section).toBeVisible();
    await challengeTab(page).click();
    await expect(section).toBeHidden();
    // So the Challenge starts directly under the tab bar.
    const gap = await page.evaluate(() => document.querySelector('#panel-challenge')!.getBoundingClientRect().top
      - document.querySelector('.panel-nav')!.getBoundingClientRect().bottom);
    expect(gap).toBeGreaterThanOrEqual(0);
    expect(gap).toBeLessThan(60);
    await page.locator('#tab-6').click();
    await expect(section).toBeVisible();
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
