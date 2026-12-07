import { describe, expect, it } from "vitest";

// Audit plan L1 acceptance tests for the theme system. styles.css is read off
// disk (same trick as TrafficTable.test.tsx) because vitest stubs CSS imports:
// these tests assert the stylesheet TEXT, not rendered styles.
const fsModule = "node:fs";
const { readFileSync } = await import(/* @vite-ignore */ fsModule);
const styles: string = readFileSync(
  `${(import.meta as ImportMeta & { dirname: string }).dirname}/styles.css`,
  "utf8"
);

/** Extract the declaration body of a top-level `:root…` rule. */
function themeBlock(header: RegExp): string {
  const m = header.exec(styles);
  if (!m) throw new Error(`theme block not found: ${header}`);
  const start = m.index + m[0].length;
  let depth = 1;
  let i = start;
  while (i < styles.length && depth > 0) {
    if (styles[i] === "{") depth++;
    else if (styles[i] === "}") depth--;
    i++;
  }
  return styles.slice(start, i - 1);
}

const darkTheme = themeBlock(/:root\s*\{/);
const lightTheme = themeBlock(/:root\[data-theme="light"\]\s*\{/);

function token(block: string, name: string): string {
  const m = new RegExp(`--${name}:\\s*([^;]+);`).exec(block);
  if (!m) throw new Error(`token --${name} not defined`);
  return m[1].trim();
}

describe("styles.css token discipline (audit plan L1)", () => {
  // Literal colors may ONLY appear inside the two theme blocks. Everything
  // else must route through a var(--…) token so light/dark stay in sync.
  it("keeps literal hex/rgba colors inside the :root theme blocks", () => {
    const noComments = styles.replace(/\/\*[\s\S]*?\*\//g, "");
    const colorRe = /#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(/;
    let i = 0;
    const offenders: string[] = [];
    while (i < noComments.length) {
      const brace = noComments.indexOf("{", i);
      if (brace === -1) break;
      let depth = 1;
      let j = brace + 1;
      while (j < noComments.length && depth > 0) {
        if (noComments[j] === "{") depth++;
        else if (noComments[j] === "}") depth--;
        j++;
      }
      const selector = noComments
        .slice(i, brace)
        .trim();
      const body = noComments.slice(brace, j);
      const isTheme = /^:root(?:\[data-theme="light"\])?$/.test(selector);
      if (!isTheme && colorRe.test(body)) {
        offenders.push(selector.trim());
      }
      i = j;
    }
    expect(offenders, `literal colors outside :root blocks in:\n${offenders.join("\n")}`).toEqual([]);
  });

  it("gives each theme an explicit color-scheme", () => {
    expect(darkTheme).toMatch(/color-scheme:\s*dark/);
    expect(lightTheme).toMatch(/color-scheme:\s*light/);
  });

  it("does not pin active/selected surfaces to dark-only literals", () => {
    // .pill.active and .status-chip.active were unreadable in light theme
    // (dark #1c2740 background under dark --text). They must use --active-bg.
    expect(styles).toMatch(/\.pill\.active\s*\{[^}]*var\(--active-bg\)/);
    expect(styles).toMatch(/\.status-chip\.active\s*\{[^}]*var\(--active-bg\)/);
  });
});

describe("badge/text contrast (WCAG AA, ≥ 4.5:1)", () => {
  function lum(hex: string): number {
    const h = hex.replace("#", "");
    const full = h.length === 3 ? h.split("").map((c) => c + c).join("") : h;
    const [r, g, b] = [0, 2, 4].map((i) => parseInt(full.slice(i, i + 2), 16) / 255).map((c) =>
      c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
    );
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }
  function ratio(a: string, b: string): number {
    const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
    return (x + 0.05) / (y + 0.05);
  }

  function mix(fg: string, bg: string, fraction: number): string {
    return "#" + [1, 3, 5].map((offset) => {
      const foreground = parseInt(fg.slice(offset, offset + 2), 16);
      const background = parseInt(bg.slice(offset, offset + 2), 16);
      return Math.round(foreground * fraction + background * (1 - fraction)).toString(16).padStart(2, "0");
    }).join("");
  }

  const protos = [
    "default", "http", "dns", "redis", "valkey", "memcached", "postgres",
    "mysql", "mongodb", "kafka", "amqp", "ws", "tcp", "udp", "icmp", "cilium",
  ];

  for (const [themeName, block] of [["dark", darkTheme], ["light", lightTheme]] as const) {
    it(`protocol badge text hits ≥ 4.5:1 in the ${themeName} theme`, () => {
      const on = token(block, "on-proto");
      for (const p of protos) {
        const bg = token(block, `proto-${p}`);
        expect(
          ratio(on, bg),
          `${themeName} --on-proto (${on}) on --proto-${p} (${bg})`
        ).toBeGreaterThanOrEqual(4.5);
      }
    });

    it(`body text tokens hit ≥ 4.5:1 on --bg in the ${themeName} theme`, () => {
      const bg = token(block, "bg");
      for (const t of ["text", "text-dim", "text-faint"]) {
        expect(ratio(token(block, t), bg), `${themeName} --${t} on --bg`).toBeGreaterThanOrEqual(4.5);
      }
    });

    it(`status text stays readable on tinted surfaces in the ${themeName} theme`, () => {
      for (const state of ["ok", "warn", "err"]) {
        const fg = token(block, state);
        const bg = token(block, "bg");
        expect(ratio(fg, mix(fg, bg, 0.12)), `--${state} on status background`).toBeGreaterThanOrEqual(4.5);
        if (state !== "warn") {
          expect(ratio(fg, mix(fg, token(block, "panel"), 0.14)), `--${state} on diff background`).toBeGreaterThanOrEqual(4.5);
        }
      }
      expect(ratio(token(block, "text-faint"), token(block, "bg-3"))).toBeGreaterThanOrEqual(4.5);
    });

    it(`accent button text hits ≥ 4.5:1 in the ${themeName} theme`, () => {
      expect(ratio(token(block, "on-accent"), token(block, "accent"))).toBeGreaterThanOrEqual(4.5);
    });
  }
});

describe("JSX class coverage", () => {
  // Every class used by production components must have a rule in the CSS
  // (any sheet under src/), so nothing renders unstyled by accident. This
  // test fails LOUDLY on new unstyled classes instead of shipping them.
  it("styles every class the components use", async () => {
    const { readdirSync, readFileSync: read } = await import(/* @vite-ignore */ fsModule) as {
      readdirSync: (dir: string, options: { withFileTypes: true }) => { name: string; isDirectory: () => boolean }[];
      readFileSync: (p: string, enc: string) => string;
    };
    const srcDir = `${(import.meta as ImportMeta & { dirname: string }).dirname}`;
    const cssFiles: string[] = [];
    const tsxFiles: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const { name } = entry;
        const p = `${dir}/${name}`;
        if (entry.isDirectory()) walk(p);
        else if (name.endsWith(".css")) cssFiles.push(p);
        else if (name.endsWith(".tsx") && !name.endsWith(".test.tsx")) tsxFiles.push(p);
      }
    };
    walk(srcDir);
    const cssClasses = new Set<string>();
    for (const f of cssFiles) {
      const text = read(f, "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
      for (const m of text.matchAll(/\.([a-zA-Z][a-zA-Z0-9_-]*)/g)) cssClasses.add(m[1]);
    }
    const missing = new Map<string, string[]>();
    const add = (cls: string, file: string) => {
      if (!cssClasses.has(cls) && /^[a-z][a-z0-9]*(-[a-z0-9]+)*$/.test(cls)) {
        const list = missing.get(cls) ?? [];
        list.push(file);
        missing.set(cls, list);
      }
    };
    for (const f of tsxFiles) {
      const src = read(f, "utf8");
      for (const m of src.matchAll(/className="([^"]*)"/g)) {
        for (const t of m[1].split(/\s+/)) if (t) add(t, f);
      }
      for (const m of src.matchAll(/className=\{`([^`]*)`\}/g)) {
        for (const part of m[1].split(/\$\{[^}]*\}/)) {
          for (const t of part.split(/\s+/)) if (t) add(t, f);
        }
      }
      for (const m of src.matchAll(/className=\{"([^"]*)"/g)) {
        for (const t of m[1].split(/\s+/)) if (t) add(t, f);
      }
    }
    // Layout-hook classes intentionally carry no visual rules of their own
    // (they exist so JS/tests can target a component without styling it):
    const intentionalHooks = new Set(["capture-toggle", "policies-view"]);
    const unexpected = [...missing.keys()].filter((c) => !intentionalHooks.has(c)).sort();
    expect(unexpected, `unstyled classes: ${unexpected.join(", ")}`).toEqual([]);
  });
});
