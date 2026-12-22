// Build the GitHub Pages site: rendered Markdown docs, a Tests page
// generated from the test files (test names grouped by file, so the
// suite reads as documentation), plus the c8 HTML coverage report.
// Run `npm run coverage` first so `coverage/` exists.
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { marked } from "marked"
import { collectTestCatalog, renderTestsMarkdown } from "./test-catalog.mjs"

const root = fileURLToPath(new URL("..", import.meta.url))
const out = join(root, "_site")
const coverage = join(root, "coverage")
const examples = join(root, "examples")

if (!existsSync(join(coverage, "index.html"))) {
  console.error("coverage/index.html is missing; run `npm run coverage` first")
  process.exit(1)
}

rmSync(out, { recursive: true, force: true })
mkdirSync(join(out, "docs"), { recursive: true })
mkdirSync(join(out, "assets"), { recursive: true })

const site = {
  name: "sub-sandbox",
  home: "index.html",
  docs: [
    { label: "Design", href: "docs/design.html", source: "docs/design.md" },
    { label: "Feature map", href: "docs/feature-map.html", source: "docs/feature-map.md" },
  ],
  coverage: "coverage/index.html",
  tests: "tests.html",
}

const style = `
:root { color-scheme: light dark; --fg: #1f2328; --muted: #59636e; --bg: #ffffff; --panel: rgb(246 248 250); --border: #d1d9e0; --accent: #0969da; }
@media (prefers-color-scheme: dark) { :root { --fg: #e6edf3; --muted: #9198a1; --bg: #0d1117; --panel: #161b22; --border: #30363d; --accent: #58a6ff; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg); font: 16px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }
header { border-bottom: 1px solid var(--border); background: var(--panel); }
header nav { max-width: 1040px; margin: 0 auto; padding: 0.75rem 1.25rem; display: flex; flex-wrap: wrap; gap: 0.35rem 1.1rem; align-items: baseline; }
header .brand { font-weight: 700; color: var(--fg); text-decoration: none; margin-right: 0.5rem; }
header a { color: var(--muted); text-decoration: none; }
header a:hover, header a[aria-current="page"] { color: var(--accent); }
main { max-width: 1040px; margin: 0 auto; padding: 1.5rem 1.25rem 3rem; }
main.docs { max-width: 1100px; }
h1, h2, h3 { line-height: 1.25; }
h1 { border-bottom: 1px solid var(--border); padding-bottom: 0.3rem; }
a { color: var(--accent); }
code { font: 0.9em ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: var(--panel); padding: 0.15em 0.35em; border-radius: 5px; }
pre { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; overflow-x: auto; }
pre code { background: transparent; padding: 0; }
table { border-collapse: collapse; display: block; overflow-x: auto; }
th, td { border: 1px solid var(--border); padding: 0.4rem 0.75rem; }
th { background: var(--panel); }
blockquote { border-left: 4px solid var(--border); margin-left: 0; padding-left: 1rem; color: var(--muted); }
.mermaid { margin: 1.25rem 0; text-align: center; overflow-x: auto; }
img { max-width: 100%; }
`

const mermaid = `
<script type="module">
import mermaid from "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs"
const blocks = document.querySelectorAll("pre code.language-mermaid")
for (const code of blocks) {
  const pre = code.parentElement
  const div = document.createElement("div")
  div.className = "mermaid"
  div.textContent = code.textContent
  pre.replaceWith(div)
}
mermaid.initialize({ startOnLoad: false })
await mermaid.run({ querySelector: ".mermaid" })
</script>
`

function rewriteLinks(html) {
  return html.replace(
    /href="([^"#?]+)\.md((?:[?#][^"]*)?)"/g,
    (match, target, suffix) => `href="${target}.html${suffix}"`,
  )
}

// marked emits no heading ids; add GitHub-style slug ids so contents
// links (notably the Tests page chapters) resolve. The slug rule here
// matches slugifyHeading in scripts/test-catalog.mjs.
function addHeadingIds(html) {
  const seen = new Map()
  return html.replace(/<h([1-6])>([\s\S]*?)<\/h\1>/g, (whole, level, inner) => {
    const text = inner.replace(/<[^>]*>/g, "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    const base = text.toLowerCase().trim().replace(/[^\w\s-]/g, "").replace(/\s+/g, "-") || "section"
    const count = seen.get(base) ?? 0
    seen.set(base, count + 1)
    return `<h${level} id="${count ? `${base}-${count}` : base}">${inner}</h${level}>`
  })
}

function render(markdown, { title, current, depth }) {
  const prefix = depth ? "../".repeat(depth) : ""
  const body = addHeadingIds(rewriteLinks(marked.parse(markdown, { gfm: true })))
  const links = [
    { label: "Home", href: `${prefix}${site.home}` },
    ...site.docs.map((doc) => ({ label: doc.label, href: `${prefix}${doc.href}` })),
    { label: "Coverage", href: `${prefix}${site.coverage}` },
    { label: "Tests", href: `${prefix}${site.tests}` },
  ]
  const nav = links
    .map((link) => {
      const currentAttr = link.href === `${prefix}${current}` ? ' aria-current="page"' : ""
      return `<a href="${link.href}"${currentAttr}>${link.label}</a>`
    })
    .join("\n        ")

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title} · ${site.name}</title>
  <link rel="stylesheet" href="${prefix}assets/style.css">
</head>
<body>
  <header>
    <nav>
      <a class="brand" href="${prefix}${site.home}">${site.name}</a>
      ${nav}
    </nav>
  </header>
  <main${current.startsWith("docs/") ? ' class="docs"' : ""}>
${body}
  </main>
  ${mermaid}
</body>
</html>
`
}

// Tests as documentation (scripts/test-catalog.mjs): every test()
// name grouped by file. Line numbers link to the source on GitHub
// when the build environment provides the repository and commit.
function testSourceLink(relPath, line) {
  const repo = process.env.GITHUB_REPOSITORY
  const sha = process.env.GITHUB_SHA
  if (!repo || !sha) return null
  return `https://github.com/${repo}/blob/${sha}/test/${relPath}#L${line}`
}

function renderTestsPage() {
  const catalog = collectTestCatalog(join(root, "test"))
  return renderTestsMarkdown(catalog, { linkFor: testSourceLink })
}

writeFileSync(join(out, "assets", "style.css"), style.trimStart())
writeFileSync(
  join(out, site.home),
  render(readFileSync(join(root, "README.md"), "utf8"), {
    title: "Overview",
    current: site.home,
    depth: 0,
  }),
)
for (const doc of site.docs) {
  writeFileSync(
    join(out, doc.href),
    render(readFileSync(join(root, doc.source), "utf8"), {
      title: doc.label,
      current: doc.href,
      depth: 1,
    }),
  )
}
writeFileSync(
  join(out, site.tests),
  render(renderTestsPage(), {
    title: "Tests",
    current: site.tests,
    depth: 0,
  }),
)
cpSync(coverage, join(out, "coverage"), { recursive: true })
if (existsSync(examples)) cpSync(examples, join(out, "examples"), { recursive: true })

console.log(`Pages site written to ${out}`)
