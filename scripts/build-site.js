const { createHash } = require("node:crypto");
const fs = require("fs");
const path = require("path");
const { excerpt, normalizeMarkdownDocument, parseFrontMatter } = require("./lib/markdown");

const ROOT = path.resolve(__dirname, "..");
const SITE_DOMAIN = "https://www.hanskijay.dev";
const PUBLIC_ROOT = "public";
const PUBLIC_DATA = "public/data/site.json";
const SITE_SCRIPT = "assets/js/site.js";
const SCRIPT_VERSION = createHash("sha256")
  .update(fs.readFileSync(path.join(ROOT, PUBLIC_ROOT, SITE_SCRIPT)))
  .digest("hex")
  .slice(0, 12);
const PRISM = `<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/themes/prism-tomorrow.min.css">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/components/prism-core.min.js" defer></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/plugins/autoloader/prism-autoloader.min.js" defer></script>`;

function readJson(file, fallback = []) {
  const full = path.join(ROOT, file);
  if (!fs.existsSync(full)) return fallback;
  return JSON.parse(fs.readFileSync(full, "utf8"));
}

function write(file, content) {
  const full = path.join(ROOT, file);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, "utf8");
}

function escapeXml(value = "") {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function normalizeMarkdownFile(source, fallbackTitle) {
  const full = path.join(ROOT, source);
  if (!fs.existsSync(full)) {
    const created = normalizeMarkdownDocument(`---\ntitle: ${fallbackTitle}\n---\n\n# ${fallbackTitle}\n`);
    write(source, created);
    return created;
  }
  const current = fs.readFileSync(full, "utf8");
  const normalized = normalizeMarkdownDocument(current);
  if (normalized !== current) write(source, normalized);
  return normalized;
}

function activeCategories(posts, categories) {
  const used = new Set(posts.flatMap((post) => (post.categories || []).map((cat) => cat.slug)));
  return categories.filter((cat) => used.has(cat.slug));
}

function normalizePosts(posts, categories) {
  return posts
    .map((post) => {
      const slug = post.slug || path.basename(post.url || "", ".html");
      const source = post.source || `data/content/posts/${slug}.md`;
      const markdown = normalizeMarkdownFile(source, post.title || slug);
      const { meta, body } = parseFrontMatter(markdown);
      const postCategories = (post.categories || []).filter(Boolean);
      return {
        ...post,
        slug,
        source,
        url: `post.html?slug=${encodeURIComponent(slug)}`,
        title: meta.title || post.title || slug,
        date: meta.date || post.date || "",
        modified: post.modified || meta.date || post.date || "",
        description: meta.description || post.description || post.excerpt || excerpt(body),
        excerpt: excerpt(body),
        categories: postCategories,
        tags: postCategories.map((cat) => cat.slug),
        body,
      };
    })
    .sort((a, b) => String(b.date || "").localeCompare(String(a.date || "")) || String(b.slug).localeCompare(String(a.slug)));
}

function publicPosts(posts) {
  return posts.map(({ cid, title, slug, date, modified, description, excerpt: postExcerpt, categories, tags, body, url }) => ({
    cid,
    title,
    slug,
    date,
    modified,
    description,
    excerpt: postExcerpt,
    categories,
    tags,
    body,
    url,
  }));
}

function buildSiteJson(posts, categories) {
  return {
    schemaVersion: 2,
    generatedAt: new Date().toISOString(),
    site: {
      title: "OwO Blog",
      owner: "Tommy131 / HanskiJay",
      domain: SITE_DOMAIN,
      description: "Tommy131 / HanskiJay 的个人博客，记录全栈开发、系统工具、安全实践与生活碎片。",
      hero: {
        eyebrow: "Full-stack developer · Tool builder · Digital garden",
        title: "用代码锻造工具，用工具创造世界。",
        lead: `这里收录了 ${posts.length} 篇文章，并继续记录 Go、PHP、JavaScript、系统工具、网络服务与安全实践。`,
      },
      projects: [
        ["OwO-Tool-Box", "个人万能工具箱，集成网络性能测试、系统优化脚本与开发辅助工具。", "https://github.com/Tommy131/OwO-Tool-Box"],
        ["KuaishouParser", "短视频解析工具，注重稳定 API、清晰边界和可维护的服务结构。", "https://github.com/Tommy131/KuaishouParser"],
        ["OpenSSL-Windows-Issuer", "用于自签发 Windows RDP 加密证书的脚本库，简化证书生成流程。", "https://github.com/Tommy131/OpenSSL-Windows-Issuer"],
        ["OwO-FlightAssistant", "跨平台命令行工具与 AI 助手，面向自动化任务、通知和批量操作。", "https://github.com/Tommy131/OwO-FlightAssistant"],
      ].map(([title, description, url], index) => ({ id: String(index + 1).padStart(2, "0"), title, description, url })),
      about: {
        eyebrow: "About",
        title: "你好，我是 Tommy131 / HanskiJay。",
        body: [
          "这里是我的个人数字花园，用来沉淀工具开发、系统维护、网络服务、安全实践和生活观察。",
          "这个博客现在使用 GitHub Pages 静态托管，文章内容由 JSON 数据驱动，页面只在浏览器中按需渲染。",
        ],
      },
    },
    categories: activeCategories(posts, categories),
    posts: publicPosts(posts),
  };
}

function shell({ title, description, canonical, page, body }) {
  return `<!doctype html>
<html lang="zh-CN">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="${description}">
    <meta name="theme-color" content="#f3f5f8">
    <meta property="og:title" content="${title}">
    <meta property="og:description" content="${description}">
    <meta property="og:type" content="website">${canonical ? `
    <meta property="og:url" content="${canonical}">
    <link rel="canonical" href="${canonical}">` : ""}
    <title>${title}</title>
    <link rel="icon" href="assets/img/logo.png">
    <link rel="preload" href="assets/fonts/SmileySans-Oblique.woff2" as="font" type="font/woff2" crossorigin>
    <link rel="stylesheet" href="assets/css/styles.css">
    ${PRISM}
    <script>
      (function () {
        try {
          var saved = localStorage.getItem("owo-theme");
          var theme = saved || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
          if (theme === "dark" || theme === "light") document.documentElement.dataset.theme = theme;
          var meta = document.querySelector('meta[name="theme-color"]');
          if (meta) meta.setAttribute("content", theme === "dark" ? "#12182a" : "#f3f5f8");
        } catch (e) {}
      })();
    </script>
  </head>
  <body data-page="${page}">
    <a class="skip-link" href="#main">跳到正文</a>
    <header class="site-header">
      <nav class="nav-shell" aria-label="主导航">
        <a class="brand" href="index.html"><img class="brand-logo" src="assets/img/logo.png" alt="OwO Blog logo"><span class="brand-text">OwOBlog</span></a>
        <button class="nav-toggle" type="button" aria-expanded="false" aria-controls="site-menu"><span></span><span></span><span></span><span class="sr-only">打开菜单</span></button>
        <div class="site-menu" id="site-menu"><a href="index.html#blog">文章</a><a href="index.html#archive">归档</a><a href="index.html#projects">项目</a><a href="about.html">关于</a><button class="theme-toggle" type="button" aria-label="切换主题">Dark</button></div>
      </nav>
      <div class="reading-progress" data-reading-progress hidden><span></span></div>
    </header>
    ${body}
    <button class="back-to-top" type="button" aria-label="返回顶部">↑</button>
    <footer class="site-footer"><p>© 2026 Tommy131 / HanskiJay. Built for GitHub Pages.</p></footer>
    <script src="${SITE_SCRIPT}?v=${SCRIPT_VERSION}" defer></script>
  </body>
</html>
`;
}

function renderHome({ hero, owner }) {
  const heroTitle = hero.title.split(/(?<=[，,])/).map((line) => `<span class="hero-line">${escapeXml(line.trim())}</span>`).join("");
  return shell({
    title: "OwO! Git Agent 与 OwO! Win Deployer | HanskiJay · OwO Blog",
    description: "Tommy131 / HanskiJay 的产品与技术博客。OwO! Git Agent 是面向 Claude Code 和 Codex 的本地 Git 客户端，OwO! Win Deployer 用于 Windows 应用批量安装、配置迁移和双机共享。",
    canonical: `${SITE_DOMAIN}/`,
    page: "home",
    body: `<main id="main">
      <section class="hero section-frame" id="top">
        <div class="hero-copy">
          <p class="eyebrow">${escapeXml(hero.eyebrow)}</p>
          <h1 class="display">${heroTitle}</h1>
          <p class="hero-lead">${escapeXml(hero.lead)}</p>
          <div class="hero-actions"><a class="button primary" href="#projects">查看主推产品</a><a class="button ghost" href="#blog">阅读文章</a><a class="button ghost" href="https://github.com/Tommy131" rel="me">GitHub</a></div>
        </div>
        <aside class="stamp-card">
          <div class="avatar-slot">
            <p class="avatar-bubble" data-avatar-bubble hidden></p>
            <button class="avatar-hit" type="button" data-avatar-greet aria-label="和 Tommy 打个招呼">
              <img class="hero-avatar" src="assets/img/avatar.jpg" alt="">
            </button>
            <div class="avatar-sparks" data-avatar-sparks aria-hidden="true"></div>
          </div>
          <p class="sr-only" role="status" data-avatar-status></p>
          <p class="stamp-owner">${escapeXml(owner)}</p>
          <ul class="meridians"><li>China</li><li>Germany</li></ul>
          <p class="stamp-meta">UTC+02</p>
        </aside>
      </section>
      <section class="section-frame" id="projects" aria-labelledby="featured-title">
        <div class="section-heading"><h2 id="featured-title">近期主推产品</h2></div>
        <div class="featured-projects">
          <article class="featured-project">
            <h3 lang="en">OwO! Git Agent</h3>
            <p>面向 Claude Code 和 Codex 的本地 Git 客户端。查看智能体的任务进度，在副本中演练合并、变基和推送，再确认是否应用到真实仓库。支持 Windows 和 Linux。</p>
            <div class="hero-actions">
              <a class="button primary" href="https://agent.owoserver.com/">访问 OwO! Git Agent</a>
              <a class="button ghost" href="https://github.com/OwOTeam/OwO-Git-Agent" aria-label="OwO! Git Agent 的 GitHub 仓库">GitHub</a>
            </div>
          </article>
          <article class="featured-project">
            <h3 lang="en">OwO! Win Deployer</h3>
            <p>用图形界面或命令行批量安装 Windows 应用，把应用和配置还原到新电脑。两台 Windows 电脑在同一局域网配对后，可以共享键盘、鼠标和剪贴板，并互传文件。</p>
            <div class="hero-actions">
              <a class="button primary" href="https://service.owoserver.com/products/deployer">访问 OwO! Win Deployer</a>
              <a class="button ghost" href="https://github.com/Tommy131/OwO-WinDeployer" aria-label="OwO! Win Deployer 的 GitHub 仓库">GitHub</a>
            </div>
          </article>
        </div>
      </section>
      <div data-home-feed><p class="markdown-status" role="status">正在加载博客数据...</p></div>
    </main>`,
  });
}

function renderPost() {
  return shell({
    title: "文章 | OwO Blog",
    description: "OwO Blog article",
    page: "post",
    body: `<main class="article-main" id="main" data-post-root><p class="markdown-status" role="status">正在加载文章...</p></main>`,
  });
}

function renderAbout() {
  return shell({
    title: "关于 | OwO Blog",
    description: "关于 Tommy131 / HanskiJay 与 OwO Blog。",
    page: "about",
    body: `<main class="article-main" id="main" data-about-root><p class="markdown-status" role="status">正在加载关于页面...</p></main>`,
  });
}

function renderNotFound() {
  return shell({
    title: "页面不存在 | OwO Blog",
    description: "页面不存在",
    page: "not-found",
    body: `<main class="article-main" id="main" data-404-root><section class="not-found-shell"><div class="stamp" aria-hidden="true"><img src="assets/img/logo.png" alt=""><span class="stamp-ring"></span></div><div class="not-found-copy"><p class="eyebrow">404</p><h1 class="display">这页还没有被锻造出来。</h1><p>链接可能已经移动，或文章正在整理中。</p><a class="button primary" href="index.html">返回首页</a></div></section></main>`,
  });
}

function renderSitemap(posts) {
  const latest = posts[0]?.modified || posts[0]?.date || "2026-07-11";
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>${SITE_DOMAIN}/</loc></url>
  <url><loc>${SITE_DOMAIN}/about.html</loc><lastmod>${latest}</lastmod></url>
${posts.map((post) => `  <url><loc>${SITE_DOMAIN}/post.html?slug=${escapeXml(post.slug)}</loc><lastmod>${post.modified || post.date}</lastmod></url>`).join("\n")}
</urlset>
`;
}

function updatePublicMetadata(posts) {
  const metadata = posts.map(({ body, ...post }) => post);
  write("data/posts.json", `${JSON.stringify(metadata, null, 2)}\n`);
}

function build() {
  const posts = readJson("data/posts.json", []);
  const categories = readJson("data/categories.json", []);
  const normalized = normalizePosts(posts, categories);
  const siteJson = buildSiteJson(normalized, categories);

  write(PUBLIC_DATA, `${JSON.stringify(siteJson, null, 2)}\n`);
  write(`${PUBLIC_ROOT}/index.html`, renderHome(siteJson.site));
  write(`${PUBLIC_ROOT}/post.html`, renderPost());
  write(`${PUBLIC_ROOT}/about.html`, renderAbout());
  write(`${PUBLIC_ROOT}/404.html`, renderNotFound());
  write(`${PUBLIC_ROOT}/sitemap.xml`, renderSitemap(normalized));
  write(`${PUBLIC_ROOT}/robots.txt`, `User-agent: *\nAllow: /\nSitemap: ${SITE_DOMAIN}/sitemap.xml\n`);
  write(`${PUBLIC_ROOT}/.nojekyll`, "");
  updatePublicMetadata(normalized);

  console.log(`built JSON-driven site with ${normalized.length} posts`);
}

build();
