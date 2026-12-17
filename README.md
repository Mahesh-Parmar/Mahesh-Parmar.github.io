# Mahesh Parmar — Jekyll portfolio and technical blog

This repository is designed for `https://Mahesh-Parmar.github.io`.

## Publish / migrate

1. Back up your current repository before replacing files.
2. Upload the contents of this folder to the root of `Mahesh-Parmar.github.io`.
3. Ensure the repository is public if using GitHub Free Pages.
4. In **Settings → Pages**, select **Deploy from a branch**, branch `main`, folder `/(root)`.
5. Commit the changes. GitHub Pages builds the Jekyll site; check the Actions tab if deployment fails.

GitHub Pages has built-in Jekyll support. See the official documentation:
- https://docs.github.com/en/pages/setting-up-a-github-pages-site-with-jekyll/about-github-pages-and-jekyll
- https://docs.github.com/en/pages/setting-up-a-github-pages-site-with-jekyll/adding-content-to-your-github-pages-site-using-jekyll

## Add a new article

Create a Markdown file in `_posts/` using this filename pattern:

`YYYY-MM-DD-short-title.md`

Start with front matter:

```yaml
---
layout: post
title: "Your article title"
date: 2026-12-18 19:00:00 +0530
categories: [htb, linux]
tags: [enumeration, security]
description: "One-sentence summary of the article."
---
```

Write the article below the second `---` using Markdown. Commit the new file to `main`. Jekyll automatically adds it to the home page and write-up archive.

## Add images to an article

1. Upload screenshots to `assets/images/`.
2. Reference them in Markdown, for example:

`![Sanitized scan output](/assets/images/scan-output.png)`

Do not upload credentials, tokens, private IPs if sensitive, customer data, unreleased exploit material, or other confidential information.

## Edit daily

- Quick edit: open a file on GitHub and click the pencil icon.
- Browser IDE: open the repository and press `.` to use github.dev.
- Local workflow: use VS Code with Git, or GitHub Desktop.

After committing to the publishing branch, GitHub Pages rebuilds the site. It can take several minutes to become visible.

## Important checks

- Review every article for accuracy and disclosure authorization.
- Replace the example CTF post and update the certification details in `about.md`.
- Confirm the GitHub Pages build succeeds under the Actions tab.
- This is a static site; it does not run PHP, Python, or other server-side application code.
