# How to publish this to GitHub

## Option 1 — Command line (git)

1. On github.com, create a **new empty repository** (no README, no .gitignore),
   e.g. `Week8-Lab-C5-Enumeration`. Copy its URL.

2. In a terminal, inside this extracted folder:

```bash
git init
git add .
git commit -m "Week 8 Lab - C5 Enumeration report"
git branch -M main
git remote add origin https://github.com/<your-username>/Week8-Lab-C5-Enumeration.git
git push -u origin main
```

(Replace `<your-username>` with your GitHub username.)

## Option 2 — Web upload (no git needed)

1. Create the empty repository on github.com.
2. Click **"uploading an existing file"**.
3. Drag the whole contents of this folder (README.md, the numbered .md files,
   and the `screenshots/` folder) into the page.
4. Commit.

GitHub will render `README.md` automatically, with working links to each
section and all embedded screenshots.
