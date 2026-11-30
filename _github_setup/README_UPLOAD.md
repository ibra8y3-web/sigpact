# How to upload SIGPACT to GitHub (from a phone or a browser)

Android zip tools often cannot keep names that start with a dot. So two files are stored here with plain names. You rename them when you add them to GitHub.

## Steps
1. Create a new repository on GitHub named `sigpact`. Do not tick "Add README" or "Add .gitignore" (the repo must start empty).
2. Extract the zip. Open the `sigpact` folder.
3. Upload everything in it EXCEPT the `_github_setup` folder: "Add file" > "Upload files", select all files and folders, then "Commit changes".
   (If the browser cannot upload folders, upload folder by folder.)
4. Add the two special files by hand:
   - **.gitignore**: "Add file" > "Create new file". In the name box type `.gitignore`. Paste the text from `gitignore.txt`. Commit.
   - **CI workflow**: "Add file" > "Create new file". In the name box type `.github/workflows/ci.yml` (typing the `/` makes the folders). Paste the text from `ci.yml`. Commit.
5. In the repo's About box (the gear icon): paste the description and topics from `REPO_METADATA.md`.
6. Settings > Security: turn on "Private vulnerability reporting".
7. Open the Actions tab and watch the first CI run. It was written but **not run yet**, so it may need a small fix. If it fails, send me the error text.

## Before you make it public
- Read the README top to bottom. It says "prototype, not security reviewed". Keep that.
- There are no secrets in the files, but look once more before pressing Public.
- The name SIGPACT was checked on GitHub and crates.io only, not trademarks.
