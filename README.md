# Wealth app: setup steps

About 15 minutes, once. You need your GitHub and Dropbox accounts.

## 1. Put the app online (GitHub Pages)
1. On github.com, create a new **public** repository, for example `family-wealth`. (Public is fine: it only holds the app's code, never your data.)
2. Upload all files from this `wealth-app` folder (not `SETUP.md` if you prefer) with "Add file → Upload files".
3. Go to **Settings → Pages**, choose "Deploy from a branch", branch `main`, folder `/ (root)`, and save.
4. After a minute the app is at `https://roland1234.github.io/family-wealth/`.

(Or tell me to do steps 2–3 once the repository exists.)

## 2. Create a Dropbox app key
1. Go to https://www.dropbox.com/developers/apps and click **Create app**.
2. Choose **Scoped access** and **Full Dropbox** (needed so you and Zélia can both use the same shared folder). Give it any name, e.g. "Wealth R&Z".
3. In the **Permissions** tab, tick `files.metadata.read`, `files.content.read`, `files.content.write`, then **Submit**.
4. In the **Settings** tab, under **OAuth 2 → Redirect URIs**, add your app address exactly: `https://roland1234.github.io/family-wealth/`
5. Copy the **App key** (not the secret; the app doesn't need the secret).
6. Under "Development users", click **Enable additional users** so Zélia can sign in too.

## 3. First start (Roland)
1. Open the app, choose **Dropbox**, paste the app key, and pick a file location inside a folder you share with Zélia, e.g. `/Family/Wealth/wealth.vault`.
2. Sign in to Dropbox, then create the shared password. **Write it down somewhere safe.** If it is lost, nobody can open the data.
3. Settings → **Import spreadsheet**, choose your Assets Register workbook (or the old simple list), check the list, import. Re-importing later updates accounts instead of adding them twice. Passwords in the file are never imported.
4. Check currencies, then enter balances with **Update balances**. Enter mortgages and loans as negative numbers.

## 4. Zélia and the iPhones
- Zélia opens the same address, enters the same app key and **her** path to the shared file (a shared folder can sit in a different place in her Dropbox), signs in with her own Dropbox, and types the shared password.
- iPhone: open the address in Safari → Share → **Add to Home Screen**. If Dropbox sign-in doesn't return to the app, use "Get a code" on the sign-in screen.

## Good to know
- The data file in Dropbox is encrypted. Dropbox and GitHub can't read it.
- The app locks itself after 5 minutes of no use (change it in Settings).
- If you both edit at the same moment, the second save is stopped and reloads the latest version, so nothing is silently overwritten.
- Settings → **Download locked backup** saves a copy you can keep elsewhere.
