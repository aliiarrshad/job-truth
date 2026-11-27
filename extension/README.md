# JobTruth Browser Extension (Manifest V3)

This extension lets you investigate the job posting currently open in your browser tab (including logged-in LinkedIn, Indeed, Glassdoor, or Rozee.pk pages) with one click, without automated crawling.

## How to Load Locally in Chrome / Edge / Brave

1. Start the JobTruth backend locally (`uvicorn jobtruth.main:app --reload`) or deploy it to Vercel.
2. Open `chrome://extensions` in your browser.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select this `extension/` folder.
5. Open any job advertisement, click the **JobTruth** extension icon, enter your API URL (default `http://127.0.0.1:8000` or your Vercel URL), and click **Investigate Current Tab**.

## Privacy & Permissions

* Uses `activeTab` and `scripting` only when you explicitly click **Investigate Current Tab**.
* Never runs in the background or reads tabs automatically.
