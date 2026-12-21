# ExamVault in GitHub Codespaces

[Open or resume the practice workspace](https://codespaces.new/anitaahmadi200007-gif/ExamVault-CYC205/tree/codespaces-demo?quickstart=1)

1. Choose **Create codespace** on the first visit, or **Resume this codespace** to return. Wait for the Python environment and the practice server to start.
2. If the app does not open automatically, go to **Ports** and select **Open in Browser** for **ExamVault** on port **8443**. Keep the port **Private** and its protocol **HTTPS**. If it shows HTTP, right-click the port and choose **Change Port Protocol → HTTPS**. Use a separate browser tab, as the app blocks embedded frames.
3. Look for the practice sign-in table in **Terminal**. If it is hidden, select **Terminal → New Terminal** and run `bash demo`. This also starts the service again if it has stopped.
4. Sign in as `teacher` with the password on that row. Select **Continue** and enter the latest six-digit code from the same row. Codes change every 30 seconds and can be used once.

To try another role, sign out first. The sample accounts are `teacher`, `controller`, `invigilator`, `reserve` and `admin`. Use the synthetic PDFs in `samples`. To upload one from a browser, right-click the sample file in the Codespaces Explorer and select **Download**.

Each codespace has its own practice data in `var/codespaces`. Use sample material only. Keep the sign-in table private. Share the launch link above so another person can create their own copy.

When finished, open [Your codespaces](https://github.com/codespaces) and choose **Stop codespace** from the menu next to this workspace. Stored files remain until deletion.
