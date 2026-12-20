# ExamVault

A local, role-based examination paper vault for CYC-205. Prepared by Anita Ahmadi as a teaching project at COMSATS University Islamabad. Use only synthetic data. Source code, automated checks, teaching fixtures and host evidence are included. The interface is in British English. The English project report is in docs/ExamVault-Project-Report.pdf.

## Run the practice workspace

Extract all files. Use a private, writable folder outside shared or cloud-synchronised storage. Python 3.12 x64 is the recommended runtime. No Node, database service, API key or cloud account is necessary.

| Platform | Start | Notes |
|---|---|---|
| Windows x64 with Python 3.12 | Start-Demo.cmd | Creates a virtual environment. Installs the 21 locally bundled wheels using offline/windows.lock with SHA-256 hashes. Python itself is separate. |
| Windows with Python 3.11 or 3.13 | Start-Demo.cmd | Falls back to pip and requires Internet access for dependencies. |
| Linux or macOS | sh start.sh | Python 3.12 with venv and pip. Internet needed for the initial installation. |
| VS Code | File → Open Folder → ExamVault | Use the integrated terminal in this folder. On Windows run .\Start-Demo.cmd and keep the terminal open. |

For a manual installation in a fresh virtual environment, run the following commands in the folder containing run.py. Activate the environment using the appropriate command for your operating system first.

    python -m venv .venv
    # Windows Command Prompt
    .venv\Scripts\activate.bat
    # macOS or Linux
    source .venv/bin/activate
    # With the environment active
    python -m pip install -r requirements.txt
    python run.py --demo

On 64-bit Windows with CPython 3.12, replace the installation command with the following to use the bundled files.

    python -m pip install --no-index --find-links=offline --require-hashes -r offline/windows.lock

The app uses a local HTTPS teaching server bound to 127.0.0.1. It runs only while the console is open. Verify the address and compare the SHA-256 fingerprint in the browser with the certificate fingerprint printed by the local launcher. Use a browser exception only on this matching local address where your device permits it. Stop on a mismatch. Never disable trust checks globally. An expired local certificate can be renewed by stopping the app, moving only localhost.crt and localhost.key out of the relevant private runtime directory, then starting again. Confirm the new fingerprint.

## Practice demonstration

Use https://127.0.0.1:8443. The console prints newly generated passwords on first use and refreshes six-digit codes every 30 seconds. Both appear together intentionally for the five fake accounts. This demonstrates the protocol, with no independent second device. The personal workspace is for an independent authenticator.

| Username | Role | Demonstration |
|---|---|---|
| teacher | Teacher, Anita Ahmadi | Upload samples/Paper-C.pdf as File integrity. Verify the stored paper. Run the altered-copy drill. |
| controller | Exam controller | Open File integrity. Choose Noor Ali. Select Start 30-second demo or set a future window in Pakistan time. |
| invigilator | Assigned invigilator | Check permission before opening. Return to release. Download the verified PDF when the window opens. |
| reserve | Unassigned invigilator | Confirm that File integrity is absent and that even its detail link stays unavailable. |
| admin | Administrator | Review alerts, export the audit CSV, print the report, manage invitations and review awareness scores. |

Open different browser profiles or separate browsers for parallel roles. Tabs in one profile share the same session. If working alone, sign out when changing role. The practice button waits 30 seconds and opens access for five minutes. For a longer presentation choose a start several minutes ahead using Approve schedule. A new invitation or sign-in uses its code once. If you sign in again immediately, wait for the next code.

Paper A starts pending. Paper B starts scheduled two hours after seeding. Reopening the application keeps earlier data. To prepare a clean demo, stop the server and move the entire var/practice directory to a private backup location outside the project. Launching again generates fresh accounts and keys. No existing paper will be accessible from the new workspace.

## Personal workspace and staff enrolment

Start-Personal.cmd or python run.py opens https://127.0.0.1:8444. No practice users are added. The first console prints a one-use admin invitation. Select Activate account, enter the invitation, scan the QR with a time-based authenticator, choose a passphrase and enter the code. Restarting before activation replaces the initial invitation. Keep your device clock synchronised.

In People & access, invite a teacher and an invigilator for the same course, and an exam controller. Share the one-time invitation only with its intended participant. No mail server or external messages are involved. Invitations expire after 24 hours. Administrators and controllers have cross-course responsibilities. Only teachers can seal papers. Only the assigned invigilator can receive plaintext from the application during an open window. No account can disable itself. There is no remote password reset or recovery bypass.

## Independent receipt verification

After sealing a paper, expand Signing receipt & public key under Signed record. Download the receipt and confirm the teacher key fingerprint through an independent trusted channel. With the project environment active, run the command below using the actual names and confirmed fingerprint.

    python tools/verify_receipt.py receipt.json paper.pdf TRUSTED_FINGERPRINT

The tool checks the Ed25519 signature over the signed metadata, then compares file length and SHA-256. A receipt includes signed metadata, a public verification key and a signature. It does not contain a readable paper or the encryption key. Accepting an unverified fingerprint from the same receipt would provide no independent identity assurance.

## Tests and evidence

Run Run-Tests.cmd or python -m unittest discover -s tests -v. This creates disposable vaults and a controlled clock. The tests need no live server. Reference output is in docs/test-results.txt.

For the optional browser walkthrough, stop the practice server first. In a separate test environment with the normal dependencies installed, install Playwright and Chromium. This requires Internet access unless a local browser is supplied through EV_CHROMIUM.

    python -m pip install playwright
    python -m playwright install chromium
    python tools/browser_demo.py

The script starts a temporary server, verifies its local certificate with Python, drives synthetic staff accounts in separate browser contexts and stores screenshots in browser-results. It may take a minute. The ephemeral test browser allows only this self-signed fixture in its isolated session. It does not alter browser policy on your device.

Use Check-Host.cmd with the demo running. See docs/Host-lab.md for the read-only host check, Windows firewall and ACL observations, ClamAV and Wireshark. To recreate the example trace, install dpkt==1.9.8 in a developer environment, run the demo and run tools/teaching_trace.py from an empty output directory using the correct script path. The synthetic TCP framing is identified in the host guide.

## Source map

| Path | Responsibility |
|---|---|
| run.py | Local TLS server, launch options, initial invitation and practice console |
| vault/__init__.py | Flask factory, bounded in-memory uploads, CSRF, browser policy, commit and rollback |
| vault/auth.py | Accounts, roles, invitations, passwords, TOTP, time limits and access decorators |
| vault/crypto.py | Local certificate, protected secrets, authenticated envelopes, signatures and MACs |
| vault/papers.py | Paper scope, scheduling, verification, receipts and permitted PDF release |
| vault/scanner.py and passive.yar | File type, size, active-content rules and optional strict ClamAV adapter |
| vault/schema.sql and store.py | SQLite schema, transaction policy and chained events |
| vault/web.py and training.py | Dashboards, awareness, review workflow and CSV reporting |
| vault/demo.py | Five practice identities and two sample records |
| vault/templates and static | Jinja views, local CSS, SVG interface and JavaScript countdown |
| tools | Local diagnostics, offline receipt check and optional evidence utilities |
| samples | Three synthetic PDFs and a harmless marker file |
| tests | Offline unittest integration suite |
| offline | Unmodified Windows wheels with package licences and hash-pinned lock file |

## Privacy, scope and troubleshooting

- Keep the original distribution ZIP separate from a working copy. Never re-zip a used folder without removing var, .venv, browser-results, logs, and all personal data. Losing the local master key or wrapping key makes the corresponding documents inaccessible. A private backup must preserve the whole matching workspace while the server is stopped.
- File screening is intentionally conservative. Static PDFs of 1–100 pages up to 5 MiB are supported. Use samples/Blocked-Training.pdf to demonstrate a harmless YARA rejection. ClamAV is optional and requires a working local scanner with definitions. The launcher never downloads malware definitions or changes your firewall.
- If the page does not open, keep the server running, check the address and look for a port conflict. Stop only the earlier instance you launched. If the console cannot find Python, install the recommended 64-bit Python 3.12 and reopen the launcher.
- An invalid code may have expired or already been used. Wait for the next 30-second period. Five failed attempts in a ten-minute period cause a five-minute lock. An administrator can unlock a colleague. The session expires after 15 minutes of inactivity and after eight hours overall.
- The clock shown in the interface uses Asia/Karachi. The server decides access at request time. Downloaded PDFs cannot be recalled. No endpoint in this prototype promises remote deletion or protection from a compromised host.
- This is a local learning prototype. The same host stores keys and application data, and the server holds signing keys. Use example files only. For coursework, follow the instructor's permitted-use and disclosure requirements and be able to explain any submitted work.
