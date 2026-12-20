# Host, file permissions and network evidence

This supervised exercise covers the operating system part of CYC-205. Use a private lab account, synthetic files and the local practice workspace only. The web application cannot change Windows security settings. The check utility makes no firewall changes.

## Local identity and listening socket

1. Run Start-Demo.cmd. Keep it open. Confirm that the address is exactly https://127.0.0.1:8443 and compare the SHA-256 certificate fingerprint with the value printed by your own process. Stop on a mismatch. Do not install the certificate as a trusted root or disable browser checks. A managed browser may prohibit a local exception.
2. In a second window run Check-Host.cmd. On macOS or Linux use .venv/bin/python tools/check_host.py. Add --personal for port 8444. The tool verifies the local certificate, reads the listener for that port and reports enabled Windows firewall profiles where available. A null binding verdict means evidence was unavailable. No other host or remote service is tested.
3. The expected practice listener is 127.0.0.1 only. Record the negotiated TLS version and port. Compare with docs/host-result.json, a Linux reference run. A loopback binding restricts reachability independently of the firewall.
4. In Windows Security, open Firewall & network protection. Record which profile is active and whether it is enabled. In Advanced settings, review inbound rules for the classroom Python interpreter. Practice requires no inbound exception for other computers. Do not authorise public network access.
5. In an authorised disposable Windows lab VM only, if required by your instructor, demonstrate an explicit inbound block for the classroom service through the Windows Defender Firewall wizard. Choose an inbound port rule, TCP 8443, block, the lab profile only, and name it ExamVault practice block. Record only that rule. Delete that specific temporary rule after the exercise. Avoid changes to a managed or personal system. This is an optional configuration exercise, not a requirement for starting the app.
6. To review an unnecessary port, check whether the personal service on 8444 has been left running. Stop the unused personal process with Ctrl+C in its own window. Avoid stopping other programs.

## Access control lists

In Windows Explorer, open the private var folder's Properties, Security, Advanced. Inspect the current user's effective access. An ordinary unrelated lab user should not have read permission. Windows inherits discretionary ACLs from the folder where you extracted the project. Use a private local location. Nothing in the launcher changes Windows ACLs.

On Linux, run the server as a normal user. Check the directory and key file modes in the JSON output. The launcher uses an owner-only umask. If installed, getfacl var/practice lists the ACL as well. Do not include a screenshot of a key, OTP, real identity or invitation in your report.

## Wireshark exercise

Open docs/ExamVault-TLS.pcap in Wireshark. The trace contains TLS bytes from a local request for the app icon. Local-client and server records were placed in synthetic TCP/IP frames for teaching. No passwords, cookies, personal papers or session keys are supplied. This is not a live network capture.

1. Select the TLS conversation on TCP 8443. If necessary use Decode As, TLS, for that port.
2. In Client Hello, locate supported versions and key shares. In Server Hello check the selected version and key share. Distinguish the negotiated version from the legacy version field.
3. Compare the encrypted application records with the known request for a public icon. Endpoints, times and record lengths are observable. A readable PDF is not present in the trace.
4. ARP operates on a local link. A loopback demonstration cannot establish that an ARP attack took place. For a defensive discussion, consider a gateway mapping change or a certificate mismatch. A mapping change alone could be legitimate. Pause access, compare with the approved network record and report discrepancies through the lab administrator. Do not intercept another person's connection.
5. Record the selected TLS version, endpoint and one limit of this evidence. The application never needs a TLS key log.

## Malware screening

Select samples/Blocked-Training.pdf to exercise the harmless YARA marker. This is a control fixture, not a malicious document. To add ClamAV, use an installation with current definitions and clamscan on PATH. Stop the original server, then use the same environment to run python run.py --demo --clamav. The strict mode passes bytes via standard input and blocks on a positive result, timeout, non-zero error or absent scanner. Use a clean paper for the positive workflow. If strict mode fails on a new classroom vault, check the scanner and signatures first. The reference run used structural checks and YARA. ClamAV exit handling was tested with controlled substitutes.

Never use confidential exams, live malware, real phishing targets or external scanning services.
