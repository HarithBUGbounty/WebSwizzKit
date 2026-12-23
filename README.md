# Announcement 4:58 AM 12/24/2026
### Respected penetration tester and user this tool is released but not 100% complete and some of the stuff is still under development hopefully this helpful and thank you for you patience because this tool is on version 0.1 newly release so there might be problem anyways thank you for you patience.
# WebSwizzKit V0.1

Autonomous security assessment toolkit for Kali Linux — one menu, twelve lanes. Web vulnerability scanning, exploitation, DoS testing, OSINT, credential attacks, and reporting.

> **Authorized use only.** For security testing on systems you own or have explicit written permission to test. Using it against systems without authorization is illegal in most jurisdictions. The authors assume no liability for misuse.

---

## Options & Functions

| # | Option | Purpose |
|---|--------|---------|
| 1 | Web Hacking (Autonomous + Report) | recon → web tools → built-in probes → MSF exploit → report |
| 2 | Exploiting (RCE + Metasploit) | nmap → service map → aux → exploits → fallback → shell |
| 3 | DoS (Level 2 + No CF bypass)| HTTP flood, slowloris, SYN, UDP, full stack |
| 4 | Mr Holmes (OSINT) | domain / username / phone / email recon |
| 5 | Patator (Creds Brute-Force) | multi-service credential brute |
| 6 | Mimikatz (Windows Creds-dump) | credential dump via session, remote SMB, or local |
| 7 | Hashcat (Offline Hash Crack) | crack NTLM/hashes from loot |
| 8 | Keylogger (Keystroke) | payload builder + exfil listener + live viewer |
| 9 | DoS (Cloudflare Bypass) | CF detect → origin discovery → bypass flood |
| 10 | Evil-WinRM (Windows remote shell + Initial access) | WinRM scan + cred auto-try + PowerShell |
| 11 | Wordlist (Generate Wordlist) | password / username / directory list generator |
| 12 | Guide (Usage Guide) | built-in operator guide |

Shared across all options: finding store, severity ladder (critical / high / medium / low / info), audit log, loot vault (`loot/<target>/`), report writers (txt / json / html).

---

## Requirements

**OS:** Kali Linux (primary) · any Linux with the toolchain · WSL2 on Windows
**Python:** 3.11+

```bash
pip install -r requirements.txt
```

External tools resolve via `config.json` or `PATH`. Missing tools skip clean — the pipeline continues. Full apt/go/gem list inside the tool (option 12 TIPS) or install:

```bash
sudo apt install -y nmap nikto wapiti ffuf wfuzz nuclei whatweb wafw00f \
    sqlninja commix recon-ng patator hashcat ncat socat hydra exploitdb \
    mingw-w64 metasploit-framework
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
gem install evil-winrm
```

Option 4 needs [Mr.Holmes](https://github.com/Lucksi/Mr.Holmes) cloned separately + `paths.mr_holmes` in config.

---

## Quick Installation & Usage 🗡

```bash
git clone https://github.com/HarithBUGbounty/WebSwizzKit
cd WebSwizzKit
pip install -r requirements.txt

python WebSwizzKit.py          # options 1, 3-http, 4, 5, 7, 10, 11, 12
sudo python WebSwizzKit.py     # + options 2, 3-syn/udp, 6, 8, 9
```

Pick a number from the menu, follow the prompts, let it run. Most options only ask for a target then do their thing. At the end you choose `json`, `txt`, `html`, or `all` and the report lands in `output/`.

First run writes `config.json` with defaults. For options 2 / 9 — start `msfrpcd` and set `msfrpc.pass`:

```bash
msfrpcd -P <password> -U msf -S
```

```json
"msfrpc": { "host": "127.0.0.1", "port": 55552, "user": "msf", "pass": "<password>" }
```

---

## Root-gated options 💻

Need `sudo`: **2**, **3** (SYN / UDP spoof), **6**, **8**, **9**.
Unprivileged: **1**, **3** (HTTP / slowloris), **4**, **5**, **7**, **10**, **11**, **12**.

---

## Cross-option loot

Findings and credentials accumulate in `loot/<target>/` — options read each other:

```
[5] Patator   → creds → [10] Evil-WinRM
[6] Mimikatz  → hashes → [7] Hashcat → plaintext → [10] Evil-WinRM
[1] Web       → CVEs → msf_web_exploit
[8] Keylogger → cred pairs → loot → [10] Evil-WinRM
```

Option 1's report is summary + findings only. Sensitive info and exposed files stay in the check menu (`[2]` and `[3]`) after the scan finishes.

`config.json`, `loot/`, and `output/` are gitignored — they hold target data and credentials. Keep them local.

---

## Status

**v0.1 — early release.** Not battle-tested across every tool version; some wrappers may need tuning on a specific Kali build. Bug reports and PRs welcome.

---

## License

MIT — see [LICENSE](LICENSE).
